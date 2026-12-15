//! Bounded local stdio MCP child process adapter for Cua Driver.
//!
//! Enforces pinned binary SHA-256 verification (no PATH lookup), Win32 Job Object
//! (`KILL_ON_JOB_CLOSE`) process containment, strict static tool allowlist,
//! bounded IPC message size & deadline, Desktop vs Browser separation, and never
//! exposes raw MCP, CDP, sockets, or arbitrary commands to callers.

use crate::job_object::ChildJobGuard;
use crate::project_adb::PinnedBinary;
use crate::win32_driver::{is_browser_process, is_sensitive_process, Win32PermittedTargets};
use aiagent_device_exec::CancelToken;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const MAX_CUA_IPC_BYTES: usize = 64 * 1024;
pub const DEFAULT_CUA_DEADLINE: Duration = Duration::from_secs(10);

pub const ALLOWED_CUA_TOOLS: &[&str] = &[
    "list_windows",
    "get_window_state",
    "click",
    "type_text",
    "scroll",
    "press_key",
];

pub const BLOCKED_CUA_TOOLS: &[&str] = &[
    "get_desktop_state",
    "screenshot_desktop",
    "shell",
    "exec",
    "eval",
    "cdp",
    "unrestricted",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CuaDriverError {
    BinaryInvalid(String),
    DriverIncompatible(&'static str),
    ToolNotAllowlisted(String),
    BrowserBoundaryViolation(&'static str),
    PolicyDenied(&'static str),
    MessageTooLarge,
    Timeout,
    Cancelled(&'static str),
    EffectUnknown(&'static str),
    IpcFailed(String),
}

impl CuaDriverError {
    pub fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Cancelled(_) | Self::EffectUnknown(_) | Self::MessageTooLarge
        )
    }
}

impl std::fmt::Display for CuaDriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BinaryInvalid(m) | Self::IpcFailed(m) => write!(f, "{m}"),
            Self::DriverIncompatible(c)
            | Self::BrowserBoundaryViolation(c)
            | Self::PolicyDenied(c)
            | Self::Cancelled(c)
            | Self::EffectUnknown(c) => write!(f, "{c}"),
            Self::ToolNotAllowlisted(t) => write!(f, "TOOL_NOT_ALLOWLISTED: {t}"),
            Self::MessageTooLarge => write!(f, "IPC_MESSAGE_TOO_LARGE"),
            Self::Timeout => write!(f, "CUA_DEADLINE_EXCEEDED"),
        }
    }
}

impl std::error::Error for CuaDriverError {}

#[derive(Clone, Debug, Default)]
pub struct CuaPolicy {
    pub desktop_targets: Win32PermittedTargets,
    pub allow_screenshot_in_inspect: bool,
    pub allow_foreground_escalation: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CuaTargetWindow {
    pub app_id: String,
    pub process_name: String,
    pub window_generation: String,
    pub browser_like: bool,
    pub delivery_mode: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CuaTypedCall {
    ListWindows,
    GetWindowState {
        window_generation: String,
        include_screenshot: bool,
    },
    Click {
        window_generation: String,
        element_ref: String,
    },
    TypeText {
        window_generation: String,
        element_ref: String,
        text: String,
    },
    Scroll {
        window_generation: String,
        delta_y: i32,
    },
    PressKey {
        window_generation: String,
        key: String,
    },
}

impl CuaTypedCall {
    pub fn is_read_only(&self) -> bool {
        matches!(self, Self::ListWindows | Self::GetWindowState { .. })
    }

    pub fn tool_name(&self) -> &'static str {
        match self {
            Self::ListWindows => "list_windows",
            Self::GetWindowState { .. } => "get_window_state",
            Self::Click { .. } => "click",
            Self::TypeText { .. } => "type_text",
            Self::Scroll { .. } => "scroll",
            Self::PressKey { .. } => "press_key",
        }
    }
}

pub fn validate_cua_tool_list(tools: &[Value]) -> Result<HashSet<String>, CuaDriverError> {
    let mut verified = HashSet::new();
    for item in tools {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            return Err(CuaDriverError::DriverIncompatible("MISSING_TOOL_NAME"));
        };
        if BLOCKED_CUA_TOOLS.contains(&name) || !ALLOWED_CUA_TOOLS.contains(&name) {
            return Err(CuaDriverError::DriverIncompatible(
                "UNALLOWLISTED_MCP_TOOL_EXPOSED",
            ));
        }
        let Some(schema) = item.get("inputSchema") else {
            return Err(CuaDriverError::DriverIncompatible("MISSING_TOOL_SCHEMA"));
        };
        if !schema.is_object() {
            return Err(CuaDriverError::DriverIncompatible("INVALID_TOOL_SCHEMA"));
        }
        verified.insert(name.to_owned());
    }
    if verified.is_empty() {
        return Err(CuaDriverError::DriverIncompatible("EMPTY_TOOL_LIST"));
    }
    Ok(verified)
}

pub fn validate_cua_target_and_call(
    policy: &CuaPolicy,
    target: &CuaTargetWindow,
    call: &CuaTypedCall,
) -> Result<(), CuaDriverError> {
    if target.browser_like || is_browser_process(&target.process_name) {
        return Err(CuaDriverError::BrowserBoundaryViolation(
            "BROWSER_BOUNDARY_UNKNOWN_OR_BLOCKED",
        ));
    }
    if is_sensitive_process(&target.process_name) {
        return Err(CuaDriverError::PolicyDenied("SENSITIVE_PROCESS_BLOCKED"));
    }
    let norm_proc = crate::win32_driver::normalize_exe_name(&target.process_name);
    if !policy
        .desktop_targets
        .allowed_process_names
        .contains(&norm_proc)
    {
        return Err(CuaDriverError::PolicyDenied("DESKTOP_TARGET_NOT_PERMITTED"));
    }
    if !policy.desktop_targets.allowed_window_generations.is_empty()
        && !policy
            .desktop_targets
            .allowed_window_generations
            .contains(&target.window_generation)
    {
        return Err(CuaDriverError::PolicyDenied(
            "WINDOW_GENERATION_NOT_PERMITTED",
        ));
    }
    if target.delivery_mode != "background" && !policy.allow_foreground_escalation {
        return Err(CuaDriverError::PolicyDenied("FOREGROUND_ESCALATION_DENIED"));
    }
    match call {
        CuaTypedCall::GetWindowState {
            include_screenshot,
            window_generation,
        } => {
            if window_generation != &target.window_generation {
                return Err(CuaDriverError::PolicyDenied("WINDOW_GENERATION_MISMATCH"));
            }
            if *include_screenshot && !policy.allow_screenshot_in_inspect {
                return Err(CuaDriverError::PolicyDenied("SCREENSHOT_CONSENT_REQUIRED"));
            }
        }
        CuaTypedCall::Click {
            window_generation,
            element_ref,
        }
        | CuaTypedCall::TypeText {
            window_generation,
            element_ref,
            ..
        } => {
            if window_generation != &target.window_generation {
                return Err(CuaDriverError::PolicyDenied("WINDOW_GENERATION_MISMATCH"));
            }
            if element_ref.is_empty() || element_ref.len() > 256 {
                return Err(CuaDriverError::PolicyDenied("INVALID_ELEMENT_REF"));
            }
        }
        CuaTypedCall::Scroll {
            window_generation, ..
        }
        | CuaTypedCall::PressKey {
            window_generation, ..
        } => {
            if window_generation != &target.window_generation {
                return Err(CuaDriverError::PolicyDenied("WINDOW_GENERATION_MISMATCH"));
            }
        }
        CuaTypedCall::ListWindows => {}
    }
    Ok(())
}

/// Bounded local stdio MCP child session enclosed in a Win32 Job Object.
/// Raw stdin/stdout/MCP messages are private to this struct and never exposed.
pub struct CuaMcpSession {
    guard: ChildJobGuard,
    stdin: ChildStdin,
    stdout_rx: mpsc::Receiver<Result<String, CuaDriverError>>,
    next_id: u64,
    admitted_tools: HashSet<String>,
    deadline: Duration,
    cancel: Option<CancelToken>,
}

impl CuaMcpSession {
    pub fn spawn_pinned(
        binary: &PinnedBinary,
        extra_args: &[&str],
        deadline: Duration,
    ) -> Result<Self, CuaDriverError> {
        Self::spawn_pinned_cancellable(binary, extra_args, deadline, None)
    }

    pub fn spawn_pinned_cancellable(
        binary: &PinnedBinary,
        extra_args: &[&str],
        deadline: Duration,
        cancel: Option<CancelToken>,
    ) -> Result<Self, CuaDriverError> {
        if cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
            return Err(CuaDriverError::Cancelled("CUA_CANCELLED_PRE_SEND"));
        }
        for forbidden in ["--grant", "existing-profile", "unrestricted"] {
            if extra_args.iter().any(|a| a.contains(forbidden)) {
                return Err(CuaDriverError::PolicyDenied("FORBIDDEN_CUA_CLI_FLAG"));
            }
        }
        let verified_bin = binary
            .verify()
            .map_err(|e| CuaDriverError::BinaryInvalid(e.to_string()))?;

        let mut cmd = Command::new(&verified_bin);
        cmd.args(extra_args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sys_root);
        }

        let child = cmd
            .spawn()
            .map_err(|e| CuaDriverError::IpcFailed(e.to_string()))?;
        let mut guard =
            ChildJobGuard::bind(child).map_err(|e| CuaDriverError::IpcFailed(e.to_string()))?;

        let (stdin, stdout) = {
            let ch = guard
                .child_mut()
                .ok_or_else(|| CuaDriverError::IpcFailed("child missing".into()))?;
            let stdin = ch
                .stdin
                .take()
                .ok_or_else(|| CuaDriverError::IpcFailed("stdin missing".into()))?;
            let stdout = ch
                .stdout
                .take()
                .ok_or_else(|| CuaDriverError::IpcFailed("stdout missing".into()))?;
            (stdin, stdout)
        };

        let stdout_rx = spawn_bounded_line_reader(stdout);
        let mut session = Self {
            guard,
            stdin,
            stdout_rx,
            next_id: 1,
            admitted_tools: HashSet::new(),
            deadline,
            cancel,
        };
        session.handshake()?;
        Ok(session)
    }

    fn rpc_call(
        &mut self,
        method: &str,
        params: Value,
        has_side_effect: bool,
    ) -> Result<Value, CuaDriverError> {
        if self.cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
            self.guard.terminate();
            return Err(CuaDriverError::Cancelled("CUA_CANCELLED_PRE_SEND"));
        }
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| CuaDriverError::IpcFailed("REQUEST_ID_OVERFLOW".into()))?;
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let raw =
            serde_json::to_string(&frame).map_err(|e| CuaDriverError::IpcFailed(e.to_string()))?;
        if raw.len() > MAX_CUA_IPC_BYTES {
            return Err(CuaDriverError::MessageTooLarge);
        }
        if let Err(err) = self
            .stdin
            .write_all(raw.as_bytes())
            .and_then(|()| self.stdin.write_all(b"\n"))
            .and_then(|()| self.stdin.flush())
        {
            self.guard.terminate();
            if has_side_effect {
                return Err(CuaDriverError::EffectUnknown("CUA_WRITE_LOST_ACK"));
            }
            return Err(CuaDriverError::IpcFailed(err.to_string()));
        }

        let wait_deadline = Instant::now() + self.deadline;
        let line = loop {
            if self.cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
                self.guard.terminate();
                return Err(if has_side_effect {
                    CuaDriverError::EffectUnknown("CUA_WRITE_CANCELLED_IN_FLIGHT")
                } else {
                    CuaDriverError::Cancelled("CUA_CANCELLED_IN_FLIGHT")
                });
            }
            let now = Instant::now();
            if now >= wait_deadline {
                self.guard.terminate();
                return Err(CuaDriverError::Timeout);
            }
            let slice = (wait_deadline - now).min(Duration::from_millis(10));
            match self.stdout_rx.recv_timeout(slice) {
                Ok(Ok(line)) => break line,
                Ok(Err(err)) => {
                    self.guard.terminate();
                    if has_side_effect && !matches!(err, CuaDriverError::MessageTooLarge) {
                        return Err(CuaDriverError::EffectUnknown("CUA_WRITE_LOST_ACK"));
                    }
                    return Err(err);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.guard.terminate();
                    return Err(if has_side_effect {
                        CuaDriverError::EffectUnknown("CUA_WRITE_LOST_ACK")
                    } else {
                        CuaDriverError::IpcFailed("MCP_EOF".into())
                    });
                }
            }
        };
        let resp: Value = serde_json::from_str(&line).map_err(|_| {
            if has_side_effect {
                CuaDriverError::EffectUnknown("CUA_WRITE_LOST_ACK")
            } else {
                CuaDriverError::DriverIncompatible("INVALID_JSON")
            }
        })?;
        if resp.get("id").and_then(Value::as_u64) != Some(id) {
            return Err(if has_side_effect {
                CuaDriverError::EffectUnknown("CUA_WRITE_LOST_ACK")
            } else {
                CuaDriverError::DriverIncompatible("JSONRPC_ID_MISMATCH")
            });
        }
        if let Some(err_val) = resp.get("error") {
            return Err(CuaDriverError::IpcFailed(format!("MCP_ERROR: {err_val}")));
        }
        resp.get("result").cloned().ok_or(if has_side_effect {
            CuaDriverError::EffectUnknown("CUA_WRITE_LOST_ACK")
        } else {
            CuaDriverError::DriverIncompatible("MISSING_RESULT")
        })
    }

    fn handshake(&mut self) -> Result<(), CuaDriverError> {
        let _init = self.rpc_call(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "aiagent-device-drivers", "version": "0.1.0"}
            }),
            false,
        )?;
        let list_res = self.rpc_call("tools/list", json!({}), false)?;
        let tools = list_res
            .get("tools")
            .and_then(Value::as_array)
            .ok_or(CuaDriverError::DriverIncompatible("MISSING_TOOLS_ARRAY"))?;
        self.admitted_tools = validate_cua_tool_list(tools)?;
        Ok(())
    }

    pub fn execute_typed(
        &mut self,
        policy: &CuaPolicy,
        target: &CuaTargetWindow,
        call: &CuaTypedCall,
    ) -> Result<Value, CuaDriverError> {
        validate_cua_target_and_call(policy, target, call)?;
        let tool_name = call.tool_name();
        if !self.admitted_tools.contains(tool_name) {
            return Err(CuaDriverError::ToolNotAllowlisted(tool_name.to_owned()));
        }
        let arguments = match call {
            CuaTypedCall::ListWindows => json!({}),
            CuaTypedCall::GetWindowState {
                window_generation,
                include_screenshot,
            } => json!({
                "windowGeneration": window_generation,
                "includeScreenshot": include_screenshot,
            }),
            CuaTypedCall::Click {
                window_generation,
                element_ref,
            } => json!({
                "windowGeneration": window_generation,
                "elementRef": element_ref,
                "deliveryMode": target.delivery_mode,
            }),
            CuaTypedCall::TypeText {
                window_generation,
                element_ref,
                text,
            } => json!({
                "windowGeneration": window_generation,
                "elementRef": element_ref,
                "text": text,
                "deliveryMode": target.delivery_mode,
            }),
            CuaTypedCall::Scroll {
                window_generation,
                delta_y,
            } => json!({
                "windowGeneration": window_generation,
                "deltaY": delta_y,
                "deliveryMode": target.delivery_mode,
            }),
            CuaTypedCall::PressKey {
                window_generation,
                key,
            } => json!({
                "windowGeneration": window_generation,
                "key": key,
                "deliveryMode": target.delivery_mode,
            }),
        };
        self.rpc_call(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
            !call.is_read_only(),
        )
    }

    pub fn terminate(&mut self) {
        self.guard.terminate();
    }
}

impl Drop for CuaMcpSession {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn spawn_bounded_line_reader(
    stdout: ChildStdout,
) -> mpsc::Receiver<Result<String, CuaDriverError>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut limited = (&mut reader).take((MAX_CUA_IPC_BYTES + 2) as u64);
            let mut line = String::new();
            match limited.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(Err(CuaDriverError::IpcFailed("MCP_EOF".into())));
                    break;
                }
                Ok(_) => {
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                    if trimmed.len() > MAX_CUA_IPC_BYTES {
                        let _ = tx.send(Err(CuaDriverError::MessageTooLarge));
                        break;
                    }
                    if tx.send(Ok(trimmed.to_owned())).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(CuaDriverError::IpcFailed(e.to_string())));
                    break;
                }
            }
        }
    });
    rx
}

/// Helper used by tests to assert that bounded IPC deadline checks work consistently.
pub fn within_deadline(start: Instant, deadline: Duration) -> bool {
    start.elapsed() <= deadline
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_adb::sha256_file_bounded;
    use tempfile::tempdir;

    #[test]
    fn rejects_unallowlisted_cua_tools_and_browser_targets() {
        let bad_tools = vec![json!({"name": "get_desktop_state", "inputSchema": {}})];
        assert!(matches!(
            validate_cua_tool_list(&bad_tools),
            Err(CuaDriverError::DriverIncompatible(_))
        ));

        let good_tools = vec![
            json!({"name": "get_window_state", "inputSchema": {"type": "object"}}),
            json!({"name": "click", "inputSchema": {"type": "object"}}),
        ];
        let set = validate_cua_tool_list(&good_tools).unwrap();
        assert!(set.contains("click"));

        let mut policy = CuaPolicy::default();
        policy.desktop_targets.allow_process("notepad.exe").unwrap();
        policy
            .desktop_targets
            .allow_window_generation("win32:10:1:2")
            .unwrap();

        let browser_target = CuaTargetWindow {
            app_id: "browser".into(),
            process_name: "chrome.exe".into(),
            window_generation: "win32:10:1:2".into(),
            browser_like: false,
            delivery_mode: "background".into(),
        };
        assert!(matches!(
            validate_cua_target_and_call(
                &policy,
                &browser_target,
                &CuaTypedCall::Click {
                    window_generation: "win32:10:1:2".into(),
                    element_ref: "btn-1".into(),
                }
            ),
            Err(CuaDriverError::BrowserBoundaryViolation(_))
        ));

        let desktop_target = CuaTargetWindow {
            app_id: "notepad".into(),
            process_name: "notepad.exe".into(),
            window_generation: "win32:10:1:2".into(),
            browser_like: false,
            delivery_mode: "background".into(),
        };
        assert!(matches!(
            validate_cua_target_and_call(
                &policy,
                &desktop_target,
                &CuaTypedCall::GetWindowState {
                    window_generation: "win32:10:1:2".into(),
                    include_screenshot: true,
                }
            ),
            Err(CuaDriverError::PolicyDenied("SCREENSHOT_CONSENT_REQUIRED"))
        ));
        assert!(validate_cua_target_and_call(
            &policy,
            &desktop_target,
            &CuaTypedCall::GetWindowState {
                window_generation: "win32:10:1:2".into(),
                include_screenshot: false,
            }
        )
        .is_ok());

        let mut fg_target = desktop_target;
        fg_target.delivery_mode = "foreground".into();
        assert!(matches!(
            validate_cua_target_and_call(
                &policy,
                &fg_target,
                &CuaTypedCall::Click {
                    window_generation: "win32:10:1:2".into(),
                    element_ref: "btn-1".into(),
                }
            ),
            Err(CuaDriverError::PolicyDenied("FOREGROUND_ESCALATION_DENIED"))
        ));
    }

    #[test]
    fn rejects_forbidden_cli_flags_and_unverified_binary() {
        let exe = std::env::current_exe().unwrap();
        let dir = tempdir().unwrap();
        let copy_bin = dir.path().join(if cfg!(windows) {
            "cua-mock.exe"
        } else {
            "cua-mock"
        });
        std::fs::copy(&exe, &copy_bin).unwrap();
        let digest = sha256_file_bounded(&copy_bin, 256 * 1024 * 1024).unwrap();
        let pin = PinnedBinary {
            path: copy_bin,
            expected_sha256: digest,
        };

        assert!(matches!(
            CuaMcpSession::spawn_pinned(
                &pin,
                &["--grant", "existing-profile"],
                Duration::from_secs(1)
            ),
            Err(CuaDriverError::PolicyDenied("FORBIDDEN_CUA_CLI_FLAG"))
        ));

        let bad_pin = PinnedBinary {
            path: pin.path,
            expected_sha256: "a".repeat(64),
        };
        assert!(matches!(
            CuaMcpSession::spawn_pinned(&bad_pin, &[], Duration::from_secs(1)),
            Err(CuaDriverError::BinaryInvalid(_))
        ));
    }
}
