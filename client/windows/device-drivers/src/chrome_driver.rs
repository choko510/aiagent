//! Chrome Native Messaging local adapter.
//!
//! Restricted to explicitly allowlisted extension IDs and origin/tab/profile/generation
//! tuples, typed read/click/type operations only, 4-byte LE Native Messaging framing
//! (`<= 64 KiB`), and strict rejection of cookies, saved passwords, arbitrary JS,
//! raw CDP commands, or raw proxies.

use crate::job_object::ChildJobGuard;
use crate::project_adb::PinnedBinary;
use aiagent_device_exec::CancelToken;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const MAX_NATIVE_MESSAGE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChromeDriverError {
    ExtensionNotAllowlisted,
    OriginOrTabNotPermitted,
    UserCancelled,
    ForbiddenCapability(&'static str),
    MessageTooLarge,
    InvalidFrame,
    Cancelled(&'static str),
    EffectUnknown(&'static str),
    HostError(String),
}

impl ChromeDriverError {
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Cancelled(_) | Self::EffectUnknown(_))
    }
}

impl std::fmt::Display for ChromeDriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExtensionNotAllowlisted => write!(f, "CHROME_EXTENSION_NOT_ALLOWLISTED"),
            Self::OriginOrTabNotPermitted => write!(f, "CHROME_ORIGIN_OR_TAB_NOT_PERMITTED"),
            Self::UserCancelled => write!(f, "CHROME_USER_CANCELLED_NO_AUTO_RECONNECT"),
            Self::ForbiddenCapability(c) => write!(f, "CHROME_FORBIDDEN_CAPABILITY: {c}"),
            Self::MessageTooLarge => write!(f, "CHROME_NATIVE_MSG_TOO_LARGE"),
            Self::InvalidFrame => write!(f, "CHROME_NATIVE_MSG_INVALID_FRAME"),
            Self::Cancelled(c) | Self::EffectUnknown(c) => write!(f, "{c}"),
            Self::HostError(m) => write!(f, "CHROME_HOST_ERROR: {m}"),
        }
    }
}

impl std::error::Error for ChromeDriverError {}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChromeTabBinding {
    pub extension_id: String,
    pub origin: String,
    pub profile_id: String,
    pub tab_id: String,
    pub document_generation: String,
}

#[derive(Clone, Debug, Default)]
pub struct ChromeNativePolicy {
    pub allowed_extension_ids: HashSet<String>,
    pub allowed_origins: HashSet<String>,
    pub allowed_tabs: HashSet<ChromeTabBinding>,
    pub user_cancelled: bool,
}

impl ChromeNativePolicy {
    pub fn allow_extension_id(&mut self, ext_id: &str) -> Result<(), ChromeDriverError> {
        if !valid_chrome_extension_id(ext_id) {
            return Err(ChromeDriverError::ExtensionNotAllowlisted);
        }
        self.allowed_extension_ids.insert(ext_id.to_owned());
        Ok(())
    }

    pub fn allow_origin(&mut self, origin: &str) -> Result<(), ChromeDriverError> {
        if !valid_http_origin(origin) {
            return Err(ChromeDriverError::OriginOrTabNotPermitted);
        }
        self.allowed_origins.insert(origin.to_owned());
        Ok(())
    }

    pub fn allow_tab(&mut self, binding: ChromeTabBinding) -> Result<(), ChromeDriverError> {
        if !valid_chrome_extension_id(&binding.extension_id)
            || !self.allowed_extension_ids.contains(&binding.extension_id)
        {
            return Err(ChromeDriverError::ExtensionNotAllowlisted);
        }
        if !valid_http_origin(&binding.origin)
            || !self.allowed_origins.contains(&binding.origin)
            || binding.profile_id.is_empty()
            || binding.tab_id.is_empty()
            || binding.document_generation.is_empty()
        {
            return Err(ChromeDriverError::OriginOrTabNotPermitted);
        }
        self.allowed_tabs.insert(binding);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ChromeTypedOp {
    Read { selector: String },
    Click { selector: String },
    Type { selector: String, text: String },
}

pub fn valid_chrome_extension_id(ext_id: &str) -> bool {
    ext_id.len() == 32 && ext_id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

pub fn valid_http_origin(origin: &str) -> bool {
    if origin.is_empty() || origin.len() > 256 || origin.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    matches!(url.scheme(), "https" | "http")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.origin().ascii_serialization() == origin
}

const FORBIDDEN_MARKERS: &[&str] = &[
    "document.cookie",
    "chrome.cookies",
    "storagestate",
    "localstorage",
    "sessionstorage",
    "password",
    "savedpassword",
    "runtime.evaluate",
    "page.addscripttoevaluate",
    "debugger.",
    "network.getcookies",
    "executescript",
    "javascript:",
    "eval(",
    "function(",
    "raw_cdp",
    "cdp_proxy",
];

fn contains_forbidden_marker(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_MARKERS
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
}

fn validate_value_safe(val: &Value) -> Result<(), ChromeDriverError> {
    match val {
        Value::String(s) => {
            if contains_forbidden_marker(s).is_some() {
                return Err(ChromeDriverError::ForbiddenCapability(
                    "COOKIES_PASSWORDS_JS_OR_CDP_FORBIDDEN",
                ));
            }
        }
        Value::Array(arr) => {
            for v in arr {
                validate_value_safe(v)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if contains_forbidden_marker(k).is_some() {
                    return Err(ChromeDriverError::ForbiddenCapability(
                        "FORBIDDEN_FIELD_IN_CHROME_PAYLOAD",
                    ));
                }
                validate_value_safe(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn build_native_request(
    policy: &ChromeNativePolicy,
    binding: &ChromeTabBinding,
    op: &ChromeTypedOp,
) -> Result<Value, ChromeDriverError> {
    if policy.user_cancelled {
        return Err(ChromeDriverError::UserCancelled);
    }
    if !policy.allowed_extension_ids.contains(&binding.extension_id) {
        return Err(ChromeDriverError::ExtensionNotAllowlisted);
    }
    if !policy.allowed_origins.contains(&binding.origin) || !policy.allowed_tabs.contains(binding) {
        return Err(ChromeDriverError::OriginOrTabNotPermitted);
    }
    let payload = match op {
        ChromeTypedOp::Read { selector } => json!({
            "version": "1.0",
            "op": "read",
            "extensionId": binding.extension_id,
            "origin": binding.origin,
            "profileId": binding.profile_id,
            "tabId": binding.tab_id,
            "documentGeneration": binding.document_generation,
            "selector": selector,
        }),
        ChromeTypedOp::Click { selector } => json!({
            "version": "1.0",
            "op": "click",
            "extensionId": binding.extension_id,
            "origin": binding.origin,
            "profileId": binding.profile_id,
            "tabId": binding.tab_id,
            "documentGeneration": binding.document_generation,
            "selector": selector,
        }),
        ChromeTypedOp::Type { selector, text } => json!({
            "version": "1.0",
            "op": "type",
            "extensionId": binding.extension_id,
            "origin": binding.origin,
            "profileId": binding.profile_id,
            "tabId": binding.tab_id,
            "documentGeneration": binding.document_generation,
            "selector": selector,
            "text": text,
        }),
    };
    validate_value_safe(&payload)?;
    Ok(payload)
}

pub fn encode_native_message(payload: &Value) -> Result<Vec<u8>, ChromeDriverError> {
    let body = serde_json::to_vec(payload).map_err(|_| ChromeDriverError::InvalidFrame)?;
    if body.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ChromeDriverError::MessageTooLarge);
    }
    let len = u32::try_from(body.len()).map_err(|_| ChromeDriverError::MessageTooLarge)?;
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&len.to_le_bytes());
    framed.extend_from_slice(&body);
    Ok(framed)
}

pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Value, ChromeDriverError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| ChromeDriverError::InvalidFrame)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ChromeDriverError::MessageTooLarge);
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|_| ChromeDriverError::InvalidFrame)?;
    let val: Value = serde_json::from_slice(&body).map_err(|_| ChromeDriverError::InvalidFrame)?;
    // Scrub any cookies/passwords/CDP attempts even in extension responses.
    validate_value_safe(&val)?;
    Ok(val)
}

pub struct ChromeNativeHost {
    pin: PinnedBinary,
}

impl ChromeNativeHost {
    pub fn new(pin: PinnedBinary) -> Self {
        Self { pin }
    }

    pub fn invoke_typed(
        &self,
        policy: &ChromeNativePolicy,
        binding: &ChromeTabBinding,
        op: &ChromeTypedOp,
        timeout: Duration,
    ) -> Result<Value, ChromeDriverError> {
        self.invoke_typed_cancellable(policy, binding, op, timeout, None)
    }

    pub fn invoke_typed_cancellable(
        &self,
        policy: &ChromeNativePolicy,
        binding: &ChromeTabBinding,
        op: &ChromeTypedOp,
        timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<Value, ChromeDriverError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ChromeDriverError::Cancelled("CHROME_CANCELLED_PRE_SEND"));
        }
        let is_write = !matches!(op, ChromeTypedOp::Read { .. });
        let req = build_native_request(policy, binding, op)?;
        let framed = encode_native_message(&req)?;
        let bin = self
            .pin
            .verify()
            .map_err(|e| ChromeDriverError::HostError(e.to_string()))?;

        let mut cmd = Command::new(bin);
        cmd.arg(format!("chrome-extension://{}/", binding.extension_id))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sys_root);
        }
        let child = cmd
            .spawn()
            .map_err(|e| ChromeDriverError::HostError(e.to_string()))?;
        let mut guard =
            ChildJobGuard::bind(child).map_err(|e| ChromeDriverError::HostError(e.to_string()))?;

        let (mut stdin, mut stdout) = {
            let ch = guard
                .child_mut()
                .ok_or_else(|| ChromeDriverError::HostError("child missing".into()))?;
            (
                ch.stdin
                    .take()
                    .ok_or_else(|| ChromeDriverError::HostError("stdin missing".into()))?,
                ch.stdout
                    .take()
                    .ok_or_else(|| ChromeDriverError::HostError("stdout missing".into()))?,
            )
        };
        stdin
            .write_all(&framed)
            .and_then(|()| stdin.flush())
            .map_err(|e| {
                if is_write {
                    ChromeDriverError::EffectUnknown("CHROME_WRITE_LOST_ACK")
                } else {
                    ChromeDriverError::HostError(e.to_string())
                }
            })?;
        drop(stdin);

        // RSK-06: Drain bounded stdout concurrently with wait_bounded(timeout) so a host
        // writing more than the OS pipe buffer (up to MAX_NATIVE_MESSAGE_BYTES) cannot
        // deadlock waiting on the parent to read before exiting.
        let reader = std::thread::spawn(move || read_native_message(&mut stdout));
        let wait_res = guard
            .wait_bounded_cancellable(timeout, cancel)
            .map_err(|e| match e.code {
                "CHILD_CANCELLED" => {
                    if is_write {
                        ChromeDriverError::EffectUnknown("CHROME_WRITE_CANCELLED_IN_FLIGHT")
                    } else {
                        ChromeDriverError::Cancelled("CHROME_CANCELLED_IN_FLIGHT")
                    }
                }
                "CHILD_TIMEOUT" => {
                    if is_write {
                        ChromeDriverError::EffectUnknown("CHROME_WRITE_TIMEOUT_IN_FLIGHT")
                    } else {
                        ChromeDriverError::HostError(e.to_string())
                    }
                }
                _ => ChromeDriverError::HostError(e.to_string()),
            });
        let read_res = reader.join().map_err(|_| {
            if is_write {
                ChromeDriverError::EffectUnknown("CHROME_WRITE_LOST_ACK")
            } else {
                ChromeDriverError::HostError("stdout reader thread panicked".into())
            }
        })?;
        wait_res?;
        match read_res {
            Ok(val) => Ok(val),
            Err(_) if is_write => Err(ChromeDriverError::EffectUnknown("CHROME_WRITE_LOST_ACK")),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_policy_and_binding() -> (ChromeNativePolicy, ChromeTabBinding) {
        let ext = "abcdefghijklmnopabcdefghijklmnop".to_string();
        let binding = ChromeTabBinding {
            extension_id: ext.clone(),
            origin: "https://app.example.com".into(),
            profile_id: "profile-1".into(),
            tab_id: "tab-42".into(),
            document_generation: "doc-gen-7".into(),
        };
        let mut policy = ChromeNativePolicy::default();
        policy.allow_extension_id(&ext).unwrap();
        policy.allow_origin("https://app.example.com").unwrap();
        policy.allow_tab(binding.clone()).unwrap();
        (policy, binding)
    }

    #[test]
    fn enforces_extension_origin_tab_and_forbids_cookies_passwords_js_cdp() {
        let (mut policy, binding) = sample_policy_and_binding();
        assert!(build_native_request(
            &policy,
            &binding,
            &ChromeTypedOp::Read {
                selector: "#status".into(),
            }
        )
        .is_ok());

        let mut other_ext = binding.clone();
        other_ext.extension_id = "pppppppppppppppppppppppppppppppp".into();
        assert_eq!(
            build_native_request(
                &policy,
                &other_ext,
                &ChromeTypedOp::Click {
                    selector: "#btn".into(),
                }
            ),
            Err(ChromeDriverError::ExtensionNotAllowlisted)
        );

        let mut other_origin = binding.clone();
        other_origin.origin = "https://evil.example.com".into();
        assert_eq!(
            build_native_request(
                &policy,
                &other_origin,
                &ChromeTypedOp::Click {
                    selector: "#btn".into(),
                }
            ),
            Err(ChromeDriverError::OriginOrTabNotPermitted)
        );

        for forbidden_payload in [
            ChromeTypedOp::Type {
                selector: "#in".into(),
                text: "document.cookie".into(),
            },
            ChromeTypedOp::Read {
                selector: "Runtime.evaluate('1+1')".into(),
            },
            ChromeTypedOp::Click {
                selector: "javascript:alert(1)".into(),
            },
            ChromeTypedOp::Read {
                selector: "savedPassword".into(),
            },
        ] {
            assert!(matches!(
                build_native_request(&policy, &binding, &forbidden_payload),
                Err(ChromeDriverError::ForbiddenCapability(_))
            ));
        }

        policy.user_cancelled = true;
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::Read {
                    selector: "#status".into(),
                }
            ),
            Err(ChromeDriverError::UserCancelled)
        );
    }

    #[test]
    fn native_messaging_framing_roundtrip_and_limit() {
        let (policy, binding) = sample_policy_and_binding();
        let req = build_native_request(
            &policy,
            &binding,
            &ChromeTypedOp::Click {
                selector: "#submit".into(),
            },
        )
        .unwrap();
        let framed = encode_native_message(&req).unwrap();
        let mut cursor = Cursor::new(framed);
        let decoded = read_native_message(&mut cursor).unwrap();
        assert_eq!(decoded, req);

        // Oversized header must be rejected.
        let bad_len = ((MAX_NATIVE_MESSAGE_BYTES as u32) + 1).to_le_bytes();
        let mut bad_cursor = Cursor::new(bad_len);
        assert_eq!(
            read_native_message(&mut bad_cursor),
            Err(ChromeDriverError::MessageTooLarge)
        );
    }

    #[cfg(unix)]
    #[test]
    fn invoke_typed_reads_large_response_concurrently_without_pipe_deadlock() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("aiagent-chrome-rsk06-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("fake_native_host.sh");
        // Emit a ~60 KiB valid native-messaging framed JSON response (exceeds typical pipe chunks
        // and exercises concurrent stdout draining before child exit).
        let script = r#"#!/bin/sh
cat >/dev/null
python3 - << 'PYEOF'
import json, struct, sys
body = json.dumps({"ok": True, "payload": "x" * 58000}).encode("utf-8")
sys.stdout.buffer.write(struct.pack("<I", len(body)) + body)
sys.stdout.buffer.flush()
PYEOF
"#;
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let digest = hex_digest_bytes(&Sha256::digest(std::fs::read(&script_path).unwrap()));
        let pin = PinnedBinary {
            path: script_path.clone(),
            expected_sha256: digest,
        };
        let host = ChromeNativeHost::new(pin);
        let (policy, binding) = sample_policy_and_binding();
        let resp = host
            .invoke_typed(
                &policy,
                &binding,
                &ChromeTypedOp::Read {
                    selector: "#large".into(),
                },
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(resp["ok"], Value::Bool(true));
        assert_eq!(resp["payload"].as_str().unwrap().len(), 58000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn hex_digest_bytes(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}
