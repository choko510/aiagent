//! Multi-browser, multi-profile Chrome / Edge / Brave Native Messaging bridge host.
//!
//! Supports running **multiple Chromium-based browsers and multiple profiles concurrently**
//! (e.g., Google Chrome Work + Chrome Personal + Microsoft Edge + Brave) without IPC pipe
//! collisions:
//!
//! - Each browser-spawned `aiagent-chrome-host` instance owns its own per-instance IPC
//!   endpoint (owner-SID DACL Named Pipe on Windows; `0o600` Unix Domain Socket on Unix)
//!   and publishes an atomic JSON lease file in `%LOCALAPPDATA%\aiagent\chrome-bridges\`.
//! - When `ChromeNativeHost::invoke_typed_cancellable` launches `aiagent-chrome-host` with
//!   a typed `ChromeTypedOp` frame on stdin, the invoker scans live leases (pruning dead
//!   PIDs), routes strictly by `(extensionId, profileId)` (preferring a matching
//!   `(tabId, origin)`), forwards the request over the matched instance's IPC endpoint,
//!   and returns the scrubbed 4-byte LE framed JSON response on stdout.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aiagent_device_drivers::chrome_driver::{
    encode_native_message, read_native_message, valid_chrome_extension_id, valid_http_origin,
    validate_value_safe, ChromeBridgeSession, ChromeBridgeTab, ChromeBrowserKind,
    ChromeDriverError, NATIVE_MESSAGING_HOST_NAME,
};
use serde_json::{json, Value};

#[cfg(windows)]
use aiagent_device_drivers::chrome_driver::MAX_NATIVE_MESSAGE_BYTES;

const DEFAULT_BRIDGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(9);
const LEASE_EXT: &str = "json";

#[derive(Debug)]
pub enum ChromeBridgeError {
    Io(io::Error),
    Protocol(ChromeDriverError),
    SessionNotFound {
        extension_id: String,
        profile_id: String,
        available: Vec<ChromeBridgeSession>,
    },
    Timeout,
    InvalidConfig(String),
}

impl std::fmt::Display for ChromeBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "CHROME_BRIDGE_IO_ERROR: {e}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::SessionNotFound {
                extension_id,
                profile_id,
                available,
            } => write!(
                f,
                "CHROME_BRIDGE_SESSION_NOT_FOUND: no live browser session for extensionId={extension_id} profileId={profile_id} (connected={})",
                available.len()
            ),
            Self::Timeout => write!(f, "CHROME_BRIDGE_REQUEST_TIMEOUT"),
            Self::InvalidConfig(m) => write!(f, "CHROME_BRIDGE_INVALID_CONFIG: {m}"),
        }
    }
}

impl std::error::Error for ChromeBridgeError {}

impl From<io::Error> for ChromeBridgeError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ChromeDriverError> for ChromeBridgeError {
    fn from(value: ChromeDriverError) -> Self {
        Self::Protocol(value)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn generate_random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if getrandom::getrandom(&mut buf).is_err() {
        let ts = now_ms().to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ts[i % ts.len()] ^ (i as u8);
        }
    }
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Resolves the per-user bridge lease directory.
///
/// Honors `AIAGENT_CHROME_BRIDGE_DIR` when explicitly set (for tests or custom installs).
/// Otherwise on Windows resolves `%LOCALAPPDATA%\aiagent\chrome-bridges` via Win32
/// `SHGetKnownFolderPath(FOLDERID_LocalAppData)` so it remains deterministic even when
/// spawned with `Command::env_clear()`.
pub fn default_chrome_bridge_dir() -> Result<PathBuf, ChromeBridgeError> {
    if let Some(override_dir) = std::env::var_os("AIAGENT_CHROME_BRIDGE_DIR") {
        let path = PathBuf::from(override_dir);
        if !path.as_os_str().is_empty() {
            return Ok(path);
        }
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = windows_local_app_data_dir() {
            return Ok(local_app_data.join("aiagent").join("chrome-bridges"));
        }
        if let Some(env_lad) = std::env::var_os("LOCALAPPDATA") {
            return Ok(PathBuf::from(env_lad)
                .join("aiagent")
                .join("chrome-bridges"));
        }
        Err(ChromeBridgeError::InvalidConfig(
            "unable to resolve Windows LOCALAPPDATA directory".into(),
        ))
    }

    #[cfg(unix)]
    {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            return Ok(PathBuf::from(xdg).join("aiagent-chrome-bridges"));
        }
        // SAFETY: geteuid is always safe and side-effect-free.
        let uid = unsafe { libc::geteuid() };
        Ok(std::env::temp_dir().join(format!("aiagent-chrome-bridges-{uid}")))
    }
}

/// Builds a standard Chromium (Chrome / Edge / Brave) Native Messaging Host manifest JSON.
pub fn build_native_messaging_manifest(
    host_executable_path: &Path,
    allowed_extension_ids: &[String],
) -> Result<Value, ChromeBridgeError> {
    if allowed_extension_ids.is_empty() {
        return Err(ChromeBridgeError::InvalidConfig(
            "at least one allowed Chrome/Edge extension ID is required".into(),
        ));
    }
    let mut allowed_origins = Vec::with_capacity(allowed_extension_ids.len());
    for ext_id in allowed_extension_ids {
        let trimmed = ext_id.trim().to_ascii_lowercase();
        if !valid_chrome_extension_id(&trimmed) {
            return Err(ChromeBridgeError::InvalidConfig(format!(
                "invalid Chrome extension ID '{ext_id}' (must be 32 chars in a..p)"
            )));
        }
        allowed_origins.push(format!("chrome-extension://{trimmed}/"));
    }
    Ok(json!({
        "name": NATIVE_MESSAGING_HOST_NAME,
        "description": "AI Agent scoped local browser bridge host (Chrome / Edge / Brave)",
        "path": host_executable_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": allowed_origins,
    }))
}

/// Extracts the 32-char extension ID from a Chrome/Edge CLI origin argument
/// (`chrome-extension://<32-char-id>/`).
pub fn parse_extension_id_from_arg(arg: &str) -> Option<String> {
    let stripped = arg.strip_prefix("chrome-extension://")?;
    let id = stripped.trim_end_matches('/');
    if valid_chrome_extension_id(id) {
        Some(id.to_owned())
    } else {
        None
    }
}

/// Lists all live browser sessions currently registered in `bridge_dir`, pruning stale
/// lease files whose owning process PID is no longer alive.
pub fn list_live_chrome_sessions(
    bridge_dir: &Path,
) -> Result<Vec<ChromeBridgeSession>, ChromeBridgeError> {
    if !bridge_dir.exists() {
        return Ok(Vec::new());
    }
    let mut sessions = Vec::new();
    for entry in fs::read_dir(bridge_dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(LEASE_EXT) {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(session) = serde_json::from_slice::<ChromeBridgeSession>(&raw) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        if !is_process_alive(session.pid) {
            let _ = fs::remove_file(&path);
            #[cfg(unix)]
            {
                let sock = PathBuf::from(&session.endpoint);
                if sock.starts_with(bridge_dir) {
                    let _ = fs::remove_file(sock);
                }
            }
            continue;
        }
        sessions.push(session);
    }
    sessions.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.instance_id.cmp(&b.instance_id))
    });
    Ok(sessions)
}

/// Selects the exact browser/profile host session matching a typed browser request.
///
/// Enforces strict `(extensionId, profileId)` isolation across concurrent browsers
/// (Chrome, Edge, Brave) and multiple profiles. If multiple instances share the same
/// `(extensionId, profileId)`, prefers an instance that currently advertises the target
/// `(tabId, origin)` and has the most recent heartbeat.
pub fn select_session_for_request<'a>(
    sessions: &'a [ChromeBridgeSession],
    extension_id: &str,
    profile_id: &str,
    tab_id: Option<&str>,
    origin: Option<&str>,
) -> Option<&'a ChromeBridgeSession> {
    let mut candidates: Vec<&ChromeBridgeSession> = sessions
        .iter()
        .filter(|s| s.extension_id == extension_id && s.profile_id == profile_id)
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(|a, b| {
        let a_tab_match = tab_id.is_some_and(|tid| {
            a.allowed_tabs
                .iter()
                .any(|t| t.tab_id == tid && origin.is_none_or(|o| t.origin == o))
        });
        let b_tab_match = tab_id.is_some_and(|tid| {
            b.allowed_tabs
                .iter()
                .any(|t| t.tab_id == tid && origin.is_none_or(|o| t.origin == o))
        });
        b_tab_match
            .cmp(&a_tab_match)
            .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
    });
    candidates.into_iter().next()
}

/// Invoker-mode entry point: routes a single typed `ChromeTypedOp` JSON request to the
/// matching live browser/profile host instance in `bridge_dir` and returns the scrubbed
/// JSON response.
pub fn invoke_via_bridge(
    bridge_dir: &Path,
    request: &Value,
    timeout: Duration,
) -> Result<Value, ChromeBridgeError> {
    validate_value_safe(request)?;
    let extension_id = request
        .get("extensionId")
        .and_then(Value::as_str)
        .ok_or(ChromeDriverError::ExtensionNotAllowlisted)?;
    let profile_id = request
        .get("profileId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ChromeDriverError::OriginOrTabNotPermitted)?;
    let tab_id = request.get("tabId").and_then(Value::as_str);
    let origin = request.get("origin").and_then(Value::as_str);

    let sessions = list_live_chrome_sessions(bridge_dir)?;
    let Some(target) =
        select_session_for_request(&sessions, extension_id, profile_id, tab_id, origin)
    else {
        return Err(ChromeBridgeError::SessionNotFound {
            extension_id: extension_id.to_owned(),
            profile_id: profile_id.to_owned(),
            available: sessions,
        });
    };

    let response = send_bridge_rpc(&target.endpoint, request, timeout)?;
    validate_value_safe(&response)?;
    Ok(response)
}

fn write_lease_atomic(
    bridge_dir: &Path,
    session: &ChromeBridgeSession,
) -> Result<PathBuf, ChromeBridgeError> {
    fs::create_dir_all(bridge_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(bridge_dir, fs::Permissions::from_mode(0o700));
    }
    let lease_path = bridge_dir.join(format!("{}.{LEASE_EXT}", session.instance_id));
    let tmp_path = bridge_dir.join(format!("{}.tmp", session.instance_id));
    let body = serde_json::to_vec_pretty(session)
        .map_err(|e| ChromeBridgeError::InvalidConfig(e.to_string()))?;
    fs::write(&tmp_path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, &lease_path)?;
    Ok(lease_path)
}

struct LeaseCleanupGuard {
    lease_path: PathBuf,
    #[cfg(unix)]
    socket_path: PathBuf,
}

impl Drop for LeaseCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lease_path);
        #[cfg(unix)]
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

struct SharedHostState {
    session: Mutex<ChromeBridgeSession>,
    bridge_dir: PathBuf,
    pending: Mutex<HashMap<String, mpsc::SyncSender<Value>>>,
    next_req_id: AtomicU64,
    shutdown: AtomicBool,
    stdout_writer: Mutex<Box<dyn Write + Send>>,
}

impl SharedHostState {
    fn write_to_extension(&self, msg: &Value) -> Result<(), ChromeBridgeError> {
        let framed = encode_native_message(msg)?;
        let mut writer = self
            .stdout_writer
            .lock()
            .map_err(|_| io::Error::other("stdout writer lock poisoned"))?;
        writer.write_all(&framed)?;
        writer.flush()?;
        Ok(())
    }

    fn persist_lease(&self) -> Result<(), ChromeBridgeError> {
        let snap = self
            .session
            .lock()
            .map_err(|_| io::Error::other("session lock poisoned"))?
            .clone();
        let _ = write_lease_atomic(&self.bridge_dir, &snap)?;
        Ok(())
    }

    fn dispatch_to_extension(&self, mut req: Value, timeout: Duration) -> Value {
        if let Err(err) = validate_value_safe(&req) {
            return json!({
                "ok": false,
                "errorCode": err.to_string(),
                "error": "request rejected by safety filter",
            });
        }

        let (expected_ext, expected_prof, browser_str) = match self.session.lock() {
            Ok(s) => (
                s.extension_id.clone(),
                s.profile_id.clone(),
                s.browser.as_str().to_owned(),
            ),
            Err(_) => {
                return json!({
                    "ok": false,
                    "errorCode": "CHROME_HOST_STATE_LOCKED",
                    "error": "host session lock poisoned",
                });
            }
        };

        let req_ext = req.get("extensionId").and_then(Value::as_str).unwrap_or("");
        let req_prof = req.get("profileId").and_then(Value::as_str).unwrap_or("");
        if req_ext != expected_ext || req_prof != expected_prof {
            return json!({
                "ok": false,
                "errorCode": "CHROME_SESSION_SCOPE_MISMATCH",
                "error": format!(
                    "request target ({req_ext}/{req_prof}) does not match host ({expected_ext}/{expected_prof})"
                ),
            });
        }

        let req_seq = self.next_req_id.fetch_add(1, Ordering::Relaxed) + 1;
        let request_id = format!("req-{}-{req_seq}", std::process::id());
        if let Some(obj) = req.as_object_mut() {
            obj.insert("kind".into(), Value::String("op_request".into()));
            obj.insert("requestId".into(), Value::String(request_id.clone()));
        }

        let (tx, rx) = mpsc::sync_channel::<Value>(1);
        if let Ok(mut map) = self.pending.lock() {
            map.insert(request_id.clone(), tx);
        }

        if let Err(err) = self.write_to_extension(&req) {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&request_id);
            }
            return json!({
                "ok": false,
                "errorCode": "CHROME_EXTENSION_WRITE_FAILED",
                "error": err.to_string(),
            });
        }

        match rx.recv_timeout(timeout) {
            Ok(mut resp) => {
                if let Err(err) = validate_value_safe(&resp) {
                    return json!({
                        "ok": false,
                        "errorCode": err.to_string(),
                        "error": "extension response rejected by safety filter",
                    });
                }
                if let Some(obj) = resp.as_object_mut() {
                    obj.entry("browser".to_owned())
                        .or_insert_with(|| Value::String(browser_str));
                }
                resp
            }
            Err(_) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&request_id);
                }
                json!({
                    "ok": false,
                    "errorCode": "CHROME_BRIDGE_EXTENSION_TIMEOUT",
                    "error": "browser extension did not respond before timeout",
                })
            }
        }
    }

    fn cancel_all_pending(&self, reason: &str) {
        if let Ok(mut map) = self.pending.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.try_send(json!({
                    "ok": false,
                    "errorCode": reason,
                    "error": "operation cancelled by user or host shutdown",
                }));
            }
        }
    }
}

fn parse_tabs_list(val: Option<&Value>) -> Vec<ChromeBridgeTab> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut tabs = Vec::new();
    for item in arr.iter().take(64) {
        let Ok(tab) = serde_json::from_value::<ChromeBridgeTab>(item.clone()) else {
            continue;
        };
        if !tab.tab_id.is_empty()
            && !tab.document_generation.is_empty()
            && valid_http_origin(&tab.origin)
        {
            tabs.push(tab);
        }
    }
    tabs
}

fn handle_extension_message(state: &SharedHostState, msg: Value) {
    let kind = msg.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "extension_hello" => {
            if let Ok(mut s) = state.session.lock() {
                if let Some(ext) = msg.get("extensionId").and_then(Value::as_str) {
                    if valid_chrome_extension_id(ext) {
                        s.extension_id = ext.to_owned();
                    }
                }
                if let Some(prof) = msg.get("profileId").and_then(Value::as_str) {
                    if !prof.is_empty() && prof.len() <= 128 {
                        s.profile_id = prof.to_owned();
                    }
                }
                if let Some(label) = msg.get("profileLabel").and_then(Value::as_str) {
                    s.profile_label = label.chars().take(64).collect();
                }
                if let Some(browser_str) = msg.get("browser").and_then(Value::as_str) {
                    let parsed = match browser_str.to_ascii_lowercase().as_str() {
                        "chrome" => ChromeBrowserKind::Chrome,
                        "edge" | "msedge" => ChromeBrowserKind::Edge,
                        "brave" => ChromeBrowserKind::Brave,
                        "chromium" | "vivaldi" | "opera" => ChromeBrowserKind::Chromium,
                        _ => s.browser,
                    };
                    s.browser = parsed;
                }
                if msg.get("allowedTabs").is_some() {
                    s.allowed_tabs = parse_tabs_list(msg.get("allowedTabs"));
                }
                s.updated_at_ms = now_ms();
                let reply = json!({
                    "kind": "host_hello",
                    "ok": true,
                    "hostVersion": "1.0",
                    "instanceId": s.instance_id,
                    "browser": s.browser.as_str(),
                    "profileId": s.profile_id,
                });
                drop(s);
                let _ = state.persist_lease();
                let _ = state.write_to_extension(&reply);
            }
        }
        "tabs_sync" => {
            if let Ok(mut s) = state.session.lock() {
                s.allowed_tabs = parse_tabs_list(msg.get("allowedTabs"));
                s.updated_at_ms = now_ms();
            }
            let _ = state.persist_lease();
            let _ = state.write_to_extension(&json!({ "kind": "ack", "ok": true }));
        }
        "user_cancel" => {
            if let Ok(mut s) = state.session.lock() {
                s.allowed_tabs.clear();
                s.updated_at_ms = now_ms();
            }
            state.cancel_all_pending("CHROME_USER_CANCELLED");
            let _ = state.persist_lease();
            let _ = state.write_to_extension(&json!({ "kind": "ack", "ok": true }));
        }
        "heartbeat" => {
            if let Ok(mut s) = state.session.lock() {
                s.updated_at_ms = now_ms();
            }
            let _ = state.persist_lease();
            let _ = state.write_to_extension(&json!({
                "kind": "heartbeat_ack",
                "ok": true,
                "tsMs": now_ms(),
            }));
        }
        "op_response" => {
            if let Some(req_id) = msg.get("requestId").and_then(Value::as_str) {
                let sender = state
                    .pending
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(req_id));
                if let Some(tx) = sender {
                    let _ = tx.try_send(msg);
                }
            }
        }
        _ => {
            let _ = state.write_to_extension(&json!({
                "kind": "error",
                "ok": false,
                "errorCode": "UNKNOWN_EXTENSION_MESSAGE_KIND",
            }));
        }
    }
}

/// Runs the persistent Browser Native Messaging Host loop using the provided `reader`
/// (messages from Chrome/Edge/Brave extension) and `writer` (messages to extension),
/// while serving a per-instance local IPC endpoint in `bridge_dir`.
///
/// If `initial_message` was already read for dual-mode detection, pass it as `Some(...)`
/// so it is processed before reading further frames from `reader`.
pub fn run_native_messaging_host_loop<R, W>(
    bridge_dir: PathBuf,
    initial_extension_id: String,
    detected_browser: ChromeBrowserKind,
    initial_message: Option<Value>,
    mut reader: R,
    writer: W,
) -> Result<(), ChromeBridgeError>
where
    R: Read,
    W: Write + Send + 'static,
{
    fs::create_dir_all(&bridge_dir)?;
    let instance_id = format!("inst-{}-{}", std::process::id(), generate_random_hex(6));
    let endpoint = derive_instance_endpoint(&bridge_dir, &instance_id)?;
    let now = now_ms();

    let session = ChromeBridgeSession {
        instance_id: instance_id.clone(),
        pid: std::process::id(),
        browser: detected_browser,
        extension_id: initial_extension_id,
        profile_id: format!("pending-{instance_id}"),
        profile_label: String::new(),
        endpoint: endpoint.clone(),
        allowed_tabs: Vec::new(),
        started_at_ms: now,
        updated_at_ms: now,
    };

    let lease_path = write_lease_atomic(&bridge_dir, &session)?;
    let _cleanup = LeaseCleanupGuard {
        lease_path,
        #[cfg(unix)]
        socket_path: PathBuf::from(&endpoint),
    };

    let state = Arc::new(SharedHostState {
        session: Mutex::new(session),
        bridge_dir,
        pending: Mutex::new(HashMap::new()),
        next_req_id: AtomicU64::new(0),
        shutdown: AtomicBool::new(false),
        stdout_writer: Mutex::new(Box::new(writer)),
    });

    let server_handle = spawn_ipc_server(endpoint.clone(), Arc::clone(&state))?;

    if let Some(first) = initial_message {
        handle_extension_message(&state, first);
    }

    loop {
        match read_native_message(&mut reader) {
            Ok(msg) => handle_extension_message(&state, msg),
            Err(ChromeDriverError::InvalidFrame) => {
                // EOF or browser closed the Native Messaging port.
                break;
            }
            Err(err) => {
                let _ = state.write_to_extension(&json!({
                    "kind": "error",
                    "ok": false,
                    "errorCode": err.to_string(),
                }));
            }
        }
    }

    state.shutdown.store(true, Ordering::SeqCst);
    state.cancel_all_pending("CHROME_HOST_SHUTDOWN");
    wake_ipc_server(&endpoint);
    let _ = server_handle.join();
    Ok(())
}

/// Detects the parent browser executable kind on Windows (e.g., `chrome.exe`, `msedge.exe`,
/// `brave.exe`). Returns `ChromeBrowserKind::Unknown` on non-Windows platforms.
pub fn detect_parent_browser_kind() -> ChromeBrowserKind {
    #[cfg(windows)]
    {
        windows_detect_parent_browser_kind()
    }
    #[cfg(not(windows))]
    {
        ChromeBrowserKind::Unknown
    }
}

// ---------------------------------------------------------------------------
// Platform-specific IPC transport, process liveness, and Windows helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: kill(pid, 0) only checks process existence without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    err.raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
fn derive_instance_endpoint(
    bridge_dir: &Path,
    instance_id: &str,
) -> Result<String, ChromeBridgeError> {
    let sock_path = bridge_dir.join(format!("{instance_id}.sock"));
    Ok(sock_path.to_string_lossy().into_owned())
}

#[cfg(unix)]
fn spawn_ipc_server(
    endpoint: String,
    state: Arc<SharedHostState>,
) -> Result<std::thread::JoinHandle<()>, ChromeBridgeError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = fs::remove_file(&endpoint);
    let listener = UnixListener::bind(&endpoint)?;
    let _ = fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(false)?;

    let handle = std::thread::Builder::new()
        .name("chrome-bridge-ipc".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    continue;
                };
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let req = match read_native_message(&mut stream) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let state_clone = Arc::clone(&state);
                std::thread::spawn(move || {
                    let resp =
                        state_clone.dispatch_to_extension(req, DEFAULT_BRIDGE_REQUEST_TIMEOUT);
                    if let Ok(framed) = encode_native_message(&resp) {
                        let _ = stream.write_all(&framed);
                        let _ = stream.flush();
                    }
                });
            }
        })?;
    Ok(handle)
}

#[cfg(unix)]
fn wake_ipc_server(endpoint: &str) {
    let _ = std::os::unix::net::UnixStream::connect(endpoint);
}

#[cfg(unix)]
fn send_bridge_rpc(
    endpoint: &str,
    request: &Value,
    timeout: Duration,
) -> Result<Value, ChromeBridgeError> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(endpoint)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let framed = encode_native_message(request)?;
    stream.write_all(&framed)?;
    stream.flush()?;
    let resp = read_native_message(&mut stream)?;
    Ok(resp)
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }
    // SAFETY: OpenProcess with limited query rights is read-only.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return false;
    }
    let mut exit_code: u32 = 0;
    // SAFETY: handle is valid and exit_code is a valid stack pointer.
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    // SAFETY: handle is owned and must be closed.
    unsafe { CloseHandle(handle) };
    ok != 0 && exit_code == STILL_ACTIVE as u32
}

#[cfg(windows)]
fn windows_local_app_data_dir() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};

    let mut raw_path: *mut u16 = null_mut();
    // SAFETY: SHGetKnownFolderPath allocates a null-terminated UTF-16 string freed via CoTaskMemFree.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, 0, &mut raw_path) };
    if hr != 0 || raw_path.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: raw_path is a valid null-terminated UTF-16 string returned by Win32.
    unsafe {
        while *raw_path.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw_path, len);
        let path = PathBuf::from(OsString::from_wide(slice));
        CoTaskMemFree(raw_path as *const core::ffi::c_void);
        Some(path)
    }
}

#[cfg(windows)]
fn windows_current_user_sid_string() -> Result<String, ChromeBridgeError> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = 0;
    // SAFETY: Opening current process token with TOKEN_QUERY is safe.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    let mut needed: u32 = 0;
    // SAFETY: First call queries required buffer size.
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: buf is sized to `needed`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    // SAFETY: buf contains TOKEN_USER returned by GetTokenInformation.
    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_ptr: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_ptr) } == 0
        || sid_ptr.is_null()
    {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    let mut len = 0usize;
    let sid_string = unsafe {
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let s = OsString::from_wide(std::slice::from_raw_parts(sid_ptr, len))
            .to_string_lossy()
            .into_owned();
        LocalFree(sid_ptr as *mut core::ffi::c_void);
        s
    };
    Ok(sid_string)
}

#[cfg(windows)]
fn derive_instance_endpoint(
    _bridge_dir: &Path,
    instance_id: &str,
) -> Result<String, ChromeBridgeError> {
    use sha2::{Digest, Sha256};

    let sid = windows_current_user_sid_string()?;
    let digest = Sha256::digest(sid.as_bytes());
    let mut sid_hash = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut sid_hash, "{b:02x}");
    }
    Ok(format!(
        r"\\.\pipe\aiagent-chrome-v1-{sid_hash}-{instance_id}"
    ))
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn create_owner_only_pipe(pipe_name: &str, first: bool) -> Result<isize, ChromeBridgeError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let sid = windows_current_user_sid_string()?;
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let sddl_w = to_wide_null(&sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: SDDL string is valid null-terminated UTF-16.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let pipe_w = to_wide_null(pipe_name);
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let buf_size = (MAX_NATIVE_MESSAGE_BYTES + 4) as u32;
    // SAFETY: pipe_w and sa are valid for the duration of CreateNamedPipeW.
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            16,
            buf_size,
            buf_size,
            5_000,
            &sa,
        )
    };
    unsafe { LocalFree(sd) };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    Ok(handle)
}

#[cfg(windows)]
fn read_exact_handle(handle: isize, buf: &mut [u8]) -> io::Result<()> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;

    let mut offset = 0usize;
    while offset < buf.len() {
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                buf[offset..].as_mut_ptr(),
                (buf.len() - offset) as u32,
                &mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 || read_bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        offset += read_bytes as usize;
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_handle(handle: isize, buf: &[u8]) -> io::Result<()> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile};

    let mut offset = 0usize;
    while offset < buf.len() {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                buf[offset..].as_ptr(),
                (buf.len() - offset) as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            return Err(io::Error::last_os_error());
        }
        offset += written as usize;
    }
    let _ = unsafe { FlushFileBuffers(handle) };
    Ok(())
}

#[cfg(windows)]
fn read_framed_handle(handle: isize) -> Result<Value, ChromeBridgeError> {
    let mut len_buf = [0u8; 4];
    read_exact_handle(handle, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ChromeDriverError::MessageTooLarge.into());
    }
    let mut body = vec![0u8; len];
    read_exact_handle(handle, &mut body)?;
    let val: Value = serde_json::from_slice(&body).map_err(|_| ChromeDriverError::InvalidFrame)?;
    validate_value_safe(&val)?;
    Ok(val)
}

#[cfg(windows)]
fn spawn_ipc_server(
    endpoint: String,
    state: Arc<SharedHostState>,
) -> Result<std::thread::JoinHandle<()>, ChromeBridgeError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_PIPE_CONNECTED};
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe};

    let first_pipe = create_owner_only_pipe(&endpoint, true)?;
    let handle = std::thread::Builder::new()
        .name("chrome-bridge-pipe".into())
        .spawn(move || {
            let mut next_pipe = Some(first_pipe);
            loop {
                if state.shutdown.load(Ordering::SeqCst) {
                    if let Some(h) = next_pipe.take() {
                        unsafe { CloseHandle(h) };
                    }
                    break;
                }
                let pipe = match next_pipe.take() {
                    Some(h) => h,
                    None => match create_owner_only_pipe(&endpoint, false) {
                        Ok(h) => h,
                        Err(_) => break,
                    },
                };
                let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                if !connected || state.shutdown.load(Ordering::SeqCst) {
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                    }
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    continue;
                }
                let state_clone = Arc::clone(&state);
                std::thread::spawn(move || {
                    if let Ok(req) = read_framed_handle(pipe) {
                        let resp =
                            state_clone.dispatch_to_extension(req, DEFAULT_BRIDGE_REQUEST_TIMEOUT);
                        if let Ok(framed) = encode_native_message(&resp) {
                            let _ = write_all_handle(pipe, &framed);
                        }
                    }
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                    }
                });
            }
        })?;
    Ok(handle)
}

#[cfg(windows)]
fn wake_ipc_server(endpoint: &str) {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };

    let pipe_w = to_wide_null(endpoint);
    let h = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null_mut(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            0,
        )
    };
    if h != INVALID_HANDLE_VALUE && h != 0 {
        unsafe { CloseHandle(h) };
    }
}

#[cfg(windows)]
fn send_bridge_rpc(
    endpoint: &str,
    request: &Value,
    timeout: Duration,
) -> Result<Value, ChromeBridgeError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_w = to_wide_null(endpoint);
    let wait_ms = timeout.as_millis().min(10_000) as u32;
    let handle = loop {
        let h = unsafe {
            CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null_mut(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                0,
            )
        };
        if h != INVALID_HANDLE_VALUE && h != 0 {
            break h;
        }
        if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
            if unsafe { WaitNamedPipeW(pipe_w.as_ptr(), wait_ms) } == 0 {
                return Err(ChromeBridgeError::Timeout);
            }
            continue;
        }
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    };

    let framed = encode_native_message(request)?;
    let write_res = write_all_handle(handle, &framed);
    let res = match write_res {
        Ok(()) => read_framed_handle(handle),
        Err(e) => Err(ChromeBridgeError::Io(e)),
    };
    unsafe { CloseHandle(handle) };
    res
}

#[cfg(windows)]
fn windows_detect_parent_browser_kind() -> ChromeBrowserKind {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let my_pid = std::process::id();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap == 0 {
        return ChromeBrowserKind::Unknown;
    }

    let mut parent_pid: Option<u32> = None;
    let mut pid_to_exe: HashMap<u32, String> = HashMap::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe = OsString::from_wide(&entry.szExeFile[..len])
                .to_string_lossy()
                .into_owned();
            if entry.th32ProcessID == my_pid {
                parent_pid = Some(entry.th32ParentProcessID);
            }
            pid_to_exe.insert(entry.th32ProcessID, exe);
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };

    parent_pid
        .and_then(|ppid| pid_to_exe.get(&ppid))
        .map(|exe| ChromeBrowserKind::from_exe_name(exe))
        .unwrap_or(ChromeBrowserKind::Unknown)
}
