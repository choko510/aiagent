//! Multi-browser, multi-profile Chrome / Edge / Brave Native Messaging bridge host.
//!
//! Supports running **multiple Chromium-based browsers and multiple profiles concurrently**
//! (e.g., Google Chrome Work + Chrome Personal + Microsoft Edge + Brave) without IPC pipe
//! collisions:
//!
//! - Each browser-spawned `aiagent-chrome-host` instance owns its own per-instance IPC
//!   endpoint (owner-SID + Medium-IL DACL Overlapped Named Pipe on Windows; `0o600` Unix
//!   Domain Socket on Unix) and publishes an atomic JSON lease file in
//!   `%LOCALAPPDATA%\aiagent\chrome-bridges\`.
//! - When `ChromeNativeHost::invoke_typed_cancellable` launches `aiagent-chrome-host` with
//!   `--invoke` and a typed `ChromeTypedOp` frame on stdin, the invoker scans live leases
//!   (pruning dead PIDs, skipping symlinks/oversized files), validates the target endpoint
//!   prefix and server PID, routes strictly by `(extensionId, profileId)` (preferring a
//!   matching `(tabId, origin)`), forwards the request over the matched instance's IPC
//!   endpoint with bounded deadlines, and returns the scrubbed 4-byte LE framed JSON
//!   response on stdout.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aiagent_device_drivers::chrome_driver::{
    encode_native_message, read_native_message, valid_chrome_extension_id, valid_http_origin,
    validate_response_value_safe, validate_value_safe, ChromeBridgeSession, ChromeBridgeTab,
    ChromeBrowserKind, ChromeDriverError, NATIVE_MESSAGING_HOST_NAME,
};
use serde_json::{json, Value};

#[cfg(windows)]
use aiagent_device_drivers::chrome_driver::MAX_NATIVE_MESSAGE_BYTES;

const DEFAULT_BRIDGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(9);
const LEASE_EXT: &str = "json";
const MAX_LEASE_FILE_BYTES: u64 = 256 * 1024;
const MAX_CONCURRENT_IPC_WORKERS: usize = 16;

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

fn generate_random_hex(bytes: usize) -> Result<String, ChromeBridgeError> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf)
        .map_err(|e| ChromeBridgeError::InvalidConfig(format!("CSPRNG unavailable: {e}")))?;
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub fn valid_profile_id(profile_id: &str) -> bool {
    !profile_id.is_empty()
        && profile_id.len() <= 128
        && !profile_id.starts_with("pending-")
        && profile_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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
        let origin = format!("chrome-extension://{trimmed}/");
        if !allowed_origins.contains(&origin) {
            allowed_origins.push(origin);
        }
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
/// lease files whose owning process PID is no longer alive while skipping symlinks and
/// oversized files.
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
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_LEASE_FILE_BYTES {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(session) = serde_json::from_slice::<ChromeBridgeSession>(&raw) else {
            continue;
        };
        if !is_process_alive(session.pid) {
            let _ = fs::remove_file(&path);
            #[cfg(unix)]
            {
                if validate_endpoint_for_bridge_dir(bridge_dir, &session.endpoint).is_ok() {
                    let _ = fs::remove_file(&session.endpoint);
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

    validate_endpoint_for_bridge_dir(bridge_dir, &target.endpoint)?;
    let response = send_bridge_rpc(&target.endpoint, target.pid, request, timeout)?;
    validate_response_value_safe(&response)?;
    Ok(response)
}

fn ensure_bridge_dir(bridge_dir: &Path) -> Result<(), ChromeBridgeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(bridge_dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(bridge_dir)?;
    }
    Ok(())
}

fn write_lease_atomic(
    bridge_dir: &Path,
    session: &ChromeBridgeSession,
) -> Result<PathBuf, ChromeBridgeError> {
    ensure_bridge_dir(bridge_dir)?;
    let lease_path = bridge_dir.join(format!("{}.{LEASE_EXT}", session.instance_id));
    let nonce = generate_random_hex(4)?;
    let tmp_path = bridge_dir.join(format!("{}.{nonce}.tmp", session.instance_id));
    let body = serde_json::to_vec_pretty(session)
        .map_err(|e| ChromeBridgeError::InvalidConfig(e.to_string()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(&body)?;
        f.sync_all()?;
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

struct WorkerSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_worker_slot(counter: &Arc<AtomicUsize>) -> Option<WorkerSlotGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_IPC_WORKERS {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(WorkerSlotGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(next) => cur = next,
        }
    }
}

struct SharedHostState {
    session: Mutex<ChromeBridgeSession>,
    pinned_extension_id: Option<String>,
    hello_completed: AtomicBool,
    bridge_dir: PathBuf,
    pending: Mutex<HashMap<String, mpsc::SyncSender<Value>>>,
    next_req_id: AtomicU64,
    shutdown: AtomicBool,
    active_workers: Arc<AtomicUsize>,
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
        if self.shutdown.load(Ordering::SeqCst) {
            return json!({
                "ok": false,
                "errorCode": "CHROME_HOST_SHUTDOWN",
                "error": "host is shutting down",
            });
        }
        if let Err(err) = validate_value_safe(&req) {
            return json!({
                "ok": false,
                "errorCode": err.to_string(),
                "error": "request rejected by safety filter",
            });
        }

        let req_ext = req.get("extensionId").and_then(Value::as_str).unwrap_or("");
        let req_prof = req.get("profileId").and_then(Value::as_str).unwrap_or("");
        let req_tab = req.get("tabId").and_then(Value::as_str).unwrap_or("");
        let req_origin = req.get("origin").and_then(Value::as_str).unwrap_or("");
        let req_gen = req
            .get("documentGeneration")
            .and_then(Value::as_str)
            .unwrap_or("");

        let browser_str = match self.session.lock() {
            Ok(s) => {
                if req_ext != s.extension_id || req_prof != s.profile_id {
                    return json!({
                        "ok": false,
                        "errorCode": "CHROME_SESSION_SCOPE_MISMATCH",
                        "error": format!(
                            "request target ({req_ext}/{req_prof}) does not match host ({}/{})",
                            s.extension_id, s.profile_id
                        ),
                    });
                }
                let tab_permitted = s.allowed_tabs.iter().any(|t| {
                    t.tab_id == req_tab
                        && t.origin == req_origin
                        && t.document_generation == req_gen
                });
                if !tab_permitted {
                    return json!({
                        "ok": false,
                        "errorCode": "CHROME_TAB_NOT_GRANTED",
                        "error": "target tab binding is not currently permitted on this browser session",
                    });
                }
                s.browser.as_str().to_owned()
            }
            Err(_) => {
                return json!({
                    "ok": false,
                    "errorCode": "CHROME_HOST_STATE_LOCKED",
                    "error": "host session lock poisoned",
                });
            }
        };

        let req_seq = self.next_req_id.fetch_add(1, Ordering::Relaxed) + 1;
        let request_id = format!("req-{}-{req_seq}", std::process::id());
        if let Some(obj) = req.as_object_mut() {
            obj.insert("kind".into(), Value::String("op_request".into()));
            obj.insert("requestId".into(), Value::String(request_id.clone()));
        }

        let (tx, rx) = mpsc::sync_channel::<Value>(1);
        match self.pending.lock() {
            Ok(mut map) => {
                if self.shutdown.load(Ordering::SeqCst) {
                    return json!({
                        "ok": false,
                        "errorCode": "CHROME_HOST_SHUTDOWN",
                        "error": "host is shutting down",
                    });
                }
                map.insert(request_id.clone(), tx);
            }
            Err(_) => {
                return json!({
                    "ok": false,
                    "errorCode": "CHROME_HOST_STATE_LOCKED",
                    "error": "pending request table lock poisoned",
                });
            }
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
                if let Err(err) = validate_response_value_safe(&resp) {
                    return json!({
                        "ok": false,
                        "errorCode": err.to_string(),
                        "error": "extension response rejected by safety filter",
                    });
                }
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("browser".to_owned(), Value::String(browser_str));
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
            if state.hello_completed.load(Ordering::Acquire) {
                let _ = state.write_to_extension(&json!({
                    "kind": "error",
                    "ok": false,
                    "errorCode": "CHROME_DUPLICATE_EXTENSION_HELLO",
                }));
                return;
            }
            let claimed_ext = msg.get("extensionId").and_then(Value::as_str).unwrap_or("");
            if !valid_chrome_extension_id(claimed_ext) {
                let _ = state.write_to_extension(&json!({
                    "kind": "error",
                    "ok": false,
                    "errorCode": "CHROME_INVALID_EXTENSION_ID",
                }));
                return;
            }
            if let Some(pinned) = state.pinned_extension_id.as_deref() {
                if pinned != claimed_ext {
                    let _ = state.write_to_extension(&json!({
                        "kind": "error",
                        "ok": false,
                        "errorCode": "CHROME_EXTENSION_ID_MISMATCH",
                    }));
                    return;
                }
            }
            let claimed_prof = msg.get("profileId").and_then(Value::as_str).unwrap_or("");
            if !valid_profile_id(claimed_prof) {
                let _ = state.write_to_extension(&json!({
                    "kind": "error",
                    "ok": false,
                    "errorCode": "CHROME_INVALID_PROFILE_ID",
                }));
                return;
            }

            if let Ok(mut s) = state.session.lock() {
                s.extension_id = claimed_ext.to_owned();
                s.profile_id = claimed_prof.to_owned();
                if let Some(label) = msg.get("profileLabel").and_then(Value::as_str) {
                    s.profile_label = label.chars().take(64).collect();
                }
                if s.browser == ChromeBrowserKind::Unknown {
                    if let Some(browser_str) = msg.get("browser").and_then(Value::as_str) {
                        s.browser = match browser_str.to_ascii_lowercase().as_str() {
                            "chrome" => ChromeBrowserKind::Chrome,
                            "edge" | "msedge" => ChromeBrowserKind::Edge,
                            "brave" => ChromeBrowserKind::Brave,
                            "chromium" | "vivaldi" | "opera" => ChromeBrowserKind::Chromium,
                            _ => ChromeBrowserKind::Unknown,
                        };
                    }
                }
                if msg.get("allowedTabs").is_some() {
                    s.allowed_tabs = parse_tabs_list(msg.get("allowedTabs"));
                }
                s.updated_at_ms = now_ms();
                state.hello_completed.store(true, Ordering::Release);
                let reply = json!({
                    "kind": "host_hello",
                    "ok": true,
                    "hostVersion": "1.0",
                    "instanceId": s.instance_id,
                    "browser": s.browser.as_str(),
                    "profileId": s.profile_id,
                });
                drop(s);
                if let Err(err) = state.persist_lease() {
                    eprintln!(
                        "[aiagent-chrome-host] persist_lease failed on extension_hello: {err}"
                    );
                }
                let _ = state.write_to_extension(&reply);
            }
        }
        "profile_label_update" => {
            if let Some(label) = msg.get("profileLabel").and_then(Value::as_str) {
                if let Ok(mut s) = state.session.lock() {
                    s.profile_label = label.chars().take(64).collect();
                    s.updated_at_ms = now_ms();
                }
                if let Err(err) = state.persist_lease() {
                    eprintln!(
                        "[aiagent-chrome-host] persist_lease failed on profile_label_update: {err}"
                    );
                }
                let _ = state.write_to_extension(&json!({ "kind": "ack", "ok": true }));
            }
        }
        "tabs_sync" => {
            if let Ok(mut s) = state.session.lock() {
                s.allowed_tabs = parse_tabs_list(msg.get("allowedTabs"));
                s.updated_at_ms = now_ms();
            }
            if let Err(err) = state.persist_lease() {
                eprintln!("[aiagent-chrome-host] persist_lease failed on tabs_sync: {err}");
            }
            let _ = state.write_to_extension(&json!({ "kind": "ack", "ok": true }));
        }
        "user_cancel" => {
            if let Ok(mut s) = state.session.lock() {
                s.allowed_tabs.clear();
                s.updated_at_ms = now_ms();
            }
            state.cancel_all_pending("CHROME_USER_CANCELLED");
            if let Err(err) = state.persist_lease() {
                std::thread::sleep(Duration::from_millis(25));
                if let Err(retry_err) = state.persist_lease() {
                    eprintln!("[aiagent-chrome-host] persist_lease failed on user_cancel (first={err}, retry={retry_err})");
                }
            }
            let _ = state.write_to_extension(&json!({ "kind": "ack", "ok": true }));
        }
        "heartbeat" => {
            if let Ok(mut s) = state.session.lock() {
                s.updated_at_ms = now_ms();
            }
            if let Err(err) = state.persist_lease() {
                eprintln!("[aiagent-chrome-host] persist_lease failed on heartbeat: {err}");
            }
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
    ensure_bridge_dir(&bridge_dir)?;
    let instance_id = format!("inst-{}-{}", std::process::id(), generate_random_hex(6)?);
    let endpoint = derive_instance_endpoint(&bridge_dir, &instance_id)?;
    let now = now_ms();

    let pinned_extension_id = if valid_chrome_extension_id(&initial_extension_id) {
        Some(initial_extension_id.clone())
    } else {
        None
    };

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
        pinned_extension_id,
        hello_completed: AtomicBool::new(false),
        bridge_dir,
        pending: Mutex::new(HashMap::new()),
        next_req_id: AtomicU64::new(0),
        shutdown: AtomicBool::new(false),
        active_workers: Arc::new(AtomicUsize::new(0)),
        stdout_writer: Mutex::new(Box::new(writer)),
    });

    let ipc_server = spawn_ipc_server(endpoint, Arc::clone(&state))?;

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
    ipc_server.shutdown_and_join();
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
// Platform-specific IPC transport, endpoint validation, process liveness
// ---------------------------------------------------------------------------

#[cfg(unix)]
struct IpcServerHandle {
    join_handle: std::thread::JoinHandle<()>,
}

#[cfg(unix)]
impl IpcServerHandle {
    fn shutdown_and_join(self) {
        let _ = self.join_handle.join();
    }
}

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
fn validate_endpoint_for_bridge_dir(
    bridge_dir: &Path,
    endpoint: &str,
) -> Result<(), ChromeBridgeError> {
    let canonical_dir = fs::canonicalize(bridge_dir)?;
    let ep_path = Path::new(endpoint);
    let Some(parent) = ep_path.parent() else {
        return Err(ChromeBridgeError::InvalidConfig(
            "invalid bridge endpoint path".into(),
        ));
    };
    let canonical_parent = fs::canonicalize(parent)?;
    if canonical_parent != canonical_dir
        || ep_path.extension().and_then(|e| e.to_str()) != Some("sock")
    {
        return Err(ChromeBridgeError::InvalidConfig(
            "bridge endpoint outside bridge_dir".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn spawn_ipc_server(
    endpoint: String,
    state: Arc<SharedHostState>,
) -> Result<IpcServerHandle, ChromeBridgeError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = fs::remove_file(&endpoint);
    let listener = UnixListener::bind(&endpoint)?;
    let _ = fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;

    let join_handle = std::thread::Builder::new()
        .name("chrome-bridge-ipc".into())
        .spawn(move || {
            while !state.shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if state.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        let Some(slot) = try_acquire_worker_slot(&state.active_workers) else {
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                            if let Ok(framed) = encode_native_message(&json!({
                                "ok": false,
                                "errorCode": "CHROME_BRIDGE_BUSY",
                                "error": "too many concurrent browser bridge requests",
                            })) {
                                let _ = stream.write_all(&framed);
                            }
                            continue;
                        };
                        let state_clone = Arc::clone(&state);
                        std::thread::spawn(move || {
                            let _slot = slot;
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            let Ok(req) = read_native_message(&mut stream) else {
                                return;
                            };
                            let resp = state_clone
                                .dispatch_to_extension(req, DEFAULT_BRIDGE_REQUEST_TIMEOUT);
                            if let Ok(framed) = encode_native_message(&resp) {
                                let _ = stream.write_all(&framed);
                                let _ = stream.flush();
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        if state.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })?;
    Ok(IpcServerHandle { join_handle })
}

#[cfg(unix)]
fn send_bridge_rpc(
    endpoint: &str,
    _expected_pid: u32,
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
struct OwnedWinHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for OwnedWinHandle {}

#[cfg(windows)]
unsafe impl Sync for OwnedWinHandle {}

#[cfg(windows)]
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Handle is exclusively owned.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(windows)]
struct IpcServerHandle {
    shutdown_event: Arc<OwnedWinHandle>,
    join_handle: std::thread::JoinHandle<()>,
}

#[cfg(windows)]
impl IpcServerHandle {
    fn shutdown_and_join(self) {
        use windows_sys::Win32::System::Threading::SetEvent;
        // SAFETY: shutdown_event is a valid manual-reset Win32 Event handle.
        unsafe { SetEvent(self.shutdown_event.0) };
        let _ = self.join_handle.join();
    }
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if pid == 0 {
        return false;
    }
    // SAFETY: OpenProcess with PROCESS_SYNCHRONIZE is read-only.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle == 0 {
        return false;
    }
    // SAFETY: handle is valid; timeout 0 returns WAIT_TIMEOUT iff process has not exited.
    let wait_rc = unsafe { WaitForSingleObject(handle, 0) };
    unsafe { CloseHandle(handle) };
    wait_rc == WAIT_TIMEOUT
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
    if raw_path.is_null() {
        return None;
    }
    if hr != 0 {
        unsafe { CoTaskMemFree(raw_path as *const core::ffi::c_void) };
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
    let min_size = std::mem::size_of::<TOKEN_USER>();
    if (needed as usize) < min_size {
        unsafe { CloseHandle(token) };
        return Err(ChromeBridgeError::Io(io::Error::other(
            "GetTokenInformation returned invalid TOKEN_USER buffer size",
        )));
    }
    // Allocate as Vec<u64> to guarantee 8-byte alignment required by TOKEN_USER on 64-bit Windows.
    let word_count = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut aligned_buf = vec![0u64; word_count];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            aligned_buf.as_mut_ptr() as *mut core::ffi::c_void,
            (word_count * std::mem::size_of::<u64>()) as u32,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    // SAFETY: aligned_buf is 8-byte aligned and at least size_of::<TOKEN_USER>() bytes.
    let token_user = unsafe { &*(aligned_buf.as_ptr() as *const TOKEN_USER) };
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
fn windows_user_pipe_prefix() -> Result<String, ChromeBridgeError> {
    use sha2::{Digest, Sha256};

    let sid = windows_current_user_sid_string()?;
    let digest = Sha256::digest(sid.as_bytes());
    let mut sid_hash = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut sid_hash, "{b:02x}");
    }
    Ok(format!(r"\\.\pipe\aiagent-chrome-v1-{sid_hash}-"))
}

#[cfg(windows)]
fn derive_instance_endpoint(
    _bridge_dir: &Path,
    instance_id: &str,
) -> Result<String, ChromeBridgeError> {
    let prefix = windows_user_pipe_prefix()?;
    Ok(format!("{prefix}{instance_id}"))
}

#[cfg(windows)]
fn validate_endpoint_for_bridge_dir(
    _bridge_dir: &Path,
    endpoint: &str,
) -> Result<(), ChromeBridgeError> {
    let prefix = windows_user_pipe_prefix()?;
    let Some(suffix) = endpoint.strip_prefix(&prefix) else {
        return Err(ChromeBridgeError::InvalidConfig(
            "named pipe endpoint does not match current user scope".into(),
        ));
    };
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ChromeBridgeError::InvalidConfig(
            "named pipe endpoint suffix contains invalid characters".into(),
        ));
    }
    Ok(())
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
fn create_owner_only_pipe(
    pipe_name: &str,
    first: bool,
) -> Result<windows_sys::Win32::Foundation::HANDLE, ChromeBridgeError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let sid = windows_current_user_sid_string()?;
    let sddl = format!("D:P(A;;GA;;;{sid})S:(ML;;NW;;;ME)");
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
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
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
            MAX_CONCURRENT_IPC_WORKERS as u32,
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
fn read_exact_overlapped(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buf: &mut [u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_IO_PENDING, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    let ev_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev_raw == 0 {
        return Err(io::Error::last_os_error());
    }
    let ev = OwnedWinHandle(ev_raw);

    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timeout"));
        };
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                buf[offset..].as_mut_ptr(),
                (buf.len() - offset) as u32,
                &mut read_bytes,
                &mut ov,
            )
        };
        if ok == 0 {
            if unsafe { GetLastError() } != ERROR_IO_PENDING {
                return Err(io::Error::last_os_error());
            }
            let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
            let wait_rc = unsafe { WaitForSingleObject(ev.0, wait_ms) };
            if wait_rc != WAIT_OBJECT_0 {
                unsafe {
                    CancelIoEx(handle, &ov);
                    let _ = GetOverlappedResult(handle, &ov, &mut read_bytes, 1);
                }
                return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timeout"));
            }
            if unsafe { GetOverlappedResult(handle, &ov, &mut read_bytes, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if read_bytes == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
        }
        offset += read_bytes as usize;
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_overlapped(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buf: &[u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_IO_PENDING, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile};
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    let ev_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev_raw == 0 {
        return Err(io::Error::last_os_error());
    }
    let ev = OwnedWinHandle(ev_raw);

    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pipe write timeout",
            ));
        };
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                buf[offset..].as_ptr(),
                (buf.len() - offset) as u32,
                &mut written,
                &mut ov,
            )
        };
        if ok == 0 {
            if unsafe { GetLastError() } != ERROR_IO_PENDING {
                return Err(io::Error::last_os_error());
            }
            let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
            let wait_rc = unsafe { WaitForSingleObject(ev.0, wait_ms) };
            if wait_rc != WAIT_OBJECT_0 {
                unsafe {
                    CancelIoEx(handle, &ov);
                    let _ = GetOverlappedResult(handle, &ov, &mut written, 1);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pipe write timeout",
                ));
            }
            if unsafe { GetOverlappedResult(handle, &ov, &mut written, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write zero"));
        }
        offset += written as usize;
    }
    let _ = unsafe { FlushFileBuffers(handle) };
    Ok(())
}

#[cfg(windows)]
fn read_framed_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
    deadline: std::time::Instant,
) -> Result<Value, ChromeBridgeError> {
    let mut len_buf = [0u8; 4];
    read_exact_overlapped(handle, &mut len_buf, deadline)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ChromeDriverError::MessageTooLarge.into());
    }
    let mut body = vec![0u8; len];
    read_exact_overlapped(handle, &mut body, deadline)?;
    let val: Value = serde_json::from_slice(&body).map_err(|_| ChromeDriverError::InvalidFrame)?;
    validate_response_value_safe(&val)?;
    Ok(val)
}

#[cfg(windows)]
fn spawn_ipc_server(
    endpoint: String,
    state: Arc<SharedHostState>,
) -> Result<IpcServerHandle, ChromeBridgeError> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    let shutdown_ev_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if shutdown_ev_raw == 0 {
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    }
    let shutdown_event = Arc::new(OwnedWinHandle(shutdown_ev_raw));
    let shutdown_for_thread = Arc::clone(&shutdown_event);

    let first_pipe = create_owner_only_pipe(&endpoint, true)?;
    let join_handle = std::thread::Builder::new()
        .name("chrome-bridge-pipe".into())
        .spawn(move || {
            let connect_ev_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
            if connect_ev_raw == 0 {
                unsafe { CloseHandle(first_pipe) };
                return;
            }
            let connect_ev = OwnedWinHandle(connect_ev_raw);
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
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(50));
                            continue;
                        }
                    },
                };

                unsafe { ResetEvent(connect_ev.0) };
                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                ov.hEvent = connect_ev.0;
                let mut connected = unsafe { ConnectNamedPipe(pipe, &mut ov) } != 0;
                if !connected {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_PIPE_CONNECTED {
                        connected = true;
                    } else if err == ERROR_IO_PENDING {
                        let handles = [connect_ev.0, shutdown_for_thread.0];
                        let wait_rc =
                            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                        if wait_rc == WAIT_OBJECT_0 {
                            let mut transferred: u32 = 0;
                            connected =
                                unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } != 0;
                        } else {
                            unsafe {
                                CancelIoEx(pipe, &ov);
                                let mut transferred: u32 = 0;
                                let _ = GetOverlappedResult(pipe, &ov, &mut transferred, 1);
                                CloseHandle(pipe);
                            }
                            break;
                        }
                    }
                }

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

                let Some(slot) = try_acquire_worker_slot(&state.active_workers) else {
                    if let Ok(framed) = encode_native_message(&json!({
                        "ok": false,
                        "errorCode": "CHROME_BRIDGE_BUSY",
                        "error": "too many concurrent browser bridge requests",
                    })) {
                        let _ = write_all_overlapped(
                            pipe,
                            &framed,
                            std::time::Instant::now() + Duration::from_secs(1),
                        );
                    }
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                    }
                    continue;
                };

                let state_clone = Arc::clone(&state);
                std::thread::spawn(move || {
                    let _slot = slot;
                    let io_deadline = std::time::Instant::now() + Duration::from_secs(5);
                    if let Ok(req) = read_framed_handle(pipe, io_deadline) {
                        let resp =
                            state_clone.dispatch_to_extension(req, DEFAULT_BRIDGE_REQUEST_TIMEOUT);
                        if let Ok(framed) = encode_native_message(&resp) {
                            let _ = write_all_overlapped(
                                pipe,
                                &framed,
                                std::time::Instant::now() + Duration::from_secs(5),
                            );
                        }
                    }
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                    }
                });
            }
        })?;
    Ok(IpcServerHandle {
        shutdown_event,
        join_handle,
    })
}

#[cfg(windows)]
fn send_bridge_rpc(
    endpoint: &str,
    expected_pid: u32,
    request: &Value,
    timeout: Duration,
) -> Result<Value, ChromeBridgeError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};

    let deadline = std::time::Instant::now() + timeout;
    let pipe_w = to_wide_null(endpoint);
    let handle = loop {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err(ChromeBridgeError::Timeout);
        };
        let h = unsafe {
            CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                0,
            )
        };
        if h != INVALID_HANDLE_VALUE && h != 0 {
            break h;
        }
        if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
            let wait_ms = remaining.as_millis().clamp(1, 10_000) as u32;
            if unsafe { WaitNamedPipeW(pipe_w.as_ptr(), wait_ms) } == 0 {
                return Err(ChromeBridgeError::Timeout);
            }
            continue;
        }
        return Err(ChromeBridgeError::Io(io::Error::last_os_error()));
    };

    let mut server_pid: u32 = 0;
    let pid_ok = unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } != 0;
    if !pid_ok || (expected_pid != 0 && server_pid != expected_pid) {
        unsafe { CloseHandle(handle) };
        return Err(ChromeBridgeError::InvalidConfig(format!(
            "named pipe server PID mismatch (expected={expected_pid}, actual={server_pid})"
        )));
    }

    let framed = encode_native_message(request)?;
    let write_res = write_all_overlapped(handle, &framed, deadline);
    let res = match write_res {
        Ok(()) => read_framed_handle(handle, deadline),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => Err(ChromeBridgeError::Timeout),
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
