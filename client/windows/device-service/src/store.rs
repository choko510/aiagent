//! Durable persisted state, CSPRNG token generation (RSK-01), secure identity key
//! zeroization/deletion (RSK-02), and single-instance locking (RSK-05).

use crate::dto::{ScopeBindingKey, ServiceError, StartupPreferences};
use aiagent_device_core::protocol::hex_digest;
use aiagent_device_core::security::restrict_path_owner_only;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use url::Url;
use zeroize::Zeroize;

pub const DEFAULT_UNCONNECTED_ENDPOINT: &str = "";

/// Returns true if `endpoint` represents an unset/unpaired endpoint (including legacy sentinel).
pub fn is_unconnected_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    trimmed.is_empty() || trimmed == "未接続"
}
const SERVICE_STATE_VERSION: u32 = 1;
const IDENTITY_STORE_DIR_NAME: &str = "device-identities-v1";

/// Non-secret device enrollment metadata persisted alongside `journal.db`.
/// Private keys are NEVER stored here; they remain strictly in the OS DPAPI `IdentityStore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedEnrollment {
    pub connect_url: String,
    pub server_origin: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub device_identity_id: String,
    pub device_id: String,
    pub workspace_id: String,
    pub task_id: String,
    pub server_verifying_key_hex: String,
    pub revocation_generation: u64,
    pub real_drivers_enabled: bool,
    pub identity_store_root: PathBuf,
    #[serde(default)]
    pub ca_pin_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedConnectionConfig {
    pub server_endpoint: String,
    #[serde(default)]
    pub ca_pin_sha256: Option<String>,
}

impl Default for PersistedConnectionConfig {
    fn default() -> Self {
        Self {
            server_endpoint: DEFAULT_UNCONNECTED_ENDPOINT.to_owned(),
            ca_pin_sha256: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedLocalPolicy {
    #[serde(default)]
    pub desktop_apps: Vec<String>,
    #[serde(default)]
    pub browser_origins: Vec<String>,
    #[serde(default)]
    pub allow_mock_build: bool,
    #[serde(default)]
    pub allow_mock_android: bool,
    #[serde(default)]
    pub allow_file_read: bool,
    #[serde(default)]
    pub allow_file_write: bool,
    #[serde(default)]
    pub allow_browser_relay: bool,
    #[serde(default)]
    pub require_confirmation_for_destructive: bool,
    #[serde(default)]
    pub allowed_workspace_roots: Vec<String>,
    #[serde(default)]
    pub allow_screen_capture_opt_in: bool,
    #[serde(default)]
    pub allow_desktop_input_opt_in: bool,
}

fn default_persisted_encoding_mode() -> String {
    "auto".to_owned()
}

fn default_persisted_watch_filesystem() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedNativeExecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub allowed_operations: Vec<String>,
    #[serde(default)]
    pub allowlisted_profiles: Vec<String>,
    #[serde(default)]
    pub cache_enabled: bool,
    #[serde(default)]
    pub cache_max_entries: u32,
    #[serde(default)]
    pub cache_max_bytes: u64,
    #[serde(default = "default_persisted_watch_filesystem")]
    pub watch_filesystem: bool,
    #[serde(default)]
    pub max_concurrent_jobs: u32,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default)]
    pub max_output_bytes: u64,
    #[serde(default = "default_persisted_encoding_mode")]
    pub encoding_mode: String,
}

impl Default for PersistedNativeExecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            workspace_id: None,
            workspace_root: None,
            allowed_operations: Vec::new(),
            allowlisted_profiles: Vec::new(),
            cache_enabled: false,
            cache_max_entries: 1024,
            cache_max_bytes: 64 * 1024 * 1024,
            watch_filesystem: true,
            max_concurrent_jobs: 4,
            timeout_secs: 30,
            max_output_bytes: 256 * 1024,
            encoding_mode: default_persisted_encoding_mode(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedControlState {
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub stopped: bool,
    #[serde(default)]
    pub revoked: bool,
}

/// Persisted pinned executable (absolute path + 64-hex lowercase SHA-256).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedPinnedBinary {
    pub path: String,
    pub expected_sha256: String,
}

/// R9-05: Durable per-scope configuration for all 5 native Windows host drivers.
/// Unconfigured or unconsented drivers remain disabled and are never advertised.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedNativeDriverConfig {
    // 1. Desktop Capture & Input Consent
    #[serde(default)]
    pub desktop_allow_enumerate: bool,
    #[serde(default)]
    pub desktop_allow_capture_roi: bool,
    #[serde(default)]
    pub desktop_allow_ocr: bool,
    #[serde(default)]
    pub desktop_allow_save: bool,
    #[serde(default)]
    pub desktop_allow_cloud_send: bool,
    #[serde(default)]
    pub desktop_allow_input: bool,
    #[serde(default)]
    pub desktop_allowed_window_generations: Vec<String>,

    // 2. CUA Binary Pin & Policy
    #[serde(default)]
    pub cua_binary: Option<PersistedPinnedBinary>,
    #[serde(default)]
    pub cua_allowed_process_names: Vec<String>,
    #[serde(default)]
    pub cua_allow_screenshot_in_inspect: bool,
    #[serde(default)]
    pub cua_allow_foreground_escalation: bool,

    // 3. Chrome Native Host Pin & Origin/Extension Policy
    #[serde(default)]
    pub chrome_host_binary: Option<PersistedPinnedBinary>,
    #[serde(default)]
    pub chrome_allowed_extension_ids: Vec<String>,
    #[serde(default)]
    pub chrome_allowed_origins: Vec<String>,
    #[serde(default)]
    pub chrome_user_cancelled: bool,

    // 4. Build Toolchain Pins & Workspace Trust
    #[serde(default)]
    pub workspace_trusted_for_build: bool,
    #[serde(default)]
    pub build_cargo_pin: Option<PersistedPinnedBinary>,
    #[serde(default)]
    pub build_gradle_pin: Option<PersistedPinnedBinary>,
    #[serde(default)]
    pub build_git_pin: Option<PersistedPinnedBinary>,

    // 5. Android ADB Host Driver Pin & Device/Package Consent
    #[serde(default)]
    pub adb_binary: Option<PersistedPinnedBinary>,
    #[serde(default)]
    pub adb_allowed_serials: Vec<String>,
    #[serde(default)]
    pub adb_allowed_packages: Vec<String>,
    #[serde(default)]
    pub adb_approved_apk_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub adb_allow_list: bool,
    #[serde(default)]
    pub adb_allow_install: bool,
    #[serde(default)]
    pub adb_allow_launch: bool,
    #[serde(default)]
    pub adb_allow_logcat: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedPersistedState {
    pub connection: PersistedConnectionConfig,
    pub local_policy: PersistedLocalPolicy,
    #[serde(default)]
    pub native_exec: PersistedNativeExecConfig,
    #[serde(default)]
    pub native_drivers: PersistedNativeDriverConfig,
    pub control: PersistedControlState,
    #[serde(default)]
    pub startup_prefs: StartupPreferences,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedServiceState {
    pub version: u32,
    pub connection: PersistedConnectionConfig,
    pub local_policy: PersistedLocalPolicy,
    #[serde(default)]
    pub native_exec: PersistedNativeExecConfig,
    #[serde(default)]
    pub native_drivers: PersistedNativeDriverConfig,
    pub control: PersistedControlState,
    #[serde(default)]
    pub startup_prefs: StartupPreferences,
    #[serde(default)]
    pub active_scope: Option<ScopeBindingKey>,
    #[serde(default)]
    pub scope_states: BTreeMap<String, ScopedPersistedState>,
}

impl Default for PersistedServiceState {
    fn default() -> Self {
        Self {
            version: SERVICE_STATE_VERSION,
            connection: PersistedConnectionConfig::default(),
            local_policy: PersistedLocalPolicy::default(),
            native_exec: PersistedNativeExecConfig::default(),
            native_drivers: PersistedNativeDriverConfig::default(),
            control: PersistedControlState::default(),
            startup_prefs: StartupPreferences::default(),
            active_scope: None,
            scope_states: BTreeMap::new(),
        }
    }
}

/// RSK-01: Generate a 256-bit CSPRNG hex token using OS entropy (`getrandom`).
/// Fails closed if OS CSPRNG is unavailable; NEVER falls back to predictable PID values.
pub fn generate_csprng_token() -> Result<String, ServiceError> {
    generate_csprng_token_with(|buf| {
        getrandom::getrandom(buf).map_err(|e| format!("OS CSPRNG error: {e}"))
    })
}

/// Testable helper for RSK-01 fail-closed CSPRNG error handling.
pub fn generate_csprng_token_with<F>(fill: F) -> Result<String, ServiceError>
where
    F: FnOnce(&mut [u8]) -> Result<(), String>,
{
    let mut bytes = [0u8; 32];
    if let Err(err) = fill(&mut bytes) {
        bytes.zeroize();
        return Err(ServiceError::fatal(
            "CSPRNG_UNAVAILABLE",
            format!("refusing to generate predictable token: {err}"),
        ));
    }
    if bytes.iter().all(|&b| b == 0) {
        return Err(ServiceError::fatal(
            "CSPRNG_DEGENERATE_OUTPUT",
            "CSPRNG returned all-zero buffer",
        ));
    }
    let token = hex_digest(&bytes);
    bytes.zeroize();
    Ok(token)
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn decode_hex_exact<const N: usize>(hex_str: &str) -> Result<[u8; N], ServiceError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ServiceError::recoverable(
            "INVALID_HEX_ENCODING",
            "expected exact-length hexadecimal string",
        ));
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| ServiceError::from_code("INVALID_HEX_ENCODING"))?;
    }
    Ok(out)
}

pub fn validate_wss_endpoint(endpoint: &str) -> Result<String, ServiceError> {
    let ep = endpoint.trim().to_owned();
    if !ep.starts_with("wss://")
        || ep.len() <= "wss://".len()
        || ep.chars().any(char::is_whitespace)
    {
        return Err(ServiceError::recoverable(
            "INVALID_WSS_ENDPOINT",
            "endpoint must be a valid wss:// URL without whitespace",
        ));
    }
    let parsed = Url::parse(&ep).map_err(|_| {
        ServiceError::recoverable("INVALID_WSS_ENDPOINT", "endpoint failed URL parsing")
    })?;
    if ep.len() > 2048
        || parsed.scheme() != "wss"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ServiceError::recoverable(
            "INVALID_WSS_ENDPOINT",
            "endpoint must be an explicit wss:// URL with a valid host and no credentials, query, or fragment",
        ));
    }
    Ok(ep)
}

pub fn validate_ca_pin_sha256(pin: &str) -> Result<Option<String>, ServiceError> {
    let trimmed = pin.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(Some(trimmed))
    } else {
        Err(ServiceError::recoverable(
            "INVALID_CA_PIN_SHA256",
            "CA pin must be empty or 64 hexadecimal SHA-256 characters",
        ))
    }
}

pub fn derive_https_origin(wss_url: &str) -> Result<String, ServiceError> {
    let mut parsed = Url::parse(wss_url.trim())
        .map_err(|_| ServiceError::recoverable("INVALID_WSS_ENDPOINT", "invalid wss URL"))?;
    if parsed.scheme() != "wss" || parsed.host_str().is_none() {
        return Err(ServiceError::recoverable(
            "INVALID_WSS_ENDPOINT",
            "URL must use wss:// scheme with a host",
        ));
    }
    parsed.set_scheme("https").map_err(|_| {
        ServiceError::recoverable("INVALID_WSS_ENDPOINT", "scheme conversion failed")
    })?;
    Ok(parsed.origin().ascii_serialization())
}

pub fn default_journal_path() -> Result<PathBuf, ServiceError> {
    if let Some(explicit) = std::env::var_os("AIAGENT_DEVICE_JOURNAL_PATH") {
        if !explicit.is_empty() {
            return Ok(PathBuf::from(explicit));
        }
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_DATA_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or_else(|| {
            ServiceError::fatal(
                "JOURNAL_DIR_UNAVAILABLE",
                "could not resolve local application data directory",
            )
        })?;
    let canonical = base.join("aiagent").join("data").join("journal.db");
    let legacy = base.join("aiagent-device-mock").join("journal.db");
    if !canonical.exists() && legacy.exists() {
        return Ok(legacy);
    }
    Ok(canonical)
}

pub fn enrollment_file_path(journal_path: &Path) -> PathBuf {
    if let Some(explicit) = std::env::var_os("AIAGENT_DEVICE_ENROLLMENT_PATH") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    journal_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("enrollment.json")
}

pub fn service_state_file_path(journal_path: &Path) -> PathBuf {
    journal_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("service-state.json")
}

pub fn default_identity_store_root(journal_path: &Path) -> PathBuf {
    journal_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

pub fn load_service_state(
    journal_path: &Path,
) -> Result<Option<PersistedServiceState>, ServiceError> {
    let path = service_state_file_path(journal_path);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|e| {
        ServiceError::fatal(
            "SERVICE_STATE_READ_FAILED",
            format!("failed to read persisted service state: {e}"),
        )
    })?;
    let parsed: PersistedServiceState = serde_json::from_str(&raw).map_err(|e| {
        ServiceError::fatal(
            "SERVICE_STATE_CORRUPT",
            format!("persisted service state JSON is invalid: {e}"),
        )
    })?;
    if parsed.version != SERVICE_STATE_VERSION {
        return Err(ServiceError::fatal(
            "SERVICE_STATE_VERSION_UNSUPPORTED",
            format!("unsupported service state version {}", parsed.version),
        ));
    }
    Ok(Some(parsed))
}

pub fn save_service_state(
    journal_path: &Path,
    state: &PersistedServiceState,
) -> Result<(), ServiceError> {
    let path = service_state_file_path(journal_path);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            ServiceError::fatal(
                "SERVICE_STATE_WRITE_FAILED",
                format!("failed to create state directory: {e}"),
            )
        })?;
        restrict_path_owner_only(parent, true)
            .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
    }
    let payload = serde_json::to_string_pretty(state).map_err(|e| {
        ServiceError::fatal(
            "SERVICE_STATE_SERIALIZE_FAILED",
            format!("failed to serialize service state: {e}"),
        )
    })?;

    let tmp_path = path.with_extension("json.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| {
                ServiceError::fatal(
                    "SERVICE_STATE_WRITE_FAILED",
                    format!("failed to open temp service state file: {e}"),
                )
            })?;
        f.write_all(payload.as_bytes()).map_err(|e| {
            ServiceError::fatal(
                "SERVICE_STATE_WRITE_FAILED",
                format!("failed to write service state: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            ServiceError::fatal(
                "SERVICE_STATE_WRITE_FAILED",
                format!("failed to fsync service state: {e}"),
            )
        })?;
    }
    restrict_path_owner_only(&tmp_path, false)
        .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        ServiceError::fatal(
            "SERVICE_STATE_WRITE_FAILED",
            format!("failed to atomically replace service state: {e}"),
        )
    })?;
    restrict_path_owner_only(&path, false)
        .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
    Ok(())
}

/// RSK-02: Securely zeroizes a regular file in-place (overwriting all bytes with zeros and
/// calling `sync_all()`) before deleting it. Rejects symlinks to avoid following link targets.
pub fn securely_zeroize_and_delete_file(path: &Path) -> Result<bool, ServiceError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(ServiceError::fatal(
                "SECURE_DELETE_FAILED",
                format!("failed to inspect {}: {e}", path.display()),
            ))
        }
    };
    if meta.file_type().is_symlink() {
        fs::remove_file(path).map_err(|e| {
            ServiceError::fatal(
                "SECURE_DELETE_FAILED",
                format!("failed to unlink symlink {}: {e}", path.display()),
            )
        })?;
        return Ok(true);
    }
    if !meta.is_file() {
        return Err(ServiceError::fatal(
            "SECURE_DELETE_INVALID_TARGET",
            format!("refusing to zeroize non-regular path {}", path.display()),
        ));
    }

    let file_len = meta.len();
    if file_len > 0 {
        let mut f = OpenOptions::new().write(true).open(path).map_err(|e| {
            ServiceError::fatal(
                "SECURE_DELETE_FAILED",
                format!("failed to open {} for zeroization: {e}", path.display()),
            )
        })?;
        f.seek(SeekFrom::Start(0)).map_err(|e| {
            ServiceError::fatal(
                "SECURE_DELETE_FAILED",
                format!("failed to seek {}: {e}", path.display()),
            )
        })?;
        let mut zeros = [0u8; 4096];
        let mut remaining = file_len;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(zeros.len());
            f.write_all(&zeros[..chunk]).map_err(|e| {
                ServiceError::fatal(
                    "SECURE_DELETE_FAILED",
                    format!("failed to overwrite {}: {e}", path.display()),
                )
            })?;
            remaining -= chunk as u64;
        }
        zeros.zeroize();
        f.sync_all().map_err(|e| {
            ServiceError::fatal(
                "SECURE_DELETE_FAILED",
                format!("failed to sync zeroized {}: {e}", path.display()),
            )
        })?;
    }
    fs::remove_file(path).map_err(|e| {
        ServiceError::fatal(
            "SECURE_DELETE_FAILED",
            format!("failed to delete {}: {e}", path.display()),
        )
    })?;
    Ok(true)
}

/// Atomically persists `enrollment.json` via temp file + `sync_all` + rename + owner-only ACL.
pub fn write_enrollment_atomic(
    enr_path: &Path,
    enrollment: &PersistedEnrollment,
) -> Result<(), ServiceError> {
    if let Some(parent) = enr_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            ServiceError::fatal(
                "ENROLLMENT_PERSIST_FAILED",
                format!("failed to create enrollment directory: {e}"),
            )
        })?;
        restrict_path_owner_only(parent, true)
            .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
    }
    let payload = serde_json::to_string_pretty(enrollment).map_err(|e| {
        ServiceError::fatal(
            "ENROLLMENT_SERIALIZE_FAILED",
            format!("failed to serialize enrollment.json: {e}"),
        )
    })?;
    let tmp_path = enr_path.with_extension("json.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| {
                ServiceError::fatal(
                    "ENROLLMENT_PERSIST_FAILED",
                    format!("failed to open temp enrollment.json: {e}"),
                )
            })?;
        f.write_all(payload.as_bytes()).map_err(|e| {
            ServiceError::fatal(
                "ENROLLMENT_PERSIST_FAILED",
                format!("failed to write temp enrollment.json: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            ServiceError::fatal(
                "ENROLLMENT_PERSIST_FAILED",
                format!("failed to fsync temp enrollment.json: {e}"),
            )
        })?;
    }
    restrict_path_owner_only(&tmp_path, false)
        .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
    fs::rename(&tmp_path, enr_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        ServiceError::fatal(
            "ENROLLMENT_PERSIST_FAILED",
            format!("failed to atomically replace enrollment.json: {e}"),
        )
    })?;
    restrict_path_owner_only(enr_path, false)
        .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
    Ok(())
}

/// Computes the deterministic `<digest>.key` filename used by `device-core`'s `IdentityStore`
/// for a given `PersistedEnrollment` and current OS user SID.
pub fn identity_key_filename_for_enrollment(
    enr: &PersistedEnrollment,
) -> Result<String, ServiceError> {
    #[cfg(target_os = "windows")]
    let os_user_sid = aiagent_device_ipc::current_user_sid_string().map_err(|e| {
        ServiceError::fatal(
            "OS_IDENTITY_UNAVAILABLE",
            format!("unable to resolve current OS user SID for identity key binding: {e}"),
        )
    })?;
    #[cfg(not(target_os = "windows"))]
    let os_user_sid = format!("unix-uid-{}", unsafe { libc::geteuid() });
    let mut hash = Sha256::new();
    hash.update(b"aiagent-device-identity-binding-v1");
    for part in [
        os_user_sid.as_str(),
        enr.tenant_id.as_str(),
        enr.owner_user_id.as_str(),
        enr.device_identity_id.as_str(),
        enr.device_id.as_str(),
        enr.server_origin.as_str(),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.update(enr.revocation_generation.to_be_bytes());
    Ok(format!("{}.key", hex_digest(&hash.finalize())))
}

/// RSK-02 / P2-6: Securely zeroizes and deletes ONLY the DPAPI `.key` file(s) belonging to the
/// targeted `device_identity_id` / `enrollment` under `device-identities-v1/`, preserving keys
/// owned by other accounts or origins.
pub fn purge_device_identity_key_scoped(
    store_root: &Path,
    enrollment: Option<&PersistedEnrollment>,
    target_identity_id: Option<&str>,
) -> Result<usize, ServiceError> {
    let mut roots = Vec::new();
    if !store_root.as_os_str().is_empty() {
        roots.push(store_root.to_path_buf());
    }
    let enrollment_matches_target = match (enrollment, target_identity_id) {
        (Some(enr), Some(tid)) => enr.device_identity_id == tid,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if enrollment_matches_target {
        if let Some(enr) = enrollment {
            if !enr.identity_store_root.as_os_str().is_empty()
                && !roots.iter().any(|r| r == &enr.identity_store_root)
            {
                roots.push(enr.identity_store_root.clone());
            }
        }
    }

    let mut target_filenames: Vec<String> = Vec::new();
    if enrollment_matches_target {
        if let Some(enr) = enrollment {
            if let Ok(digest_name) = identity_key_filename_for_enrollment(enr) {
                target_filenames.push(digest_name);
            }
            if !enr.device_identity_id.trim().is_empty() {
                target_filenames.push(format!("{}.key", enr.device_identity_id.trim()));
            }
        }
    }
    if let Some(tid) = target_identity_id {
        let trimmed = tid.trim();
        if !trimmed.is_empty() {
            let direct = format!("{trimmed}.key");
            if !target_filenames.contains(&direct) {
                target_filenames.push(direct);
            }
        }
    }

    if target_filenames.is_empty() {
        return Ok(0);
    }

    let mut purged = 0usize;
    for root in roots {
        let id_dir = root.join(IDENTITY_STORE_DIR_NAME);
        if !id_dir.exists() {
            continue;
        }
        for name in &target_filenames {
            let path = id_dir.join(name);
            if securely_zeroize_and_delete_file(&path)? {
                purged += 1;
            }
        }
    }
    Ok(purged)
}

/// RSK-02: Scoped DPAPI key purge defaulting to the enrollment's `device_identity_id`.
/// Use `purge_all_device_identity_keys` only for an explicit full local store wipe.
pub fn purge_device_identity_keys(
    store_root: &Path,
    enrollment: Option<&PersistedEnrollment>,
) -> Result<usize, ServiceError> {
    let target_id = enrollment.map(|e| e.device_identity_id.as_str());
    purge_device_identity_key_scoped(store_root, enrollment, target_id)
}

/// Explicit full-wipe helper: securely zeroizes and deletes ALL `device-identities-v1/*.key`
/// files under `store_root` (and any distinct root referenced by `enrollment`).
pub fn purge_all_device_identity_keys(
    store_root: &Path,
    enrollment: Option<&PersistedEnrollment>,
) -> Result<usize, ServiceError> {
    let mut roots = Vec::new();
    if !store_root.as_os_str().is_empty() {
        roots.push(store_root.to_path_buf());
    }
    if let Some(enr) = enrollment {
        if !enr.identity_store_root.as_os_str().is_empty()
            && !roots.iter().any(|r| r == &enr.identity_store_root)
        {
            roots.push(enr.identity_store_root.clone());
        }
    }

    let mut purged = 0usize;
    for root in roots {
        let id_dir = root.join(IDENTITY_STORE_DIR_NAME);
        let entries = match fs::read_dir(&id_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(ServiceError::fatal(
                    "IDENTITY_KEY_PURGE_FAILED",
                    format!("failed to enumerate {}: {e}", id_dir.display()),
                ))
            }
        };
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                ServiceError::fatal(
                    "IDENTITY_KEY_PURGE_FAILED",
                    format!("failed to read identity directory entry: {e}"),
                )
            })?;
            let path = entry.path();
            let is_key_file = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("key"));
            if is_key_file && securely_zeroize_and_delete_file(&path)? {
                purged += 1;
            }
        }
    }
    Ok(purged)
}

/// RSK-05: Exclusive single-instance lock rejecting duplicate Agent launch or duplicate
/// journal open. Uses both an in-process canonical-path registry and OS-level exclusivity
/// (Windows Named Mutex + exclusive share mode on Windows; `flock(LOCK_EX | LOCK_NB)` on Unix).
pub struct SingleInstanceGuard {
    canonical_lock_path: PathBuf,
    _lock_file: File,
    #[cfg(windows)]
    mutex_handle: windows_sys::Win32::Foundation::HANDLE,
}

// Safety: `SingleInstanceGuard` owns its OS handles exclusively and releases them once in `Drop`.
unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

static IN_PROCESS_LOCKS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn lock_registry() -> &'static Mutex<HashSet<PathBuf>> {
    IN_PROCESS_LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn instance_lock_path(journal_path: &Path) -> PathBuf {
    let mut os = journal_path.as_os_str().to_os_string();
    os.push(".instance.lock");
    PathBuf::from(os)
}

#[cfg(windows)]
fn windows_mutex_name(canonical_lock_path: &Path) -> Vec<u16> {
    let mut h = Sha256::new();
    h.update(b"aiagent-device-single-instance-v1");
    h.update(canonical_lock_path.to_string_lossy().as_bytes());
    let digest = hex_digest(&h.finalize());
    let name = format!("Local\\aiagent-device-service-{digest}");
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

impl SingleInstanceGuard {
    pub fn acquire(journal_path: &Path) -> Result<Self, ServiceError> {
        if journal_path.as_os_str().is_empty() || journal_path.is_dir() {
            return Err(ServiceError::fatal(
                "INVALID_JOURNAL_PATH",
                "journal path must be a non-empty file path",
            ));
        }
        if let Some(parent) = journal_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| {
                ServiceError::fatal(
                    "INSTANCE_LOCK_FAILED",
                    format!("failed to create journal directory: {e}"),
                )
            })?;
            restrict_path_owner_only(parent, true)
                .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;
        }

        let lock_path = instance_lock_path(journal_path);
        let canonical = lock_path
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .map(|p| p.join(lock_path.file_name().unwrap_or_default()))
            .unwrap_or_else(|| lock_path.clone());

        {
            let mut reg = lock_registry().lock().map_err(|_| {
                ServiceError::fatal("INSTANCE_LOCK_POISONED", "instance lock registry poisoned")
            })?;
            if !reg.insert(canonical.clone()) {
                return Err(ServiceError::fatal(
                    "INSTANCE_ALREADY_RUNNING",
                    "another device service instance already owns this journal",
                ));
            }
        }

        match Self::acquire_os_lock(&lock_path, &canonical) {
            Ok(guard) => Ok(guard),
            Err(err) => {
                if let Ok(mut reg) = lock_registry().lock() {
                    reg.remove(&canonical);
                }
                Err(err)
            }
        }
    }

    #[cfg(unix)]
    fn acquire_os_lock(lock_path: &Path, canonical: &Path) -> Result<Self, ServiceError> {
        use std::os::unix::io::AsRawFd;

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| {
                ServiceError::fatal(
                    "INSTANCE_LOCK_FAILED",
                    format!("failed to open instance lockfile: {e}"),
                )
            })?;
        restrict_path_owner_only(lock_path, false)
            .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;

        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let os_err = std::io::Error::last_os_error();
            return Err(ServiceError::fatal(
                "INSTANCE_ALREADY_RUNNING",
                format!("instance lockfile already held by another process: {os_err}"),
            ));
        }

        Ok(Self {
            canonical_lock_path: canonical.to_path_buf(),
            _lock_file: file,
        })
    }

    #[cfg(windows)]
    fn acquire_os_lock(lock_path: &Path, canonical: &Path) -> Result<Self, ServiceError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let wide_name = windows_mutex_name(canonical);
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, wide_name.as_ptr()) };
        if handle == 0 {
            return Err(ServiceError::fatal(
                "INSTANCE_LOCK_FAILED",
                format!("CreateMutexW failed: {}", std::io::Error::last_os_error()),
            ));
        }
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return Err(ServiceError::fatal(
                "INSTANCE_ALREADY_RUNNING",
                "Windows named mutex indicates another agent instance is already running",
            ));
        }

        // Also open the lockfile with share_mode(0) to reject duplicate journal opens.
        let file = match OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(lock_path)
        {
            Ok(f) => f,
            Err(e) => {
                unsafe {
                    CloseHandle(handle);
                }
                return Err(ServiceError::fatal(
                    "INSTANCE_ALREADY_RUNNING",
                    format!("exclusive journal lockfile unavailable: {e}"),
                ));
            }
        };
        restrict_path_owner_only(lock_path, false)
            .map_err(|e| ServiceError::fatal("ACL_ENFORCEMENT_FAILED", e))?;

        Ok(Self {
            canonical_lock_path: canonical.to_path_buf(),
            _lock_file: file,
            mutex_handle: handle,
        })
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(self._lock_file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::ReleaseMutex;
            unsafe {
                ReleaseMutex(self.mutex_handle);
                CloseHandle(self.mutex_handle);
            }
        }
        if let Ok(mut reg) = lock_registry().lock() {
            reg.remove(&self.canonical_lock_path);
        }
    }
}
