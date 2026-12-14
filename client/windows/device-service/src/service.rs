//! Core Tauri-independent `DeviceService` owning `DeviceCoreState`, `RuntimeSupervisor`,
//! `SingleInstanceGuard`, SQLite WAL `LocalJournal`, durable `PersistedServiceState`,
//! lock-free emergency stop, pairing, WSS connection lifecycle, and account/origin switching.

use crate::dto::{
    AuditQueryFilter, AuditQueryResult, DevicePermissions, DeviceSnapshot, JournalEntryDto,
    LocalPolicyInput, NativeExecConfigInput, PairingChallengeDto, PairingStartRequest,
    ProfileBoundEnrollmentPlan, QrPairingBundle, ScopeBindingKey, ServiceError,
    SessionBootstrapDto, StartupPreferences, TargetWindowDto,
};
use crate::lifecycle::InteractiveSessionGuard;
use crate::store::{
    constant_time_eq, decode_hex_exact, default_identity_store_root, default_journal_path,
    derive_https_origin, enrollment_file_path, generate_csprng_token, is_unconnected_endpoint,
    load_service_state, purge_device_identity_key_scoped, save_service_state,
    securely_zeroize_and_delete_file, validate_ca_pin_sha256, validate_wss_endpoint,
    write_enrollment_atomic, PersistedConnectionConfig, PersistedControlState, PersistedEnrollment,
    PersistedLocalPolicy, PersistedNativeDriverConfig, PersistedNativeExecConfig,
    PersistedPinnedBinary, PersistedServiceState, ScopedPersistedState, SingleInstanceGuard,
    DEFAULT_UNCONNECTED_ENDPOINT,
};
use crate::supervisor::{
    build_scope_from_enrollment, scope_binding_key_from_enrollment, sync_policy_to_driver_context,
    BoundWssEndpoint, EmergencyStopHandle, RuntimeSupervisor,
};
use aiagent_device_core::journal::EffectState;
use aiagent_device_core::pairing_session::{PairingBootstrap, PairingSession};
use aiagent_device_core::{
    ActionRequest, Agent, CloudGrant, ConnectionPhase, ControlRecord, Decision, LocalAdapters,
    LocalJournal, LocalPolicy, Scope, StartPermit, TlsAuthenticatedChannel,
};
#[cfg(any(test, debug_assertions, feature = "simulator-recovery"))]
use aiagent_device_core::{CloudPairingConfig, Fence};
use aiagent_device_drivers::authority_gate::{
    DriverRuntimeStatus, DriverScopeBinding, LocalJournalFence,
};
use aiagent_device_drivers::gateway_dispatch::{
    DispatchIdentity, GatewayControlHandle, GatewayDispatchHandler,
};
use aiagent_device_drivers::project_adb::{
    AdbAdapter, AdbConsent, BuildToolchainPins, PinnedBinary, TrustedProjectRoot,
};
use aiagent_device_drivers::runtime::{RealDriverContext, ScreenshotArtifactUploader};
use aiagent_device_drivers::wss_runtime::{
    DpapiIdentityProvider, GatewayWssRuntime, IdentityProvider, WssEndpointConfig,
    WssPairingClient, WssRuntimeEvent,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

/// Live authenticated Gateway Dispatch runtime binding connecting `DeviceCoreState` to
/// `GatewayDispatchHandler<LocalJournalFence>` + `RealDriverContext` + `aiagent-device-exec`.
pub type SharedGatewayHandler = Arc<Mutex<GatewayDispatchHandler<LocalJournalFence>>>;

struct GatewayRuntimeBinding {
    handler: SharedGatewayHandler,
    control: GatewayControlHandle,
    real_drivers_enabled: bool,
}

impl GatewayRuntimeBinding {
    fn is_online_and_active(&self) -> bool {
        self.real_drivers_enabled && self.control.is_online_and_active()
    }
}

struct PendingPairingState {
    session: PairingSession,
    enrollment: PersistedEnrollment,
}

fn default_audit() -> Vec<String> {
    vec!["DEVICE_SERVICE: 実デバイス未登録 / 外部操作は無効".into()]
}

fn effect_label(state: EffectState) -> &'static str {
    match state {
        EffectState::Started => "STARTED",
        EffectState::CompletedLocal => "COMPLETED_LOCAL",
        EffectState::Failed => "FAILED",
        EffectState::Unknown => "UNKNOWN",
    }
}

fn phase_label(phase: ConnectionPhase) -> &'static str {
    match phase {
        ConnectionPhase::Unpaired => "UNPAIRED",
        ConnectionPhase::PairedOffline => "PAIRED_OFFLINE",
        ConnectionPhase::Online => "ONLINE",
        ConnectionPhase::OnlineMock => "ONLINE_MOCK",
        ConnectionPhase::Stale => "STALE",
        ConnectionPhase::Revoked => "REVOKED",
    }
}

fn build_channel_label() -> &'static str {
    if cfg!(debug_assertions) {
        "DEVELOPMENT_UNSIGNED"
    } else {
        "PRODUCTION"
    }
}

/// Returns the authenticated OS user identity sourced strictly from the Windows kernel token SID
/// on Windows (never from spoofable `USERNAME`/`USER` environment variables).
pub fn current_os_user_identity() -> String {
    #[cfg(target_os = "windows")]
    {
        aiagent_device_core::security::current_user_sid()
            .unwrap_or_else(|_| "os-sid-unavailable".to_owned())
    }
    #[cfg(not(target_os = "windows"))]
    {
        "non-windows-test-user".to_owned()
    }
}

pub fn default_local_scope() -> Scope {
    Scope {
        os_user: current_os_user_identity(),
        tenant_id: "unpaired-tenant".into(),
        owner_user_id: "unpaired-owner".into(),
        device_identity_id: "unpaired-device-identity".into(),
        device_id: "unpaired-device".into(),
    }
}

fn local_policy_to_persisted(
    policy: &LocalPolicy,
    extended: &PersistedLocalPolicy,
) -> PersistedLocalPolicy {
    let mut desktop_apps: Vec<String> = policy.desktop_apps.iter().cloned().collect();
    desktop_apps.sort();
    let mut browser_origins: Vec<String> = policy.browser_origins.iter().cloned().collect();
    browser_origins.sort();
    PersistedLocalPolicy {
        desktop_apps,
        browser_origins,
        allow_mock_build: policy.allow_mock_build,
        allow_mock_android: policy.allow_mock_android,
        allow_file_read: extended.allow_file_read,
        allow_file_write: extended.allow_file_write,
        allow_browser_relay: extended.allow_browser_relay,
        require_confirmation_for_destructive: extended.require_confirmation_for_destructive,
        allowed_workspace_roots: extended.allowed_workspace_roots.clone(),
        allow_screen_capture_opt_in: extended.allow_screen_capture_opt_in,
        allow_desktop_input_opt_in: extended.allow_desktop_input_opt_in,
    }
}

fn apply_persisted_native_exec_to_driver(
    persisted: &PersistedNativeExecConfig,
    driver_ctx: &mut RealDriverContext,
) {
    driver_ctx.config.native_exec.enabled = persisted.enabled;
    driver_ctx.config.native_exec.cache_enabled = persisted.cache_enabled;
    if persisted.cache_max_bytes > 0 {
        driver_ctx.config.native_exec.max_cache_bytes =
            usize::try_from(persisted.cache_max_bytes).unwrap_or(usize::MAX);
    }
    if persisted.cache_max_entries > 0 {
        driver_ctx.config.native_exec.max_cache_entries = persisted.cache_max_entries as usize;
    }
    driver_ctx.config.native_exec.watch_filesystem = persisted.watch_filesystem;
    if persisted.max_concurrent_jobs > 0 {
        driver_ctx.config.native_exec.max_concurrency = persisted.max_concurrent_jobs as usize;
    }
    if persisted.timeout_secs > 0 {
        driver_ctx.config.native_exec.default_timeout_ms =
            persisted.timeout_secs.saturating_mul(1000);
    }
    if persisted.max_output_bytes > 0 {
        driver_ctx.config.native_exec.max_output_bytes =
            usize::try_from(persisted.max_output_bytes).unwrap_or(usize::MAX);
    }
    if !persisted.encoding_mode.trim().is_empty() {
        driver_ctx.config.native_exec.encoding_mode = persisted.encoding_mode.clone();
    }
    driver_ctx.build_workspace = match (&persisted.workspace_id, &persisted.workspace_root) {
        (Some(ws_id), Some(root)) if !ws_id.trim().is_empty() && !root.trim().is_empty() => {
            TrustedProjectRoot::open_permitted(
                ws_id.trim().to_owned(),
                Path::new(root.trim()),
                false,
            )
            .ok()
        }
        _ => None,
    };
    if driver_ctx.config.native_exec.enabled && driver_ctx.build_workspace.is_none() {
        // Fail closed if persisted workspace root no longer exists or fails symlink checks.
        driver_ctx.config.native_exec.enabled = false;
    }
    driver_ctx.rebuild_workspace_cache();
}

fn to_pinned_binary(p: &PersistedPinnedBinary) -> Option<PinnedBinary> {
    let path = p.path.trim();
    let sha = p.expected_sha256.trim().to_ascii_lowercase();
    if path.is_empty()
        || sha.len() != 64
        || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let pin = PinnedBinary {
        path: PathBuf::from(path),
        expected_sha256: sha,
    };
    pin.verify().ok()?;
    Some(pin)
}

/// R9-05: Applies all 5 persisted native driver configs into `RealDriverContext`.
/// Unconfigured or hash-invalid drivers are cleared (`None`) so they are never advertised.
pub(crate) fn apply_persisted_native_drivers_to_driver(
    persisted: &PersistedNativeDriverConfig,
    local_policy: &PersistedLocalPolicy,
    persisted_native_exec: &PersistedNativeExecConfig,
    driver_ctx: &mut RealDriverContext,
) {
    // 1. Desktop Capture & Input Consent
    driver_ctx.capture_consent.allow_enumerate = persisted.desktop_allow_enumerate;
    driver_ctx.capture_consent.allow_capture_roi =
        persisted.desktop_allow_capture_roi && local_policy.allow_screen_capture_opt_in;
    driver_ctx.capture_consent.allow_ocr = persisted.desktop_allow_ocr;
    driver_ctx.capture_consent.allow_save = persisted.desktop_allow_save;
    driver_ctx.capture_consent.allow_cloud_send = persisted.desktop_allow_cloud_send;
    driver_ctx.desktop_input_consent.allow_input =
        persisted.desktop_allow_input && local_policy.allow_desktop_input_opt_in;
    driver_ctx.win32_targets.allowed_window_generations.clear();
    for gen_id in &persisted.desktop_allowed_window_generations {
        let _ = driver_ctx.win32_targets.allow_window_generation(gen_id);
    }

    // 2. CUA Binary Pin & Policy
    driver_ctx.cua_binary = persisted.cua_binary.as_ref().and_then(to_pinned_binary);
    driver_ctx
        .cua_policy
        .desktop_targets
        .allowed_process_names
        .clear();
    for proc_name in &persisted.cua_allowed_process_names {
        let _ = driver_ctx
            .cua_policy
            .desktop_targets
            .allow_process(proc_name);
    }
    driver_ctx.cua_policy.allow_screenshot_in_inspect = persisted.cua_allow_screenshot_in_inspect;
    driver_ctx.cua_policy.allow_foreground_escalation = persisted.cua_allow_foreground_escalation;

    // 3. Chrome Native Host Pin & Origin/Extension Policy
    driver_ctx.chrome_binary = persisted
        .chrome_host_binary
        .as_ref()
        .and_then(to_pinned_binary);
    driver_ctx.chrome_policy.allowed_extension_ids.clear();
    for ext_id in &persisted.chrome_allowed_extension_ids {
        let _ = driver_ctx.chrome_policy.allow_extension_id(ext_id);
    }
    driver_ctx.chrome_policy.allowed_origins.clear();
    for origin in &local_policy.browser_origins {
        let _ = driver_ctx.chrome_policy.allow_origin(origin);
    }
    for origin in &persisted.chrome_allowed_origins {
        let _ = driver_ctx.chrome_policy.allow_origin(origin);
    }
    let allowed_exts = driver_ctx.chrome_policy.allowed_extension_ids.clone();
    let allowed_orgs = driver_ctx.chrome_policy.allowed_origins.clone();
    driver_ctx
        .chrome_policy
        .allowed_tabs
        .retain(|t| allowed_exts.contains(&t.extension_id) && allowed_orgs.contains(&t.origin));
    driver_ctx.chrome_policy.user_cancelled = persisted.chrome_user_cancelled;

    // 4. Build Toolchain Pins & Workspace Trust
    driver_ctx.build_pins = BuildToolchainPins {
        cargo: persisted
            .build_cargo_pin
            .as_ref()
            .and_then(to_pinned_binary),
        gradle: persisted
            .build_gradle_pin
            .as_ref()
            .and_then(to_pinned_binary),
        git: persisted.build_git_pin.as_ref().and_then(to_pinned_binary),
    };
    if let (Some(ws_id), Some(root)) = (
        &persisted_native_exec.workspace_id,
        &persisted_native_exec.workspace_root,
    ) {
        if !ws_id.trim().is_empty() && !root.trim().is_empty() {
            driver_ctx.build_workspace = TrustedProjectRoot::open_permitted(
                ws_id.trim().to_owned(),
                Path::new(root.trim()),
                persisted.workspace_trusted_for_build,
            )
            .ok();
        }
    }

    // 5. ADB Binary Pin & Device/Package Consent
    driver_ctx.adb_adapter = persisted
        .adb_binary
        .as_ref()
        .and_then(to_pinned_binary)
        .map(|adb_pin| AdbAdapter { adb_pin });
    let mut adb_consent = AdbConsent {
        allow_list: persisted.adb_allow_list,
        allow_install: persisted.adb_allow_install,
        allow_launch: persisted.adb_allow_launch,
        allow_logcat: persisted.adb_allow_logcat,
        ..AdbConsent::default()
    };
    for serial in &persisted.adb_allowed_serials {
        let _ = adb_consent.allow_serial(serial);
    }
    for pkg in &persisted.adb_allowed_packages {
        if let Some(apk_sha) = persisted.adb_approved_apk_digests.get(pkg) {
            let _ = adb_consent.allow_package_with_apk(pkg, apk_sha);
        } else if aiagent_device_drivers::project_adb::valid_android_package(pkg) {
            adb_consent.allowed_packages.insert(pkg.clone());
        }
    }
    driver_ctx.adb_consent = adb_consent;
}

fn persisted_to_local_policy(
    persisted: &PersistedLocalPolicy,
) -> Result<LocalPolicy, ServiceError> {
    let mut policy = LocalPolicy::default();
    for app in &persisted.desktop_apps {
        let trimmed = app.trim();
        if !trimmed.is_empty() {
            policy
                .allow_desktop(trimmed)
                .map_err(|e| ServiceError::recoverable("INVALID_DESKTOP_APP_POLICY", e))?;
        }
    }
    for origin in &persisted.browser_origins {
        let trimmed = origin.trim();
        if !trimmed.is_empty() {
            policy
                .allow_browser_origin(trimmed)
                .map_err(|e| ServiceError::recoverable("INVALID_BROWSER_ORIGIN_POLICY", e))?;
        }
    }
    #[cfg(not(debug_assertions))]
    if persisted.allow_mock_build || persisted.allow_mock_android {
        return Err(ServiceError::recoverable(
            "MOCK_DRIVERS_FORBIDDEN_IN_RELEASE",
            "mock build/android drivers are forbidden in release builds",
        ));
    }
    policy.allow_mock_build = persisted.allow_mock_build;
    policy.allow_mock_android = persisted.allow_mock_android;
    Ok(policy)
}

/// Internal state machine owned by `DeviceService`.
pub struct DeviceCoreState {
    pub scope: Scope,
    pub active_scope_key: Option<ScopeBindingKey>,
    pub server_endpoint: String,
    pub ca_pin_sha256: Option<String>,
    pub journal_path: PathBuf,
    pub phase: ConnectionPhase,
    pub policy: LocalPolicy,
    pub extended_policy: PersistedLocalPolicy,
    pub persisted_native_exec: PersistedNativeExecConfig,
    pub persisted_native_drivers: PersistedNativeDriverConfig,
    pub driver_ctx: RealDriverContext,
    gateway_runtime: Option<GatewayRuntimeBinding>,
    pub capability_revision: u64,
    last_advertised_capabilities: Vec<&'static str>,
    pub target_windows: Vec<TargetWindowDto>,
    pub grant_expires_at_ms: Option<String>,
    pub journal_history: Vec<JournalEntryDto>,
    pub journal: Option<LocalJournal>,
    pub agent: Option<Agent<TlsAuthenticatedChannel, LocalAdapters>>,
    pub pending_admitted: Option<(ActionRequest, CloudGrant, StartPermit, u64)>,
    pub paused: bool,
    pub stopped: bool,
    pub revoked: bool,
    pub audit: Vec<String>,
    pub init_error: Option<ServiceError>,
    pub control_persisted: bool,
    pub startup_prefs: StartupPreferences,
    scope_states: BTreeMap<String, ScopedPersistedState>,
    ipc_token: String,
    ipc_session_claimed: bool,
    emergency_stopped: Arc<AtomicBool>,
}

impl DeviceCoreState {
    fn open_in_with_emergency(path: &Path, emergency_stopped: Arc<AtomicBool>) -> Self {
        let mut scope = default_local_scope();
        let ipc_token = match generate_csprng_token() {
            Ok(tok) => tok,
            Err(err) => {
                emergency_stopped.store(true, Ordering::SeqCst);
                return Self::fail_closed(
                    scope,
                    path.to_path_buf(),
                    err,
                    String::new(),
                    emergency_stopped,
                );
            }
        };

        // Load and strictly validate persisted service-state.json BEFORE opening journal.db
        // so that (a) corrupted security fields fail closed (P2-3) and (b) persisted active_scope
        // is used to open the matching journal namespace (P2-7).
        let persisted_opt = match load_service_state(path) {
            Ok(opt) => opt,
            Err(err) => {
                emergency_stopped.store(true, Ordering::SeqCst);
                return Self::fail_closed(
                    scope,
                    path.to_path_buf(),
                    err,
                    ipc_token,
                    emergency_stopped,
                );
            }
        };

        let mut policy = LocalPolicy::default();
        let mut extended_policy = PersistedLocalPolicy::default();
        let mut persisted_native_exec = PersistedNativeExecConfig::default();
        let mut persisted_native_drivers = PersistedNativeDriverConfig::default();
        let mut driver_ctx = RealDriverContext::default();
        let mut server_endpoint = DEFAULT_UNCONNECTED_ENDPOINT.to_owned();
        let mut ca_pin_sha256 = None;
        let mut startup_prefs = StartupPreferences::default();
        let mut active_scope_key = None;
        let mut scope_states = BTreeMap::new();
        let mut persisted_paused = false;
        let mut persisted_stopped = false;
        let mut persisted_revoked = false;

        if let Some(ps) = persisted_opt {
            let validated: Result<(), ServiceError> = (|| {
                if !is_unconnected_endpoint(&ps.connection.server_endpoint) {
                    server_endpoint = validate_wss_endpoint(&ps.connection.server_endpoint)?;
                }
                if let Some(pin) = ps.connection.ca_pin_sha256.as_deref() {
                    ca_pin_sha256 = validate_ca_pin_sha256(pin)?;
                }
                let loaded_policy = persisted_to_local_policy(&ps.local_policy)?;
                sync_policy_to_driver_context(&loaded_policy, &mut driver_ctx)?;
                policy = loaded_policy;
                extended_policy = ps.local_policy.clone();
                persisted_native_exec = ps.native_exec.clone();
                persisted_native_drivers = ps.native_drivers.clone();
                apply_persisted_native_exec_to_driver(&persisted_native_exec, &mut driver_ctx);
                apply_persisted_native_drivers_to_driver(
                    &persisted_native_drivers,
                    &extended_policy,
                    &persisted_native_exec,
                    &mut driver_ctx,
                );
                Ok(())
            })();
            if let Err(err) = validated {
                emergency_stopped.store(true, Ordering::SeqCst);
                return Self::fail_closed(
                    scope,
                    path.to_path_buf(),
                    err,
                    ipc_token,
                    emergency_stopped,
                );
            }
            startup_prefs = ps.startup_prefs;
            active_scope_key = ps.active_scope;
            scope_states = ps.scope_states;
            persisted_paused = ps.control.paused;
            persisted_stopped = ps.control.stopped;
            persisted_revoked = ps.control.revoked;
        }

        if let Some(ref active_key) = active_scope_key {
            let enr_id = std::fs::read_to_string(enrollment_file_path(path))
                .ok()
                .and_then(|raw| serde_json::from_str::<PersistedEnrollment>(&raw).ok())
                .filter(|enr| {
                    enr.tenant_id == active_key.tenant_id
                        && enr.owner_user_id == active_key.owner_id
                        && enr.device_id == active_key.device_id
                })
                .map(|enr| enr.device_identity_id)
                .unwrap_or_else(|| default_local_scope().device_identity_id);
            scope = active_key.to_core_scope(enr_id);
        }

        let journal_open = LocalJournal::open(path, &scope).and_then(|j| {
            let rec = j.load_control(default_audit())?;
            let effects = j.list_effects()?;
            Ok((j, rec, effects))
        });

        match journal_open {
            Ok((journal, rec, effects)) => {
                let journal_history: Vec<JournalEntryDto> = effects
                    .into_iter()
                    .map(|(intent_id, state)| JournalEntryDto {
                        intent_id,
                        state: effect_label(state).to_owned(),
                        requires_reconfirmation: matches!(
                            state,
                            EffectState::Unknown | EffectState::Started
                        ),
                    })
                    .collect();
                let has_unknown = journal_history.iter().any(|e| e.requires_reconfirmation);
                let effective_revoked = rec.revoked || persisted_revoked;
                let effective_stopped = rec.stopped || persisted_stopped || effective_revoked;
                let effective_paused = effective_stopped || persisted_paused || has_unknown;

                if effective_stopped {
                    emergency_stopped.store(true, Ordering::SeqCst);
                }

                let phase = if effective_revoked {
                    ConnectionPhase::Revoked
                } else if !is_unconnected_endpoint(&server_endpoint) {
                    ConnectionPhase::PairedOffline
                } else {
                    ConnectionPhase::Unpaired
                };

                let mut state = Self {
                    scope,
                    active_scope_key,
                    server_endpoint,
                    ca_pin_sha256,
                    journal_path: path.to_path_buf(),
                    phase,
                    policy,
                    extended_policy,
                    persisted_native_exec,
                    persisted_native_drivers,
                    driver_ctx,
                    gateway_runtime: None,
                    capability_revision: 0,
                    last_advertised_capabilities: Vec::new(),
                    target_windows: Vec::new(),
                    grant_expires_at_ms: None,
                    journal_history,
                    journal: Some(journal),
                    agent: None,
                    pending_admitted: None,
                    paused: effective_paused,
                    stopped: effective_stopped,
                    revoked: effective_revoked,
                    audit: rec.audit,
                    init_error: None,
                    // RSK-04: Hydrate control_persisted accurately from healthy durable store.
                    control_persisted: true,
                    startup_prefs,
                    scope_states,
                    ipc_token,
                    ipc_session_claimed: false,
                    emergency_stopped,
                }
                .with_synced_initial_capabilities();

                // Ensure durable state file exists on disk so startup hydration is always backed.
                if let Err(err) = state.persist_service_state_only() {
                    state.control_persisted = false;
                    state.paused = true;
                    state.stopped = true;
                    state.init_error = Some(err);
                }
                state
            }
            Err(err) => {
                emergency_stopped.store(true, Ordering::SeqCst);
                Self::fail_closed(
                    scope,
                    path.to_path_buf(),
                    ServiceError::fatal("JOURNAL_UNAVAILABLE", err),
                    ipc_token,
                    emergency_stopped,
                )
            }
        }
    }

    fn fail_closed(
        scope: Scope,
        journal_path: PathBuf,
        err: ServiceError,
        ipc_token: String,
        emergency_stopped: Arc<AtomicBool>,
    ) -> Self {
        Self {
            scope,
            active_scope_key: None,
            server_endpoint: DEFAULT_UNCONNECTED_ENDPOINT.to_owned(),
            ca_pin_sha256: None,
            journal_path,
            phase: ConnectionPhase::Unpaired,
            policy: LocalPolicy::default(),
            extended_policy: PersistedLocalPolicy::default(),
            persisted_native_exec: PersistedNativeExecConfig::default(),
            persisted_native_drivers: PersistedNativeDriverConfig::default(),
            driver_ctx: RealDriverContext::default(),
            gateway_runtime: None,
            capability_revision: 0,
            last_advertised_capabilities: Vec::new(),
            target_windows: Vec::new(),
            grant_expires_at_ms: None,
            journal_history: Vec::new(),
            journal: None,
            agent: None,
            pending_admitted: None,
            paused: true,
            stopped: true,
            revoked: false,
            audit: vec![format!("JOURNAL_UNAVAILABLE: fail-closed ({err})")],
            init_error: Some(err),
            control_persisted: false,
            startup_prefs: StartupPreferences::default(),
            scope_states: BTreeMap::new(),
            ipc_token,
            ipc_session_claimed: false,
            emergency_stopped,
        }
        .with_synced_initial_capabilities()
    }

    fn with_synced_initial_capabilities(mut self) -> Self {
        self.last_advertised_capabilities = self.capabilities();
        self
    }

    fn is_effectively_stopped(&self) -> bool {
        self.stopped || self.emergency_stopped.load(Ordering::SeqCst)
    }

    pub fn claim_ipc_session(
        &mut self,
        window_label: &str,
    ) -> Result<SessionBootstrapDto, ServiceError> {
        if window_label != "main" {
            return Err(ServiceError::recoverable(
                "IPC_INVALID_WINDOW",
                "only the main window may claim an IPC session",
            ));
        }
        if self.ipc_token.is_empty() {
            return Err(ServiceError::fatal(
                "CSPRNG_UNAVAILABLE",
                "IPC session token unavailable",
            ));
        }
        if self.ipc_session_claimed {
            return Err(ServiceError::recoverable(
                "IPC_SESSION_ALREADY_CLAIMED",
                "IPC session has already been claimed",
            ));
        }
        self.ipc_session_claimed = true;
        Ok(SessionBootstrapDto {
            ipc_token: self.ipc_token.clone(),
            snapshot: self.snapshot(),
        })
    }

    pub fn authorize_ipc(&self, window_label: &str, token: &str) -> Result<(), ServiceError> {
        if window_label != "main" {
            return Err(ServiceError::recoverable(
                "IPC_INVALID_WINDOW",
                "unauthorized window label",
            ));
        }
        if !self.ipc_session_claimed || !constant_time_eq(&self.ipc_token, token) {
            return Err(ServiceError::recoverable(
                "IPC_UNAUTHORIZED",
                "missing or invalid IPC session token",
            ));
        }
        Ok(())
    }

    pub fn refresh_journal_history(&mut self) {
        if let Some(journal) = self.journal.as_ref() {
            if let Ok(effects) = journal.list_effects() {
                self.journal_history = effects
                    .into_iter()
                    .map(|(intent_id, state)| JournalEntryDto {
                        intent_id,
                        state: effect_label(state).to_owned(),
                        requires_reconfirmation: matches!(
                            state,
                            EffectState::Unknown | EffectState::Started
                        ),
                    })
                    .collect();
            }
        }
    }

    pub fn has_unresolved_unknown(&self) -> bool {
        self.journal_history
            .iter()
            .any(|entry| entry.requires_reconfirmation)
    }

    fn current_scoped_state(&self) -> ScopedPersistedState {
        ScopedPersistedState {
            connection: PersistedConnectionConfig {
                server_endpoint: self.server_endpoint.clone(),
                ca_pin_sha256: self.ca_pin_sha256.clone(),
            },
            local_policy: local_policy_to_persisted(&self.policy, &self.extended_policy),
            native_exec: self.persisted_native_exec.clone(),
            native_drivers: self.persisted_native_drivers.clone(),
            control: PersistedControlState {
                paused: self.paused,
                stopped: self.is_effectively_stopped(),
                revoked: self.revoked,
            },
            startup_prefs: self.startup_prefs.clone(),
        }
    }

    fn persist_service_state_only(&mut self) -> Result<(), ServiceError> {
        if self.journal_path.as_os_str().is_empty() {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal path is not configured",
            ));
        }
        if let Some(ref key) = self.active_scope_key {
            self.scope_states
                .insert(key.storage_key(), self.current_scoped_state());
        }
        let persisted = PersistedServiceState {
            version: 1,
            connection: PersistedConnectionConfig {
                server_endpoint: self.server_endpoint.clone(),
                ca_pin_sha256: self.ca_pin_sha256.clone(),
            },
            local_policy: local_policy_to_persisted(&self.policy, &self.extended_policy),
            native_exec: self.persisted_native_exec.clone(),
            native_drivers: self.persisted_native_drivers.clone(),
            control: PersistedControlState {
                paused: self.paused,
                stopped: self.is_effectively_stopped(),
                revoked: self.revoked,
            },
            startup_prefs: self.startup_prefs.clone(),
            active_scope: self.active_scope_key.clone(),
            scope_states: self.scope_states.clone(),
        };
        save_service_state(&self.journal_path, &persisted)
    }

    pub fn persist_control(&mut self) -> Result<(), ServiceError> {
        self.control_persisted = false;
        let stopped = self.is_effectively_stopped();
        let Some(journal) = self.journal.as_mut() else {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "local journal is unavailable",
            ));
        };
        journal
            .save_control(&ControlRecord {
                stopped,
                revoked: self.revoked,
                audit: self.audit.clone(),
            })
            .map_err(|e| ServiceError::fatal("JOURNAL_PERSIST_FAILED", e))?;
        self.persist_service_state_only()?;
        self.control_persisted = true;
        Ok(())
    }

    pub fn pause_local(&mut self) -> Result<(), ServiceError> {
        self.paused = true;
        self.driver_ctx.trigger_local_stop();
        if let Some(rt) = self.gateway_runtime.as_ref() {
            rt.control.set_paused(true);
            if let Ok(mut h) = rt.handler.try_lock() {
                h.set_paused(true);
            }
        }
        self.sync_capabilities();
        self.audit
            .push("LOCAL_PAUSE: 新規ローカル操作を一時停止".into());
        if let Err(err) = self.persist_control() {
            self.stopped = true;
            self.revoked = true;
            self.emergency_stopped.store(true, Ordering::SeqCst);
            self.phase = ConnectionPhase::Revoked;
            if let Some(rt) = self.gateway_runtime.as_ref() {
                rt.control.trigger_revoke();
            }
            self.sync_capabilities();
            return Err(err);
        }
        Ok(())
    }

    pub fn resume_local(&mut self) -> Result<(), ServiceError> {
        if self.is_effectively_stopped() || self.revoked || self.init_error.is_some() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "cannot resume while stopped, revoked, or unavailable",
            ));
        }
        if !self.control_persisted {
            return Err(ServiceError::recoverable(
                "CONTROL_NOT_PERSISTED",
                "durable control state is not confirmed persisted",
            ));
        }
        self.refresh_journal_history();
        if self.has_unresolved_unknown() {
            return Err(ServiceError::recoverable(
                "UNKNOWN_OPERATIONS_REQUIRE_CONFIRMATION",
                "unresolved UNKNOWN operations require explicit user confirmation",
            ));
        }
        if let Some(rt) = self.gateway_runtime.as_ref() {
            match rt.handler.try_lock() {
                Ok(mut h) => {
                    h.set_paused(false);
                    if h.status.paused || h.status.stopped || h.status.revoked || !h.status.online {
                        return Err(ServiceError::recoverable(
                            "GATEWAY_RUNTIME_NOT_RESUMABLE",
                            "gateway runtime is offline, stopped, or revoked",
                        ));
                    }
                    self.driver_ctx.cancel_token = h.context.cancel_token.clone();
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(ServiceError::recoverable(
                        "DISPATCH_IN_FLIGHT_RETRY",
                        "dispatch is in flight; retry resume shortly",
                    ));
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(ServiceError::fatal(
                        "DISPATCH_HANDLER_POISONED",
                        "gateway dispatch handler mutex poisoned",
                    ));
                }
            }
        } else {
            self.driver_ctx.reset_cancel_token();
        }
        self.paused = false;
        self.sync_capabilities();
        self.audit.push("LOCAL_RESUME: 一時停止を解除".into());
        self.persist_control()
    }

    pub fn stop_local_emergency(&mut self) -> Result<(), ServiceError> {
        self.emergency_stopped.store(true, Ordering::SeqCst);
        self.driver_ctx.trigger_local_stop();
        if let Some(rt) = self.gateway_runtime.as_ref() {
            rt.control.trigger_local_stop();
            if let Ok(mut h) = rt.handler.try_lock() {
                h.trigger_local_stop();
            }
        }
        if !self.stopped {
            self.control_persisted = false;
            self.paused = true;
            self.stopped = true;
            if let Some(agent) = self.agent.as_mut() {
                if let Err(err) = agent.stop() {
                    self.revoked = true;
                    self.phase = ConnectionPhase::Revoked;
                    if let Some(rt) = self.gateway_runtime.as_ref() {
                        rt.control.trigger_revoke();
                    }
                    self.sync_capabilities();
                    return Err(ServiceError::fatal("AGENT_STOP_FAILED", err));
                }
            }
            self.sync_capabilities();
            self.audit
                .push("LOCAL_STOP: 緊急停止により新規操作を遮断".into());
        }
        if let Err(err) = self.persist_control() {
            self.revoked = true;
            self.phase = ConnectionPhase::Revoked;
            if let Some(rt) = self.gateway_runtime.as_ref() {
                rt.control.trigger_revoke();
            }
            self.sync_capabilities();
            return Err(err);
        }
        Ok(())
    }

    pub fn revoke_local_device(&mut self) -> Result<(), ServiceError> {
        self.emergency_stopped.store(true, Ordering::SeqCst);
        self.driver_ctx.trigger_local_stop();
        if let Some(rt) = self.gateway_runtime.as_ref() {
            rt.control.trigger_revoke();
            if let Ok(mut h) = rt.handler.try_lock() {
                h.trigger_revoke();
            }
        }
        if !self.revoked {
            self.control_persisted = false;
            self.paused = true;
            self.stopped = true;
            self.revoked = true;
            self.phase = ConnectionPhase::Revoked;
            self.sync_capabilities();
            if let Some(agent) = self.agent.as_mut() {
                agent
                    .revoke()
                    .map_err(|e| ServiceError::fatal("AGENT_REVOKE_FAILED", e))?;
            }
            self.audit
                .push("LOCAL_REVOKE: 端末ペアリング・ローカル操作を恒久無効化".into());
        }
        self.persist_control()
    }

    pub fn confirm_unknown_intent(
        &mut self,
        intent_id: &str,
        confirmed_applied: bool,
    ) -> Result<(), ServiceError> {
        if self.init_error.is_some() {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal is unavailable",
            ));
        }
        let target_state = if confirmed_applied {
            EffectState::CompletedLocal
        } else {
            EffectState::Failed
        };
        let Some(journal) = self.journal.as_mut() else {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal is unavailable",
            ));
        };
        journal
            .confirm_unknown_effect(intent_id, target_state)
            .map_err(|e| ServiceError::recoverable("UNKNOWN_CONFIRM_FAILED", e))?;
        self.refresh_journal_history();
        self.sync_capabilities();
        self.audit.push(format!(
            "UNKNOWN_CONFIRMED: intent={} resolution={}",
            intent_id,
            if confirmed_applied {
                "APPLIED"
            } else {
                "NOT_APPLIED"
            }
        ));
        self.persist_control()
    }

    /// RSK-03: Validates and persists both `server_endpoint` and `ca_pin_sha256`.
    pub fn configure_connection(
        &mut self,
        endpoint: String,
        ca_pin_sha256: String,
    ) -> Result<(), ServiceError> {
        if self.revoked || self.init_error.is_some() {
            return Err(ServiceError::recoverable(
                "DEVICE_REVOKED_OR_UNAVAILABLE",
                "device is revoked or unavailable",
            ));
        }
        let ep = validate_wss_endpoint(&endpoint)?;
        let parsed_pin = validate_ca_pin_sha256(&ca_pin_sha256)?;
        self.server_endpoint = ep.clone();
        self.ca_pin_sha256 = parsed_pin.clone();
        if !self.journal_path.as_os_str().is_empty() {
            let enr_path = enrollment_file_path(&self.journal_path);
            if let Ok(raw) = std::fs::read_to_string(&enr_path) {
                if let Ok(mut enr) = serde_json::from_str::<PersistedEnrollment>(&raw) {
                    enr.ca_pin_sha256 = parsed_pin;
                    write_enrollment_atomic(&enr_path, &enr)?;
                }
            }
        }
        self.audit
            .push(format!("DEV_CONNECTION_CONFIGURED: endpoint={ep}"));
        self.persist_control()
    }

    /// RSK-03: Validates, persists, and syncs `desktop_apps` and `browser_origins` into
    /// both `RealDriverContext` and any attached live `GatewayDispatchHandler`.
    pub fn configure_local_policy(&mut self, input: LocalPolicyInput) -> Result<(), ServiceError> {
        if self.is_effectively_stopped() || self.revoked || self.init_error.is_some() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "cannot update local policy while stopped or revoked",
            ));
        }
        let mut next_policy = LocalPolicy::default();
        for app in input.allowed_desktop_apps {
            let trimmed = app.trim();
            if !trimmed.is_empty() {
                next_policy
                    .allow_desktop(trimmed)
                    .map_err(|e| ServiceError::recoverable("INVALID_DESKTOP_APP_POLICY", e))?;
            }
        }
        for origin in input.allowed_browser_origins {
            let trimmed = origin.trim();
            if !trimmed.is_empty() {
                next_policy
                    .allow_browser_origin(trimmed)
                    .map_err(|e| ServiceError::recoverable("INVALID_BROWSER_ORIGIN_POLICY", e))?;
            }
        }
        #[cfg(not(debug_assertions))]
        if input.allow_mock_build || input.allow_mock_android {
            return Err(ServiceError::recoverable(
                "MOCK_DRIVERS_FORBIDDEN_IN_RELEASE",
                "mock build/android drivers are forbidden in release builds",
            ));
        }
        next_policy.allow_mock_build = input.allow_mock_build;
        next_policy.allow_mock_android = input.allow_mock_android;

        // Validate against driver policies before mutating live state.
        let mut preview_ctx = RealDriverContext {
            win32_targets: self.driver_ctx.win32_targets.clone(),
            chrome_policy: self.driver_ctx.chrome_policy.clone(),
            ..Default::default()
        };
        sync_policy_to_driver_context(&next_policy, &mut preview_ctx)?;

        let next_extended_policy = PersistedLocalPolicy {
            desktop_apps: next_policy.desktop_apps.iter().cloned().collect(),
            browser_origins: next_policy.browser_origins.iter().cloned().collect(),
            allow_mock_build: next_policy.allow_mock_build,
            allow_mock_android: next_policy.allow_mock_android,
            allow_file_read: input.allow_file_read,
            allow_file_write: input.allow_file_write,
            allow_browser_relay: input.allow_browser_relay,
            require_confirmation_for_destructive: input.require_confirmation_for_destructive,
            allowed_workspace_roots: input.allowed_workspace_roots,
            allow_screen_capture_opt_in: input.allow_screen_capture_opt_in,
            allow_desktop_input_opt_in: input.allow_desktop_input_opt_in,
        };
        if let Some(rt) = self.gateway_runtime.as_ref() {
            match rt.handler.try_lock() {
                Ok(mut h) => {
                    sync_policy_to_driver_context(&next_policy, &mut h.context)?;
                    apply_persisted_native_drivers_to_driver(
                        &self.persisted_native_drivers,
                        &next_extended_policy,
                        &self.persisted_native_exec,
                        &mut h.context,
                    );
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(ServiceError::recoverable(
                        "DISPATCH_IN_FLIGHT_RETRY",
                        "dispatch is in flight; retry policy update shortly",
                    ));
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(ServiceError::fatal(
                        "DISPATCH_HANDLER_POISONED",
                        "gateway dispatch handler mutex poisoned",
                    ));
                }
            }
        }

        self.driver_ctx.win32_targets = preview_ctx.win32_targets;
        self.driver_ctx.chrome_policy = preview_ctx.chrome_policy;
        self.policy = next_policy;
        self.extended_policy = next_extended_policy;
        apply_persisted_native_drivers_to_driver(
            &self.persisted_native_drivers,
            &self.extended_policy,
            &self.persisted_native_exec,
            &mut self.driver_ctx,
        );
        self.sync_capabilities();
        self.audit.push(format!(
            "LOCAL_POLICY_UPDATED: apps={} origins={} build={} android={}",
            self.policy.desktop_apps.len(),
            self.policy.browser_origins.len(),
            self.policy.allow_mock_build,
            self.policy.allow_mock_android
        ));
        self.persist_control()
    }

    pub fn configure_startup_preferences(
        &mut self,
        prefs: StartupPreferences,
    ) -> Result<(), ServiceError> {
        if self.revoked || self.init_error.is_some() {
            return Err(ServiceError::recoverable(
                "DEVICE_REVOKED_OR_UNAVAILABLE",
                "device is revoked or unavailable",
            ));
        }
        self.startup_prefs = prefs;
        self.audit.push(format!(
            "STARTUP_PREFS_UPDATED: launch_at_login={} background_resident={}",
            self.startup_prefs.launch_at_login, self.startup_prefs.background_resident
        ));
        self.persist_control()
    }

    /// Configures typed read-only native workspace execution, permitted workspace root, and
    /// in-memory cache settings. Defaults remain fail-closed (`enabled: false`).
    pub fn configure_native_exec(
        &mut self,
        input: NativeExecConfigInput,
    ) -> Result<(), ServiceError> {
        if self.is_effectively_stopped() || self.revoked || self.init_error.is_some() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "cannot configure native exec while stopped or revoked",
            ));
        }
        let next_workspace = match (input.workspace_id, input.workspace_root) {
            (Some(ws_id), Some(root_str))
                if !ws_id.trim().is_empty() && !root_str.trim().is_empty() =>
            {
                let trusted = TrustedProjectRoot::open_permitted(
                    ws_id.trim().to_owned(),
                    Path::new(root_str.trim()),
                    self.persisted_native_drivers.workspace_trusted_for_build,
                )
                .map_err(|e| {
                    ServiceError::recoverable("INVALID_NATIVE_WORKSPACE", e.to_string())
                })?;
                Some(trusted)
            }
            (None, None) => None,
            _ => {
                return Err(ServiceError::recoverable(
                    "NATIVE_WORKSPACE_ID_AND_ROOT_REQUIRED",
                    "both workspace_id and workspace_root must be provided together",
                ))
            }
        };
        if input.enabled && next_workspace.is_none() {
            return Err(ServiceError::recoverable(
                "NATIVE_WORKSPACE_REQUIRED_WHEN_ENABLED",
                "workspace must be configured before enabling native exec",
            ));
        }
        let mut next_exec_cfg = self.driver_ctx.config.native_exec.clone();
        next_exec_cfg.enabled = input.enabled;
        next_exec_cfg.cache_enabled = input.cache_enabled;
        if let Some(cap) = input.max_cache_bytes {
            next_exec_cfg.max_cache_bytes = cap;
        }
        if let Some(entries) = input.cache_max_entries {
            if entries > 0 {
                next_exec_cfg.max_cache_entries = entries as usize;
            }
        }
        if let Some(watch) = input.watch_filesystem {
            next_exec_cfg.watch_filesystem = watch;
        }
        if let Some(jobs) = input.max_concurrent_jobs {
            if jobs > 0 {
                next_exec_cfg.max_concurrency = jobs as usize;
            }
        }
        if let Some(secs) = input.timeout_secs {
            if secs > 0 {
                next_exec_cfg.default_timeout_ms = secs.saturating_mul(1000);
            }
        }
        if let Some(out_bytes) = input.max_output_bytes {
            if out_bytes > 0 {
                next_exec_cfg.max_output_bytes = usize::try_from(out_bytes).unwrap_or(usize::MAX);
            }
        }
        if let Some(enc) = input.encoding_mode.as_deref() {
            if !enc.trim().is_empty() {
                next_exec_cfg.encoding_mode = enc.trim().to_owned();
            }
        }

        let rt_workspace = next_workspace
            .as_ref()
            .map(|ws| {
                TrustedProjectRoot::open_permitted(
                    ws.workspace_id.clone(),
                    &ws.root_path,
                    self.persisted_native_drivers.workspace_trusted_for_build,
                )
            })
            .transpose()
            .map_err(|e| ServiceError::recoverable("INVALID_NATIVE_WORKSPACE", e.to_string()))?;
        if let Some(rt) = self.gateway_runtime.as_ref() {
            match rt.handler.try_lock() {
                Ok(mut h) => {
                    h.update_native_exec_config_full(next_exec_cfg.clone(), rt_workspace);
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(ServiceError::recoverable(
                        "DISPATCH_IN_FLIGHT_RETRY",
                        "dispatch is in flight; retry native exec update shortly",
                    ));
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(ServiceError::fatal(
                        "DISPATCH_HANDLER_POISONED",
                        "gateway dispatch handler mutex poisoned",
                    ));
                }
            }
        }
        self.driver_ctx.workspace_cache.invalidate_all();
        self.driver_ctx.build_workspace = next_workspace;
        self.driver_ctx.config.native_exec = next_exec_cfg.clone();
        self.driver_ctx.rebuild_workspace_cache();
        self.persisted_native_exec = PersistedNativeExecConfig {
            enabled: next_exec_cfg.enabled,
            workspace_id: self
                .driver_ctx
                .build_workspace
                .as_ref()
                .map(|w| w.workspace_id.clone()),
            workspace_root: self
                .driver_ctx
                .build_workspace
                .as_ref()
                .map(|w| w.root_path.to_string_lossy().into_owned()),
            allowed_operations: input.allowed_operations,
            allowlisted_profiles: input.allowlisted_profiles,
            cache_enabled: next_exec_cfg.cache_enabled,
            cache_max_entries: u32::try_from(next_exec_cfg.max_cache_entries).unwrap_or(u32::MAX),
            cache_max_bytes: next_exec_cfg.max_cache_bytes as u64,
            watch_filesystem: next_exec_cfg.watch_filesystem,
            max_concurrent_jobs: u32::try_from(next_exec_cfg.max_concurrency).unwrap_or(u32::MAX),
            timeout_secs: next_exec_cfg.default_timeout_ms / 1000,
            max_output_bytes: next_exec_cfg.max_output_bytes as u64,
            encoding_mode: next_exec_cfg.encoding_mode.clone(),
        };
        self.sync_capabilities();
        self.audit.push(format!(
            "NATIVE_EXEC_CONFIGURED: enabled={} cache={} max_bytes={} workspace={}",
            self.driver_ctx.config.native_exec.enabled,
            self.driver_ctx.config.native_exec.cache_enabled,
            self.driver_ctx
                .config
                .native_exec
                .effective_max_cache_bytes(),
            self.driver_ctx
                .build_workspace
                .as_ref()
                .map_or("none", |w| w.workspace_id.as_str())
        ));
        self.persist_control()
    }

    pub fn disconnect_local(&mut self) -> Result<(), ServiceError> {
        self.driver_ctx.trigger_disconnect();
        if let Some(rt) = self.gateway_runtime.as_ref() {
            rt.control.trigger_disconnect();
            if let Ok(mut h) = rt.handler.try_lock() {
                h.trigger_disconnect();
            }
        }
        if self.init_error.is_some() {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal is unavailable",
            ));
        }
        self.gateway_runtime = None;
        self.agent = None;
        self.pending_admitted = None;
        self.paused = true;
        if !self.revoked {
            self.phase = if is_unconnected_endpoint(&self.server_endpoint) {
                ConnectionPhase::Unpaired
            } else {
                ConnectionPhase::PairedOffline
            };
        }
        self.sync_capabilities();
        self.audit
            .push("LOCAL_DISCONNECT: ゲートウェイセッション切断".into());
        self.persist_control()
    }

    pub fn unpair_local(&mut self) -> Result<(), ServiceError> {
        self.driver_ctx.trigger_disconnect();
        if let Some(rt) = self.gateway_runtime.as_ref() {
            rt.control.trigger_disconnect();
            if let Ok(mut h) = rt.handler.try_lock() {
                h.trigger_disconnect();
            }
        }
        if self.init_error.is_some() {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal is unavailable",
            ));
        }
        self.gateway_runtime = None;
        self.agent = None;
        self.pending_admitted = None;
        self.target_windows.clear();
        self.grant_expires_at_ms = None;
        self.server_endpoint = DEFAULT_UNCONNECTED_ENDPOINT.to_owned();
        self.ca_pin_sha256 = None;
        self.paused = true;
        if !self.revoked {
            self.phase = ConnectionPhase::Unpaired;
        }
        self.sync_capabilities();
        self.audit
            .push("LOCAL_UNPAIR: デバイスペアリング解除".into());
        self.persist_control()
    }

    pub fn build_bound_wss_endpoint(
        &self,
        pair_url: Option<&str>,
    ) -> Result<BoundWssEndpoint, ServiceError> {
        BoundWssEndpoint::build(
            &self.server_endpoint,
            pair_url,
            self.ca_pin_sha256.as_deref(),
        )
    }

    pub fn attach_gateway_runtime(
        &mut self,
        server_endpoint: String,
        server_verifying_key: [u8; 32],
        active_scope: DriverScopeBinding,
        real_drivers_enabled: bool,
    ) -> Result<(SharedGatewayHandler, GatewayControlHandle), ServiceError> {
        self.attach_gateway_runtime_with_online(
            server_endpoint,
            server_verifying_key,
            active_scope,
            real_drivers_enabled,
            true,
        )
    }

    fn attach_gateway_runtime_with_online(
        &mut self,
        server_endpoint: String,
        server_verifying_key: [u8; 32],
        active_scope: DriverScopeBinding,
        real_drivers_enabled: bool,
        initial_online: bool,
    ) -> Result<(SharedGatewayHandler, GatewayControlHandle), ServiceError> {
        if self.is_effectively_stopped() || self.revoked || self.init_error.is_some() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "cannot attach gateway runtime while stopped or revoked",
            ));
        }
        self.refresh_journal_history();
        if self.has_unresolved_unknown() {
            return Err(ServiceError::recoverable(
                "UNKNOWN_OPERATIONS_REQUIRE_CONFIRMATION",
                "unresolved UNKNOWN operations require confirmation before connecting",
            ));
        }
        let ep = validate_wss_endpoint(&server_endpoint)?;
        let core_scope = active_scope.to_core_scope();
        let scoped_ui_journal = LocalJournal::open(&self.journal_path, &core_scope)
            .map_err(|e| ServiceError::fatal("JOURNAL_OPEN_FAILED", e))?;
        let scoped_effects = scoped_ui_journal
            .list_effects()
            .map_err(|e| ServiceError::fatal("JOURNAL_READ_FAILED", e))?;
        if scoped_effects
            .iter()
            .any(|(_, s)| matches!(s, EffectState::Unknown | EffectState::Started))
        {
            return Err(ServiceError::recoverable(
                "UNKNOWN_OPERATIONS_REQUIRE_CONFIRMATION",
                "scoped journal has unresolved UNKNOWN operations",
            ));
        }
        let dispatch_journal = LocalJournal::open(&self.journal_path, &core_scope)
            .map_err(|e| ServiceError::fatal("JOURNAL_OPEN_FAILED", e))?;

        let mut rt_config = self.driver_ctx.config.clone();
        rt_config.enabled = real_drivers_enabled;
        let mut rt_ctx = RealDriverContext {
            config: rt_config,
            win32_targets: self.driver_ctx.win32_targets.clone(),
            chrome_policy: self.driver_ctx.chrome_policy.clone(),
            screenshot_uploader: self.driver_ctx.screenshot_uploader.clone(),
            build_workspace: self
                .driver_ctx
                .build_workspace
                .as_ref()
                .map(|ws| {
                    TrustedProjectRoot::open_permitted(
                        ws.workspace_id.clone(),
                        &ws.root_path,
                        self.persisted_native_drivers.workspace_trusted_for_build,
                    )
                })
                .transpose()
                .map_err(|e| {
                    ServiceError::recoverable("INVALID_NATIVE_WORKSPACE", e.to_string())
                })?,
            ..Default::default()
        };
        sync_policy_to_driver_context(&self.policy, &mut rt_ctx)?;
        apply_persisted_native_drivers_to_driver(
            &self.persisted_native_drivers,
            &self.extended_policy,
            &self.persisted_native_exec,
            &mut rt_ctx,
        );
        rt_ctx.reset_cancel_token();
        let fresh_cancel = rt_ctx.cancel_token.clone();
        rt_ctx.rebuild_workspace_cache();

        let status = DriverRuntimeStatus {
            real_drivers_enabled,
            online: initial_online,
            paused: self.paused,
            stopped: self.is_effectively_stopped(),
            emergency_stopped: self.emergency_stopped.load(Ordering::SeqCst),
            revoked: self.revoked,
            server_verifying_key,
            active_scope,
        };
        let handler =
            GatewayDispatchHandler::new(status, rt_ctx, LocalJournalFence::new(dispatch_journal));
        let control = handler.control_handle();
        let shared = Arc::new(Mutex::new(handler));

        if let Some(old_rt) = self.gateway_runtime.take() {
            old_rt.control.trigger_disconnect();
        }

        let prev_scope = std::mem::replace(&mut self.scope, core_scope);
        let prev_journal = self.journal.replace(scoped_ui_journal);
        let prev_endpoint = std::mem::replace(&mut self.server_endpoint, ep);
        let prev_enabled = self.driver_ctx.config.enabled;
        let prev_cancel = std::mem::replace(&mut self.driver_ctx.cancel_token, fresh_cancel);
        let prev_audit_len = self.audit.len();

        self.driver_ctx.config.enabled = real_drivers_enabled;
        self.gateway_runtime = Some(GatewayRuntimeBinding {
            handler: Arc::clone(&shared),
            control: control.clone(),
            real_drivers_enabled,
        });
        self.refresh_journal_history();
        self.sync_capabilities();
        self.audit
            .push("GATEWAY_RUNTIME_ATTACHED: 実Gateway Dispatch経路を接続".into());
        if let Err(err) = self.persist_control() {
            control.trigger_disconnect();
            self.gateway_runtime = None;
            self.scope = prev_scope;
            self.journal = prev_journal;
            self.server_endpoint = prev_endpoint;
            self.driver_ctx.config.enabled = prev_enabled;
            self.driver_ctx.cancel_token = prev_cancel;
            self.audit.truncate(prev_audit_len);
            self.refresh_journal_history();
            self.sync_capabilities();
            return Err(err);
        }
        Ok((shared, control))
    }

    pub fn gateway_dispatch_handle(&self) -> Option<SharedGatewayHandler> {
        self.gateway_runtime
            .as_ref()
            .map(|rt| Arc::clone(&rt.handler))
    }

    /// Legacy simulator cloud pairing (fails closed in release builds).
    #[cfg(any(test, debug_assertions, feature = "simulator-recovery"))]
    pub fn pair_cloud(
        &mut self,
        config: CloudPairingConfig,
        fence: Fence,
        adapters: LocalAdapters,
    ) -> Result<(), ServiceError> {
        crate::ensure_debug_only_feature_allowed("pair_cloud_simulator")?;
        if self.is_effectively_stopped() || self.revoked || self.paused || self.init_error.is_some()
        {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "device is paused, stopped, or revoked",
            ));
        }
        self.server_endpoint = config.endpoint.clone();
        let mut channel = TlsAuthenticatedChannel::unpaired();
        channel
            .pair(config)
            .map_err(|code| ServiceError::recoverable(code, "cloud pairing rejected"))?;
        let journal = LocalJournal::open(&self.journal_path, &self.scope)
            .map_err(|_| ServiceError::fatal("JOURNAL_UNAVAILABLE", "journal open failed"))?;
        let mut policy = LocalPolicy::default();
        for app in &self.policy.desktop_apps {
            let _ = policy.allow_desktop(app);
        }
        for origin in &self.policy.browser_origins {
            let _ = policy.allow_browser_origin(origin);
        }
        policy.allow_mock_build = self.policy.allow_mock_build;
        policy.allow_mock_android = self.policy.allow_mock_android;
        self.agent = Some(Agent::new(
            self.scope.clone(),
            fence,
            channel,
            adapters,
            policy,
            journal,
        ));
        self.phase = ConnectionPhase::OnlineMock;
        self.audit
            .push("CLOUD_PAIR: 開発用シミュレータ接続確立（実デバイス操作無効）".into());
        let _ = self.persist_control();
        Ok(())
    }

    pub fn execute_admitted_action(
        &mut self,
        request: &ActionRequest,
        grant: &CloudGrant,
        permit: Option<StartPermit>,
        now_ms: u64,
    ) -> Decision {
        if self.is_effectively_stopped() || self.revoked || self.paused {
            return Decision::Denied("LOCAL_STOP_OR_REVOKED");
        }
        if self.has_unresolved_unknown() {
            return Decision::Denied("UNKNOWN_EFFECT_REQUIRES_CONFIRMATION");
        }
        let Some(agent) = self.agent.as_mut() else {
            return Decision::Denied("UNPAIRED");
        };
        if let Some(p) = permit {
            agent.channel.active_permit = Some(p);
        }
        let dec = agent.execute(request, grant, now_ms);
        self.audit
            .push(format!("AGENT_EXEC: {:?} ({:?})", request.operation, dec));
        let _ = self.persist_control();
        dec
    }

    pub fn perform_pending_local_action(&mut self) -> Result<(), ServiceError> {
        if self.is_effectively_stopped() || self.revoked || self.paused {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "device is paused, stopped, or revoked",
            ));
        }
        if self.has_unresolved_unknown() {
            return Err(ServiceError::recoverable(
                "UNKNOWN_OPERATIONS_REQUIRE_CONFIRMATION",
                "unresolved UNKNOWN operations require confirmation",
            ));
        }
        let Some((req, grant, permit, now_ms)) = self.pending_admitted.take() else {
            return Err(ServiceError::recoverable(
                if self.agent.is_none() {
                    "UNPAIRED"
                } else {
                    "NO_ADMITTED_CLOUD_GRANT"
                },
                "no admitted cloud grant available",
            ));
        };
        let dec = self.execute_admitted_action(&req, &grant, Some(permit), now_ms);
        if let Decision::Denied(reason) = dec {
            return Err(ServiceError::recoverable(reason, "action denied"));
        }
        Ok(())
    }

    #[cfg(all(any(test, feature = "simulator-recovery"), debug_assertions))]
    pub fn recover_legacy_stop_internal(&mut self, confirmation: &str) -> Result<(), ServiceError> {
        crate::ensure_debug_only_feature_allowed("simulator-recovery")?;
        self.control_persisted = false;
        if self.init_error.is_some() {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal unavailable",
            ));
        }
        if self.revoked {
            return Err(ServiceError::recoverable(
                "CANNOT_RECOVER_REVOKED_DEVICE",
                "revoked devices cannot be recovered",
            ));
        }
        let Some(journal) = self.journal.as_mut() else {
            return Err(ServiceError::fatal(
                "JOURNAL_UNAVAILABLE",
                "journal unavailable",
            ));
        };
        let rec = journal
            .owner_confirm_clear_legacy_stop(confirmation)
            .map_err(ServiceError::from_code)?;
        self.stopped = rec.stopped;
        if !self.stopped {
            self.emergency_stopped.store(false, Ordering::SeqCst);
        }
        self.revoked = rec.revoked;
        self.audit = rec.audit;
        self.control_persisted = true;
        self.sync_capabilities();
        Ok(())
    }

    pub fn query_audit(&self, filter: &AuditQueryFilter) -> AuditQueryResult {
        let total_audit_count = self.audit.len();
        let mut audit_entries: Vec<String> = match filter.contains.as_deref() {
            Some(needle) if !needle.is_empty() => self
                .audit
                .iter()
                .filter(|entry| entry.contains(needle))
                .cloned()
                .collect(),
            _ => self.audit.clone(),
        };
        if let Some(limit) = filter.limit {
            if audit_entries.len() > limit {
                let start = audit_entries.len() - limit;
                audit_entries = audit_entries[start..].to_vec();
            }
        }
        let journal_entries: Vec<JournalEntryDto> = if filter.only_unresolved_unknown {
            self.journal_history
                .iter()
                .filter(|e| e.requires_reconfirmation)
                .cloned()
                .collect()
        } else {
            self.journal_history.clone()
        };
        let unresolved_unknown_count = self
            .journal_history
            .iter()
            .filter(|e| e.requires_reconfirmation)
            .count();
        AuditQueryResult {
            audit_entries,
            journal_entries,
            total_audit_count,
            unresolved_unknown_count,
        }
    }

    fn is_gateway_online_and_authorized(&self) -> bool {
        !self.is_effectively_stopped()
            && self
                .gateway_runtime
                .as_ref()
                .is_some_and(GatewayRuntimeBinding::is_online_and_active)
    }

    fn workspace_read_native_available(&self) -> bool {
        self.init_error.is_none()
            && !self.is_effectively_stopped()
            && !self.revoked
            && !self.paused
            && !self.has_unresolved_unknown()
            && self.is_gateway_online_and_authorized()
            && self.driver_ctx.config.is_active()
            && self.driver_ctx.config.native_exec.enabled
            && self.driver_ctx.build_workspace.is_some()
            && !self.driver_ctx.cancel_token.is_cancelled()
    }

    pub fn sync_capabilities(&mut self) {
        let current = self.capabilities();
        if current != self.last_advertised_capabilities {
            self.capability_revision = self.capability_revision.saturating_add(1);
            self.last_advertised_capabilities = current.clone();
            self.audit.push(format!(
                "CAPABILITIES_UPDATED: rev={} caps={}",
                self.capability_revision,
                current.join(",")
            ));
        }
    }

    fn runtime_execution_ready(&self) -> bool {
        self.init_error.is_none()
            && !self.is_effectively_stopped()
            && !self.revoked
            && !self.paused
            && !self.has_unresolved_unknown()
            && self.is_gateway_online_and_authorized()
            && self.driver_ctx.config.is_active()
            && !self.driver_ctx.cancel_token.is_cancelled()
    }

    fn build_recipe_available(&self) -> bool {
        let has_verified_pin = self
            .driver_ctx
            .build_pins
            .cargo
            .as_ref()
            .is_some_and(|p| p.verify().is_ok())
            || self
                .driver_ctx
                .build_pins
                .gradle
                .as_ref()
                .is_some_and(|p| p.verify().is_ok())
            || self
                .driver_ctx
                .build_pins
                .git
                .as_ref()
                .is_some_and(|p| p.verify().is_ok());
        (self.policy.allow_mock_build || has_verified_pin)
            && self.runtime_execution_ready()
            && self
                .driver_ctx
                .build_workspace
                .as_ref()
                .is_some_and(|w| w.trusted_for_build)
    }

    fn android_adb_available(&self) -> bool {
        let has_adb_consent = self.driver_ctx.adb_consent.allow_list
            || self.driver_ctx.adb_consent.allow_install
            || self.driver_ctx.adb_consent.allow_launch
            || self.driver_ctx.adb_consent.allow_logcat;
        (self.policy.allow_mock_android || has_adb_consent)
            && self.runtime_execution_ready()
            && self
                .driver_ctx
                .adb_adapter
                .as_ref()
                .is_some_and(|a| a.adb_pin.verify().is_ok())
    }

    pub fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = vec!["Local Journal", "Local Policy", "Local Stop", "Local Pause"];
        if self.build_recipe_available() {
            caps.push("Build Recipe");
        }
        if self.android_adb_available() {
            caps.push("Android ADB");
        }
        if self.workspace_read_native_available() {
            caps.push("workspace_read_native");
        }
        if self.runtime_execution_ready() {
            for cap in self.driver_ctx.advertised_capabilities() {
                if !caps.contains(&cap) {
                    caps.push(cap);
                }
            }
        }
        caps
    }

    pub fn active_permissions(&self) -> DevicePermissions {
        let mut desktop_apps: Vec<String> = self.policy.desktop_apps.iter().cloned().collect();
        desktop_apps.sort();
        let mut origins: Vec<String> = self.policy.browser_origins.iter().cloned().collect();
        origins.sort();
        let native_ready = self.workspace_read_native_available();
        let ready = self.runtime_execution_ready();
        let cua_ready = ready
            && self
                .driver_ctx
                .cua_binary
                .as_ref()
                .is_some_and(|p| p.verify().is_ok())
            && !self
                .driver_ctx
                .cua_policy
                .desktop_targets
                .allowed_process_names
                .is_empty();
        let chrome_ready = ready
            && !self.driver_ctx.chrome_policy.user_cancelled
            && self
                .driver_ctx
                .chrome_binary
                .as_ref()
                .is_some_and(|p| p.verify().is_ok())
            && !self
                .driver_ctx
                .chrome_policy
                .allowed_extension_ids
                .is_empty()
            && !self.driver_ctx.chrome_policy.allowed_origins.is_empty();
        DevicePermissions {
            desktop_enumerate: ready && self.driver_ctx.capture_consent.allow_enumerate,
            desktop_capture_roi: ready && self.driver_ctx.capture_consent.allow_capture_roi,
            desktop_ocr: ready && self.driver_ctx.capture_consent.allow_ocr,
            desktop_save: ready && self.driver_ctx.capture_consent.allow_save,
            desktop_cloud_send: ready && self.driver_ctx.capture_consent.allow_cloud_send,
            desktop_input: ready
                && self.extended_policy.allow_desktop_input_opt_in
                && self.driver_ctx.desktop_input_consent.allow_input,
            cua_action: cua_ready,
            chrome_action: chrome_ready,
            build_recipe: self.build_recipe_available(),
            android_adb: self.android_adb_available(),
            workspace_read_native: native_ready,
            native_workspace_id: self
                .driver_ctx
                .build_workspace
                .as_ref()
                .map(|w| w.workspace_id.clone()),
            native_cache_enabled: self.driver_ctx.config.native_exec.cache_enabled,
            native_cache_max_bytes: self
                .driver_ctx
                .config
                .native_exec
                .effective_max_cache_bytes(),
            allowed_desktop_apps: desktop_apps,
            allowed_browser_origins: origins,
        }
    }

    pub fn snapshot(&self) -> DeviceSnapshot {
        let effectively_stopped = self.is_effectively_stopped();
        let gateway_online = self.is_gateway_online_and_authorized();
        let paired_legacy = !effectively_stopped
            && self
                .agent
                .as_ref()
                .is_some_and(|a| !a.stopped() && !a.revoked());
        let unknown_count = self
            .journal_history
            .iter()
            .filter(|e| e.requires_reconfirmation)
            .count();
        DeviceSnapshot {
            mode: if self.gateway_runtime.is_some() {
                "REAL_GATEWAY_RUNTIME".to_owned()
            } else {
                "LOCAL_MOCK_ONLY".to_owned()
            },
            build_channel: build_channel_label().to_owned(),
            connection: if self.revoked {
                "REVOKED"
            } else if self.init_error.is_some() {
                "JOURNAL_UNAVAILABLE"
            } else if gateway_online {
                "ONLINE_AUTHENTICATED"
            } else if paired_legacy {
                "ONLINE_MOCK"
            } else {
                "UNPAIRED_OFFLINE"
            }
            .to_owned(),
            phase: if gateway_online {
                "ONLINE_AUTHENTICATED".to_owned()
            } else {
                phase_label(self.phase).to_owned()
            },
            server_endpoint: self.server_endpoint.clone(),
            ca_pin_sha256: self.ca_pin_sha256.clone(),
            device_id: self.scope.device_id.clone(),
            device_identity_id: self.scope.device_identity_id.clone(),
            tenant_id: self.scope.tenant_id.clone(),
            owner_user_id: self.scope.owner_user_id.clone(),
            capabilities: self.capabilities().into_iter().map(str::to_owned).collect(),
            capability_revision: self.capability_revision,
            active_permissions: self.active_permissions(),
            target_windows: self.target_windows.clone(),
            grant_expires_at_ms: self.grant_expires_at_ms.clone(),
            journal_history: self.journal_history.clone(),
            unknown_count,
            pending_action: if unknown_count > 0 {
                "UNKNOWN 操作の確認待ち（自動再試行は停止）".to_owned()
            } else {
                "なし".to_owned()
            },
            paused: self.paused || effectively_stopped,
            revoked: self.revoked,
            stopped: effectively_stopped,
            persisted: self.control_persisted,
            audit: self.audit.clone(),
            cloud_authorized: gateway_online,
            real_device_io_enabled: gateway_online && self.driver_ctx.config.is_active(),
            startup_prefs: self.startup_prefs.clone(),
        }
    }
}

/// Top-level Tauri-independent Device Service owning the state machine, WSS runtime
/// supervisor, single-instance lock, and lock-free emergency stop handle.
pub struct DeviceService {
    core: Arc<Mutex<DeviceCoreState>>,
    supervisor: RuntimeSupervisor,
    session_guard: Arc<InteractiveSessionGuard>,
    pending_pairing: Mutex<Option<PendingPairingState>>,
    _instance_guard: Option<SingleInstanceGuard>,
}

impl DeviceService {
    /// Opens the service at the default platform journal path, acquiring the single-instance lock.
    pub fn open_default() -> Result<Self, ServiceError> {
        let path = default_journal_path()?;
        Self::open_in(&path)
    }

    /// Opens the service at `journal_path`, enforcing RSK-05 single-instance exclusivity.
    pub fn open_in(journal_path: &Path) -> Result<Self, ServiceError> {
        let instance_guard = SingleInstanceGuard::acquire(journal_path)?;
        Self::open_in_with_guard(
            journal_path,
            instance_guard,
            Arc::new(InteractiveSessionGuard::os_default()),
        )
    }

    /// Opens the service at `journal_path`, taking direct ownership of an already-acquired
    /// `SingleInstanceGuard` (zero release/re-acquire TOCTOU gap) and an `InteractiveSessionGuard`.
    pub fn open_in_with_guard(
        journal_path: &Path,
        instance_guard: SingleInstanceGuard,
        session_guard: Arc<InteractiveSessionGuard>,
    ) -> Result<Self, ServiceError> {
        let supervisor = RuntimeSupervisor::new(false)?;
        let core = DeviceCoreState::open_in_with_emergency(
            journal_path,
            supervisor.emergency_stopped_arc(),
        );
        Self::from_parts(core, supervisor, session_guard, Some(instance_guard))
    }

    /// Opens in fail-closed mode without panicking even if the journal path is invalid
    /// (used by legacy Tauri host startup where `tauri::Builder::manage` expects a value).
    pub fn open_fail_closed_fallback(journal_path: &Path) -> Self {
        match Self::open_in(journal_path) {
            Ok(svc) => svc,
            Err(err) => {
                let supervisor =
                    RuntimeSupervisor::new(true).expect("failed to initialize async runtime");
                let core = DeviceCoreState::fail_closed(
                    default_local_scope(),
                    journal_path.to_path_buf(),
                    err,
                    generate_csprng_token().unwrap_or_default(),
                    supervisor.emergency_stopped_arc(),
                );
                Self {
                    core: Arc::new(Mutex::new(core)),
                    supervisor,
                    session_guard: Arc::new(InteractiveSessionGuard::os_default()),
                    pending_pairing: Mutex::new(None),
                    _instance_guard: None,
                }
            }
        }
    }

    fn from_parts(
        mut core: DeviceCoreState,
        supervisor: RuntimeSupervisor,
        session_guard: Arc<InteractiveSessionGuard>,
        instance_guard: Option<SingleInstanceGuard>,
    ) -> Result<Self, ServiceError> {
        // Wire core.emergency_stopped to share the supervisor's exact AtomicBool.
        let sup_handle = supervisor.emergency_stop_handle();
        let was_stopped = core.stopped || sup_handle.is_triggered();
        if was_stopped {
            supervisor.set_emergency_stopped_flag(true);
            core.stopped = true;
            core.paused = true;
        }
        Ok(Self {
            core: Arc::new(Mutex::new(core)),
            supervisor,
            session_guard,
            pending_pairing: Mutex::new(None),
            _instance_guard: instance_guard,
        })
    }

    pub fn session_guard(&self) -> &Arc<InteractiveSessionGuard> {
        &self.session_guard
    }

    pub fn ensure_gui_automation_allowed(&self) -> Result<(), ServiceError> {
        self.session_guard.ensure_gui_automation_allowed()
    }

    pub fn tokio_handle(&self) -> &tokio::runtime::Handle {
        self.supervisor.tokio_handle()
    }

    /// Returns a lock-free `EmergencyStopHandle` that NEVER blocks on any mutex or network.
    pub fn emergency_stop_handle(&self) -> EmergencyStopHandle {
        self.supervisor.emergency_stop_handle()
    }

    pub fn is_emergency_stopped(&self) -> bool {
        self.supervisor.is_emergency_stopped()
    }

    pub fn live_control_handle(&self) -> Option<GatewayControlHandle> {
        self.supervisor.live_control_handle()
    }

    /// Direct mutable access to `DeviceCoreState` for in-process callers/tests.
    pub fn with_core<F, R>(&self, f: F) -> Result<R, ServiceError>
    where
        F: FnOnce(&mut DeviceCoreState) -> R,
    {
        let mut guard = self
            .core
            .lock()
            .map_err(|_| ServiceError::fatal("STATE_LOCKED", "device service state poisoned"))?;
        if self.supervisor.is_emergency_stopped() {
            guard.emergency_stopped.store(true, Ordering::SeqCst);
            guard.stopped = true;
            guard.paused = true;
        }
        Ok(f(&mut guard))
    }

    pub fn claim_ipc_session(
        &self,
        window_label: &str,
    ) -> Result<SessionBootstrapDto, ServiceError> {
        self.with_core(|c| c.claim_ipc_session(window_label))?
    }

    pub fn authorize_ipc(&self, window_label: &str, token: &str) -> Result<(), ServiceError> {
        self.with_core(|c| c.authorize_ipc(window_label, token))?
    }

    pub fn snapshot(&self) -> Result<DeviceSnapshot, ServiceError> {
        self.with_core(|c| {
            c.refresh_journal_history();
            c.sync_capabilities();
            c.snapshot()
        })
    }

    pub fn query_audit(&self, filter: &AuditQueryFilter) -> Result<AuditQueryResult, ServiceError> {
        self.with_core(|c| {
            c.refresh_journal_history();
            c.query_audit(filter)
        })
    }

    pub fn pause_local(&self) -> Result<DeviceSnapshot, ServiceError> {
        if let Some(ctrl) = self.supervisor.live_control_handle() {
            ctrl.set_paused(true);
        }
        let (snap, rev, caps) = self.with_core(|c| {
            c.pause_local()?;
            Ok::<_, ServiceError>((c.snapshot(), c.capability_revision, c.capabilities()))
        })??;
        self.supervisor.push_capabilities(rev, caps);
        Ok(snap)
    }

    pub fn resume_local(&self) -> Result<DeviceSnapshot, ServiceError> {
        if self.supervisor.is_emergency_stopped() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "emergency stop is active",
            ));
        }
        let (snap, rev, caps) = self.with_core(|c| {
            c.resume_local()?;
            Ok::<_, ServiceError>((c.snapshot(), c.capability_revision, c.capabilities()))
        })??;
        self.supervisor.push_capabilities(rev, caps);
        Ok(snap)
    }

    /// Lock-free emergency stop: latches `AtomicBool` and cancels active execution BEFORE
    /// acquiring the state mutex, works offline, persists durably, and shuts down WSS.
    pub fn stop_local(&self) -> Result<DeviceSnapshot, ServiceError> {
        self.supervisor.trigger_emergency_stop();
        let snap = self.with_core(|c| {
            c.stop_local_emergency()?;
            Ok::<_, ServiceError>(c.snapshot())
        })??;
        self.supervisor.signal_control_and_shutdown("STOP");
        self.supervisor.clear_live_control();
        Ok(snap)
    }

    /// P2-1: Non-blocking emergency-stop fast path for IPC handlers.
    ///
    /// Immediately latches the lock-free `AtomicBool` and fences/cancels live WSS execution,
    /// attempts a short bounded `try_lock` on `core` to persist durably, and if `core` is
    /// contended spawns background persistence on `tokio_rt` so the IPC caller receives
    /// `CommandAck::Stopped` promptly without deadlocking on `core.lock()`.
    /// Returns `Ok(true)` if persisted synchronously, or `Ok(false)` if queued asynchronously.
    pub fn try_stop_local_fast(&self, reason: &str) -> Result<bool, ServiceError> {
        self.supervisor.trigger_emergency_stop();
        self.supervisor.signal_control_and_shutdown("STOP");
        self.supervisor.clear_live_control();
        if let Ok(mut pending) = self.pending_pairing.try_lock() {
            *pending = None;
        }
        for attempt in 0..5 {
            match self.core.try_lock() {
                Ok(mut guard) => {
                    guard.emergency_stopped.store(true, Ordering::SeqCst);
                    let stop_ok = guard.stop_local_emergency().is_ok();
                    guard
                        .audit
                        .push(format!("IPC_EMERGENCY_STOP: reason={reason}"));
                    let persisted = stop_ok && guard.persist_control().is_ok();
                    return Ok(persisted);
                }
                Err(TryLockError::WouldBlock) => {
                    if attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(ServiceError::fatal(
                        "STATE_LOCKED",
                        "device service state poisoned",
                    ));
                }
            }
        }
        // Contended: spawn background persistence task so durable stop state is guaranteed
        // without blocking the emergency-stop fast path, while returning honest `false`.
        let core_bg = Arc::clone(&self.core);
        let reason_bg = reason.to_owned();
        self.supervisor.tokio_handle().spawn_blocking(move || {
            if let Ok(mut guard) = core_bg.lock() {
                guard.emergency_stopped.store(true, Ordering::SeqCst);
                if let Err(err) = guard.stop_local_emergency() {
                    guard
                        .audit
                        .push(format!("IPC_EMERGENCY_STOP_ASYNC_WARN: {err}"));
                }
                guard
                    .audit
                    .push(format!("IPC_EMERGENCY_STOP_ASYNC: reason={reason_bg}"));
                if let Err(err) = guard.persist_control() {
                    guard.control_persisted = false;
                    guard
                        .audit
                        .push(format!("IPC_EMERGENCY_STOP_PERSIST_ERR: {err}"));
                }
            }
        });
        Ok(false)
    }

    /// RSK-02 / P2-6: Permanently revokes the device, securely zeroizes and deletes ONLY the
    /// targeted identity's DPAPI `.key` file alongside matching `enrollment.json`, and shuts down WSS.
    pub fn revoke_local(&self) -> Result<DeviceSnapshot, ServiceError> {
        self.supervisor.trigger_emergency_stop();
        if let Some(ctrl) = self.supervisor.live_control_handle() {
            ctrl.trigger_revoke();
        }
        if let Ok(mut pending) = self.pending_pairing.lock() {
            *pending = None;
        }
        let (snap, journal_path, target_identity_id) = self.with_core(|c| {
            c.revoke_local_device()?;
            Ok::<_, ServiceError>((
                c.snapshot(),
                c.journal_path.clone(),
                c.scope.device_identity_id.clone(),
            ))
        })??;
        let target_opt = (!target_identity_id.is_empty()
            && target_identity_id != default_local_scope().device_identity_id)
            .then_some(target_identity_id.as_str());
        purge_enrollment_and_identity_keys_for_target(&journal_path, target_opt)?;
        self.supervisor.signal_control_and_shutdown("REVOKE");
        self.supervisor.clear_live_control();
        Ok(snap)
    }

    /// RSK-02 / P2-6: Unpairs the device, securely zeroizes and deletes ONLY the targeted
    /// identity's DPAPI `.key` file alongside matching `enrollment.json`, and shuts down WSS.
    pub fn unpair_local(&self) -> Result<DeviceSnapshot, ServiceError> {
        if let Some(ctrl) = self.supervisor.live_control_handle() {
            ctrl.trigger_disconnect();
        }
        if let Ok(mut pending) = self.pending_pairing.lock() {
            *pending = None;
        }
        let (snap, journal_path, target_identity_id) = self.with_core(|c| {
            c.unpair_local()?;
            Ok::<_, ServiceError>((
                c.snapshot(),
                c.journal_path.clone(),
                c.scope.device_identity_id.clone(),
            ))
        })??;
        let target_opt = (!target_identity_id.is_empty()
            && target_identity_id != default_local_scope().device_identity_id)
            .then_some(target_identity_id.as_str());
        purge_enrollment_and_identity_keys_for_target(&journal_path, target_opt)?;
        self.supervisor.signal_control_and_shutdown("DISCONNECT");
        self.supervisor.clear_live_control();
        Ok(snap)
    }

    pub fn active_wss_epoch(&self) -> u64 {
        self.supervisor.active_wss_epoch()
    }

    /// Stops all background execution, cancels active WSS/dispatch handles, clears pending
    /// pairing & workspace caches, and disconnects/pauses local state when the UI logs out.
    pub fn on_ui_logout(&self) -> Result<DeviceSnapshot, ServiceError> {
        self.supervisor.shutdown_all();
        if let Ok(mut pending) = self.pending_pairing.lock() {
            *pending = None;
        }
        self.with_core(|c| {
            c.driver_ctx.workspace_cache.invalidate_all();
            c.disconnect_local()?;
            c.audit
                .push("UI_LOGOUT: stopped old account background execution".to_owned());
            c.persist_control()?;
            Ok::<_, ServiceError>(c.snapshot())
        })?
    }

    pub fn disconnect_local(&self) -> Result<DeviceSnapshot, ServiceError> {
        if let Some(ctrl) = self.supervisor.live_control_handle() {
            ctrl.trigger_disconnect();
        }
        let snap = self.with_core(|c| {
            c.disconnect_local()?;
            Ok::<_, ServiceError>(c.snapshot())
        })??;
        self.supervisor.signal_control_and_shutdown("DISCONNECT");
        self.supervisor.clear_live_control();
        Ok(snap)
    }

    pub fn confirm_unknown_intent(
        &self,
        intent_id: &str,
        confirmed_applied: bool,
    ) -> Result<DeviceSnapshot, ServiceError> {
        let (snap, rev, caps) = self.with_core(|c| {
            c.confirm_unknown_intent(intent_id, confirmed_applied)?;
            Ok::<_, ServiceError>((c.snapshot(), c.capability_revision, c.capabilities()))
        })??;
        self.supervisor.push_capabilities(rev, caps);
        Ok(snap)
    }

    pub fn configure_connection(
        &self,
        endpoint: String,
        ca_pin_sha256: String,
    ) -> Result<DeviceSnapshot, ServiceError> {
        self.with_core(|c| {
            c.configure_connection(endpoint, ca_pin_sha256)?;
            Ok::<_, ServiceError>(c.snapshot())
        })?
    }

    pub fn configure_local_policy(
        &self,
        input: LocalPolicyInput,
    ) -> Result<DeviceSnapshot, ServiceError> {
        let (snap, rev, caps) = self.with_core(|c| {
            c.configure_local_policy(input)?;
            Ok::<_, ServiceError>((c.snapshot(), c.capability_revision, c.capabilities()))
        })??;
        self.supervisor.push_capabilities(rev, caps);
        Ok(snap)
    }

    pub fn configure_startup_preferences(
        &self,
        prefs: StartupPreferences,
    ) -> Result<DeviceSnapshot, ServiceError> {
        self.with_core(|c| {
            c.configure_startup_preferences(prefs)?;
            Ok::<_, ServiceError>(c.snapshot())
        })?
    }

    /// R9-05: Persists and applies all 5 native driver configurations to `RealDriverContext`,
    /// live `GatewayDispatchHandler`, and capability advertisements.
    pub fn update_native_driver_config(
        &self,
        config: PersistedNativeDriverConfig,
    ) -> Result<DeviceSnapshot, ServiceError> {
        let (snap, rev, caps) = self.with_core(|c| {
            if c.is_effectively_stopped() || c.revoked || c.init_error.is_some() {
                return Err(ServiceError::recoverable(
                    "DEVICE_STOPPED_OR_REVOKED",
                    "cannot update native driver config while stopped, revoked, or uninitialized",
                ));
            }
            if let Some(binding) = &c.gateway_runtime {
                match binding.handler.try_lock() {
                    Ok(mut guard) => {
                        apply_persisted_native_drivers_to_driver(
                            &config,
                            &c.extended_policy,
                            &c.persisted_native_exec,
                            &mut guard.context,
                        );
                    }
                    Err(TryLockError::WouldBlock) => {
                        return Err(ServiceError::recoverable(
                            "DISPATCH_IN_FLIGHT_RETRY",
                            "dispatch is in flight; retry native driver config update shortly",
                        ));
                    }
                    Err(TryLockError::Poisoned(_)) => {
                        return Err(ServiceError::fatal(
                            "DISPATCH_HANDLER_POISONED",
                            "gateway dispatch handler mutex poisoned",
                        ));
                    }
                }
            }
            c.persisted_native_drivers = config;
            apply_persisted_native_drivers_to_driver(
                &c.persisted_native_drivers,
                &c.extended_policy,
                &c.persisted_native_exec,
                &mut c.driver_ctx,
            );
            c.sync_capabilities();
            c.audit.push(format!(
                "NATIVE_DRIVER_CONFIG_UPDATED: rev={} caps={}",
                c.capability_revision,
                c.driver_ctx.advertised_capabilities().join(",")
            ));
            c.persist_control()?;
            Ok::<_, ServiceError>((c.snapshot(), c.capability_revision, c.capabilities()))
        })??;
        self.supervisor.push_capabilities(rev, caps);
        Ok(snap)
    }

    /// R9-04: Wires a `ScreenshotArtifactUploader` into `RealDriverContext` and live `GatewayDispatchHandler`.
    /// Wire the canonical HTTP screenshot artifact uploader into the device service (W4-I04 / J-FINAL-01).
    pub fn configure_http_screenshot_uploader(
        &self,
        api_base_url: &str,
        bearer_token: impl Into<String>,
    ) -> Result<(), String> {
        let uploader = crate::artifact_uploader::HttpScreenshotArtifactUploader::new(
            api_base_url,
            bearer_token,
        )?;
        self.set_screenshot_uploader(Some(std::sync::Arc::new(uploader)))
            .map_err(|e| format!("SET_SCREENSHOT_UPLOADER_FAILED:{e}"))?;
        Ok(())
    }

    pub fn set_screenshot_uploader(
        &self,
        uploader: Option<Arc<dyn ScreenshotArtifactUploader>>,
    ) -> Result<(), ServiceError> {
        self.with_core(|c| {
            if let Some(binding) = &c.gateway_runtime {
                match binding.handler.try_lock() {
                    Ok(mut guard) => {
                        guard.context.screenshot_uploader = uploader.clone();
                    }
                    Err(TryLockError::WouldBlock) => {
                        return Err(ServiceError::recoverable(
                            "DISPATCH_IN_FLIGHT_RETRY",
                            "dispatch is in flight; retry uploader update shortly",
                        ));
                    }
                    Err(TryLockError::Poisoned(_)) => {
                        return Err(ServiceError::fatal(
                            "DISPATCH_HANDLER_POISONED",
                            "gateway dispatch handler mutex poisoned",
                        ));
                    }
                }
            }
            c.driver_ctx.screenshot_uploader = uploader;
            Ok(())
        })?
    }

    pub fn native_driver_config(&self) -> Result<PersistedNativeDriverConfig, ServiceError> {
        self.with_core(|c| c.persisted_native_drivers.clone())
    }

    pub fn configure_native_exec(
        &self,
        input: NativeExecConfigInput,
    ) -> Result<DeviceSnapshot, ServiceError> {
        let (snap, rev, caps) = self.with_core(|c| {
            c.configure_native_exec(input)?;
            Ok::<_, ServiceError>((c.snapshot(), c.capability_revision, c.capabilities()))
        })??;
        self.supervisor.push_capabilities(rev, caps);
        Ok(snap)
    }

    /// Clean account/origin scope switch (`A -> B -> A`):
    /// 1. Stops new operations and revokes/shuts down outgoing WSS and dispatch handles.
    /// 2. Reconciles in-flight/UNKNOWN operations on the outgoing scope (refusing switch if
    ///    unresolved UNKNOWN exists unless `force_if_unknown` is true).
    /// 3. Releases in-memory caches/secrets/pending pairing state.
    /// 4. Persists outgoing scope's state and loads/initializes isolated incoming scope state.
    pub fn switch_account_scope(
        &self,
        next_scope: ScopeBindingKey,
        device_identity_id: String,
        force_if_unknown: bool,
    ) -> Result<DeviceSnapshot, ServiceError> {
        if self.supervisor.is_emergency_stopped() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "cannot switch account scope while emergency stop is active",
            ));
        }
        if device_identity_id.trim().is_empty()
            || device_identity_id.len() > 256
            || device_identity_id.chars().any(char::is_control)
        {
            return Err(ServiceError::recoverable(
                "INVALID_DEVICE_IDENTITY_ID",
                "device_identity_id must be a valid non-empty identifier",
            ));
        }

        // 1. Immediately halt outgoing runtime, clear pending pairing, and fence WSS epoch.
        self.supervisor.shutdown_all();
        if let Ok(mut pending) = self.pending_pairing.lock() {
            *pending = None;
        }

        self.with_core(|c| {
            if c.init_error.is_some() {
                return Err(ServiceError::fatal(
                    "JOURNAL_UNAVAILABLE",
                    "cannot switch scope while journal is unavailable",
                ));
            }
            if c.is_effectively_stopped() {
                return Err(ServiceError::recoverable(
                    "LOCAL_STOP_OR_REVOKED",
                    "cannot switch account scope while emergency stop is active",
                ));
            }
            // Cancel outgoing driver work and purge all in-memory caches/secrets.
            c.driver_ctx.trigger_disconnect();
            c.driver_ctx.workspace_cache.invalidate_all();
            if let Some(old_rt) = c.gateway_runtime.take() {
                old_rt.control.trigger_disconnect();
                if let Ok(mut h) = old_rt.handler.try_lock() {
                    h.trigger_disconnect();
                }
            }
            c.agent = None;
            c.pending_admitted = None;
            c.target_windows.clear();
            c.grant_expires_at_ms = None;

            // 2. Reconcile outgoing UNKNOWN/in-flight operations.
            c.refresh_journal_history();
            if c.has_unresolved_unknown() && !force_if_unknown {
                c.paused = true;
                let _ = c.persist_control();
                return Err(ServiceError::recoverable(
                    "UNKNOWN_OPERATIONS_REQUIRE_CONFIRMATION",
                    "outgoing account scope has unresolved UNKNOWN operations",
                ));
            }

            // 3. Persist outgoing scope state into its isolated slot.
            if let Some(ref old_key) = c.active_scope_key {
                c.scope_states
                    .insert(old_key.storage_key(), c.current_scoped_state());
            }

            // 4. Open isolated SQLite journal namespace for the incoming scope.
            let next_core_scope = next_scope.to_core_scope(device_identity_id);
            let next_journal = LocalJournal::open(&c.journal_path, &next_core_scope)
                .map_err(|e| ServiceError::fatal("JOURNAL_OPEN_FAILED", e))?;
            let next_rec = next_journal
                .load_control(default_audit())
                .map_err(|e| ServiceError::fatal("JOURNAL_READ_FAILED", e))?;
            let next_effects = next_journal
                .list_effects()
                .map_err(|e| ServiceError::fatal("JOURNAL_READ_FAILED", e))?;

            let next_history: Vec<JournalEntryDto> = next_effects
                .into_iter()
                .map(|(intent_id, state)| JournalEntryDto {
                    intent_id,
                    state: effect_label(state).to_owned(),
                    requires_reconfirmation: matches!(
                        state,
                        EffectState::Unknown | EffectState::Started
                    ),
                })
                .collect();
            let next_has_unknown = next_history.iter().any(|e| e.requires_reconfirmation);

            // 5. Hydrate incoming scope's isolated persisted state (or clean defaults).
            let next_key_str = next_scope.storage_key();
            let incoming = c
                .scope_states
                .get(&next_key_str)
                .cloned()
                .unwrap_or_default();

            let next_policy = persisted_to_local_policy(&incoming.local_policy)?;
            let mut next_driver_ctx = RealDriverContext::default();
            sync_policy_to_driver_context(&next_policy, &mut next_driver_ctx)?;
            apply_persisted_native_exec_to_driver(&incoming.native_exec, &mut next_driver_ctx);
            apply_persisted_native_drivers_to_driver(
                &incoming.native_drivers,
                &incoming.local_policy,
                &incoming.native_exec,
                &mut next_driver_ctx,
            );

            let effective_revoked = next_rec.revoked || incoming.control.revoked;
            let effective_stopped =
                next_rec.stopped || incoming.control.stopped || effective_revoked;
            // Freshly switched scope always starts paused (fail-closed) until explicitly resumed.
            let _ = next_has_unknown;
            let effective_paused = true;

            c.scope = next_core_scope;
            c.active_scope_key = Some(next_scope.clone());
            c.server_endpoint = incoming.connection.server_endpoint;
            c.ca_pin_sha256 = incoming.connection.ca_pin_sha256;
            c.policy = next_policy;
            c.extended_policy = incoming.local_policy;
            c.persisted_native_exec = incoming.native_exec;
            c.persisted_native_drivers = incoming.native_drivers;
            c.driver_ctx = next_driver_ctx;
            c.startup_prefs = incoming.startup_prefs;
            c.journal = Some(next_journal);
            c.journal_history = next_history;
            c.revoked = effective_revoked;
            c.stopped = effective_stopped;
            c.paused = effective_paused;
            c.emergency_stopped
                .store(effective_stopped, Ordering::SeqCst);
            self.supervisor
                .set_emergency_stopped_flag(effective_stopped);
            c.phase = if effective_revoked {
                ConnectionPhase::Revoked
            } else if !is_unconnected_endpoint(&c.server_endpoint) {
                ConnectionPhase::PairedOffline
            } else {
                ConnectionPhase::Unpaired
            };
            c.audit = next_rec.audit;
            c.audit.push(format!(
                "ACCOUNT_SCOPE_SWITCHED: origin={} tenant={} owner={} device={}",
                next_scope.canonical_server_origin,
                next_scope.tenant_id,
                next_scope.owner_id,
                next_scope.device_id
            ));
            c.sync_capabilities();
            c.persist_control()?;
            Ok(c.snapshot())
        })?
    }

    pub fn attach_gateway_runtime(
        &self,
        server_endpoint: String,
        server_verifying_key: [u8; 32],
        active_scope: DriverScopeBinding,
        real_drivers_enabled: bool,
    ) -> Result<SharedGatewayHandler, ServiceError> {
        let (handler, control) = self.with_core(|c| {
            c.attach_gateway_runtime(
                server_endpoint,
                server_verifying_key,
                active_scope,
                real_drivers_enabled,
            )
        })??;
        self.supervisor.set_live_control(control);
        Ok(handler)
    }

    /// Starts (or replaces) the resident authenticated WSS connection loop using the
    /// provided `IdentityProvider` (DPAPI in production), invalidating any previous WSS
    /// connection before spawning the new one.
    pub fn start_wss_connection_with_provider<P: IdentityProvider + 'static>(
        &self,
        endpoint: WssEndpointConfig,
        server_verifying_key: [u8; 32],
        active_scope: DriverScopeBinding,
        real_drivers_enabled: bool,
        identity_provider: Arc<P>,
    ) -> Result<u64, ServiceError> {
        let epoch = self.supervisor.advance_epoch_and_shutdown_prior();

        // FINAL-02: Auto-wire canonical HttpScreenshotArtifactUploader bound to DeviceIdentity on normal startup.
        let startup_uploader: Option<Arc<dyn ScreenshotArtifactUploader>> =
            crate::artifact_uploader::derive_http_api_base_from_ws(&endpoint.connect_url)
                .ok()
                .and_then(|api_base| {
                    let token = std::env::var("AIAGENT_DEVICE_API_TOKEN")
                        .ok()
                        .filter(|t| !t.trim().is_empty())
                        .unwrap_or_else(|| "device-authenticated-session".to_string());
                    let mut up = crate::artifact_uploader::HttpScreenshotArtifactUploader::new(
                        &api_base, token,
                    )
                    .ok()?;
                    if let Ok(id) = identity_provider.load_identity() {
                        up = up.with_device_identity(Arc::new(id));
                    }
                    Some(Arc::new(up) as Arc<dyn ScreenshotArtifactUploader>)
                });

        let (handler, control, initial_cap_rev) = self.with_core(|c| {
            if c.driver_ctx.screenshot_uploader.is_none() {
                c.driver_ctx.screenshot_uploader = startup_uploader.clone();
            }
            let (h, ctrl) = c.attach_gateway_runtime_with_online(
                endpoint.connect_url.clone(),
                server_verifying_key,
                active_scope,
                real_drivers_enabled,
                false,
            )?;
            if !c.revoked {
                c.phase = ConnectionPhase::PairedOffline;
            }
            c.sync_capabilities();
            let rev = c.capability_revision;
            Ok::<_, ServiceError>((h, ctrl, rev))
        })??;

        self.supervisor.set_live_control(control.clone());

        let core_obs = Arc::clone(&self.core);
        let live_ctrl_obs = self.supervisor.live_control_arc();
        let epoch_obs = self.supervisor.active_wss_epoch_arc();
        let emergency_obs = self.supervisor.emergency_stopped_arc();
        let session_guard_obs = Arc::clone(&self.session_guard);
        let control_obs = control.clone();

        let wss_handle = GatewayWssRuntime::spawn(
            self.supervisor.tokio_handle(),
            epoch,
            endpoint,
            identity_provider,
            handler,
            control,
            initial_cap_rev,
            move |event| {
                if epoch_obs.load(Ordering::SeqCst) != epoch {
                    return;
                }
                match event {
                    WssRuntimeEvent::Connected { generation, .. } => {
                        if let Ok(mut guard) = core_obs.lock() {
                            if !guard.is_effectively_stopped() && !guard.revoked {
                                let keep_paused =
                                    control_obs.is_user_paused() || guard.has_unresolved_unknown();
                                guard.paused = keep_paused;
                                guard.driver_ctx.cancel_token = control_obs.live_cancel_token();
                                guard.phase = ConnectionPhase::Online;
                                guard.sync_capabilities();
                                guard.audit.push(format!(
                                    "WSS_CONNECTED: generation={generation} epoch={epoch}"
                                ));
                                if let Err(err) = guard.persist_control() {
                                    guard.control_persisted = false;
                                    guard.audit.push(format!("CONTROL_PERSIST_FAILED: {err}"));
                                }
                            }
                        }
                    }
                    WssRuntimeEvent::Disconnected { reason, .. } => {
                        if let Ok(mut guard) = core_obs.lock() {
                            guard.paused = true;
                            if !guard.revoked {
                                guard.phase = ConnectionPhase::PairedOffline;
                            }
                            guard.sync_capabilities();
                            guard
                                .audit
                                .push(format!("WSS_DISCONNECTED: reason={reason}"));
                            if let Err(err) = guard.persist_control() {
                                guard.control_persisted = false;
                                guard.audit.push(format!("CONTROL_PERSIST_FAILED: {err}"));
                            }
                        }
                    }
                    WssRuntimeEvent::RemoteControl { action, .. } => match action.as_str() {
                        "REVOKE" => {
                            emergency_obs.store(true, Ordering::SeqCst);
                            control_obs.trigger_revoke();
                            let purge_ctx = if let Ok(mut guard) = core_obs.lock() {
                                let _ = guard.revoke_local_device();
                                let target_id = guard.scope.device_identity_id.clone();
                                let target_opt = (!target_id.is_empty()
                                    && target_id != default_local_scope().device_identity_id)
                                    .then_some(target_id);
                                Some((guard.journal_path.clone(), target_opt))
                            } else {
                                None
                            };
                            if let Some((journal_path, target_opt)) = purge_ctx {
                                let purge_res = purge_enrollment_and_identity_keys_for_target(
                                    &journal_path,
                                    target_opt.as_deref(),
                                );
                                if let Ok(mut guard) = core_obs.lock() {
                                    match purge_res {
                                        Ok(purged) => guard.audit.push(format!(
                                            "REMOTE_REVOKE_KEYS_PURGED: count={purged}"
                                        )),
                                        Err(err) => guard
                                            .audit
                                            .push(format!("REMOTE_REVOKE_KEY_PURGE_FAILED: {err}")),
                                    }
                                    if let Err(err) = guard.persist_control() {
                                        guard.control_persisted = false;
                                        guard.audit.push(format!("CONTROL_PERSIST_FAILED: {err}"));
                                    }
                                }
                            }
                        }
                        "STOP" => {
                            emergency_obs.store(true, Ordering::SeqCst);
                            control_obs.trigger_local_stop();
                            if let Ok(mut guard) = core_obs.lock() {
                                let _ = guard.stop_local_emergency();
                            }
                        }
                        "PAUSE" => {
                            control_obs.set_paused(true);
                            if let Ok(mut guard) = core_obs.lock() {
                                let _ = guard.pause_local();
                            }
                        }
                        _ => {}
                    },
                    WssRuntimeEvent::DispatchProcessed { .. } => {
                        if let Ok(mut guard) = core_obs.lock() {
                            guard.refresh_journal_history();
                            guard.sync_capabilities();
                        }
                    }
                    WssRuntimeEvent::Stopped { reason, .. } => {
                        if epoch_obs.load(Ordering::SeqCst) == epoch {
                            if let Ok(mut slot) = live_ctrl_obs.write() {
                                *slot = None;
                            }
                            if let Ok(mut guard) = core_obs.lock() {
                                guard.sync_capabilities();
                                guard
                                    .audit
                                    .push(format!("WSS_RUNTIME_STOPPED: reason={reason}"));
                                if let Err(err) = guard.persist_control() {
                                    guard.control_persisted = false;
                                    guard.audit.push(format!("CONTROL_PERSIST_FAILED: {err}"));
                                }
                            }
                        }
                    }
                    WssRuntimeEvent::DispatchStarted { .. } => {
                        if real_drivers_enabled {
                            if let Err(err) = session_guard_obs.ensure_gui_automation_allowed() {
                                control_obs.set_paused(true);
                                if let Ok(mut guard) = core_obs.lock() {
                                    guard.paused = true;
                                    guard
                                        .audit
                                        .push(format!("INTERACTIVE_SESSION_GUARD_BLOCKED: {err}"));
                                    if let Err(err) = guard.persist_control() {
                                        guard.control_persisted = false;
                                        guard.audit.push(format!("CONTROL_PERSIST_FAILED: {err}"));
                                    }
                                }
                            }
                        }
                    }
                    WssRuntimeEvent::Reconnecting { .. }
                    | WssRuntimeEvent::CapabilityAcked { .. } => {}
                }
            },
        );

        self.supervisor.install_wss_handle(epoch, wss_handle)?;
        Ok(epoch)
    }

    pub fn connect_enrolled_dpapi(&self, enr: &PersistedEnrollment) -> Result<u64, ServiceError> {
        let server_verifying_key = decode_hex_exact::<32>(&enr.server_verifying_key_hex)?;
        let configured_pin = self.with_core(|c| c.ca_pin_sha256.clone()).ok().flatten();
        let effective_pin = configured_pin.as_deref().or(enr.ca_pin_sha256.as_deref());
        let auto_reconnect = self
            .with_core(|c| c.startup_prefs.auto_reconnect)
            .unwrap_or(true);
        let bound_ep = BoundWssEndpoint::build(&enr.connect_url, None, effective_pin)?
            .with_auto_reconnect(auto_reconnect);
        let provider = Arc::new(DpapiIdentityProvider {
            store_root: enr.identity_store_root.clone(),
            tenant_id: enr.tenant_id.clone(),
            owner_user_id: enr.owner_user_id.clone(),
            device_identity_id: enr.device_identity_id.clone(),
            device_id: enr.device_id.clone(),
            server_origin: enr.server_origin.clone(),
            revocation_generation: enr.revocation_generation,
        });
        let id = provider
            .load_identity()
            .map_err(|e| ServiceError::fatal("DPAPI_IDENTITY_LOAD_FAILED", e))?;
        let scope_key = scope_binding_key_from_enrollment(enr, id.os_user_sid())?;
        let _ = self.with_core(|c| {
            c.active_scope_key = Some(scope_key);
            if bound_ep.ca_pin_sha256.is_some() {
                c.ca_pin_sha256 = bound_ep.ca_pin_sha256.clone();
            }
        });
        let scope = build_scope_from_enrollment(enr, id.os_user_sid().to_owned());
        self.start_wss_connection_with_provider(
            bound_ep.wss,
            server_verifying_key,
            scope,
            enr.real_drivers_enabled,
            provider,
        )
    }

    /// Validates a QR pairing bundle for profile-bound enrollment without starting network I/O.
    ///
    /// Enforces separation between UI login and PC control grant (`real_drivers_enabled = false`),
    /// honors local E-stop and revocation, and enforces optional expected `profile_id` and CA pin consistency.
    pub fn prepare_profile_bound_enrollment(
        &self,
        raw_bundle: &str,
        expected_profile_id: Option<&str>,
        now_ms: u64,
    ) -> Result<ProfileBoundEnrollmentPlan, ServiceError> {
        let configured_pin = self.with_core(|c| {
            if c.is_effectively_stopped() || c.revoked || c.init_error.is_some() {
                return Err(ServiceError::recoverable(
                    "LOCAL_STOP_OR_REVOKED",
                    "cannot enroll device while locally emergency-stopped or revoked",
                ));
            }
            Ok(c.ca_pin_sha256.clone())
        })??;

        let bundle = QrPairingBundle::parse_and_validate(raw_bundle, now_ms)?;
        if let Some(expected) = expected_profile_id {
            let trimmed = expected.trim();
            if trimmed.is_empty() || bundle.profile_id != trimmed {
                return Err(ServiceError::recoverable(
                    "PAIRING_PROFILE_MISMATCH",
                    "QR pairing bundle profile does not match active profile",
                ));
            }
        }
        if let (Some(local_pin), Some(bundle_pin)) =
            (configured_pin.as_deref(), bundle.ca_pin_sha256.as_deref())
        {
            if !constant_time_eq(local_pin, bundle_pin) {
                return Err(ServiceError::recoverable(
                    "CA_PIN_MISMATCH",
                    "QR pairing bundle CA pin conflicts with configured local CA pin",
                ));
            }
        }
        let effective_pin = configured_pin.or_else(|| bundle.ca_pin_sha256.clone());
        let request = bundle.to_pairing_start_request();
        Ok(ProfileBoundEnrollmentPlan {
            profile_id: bundle.profile_id,
            ca_pin_sha256: effective_pin,
            request,
        })
    }

    /// Starts profile-bound device pairing from a scanned/imported QR pairing bundle.
    ///
    /// Pairing binds the device identity to the specified profile while keeping UI login
    /// strictly separate from PC control grant, local consent (`real_drivers_enabled = false`),
    /// and local emergency stop.
    pub async fn start_qr_device_pairing(
        &self,
        raw_bundle: &str,
        expected_profile_id: Option<&str>,
        now_ms: u64,
    ) -> Result<PairingChallengeDto, ServiceError> {
        let plan =
            self.prepare_profile_bound_enrollment(raw_bundle, expected_profile_id, now_ms)?;
        self.with_core(|c| {
            if c.ca_pin_sha256.is_none() {
                c.ca_pin_sha256 = plan.ca_pin_sha256.clone();
            }
            c.audit.push(format!(
                "QR_PROFILE_ENROLLMENT_STARTED: profile={} (pc_control_grant=false)",
                plan.profile_id
            ));
        })?;
        self.start_device_pairing(plan.request).await
    }

    pub async fn start_device_pairing(
        &self,
        req: PairingStartRequest,
    ) -> Result<PairingChallengeDto, ServiceError> {
        let (journal_path, configured_pin) = self.with_core(|c| {
            if c.is_effectively_stopped() || c.revoked || c.init_error.is_some() {
                return Err(ServiceError::recoverable(
                    "LOCAL_STOP_OR_REVOKED",
                    "cannot start pairing while stopped or revoked",
                ));
            }
            Ok((c.journal_path.clone(), c.ca_pin_sha256.clone()))
        })??;

        let _ = decode_hex_exact::<32>(&req.server_verifying_key_hex)?;
        let server_origin = derive_https_origin(&req.connect_url)?;
        let bound_ep = BoundWssEndpoint::build(
            &req.connect_url,
            Some(&req.pair_url),
            configured_pin.as_deref(),
        )?;
        let bootstrap = PairingBootstrap::new(
            decode_hex_exact::<16>(&req.pairing_id_hex)?,
            decode_hex_exact::<32>(&req.nonce_hex)?,
            req.issued_ms,
            req.expires_ms,
            decode_hex_exact::<32>(&req.token_hex)?,
        )
        .map_err(|e| {
            ServiceError::recoverable(
                "INVALID_PAIRING_BOOTSTRAP",
                format!("INVALID_PAIRING_BOOTSTRAP:{e:?}"),
            )
        })?;

        let store_root = default_identity_store_root(&journal_path);
        let dpapi = DpapiIdentityProvider {
            store_root: store_root.clone(),
            tenant_id: req.tenant_id.clone(),
            owner_user_id: req.owner_user_id.clone(),
            device_identity_id: req.device_identity_id.clone(),
            device_id: req.device_id.clone(),
            server_origin: server_origin.clone(),
            revocation_generation: 0,
        };
        let identity = dpapi
            .load_or_create_for_pairing()
            .map_err(|e| ServiceError::fatal("DPAPI_IDENTITY_UNAVAILABLE", e))?;
        let session = WssPairingClient::start_pairing(&bound_ep.wss, identity, bootstrap)
            .await
            .map_err(|e| ServiceError::recoverable("PAIRING_START_FAILED", e))?;
        let verification_code = session.verification_code().to_owned();

        let enrollment = PersistedEnrollment {
            connect_url: bound_ep.wss.connect_url,
            server_origin,
            tenant_id: req.tenant_id,
            owner_user_id: req.owner_user_id,
            device_identity_id: req.device_identity_id,
            device_id: req.device_id,
            workspace_id: req.workspace_id,
            task_id: req.task_id,
            server_verifying_key_hex: req.server_verifying_key_hex,
            revocation_generation: 0,
            real_drivers_enabled: req.real_drivers_enabled,
            identity_store_root: store_root,
            ca_pin_sha256: bound_ep.ca_pin_sha256,
        };
        {
            let mut slot = self.pending_pairing.lock().map_err(|_| {
                ServiceError::fatal("PAIRING_STATE_LOCKED", "pending pairing mutex poisoned")
            })?;
            *slot = Some(PendingPairingState {
                session,
                enrollment,
            });
        }
        let snapshot = self.with_core(|c| {
            c.audit
                .push("DEVICE_PAIRING_ATTACHED: オーナー承認コードを発行".into());
            c.persist_control()?;
            Ok(c.snapshot())
        })??;
        Ok(PairingChallengeDto {
            verification_code,
            snapshot,
        })
    }

    pub async fn complete_device_pairing(&self) -> Result<DeviceSnapshot, ServiceError> {
        let journal_path = self.with_core(|c| {
            if c.is_effectively_stopped() || c.revoked || c.init_error.is_some() {
                return Err(ServiceError::recoverable(
                    "LOCAL_STOP_OR_REVOKED",
                    "cannot complete pairing while stopped or revoked",
                ));
            }
            Ok(c.journal_path.clone())
        })??;

        let pending = {
            let mut slot = self.pending_pairing.lock().map_err(|_| {
                ServiceError::fatal("PAIRING_STATE_LOCKED", "pending pairing mutex poisoned")
            })?;
            slot.take().ok_or_else(|| {
                ServiceError::recoverable(
                    "NO_PENDING_PAIRING_SESSION",
                    "no active pairing session to complete",
                )
            })?
        };

        let _identity = WssPairingClient::complete_pairing(pending.session)
            .await
            .map_err(|e| ServiceError::recoverable("PAIRING_COMPLETE_FAILED", e))?;
        let enr_path = enrollment_file_path(&journal_path);
        write_enrollment_atomic(&enr_path, &pending.enrollment)?;
        self.connect_enrolled_dpapi(&pending.enrollment)?;

        self.with_core(|c| {
            c.audit
                .push("DEVICE_PAIRING_COMPLETED: 実WSS常駐接続を開始".into());
            c.persist_control()?;
            Ok(c.snapshot())
        })?
    }

    pub fn connect_gateway(&self) -> Result<DeviceSnapshot, ServiceError> {
        let journal_path = self.with_core(|c| {
            if c.is_effectively_stopped() || c.revoked || c.init_error.is_some() {
                return Err(ServiceError::recoverable(
                    "LOCAL_STOP_OR_REVOKED",
                    "cannot connect gateway while stopped or revoked",
                ));
            }
            Ok(c.journal_path.clone())
        })??;
        let enr_path = enrollment_file_path(&journal_path);
        let raw = std::fs::read_to_string(&enr_path).map_err(|_| {
            ServiceError::recoverable(
                "DEVICE_ENROLLMENT_NOT_FOUND",
                "no persisted device enrollment found",
            )
        })?;
        let enr: PersistedEnrollment = serde_json::from_str(&raw).map_err(|_| {
            ServiceError::fatal(
                "ENROLLMENT_METADATA_INVALID",
                "persisted enrollment.json is invalid",
            )
        })?;
        self.connect_enrolled_dpapi(&enr)?;
        self.snapshot()
    }

    pub fn try_autostart_enrolled_wss(&self) {
        let journal_path = match self.with_core(|c| {
            if c.is_effectively_stopped()
                || c.revoked
                || c.init_error.is_some()
                || c.has_unresolved_unknown()
            {
                return None;
            }
            Some(c.journal_path.clone())
        }) {
            Ok(Some(p)) if !p.as_os_str().is_empty() => p,
            _ => return,
        };
        let enr_path = enrollment_file_path(&journal_path);
        let Ok(raw) = std::fs::read_to_string(&enr_path) else {
            return;
        };
        let Ok(enr) = serde_json::from_str::<PersistedEnrollment>(&raw) else {
            let _ = self.with_core(|c| {
                c.audit
                    .push("ENROLLMENT_METADATA_INVALID: fail-closed offline".into());
            });
            return;
        };
        if let Err(err) = self.connect_enrolled_dpapi(&enr) {
            let _ = self.with_core(|c| {
                c.audit.push(format!("WSS_AUTOSTART_SKIPPED: {err}"));
            });
        }
    }

    pub fn dispatch_gateway_envelope<I: DispatchIdentity>(
        &self,
        identity: &I,
        envelope_json: &str,
        now_ms: u64,
    ) -> Result<String, ServiceError> {
        if self.supervisor.is_emergency_stopped() {
            return Err(ServiceError::recoverable(
                "LOCAL_STOP_OR_REVOKED",
                "emergency stop is active",
            ));
        }
        let handler = self.with_core(|c| {
            c.gateway_dispatch_handle().ok_or_else(|| {
                ServiceError::recoverable(
                    "GATEWAY_RUNTIME_NOT_ATTACHED",
                    "gateway runtime is not attached",
                )
            })
        })??;
        let envelope: serde_json::Value = serde_json::from_str(envelope_json).map_err(|_| {
            ServiceError::recoverable(
                "INVALID_DISPATCH_ENVELOPE_JSON",
                "invalid dispatch envelope JSON",
            )
        })?;
        if is_gui_automation_envelope(&envelope) {
            self.session_guard.ensure_gui_automation_allowed()?;
        }
        let prep = {
            let mut h = handler.lock().map_err(|_| {
                ServiceError::fatal(
                    "DISPATCH_HANDLER_POISONED",
                    "dispatch handler mutex poisoned",
                )
            })?;
            h.prepare_dispatch(identity, &envelope, now_ms)
        };
        let response_val = match prep {
            aiagent_device_drivers::gateway_dispatch::DispatchPrepOutcome::Immediate(v) => v,
            aiagent_device_drivers::gateway_dispatch::DispatchPrepOutcome::Admitted(prepared) => {
                let active_gen = prepared.session_generation();
                let exec_res =
                    aiagent_device_drivers::gateway_dispatch::execute_prepared_dispatch(&prepared);
                let mut h = handler.lock().map_err(|_| {
                    ServiceError::fatal(
                        "DISPATCH_HANDLER_POISONED",
                        "dispatch handler mutex poisoned",
                    )
                })?;
                h.finalize_prepared_dispatch(identity, *prepared, exec_res, active_gen)
            }
        };
        let response = serde_json::to_string(&response_val).map_err(|_| {
            ServiceError::fatal(
                "DISPATCH_RESPONSE_SERIALIZE_FAILED",
                "failed to serialize dispatch response",
            )
        })?;
        let _ = self.with_core(|c| {
            c.refresh_journal_history();
            c.sync_capabilities();
        });
        Ok(response)
    }

    pub fn query_gateway_receipt(&self, tool_intent_id: &str) -> Result<String, ServiceError> {
        let handler = self.with_core(|c| {
            c.gateway_dispatch_handle().ok_or_else(|| {
                ServiceError::recoverable(
                    "GATEWAY_RUNTIME_NOT_ATTACHED",
                    "gateway runtime is not attached",
                )
            })
        })??;
        let h = handler.lock().map_err(|_| {
            ServiceError::fatal(
                "DISPATCH_HANDLER_POISONED",
                "dispatch handler mutex poisoned",
            )
        })?;
        Ok(h.handle_receipt_query_json_str(tool_intent_id))
    }

    pub fn shutdown_wss_runtime(&self) {
        if let Ok(mut pairing) = self.pending_pairing.lock() {
            *pairing = None;
        }
        self.supervisor.shutdown_all();
    }
}

impl Drop for DeviceService {
    fn drop(&mut self) {
        self.shutdown_wss_runtime();
    }
}

/// Returns `true` when a gateway dispatch envelope targets GUI, desktop, or browser automation
/// that requires an active, unlocked, non-UAC, connected interactive Windows desktop session.
pub fn is_gui_automation_envelope(envelope: &serde_json::Value) -> bool {
    let op_str = envelope
        .get("capability")
        .or_else(|| envelope.get("operation"))
        .or_else(|| envelope.get("op"))
        .or_else(|| envelope.get("action"))
        .or_else(|| envelope.get("tool"))
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase);

    if let Some(op) = op_str {
        if op.starts_with("native_exec.")
            || op.starts_with("native.")
            || op.starts_with("fs.")
            || op.starts_with("exec.")
            || op.starts_with("build.")
            || op.starts_with("adb.")
        {
            return false;
        }
        if op.starts_with("desktop.")
            || op.starts_with("win32.")
            || op.starts_with("browser.")
            || op.starts_with("chrome.")
            || op.starts_with("cua.")
            || op.starts_with("gui.")
            || op.starts_with("ui.")
            || op.starts_with("screen.")
            || op.starts_with("window.")
            || op.starts_with("input.")
        {
            return true;
        }
    }

    if let Some(target_kind) = envelope
        .get("target")
        .and_then(|t| t.get("kind").or_else(|| t.get("type")))
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase)
    {
        if matches!(
            target_kind.as_str(),
            "desktop" | "desktop_app" | "browser" | "browser_origin" | "window" | "gui" | "cua"
        ) {
            return true;
        }
    }

    false
}

/// P1-4 / P2-6: Securely zeroizes and deletes ONLY the targeted identity's DPAPI `.key` file(s)
/// and deletes `enrollment.json` if it belongs to the targeted identity (or if no target filter
/// was specified).
pub fn purge_enrollment_and_identity_keys_for_target(
    journal_path: &Path,
    target_identity_id: Option<&str>,
) -> Result<usize, ServiceError> {
    if journal_path.as_os_str().is_empty() {
        return Ok(0);
    }
    let enr_path = enrollment_file_path(journal_path);
    let existing_enr = std::fs::read_to_string(&enr_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<PersistedEnrollment>(&raw).ok());
    let store_root = default_identity_store_root(journal_path);
    let purged =
        purge_device_identity_key_scoped(&store_root, existing_enr.as_ref(), target_identity_id)?;
    let should_delete_enrollment = match (&existing_enr, target_identity_id) {
        (Some(enr), Some(tid)) => enr.device_identity_id == tid,
        _ => true,
    };
    if should_delete_enrollment {
        securely_zeroize_and_delete_file(&enr_path)?;
    }
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn recover_legacy_stop_enforces_confirmation_and_permanent_revoke() {
        let dir = TempDir::new().unwrap();
        let svc = DeviceService::open_in(&dir.path().join("journal.db")).unwrap();
        svc.with_core(|c| {
            assert_eq!(
                c.recover_legacy_stop_internal("WRONG").unwrap_err().code,
                "OWNER_CONFIRMATION_REQUIRED"
            );
            assert_eq!(
                c.recover_legacy_stop_internal(LocalJournal::OWNER_RECOVERY_PHRASE)
                    .unwrap_err()
                    .code,
                "NOT_A_LEGACY_MIGRATED_STOP"
            );
            c.revoked = true;
            assert_eq!(
                c.recover_legacy_stop_internal(LocalJournal::OWNER_RECOVERY_PHRASE)
                    .unwrap_err()
                    .code,
                "CANNOT_RECOVER_REVOKED_DEVICE"
            );
        })
        .unwrap();
    }
}
