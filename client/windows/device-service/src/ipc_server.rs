//! `DeviceIpcServer`: wires `DeviceService`, `LifecycleManager`, and `InteractiveSessionGuard`
//! to `aiagent-device-ipc` (`IpcTransport`, `LeaseManager`, `SessionFence`, `IpcCommand`, `IpcEvent`).
//!
//! Security invariants:
//! - Enforces versioned CSPRNG handshake, transport-verified peer PID, session ID, scope binding,
//!   and strictly monotonic generation fencing on every command.
//! - Enforces single-controller lease exclusivity for all mutating commands.
//! - `EmergencyStop` (both over the dedicated out-of-band Estop pipe and the main IPC pipe)
//!   triggers the lock-free `EmergencyStopHandle` immediately without blocking on mutexes.
//! - Ordered lifecycle shutdown (`UiOnly`, `UiClosing`, `ShutdownService`) tears down WSS/runtime
//!   and emits the ACK + final `SnapshotUpdated` BEFORE signaling daemon shutdown.
//! - Pushes sequenced `IpcEventEnvelope` notifications (`SnapshotUpdated`, `AuditLogAppended`,
//!   `ConnectionStateChanged`, `LeaseChanged`, `PendingUnknownOpResolved`).

use crate::dto::{
    LocalPolicyInput, NativeExecConfigInput, PairingStartRequest, ScopeBindingKey, ServiceError,
    StartupPreferences,
};
use crate::lifecycle::{InteractiveSessionGuard, LifecycleAction, LifecycleManager};
use crate::service::{current_os_user_identity, DeviceService};
use crate::store::{
    constant_time_eq, derive_https_origin, is_unconnected_endpoint, validate_wss_endpoint,
    PersistedLocalPolicy, PersistedNativeExecConfig,
};
use crate::supervisor::EmergencyStopHandle;
use aiagent_device_ipc::{
    accept_handshake, generate_random_id, AuditLogEntry, CommandAck, CommandErrorPayload,
    CommandRequest, CommandResponse, CommandResult, DeviceConnectionState, DeviceStatusSnapshot,
    EmergencyStopAck, EmergencyStopRequest, IpcCommand, IpcError, IpcEvent, IpcEventEnvelope,
    IpcIdentityBinding, IpcTransport, IpcWireMessage, LeaseManager, LifecycleMode,
    LocalPolicyConfig, NativeExecConfig, PairingState, PendingUnknownOp, ReconcileAction,
    RuntimeLifecycleState, DEFAULT_LEASE_TTL_MS, IPC_PROTOCOL_VERSION,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const PAIRING_TTL_MS: u64 = 300_000;

#[derive(Clone, Debug)]
struct PendingIpcPairing {
    pairing_id: String,
    verification_code: String,
    account_scope: String,
    expires_at_epoch_ms: u64,
}

fn now_epoch_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
    )
    .unwrap_or(0)
}

fn current_os_session_id() -> Option<u32> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;
        let pid = unsafe { GetCurrentProcessId() };
        let mut session_id: u32 = 0;
        let ok = unsafe { ProcessIdToSessionId(pid, &mut session_id) };
        if ok != 0 {
            Some(session_id)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

fn ipc_error_code(err: &IpcError) -> &'static str {
    match err {
        IpcError::VersionMismatch { .. } => "VERSION_MISMATCH",
        IpcError::SessionMismatch { .. } => "SESSION_MISMATCH",
        IpcError::StaleGeneration { .. } => "STALE_GENERATION",
        IpcError::ReplayDetected { .. } => "REPLAY_DETECTED",
        IpcError::LeaseContention { .. } => "LEASE_CONTENTION",
        IpcError::LeaseExpired { .. } => "LEASE_EXPIRED",
        IpcError::LeaseOwnerMismatch { .. } => "LEASE_OWNER_MISMATCH",
        IpcError::UnauthorizedPeer { .. } => "UNAUTHORIZED_PEER",
        IpcError::InvalidScope(_) => "INVALID_SCOPE",
        _ => "IPC_ERROR",
    }
}

fn lifecycle_mode_to_runtime_state(mode: LifecycleMode) -> RuntimeLifecycleState {
    match mode {
        LifecycleMode::UiOnly => RuntimeLifecycleState::UiOnlyConfirmed,
        LifecycleMode::Unified => RuntimeLifecycleState::Unified,
        LifecycleMode::Headless => RuntimeLifecycleState::Headless,
    }
}

fn format_scope_label(key: &ScopeBindingKey, device_identity_id: Option<&str>) -> String {
    match device_identity_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!(
            "{}|{}|{}|{}|{}",
            key.canonical_server_origin, key.tenant_id, key.owner_id, key.device_id, id
        ),
        None => format!(
            "{}|{}|{}|{}",
            key.canonical_server_origin, key.tenant_id, key.owner_id, key.device_id
        ),
    }
}

fn persisted_policy_to_ipc(p: &PersistedLocalPolicy) -> LocalPolicyConfig {
    LocalPolicyConfig {
        allow_file_read: p.allow_file_read,
        allow_file_write: p.allow_file_write,
        allow_browser_relay: p.allow_browser_relay || !p.browser_origins.is_empty(),
        require_confirmation_for_destructive: p.require_confirmation_for_destructive,
        allowed_workspace_roots: p.allowed_workspace_roots.clone(),
        allowed_desktop_apps: p.desktop_apps.clone(),
        allowed_browser_origins: p.browser_origins.clone(),
        allow_screen_capture_opt_in: p.allow_screen_capture_opt_in,
        allow_desktop_input_opt_in: p.allow_desktop_input_opt_in,
    }
}

fn persisted_native_exec_to_ipc(n: &PersistedNativeExecConfig) -> NativeExecConfig {
    let default_cfg = NativeExecConfig::default();
    NativeExecConfig {
        enabled: n.enabled,
        max_concurrent_jobs: if n.max_concurrent_jobs > 0 {
            n.max_concurrent_jobs
        } else {
            default_cfg.max_concurrent_jobs
        },
        timeout_secs: if n.timeout_secs > 0 {
            n.timeout_secs
        } else {
            default_cfg.timeout_secs
        },
        allowlisted_profiles: n.allowlisted_profiles.clone(),
        workspace_id: n.workspace_id.clone(),
        workspace_root: n.workspace_root.clone(),
        allowed_operations: n.allowed_operations.clone(),
        cache_enabled: n.cache_enabled,
        cache_max_entries: if n.cache_max_entries > 0 {
            n.cache_max_entries
        } else {
            default_cfg.cache_max_entries
        },
        cache_max_bytes: if n.cache_max_bytes > 0 {
            n.cache_max_bytes
        } else {
            default_cfg.cache_max_bytes
        },
        watch_filesystem: n.watch_filesystem,
        max_output_bytes: if n.max_output_bytes > 0 {
            n.max_output_bytes
        } else {
            default_cfg.max_output_bytes
        },
        encoding_mode: if n.encoding_mode.trim().is_empty() {
            default_cfg.encoding_mode
        } else {
            n.encoding_mode.clone()
        },
    }
}

/// Parses a structured IPC `account_scope` string into `(ScopeBindingKey, device_identity_id)`.
///
/// Requires a structured 4- or 5-part pipe-delimited scope:
/// `https://origin|tenant_id|owner_id|device_id[|device_identity_id]`
///
/// Bare labels, `"default"`, and placeholder origins (`https://local.aiagent.invalid`) are rejected
/// fail-closed per R11-04.
pub fn parse_ipc_account_scope(raw: &str) -> Result<(ScopeBindingKey, String), ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
        return Err(ServiceError::recoverable(
            "INVALID_ACCOUNT_SCOPE",
            "account_scope must be non-empty, <= 512 chars, and contain no control characters",
        ));
    }
    if trimmed.eq_ignore_ascii_case("default") {
        return Err(ServiceError::recoverable(
            "INVALID_ACCOUNT_SCOPE",
            "sentinel account_scope 'default' is forbidden",
        ));
    }
    let parts: Vec<&str> = trimmed.split('|').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err(ServiceError::recoverable(
            "INVALID_ACCOUNT_SCOPE",
            "account_scope must have 4 or 5 pipe-delimited fields: https://origin|tenant|owner|device[|device_identity_id]",
        ));
    }
    let origin = parts[0].trim();
    if origin.eq_ignore_ascii_case("https://local.aiagent.invalid") {
        return Err(ServiceError::recoverable(
            "INVALID_ACCOUNT_SCOPE",
            "placeholder origin 'https://local.aiagent.invalid' is forbidden",
        ));
    }
    let os_user = current_os_user_identity();
    let key = ScopeBindingKey::new(origin, &os_user, parts[1], parts[2], parts[3])?;
    let identity_id = if parts.len() == 5 && !parts[4].trim().is_empty() {
        parts[4].trim().to_owned()
    } else {
        format!("dev-id-{}", key.device_id)
    };
    Ok((key, identity_id))
}

/// IPC server bridging `aiagent-device-ipc` transports (`NamedPipeServer` or `InMemoryEndpoint`)
/// to `DeviceService`, `LifecycleManager`, and `InteractiveSessionGuard`.
pub struct DeviceIpcServer {
    service: Arc<DeviceService>,
    emergency_stop: EmergencyStopHandle,
    lifecycle: Arc<Mutex<LifecycleManager>>,
    session_guard: Arc<InteractiveSessionGuard>,
    lease_manager: Arc<Mutex<LeaseManager>>,
    server_pid: u32,
    snapshot_seq: Arc<AtomicU64>,
    event_seq: Arc<AtomicU64>,
    ipc_session_generation: Arc<AtomicU64>,
    active_account_scope: Arc<Mutex<String>>,
    ipc_local_policy: Arc<Mutex<LocalPolicyConfig>>,
    ipc_native_exec: Arc<Mutex<NativeExecConfig>>,
    pending_pairing: Arc<Mutex<Option<PendingIpcPairing>>>,
    auto_reconnect: Arc<AtomicBool>,
    tray_enabled: Arc<AtomicBool>,
    runtime_lifecycle_state: Arc<Mutex<RuntimeLifecycleState>>,
    ui_session_instance_id: Arc<Mutex<Option<String>>>,
    transport_instance_id: String,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// RAII guard ensuring a connection's controller lease is released on every exit path
/// of `DeviceIpcServer::serve_connection` (including client disconnect `IpcError::Closed`).
struct ConnectionLeaseGuard<'a> {
    lease_manager: &'a Mutex<LeaseManager>,
    session_id: String,
}

impl Drop for ConnectionLeaseGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut lm) = self.lease_manager.lock() {
            lm.release_for_session(&self.session_id);
        }
    }
}

impl DeviceIpcServer {
    pub fn new(
        service: Arc<DeviceService>,
        lifecycle: Arc<Mutex<LifecycleManager>>,
        session_guard: Arc<InteractiveSessionGuard>,
        server_pid: u32,
    ) -> Self {
        Self::with_lease_ttl(
            service,
            lifecycle,
            session_guard,
            server_pid,
            DEFAULT_LEASE_TTL_MS,
        )
    }

    pub fn with_lease_ttl(
        service: Arc<DeviceService>,
        lifecycle: Arc<Mutex<LifecycleManager>>,
        session_guard: Arc<InteractiveSessionGuard>,
        server_pid: u32,
        lease_ttl_ms: u64,
    ) -> Self {
        let emergency_stop = service.emergency_stop_handle();
        let initial_mode = lifecycle
            .lock()
            .map(|l| l.mode())
            .unwrap_or(LifecycleMode::UiOnly);
        let initial_runtime_state = lifecycle_mode_to_runtime_state(initial_mode);
        let transport_instance_id =
            generate_random_id("svc").unwrap_or_else(|_| format!("svc-pid-{server_pid}"));

        let (
            initial_scope,
            initial_policy,
            initial_native_exec,
            initial_auto_reconnect,
            initial_tray,
        ) = service
            .with_core(|c| {
                let scope = c
                    .active_scope_key
                    .as_ref()
                    .map(|k| format_scope_label(k, Some(&c.scope.device_identity_id)))
                    .unwrap_or_default();
                let pol = persisted_policy_to_ipc(&c.extended_policy);
                let native = persisted_native_exec_to_ipc(&c.persisted_native_exec);
                (
                    scope,
                    pol,
                    native,
                    c.startup_prefs.auto_reconnect,
                    c.startup_prefs.tray_enabled,
                )
            })
            .unwrap_or_else(|_| {
                (
                    String::new(),
                    LocalPolicyConfig::default(),
                    NativeExecConfig::default(),
                    false,
                    false,
                )
            });

        Self {
            service,
            emergency_stop,
            lifecycle,
            session_guard,
            lease_manager: Arc::new(Mutex::new(LeaseManager::new(lease_ttl_ms))),
            server_pid,
            snapshot_seq: Arc::new(AtomicU64::new(1)),
            event_seq: Arc::new(AtomicU64::new(0)),
            ipc_session_generation: Arc::new(AtomicU64::new(0)),
            active_account_scope: Arc::new(Mutex::new(initial_scope)),
            ipc_local_policy: Arc::new(Mutex::new(initial_policy)),
            ipc_native_exec: Arc::new(Mutex::new(initial_native_exec)),
            pending_pairing: Arc::new(Mutex::new(None)),
            auto_reconnect: Arc::new(AtomicBool::new(initial_auto_reconnect)),
            tray_enabled: Arc::new(AtomicBool::new(initial_tray)),
            runtime_lifecycle_state: Arc::new(Mutex::new(initial_runtime_state)),
            ui_session_instance_id: Arc::new(Mutex::new(None)),
            transport_instance_id,
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_notify: None,
        }
    }

    /// Attaches a shared shutdown flag and optional wake-up callback (e.g. `WindowsShutdownEvent::signal`).
    pub fn with_shutdown_signal(
        mut self,
        shutdown_flag: Arc<AtomicBool>,
        shutdown_notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        self.shutdown_flag = shutdown_flag;
        self.shutdown_notify = shutdown_notify;
        self
    }

    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_flag.load(Ordering::SeqCst)
    }

    pub fn runtime_lifecycle_state(&self) -> RuntimeLifecycleState {
        self.runtime_lifecycle_state
            .lock()
            .map(|s| *s)
            .unwrap_or(RuntimeLifecycleState::Unknown)
    }

    fn set_runtime_lifecycle_state(&self, state: RuntimeLifecycleState) {
        if let Ok(mut slot) = self.runtime_lifecycle_state.lock() {
            *slot = state;
        }
    }

    fn trigger_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        if let Some(cb) = &self.shutdown_notify {
            cb();
        }
    }

    fn hydrate_cached_ipc_config(&self) {
        if let Ok((scope, pol, native)) = self.service.with_core(|c| {
            let scope = c
                .active_scope_key
                .as_ref()
                .map(|k| format_scope_label(k, Some(&c.scope.device_identity_id)))
                .unwrap_or_default();
            (
                scope,
                persisted_policy_to_ipc(&c.extended_policy),
                persisted_native_exec_to_ipc(&c.persisted_native_exec),
            )
        }) {
            if let Ok(mut s) = self.active_account_scope.lock() {
                *s = scope;
            }
            if let Ok(mut p) = self.ipc_local_policy.lock() {
                *p = pol;
            }
            if let Ok(mut n) = self.ipc_native_exec.lock() {
                *n = native;
            }
        }
    }

    pub fn service(&self) -> &Arc<DeviceService> {
        &self.service
    }

    pub fn lifecycle(&self) -> &Arc<Mutex<LifecycleManager>> {
        &self.lifecycle
    }

    pub fn session_guard(&self) -> &Arc<InteractiveSessionGuard> {
        &self.session_guard
    }

    /// Handles an out-of-band Emergency Stop request arriving on the dedicated Estop Named Pipe
    /// (`\\.\pipe\aiagent-device-estop-v1-<sid_hash>`).
    ///
    /// Lock-free / non-blocking contract (R11-03):
    /// - Immediately latches `EmergencyStopHandle` before touching any mutex.
    /// - Never blocks on `lease_manager.lock()` or `core.lock()` (uses `try_lock()` / `try_stop_local_fast`).
    /// - Reports honest `control_persisted` reflecting whether durable control persistence completed synchronously.
    pub fn handle_emergency_stop_request(&self, req: &EmergencyStopRequest) -> EmergencyStopAck {
        self.emergency_stop.trigger();
        if let Ok(mut pending) = self.pending_pairing.try_lock() {
            *pending = None;
        }
        if let Ok(mut lm) = self.lease_manager.try_lock() {
            lm.preempt_all();
        }
        let control_persisted = self
            .service
            .try_stop_local_fast(&req.reason)
            .unwrap_or(false);
        EmergencyStopAck {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: req.request_id.clone(),
            stopped_at_epoch_ms: now_epoch_ms(),
            control_persisted,
            server_pid: self.server_pid,
        }
    }

    /// Executes the ordered shutdown sequence (R11-02):
    /// `DisableRequested -> Draining -> Stopping -> target_state`.
    ///
    /// Caller MUST send the ACK + final `SnapshotUpdated` over the active IPC transport
    /// BEFORE invoking `self.trigger_shutdown()`.
    fn execute_ordered_shutdown(
        &self,
        target_state: RuntimeLifecycleState,
        reason: &str,
    ) -> Result<(), ServiceError> {
        self.set_runtime_lifecycle_state(RuntimeLifecycleState::DisableRequested);
        if let Ok(mut pending) = self.pending_pairing.lock() {
            *pending = None;
        }
        if let Ok(mut lm) = self.lease_manager.lock() {
            lm.preempt_all();
        }
        self.set_runtime_lifecycle_state(RuntimeLifecycleState::Draining);
        self.service.disconnect_local()?;
        self.service.shutdown_wss_runtime();
        self.service.with_core(|c| {
            c.audit.push(format!("ORDERED_SHUTDOWN: reason={reason}"));
            c.persist_control()
        })??;
        self.set_runtime_lifecycle_state(RuntimeLifecycleState::Stopping);
        self.set_runtime_lifecycle_state(target_state);
        Ok(())
    }

    /// Runs the full ordered shutdown sequence when the launching unified GUI process exits.
    pub fn shutdown_on_parent_exit(&self) -> Result<(), ServiceError> {
        let res = self
            .execute_ordered_shutdown(RuntimeLifecycleState::StoppedConfirmed, "parent_ui_exited");
        self.trigger_shutdown();
        res
    }

    /// Builds an authoritative `DeviceStatusSnapshot` reflecting current `DeviceService`,
    /// `LifecycleManager`, `LeaseManager`, typed `IpcIdentityBinding`, pending UNKNOWN ops,
    /// and audit log state.
    pub fn build_snapshot(&self, now_ms: u64) -> DeviceStatusSnapshot {
        let seq = self.snapshot_seq.fetch_add(1, Ordering::SeqCst);
        let svc_snap = self.service.snapshot().ok();
        let (lifecycle_mode, keep_in_tray_on_close, autostart_on_login) = self
            .lifecycle
            .lock()
            .map(|l| {
                let cfg = l.config();
                (
                    cfg.mode,
                    cfg.persist_in_background_on_ui_close,
                    cfg.autostart_on_login,
                )
            })
            .unwrap_or((LifecycleMode::UiOnly, false, false));
        let runtime_lifecycle_state = self.runtime_lifecycle_state();
        let active_lease = self
            .lease_manager
            .lock()
            .ok()
            .and_then(|mut lm| lm.active_summary(now_ms));
        let account_scope = self
            .active_account_scope
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        let local_policy = self
            .ipc_local_policy
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default();
        let native_exec = self
            .ipc_native_exec
            .lock()
            .map(|n| n.clone())
            .unwrap_or_default();
        let has_pending_pairing = self
            .pending_pairing
            .lock()
            .ok()
            .is_some_and(|p| p.is_some());
        let ui_session_instance_id = self
            .ui_session_instance_id
            .lock()
            .ok()
            .and_then(|u| u.clone());
        let ipc_session_generation = self.ipc_session_generation.load(Ordering::SeqCst);
        let device_connection_generation = self.service.active_wss_epoch();
        let tray_enabled = self.tray_enabled.load(Ordering::SeqCst);
        let auto_reconnect = self.auto_reconnect.load(Ordering::SeqCst);

        match svc_snap {
            Some(snap) => {
                let connection_state =
                    if snap.stopped || snap.revoked || self.emergency_stop.is_triggered() {
                        DeviceConnectionState::Stopped
                    } else if snap.connection == "JOURNAL_UNAVAILABLE" {
                        DeviceConnectionState::Error
                    } else if snap.connection == "ONLINE_AUTHENTICATED"
                        || snap.connection == "ONLINE_MOCK"
                    {
                        if snap.paused {
                            DeviceConnectionState::Paused
                        } else {
                            DeviceConnectionState::Connected
                        }
                    } else if snap.paused && !is_unconnected_endpoint(&snap.server_endpoint) {
                        DeviceConnectionState::Paused
                    } else {
                        DeviceConnectionState::Disconnected
                    };

                let pairing_state = if snap.revoked {
                    PairingState::Revoked
                } else if has_pending_pairing {
                    PairingState::PairingInProgress
                } else if snap.phase == "ONLINE_AUTHENTICATED"
                    || snap.phase == "ONLINE_MOCK"
                    || snap.phase == "PAIRED_OFFLINE"
                {
                    PairingState::Paired
                } else {
                    PairingState::Unpaired
                };

                let gateway_endpoint = if is_unconnected_endpoint(&snap.server_endpoint) {
                    None
                } else {
                    Some(snap.server_endpoint.clone())
                };

                let (scoped_origin, raw_tenant_id) =
                    if let Some((orig, tid)) = snap.tenant_id.split_once('|') {
                        (Some(orig.to_owned()), tid.to_owned())
                    } else {
                        (None, snap.tenant_id.clone())
                    };
                let canonical_server_origin = gateway_endpoint
                    .as_deref()
                    .and_then(|u| derive_https_origin(u).ok())
                    .or(scoped_origin);

                let device_id = if snap.device_id == "unpaired-device" {
                    None
                } else {
                    Some(snap.device_id.clone())
                };
                let tenant_id = if raw_tenant_id == "unpaired-tenant" {
                    None
                } else {
                    Some(raw_tenant_id)
                };
                let owner_user_id = if snap.owner_user_id == "unpaired-owner" {
                    None
                } else {
                    Some(snap.owner_user_id.clone())
                };
                let device_identity_id = if snap.device_identity_id == "unpaired-device-identity" {
                    None
                } else {
                    Some(snap.device_identity_id.clone())
                };

                let identity_binding = IpcIdentityBinding {
                    canonical_server_origin,
                    tenant_id,
                    owner_user_id,
                    device_id: device_id.clone(),
                    device_identity_id,
                    os_user_sid: Some(current_os_user_identity()),
                    os_session_id: current_os_session_id(),
                    ui_session_instance_id,
                    transport_instance_id: Some(self.transport_instance_id.clone()),
                    device_connection_generation,
                    ipc_session_generation,
                    controller_lease_id: active_lease.as_ref().map(|l| l.lease_id.clone()),
                };

                let pending_unknown_ops = snap
                    .journal_history
                    .iter()
                    .filter(|j| j.requires_reconfirmation)
                    .map(|j| PendingUnknownOp {
                        op_id: j.intent_id.clone(),
                        description: format!("Journal effect {} in state {}", j.intent_id, j.state),
                        detected_at_epoch_ms: now_ms,
                        reconcilable: true,
                    })
                    .collect();

                let recent_audit_entries = snap
                    .audit
                    .iter()
                    .rev()
                    .take(20)
                    .enumerate()
                    .map(|(idx, line)| AuditLogEntry {
                        entry_id: format!("audit-{seq}-{idx}"),
                        timestamp_epoch_ms: now_ms,
                        action: line.split(':').next().unwrap_or("audit").trim().to_owned(),
                        outcome: "recorded".to_owned(),
                        actor: "device-service".to_owned(),
                        detail: line.clone(),
                    })
                    .collect();

                let target_windows = snap
                    .target_windows
                    .iter()
                    .map(|w| format!("{} ({})", w.title, w.process_name))
                    .collect();

                DeviceStatusSnapshot {
                    device_id,
                    account_scope,
                    connection_state,
                    pairing_state,
                    lifecycle_mode,
                    gateway_endpoint,
                    local_policy,
                    native_exec,
                    active_lease,
                    pending_unknown_ops,
                    recent_audit_entries,
                    snapshot_seq: seq,
                    updated_at_epoch_ms: now_ms,
                    identity_binding,
                    ca_pin_sha256: snap.ca_pin_sha256,
                    runtime_lifecycle_state,
                    control_persisted: snap.persisted,
                    cloud_authorized: snap.cloud_authorized,
                    real_device_io_enabled: snap.real_device_io_enabled,
                    capability_revision: snap.capability_revision,
                    grant_expires_at_ms: snap.grant_expires_at_ms,
                    target_windows,
                    keep_in_tray_on_close,
                    autostart_on_login,
                    tray_enabled,
                    auto_reconnect,
                }
            }
            None => DeviceStatusSnapshot {
                account_scope,
                connection_state: DeviceConnectionState::Error,
                pairing_state: PairingState::Unpaired,
                lifecycle_mode,
                local_policy,
                native_exec,
                active_lease,
                snapshot_seq: seq,
                updated_at_epoch_ms: now_ms,
                identity_binding: IpcIdentityBinding {
                    os_user_sid: Some(current_os_user_identity()),
                    os_session_id: current_os_session_id(),
                    ui_session_instance_id,
                    transport_instance_id: Some(self.transport_instance_id.clone()),
                    device_connection_generation,
                    ipc_session_generation,
                    ..IpcIdentityBinding::default()
                },
                runtime_lifecycle_state,
                keep_in_tray_on_close,
                autostart_on_login,
                tray_enabled,
                auto_reconnect,
                ..DeviceStatusSnapshot::default()
            },
        }
    }

    /// Builds a non-blocking fallback `Stopped` snapshot when `core.try_lock()` contended during
    /// `EmergencyStop`, preserving cached identity/policy/lifecycle fields instead of resetting to defaults.
    fn build_nonblocking_stopped_snapshot(&self, now_ms: u64) -> DeviceStatusSnapshot {
        let seq = self.snapshot_seq.fetch_add(1, Ordering::SeqCst);
        let account_scope = self
            .active_account_scope
            .try_lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        let (lifecycle_mode, keep_in_tray_on_close, autostart_on_login) = self
            .lifecycle
            .try_lock()
            .map(|l| {
                let cfg = l.config();
                (
                    cfg.mode,
                    cfg.persist_in_background_on_ui_close,
                    cfg.autostart_on_login,
                )
            })
            .unwrap_or((LifecycleMode::UiOnly, false, false));
        let runtime_lifecycle_state = self
            .runtime_lifecycle_state
            .try_lock()
            .map(|s| *s)
            .unwrap_or(RuntimeLifecycleState::Unknown);
        let local_policy = self
            .ipc_local_policy
            .try_lock()
            .map(|p| p.clone())
            .unwrap_or_default();
        let native_exec = self
            .ipc_native_exec
            .try_lock()
            .map(|n| n.clone())
            .unwrap_or_default();

        DeviceStatusSnapshot {
            account_scope,
            connection_state: DeviceConnectionState::Stopped,
            lifecycle_mode,
            local_policy,
            native_exec,
            snapshot_seq: seq,
            updated_at_epoch_ms: now_ms,
            identity_binding: IpcIdentityBinding {
                os_user_sid: Some(current_os_user_identity()),
                os_session_id: current_os_session_id(),
                transport_instance_id: Some(self.transport_instance_id.clone()),
                device_connection_generation: self.service.active_wss_epoch(),
                ipc_session_generation: self.ipc_session_generation.load(Ordering::SeqCst),
                ..IpcIdentityBinding::default()
            },
            runtime_lifecycle_state,
            control_persisted: false,
            keep_in_tray_on_close,
            autostart_on_login,
            tray_enabled: self.tray_enabled.load(Ordering::SeqCst),
            auto_reconnect: self.auto_reconnect.load(Ordering::SeqCst),
            ..DeviceStatusSnapshot::default()
        }
    }

    /// Serves a single authenticated IPC client connection from handshake until close/error.
    pub fn serve_connection<T: IpcTransport>(&self, transport: &mut T) -> Result<(), IpcError> {
        let verified_peer_pid = transport.peer_pid()?;

        // 1. Versioned CSPRNG handshake with account_scope verification (R11-04).
        let hello = match transport.recv_message()? {
            IpcWireMessage::HandshakeHello(h) => h,
            other => {
                return Err(IpcError::HandshakeFailed(format!(
                    "expected HandshakeHello, got {:?}",
                    std::mem::discriminant(&other)
                )));
            }
        };

        if hello.account_scope.len() > 512 || hello.account_scope.chars().any(char::is_control) {
            return Err(IpcError::InvalidScope(
                "account_scope must be <= 512 chars and contain no control characters".to_owned(),
            ));
        }
        let requested_scope = hello.account_scope.trim();
        if requested_scope.eq_ignore_ascii_case("default") {
            return Err(IpcError::InvalidScope(
                "forbidden sentinel account_scope 'default' rejected".to_owned(),
            ));
        }
        let active_scope = self
            .active_account_scope
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        if !active_scope.is_empty() && requested_scope != active_scope {
            return Err(IpcError::InvalidScope(format!(
                "handshake account_scope '{requested_scope}' does not match active enrolled scope '{active_scope}'"
            )));
        }

        let now_ms = now_epoch_ms();
        let initial_snapshot = self.build_snapshot(now_ms);
        let (ack, mut fence) = {
            let mut lm = self
                .lease_manager
                .lock()
                .map_err(|_| IpcError::HandshakeFailed("lease manager poisoned".to_owned()))?;
            accept_handshake(
                &hello,
                verified_peer_pid,
                self.server_pid,
                &mut lm,
                initial_snapshot,
                now_ms,
            )?
        };
        let session_id = ack.session_id.clone();
        let _lease_guard = ConnectionLeaseGuard {
            lease_manager: &self.lease_manager,
            session_id: session_id.clone(),
        };
        self.ipc_session_generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut lm) = self.lifecycle.lock() {
            lm.mark_ui_attached();
        }
        if let Ok(mut ui_slot) = self.ui_session_instance_id.lock() {
            *ui_slot = Some(session_id.clone());
        }
        transport.send_message(&IpcWireMessage::HandshakeAck(Box::new(ack)))?;

        // 2. Command dispatch loop.
        loop {
            if self.is_shutdown_requested() {
                return Ok(());
            }
            let wire = match transport.recv_message() {
                Ok(msg) => msg,
                Err(IpcError::Closed | IpcError::Cancelled) => return Ok(()),
                Err(err) => return Err(err),
            };

            let req = match wire {
                IpcWireMessage::CommandRequest(req) => req,
                other => {
                    return Err(IpcError::MalformedJson(format!(
                        "unexpected wire message after handshake: {:?}",
                        std::mem::discriminant(&other)
                    )));
                }
            };

            let (response, events, should_shutdown) =
                self.handle_command_request(&req, &mut fence, verified_peer_pid);

            // Push events produced by this command before sending the CommandResponse so that
            // clients receive all side-effect notifications deterministically before observing
            // the command acknowledgement (ClientSession buffers EventPush frames until CommandResponse).
            for event in events {
                let seq = self.event_seq.fetch_add(1, Ordering::SeqCst) + 1;
                let env = IpcEventEnvelope {
                    session_id: session_id.clone(),
                    seq,
                    event,
                };
                if let Err(IpcError::Closed | IpcError::Cancelled) =
                    transport.send_message(&IpcWireMessage::EventPush(env))
                {
                    if should_shutdown {
                        self.trigger_shutdown();
                    }
                    return Ok(());
                }
            }
            let send_res = transport.send_message(&IpcWireMessage::CommandResponse(response));
            if should_shutdown {
                // ACK + final SnapshotUpdated have been written to the client transport;
                // now signal the daemon process to exit cleanly.
                self.trigger_shutdown();
                return Ok(());
            }
            send_res?;
        }
    }

    fn handle_command_request(
        &self,
        req: &CommandRequest,
        fence: &mut aiagent_device_ipc::SessionFence,
        verified_peer_pid: u32,
    ) -> (CommandResponse, Vec<IpcEvent>, bool) {
        // 1. Enforce protocol version, session ID, peer PID, and strictly monotonic generation.
        if let Err(err) = fence.validate_and_advance(req, verified_peer_pid) {
            return (
                CommandResponse {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    session_id: fence.session_id.clone(),
                    generation: req.generation,
                    request_id: req.request_id.clone(),
                    result: CommandResult::Err(CommandErrorPayload {
                        code: ipc_error_code(&err).to_owned(),
                        message: err.to_string(),
                    }),
                },
                Vec::new(),
                false,
            );
        }

        let now_ms = now_epoch_ms();

        // 2. LOCK-FREE IMMEDIATE EMERGENCY STOP PREEMPTION (R11-03):
        //    Trigger atomic kill-switch immediately and use non-blocking try_lock() on
        //    LeaseManager so a contended mutex can NEVER delay EmergencyStop.
        if matches!(req.command, IpcCommand::EmergencyStop { .. }) {
            self.emergency_stop.trigger();
            let preempted_lease = self
                .lease_manager
                .try_lock()
                .ok()
                .and_then(|mut lm| lm.authorize_command(req, now_ms).ok())
                .unwrap_or(false);
            let (result, events, should_shutdown) =
                self.execute_command(&req.command, preempted_lease, now_ms);
            return (
                CommandResponse {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    session_id: req.session_id.clone(),
                    generation: req.generation,
                    request_id: req.request_id.clone(),
                    result,
                },
                events,
                should_shutdown,
            );
        }

        // 3. Authorize single-controller lease for all other commands.
        let preempted_lease = {
            let Ok(mut lm) = self.lease_manager.lock() else {
                return (
                    self.err_response(
                        req,
                        "LEASE_MANAGER_POISONED",
                        "lease manager mutex poisoned",
                    ),
                    Vec::new(),
                    false,
                );
            };
            match lm.authorize_command(req, now_ms) {
                Ok(preempted) => preempted,
                Err(err) => {
                    return (
                        self.err_response(req, ipc_error_code(&err), err.to_string()),
                        Vec::new(),
                        false,
                    );
                }
            }
        };

        // 4. Execute the typed IPC command.
        let (result, events, should_shutdown) =
            self.execute_command(&req.command, preempted_lease, now_ms);
        (
            CommandResponse {
                protocol_version: IPC_PROTOCOL_VERSION,
                session_id: req.session_id.clone(),
                generation: req.generation,
                request_id: req.request_id.clone(),
                result,
            },
            events,
            should_shutdown,
        )
    }

    fn execute_command(
        &self,
        command: &IpcCommand,
        preempted_lease: bool,
        now_ms: u64,
    ) -> (CommandResult, Vec<IpcEvent>, bool) {
        match command {
            IpcCommand::GetSnapshot => {
                let snap = self.build_snapshot(now_ms);
                (
                    CommandResult::Ok(CommandAck::Snapshot(Box::new(snap))),
                    Vec::new(),
                    false,
                )
            }

            IpcCommand::Ping { client_epoch_ms } => (
                CommandResult::Ok(CommandAck::Pong {
                    client_epoch_ms: *client_epoch_ms,
                    server_epoch_ms: now_ms,
                }),
                Vec::new(),
                false,
            ),

            IpcCommand::ConfigureConnection {
                gateway_url,
                tls_pin_sha256,
                auto_reconnect,
            } => {
                let pin = tls_pin_sha256.clone().unwrap_or_default();
                match self.service.configure_connection(gateway_url.clone(), pin) {
                    Ok(_) => {
                        self.auto_reconnect.store(*auto_reconnect, Ordering::SeqCst);
                        // Persist auto_reconnect alongside startup preferences.
                        let prefs_res = self.service.with_core(|c| c.startup_prefs.clone());
                        if let Ok(mut prefs) = prefs_res {
                            prefs.auto_reconnect = *auto_reconnect;
                            if let Err(e) = self.service.configure_startup_preferences(prefs) {
                                return (self.svc_err(e), Vec::new(), false);
                            }
                        }
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            self.make_audit_event(
                                now_ms,
                                "configure_connection",
                                "ok",
                                gateway_url,
                            ),
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: "connection configured".to_owned(),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::StartPairing {
                gateway_url,
                account_scope,
                bootstrap_token,
                tenant_id,
                owner_user_id,
                server_origin,
            } => {
                if self.emergency_stop.is_triggered() {
                    return (
                        self.err_result(
                            "LOCAL_STOP_OR_REVOKED",
                            "cannot start pairing while stopped",
                        ),
                        Vec::new(),
                        false,
                    );
                }
                let validated_url = match validate_wss_endpoint(gateway_url) {
                    Ok(u) => u,
                    Err(e) => return (self.svc_err(e), Vec::new(), false),
                };
                // Parse signed PairingStartRequest JSON from `bootstrap_token` if provided,
                // otherwise fall back to `account_scope` for backward compatibility.
                let bootstrap_json = bootstrap_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| account_scope.trim());
                let mut pairing_req: PairingStartRequest = match serde_json::from_str(
                    bootstrap_json,
                ) {
                    Ok(req) => req,
                    Err(_) => {
                        return (
                                self.err_result(
                                    "PAIRING_BOOTSTRAP_REQUIRED",
                                    "StartPairing requires a JSON-encoded PairingStartRequest bootstrap payload",
                                ),
                                Vec::new(),
                                false,
                            );
                    }
                };
                if let Some(expected_tenant) = tenant_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if pairing_req.tenant_id.trim() != expected_tenant {
                        return (
                            self.err_result(
                                "PAIRING_TENANT_MISMATCH",
                                "bootstrap tenant_id does not match requested tenant_id",
                            ),
                            Vec::new(),
                            false,
                        );
                    }
                }
                if let Some(expected_owner) = owner_user_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if pairing_req.owner_user_id.trim() != expected_owner {
                        return (
                            self.err_result(
                                "PAIRING_OWNER_MISMATCH",
                                "bootstrap owner_user_id does not match requested owner_user_id",
                            ),
                            Vec::new(),
                            false,
                        );
                    }
                }
                if pairing_req.connect_url.trim().is_empty() {
                    pairing_req.connect_url = validated_url.clone();
                } else {
                    match validate_wss_endpoint(&pairing_req.connect_url) {
                        Ok(u) if u == validated_url => {
                            pairing_req.connect_url = u;
                        }
                        Ok(_) => {
                            return (
                                self.err_result(
                                    "PAIRING_URL_MISMATCH",
                                    "bootstrap connect_url does not match gateway_url",
                                ),
                                Vec::new(),
                                false,
                            );
                        }
                        Err(e) => return (self.svc_err(e), Vec::new(), false),
                    }
                }
                if let Err(e) = validate_wss_endpoint(&pairing_req.pair_url) {
                    return (self.svc_err(e), Vec::new(), false);
                }

                // Derive canonical HTTPS origin (never raw wss://) for scope binding.
                let canonical_origin = match derive_https_origin(&pairing_req.connect_url) {
                    Ok(origin) => origin,
                    Err(e) => return (self.svc_err(e), Vec::new(), false),
                };
                if let Some(req_origin) = server_origin
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let normalized_req_origin = match derive_https_origin(req_origin) {
                        Ok(o) => o,
                        Err(e) => return (self.svc_err(e), Vec::new(), false),
                    };
                    if normalized_req_origin != canonical_origin {
                        return (
                            self.err_result(
                                "PAIRING_ORIGIN_MISMATCH",
                                "bootstrap connect_url origin does not match requested server_origin",
                            ),
                            Vec::new(),
                            false,
                        );
                    }
                }

                let scope_label = format!(
                    "{}|{}|{}|{}|{}",
                    canonical_origin,
                    pairing_req.tenant_id.trim(),
                    pairing_req.owner_user_id.trim(),
                    pairing_req.device_id.trim(),
                    pairing_req.device_identity_id.trim()
                );
                let expires_at_epoch_ms = if pairing_req.expires_ms > now_ms {
                    pairing_req.expires_ms
                } else {
                    now_ms.saturating_add(PAIRING_TTL_MS)
                };

                let challenge = match self
                    .service
                    .tokio_handle()
                    .block_on(self.service.start_device_pairing(pairing_req))
                {
                    Ok(ch) => ch,
                    Err(e) => return (self.svc_err(e), Vec::new(), false),
                };

                let pairing_id = match generate_random_id("pair") {
                    Ok(id) => id,
                    Err(e) => {
                        return (
                            self.err_result("CSPRNG_UNAVAILABLE", e.to_string()),
                            Vec::new(),
                            false,
                        );
                    }
                };
                let verification_code = challenge.verification_code.clone();
                if let Ok(mut slot) = self.pending_pairing.lock() {
                    *slot = Some(PendingIpcPairing {
                        pairing_id: pairing_id.clone(),
                        verification_code: verification_code.clone(),
                        account_scope: scope_label,
                        expires_at_epoch_ms,
                    });
                }
                let snap = self.build_snapshot(now_ms);
                let events = vec![
                    self.make_audit_event(now_ms, "start_pairing", "ok", &pairing_id),
                    IpcEvent::SnapshotUpdated(Box::new(snap)),
                ];
                (
                    CommandResult::Ok(CommandAck::PairingStarted {
                        pairing_id,
                        expires_at_epoch_ms,
                        verification_code: Some(verification_code),
                    }),
                    events,
                    false,
                )
            }

            IpcCommand::CompletePairing {
                pairing_id,
                confirmation_code,
            } => {
                if self.emergency_stop.is_triggered() {
                    return (
                        self.err_result(
                            "LOCAL_STOP_OR_REVOKED",
                            "cannot complete pairing while stopped",
                        ),
                        Vec::new(),
                        false,
                    );
                }
                let pending = {
                    let Ok(mut slot) = self.pending_pairing.lock() else {
                        return (
                            self.err_result(
                                "PAIRING_STATE_LOCKED",
                                "pending pairing mutex poisoned",
                            ),
                            Vec::new(),
                            false,
                        );
                    };
                    match slot.as_ref() {
                        Some(p) if p.pairing_id == *pairing_id => slot.take(),
                        Some(_) => {
                            return (
                                self.err_result(
                                    "PAIRING_ID_MISMATCH",
                                    "pairing_id does not match active pairing session",
                                ),
                                Vec::new(),
                                false,
                            );
                        }
                        None => None,
                    }
                };
                let Some(pending) = pending else {
                    return (
                        self.err_result(
                            "NO_PENDING_PAIRING_SESSION",
                            "no active pairing session to complete",
                        ),
                        Vec::new(),
                        false,
                    );
                };
                if now_ms > pending.expires_at_epoch_ms {
                    return (
                        self.err_result("PAIRING_EXPIRED", "pairing session has expired"),
                        Vec::new(),
                        false,
                    );
                }
                if !constant_time_eq(
                    confirmation_code.as_str().trim(),
                    pending.verification_code.trim(),
                ) {
                    return (
                        self.err_result(
                            "INVALID_CONFIRMATION_CODE",
                            "confirmation code does not match gateway verification challenge",
                        ),
                        Vec::new(),
                        false,
                    );
                }

                if let Err(e) = self
                    .service
                    .tokio_handle()
                    .block_on(self.service.complete_device_pairing())
                {
                    return (self.svc_err(e), Vec::new(), false);
                }
                if let Ok(mut scope_slot) = self.active_account_scope.lock() {
                    *scope_slot = pending.account_scope.clone();
                }
                self.hydrate_cached_ipc_config();
                let snap = self.build_snapshot(now_ms);
                let events = vec![
                    self.make_audit_event(now_ms, "complete_pairing", "ok", &pending.pairing_id),
                    IpcEvent::SnapshotUpdated(Box::new(snap)),
                ];
                (
                    CommandResult::Ok(CommandAck::Accepted {
                        message: format!("pairing {} completed", pending.pairing_id),
                    }),
                    events,
                    false,
                )
            }

            IpcCommand::ConnectGateway => match self.service.connect_gateway() {
                Ok(_) => {
                    let snap = self.build_snapshot(now_ms);
                    let events = vec![
                        IpcEvent::ConnectionStateChanged {
                            state: snap.connection_state,
                            reason: Some("gateway_connect_requested".to_owned()),
                        },
                        IpcEvent::SnapshotUpdated(Box::new(snap)),
                    ];
                    (
                        CommandResult::Ok(CommandAck::Accepted {
                            message: "gateway connection initiated".to_owned(),
                        }),
                        events,
                        false,
                    )
                }
                Err(e) => (self.svc_err(e), Vec::new(), false),
            },

            IpcCommand::DisconnectGateway { reason } => match self.service.disconnect_local() {
                Ok(_) => {
                    let snap = self.build_snapshot(now_ms);
                    let events = vec![
                        IpcEvent::ConnectionStateChanged {
                            state: DeviceConnectionState::Disconnected,
                            reason: reason.clone(),
                        },
                        IpcEvent::SnapshotUpdated(Box::new(snap)),
                    ];
                    (
                        CommandResult::Ok(CommandAck::Accepted {
                            message: "gateway disconnected".to_owned(),
                        }),
                        events,
                        false,
                    )
                }
                Err(e) => (self.svc_err(e), Vec::new(), false),
            },

            IpcCommand::ConfigureLocalPolicy(cfg) => {
                let input = LocalPolicyInput {
                    allowed_desktop_apps: cfg.allowed_desktop_apps.clone(),
                    allowed_browser_origins: cfg.allowed_browser_origins.clone(),
                    allow_mock_build: false,
                    allow_mock_android: false,
                    allow_file_read: cfg.allow_file_read,
                    allow_file_write: cfg.allow_file_write,
                    allow_browser_relay: cfg.allow_browser_relay,
                    require_confirmation_for_destructive: cfg.require_confirmation_for_destructive,
                    allowed_workspace_roots: cfg.allowed_workspace_roots.clone(),
                    allow_screen_capture_opt_in: cfg.allow_screen_capture_opt_in,
                    allow_desktop_input_opt_in: cfg.allow_desktop_input_opt_in,
                };
                match self.service.configure_local_policy(input) {
                    Ok(_) => {
                        if let Ok(mut slot) = self.ipc_local_policy.lock() {
                            *slot = cfg.clone();
                        }
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            self.make_audit_event(
                                now_ms,
                                "configure_local_policy",
                                "ok",
                                "policy updated",
                            ),
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: "local policy updated".to_owned(),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::ConfigureNativeExec(cfg) => {
                let workspace_root = cfg
                    .workspace_root
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        if cfg.enabled {
                            self.ipc_local_policy
                                .lock()
                                .ok()
                                .and_then(|p| p.allowed_workspace_roots.first().cloned())
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                        } else {
                            None
                        }
                    });
                let workspace_id = cfg
                    .workspace_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        workspace_root.as_deref().map(|root| {
                            use sha2::{Digest, Sha256};
                            let digest = Sha256::digest(root.as_bytes());
                            let mut id = String::with_capacity(19);
                            id.push_str("ws-");
                            for b in &digest[..8] {
                                use std::fmt::Write as _;
                                let _ = write!(&mut id, "{b:02x}");
                            }
                            id
                        })
                    });
                let input = NativeExecConfigInput {
                    enabled: cfg.enabled,
                    workspace_id: workspace_id.clone(),
                    workspace_root: workspace_root.clone(),
                    cache_enabled: cfg.cache_enabled,
                    max_cache_bytes: usize::try_from(cfg.cache_max_bytes).ok(),
                    allowed_operations: cfg.allowed_operations.clone(),
                    allowlisted_profiles: cfg.allowlisted_profiles.clone(),
                    cache_max_entries: Some(cfg.cache_max_entries),
                    watch_filesystem: Some(cfg.watch_filesystem),
                    max_concurrent_jobs: Some(cfg.max_concurrent_jobs),
                    timeout_secs: Some(cfg.timeout_secs),
                    max_output_bytes: Some(cfg.max_output_bytes),
                    encoding_mode: Some(cfg.encoding_mode.clone()),
                };
                match self.service.configure_native_exec(input) {
                    Ok(_) => {
                        if let Ok(mut slot) = self.ipc_native_exec.lock() {
                            let mut resolved = cfg.clone();
                            resolved.workspace_id = workspace_id;
                            resolved.workspace_root = workspace_root;
                            *slot = resolved;
                        }
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            self.make_audit_event(
                                now_ms,
                                "configure_native_exec",
                                "ok",
                                "native exec updated",
                            ),
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: "native exec configuration updated".to_owned(),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::ConfigureNativeDrivers(val) => {
                match serde_json::from_value::<crate::store::PersistedNativeDriverConfig>(
                    val.clone(),
                ) {
                    Ok(cfg) => match self.service.update_native_driver_config(cfg) {
                        Ok(_) => {
                            let snap = self.build_snapshot(now_ms);
                            let events = vec![
                                self.make_audit_event(
                                    now_ms,
                                    "configure_native_drivers",
                                    "ok",
                                    "native driver configuration updated",
                                ),
                                IpcEvent::SnapshotUpdated(Box::new(snap)),
                            ];
                            (
                                CommandResult::Ok(CommandAck::Accepted {
                                    message: "native driver configuration updated".to_owned(),
                                }),
                                events,
                                false,
                            )
                        }
                        Err(e) => (self.svc_err(e), Vec::new(), false),
                    },
                    Err(e) => (
                        self.svc_err(ServiceError::recoverable(
                            "INVALID_NATIVE_DRIVER_CONFIG",
                            format!("invalid native driver config payload: {e}"),
                        )),
                        Vec::new(),
                        false,
                    ),
                }
            }

            IpcCommand::Pause { reason } => match self.service.pause_local() {
                Ok(_) => {
                    let snap = self.build_snapshot(now_ms);
                    let events = vec![
                        IpcEvent::ConnectionStateChanged {
                            state: DeviceConnectionState::Paused,
                            reason: reason.clone(),
                        },
                        IpcEvent::SnapshotUpdated(Box::new(snap)),
                    ];
                    (
                        CommandResult::Ok(CommandAck::Accepted {
                            message: "device paused".to_owned(),
                        }),
                        events,
                        false,
                    )
                }
                Err(e) => (self.svc_err(e), Vec::new(), false),
            },

            IpcCommand::Resume => match self.service.resume_local() {
                Ok(_) => {
                    let snap = self.build_snapshot(now_ms);
                    let events = vec![
                        IpcEvent::ConnectionStateChanged {
                            state: snap.connection_state,
                            reason: Some("resumed".to_owned()),
                        },
                        IpcEvent::SnapshotUpdated(Box::new(snap)),
                    ];
                    (
                        CommandResult::Ok(CommandAck::Accepted {
                            message: "device resumed".to_owned(),
                        }),
                        events,
                        false,
                    )
                }
                Err(e) => (self.svc_err(e), Vec::new(), false),
            },

            IpcCommand::EmergencyStop { reason } => {
                // Lock-free atomic stop was already triggered before acquiring any mutex.
                if let Ok(mut pending) = self.pending_pairing.try_lock() {
                    *pending = None;
                }
                match self.service.try_stop_local_fast(reason) {
                    Ok(persisted_sync) => {
                        let mut events = Vec::new();
                        if preempted_lease {
                            events.push(IpcEvent::LeaseChanged(None));
                        }
                        events.push(IpcEvent::ConnectionStateChanged {
                            state: DeviceConnectionState::Stopped,
                            reason: Some(reason.clone()),
                        });
                        events.push(self.make_audit_event(
                            now_ms,
                            "emergency_stop",
                            "stopped",
                            reason,
                        ));
                        if persisted_sync {
                            let snap = self.build_snapshot(now_ms);
                            events.push(IpcEvent::SnapshotUpdated(Box::new(snap)));
                        } else {
                            let fallback_snap = self.build_nonblocking_stopped_snapshot(now_ms);
                            events.push(IpcEvent::SnapshotUpdated(Box::new(fallback_snap)));
                        }
                        (
                            CommandResult::Ok(CommandAck::Stopped {
                                stopped_at_epoch_ms: now_ms,
                                preempted_lease,
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::Unpair { reason } => {
                if let Ok(mut pending) = self.pending_pairing.lock() {
                    *pending = None;
                }
                match self.service.unpair_local() {
                    Ok(_) => {
                        self.hydrate_cached_ipc_config();
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            IpcEvent::ConnectionStateChanged {
                                state: DeviceConnectionState::Disconnected,
                                reason: reason.clone().or_else(|| Some("unpaired".to_owned())),
                            },
                            self.make_audit_event(
                                now_ms,
                                "unpair",
                                "ok",
                                reason.as_deref().unwrap_or("unpaired"),
                            ),
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: "device unpaired".to_owned(),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::Revoke { reason } => {
                self.emergency_stop.trigger();
                if let Ok(mut pending) = self.pending_pairing.lock() {
                    *pending = None;
                }
                match self.service.revoke_local() {
                    Ok(_) => {
                        let persist_res = self.service.with_core(|c| {
                            c.audit.push(format!("IPC_REVOKE: reason={reason}"));
                            c.persist_control()
                        });
                        if let Ok(Err(e)) = persist_res {
                            return (self.svc_err(e), Vec::new(), false);
                        }
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            IpcEvent::ConnectionStateChanged {
                                state: DeviceConnectionState::Stopped,
                                reason: Some(reason.clone()),
                            },
                            self.make_audit_event(now_ms, "revoke", "revoked", reason),
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: "device permanently revoked".to_owned(),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::ReconcileUnknown { op_id, action } => {
                let confirmed_applied = matches!(action, ReconcileAction::MarkCompleted);
                match self
                    .service
                    .confirm_unknown_intent(op_id, confirmed_applied)
                {
                    Ok(_) => {
                        if matches!(action, ReconcileAction::AbortAndQuarantine) {
                            if let Err(e) = self.service.pause_local() {
                                return (self.svc_err(e), Vec::new(), false);
                            }
                        }
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            IpcEvent::PendingUnknownOpResolved {
                                op_id: op_id.clone(),
                                resolution: *action,
                            },
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: format!("reconciled unknown op {op_id}"),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::ConfigureLifecycle {
                mode,
                autostart_on_login,
                persist_in_background_on_ui_close,
                tray_enabled,
            } => {
                let persist_bg =
                    *persist_in_background_on_ui_close || matches!(mode, LifecycleMode::Headless);
                let configured = {
                    let Ok(mut lm) = self.lifecycle.lock() else {
                        return (
                            self.err_result("LIFECYCLE_LOCK_POISONED", "lifecycle mutex poisoned"),
                            Vec::new(),
                            false,
                        );
                    };
                    lm.configure(*mode, *autostart_on_login, persist_bg)
                };
                match configured {
                    Ok(cfg) => {
                        self.tray_enabled.store(*tray_enabled, Ordering::SeqCst);
                        let mode_str = match cfg.mode {
                            LifecycleMode::UiOnly => "ui_only",
                            LifecycleMode::Unified => "unified",
                            LifecycleMode::Headless => "headless",
                        };
                        if let Err(e) =
                            self.service
                                .configure_startup_preferences(StartupPreferences {
                                    launch_at_login: cfg.autostart_on_login,
                                    background_resident: cfg.persist_in_background_on_ui_close
                                        || matches!(cfg.mode, LifecycleMode::Headless),
                                    tray_enabled: *tray_enabled,
                                    auto_reconnect: self.auto_reconnect.load(Ordering::SeqCst),
                                    lifecycle_mode: Some(mode_str.to_owned()),
                                })
                        {
                            return (self.svc_err(e), Vec::new(), false);
                        }

                        let should_shutdown = if matches!(cfg.mode, LifecycleMode::UiOnly) {
                            if let Err(e) = self.execute_ordered_shutdown(
                                RuntimeLifecycleState::UiOnlyConfirmed,
                                "configure_lifecycle_ui_only",
                            ) {
                                return (self.svc_err(e), Vec::new(), false);
                            }
                            true
                        } else {
                            self.set_runtime_lifecycle_state(lifecycle_mode_to_runtime_state(
                                cfg.mode,
                            ));
                            false
                        };

                        let snap = self.build_snapshot(now_ms);
                        let mut events = vec![self.make_audit_event(
                            now_ms,
                            "configure_lifecycle",
                            "ok",
                            &format!(
                                "mode={:?} autostart={} persist_bg={} tray={}",
                                cfg.mode,
                                cfg.autostart_on_login,
                                cfg.persist_in_background_on_ui_close,
                                tray_enabled
                            ),
                        )];
                        if should_shutdown {
                            events.push(IpcEvent::ConnectionStateChanged {
                                state: DeviceConnectionState::Disconnected,
                                reason: Some("lifecycle_ui_only_shutdown".to_owned()),
                            });
                        }
                        events.push(IpcEvent::SnapshotUpdated(Box::new(snap)));
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: "lifecycle updated".to_owned(),
                            }),
                            events,
                            should_shutdown,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }

            IpcCommand::UiClosing {
                ui_instance_id,
                keep_in_tray,
            } => {
                if let Ok(mut ui_slot) = self.ui_session_instance_id.lock() {
                    *ui_slot = None;
                }
                let action = {
                    let Ok(mut lm) = self.lifecycle.lock() else {
                        return (
                            self.err_result("LIFECYCLE_LOCK_POISONED", "lifecycle mutex poisoned"),
                            Vec::new(),
                            false,
                        );
                    };
                    let base = lm.on_ui_closed();
                    if base == LifecycleAction::ShutdownService
                        && lm.mode() == LifecycleMode::Unified
                        && *keep_in_tray
                        && self.tray_enabled.load(Ordering::SeqCst)
                    {
                        LifecycleAction::KeepRunningInBackground
                    } else {
                        base
                    }
                };

                let should_shutdown = match action {
                    LifecycleAction::ShutdownService => {
                        let target = if self
                            .lifecycle
                            .lock()
                            .map(|l| l.mode() == LifecycleMode::UiOnly)
                            .unwrap_or(false)
                        {
                            RuntimeLifecycleState::UiOnlyConfirmed
                        } else {
                            RuntimeLifecycleState::StoppedConfirmed
                        };
                        if let Err(e) = self.execute_ordered_shutdown(
                            target,
                            &format!("ui_closing:{ui_instance_id}"),
                        ) {
                            return (self.svc_err(e), Vec::new(), false);
                        }
                        true
                    }
                    LifecycleAction::KeepRunningInBackground => false,
                };

                let snap = self.build_snapshot(now_ms);
                let mut events = vec![self.make_audit_event(
                    now_ms,
                    "ui_closing",
                    if should_shutdown {
                        "shutting_down"
                    } else {
                        "background_resident"
                    },
                    &format!("ui_instance_id={ui_instance_id} keep_in_tray={keep_in_tray}"),
                )];
                if should_shutdown {
                    events.push(IpcEvent::ConnectionStateChanged {
                        state: DeviceConnectionState::Disconnected,
                        reason: Some("ui_closed_shutdown".to_owned()),
                    });
                }
                events.push(IpcEvent::SnapshotUpdated(Box::new(snap)));
                (
                    CommandResult::Ok(CommandAck::Accepted {
                        message: if should_shutdown {
                            "service shutting down after UI close".to_owned()
                        } else {
                            "service remaining resident in background".to_owned()
                        },
                    }),
                    events,
                    should_shutdown,
                )
            }

            IpcCommand::ShutdownService { reason } => {
                if let Err(e) =
                    self.execute_ordered_shutdown(RuntimeLifecycleState::StoppedConfirmed, reason)
                {
                    return (self.svc_err(e), Vec::new(), false);
                }
                let snap = self.build_snapshot(now_ms);
                let events = vec![
                    IpcEvent::ConnectionStateChanged {
                        state: DeviceConnectionState::Disconnected,
                        reason: Some(reason.clone()),
                    },
                    self.make_audit_event(now_ms, "shutdown_service", "ok", reason),
                    IpcEvent::SnapshotUpdated(Box::new(snap)),
                ];
                (
                    CommandResult::Ok(CommandAck::Accepted {
                        message: "service shutdown confirmed".to_owned(),
                    }),
                    events,
                    true,
                )
            }

            IpcCommand::SwitchAccountScope { account_scope } => {
                if self.emergency_stop.is_triggered() {
                    return (
                        self.err_result(
                            "LOCAL_STOP_OR_REVOKED",
                            "cannot switch account scope while emergency stop is active",
                        ),
                        Vec::new(),
                        false,
                    );
                }
                let (scope_key, identity_id) = match parse_ipc_account_scope(account_scope) {
                    Ok(parsed) => parsed,
                    Err(e) => return (self.svc_err(e), Vec::new(), false),
                };
                if let Ok(mut pending) = self.pending_pairing.lock() {
                    *pending = None;
                }
                match self
                    .service
                    .switch_account_scope(scope_key, identity_id, false)
                {
                    Ok(_) => {
                        self.hydrate_cached_ipc_config();
                        let snap = self.build_snapshot(now_ms);
                        let events = vec![
                            IpcEvent::ConnectionStateChanged {
                                state: snap.connection_state,
                                reason: Some(format!("switched_scope:{account_scope}")),
                            },
                            self.make_audit_event(
                                now_ms,
                                "switch_account_scope",
                                "ok",
                                account_scope,
                            ),
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ];
                        (
                            CommandResult::Ok(CommandAck::Accepted {
                                message: format!("switched account scope to {account_scope}"),
                            }),
                            events,
                            false,
                        )
                    }
                    Err(e) => (self.svc_err(e), Vec::new(), false),
                }
            }
        }
    }

    fn make_audit_event(&self, now_ms: u64, action: &str, outcome: &str, detail: &str) -> IpcEvent {
        let seq = self.snapshot_seq.load(Ordering::SeqCst);
        IpcEvent::AuditLogAppended(AuditLogEntry {
            entry_id: format!("ipc-{seq}-{now_ms}"),
            timestamp_epoch_ms: now_ms,
            action: action.to_owned(),
            outcome: outcome.to_owned(),
            actor: "ipc-server".to_owned(),
            detail: detail.to_owned(),
        })
    }

    fn err_result(&self, code: &str, message: impl Into<String>) -> CommandResult {
        CommandResult::Err(CommandErrorPayload {
            code: code.to_owned(),
            message: message.into(),
        })
    }

    fn svc_err(&self, err: ServiceError) -> CommandResult {
        CommandResult::Err(CommandErrorPayload {
            code: err.code,
            message: err.message,
        })
    }

    fn err_response(
        &self,
        req: &CommandRequest,
        code: &str,
        message: impl Into<String>,
    ) -> CommandResponse {
        CommandResponse {
            protocol_version: IPC_PROTOCOL_VERSION,
            session_id: req.session_id.clone(),
            generation: req.generation,
            request_id: req.request_id.clone(),
            result: self.err_result(code, message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::{
        AtomicSessionProbe, InMemoryAutostartBackend, InteractiveSessionState, LifecycleConfig,
    };
    use aiagent_device_ipc::{InMemoryEndpoint, IpcClientSession};
    use std::path::PathBuf;
    use std::thread;
    use tempfile::TempDir;

    fn make_unit_test_server(dir: &TempDir) -> Arc<DeviceIpcServer> {
        let svc = Arc::new(DeviceService::open_in(&dir.path().join("journal.db")).unwrap());
        let autostart = Arc::new(InMemoryAutostartBackend::new());
        let lifecycle = Arc::new(Mutex::new(LifecycleManager::new(
            LifecycleConfig {
                mode: LifecycleMode::Unified,
                persist_in_background_on_ui_close: false,
                autostart_on_login: false,
            },
            autostart,
            Some(PathBuf::from(
                r"C:\Program Files\AiAgent\aiagent-device.exe",
            )),
        )));
        let probe = Arc::new(AtomicSessionProbe::new(
            InteractiveSessionState::Interactive,
        ));
        let guard = Arc::new(InteractiveSessionGuard::with_probe(probe));
        Arc::new(DeviceIpcServer::new(svc, lifecycle, guard, 9999))
    }

    #[test]
    fn empty_account_scope_allowed_when_unpaired_and_rejected_when_enrolled() {
        let dir = TempDir::new().unwrap();
        let server = make_unit_test_server(&dir);

        // 1. Unpaired daemon (active_account_scope is empty) accepts empty account_scope.
        let (client_ep, mut server_ep) = InMemoryEndpoint::pair(16, 1001, 9999);
        let srv = Arc::clone(&server);
        let handle = thread::spawn(move || {
            let res = srv.serve_connection(&mut server_ep);
            let _ = server_ep.close();
            res
        });

        let mut session = IpcClientSession::connect(client_ep, 1001, true, "", 16)
            .expect("empty account_scope must succeed while daemon is unpaired");
        assert!(session.lease().is_some());
        session.close().unwrap();
        handle.join().unwrap().unwrap();

        // 2. Bind active_account_scope (enrolled state) and verify empty & mismatched scopes fail.
        let enrolled_scope = "https://spaces.example.com|tenant-a|user-a|dev-1|id-1";
        *server.active_account_scope.lock().unwrap() = enrolled_scope.to_owned();

        let (client_ep2, mut server_ep2) = InMemoryEndpoint::pair(16, 1002, 9999);
        let srv2 = Arc::clone(&server);
        let handle2 = thread::spawn(move || {
            let res = srv2.serve_connection(&mut server_ep2);
            let _ = server_ep2.close();
            res
        });
        let client_res = IpcClientSession::connect(client_ep2, 1002, true, "", 16);
        assert!(
            client_res.is_err(),
            "empty account_scope must be rejected when daemon is enrolled"
        );
        let server_res = handle2.join().unwrap();
        assert!(
            matches!(server_res, Err(IpcError::InvalidScope(_))),
            "expected InvalidScope from server, got {server_res:?}"
        );

        // 3. Exact matching enrolled scope succeeds.
        let (client_ep3, mut server_ep3) = InMemoryEndpoint::pair(16, 1003, 9999);
        let srv3 = Arc::clone(&server);
        let handle3 = thread::spawn(move || {
            let res = srv3.serve_connection(&mut server_ep3);
            let _ = server_ep3.close();
            res
        });
        let mut session3 = IpcClientSession::connect(client_ep3, 1003, true, enrolled_scope, 16)
            .expect("matching enrolled account_scope must succeed");
        assert!(session3.lease().is_some());
        session3.close().unwrap();
        handle3.join().unwrap().unwrap();
    }

    #[test]
    fn controller_lease_is_released_on_client_disconnect() {
        let dir = TempDir::new().unwrap();
        let server = make_unit_test_server(&dir);

        // Client 1 acquires controller lease.
        let (client1_ep, mut server1_ep) = InMemoryEndpoint::pair(16, 2001, 9999);
        let srv1 = Arc::clone(&server);
        let handle1 = thread::spawn(move || {
            let res = srv1.serve_connection(&mut server1_ep);
            let _ = server1_ep.close();
            res
        });
        let mut session1 =
            IpcClientSession::connect(client1_ep, 2001, true, "", 16).expect("client 1 handshake");
        let lease1 = session1.lease().expect("client 1 must hold lease").clone();

        // While client 1 is connected, an observer connects and disconnects;
        // observer disconnect must NOT release client 1's lease.
        let (obs_ep, mut server_obs_ep) = InMemoryEndpoint::pair(16, 2002, 9999);
        let srv_obs = Arc::clone(&server);
        let handle_obs = thread::spawn(move || {
            let res = srv_obs.serve_connection(&mut server_obs_ep);
            let _ = server_obs_ep.close();
            res
        });
        let mut obs_session =
            IpcClientSession::connect(obs_ep, 2002, true, "", 16).expect("observer handshake");
        assert!(
            obs_session.lease().is_none(),
            "observer must not steal active controller lease"
        );
        obs_session.close().unwrap();
        handle_obs.join().unwrap().unwrap();

        assert_eq!(
            server
                .lease_manager
                .lock()
                .unwrap()
                .active_summary(now_epoch_ms())
                .map(|l| l.lease_id),
            Some(lease1.lease_id),
            "observer disconnect must not clear client 1's lease"
        );

        // Now disconnect client 1 (transport closed).
        session1.close().unwrap();
        handle1.join().unwrap().unwrap();

        assert!(
            server
                .lease_manager
                .lock()
                .unwrap()
                .active_summary(now_epoch_ms())
                .is_none(),
            "controller lease must be released when client 1 disconnects"
        );

        // Client 2 immediately acquires the controller lease without LEASE_CONTENTION.
        let (client2_ep, mut server2_ep) = InMemoryEndpoint::pair(16, 2003, 9999);
        let srv2 = Arc::clone(&server);
        let handle2 = thread::spawn(move || {
            let res = srv2.serve_connection(&mut server2_ep);
            let _ = server2_ep.close();
            res
        });
        let mut session2 =
            IpcClientSession::connect(client2_ep, 2003, true, "", 16).expect("client 2 handshake");
        assert!(
            session2.lease().is_some(),
            "client 2 must acquire controller lease cleanly after client 1 disconnected"
        );
        let resp = session2
            .send_command(
                "req-pause-1",
                IpcCommand::Pause {
                    reason: Some("lease-check".to_owned()),
                },
            )
            .expect("mutating command from client 2");
        assert!(
            matches!(resp.result, CommandResult::Ok(CommandAck::Accepted { .. })),
            "expected Accepted from client 2, got {:?}",
            resp.result
        );
        session2.close().unwrap();
        handle2.join().unwrap().unwrap();
    }

    #[test]
    fn reconnected_controller_can_configure_ui_only_after_out_of_band_estop() {
        let dir = TempDir::new().unwrap();
        let server = make_unit_test_server(&dir);

        // Client 1 connects and holds controller lease.
        let (client1_ep, mut server1_ep) = InMemoryEndpoint::pair(16, 3001, 9999);
        let srv1 = Arc::clone(&server);
        let handle1 = thread::spawn(move || {
            let res = srv1.serve_connection(&mut server1_ep);
            let _ = server1_ep.close();
            res
        });
        let mut session1 =
            IpcClientSession::connect(client1_ep, 3001, true, "", 16).expect("client 1 handshake");
        assert!(session1.lease().is_some());

        // Out-of-band Emergency Stop preempts the controller lease.
        let estop_ack = server.handle_emergency_stop_request(&EmergencyStopRequest {
            protocol_version: IPC_PROTOCOL_VERSION,
            client_pid: 3001,
            request_id: "estop-unit-1".to_owned(),
            reason: "unit-test-estop".to_owned(),
        });
        assert!(estop_ack.stopped_at_epoch_ms > 0);

        // Client 1's existing session now sees LEASE_EXPIRED for mutating commands.
        let stale_resp = session1
            .send_command(
                "req-ui-only-stale",
                IpcCommand::ConfigureLifecycle {
                    mode: LifecycleMode::UiOnly,
                    autostart_on_login: false,
                    persist_in_background_on_ui_close: false,
                    tray_enabled: false,
                },
            )
            .expect("send stale ConfigureLifecycle");
        assert!(
            matches!(
                stale_resp.result,
                CommandResult::Err(ref err) if err.code == "LEASE_EXPIRED"
            ),
            "expected LEASE_EXPIRED on preempted session, got {:?}",
            stale_resp.result
        );
        session1.close().unwrap();
        handle1.join().unwrap().unwrap();

        // Freshly reconnected same-user controller acquires a new lease and succeeds with UiOnly.
        let (client2_ep, mut server2_ep) = InMemoryEndpoint::pair(16, 3001, 9999);
        let srv2 = Arc::clone(&server);
        let handle2 = thread::spawn(move || {
            let res = srv2.serve_connection(&mut server2_ep);
            let _ = server2_ep.close();
            res
        });
        let mut session2 = IpcClientSession::connect(client2_ep, 3001, true, "", 16)
            .expect("reconnected client 2 handshake");
        assert!(session2.lease().is_some());

        let resp = session2
            .send_command(
                "req-ui-only-fresh",
                IpcCommand::ConfigureLifecycle {
                    mode: LifecycleMode::UiOnly,
                    autostart_on_login: false,
                    persist_in_background_on_ui_close: false,
                    tray_enabled: false,
                },
            )
            .expect("send fresh ConfigureLifecycle(UiOnly)");
        assert!(
            matches!(resp.result, CommandResult::Ok(CommandAck::Accepted { .. })),
            "expected Accepted for UiOnly after estop reconnect, got {:?}",
            resp.result
        );
        session2.close().unwrap();
        handle2.join().unwrap().unwrap();
        assert!(server.is_shutdown_requested());
    }
}
