use std::io::{Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::IpcError;
use crate::security::{RedactedString, SecretNonce};

/// Current wire protocol version. Any mismatch fails closed with `IpcError::VersionMismatch`.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Maximum serialized JSON payload size per frame (256 KiB).
pub const MAX_FRAME_BYTES: usize = 262_144;

/// Maximum serialized JSON payload size for the dedicated Emergency Stop pipe (4 KiB).
pub const MAX_ESTOP_FRAME_BYTES: usize = 4_096;

/// Length of the 4-byte little-endian frame length prefix.
pub const FRAME_HEADER_BYTES: usize = 4;

/// Encodes a serializable message into a bounded length-prefixed frame:
/// `[u32 little-endian payload length][UTF-8 JSON payload]`.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    encode_frame_with_limit(msg, MAX_FRAME_BYTES)
}

/// Encodes a serializable Emergency Stop message enforcing `MAX_ESTOP_FRAME_BYTES` (4 KiB).
pub fn encode_estop_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    encode_frame_with_limit(msg, MAX_ESTOP_FRAME_BYTES)
}

fn encode_frame_with_limit<T: Serialize>(msg: &T, max_bytes: usize) -> Result<Vec<u8>, IpcError> {
    let payload = serde_json::to_vec(msg).map_err(|e| IpcError::MalformedJson(e.to_string()))?;
    if payload.is_empty() {
        return Err(IpcError::ZeroLengthFrame);
    }
    if payload.len() > max_bytes {
        return Err(IpcError::FrameTooLarge {
            len: payload.len(),
            max: max_bytes,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        len: payload.len(),
        max: max_bytes,
    })?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    frame.extend_from_slice(&len_u32.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a single bounded length-prefixed frame from a byte slice.
/// Returns the deserialized message and total bytes consumed (`4 + payload_len`).
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), IpcError> {
    decode_frame_with_limit(bytes, MAX_FRAME_BYTES)
}

/// Decodes a single bounded Emergency Stop frame enforcing `MAX_ESTOP_FRAME_BYTES` (4 KiB).
pub fn decode_estop_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), IpcError> {
    decode_frame_with_limit(bytes, MAX_ESTOP_FRAME_BYTES)
}

fn decode_frame_with_limit<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(T, usize), IpcError> {
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(IpcError::TruncatedFrame {
            expected: FRAME_HEADER_BYTES,
            actual: bytes.len(),
        });
    }
    let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len == 0 {
        return Err(IpcError::ZeroLengthFrame);
    }
    if len > max_bytes {
        return Err(IpcError::FrameTooLarge {
            len,
            max: max_bytes,
        });
    }
    let total = FRAME_HEADER_BYTES + len;
    if bytes.len() < total {
        return Err(IpcError::TruncatedFrame {
            expected: total,
            actual: bytes.len(),
        });
    }
    let payload_str = std::str::from_utf8(&bytes[FRAME_HEADER_BYTES..total])?;
    let value: T =
        serde_json::from_str(payload_str).map_err(|e| IpcError::MalformedJson(e.to_string()))?;
    Ok((value, total))
}

/// Writes a bounded length-prefixed frame to any `std::io::Write` sink.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), IpcError> {
    let frame = encode_frame(msg)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads a bounded length-prefixed frame from any `std::io::Read` source.
/// Validates the 4-byte length prefix against `MAX_FRAME_BYTES` BEFORE allocating the payload buffer.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, IpcError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    read_exact_or_truncated(reader, &mut header, FRAME_HEADER_BYTES)?;
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 {
        return Err(IpcError::ZeroLengthFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    read_exact_or_truncated(reader, &mut payload, len)?;
    let payload_str = std::str::from_utf8(&payload)?;
    serde_json::from_str(payload_str).map_err(|e| IpcError::MalformedJson(e.to_string()))
}

fn read_exact_or_truncated<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    expected: usize,
) -> Result<(), IpcError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Err(IpcError::Closed);
                }
                return Err(IpcError::TruncatedFrame {
                    expected,
                    actual: filled,
                });
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::Io(e)),
        }
    }
    Ok(())
}

/// Connection state of the local device service toward the remote gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Paused,
    Stopped,
    Error,
}

/// Pairing lifecycle state of the local device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    Unpaired,
    PairingInProgress,
    Paired,
    Revoked,
}

/// Launch/lifecycle mode for the local device agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleMode {
    #[default]
    UiOnly,
    Unified,
    Headless,
}

/// Explicit observable lifecycle state machine (R11-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeLifecycleState {
    #[default]
    UiOnlyConfirmed,
    Starting,
    Connecting,
    Unified,
    Headless,
    DisableRequested,
    Draining,
    Stopping,
    StoppedConfirmed,
    Unreachable,
    Unknown,
    Failed,
}

/// Typed identity and session binding carried in `DeviceStatusSnapshot` (R11-04).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcIdentityBinding {
    #[serde(default)]
    pub canonical_server_origin: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_identity_id: Option<String>,
    #[serde(default)]
    pub os_user_sid: Option<String>,
    #[serde(default)]
    pub os_session_id: Option<u32>,
    #[serde(default)]
    pub ui_session_instance_id: Option<String>,
    #[serde(default)]
    pub transport_instance_id: Option<String>,
    #[serde(default)]
    pub device_connection_generation: u64,
    #[serde(default)]
    pub ipc_session_generation: u64,
    #[serde(default)]
    pub controller_lease_id: Option<String>,
}

/// Dedicated out-of-band Emergency Stop request sent over `\\.\pipe\aiagent-device-estop-v1-<sid_hash>` (R11-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyStopRequest {
    pub protocol_version: u32,
    pub client_pid: u32,
    pub request_id: String,
    pub reason: String,
}

/// Dedicated out-of-band Emergency Stop acknowledgement returned by `aiagent-device` (R11-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyStopAck {
    pub protocol_version: u32,
    pub request_id: String,
    pub stopped_at_epoch_ms: u64,
    pub control_persisted: bool,
    pub server_pid: u32,
}

/// Validates an incoming `EmergencyStopRequest` against protocol version and transport-verified peer PID.
pub fn validate_estop_request(
    req: &EmergencyStopRequest,
    verified_peer_pid: u32,
) -> Result<(), IpcError> {
    if req.protocol_version != IPC_PROTOCOL_VERSION {
        return Err(IpcError::VersionMismatch {
            client: req.protocol_version,
            server: IPC_PROTOCOL_VERSION,
        });
    }
    if req.client_pid != verified_peer_pid {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "estop request client_pid={} does not match verified peer_pid={verified_peer_pid}",
                req.client_pid
            ),
        });
    }
    Ok(())
}

/// Validates an incoming `EmergencyStopAck` against protocol version, request_id, and verified server PID.
pub fn validate_estop_ack(
    ack: &EmergencyStopAck,
    expected_request_id: &str,
    verified_server_pid: u32,
) -> Result<(), IpcError> {
    if ack.protocol_version != IPC_PROTOCOL_VERSION {
        return Err(IpcError::VersionMismatch {
            client: IPC_PROTOCOL_VERSION,
            server: ack.protocol_version,
        });
    }
    if ack.request_id != expected_request_id {
        return Err(IpcError::MalformedJson(format!(
            "estop ack request_id '{}' does not match request_id '{expected_request_id}'",
            ack.request_id
        )));
    }
    if ack.server_pid != verified_server_pid {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "estop ack server_pid={} does not match verified pipe server_pid={verified_server_pid}",
                ack.server_pid
            ),
        });
    }
    Ok(())
}

/// Local safety/policy configuration exposed over IPC (structured, bounded).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPolicyConfig {
    pub allow_file_read: bool,
    pub allow_file_write: bool,
    pub allow_browser_relay: bool,
    pub require_confirmation_for_destructive: bool,
    pub allowed_workspace_roots: Vec<String>,
    #[serde(default)]
    pub allowed_desktop_apps: Vec<String>,
    #[serde(default)]
    pub allowed_browser_origins: Vec<String>,
    #[serde(default)]
    pub allow_screen_capture_opt_in: bool,
    #[serde(default)]
    pub allow_desktop_input_opt_in: bool,
}

fn default_encoding_mode() -> String {
    "auto".to_owned()
}

/// Native execution policy configuration (structured policy toggle only — never arbitrary shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeExecConfig {
    pub enabled: bool,
    pub max_concurrent_jobs: u32,
    pub timeout_secs: u64,
    pub allowlisted_profiles: Vec<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub allowed_operations: Vec<String>,
    #[serde(default)]
    pub cache_enabled: bool,
    #[serde(default)]
    pub cache_max_entries: u32,
    #[serde(default)]
    pub cache_max_bytes: u64,
    #[serde(default)]
    pub watch_filesystem: bool,
    #[serde(default)]
    pub max_output_bytes: u64,
    #[serde(default = "default_encoding_mode")]
    pub encoding_mode: String,
}

impl Default for NativeExecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_concurrent_jobs: 4,
            timeout_secs: 30,
            allowlisted_profiles: Vec::new(),
            workspace_id: None,
            workspace_root: None,
            allowed_operations: Vec::new(),
            cache_enabled: false,
            cache_max_entries: 1024,
            cache_max_bytes: 64 * 1024 * 1024,
            watch_filesystem: true,
            max_output_bytes: 256 * 1024,
            encoding_mode: default_encoding_mode(),
        }
    }
}

/// Summary of the currently active controller lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSummary {
    pub lease_id: String,
    pub owner_pid: u32,
    pub acquired_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

/// Single audit log record emitted by the device service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogEntry {
    pub entry_id: String,
    pub timestamp_epoch_ms: u64,
    pub action: String,
    pub outcome: String,
    pub actor: String,
    pub detail: String,
}

/// Unknown/ambiguous operation detected during recovery or disconnect that requires explicit reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingUnknownOp {
    pub op_id: String,
    pub description: String,
    pub detected_at_epoch_ms: u64,
    pub reconcilable: bool,
}

/// Explicit resolution action for a `PendingUnknownOp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileAction {
    MarkCompleted,
    MarkFailed,
    AbortAndQuarantine,
}

/// Notification indicating one or more events were dropped due to backpressure and a snapshot resync is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventGapNotification {
    pub dropped_count: u64,
    pub last_delivered_seq: u64,
    pub next_available_seq: u64,
    pub requires_resync: bool,
}

/// Authoritative snapshot of local device service state for UI rendering and state restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatusSnapshot {
    pub device_id: Option<String>,
    pub account_scope: String,
    pub connection_state: DeviceConnectionState,
    pub pairing_state: PairingState,
    pub lifecycle_mode: LifecycleMode,
    pub gateway_endpoint: Option<String>,
    pub local_policy: LocalPolicyConfig,
    pub native_exec: NativeExecConfig,
    pub active_lease: Option<LeaseSummary>,
    pub pending_unknown_ops: Vec<PendingUnknownOp>,
    pub recent_audit_entries: Vec<AuditLogEntry>,
    pub snapshot_seq: u64,
    pub updated_at_epoch_ms: u64,
    #[serde(default)]
    pub identity_binding: IpcIdentityBinding,
    #[serde(default)]
    pub ca_pin_sha256: Option<String>,
    #[serde(default)]
    pub runtime_lifecycle_state: RuntimeLifecycleState,
    #[serde(default)]
    pub control_persisted: bool,
    #[serde(default)]
    pub cloud_authorized: bool,
    #[serde(default)]
    pub real_device_io_enabled: bool,
    #[serde(default)]
    pub capability_revision: u64,
    #[serde(default)]
    pub grant_expires_at_ms: Option<String>,
    #[serde(default)]
    pub target_windows: Vec<String>,
    #[serde(default)]
    pub keep_in_tray_on_close: bool,
    #[serde(default)]
    pub autostart_on_login: bool,
    #[serde(default)]
    pub tray_enabled: bool,
    #[serde(default)]
    pub auto_reconnect: bool,
}

impl Default for DeviceStatusSnapshot {
    fn default() -> Self {
        Self {
            device_id: None,
            account_scope: String::new(),
            connection_state: DeviceConnectionState::Disconnected,
            pairing_state: PairingState::Unpaired,
            lifecycle_mode: LifecycleMode::UiOnly,
            gateway_endpoint: None,
            local_policy: LocalPolicyConfig::default(),
            native_exec: NativeExecConfig::default(),
            active_lease: None,
            pending_unknown_ops: Vec::new(),
            recent_audit_entries: Vec::new(),
            snapshot_seq: 0,
            updated_at_epoch_ms: 0,
            identity_binding: IpcIdentityBinding::default(),
            ca_pin_sha256: None,
            runtime_lifecycle_state: RuntimeLifecycleState::UiOnlyConfirmed,
            control_persisted: false,
            cloud_authorized: false,
            real_device_io_enabled: false,
            capability_revision: 0,
            grant_expires_at_ms: None,
            target_windows: Vec::new(),
            keep_in_tray_on_close: false,
            autostart_on_login: false,
            tray_enabled: false,
            auto_reconnect: false,
        }
    }
}

/// Read-only event stream pushed from the device service to the UI client.
/// Strictly separated from `IpcCommand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum IpcEvent {
    SnapshotUpdated(Box<DeviceStatusSnapshot>),
    AuditLogAppended(AuditLogEntry),
    PendingUnknownOpDetected(PendingUnknownOp),
    PendingUnknownOpResolved {
        op_id: String,
        resolution: ReconcileAction,
    },
    ConnectionStateChanged {
        state: DeviceConnectionState,
        reason: Option<String>,
    },
    LeaseChanged(Option<LeaseSummary>),
    EventGap(EventGapNotification),
    Heartbeat {
        server_epoch_ms: u64,
    },
}

/// Sequenced envelope for pushed IPC events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcEventEnvelope {
    pub session_id: String,
    pub seq: u64,
    pub event: IpcEvent,
}

/// Privileged & control commands accepted by the device service over IPC.
///
/// SECURITY INVARIANT:
/// This enum intentionally excludes arbitrary shell execution, raw MCP/CDP passthrough,
/// raw private key export, and generic command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "command",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum IpcCommand {
    GetSnapshot,
    ConfigureConnection {
        gateway_url: String,
        tls_pin_sha256: Option<String>,
        auto_reconnect: bool,
    },
    StartPairing {
        gateway_url: String,
        account_scope: String,
        #[serde(default)]
        bootstrap_token: Option<String>,
        #[serde(default)]
        tenant_id: Option<String>,
        #[serde(default)]
        owner_user_id: Option<String>,
        #[serde(default)]
        server_origin: Option<String>,
    },
    CompletePairing {
        pairing_id: String,
        confirmation_code: RedactedString,
    },
    ConnectGateway,
    DisconnectGateway {
        reason: Option<String>,
    },
    ConfigureLocalPolicy(LocalPolicyConfig),
    ConfigureNativeExec(NativeExecConfig),
    ConfigureNativeDrivers(serde_json::Value),
    Pause {
        reason: Option<String>,
    },
    Resume,
    EmergencyStop {
        reason: String,
    },
    Unpair {
        reason: Option<String>,
    },
    Revoke {
        reason: String,
    },
    ReconcileUnknown {
        op_id: String,
        action: ReconcileAction,
    },
    ConfigureLifecycle {
        mode: LifecycleMode,
        autostart_on_login: bool,
        #[serde(default)]
        persist_in_background_on_ui_close: bool,
        #[serde(default)]
        tray_enabled: bool,
    },
    UiClosing {
        ui_instance_id: String,
        keep_in_tray: bool,
    },
    ShutdownService {
        reason: String,
    },
    SwitchAccountScope {
        account_scope: String,
    },
    Ping {
        client_epoch_ms: u64,
    },
}

impl IpcCommand {
    /// Returns `true` if this command mutates device state or policy and therefore requires
    /// an active controller lease (unless preempted by `EmergencyStop`).
    pub fn is_mutating(&self) -> bool {
        !matches!(self, Self::GetSnapshot | Self::Ping { .. })
    }

    /// Returns `true` if this command is allowed to preempt a competing active controller lease.
    /// Only `EmergencyStop` may preempt an active lease.
    pub fn can_preempt_lease(&self) -> bool {
        matches!(self, Self::EmergencyStop { .. })
    }

    /// Returns the stable audit action name for this command.
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::GetSnapshot => "get_snapshot",
            Self::ConfigureConnection { .. } => "configure_connection",
            Self::StartPairing { .. } => "start_pairing",
            Self::CompletePairing { .. } => "complete_pairing",
            Self::ConnectGateway => "connect_gateway",
            Self::DisconnectGateway { .. } => "disconnect_gateway",
            Self::ConfigureLocalPolicy(_) => "configure_local_policy",
            Self::ConfigureNativeExec(_) => "configure_native_exec",
            Self::ConfigureNativeDrivers(_) => "configure_native_drivers",
            Self::Pause { .. } => "pause",
            Self::Resume => "resume",
            Self::EmergencyStop { .. } => "emergency_stop",
            Self::Unpair { .. } => "unpair",
            Self::Revoke { .. } => "revoke",
            Self::ReconcileUnknown { .. } => "reconcile_unknown",
            Self::ConfigureLifecycle { .. } => "configure_lifecycle",
            Self::UiClosing { .. } => "ui_closing",
            Self::ShutdownService { .. } => "shutdown_service",
            Self::SwitchAccountScope { .. } => "switch_account_scope",
            Self::Ping { .. } => "ping",
        }
    }
}

/// Initial client-to-server handshake frame.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeHello {
    pub protocol_version: u32,
    pub client_pid: u32,
    pub client_nonce: SecretNonce,
    pub request_controller_lease: bool,
    pub account_scope: String,
}

impl std::fmt::Debug for HandshakeHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeHello")
            .field("protocol_version", &self.protocol_version)
            .field("client_pid", &self.client_pid)
            .field("client_nonce", &"[REDACTED]")
            .field("request_controller_lease", &self.request_controller_lease)
            .field("account_scope", &self.account_scope)
            .finish()
    }
}

/// Server-to-client handshake acknowledgement carrying challenge binding, lease, and initial snapshot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeAck {
    pub protocol_version: u32,
    pub session_id: String,
    pub server_pid: u32,
    pub server_nonce: SecretNonce,
    pub challenge_digest: RedactedString,
    pub initial_generation: u64,
    pub lease: Option<LeaseSummary>,
    pub snapshot: DeviceStatusSnapshot,
}

impl std::fmt::Debug for HandshakeAck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeAck")
            .field("protocol_version", &self.protocol_version)
            .field("session_id", &self.session_id)
            .field("server_pid", &self.server_pid)
            .field("server_nonce", &"[REDACTED]")
            .field("challenge_digest", &"[REDACTED]")
            .field("initial_generation", &self.initial_generation)
            .field("lease", &self.lease)
            .field("snapshot", &self.snapshot)
            .finish()
    }
}

/// Authenticated, generation-fenced command request sent from client to server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRequest {
    pub protocol_version: u32,
    pub session_id: String,
    pub generation: u64,
    pub lease_id: Option<String>,
    pub client_pid: u32,
    pub request_id: String,
    pub command: IpcCommand,
}

/// Structured command error returned inside `CommandResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandErrorPayload {
    pub code: String,
    pub message: String,
}

/// Successful command acknowledgement payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CommandAck {
    Snapshot(Box<DeviceStatusSnapshot>),
    Pong {
        client_epoch_ms: u64,
        server_epoch_ms: u64,
    },
    PairingStarted {
        pairing_id: String,
        expires_at_epoch_ms: u64,
        #[serde(default)]
        verification_code: Option<String>,
    },
    Stopped {
        stopped_at_epoch_ms: u64,
        preempted_lease: bool,
    },
    Accepted {
        message: String,
    },
}

/// Result payload of a `CommandResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CommandResult {
    Ok(CommandAck),
    Err(CommandErrorPayload),
}

/// Server-to-client response for a `CommandRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandResponse {
    pub protocol_version: u32,
    pub session_id: String,
    pub generation: u64,
    pub request_id: String,
    pub result: CommandResult,
}

/// Top-level wire message sent over the bounded IPC frame stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "msg_type",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum IpcWireMessage {
    HandshakeHello(HandshakeHello),
    HandshakeAck(Box<HandshakeAck>),
    CommandRequest(CommandRequest),
    CommandResponse(CommandResponse),
    EventPush(IpcEventEnvelope),
}
