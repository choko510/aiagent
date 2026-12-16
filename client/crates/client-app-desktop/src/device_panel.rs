//! Unified Desktop Device Management Panel (R4 + R5 UI).
//!
//! Provides:
//! 1. **Windows Local Device Agent Panel** (`#[cfg(target_os = "windows")]` IPC bridge +
//!    cross-platform UI state model testable on Linux & Windows) with 100% parity against
//!    the 18 legacy Tauri controls/commands, default-off `UiOnly` mode, account/origin
//!    mismatch blocking, non-blocking bounded event queue (`DeviceUiEventQueue`), and
//!    fail-closed Trusted Shell Emergency Stop.
//! 2. **Server-Mediated Remote Windows PC Panel** (all platforms: Windows, Linux, macOS)
//!    backed by `client_core::RemoteDevicesState` and `/v1/devices/*` + Sentinel/Approval.
//!    On non-Windows (`#[cfg(not(target_os = "windows"))]`), ONLY server-mediated remote
//!    PC management is exposed with zero local IPC/Agent controls.

use crate::ime_clipboard::attach_accesskit_label;
use client_core::{
    ALLOWED_REMOTE_DEVICE_CAPABILITIES, RemoteDeviceActionRequest, RemoteDeviceCapabilities,
    RemoteDeviceConsent, RemoteDeviceControlAction, RemoteDeviceDispatch,
    RemoteDeviceExecutionPath, RemoteDeviceOperationReceipt, RemoteDevicePairingSession,
    RemoteDeviceStatus, RemoteDeviceSummary, RemoteDevicesState,
};
use client_render_egui::to_color32;
use client_theme::{ProtectedShellInvariants, ThemeSnapshot};
use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;

/// Default bounded capacity for non-blocking UI event queue.
pub const DEFAULT_DEVICE_UI_EVENT_QUEUE_CAPACITY: usize = 64;

/// Explicit fail-closed warning text shown whenever Trusted Shell Local Stop cannot reach IPC.
pub const UNREACHABLE_STOP_WARNING_EN: &str = "Unreachable — Stop Unconfirmed";
pub const UNREACHABLE_STOP_WARNING_JA: &str = "接続不可 — 停止未確認";

/// UI language selector for JA/EN bilingual labels in the Device panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiLocale {
    #[default]
    En,
    Ja,
}

impl UiLocale {
    #[must_use]
    pub const fn text<'a>(self, en: &'a str, ja: &'a str) -> &'a str {
        match self {
            Self::En => en,
            Self::Ja => ja,
        }
    }
}

/// Default-off launch mode for the local Windows Device Agent.
///
/// `UiOnly` is the mandatory default: normal chat/Spaces usage NEVER spawns
/// `aiagent-device.exe` or connects to local IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopAgentLaunchMode {
    #[default]
    UiOnly,
    Unified,
    Headless,
}

impl DesktopAgentLaunchMode {
    #[must_use]
    pub const fn should_spawn_local_agent(self) -> bool {
        !matches!(self, Self::UiOnly)
    }

    #[must_use]
    pub const fn should_connect_ipc(self) -> bool {
        !matches!(self, Self::UiOnly)
    }

    #[must_use]
    pub const fn label(self, locale: UiLocale) -> &'static str {
        match self {
            Self::UiOnly => locale.text("UI Only (Agent Off)", "UIのみ（エージェント停止）"),
            Self::Unified => locale.text(
                "Unified (UI + Local Agent)",
                "統合モード（UI + ローカルエージェント）",
            ),
            Self::Headless => locale.text(
                "Headless (Background Service)",
                "ヘッドレス（バックグラウンド）",
            ),
        }
    }
}

#[cfg(target_os = "windows")]
impl From<DesktopAgentLaunchMode> for client_device_bridge::AgentLaunchMode {
    fn from(mode: DesktopAgentLaunchMode) -> Self {
        match mode {
            DesktopAgentLaunchMode::UiOnly => Self::UiOnly,
            DesktopAgentLaunchMode::Unified => Self::Unified,
            DesktopAgentLaunchMode::Headless => Self::Headless,
        }
    }
}

#[cfg(target_os = "windows")]
impl From<client_device_bridge::AgentLaunchMode> for DesktopAgentLaunchMode {
    fn from(mode: client_device_bridge::AgentLaunchMode) -> Self {
        match mode {
            client_device_bridge::AgentLaunchMode::UiOnly => Self::UiOnly,
            client_device_bridge::AgentLaunchMode::Unified => Self::Unified,
            client_device_bridge::AgentLaunchMode::Headless => Self::Headless,
        }
    }
}

/// Explicit observable lifecycle state machine mirrored from `aiagent_device_ipc::RuntimeLifecycleState` (R11-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopRuntimeLifecycleState {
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

impl DesktopRuntimeLifecycleState {
    #[must_use]
    pub const fn label(self, locale: UiLocale) -> &'static str {
        match self {
            Self::UiOnlyConfirmed => locale.text("UI Only (Confirmed)", "UIのみ（確認済み）"),
            Self::Starting => locale.text("Starting Agent...", "エージェント起動中..."),
            Self::Connecting => locale.text("Connecting IPC...", "IPC接続中..."),
            Self::Unified => locale.text("Unified (Active)", "統合モード（稼働中）"),
            Self::Headless => locale.text("Headless (Background)", "ヘッドレス（常駐）"),
            Self::DisableRequested => locale.text("Disable Requested", "無効化要求済み"),
            Self::Draining => locale.text("Draining Operations...", "操作ドレイン中..."),
            Self::Stopping => locale.text("Stopping Agent...", "エージェント停止中..."),
            Self::StoppedConfirmed => locale.text("Stopped (Confirmed)", "停止確認済み"),
            Self::Unreachable => locale.text("Unreachable (Unconfirmed)", "接続不可（未確認）"),
            Self::Unknown => locale.text("Unknown (Needs Check)", "状態不明（要確認）"),
            Self::Failed => locale.text("Startup Failed", "起動失敗"),
        }
    }
}

#[cfg(target_os = "windows")]
impl From<client_device_bridge::RuntimeLifecycleState> for DesktopRuntimeLifecycleState {
    fn from(state: client_device_bridge::RuntimeLifecycleState) -> Self {
        match state {
            client_device_bridge::RuntimeLifecycleState::UiOnlyConfirmed => Self::UiOnlyConfirmed,
            client_device_bridge::RuntimeLifecycleState::Starting => Self::Starting,
            client_device_bridge::RuntimeLifecycleState::Connecting => Self::Connecting,
            client_device_bridge::RuntimeLifecycleState::Unified => Self::Unified,
            client_device_bridge::RuntimeLifecycleState::Headless => Self::Headless,
            client_device_bridge::RuntimeLifecycleState::DisableRequested => Self::DisableRequested,
            client_device_bridge::RuntimeLifecycleState::Draining => Self::Draining,
            client_device_bridge::RuntimeLifecycleState::Stopping => Self::Stopping,
            client_device_bridge::RuntimeLifecycleState::StoppedConfirmed => Self::StoppedConfirmed,
            client_device_bridge::RuntimeLifecycleState::Unreachable => Self::Unreachable,
            client_device_bridge::RuntimeLifecycleState::Unknown => Self::Unknown,
            client_device_bridge::RuntimeLifecycleState::Failed => Self::Failed,
        }
    }
}

/// Editable lifecycle settings draft persisted across egui frames until explicitly applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LifecycleDraft {
    pub mode: DesktopAgentLaunchMode,
    pub keep_in_tray_on_close: bool,
    pub autostart_on_login: bool,
    pub tray_enabled: bool,
}

/// Fail-closed status of the Trusted Shell Emergency Stop control.
///
/// SECURITY INVARIANT:
/// `Stopped` MUST ONLY be set when the local device service explicitly acknowledged
/// the stop over IPC. If IPC is unreachable, disconnected, timed out, or errored,
/// `Unreachable` is set and the UI displays "Unreachable — Stop Unconfirmed" — NEVER "Stopped".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LocalStopStatus {
    #[default]
    Idle,
    /// `UiOnly` mode with no running local agent or active IPC session.
    OfflineNotRunning,
    /// Local device service explicitly acknowledged the emergency stop over IPC.
    Stopped {
        stopped_at_epoch_ms: u64,
        preempted_lease: bool,
    },
    /// IPC was unreachable or failed to acknowledge — stop is UNCONFIRMED.
    Unreachable { reason: String },
}

impl LocalStopStatus {
    #[must_use]
    pub fn is_confirmed_stopped(&self) -> bool {
        matches!(self, Self::Stopped { .. })
    }

    #[must_use]
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable { .. })
    }

    #[must_use]
    pub fn banner_text(&self, locale: UiLocale) -> Option<String> {
        match self {
            Self::Idle => None,
            Self::OfflineNotRunning => Some(
                locale
                    .text(
                        "Local Agent Off (UiOnly — no local IPC active)",
                        "ローカルエージェント停止中（UiOnly — ローカルIPC未接続）",
                    )
                    .to_string(),
            ),
            Self::Stopped {
                stopped_at_epoch_ms,
                ..
            } => Some(format!(
                "{} (t={stopped_at_epoch_ms})",
                locale.text("Local Device Stopped", "ローカルデバイス停止確認済み")
            )),
            Self::Unreachable { reason } => Some(format!(
                "{}: {reason}",
                locale.text(UNREACHABLE_STOP_WARNING_EN, UNREACHABLE_STOP_WARNING_JA)
            )),
        }
    }
}

/// Local device connection & lifecycle badge state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalDeviceStatusBadge {
    #[default]
    Offline,
    Online,
    Stale,
    Paused,
    Stopped,
    Revoked,
    Unpaired,
}

impl LocalDeviceStatusBadge {
    #[must_use]
    pub const fn label(self, locale: UiLocale) -> &'static str {
        match self {
            Self::Online => locale.text("Online", "オンライン"),
            Self::Offline => locale.text("Offline", "オフライン"),
            Self::Stale => locale.text("Stale", "状態古い"),
            Self::Paused => locale.text("Paused", "一時停止"),
            Self::Stopped => locale.text("Stopped", "停止済み"),
            Self::Revoked => locale.text("Revoked", "失効済み"),
            Self::Unpaired => locale.text("Unpaired", "未ペアリング"),
        }
    }

    #[must_use]
    pub const fn badge_color(self) -> Color32 {
        match self {
            Self::Online => Color32::from_rgb(34, 139, 87),
            Self::Offline | Self::Unpaired => Color32::from_rgb(100, 108, 120),
            Self::Stale | Self::Paused => Color32::from_rgb(196, 132, 24),
            Self::Stopped | Self::Revoked => Color32::from_rgb(186, 44, 44),
        }
    }
}

/// Account & Origin binding checked before allowing local device agent operations.
///
/// If the signed-in UI account or server origin disagrees with the local Agent's
/// registered owner or origin, all mutating local actions (except Emergency Stop)
/// are strictly blocked and a prominent mismatch banner is displayed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountOriginBinding {
    pub ui_account_id: Option<String>,
    pub ui_server_origin: Option<String>,
    pub agent_registered_owner: Option<String>,
    pub agent_registered_origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountOriginMismatch {
    pub account_mismatch: Option<(String, String)>,
    pub origin_mismatch: Option<(String, String)>,
    pub unauthenticated_ui: bool,
}

impl AccountOriginMismatch {
    #[must_use]
    pub fn describe(&self, locale: UiLocale) -> String {
        let mut parts = Vec::new();
        if self.unauthenticated_ui {
            parts.push(
                locale
                    .text(
                        "UI is unauthenticated while local agent has a registered identity",
                        "ローカルエージェントに紐付けがある状態でUIが未認証です",
                    )
                    .to_string(),
            );
        }
        if let Some((ui_acc, agent_acc)) = &self.account_mismatch {
            parts.push(format!(
                "{}: UI='{ui_acc}' != Agent='{agent_acc}'",
                locale.text("Account mismatch", "アカウント不一致")
            ));
        }
        if let Some((ui_org, agent_org)) = &self.origin_mismatch {
            parts.push(format!(
                "{}: UI='{ui_org}' != Agent='{agent_org}'",
                locale.text("Origin mismatch", "オリジン不一致")
            ));
        }
        format!(
            "{} — {}",
            locale.text(
                "Local device actions blocked",
                "ローカルデバイス操作をブロックしました"
            ),
            parts.join("; ")
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_verified_origin(raw: &str) -> Option<ParsedOrigin> {
    let trimmed = raw.trim();
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" | "wss" => 443u16,
        "http" | "ws" => 80u16,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return None;
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6_host, tail) = after_bracket.split_once(']')?;
        if ipv6_host.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_str = tail.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?
        };
        (format!("[{}]", ipv6_host.to_ascii_lowercase()), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return None;
    }
    Some(ParsedOrigin { scheme, host, port })
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Verified server HTTP(S) origin <-> gateway WS(S) origin matcher (R11-04).
///
/// - `https://host[:port]` matches `wss://host[:port]` (or `https://host[:port]`) on exact same host & effective port (default `443`).
/// - Loopback-only `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]` matches `ws://` (or `http://`) on exact same loopback host & effective port (default `80`).
/// - Rejects scheme downgrades (`https` <-> `ws`, `http` <-> `wss`), non-loopback `http`/`ws`, userinfo, host/port mismatches, and invalid URLs.
#[must_use]
pub fn origins_match_server_and_gateway(ui_http_origin: &str, agent_gateway_origin: &str) -> bool {
    let Some(ui) = parse_verified_origin(ui_http_origin) else {
        return false;
    };
    let Some(agent) = parse_verified_origin(agent_gateway_origin) else {
        return false;
    };
    if ui.host != agent.host || ui.port != agent.port {
        return false;
    }
    match (ui.scheme.as_str(), agent.scheme.as_str()) {
        ("https", "wss" | "https") | ("wss", "wss" | "https") => true,
        ("http", "ws" | "http") | ("ws", "ws" | "http") => is_loopback_host(&ui.host),
        _ => false,
    }
}

/// Normalizes an origin (`scheme://host[:port]`) for diagnostic display.
fn normalize_origin_for_comparison(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        format!(
            "{}://{}",
            scheme.to_ascii_lowercase(),
            authority.to_ascii_lowercase()
        )
    } else {
        trimmed.to_ascii_lowercase()
    }
}

impl AccountOriginBinding {
    #[must_use]
    pub fn check_mismatch(&self) -> Option<AccountOriginMismatch> {
        let ui_acc = self
            .ui_account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let agent_acc = self
            .agent_registered_owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ui_org = self
            .ui_server_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let agent_org = self
            .agent_registered_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // R11-04 Fail-closed: if the local agent has a registered owner or origin,
        // an unauthenticated UI (missing account_id or server_origin) MUST be blocked.
        let agent_has_identity = agent_acc.is_some() || agent_org.is_some();
        if agent_has_identity && (ui_acc.is_none() || ui_org.is_none()) {
            return Some(AccountOriginMismatch {
                account_mismatch: None,
                origin_mismatch: None,
                unauthenticated_ui: true,
            });
        }

        let account_mismatch = match (ui_acc, agent_acc) {
            (Some(u), Some(a)) if u != a => Some((u.to_string(), a.to_string())),
            _ => None,
        };

        let origin_mismatch = match (ui_org, agent_org) {
            (Some(u), Some(a)) if !origins_match_server_and_gateway(u, a) => Some((
                normalize_origin_for_comparison(u),
                normalize_origin_for_comparison(a),
            )),
            _ => None,
        };

        if account_mismatch.is_some() || origin_mismatch.is_some() {
            Some(AccountOriginMismatch {
                account_mismatch,
                origin_mismatch,
                unauthenticated_ui: false,
            })
        } else {
            None
        }
    }
}

/// Connection configuration draft (`wss://` endpoint & optional 64-hex `ca_pin_sha256`).
///
/// SECURITY: The WSS endpoint MUST be explicitly configured by the user or server
/// metadata; it is NEVER guessed by string-replacing `https://` -> `wss://`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalConnectionDraft {
    pub server_wss_endpoint: String,
    pub ca_pin_sha256: String,
    pub auto_reconnect: bool,
    pub validation_error: Option<String>,
}

impl LocalConnectionDraft {
    /// Validates `server_wss_endpoint` (must start with `wss://`) and optional
    /// `ca_pin_sha256` (must be empty or 64 hexadecimal chars).
    pub fn validate(&self) -> Result<(String, Option<String>), String> {
        let ep = self.server_wss_endpoint.trim();
        if !ep.starts_with("wss://") || ep.len() <= "wss://".len() {
            return Err(
                "Server endpoint must explicitly use wss:// (never inferred via string replacement)."
                    .to_string(),
            );
        }
        let pin_trimmed = self.ca_pin_sha256.trim();
        let pin = if pin_trimmed.is_empty() {
            None
        } else {
            let valid_hex =
                pin_trimmed.len() == 64 && pin_trimmed.chars().all(|c| c.is_ascii_hexdigit());
            if !valid_hex {
                return Err(
                    "ca_pin_sha256 must be empty or exactly 64 hexadecimal characters.".to_string(),
                );
            }
            Some(pin_trimmed.to_ascii_lowercase())
        };
        Ok((ep.to_string(), pin))
    }
}

/// Local policy editor draft covering workspaces, `desktop_apps`, `browser_origins`,
/// file/confirmation flags, and explicit host driver opt-ins (R11-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPolicyDraft {
    pub workspaces_csv: String,
    pub desktop_apps_csv: String,
    pub browser_origins_csv: String,
    pub allow_file_read: bool,
    pub allow_file_write: bool,
    pub allow_browser_relay: bool,
    pub require_confirmation_for_destructive: bool,
    pub allow_screen_capture_opt_in: bool,
    pub allow_desktop_input_opt_in: bool,
}

impl Default for LocalPolicyDraft {
    fn default() -> Self {
        Self {
            workspaces_csv: String::new(),
            desktop_apps_csv: String::new(),
            browser_origins_csv: String::new(),
            allow_file_read: true,
            allow_file_write: true,
            allow_browser_relay: false,
            require_confirmation_for_destructive: true,
            allow_screen_capture_opt_in: false,
            allow_desktop_input_opt_in: false,
        }
    }
}

impl LocalPolicyDraft {
    #[must_use]
    pub fn parsed_workspaces(&self) -> Vec<String> {
        split_csv(&self.workspaces_csv)
    }

    #[must_use]
    pub fn parsed_desktop_apps(&self) -> Vec<String> {
        split_csv(&self.desktop_apps_csv)
    }

    #[must_use]
    pub fn parsed_browser_origins(&self) -> Vec<String> {
        split_csv(&self.browser_origins_csv)
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Native Exec & sharded cache configuration draft (`cmd_13`: `configure_native_exec`, R11-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeExecDraft {
    pub enabled: bool,
    pub workspace_id: String,
    pub workspace_root: String,
    pub allowed_operations_csv: String,
    pub allowlisted_profiles_csv: String,
    pub cache_enabled: bool,
    pub cache_max_entries: usize,
    pub cache_max_bytes_mb: u32,
    pub watch_filesystem: bool,
    pub max_concurrent_jobs: u32,
    pub timeout_secs: u64,
    pub max_output_bytes: u64,
    pub encoding_mode: String,
}

impl Default for NativeExecDraft {
    fn default() -> Self {
        Self {
            enabled: false,
            workspace_id: String::new(),
            workspace_root: String::new(),
            allowed_operations_csv: String::new(),
            allowlisted_profiles_csv: String::new(),
            cache_enabled: true,
            cache_max_entries: 4096,
            cache_max_bytes_mb: 128,
            watch_filesystem: true,
            max_concurrent_jobs: 4,
            timeout_secs: 30,
            max_output_bytes: 256 * 1024,
            encoding_mode: "auto".to_string(),
        }
    }
}

impl NativeExecDraft {
    #[must_use]
    pub fn parsed_allowed_operations(&self) -> Vec<String> {
        split_csv(&self.allowed_operations_csv)
    }

    #[must_use]
    pub fn parsed_allowlisted_profiles(&self) -> Vec<String> {
        split_csv(&self.allowlisted_profiles_csv)
    }
}

/// Local pairing wizard draft (`cmd_16` / `cmd_17`).
/// Manual `Debug` redacts `confirmation_code`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LocalPairingDraft {
    pub pairing_id: String,
    pub confirmation_code: String,
    pub active_challenge_code: Option<String>,
    pub expires_at: Option<String>,
}

impl fmt::Debug for LocalPairingDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPairingDraft")
            .field("pairing_id", &self.pairing_id)
            .field("confirmation_code", &"<REDACTED>")
            .field("active_challenge_code", &self.active_challenge_code)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Audit log row displayed in the Journal & Operations tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogEntryView {
    pub entry_id: String,
    pub timestamp_epoch_ms: u64,
    pub operation: String,
    pub actor: String,
    pub outcome: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationExecutionState {
    Running,
    Unknown,
    Completed,
    Failed,
}

/// In-flight or UNKNOWN operation requiring human reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightOperationView {
    pub op_id: String,
    pub operation: String,
    pub target: String,
    pub started_at_ms: u64,
    pub state: OperationExecutionState,
}

/// Hydrated local policy snapshot fields returned from the daemon (R11-07).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalPolicySnapshotView {
    pub allow_file_read: bool,
    pub allow_file_write: bool,
    pub allow_browser_relay: bool,
    pub require_confirmation_for_destructive: bool,
    pub allowed_workspace_roots: Vec<String>,
    pub allowed_desktop_apps: Vec<String>,
    pub allowed_browser_origins: Vec<String>,
    pub allow_screen_capture_opt_in: bool,
    pub allow_desktop_input_opt_in: bool,
}

/// Hydrated native exec snapshot fields returned from the daemon (R11-07).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeExecSnapshotView {
    pub enabled: bool,
    pub workspace_id: Option<String>,
    pub workspace_root: Option<String>,
    pub allowed_operations: Vec<String>,
    pub allowlisted_profiles: Vec<String>,
    pub cache_enabled: bool,
    pub cache_max_entries: u32,
    pub cache_max_bytes: u64,
    pub watch_filesystem: bool,
    pub max_concurrent_jobs: u32,
    pub timeout_secs: u64,
    pub max_output_bytes: u64,
    pub encoding_mode: String,
}

/// Snapshot payload pushed into the bounded non-blocking `DeviceUiEventQueue`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceUiSnapshotEvent {
    pub status: LocalDeviceStatusBadge,
    pub runtime_lifecycle_state: DesktopRuntimeLifecycleState,
    pub device_id: Option<String>,
    pub owner_account: Option<String>,
    pub registered_origin: Option<String>,
    pub advertised_capabilities: Vec<String>,
    pub control_persisted: bool,
    pub cloud_authorized: bool,
    pub real_device_io_enabled: bool,
    pub capability_revision: u64,
    pub grant_expires_at_ms: Option<String>,
    pub target_windows: Vec<String>,
    pub ca_pin_sha256: Option<String>,
    pub auto_reconnect: bool,
    pub keep_in_tray_on_close: bool,
    pub autostart_on_login: bool,
    pub tray_enabled: bool,
    pub local_policy: Option<LocalPolicySnapshotView>,
    pub native_exec: Option<NativeExecSnapshotView>,
    pub updated_at_ms: u64,
}

/// Non-blocking events drained by the egui render loop on each frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum DeviceUiEvent {
    SnapshotUpdated(DeviceUiSnapshotEvent),
    LifecycleStateChanged(DesktopRuntimeLifecycleState),
    PairingStarted {
        pairing_id: String,
        expires_at_epoch_ms: u64,
        verification_code: Option<String>,
    },
    AuditLogAppended(AuditLogEntryView),
    OperationUpdated(InFlightOperationView),
    EventGap {
        dropped_count: u64,
        requires_resync: bool,
    },
    StopConfirmed {
        stopped_at_epoch_ms: u64,
        preempted_lease: bool,
    },
    StopUnreachable {
        reason: String,
    },
    InlineError {
        message: String,
    },
}

/// Bounded non-blocking UI event queue with snapshot coalescing for egui rendering.
///
/// Mirrors `client_device_bridge::UiEventQueue` cross-platform so egui frames never
/// block on IPC/WSS/DB and rapid snapshot updates coalesce cleanly.
#[derive(Debug, Clone)]
pub struct DeviceUiEventQueue {
    capacity: usize,
    queue: VecDeque<DeviceUiEvent>,
    coalesced_snapshots: u64,
    requires_resync: bool,
}

impl Default for DeviceUiEventQueue {
    fn default() -> Self {
        Self::new(DEFAULT_DEVICE_UI_EVENT_QUEUE_CAPACITY)
    }
}

impl DeviceUiEventQueue {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(4),
            queue: VecDeque::new(),
            coalesced_snapshots: 0,
            requires_resync: false,
        }
    }

    pub fn push(&mut self, event: DeviceUiEvent) {
        if let DeviceUiEvent::EventGap {
            requires_resync: true,
            ..
        } = &event
        {
            self.requires_resync = true;
        }
        // Coalesce consecutive or existing SnapshotUpdated entries so rapid bursts never lag UI.
        if matches!(event, DeviceUiEvent::SnapshotUpdated(_))
            && let Some(pos) = self
                .queue
                .iter()
                .rposition(|e| matches!(e, DeviceUiEvent::SnapshotUpdated(_)))
        {
            self.queue[pos] = event;
            self.coalesced_snapshots = self.coalesced_snapshots.saturating_add(1);
            return;
        }
        if self.queue.len() >= self.capacity {
            let _ = self.queue.pop_front();
            self.requires_resync = true;
        }
        self.queue.push_back(event);
    }

    pub fn drain_for_frame(&mut self, max_batch: usize) -> Vec<DeviceUiEvent> {
        let count = self.queue.len().min(max_batch.max(1));
        self.queue.drain(..count).collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    #[must_use]
    pub const fn coalesced_snapshots(&self) -> u64 {
        self.coalesced_snapshots
    }

    #[must_use]
    pub const fn requires_resync(&self) -> bool {
        self.requires_resync
    }

    pub fn clear_resync_flag(&mut self) {
        self.requires_resync = false;
    }
}

/// Active sub-tab inside `CenterView::Device`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceSubTab {
    #[default]
    Status,
    Permissions,
    NativeExec,
    Journal,
    Lifecycle,
    RemotePcs,
}

/// Confirmation dialog pending for destructive local operations (`unpair` / `revoke`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestructiveConfirmKind {
    Unpair,
    Revoke,
}

/// Draft inputs for the cross-platform Server-Mediated Remote Windows PC panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemotePcFormDrafts {
    pub pair_display_name: String,
    pub pair_origin: String,
    pub approve_pairing_id: String,
    pub approve_verification_code: String,
    pub task_capability_kind: String,
    pub task_goal: String,
    pub consent_capability_kind: String,
    pub consent_target_scope_json: String,
}

/// Projected view-model for server-mediated Remote Windows PC management (`/v1/devices/*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteDevicesViewModel {
    pub execution_path: RemoteDeviceExecutionPath,
    pub loading: bool,
    pub error: Option<String>,
    pub capabilities: Option<RemoteDeviceCapabilities>,
    pub devices: Vec<RemoteDeviceSummary>,
    pub online_count: usize,
    pub paused_count: usize,
    pub stopped_or_revoked_count: usize,
    pub selected_device_id: Option<String>,
    pub selected_consents: Vec<RemoteDeviceConsent>,
    pub selected_dispatches: Vec<RemoteDeviceDispatch>,
    pub selected_unknown_count: usize,
    pub active_pairing: Option<RemoteDevicePairingSession>,
    pub receipts: Vec<RemoteDeviceOperationReceipt>,
    pub last_refreshed_at_ms: Option<u64>,
}

impl RemoteDevicesViewModel {
    #[must_use]
    pub fn from_core(state: &RemoteDevicesState) -> Self {
        let mut online_count = 0usize;
        let mut paused_count = 0usize;
        let mut stopped_or_revoked_count = 0usize;
        for d in &state.devices {
            match d.status() {
                RemoteDeviceStatus::Online => online_count += 1,
                RemoteDeviceStatus::Paused => paused_count += 1,
                RemoteDeviceStatus::EmergencyStopped | RemoteDeviceStatus::Revoked => {
                    stopped_or_revoked_count += 1;
                }
                RemoteDeviceStatus::Offline => {}
            }
        }
        let (selected_consents, selected_dispatches, selected_unknown_count) =
            if let Some(detail) = &state.selected_detail {
                (
                    detail.consents.clone(),
                    detail.dispatches.clone(),
                    detail.unknown_count,
                )
            } else {
                (Vec::new(), Vec::new(), 0)
            };

        Self {
            execution_path: state.execution_path,
            loading: state.loading,
            error: state.error.clone(),
            capabilities: state.capabilities.clone(),
            devices: state.devices.clone(),
            online_count,
            paused_count,
            stopped_or_revoked_count,
            selected_device_id: state.selected_device_id.clone(),
            selected_consents,
            selected_dispatches,
            selected_unknown_count,
            active_pairing: state.active_pairing.clone(),
            receipts: state.receipts.values().cloned().collect(),
            last_refreshed_at_ms: state.last_refreshed_at_ms,
        }
    }
}

/// Complete typed action enum emitted by the Device panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePanelAction {
    // --- Navigation / Sub-tabs (ui_01, ui_02, ui_03 + extended) ---
    SelectSubTab(DeviceSubTab),
    // --- Local Windows Device Agent Actions (100% legacy Tauri parity) ---
    OpenSession,
    RefreshSnapshot,
    StartPairing {
        gateway_url: String,
        account_scope: String,
    },
    CompletePairing {
        pairing_id: String,
        confirmation_code: String,
    },
    ConnectGateway,
    DisconnectGateway,
    UnpairDevice,
    PauseLocal,
    ResumeLocal,
    EmergencyStopLocal {
        reason: String,
    },
    RevokeDevice {
        reason: String,
    },
    ConfigureConnection {
        server_wss_endpoint: String,
        ca_pin_sha256: Option<String>,
        auto_reconnect: bool,
    },
    ConfigureLocalPolicy {
        workspaces: Vec<String>,
        desktop_apps: Vec<String>,
        browser_origins: Vec<String>,
        allow_screen_capture_opt_in: bool,
        allow_desktop_input_opt_in: bool,
    },
    ConfigureNativeExec {
        enabled: bool,
        workspace_root: String,
        cache_enabled: bool,
        cache_max_entries: usize,
        cache_max_bytes_mb: u32,
        watch_filesystem: bool,
    },
    ReconcileUnknown {
        op_id: String,
        confirmed_applied: bool,
    },
    ConfigureLifecycle {
        mode: DesktopAgentLaunchMode,
        keep_in_tray_on_close: bool,
        autostart_on_login: bool,
    },
    SwitchAccountScope {
        account_scope: String,
    },
    // --- Server-Mediated Remote Windows PC Actions (All platforms: /v1/devices/*) ---
    RemoteRefreshDevices,
    RemoteSelectDevice {
        device_id: String,
    },
    RemoteStartPairing {
        display_name: String,
        origin: String,
    },
    RemoteApprovePairing {
        pairing_id: String,
        verification_code: String,
    },
    RemoteControlDevice {
        device_id: String,
        control: RemoteDeviceControlAction,
    },
    RemoteUpdateConsent {
        device_id: String,
        capability_kind: String,
        granted: bool,
        target_scope_json: String,
    },
    RemoteSubmitTask {
        request: RemoteDeviceActionRequest,
    },
}

impl DevicePanelAction {
    /// Returns `true` if this action targets the local Windows Device Agent IPC.
    #[must_use]
    pub const fn is_local_agent_action(&self) -> bool {
        matches!(
            self,
            Self::OpenSession
                | Self::RefreshSnapshot
                | Self::StartPairing { .. }
                | Self::CompletePairing { .. }
                | Self::ConnectGateway
                | Self::DisconnectGateway
                | Self::UnpairDevice
                | Self::PauseLocal
                | Self::ResumeLocal
                | Self::EmergencyStopLocal { .. }
                | Self::RevokeDevice { .. }
                | Self::ConfigureConnection { .. }
                | Self::ConfigureLocalPolicy { .. }
                | Self::ConfigureNativeExec { .. }
                | Self::ReconcileUnknown { .. }
                | Self::ConfigureLifecycle { .. }
                | Self::SwitchAccountScope { .. }
        )
    }

    /// Returns `true` if this action is blocked during an Account/Origin mismatch.
    /// Emergency Stop is NEVER blocked so safety stop remains unconditionally available.
    #[must_use]
    pub const fn is_blocked_by_account_origin_mismatch(&self) -> bool {
        self.is_local_agent_action() && !matches!(self, Self::EmergencyStopLocal { .. })
    }
}

/// Parity mapping record linking every legacy Tauri UI control (`ui_01`..`ui_18`)
/// to its egui surface and action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyControlParityEntry {
    pub legacy_id: &'static str,
    pub legacy_entry: &'static str,
    pub egui_surface: &'static str,
    pub action_kind: &'static str,
    pub retired_mock: bool,
}

/// Complete 18-control parity ledger matching `docs/08-interfaces/unified-client-progress/legacy-feature-ledger.json`.
pub const LEGACY_CONTROL_PARITY_TABLE: &[LegacyControlParityEntry] = &[
    LegacyControlParityEntry {
        legacy_id: "ui_01",
        legacy_entry: "nav_device_status (.nav[0])",
        egui_surface: "DeviceSubTab::Status",
        action_kind: "SelectSubTab(Status)",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_02",
        legacy_entry: "nav_permissions_windows (.nav[1])",
        egui_surface: "DeviceSubTab::Permissions",
        action_kind: "SelectSubTab(Permissions)",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_03",
        legacy_entry: "nav_journal_history (.nav[2])",
        egui_surface: "DeviceSubTab::Journal",
        action_kind: "SelectSubTab(Journal)",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_04",
        legacy_entry: "button#pair",
        egui_surface: "Pairing Wizard (Start/Complete)",
        action_kind: "StartPairing / CompletePairing",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_05",
        legacy_entry: "button#perform",
        egui_surface: "Retired (superseded by server-approved RemoteSubmitTask / WSS DISPATCH)",
        action_kind: "RETIRED",
        retired_mock: true,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_06",
        legacy_entry: "button#pause",
        egui_surface: "Local Control Bar -> Pause",
        action_kind: "PauseLocal",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_07",
        legacy_entry: "button#resume",
        egui_surface: "Local Control Bar -> Resume",
        action_kind: "ResumeLocal",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_08",
        legacy_entry: "button#disconnect",
        egui_surface: "Connection Panel -> Disconnect",
        action_kind: "DisconnectGateway",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_09",
        legacy_entry: "button#unpair",
        egui_surface: "Danger Zone -> Unpair (Confirmation Modal)",
        action_kind: "UnpairDevice",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_10",
        legacy_entry: "button#stop",
        egui_surface: "Trusted Shell Bar + Local Control Bar -> Emergency Stop",
        action_kind: "EmergencyStopLocal",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_11",
        legacy_entry: "button#revoke",
        egui_surface: "Danger Zone -> Revoke (Confirmation Modal)",
        action_kind: "RevokeDevice",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_12",
        legacy_entry: "input#cfg-endpoint",
        egui_surface: "Connection Panel -> Server WSS Endpoint",
        action_kind: "ConfigureConnection",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_13",
        legacy_entry: "input#cfg-pin",
        egui_surface: "Connection Panel -> TLS CA Pin SHA-256",
        action_kind: "ConfigureConnection",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_14",
        legacy_entry: "button#save-conn",
        egui_surface: "Connection Panel -> Save Connection",
        action_kind: "ConfigureConnection",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_15",
        legacy_entry: "input#cfg-apps",
        egui_surface: "Permissions Panel -> Allowed Desktop Apps",
        action_kind: "ConfigureLocalPolicy",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_16",
        legacy_entry: "input#cfg-origins",
        egui_surface: "Permissions Panel -> Allowed Browser Origins",
        action_kind: "ConfigureLocalPolicy",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_17",
        legacy_entry: "button#save-policy",
        egui_surface: "Permissions Panel -> Save Policy",
        action_kind: "ConfigureLocalPolicy",
        retired_mock: false,
    },
    LegacyControlParityEntry {
        legacy_id: "ui_18",
        legacy_entry: "dynamic_confirm_unknown_button",
        egui_surface: "Journal Panel -> Confirm Applied / Confirm Not Applied",
        action_kind: "ReconcileUnknown",
        retired_mock: false,
    },
];

/// Complete Device panel state owned by `DesktopAppState`.
pub struct DevicePanelState {
    pub locale: UiLocale,
    pub active_tab: DeviceSubTab,
    // --- Default-off local agent lifecycle ---
    pub launch_mode: DesktopAgentLaunchMode,
    pub runtime_lifecycle_state: DesktopRuntimeLifecycleState,
    pub agent_enabled: bool,
    pub keep_in_tray_on_close: bool,
    pub autostart_on_login: bool,
    pub tray_enabled: bool,
    pub force_exit_requested: bool,
    pub ipc_connected: bool,
    pub agent_spawn_attempted: bool,
    pub ipc_connect_attempted: bool,
    // --- Local device status & fail-closed emergency stop ---
    pub local_status: LocalDeviceStatusBadge,
    pub local_device_id: Option<String>,
    pub local_stop_status: LocalStopStatus,
    pub advertised_capabilities: Vec<String>,
    pub control_persisted: bool,
    pub cloud_authorized: bool,
    pub real_device_io_enabled: bool,
    pub capability_revision: u64,
    pub grant_expires_at_ms: Option<String>,
    pub target_windows: Vec<String>,
    pub ca_pin_sha256: Option<String>,
    pub auto_reconnect: bool,
    // --- Account / origin mismatch guard ---
    pub account_binding: AccountOriginBinding,
    // --- Draft editors ---
    pub lifecycle_draft: LifecycleDraft,
    pub connection_draft: LocalConnectionDraft,
    pub pairing_draft: LocalPairingDraft,
    pub policy_draft: LocalPolicyDraft,
    pub native_exec_draft: NativeExecDraft,
    pub remote_drafts: RemotePcFormDrafts,
    // --- Audit log & in-flight / UNKNOWN operations ---
    pub audit_log: Vec<AuditLogEntryView>,
    pub in_flight_ops: Vec<InFlightOperationView>,
    // --- Non-blocking bounded event queue ---
    pub event_queue: DeviceUiEventQueue,
    // --- Confirmation modal & inline feedback ---
    pub pending_destructive_confirm: Option<DestructiveConfirmKind>,
    pub pending_remote_revoke_device_id: Option<String>,
    pub pending_local_action: Option<String>,
    pub inline_status_message: Option<String>,
    pub inline_error_message: Option<String>,
    pub dispatched_local_actions: Vec<DevicePanelAction>,
    // --- Windows-only Trusted Shell authority, lazy Named Pipe IPC worker & system tray ---
    #[cfg(target_os = "windows")]
    trusted_shell_authority: client_device_bridge::TrustedShellAuthority,
    #[cfg(target_os = "windows")]
    windows_worker: Option<client_device_bridge::WindowsDeviceBridgeWorker>,
    #[cfg(target_os = "windows")]
    windows_tray: Option<crate::windows_tray::WindowsTrayController>,
    #[cfg(target_os = "windows")]
    egui_ctx: Option<egui::Context>,
}

impl Default for DevicePanelState {
    fn default() -> Self {
        let default_tab = if cfg!(target_os = "windows") {
            DeviceSubTab::Status
        } else {
            DeviceSubTab::RemotePcs
        };
        Self {
            locale: UiLocale::En,
            active_tab: default_tab,
            launch_mode: DesktopAgentLaunchMode::UiOnly,
            runtime_lifecycle_state: DesktopRuntimeLifecycleState::UiOnlyConfirmed,
            agent_enabled: false,
            keep_in_tray_on_close: false,
            autostart_on_login: false,
            tray_enabled: false,
            force_exit_requested: false,
            ipc_connected: false,
            agent_spawn_attempted: false,
            ipc_connect_attempted: false,
            local_status: LocalDeviceStatusBadge::Offline,
            local_device_id: None,
            local_stop_status: LocalStopStatus::Idle,
            advertised_capabilities: Vec::new(),
            control_persisted: false,
            cloud_authorized: false,
            real_device_io_enabled: false,
            capability_revision: 0,
            grant_expires_at_ms: None,
            target_windows: Vec::new(),
            ca_pin_sha256: None,
            auto_reconnect: false,
            account_binding: AccountOriginBinding::default(),
            lifecycle_draft: LifecycleDraft::default(),
            connection_draft: LocalConnectionDraft::default(),
            pairing_draft: LocalPairingDraft::default(),
            policy_draft: LocalPolicyDraft::default(),
            native_exec_draft: NativeExecDraft::default(),
            remote_drafts: RemotePcFormDrafts {
                task_capability_kind: ALLOWED_REMOTE_DEVICE_CAPABILITIES
                    .first()
                    .copied()
                    .unwrap_or("desktop_enumerate")
                    .to_string(),
                consent_capability_kind: ALLOWED_REMOTE_DEVICE_CAPABILITIES
                    .first()
                    .copied()
                    .unwrap_or("desktop_enumerate")
                    .to_string(),
                consent_target_scope_json: "{}".to_string(),
                ..Default::default()
            },
            audit_log: Vec::new(),
            in_flight_ops: Vec::new(),
            event_queue: DeviceUiEventQueue::default(),
            pending_destructive_confirm: None,
            pending_remote_revoke_device_id: None,
            pending_local_action: None,
            inline_status_message: None,
            inline_error_message: None,
            dispatched_local_actions: Vec::new(),
            #[cfg(target_os = "windows")]
            trusted_shell_authority: client_device_bridge::TrustedShellAuthority::new_for_ui_shell(
                1,
            ),
            // CRITICAL INVARIANT: UiOnly starts with ZERO background IPC worker and ZERO Named Pipe connection.
            #[cfg(target_os = "windows")]
            windows_worker: None,
            #[cfg(target_os = "windows")]
            windows_tray: None,
            #[cfg(target_os = "windows")]
            egui_ctx: None,
        }
    }
}

impl DevicePanelState {
    /// Returns whether the Pause control should be enabled for the current local state (R11-06).
    #[must_use]
    pub fn is_pause_button_enabled(&self) -> bool {
        let local_blocked =
            self.account_origin_mismatch().is_some() || !self.launch_mode.should_connect_ipc();
        !local_blocked
            && !matches!(
                self.local_status,
                LocalDeviceStatusBadge::Paused
                    | LocalDeviceStatusBadge::Stopped
                    | LocalDeviceStatusBadge::Revoked
            )
    }

    /// Returns whether the Resume control should be enabled for the current local state (R11-06).
    #[must_use]
    pub fn is_resume_button_enabled(&self) -> bool {
        let local_blocked =
            self.account_origin_mismatch().is_some() || !self.launch_mode.should_connect_ipc();
        !local_blocked
            && self.local_status == LocalDeviceStatusBadge::Paused
            && self.control_persisted
            && self.unresolved_unknown_count() == 0
    }

    /// Returns whether the Save Local Policy control should be enabled (R11-06).
    #[must_use]
    pub fn is_save_policy_button_enabled(&self) -> bool {
        let local_blocked =
            self.account_origin_mismatch().is_some() || !self.launch_mode.should_connect_ipc();
        !local_blocked
            && !matches!(
                self.local_status,
                LocalDeviceStatusBadge::Stopped | LocalDeviceStatusBadge::Revoked
            )
    }

    /// Returns `true` when the local Windows Device Agent is running in default-off `UiOnly` mode.
    #[must_use]
    pub const fn is_ui_only(&self) -> bool {
        matches!(self.launch_mode, DesktopAgentLaunchMode::UiOnly) && !self.agent_enabled
    }

    /// Returns the active Account/Origin mismatch, if any.
    #[must_use]
    pub fn account_origin_mismatch(&self) -> Option<AccountOriginMismatch> {
        self.account_binding.check_mismatch()
    }

    /// Returns the number of unresolved UNKNOWN operations blocking Resume.
    #[must_use]
    pub fn unresolved_unknown_count(&self) -> usize {
        self.in_flight_ops
            .iter()
            .filter(|op| op.state == OperationExecutionState::Unknown)
            .count()
    }

    /// Updates UI account & server origin from the signed-in Desktop session (R11-04).
    ///
    /// Detects account or origin switches, clears stale cached agent state, and dispatches
    /// `SwitchAccountScope` when an active local IPC session is running.
    pub fn sync_ui_identity(&mut self, account_id: Option<String>, server_origin: Option<String>) {
        let prev_account = self.account_binding.ui_account_id.clone();
        let prev_origin = self.account_binding.ui_server_origin.clone();
        let switched = (prev_account.is_some() && prev_account != account_id)
            || (prev_origin.is_some() && prev_origin != server_origin);

        self.account_binding.ui_account_id = account_id.clone();
        self.account_binding.ui_server_origin = server_origin;

        if switched {
            self.clear_cached_agent_projection();
            if let Some(new_account) = account_id.filter(|s| !s.trim().is_empty())
                && !self.is_ui_only()
            {
                let _ = self.apply_local_action(DevicePanelAction::SwitchAccountScope {
                    account_scope: new_account,
                });
            }
        }
    }

    fn clear_cached_agent_projection(&mut self) {
        self.account_binding.agent_registered_owner = None;
        self.account_binding.agent_registered_origin = None;
        self.local_device_id = None;
        self.advertised_capabilities.clear();
        self.audit_log.clear();
        self.in_flight_ops.clear();
        self.target_windows.clear();
        self.control_persisted = false;
        self.cloud_authorized = false;
        self.real_device_io_enabled = false;
        self.capability_revision = 0;
        self.grant_expires_at_ms = None;
        self.pairing_draft.pairing_id.clear();
        self.pairing_draft.confirmation_code.clear();
        self.pairing_draft.active_challenge_code = None;
        self.pairing_draft.expires_at = None;
    }

    /// Clears sensitive drafts, cached agent state, and tears down active IPC worker on logout (R11-04).
    pub fn purge_on_logout(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.stop_windows_worker();
            self.stop_windows_tray();
        }
        self.account_binding.ui_account_id = None;
        self.account_binding.ui_server_origin = None;
        self.clear_cached_agent_projection();
        self.ipc_connected = false;
        self.remote_drafts.approve_verification_code.clear();
        self.pending_destructive_confirm = None;
        self.pending_remote_revoke_device_id = None;
        self.pending_local_action = None;
    }

    /// Returns `true` when closing the desktop window should hide to the Windows system tray.
    #[must_use]
    pub fn should_hide_to_tray_on_close(&self) -> bool {
        cfg!(target_os = "windows")
            && self.keep_in_tray_on_close
            && self.tray_enabled
            && !self.is_ui_only()
    }

    /// Caches the live `egui::Context` so Windows tray clicks can immediately wake
    /// hidden/idle `eframe` windows via `ctx.request_repaint()` (P1-1 Rev-B).
    pub fn set_egui_context(&mut self, ctx: &egui::Context) {
        #[cfg(target_os = "windows")]
        {
            self.egui_ctx = Some(ctx.clone());
            if self.tray_enabled && !self.is_ui_only() && self.windows_tray.is_none() {
                self.ensure_windows_tray(Some(ctx));
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = ctx;
    }

    /// Ensures the Windows system tray icon is running (no-op on non-Windows).
    pub fn ensure_windows_tray(&mut self, ctx: Option<&egui::Context>) {
        #[cfg(target_os = "windows")]
        if self.windows_tray.is_none() {
            let Some(repaint_ctx) = ctx.cloned().or_else(|| self.egui_ctx.clone()) else {
                return;
            };
            match crate::windows_tray::WindowsTrayController::start(repaint_ctx) {
                Ok(ctrl) => self.windows_tray = Some(ctrl),
                Err(err) => {
                    self.inline_error_message = Some(format!("Windows tray unavailable: {err}"));
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = ctx;
    }

    /// Returns the IPC handshake `account_scope` for the current UI identity without
    /// ever falling back to the forbidden `"default"` sentinel (R11-04 / P1-3 Rev-B).
    #[must_use]
    pub fn resolved_ipc_account_scope(&self) -> String {
        self.account_binding
            .ui_account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"))
            .unwrap_or_default()
            .to_string()
    }

    /// Stops and removes the Windows system tray icon (no-op on non-Windows).
    pub fn stop_windows_tray(&mut self) {
        #[cfg(target_os = "windows")]
        if let Some(mut ctrl) = self.windows_tray.take() {
            ctrl.shutdown();
        }
    }

    #[cfg(target_os = "windows")]
    pub fn drain_windows_tray_actions(&self) -> Vec<crate::windows_tray::TrayMenuAction> {
        self.windows_tray
            .as_ref()
            .map(crate::windows_tray::WindowsTrayController::try_drain_actions)
            .unwrap_or_default()
    }

    /// Returns `true` when the Windows Named Pipe IPC worker thread is currently active.
    #[cfg(target_os = "windows")]
    #[must_use]
    pub fn has_active_windows_worker(&self) -> bool {
        self.windows_worker.is_some()
    }

    /// Notifies the local daemon over IPC that the desktop UI window is closing (R11-02/R11-06).
    pub fn notify_ui_closing(&mut self, ui_instance_id: &str, keep_in_tray: bool) {
        #[cfg(target_os = "windows")]
        {
            if let Some(worker) = self.windows_worker.as_ref() {
                let token = self.trusted_shell_authority.mint_token();
                let _ = worker.notify_ui_closing_bounded(
                    token,
                    ui_instance_id.to_string(),
                    keep_in_tray,
                    std::time::Duration::from_millis(400),
                );
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = (ui_instance_id, keep_in_tray);
    }

    /// Bounded clean shutdown called from `eframe::App::on_exit()`.
    pub fn shutdown_on_exit(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.stop_windows_tray();
            self.stop_windows_worker();
        }
    }

    /// Enqueues an incoming event onto the non-blocking bounded queue.
    pub fn push_ui_event(&mut self, event: DeviceUiEvent) {
        self.event_queue.push(event);
    }

    /// Drains up to `max_batch` queued events on the egui render thread without blocking,
    /// coalescing snapshots and requesting a repaint when state changes.
    pub fn drain_ui_events(&mut self, ctx: &egui::Context, max_batch: usize) -> usize {
        #[cfg(target_os = "windows")]
        self.poll_windows_worker_into_queue(max_batch);

        let events = self.event_queue.drain_for_frame(max_batch);
        let count = events.len();
        for ev in events {
            match ev {
                DeviceUiEvent::SnapshotUpdated(snap) => {
                    self.local_status = snap.status;
                    self.runtime_lifecycle_state = snap.runtime_lifecycle_state;
                    self.local_device_id = snap.device_id;
                    self.account_binding.agent_registered_owner = snap.owner_account;
                    self.account_binding.agent_registered_origin = snap.registered_origin;
                    self.advertised_capabilities = snap.advertised_capabilities;
                    self.control_persisted = snap.control_persisted;
                    self.cloud_authorized = snap.cloud_authorized;
                    self.real_device_io_enabled = snap.real_device_io_enabled;
                    self.capability_revision = snap.capability_revision;
                    self.grant_expires_at_ms = snap.grant_expires_at_ms;
                    self.target_windows = snap.target_windows;
                    self.ca_pin_sha256 = snap.ca_pin_sha256.clone();
                    self.auto_reconnect = snap.auto_reconnect;
                    self.keep_in_tray_on_close = snap.keep_in_tray_on_close;
                    self.autostart_on_login = snap.autostart_on_login;
                    self.tray_enabled = snap.tray_enabled;
                    if let Some(pin) = snap.ca_pin_sha256 {
                        self.connection_draft.ca_pin_sha256 = pin;
                    }
                    self.connection_draft.auto_reconnect = snap.auto_reconnect;
                    if let Some(policy) = snap.local_policy {
                        self.policy_draft.workspaces_csv =
                            policy.allowed_workspace_roots.join(", ");
                        self.policy_draft.desktop_apps_csv = policy.allowed_desktop_apps.join(", ");
                        self.policy_draft.browser_origins_csv =
                            policy.allowed_browser_origins.join(", ");
                        self.policy_draft.allow_file_read = policy.allow_file_read;
                        self.policy_draft.allow_file_write = policy.allow_file_write;
                        self.policy_draft.allow_browser_relay = policy.allow_browser_relay;
                        self.policy_draft.require_confirmation_for_destructive =
                            policy.require_confirmation_for_destructive;
                        self.policy_draft.allow_screen_capture_opt_in =
                            policy.allow_screen_capture_opt_in;
                        self.policy_draft.allow_desktop_input_opt_in =
                            policy.allow_desktop_input_opt_in;
                    }
                    if let Some(ne) = snap.native_exec {
                        self.native_exec_draft.enabled = ne.enabled;
                        self.native_exec_draft.workspace_id = ne.workspace_id.unwrap_or_default();
                        self.native_exec_draft.workspace_root =
                            ne.workspace_root.unwrap_or_default();
                        self.native_exec_draft.allowed_operations_csv =
                            ne.allowed_operations.join(", ");
                        self.native_exec_draft.allowlisted_profiles_csv =
                            ne.allowlisted_profiles.join(", ");
                        self.native_exec_draft.cache_enabled = ne.cache_enabled;
                        self.native_exec_draft.cache_max_entries = ne.cache_max_entries as usize;
                        self.native_exec_draft.cache_max_bytes_mb =
                            (ne.cache_max_bytes / (1024 * 1024)) as u32;
                        self.native_exec_draft.watch_filesystem = ne.watch_filesystem;
                        self.native_exec_draft.max_concurrent_jobs = ne.max_concurrent_jobs;
                        self.native_exec_draft.timeout_secs = ne.timeout_secs;
                        self.native_exec_draft.max_output_bytes = ne.max_output_bytes;
                        if !ne.encoding_mode.is_empty() {
                            self.native_exec_draft.encoding_mode = ne.encoding_mode;
                        }
                    }
                    self.pending_local_action = None;
                    self.event_queue.clear_resync_flag();
                }
                DeviceUiEvent::LifecycleStateChanged(state) => {
                    self.runtime_lifecycle_state = state;
                }
                DeviceUiEvent::PairingStarted {
                    pairing_id,
                    expires_at_epoch_ms,
                    verification_code,
                } => {
                    self.pairing_draft.pairing_id = pairing_id.clone();
                    self.pairing_draft.active_challenge_code = verification_code.clone();
                    self.pairing_draft.expires_at = Some(format!("epoch_ms={expires_at_epoch_ms}"));
                    self.pending_local_action = None;
                    self.inline_error_message = None;
                    self.inline_status_message = Some(format!(
                        "Pairing started (id={pairing_id}, expires_at_epoch_ms={expires_at_epoch_ms})."
                    ));
                }
                DeviceUiEvent::AuditLogAppended(entry) => {
                    self.audit_log.insert(0, entry);
                    if self.audit_log.len() > 200 {
                        self.audit_log.truncate(200);
                    }
                }
                DeviceUiEvent::OperationUpdated(op) => {
                    if let Some(existing) =
                        self.in_flight_ops.iter_mut().find(|o| o.op_id == op.op_id)
                    {
                        *existing = op;
                    } else {
                        self.in_flight_ops.insert(0, op);
                    }
                }
                DeviceUiEvent::EventGap {
                    dropped_count,
                    requires_resync,
                } => {
                    if requires_resync {
                        self.local_status = LocalDeviceStatusBadge::Stale;
                    }
                    self.inline_status_message = Some(format!(
                        "Device event gap detected (dropped={dropped_count}); snapshot resync required."
                    ));
                }
                DeviceUiEvent::StopConfirmed {
                    stopped_at_epoch_ms,
                    preempted_lease,
                } => {
                    self.apply_confirmed_local_stop(stopped_at_epoch_ms, preempted_lease);
                }
                DeviceUiEvent::StopUnreachable { reason } => {
                    self.local_stop_status = LocalStopStatus::Unreachable { reason };
                }
                DeviceUiEvent::InlineError { message } => {
                    self.pending_local_action = None;
                    self.inline_error_message = Some(message);
                }
            }
        }
        if count > 0 {
            ctx.request_repaint();
        }
        count
    }

    /// Executes the fail-closed Trusted Shell Emergency Stop.
    ///
    /// - In `UiOnly` mode with no active IPC: returns `LocalStopStatus::OfflineNotRunning`.
    /// - On Windows, mints a sealed `TrustedShellToken` from `TrustedShellAuthority` and
    ///   dispatches to the local device bridge.
    /// - If IPC is unreachable or not connected: sets `LocalStopStatus::Unreachable { reason }`
    ///   and NEVER displays "Stopped".
    pub fn trigger_trusted_shell_local_stop(&mut self, reason: &str) -> LocalStopStatus {
        #[cfg(target_os = "windows")]
        {
            let token = self.trusted_shell_authority.mint_token();
            let outcome = if self.launch_mode == DesktopAgentLaunchMode::UiOnly
                && self.windows_worker.is_none()
            {
                // R11-02: NEVER spawn aiagent-device.exe from UiOnly to execute Emergency Stop;
                // probe the dedicated Emergency Stop pipe directly and report OfflineNotRunning if absent.
                client_device_bridge::WindowsDeviceBridgeWorker::probe_direct_emergency_stop(
                    token,
                    reason.to_string(),
                    std::time::Duration::from_millis(500),
                )
            } else if let Some(worker) = self.windows_worker.as_ref() {
                // R11-03: Connects directly to the dedicated Estop pipe bypassing the FIFO queue.
                worker.emergency_stop_blocking(
                    token,
                    reason.to_string(),
                    std::time::Duration::from_millis(500),
                )
            } else {
                // Even if worker handle is absent in Unified/Headless, probe direct Estop pipe.
                client_device_bridge::WindowsDeviceBridgeWorker::probe_direct_emergency_stop(
                    token,
                    reason.to_string(),
                    std::time::Duration::from_millis(500),
                )
            };
            self.apply_windows_stop_outcome(outcome);
            self.local_stop_status.clone()
        }

        #[cfg(not(target_os = "windows"))]
        if self.launch_mode == DesktopAgentLaunchMode::UiOnly && !self.ipc_connected {
            self.local_stop_status = LocalStopStatus::OfflineNotRunning;
            self.inline_status_message = self.local_stop_status.banner_text(self.locale);
            return self.local_stop_status.clone();
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = reason;
            self.local_stop_status = LocalStopStatus::Unreachable {
                reason: if !self.ipc_connected {
                    "local device IPC is unreachable".to_string()
                } else {
                    "local device IPC did not acknowledge stop".to_string()
                },
            };
            self.inline_error_message = self.local_stop_status.banner_text(self.locale);
            self.local_stop_status.clone()
        }
    }

    #[cfg(target_os = "windows")]
    fn ensure_windows_worker(&mut self) -> Result<(), String> {
        if !self.launch_mode.should_connect_ipc() {
            return Err("Local Device Agent is disabled (UiOnly mode).".to_string());
        }
        if self.windows_worker.is_none() {
            let scope = self.resolved_ipc_account_scope();
            self.agent_spawn_attempted = true;
            self.ipc_connect_attempted = true;
            let worker = client_device_bridge::WindowsDeviceBridgeWorker::spawn(
                self.launch_mode.into(),
                scope,
            )
            .map_err(|err| err.to_string())?;
            self.windows_worker = Some(worker);
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn stop_windows_worker(&mut self) {
        if let Some(mut worker) = self.windows_worker.take() {
            worker.shutdown();
        }
        self.ipc_connected = false;
    }

    #[cfg(target_os = "windows")]
    fn dispatch_windows_privileged(
        &mut self,
        command: client_device_bridge::PrivilegedCommand,
        label: &str,
    ) -> Result<(), String> {
        self.ensure_windows_worker()?;
        let token = self.trusted_shell_authority.mint_token();
        let Some(worker) = self.windows_worker.as_ref() else {
            return Err("local Windows Named Pipe IPC worker is unavailable".to_string());
        };
        worker.dispatch_privileged(token, command, label)
    }

    #[cfg(target_os = "windows")]
    fn poll_windows_worker_into_queue(&mut self, max_batch: usize) {
        let events = match self.windows_worker.as_ref() {
            Some(worker) => worker.try_drain_events(max_batch),
            None => return,
        };
        for ev in events {
            match ev {
                client_device_bridge::WindowsWorkerEvent::LifecycleStateChanged(lc) => {
                    self.event_queue
                        .push(DeviceUiEvent::LifecycleStateChanged(lc.into()));
                }
                client_device_bridge::WindowsWorkerEvent::Connected { snapshot } => {
                    self.ipc_connected = true;
                    self.inline_error_message = None;
                    self.event_queue
                        .push(DeviceUiEvent::SnapshotUpdated(windows_snapshot_to_ui(
                            &snapshot,
                        )));
                }
                client_device_bridge::WindowsWorkerEvent::Disconnected { reason } => {
                    self.ipc_connected = false;
                    self.event_queue.push(DeviceUiEvent::LifecycleStateChanged(
                        DesktopRuntimeLifecycleState::Unreachable,
                    ));
                    self.event_queue.push(DeviceUiEvent::InlineError {
                        message: format!("Local Windows IPC disconnected: {reason}"),
                    });
                }
                client_device_bridge::WindowsWorkerEvent::StartupFailed { kind: _, message } => {
                    self.ipc_connected = false;
                    self.event_queue.push(DeviceUiEvent::LifecycleStateChanged(
                        DesktopRuntimeLifecycleState::Failed,
                    ));
                    self.event_queue
                        .push(DeviceUiEvent::InlineError { message });
                }
                client_device_bridge::WindowsWorkerEvent::UiOnlyShutdownConfirmed => {
                    self.ipc_connected = false;
                    self.windows_worker = None;
                    self.stop_windows_tray();
                    self.pending_local_action = None;
                    self.local_status = LocalDeviceStatusBadge::Offline;
                    self.inline_error_message = None;
                    self.inline_status_message = Some(
                        "Local Device Agent stopped and confirmed in UiOnly mode.".to_string(),
                    );
                    self.event_queue.push(DeviceUiEvent::LifecycleStateChanged(
                        DesktopRuntimeLifecycleState::UiOnlyConfirmed,
                    ));
                }
                client_device_bridge::WindowsWorkerEvent::UiOnlyShutdownUnconfirmed { reason } => {
                    self.ipc_connected = false;
                    self.windows_worker = None;
                    self.pending_local_action = None;
                    self.event_queue.push(DeviceUiEvent::LifecycleStateChanged(
                        DesktopRuntimeLifecycleState::Unreachable,
                    ));
                    self.event_queue.push(DeviceUiEvent::InlineError {
                        message: format!("UiOnly shutdown unconfirmed: {reason}"),
                    });
                }
                client_device_bridge::WindowsWorkerEvent::IpcEvent(ipc_ev) => match ipc_ev {
                    client_device_bridge::IpcEvent::SnapshotUpdated(snap) => {
                        self.ipc_connected = true;
                        self.event_queue.push(DeviceUiEvent::SnapshotUpdated(
                            windows_snapshot_to_ui(&snap),
                        ));
                    }
                    client_device_bridge::IpcEvent::AuditLogAppended(entry) => {
                        self.event_queue
                            .push(DeviceUiEvent::AuditLogAppended(AuditLogEntryView {
                                entry_id: entry.entry_id,
                                timestamp_epoch_ms: entry.timestamp_epoch_ms,
                                operation: entry.action,
                                actor: entry.actor,
                                outcome: entry.outcome,
                                detail: entry.detail,
                            }));
                    }
                    client_device_bridge::IpcEvent::PendingUnknownOpDetected(op) => {
                        self.event_queue.push(DeviceUiEvent::OperationUpdated(
                            InFlightOperationView {
                                op_id: op.op_id,
                                operation: "unknown_recovery".to_string(),
                                target: op.description,
                                started_at_ms: op.detected_at_epoch_ms,
                                state: OperationExecutionState::Unknown,
                            },
                        ));
                    }
                    client_device_bridge::IpcEvent::PendingUnknownOpResolved {
                        op_id,
                        resolution,
                    } => {
                        let resolved_state = match resolution {
                            client_device_bridge::ReconcileAction::MarkCompleted => {
                                OperationExecutionState::Completed
                            }
                            client_device_bridge::ReconcileAction::MarkFailed
                            | client_device_bridge::ReconcileAction::AbortAndQuarantine => {
                                OperationExecutionState::Failed
                            }
                        };
                        self.event_queue.push(DeviceUiEvent::OperationUpdated(
                            InFlightOperationView {
                                op_id,
                                operation: "reconciled".to_string(),
                                target: String::new(),
                                started_at_ms: 0,
                                state: resolved_state,
                            },
                        ));
                    }
                    client_device_bridge::IpcEvent::EventGap(gap) => {
                        self.event_queue.push(DeviceUiEvent::EventGap {
                            dropped_count: gap.dropped_count,
                            requires_resync: gap.requires_resync,
                        });
                    }
                    client_device_bridge::IpcEvent::ConnectionStateChanged { state, .. } => {
                        let status = match state {
                            client_device_bridge::DeviceConnectionState::Connected => {
                                LocalDeviceStatusBadge::Online
                            }
                            client_device_bridge::DeviceConnectionState::Paused => {
                                LocalDeviceStatusBadge::Paused
                            }
                            client_device_bridge::DeviceConnectionState::Stopped => {
                                LocalDeviceStatusBadge::Stopped
                            }
                            client_device_bridge::DeviceConnectionState::Disconnected
                            | client_device_bridge::DeviceConnectionState::Connecting
                            | client_device_bridge::DeviceConnectionState::Error => {
                                LocalDeviceStatusBadge::Offline
                            }
                        };
                        self.local_status = status;
                    }
                    client_device_bridge::IpcEvent::LeaseChanged(_)
                    | client_device_bridge::IpcEvent::Heartbeat { .. } => {}
                },
                client_device_bridge::WindowsWorkerEvent::CommandSucceeded { label, ack } => {
                    self.pending_local_action = None;
                    self.inline_error_message = None;
                    match ack {
                        client_device_bridge::CommandAck::PairingStarted {
                            pairing_id,
                            expires_at_epoch_ms,
                            verification_code,
                        } => {
                            self.event_queue.push(DeviceUiEvent::PairingStarted {
                                pairing_id,
                                expires_at_epoch_ms,
                                verification_code,
                            });
                        }
                        client_device_bridge::CommandAck::Stopped {
                            stopped_at_epoch_ms,
                            preempted_lease,
                        } => {
                            self.event_queue.push(DeviceUiEvent::StopConfirmed {
                                stopped_at_epoch_ms,
                                preempted_lease,
                            });
                        }
                        client_device_bridge::CommandAck::Accepted { message } => {
                            self.inline_status_message = Some(format!("{label}: {message}"));
                        }
                        client_device_bridge::CommandAck::Snapshot(_)
                        | client_device_bridge::CommandAck::Pong { .. } => {
                            self.inline_status_message = Some(format!("{label} confirmed."));
                        }
                    }
                }
                client_device_bridge::WindowsWorkerEvent::CommandFailed { label, error } => {
                    self.event_queue.push(DeviceUiEvent::InlineError {
                        message: format!("{label} failed: {error}"),
                    });
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn apply_windows_stop_outcome(&mut self, outcome: client_device_bridge::StopOutcome) {
        match outcome {
            client_device_bridge::StopOutcome::Stopped {
                stopped_at_epoch_ms,
                preempted_lease,
            } => {
                self.apply_confirmed_local_stop(stopped_at_epoch_ms, preempted_lease);
            }
            client_device_bridge::StopOutcome::OfflineNotRunning => {
                self.pending_local_action = None;
                self.local_stop_status = LocalStopStatus::OfflineNotRunning;
                self.inline_status_message = self.local_stop_status.banner_text(self.locale);
            }
            client_device_bridge::StopOutcome::Unreachable { reason } => {
                self.pending_local_action = None;
                self.local_stop_status = LocalStopStatus::Unreachable { reason };
                self.inline_error_message = self.local_stop_status.banner_text(self.locale);
            }
        }
    }

    /// Marks the local device as `Stopped` ONLY after explicit IPC acknowledgement.
    pub fn apply_confirmed_local_stop(&mut self, stopped_at_epoch_ms: u64, preempted_lease: bool) {
        self.pending_local_action = None;
        self.local_stop_status = LocalStopStatus::Stopped {
            stopped_at_epoch_ms,
            preempted_lease,
        };
        self.local_status = LocalDeviceStatusBadge::Stopped;
        self.inline_error_message = None;
        self.inline_status_message = self.local_stop_status.banner_text(self.locale);
    }

    /// Applies a local `DevicePanelAction` with all security gates enforced:
    /// 1. Account/Origin mismatch blocks all local mutating actions (except Emergency Stop).
    /// 2. `UiOnly` mode blocks local IPC commands until user explicitly opts into `Unified`/`Headless`.
    /// 3. Resume is blocked when unresolved UNKNOWN operations exist or device is Stopped/Revoked.
    /// 4. Never optimistically mutates `local_status` to `Online`/`Paused`/`Stopped`/`Revoked`/`Offline`/`Unpaired`
    ///    before IPC confirmation arrives via `DeviceUiEvent::SnapshotUpdated` or `StopConfirmed`.
    pub fn apply_local_action(&mut self, action: DevicePanelAction) -> Result<(), String> {
        if let DevicePanelAction::SelectSubTab(tab) = action {
            self.active_tab = tab;
            return Ok(());
        }

        if let DevicePanelAction::EmergencyStopLocal { ref reason } = action {
            let outcome = self.trigger_trusted_shell_local_stop(reason);
            self.dispatched_local_actions.push(action);
            return match outcome {
                LocalStopStatus::Unreachable { reason } => Err(format!(
                    "{}: {reason}",
                    self.locale
                        .text(UNREACHABLE_STOP_WARNING_EN, UNREACHABLE_STOP_WARNING_JA)
                )),
                _ => Ok(()),
            };
        }

        if action.is_blocked_by_account_origin_mismatch()
            && let Some(mismatch) = self.account_origin_mismatch()
        {
            let msg = mismatch.describe(self.locale);
            self.inline_error_message = Some(msg.clone());
            return Err(msg);
        }

        if let DevicePanelAction::ConfigureLifecycle {
            mode,
            keep_in_tray_on_close,
            autostart_on_login,
        } = action.clone()
        {
            if !mode.should_spawn_local_agent() && autostart_on_login {
                let msg = "AUTOSTART_DISALLOWED_IN_UI_ONLY: Login autostart cannot be enabled in UiOnly mode."
                    .to_string();
                self.inline_error_message = Some(msg.clone());
                return Err(msg);
            }
            let effective_tray_enabled = mode.should_spawn_local_agent()
                && (keep_in_tray_on_close || self.lifecycle_draft.tray_enabled);
            self.launch_mode = mode;
            self.agent_enabled = mode.should_spawn_local_agent();
            self.keep_in_tray_on_close = mode.should_spawn_local_agent() && keep_in_tray_on_close;
            self.autostart_on_login = mode.should_spawn_local_agent() && autostart_on_login;
            self.tray_enabled = effective_tray_enabled;
            self.lifecycle_draft = LifecycleDraft {
                mode,
                keep_in_tray_on_close: self.keep_in_tray_on_close,
                autostart_on_login: self.autostart_on_login,
                tray_enabled: effective_tray_enabled,
            };
            if !self.agent_enabled {
                // R11-02: Ordered UiOnly shutdown — notify running daemon over IPC instead of
                // silently dropping the worker handle, and never conflate disconnect with Confirmed.
                #[cfg(target_os = "windows")]
                {
                    if let Some(worker) = self.windows_worker.as_ref() {
                        self.runtime_lifecycle_state =
                            DesktopRuntimeLifecycleState::DisableRequested;
                        let token = self.trusted_shell_authority.mint_token();
                        if let Err(err) = worker.request_ui_only_shutdown(token) {
                            self.runtime_lifecycle_state =
                                DesktopRuntimeLifecycleState::Unreachable;
                            self.inline_error_message =
                                Some(format!("UiOnly shutdown dispatch failed: {err}"));
                            return Err(err);
                        }
                        self.pending_local_action = Some("ConfigureLifecycle(UiOnly)".to_string());
                    } else {
                        // P2-1 Rev-B: Probe Named Pipe without spawning aiagent-device.exe.
                        // Only ERROR_FILE_NOT_FOUND or confirmed shutdown transitions to UiOnlyConfirmed.
                        let token = self.trusted_shell_authority.mint_token();
                        let scope = self.resolved_ipc_account_scope();
                        match client_device_bridge::WindowsDeviceBridgeWorker::probe_and_request_ui_only_shutdown(
                            token,
                            &scope,
                        ) {
                            client_device_bridge::ProbeUiOnlyShutdownOutcome::PipeNotFound
                            | client_device_bridge::ProbeUiOnlyShutdownOutcome::Confirmed => {
                                self.stop_windows_tray();
                                self.ipc_connected = false;
                                self.pending_local_action = None;
                                self.local_status = LocalDeviceStatusBadge::Offline;
                                self.runtime_lifecycle_state =
                                    DesktopRuntimeLifecycleState::UiOnlyConfirmed;
                            }
                            client_device_bridge::ProbeUiOnlyShutdownOutcome::Unreachable(reason) => {
                                self.runtime_lifecycle_state =
                                    DesktopRuntimeLifecycleState::Unreachable;
                                self.inline_error_message = Some(reason.clone());
                                return Err(reason);
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    if self.ipc_connected {
                        self.runtime_lifecycle_state =
                            DesktopRuntimeLifecycleState::DisableRequested;
                        self.pending_local_action = Some("ConfigureLifecycle(UiOnly)".to_string());
                    } else {
                        self.ipc_connected = false;
                        self.pending_local_action = None;
                        self.local_status = LocalDeviceStatusBadge::Offline;
                        self.runtime_lifecycle_state =
                            DesktopRuntimeLifecycleState::UiOnlyConfirmed;
                    }
                }
            } else {
                #[cfg(target_os = "windows")]
                {
                    if effective_tray_enabled {
                        self.ensure_windows_tray(None);
                    } else {
                        self.stop_windows_tray();
                    }
                    if let Err(err) = self.dispatch_windows_privileged(
                        client_device_bridge::PrivilegedCommand::ConfigureLifecycleExtended {
                            mode: mode.into(),
                            autostart_on_login,
                            persist_in_background_on_ui_close: keep_in_tray_on_close,
                            tray_enabled: effective_tray_enabled,
                        },
                        "ConfigureLifecycle",
                    ) {
                        self.inline_error_message = Some(err.clone());
                        return Err(err);
                    }
                    self.pending_local_action = Some("ConfigureLifecycle".to_string());
                }
            }
            self.inline_error_message = None;
            // P3-1 Rev-B: Never display "Lifecycle updated" prematurely while DisableRequested is pending.
            if self.runtime_lifecycle_state == DesktopRuntimeLifecycleState::DisableRequested {
                self.inline_status_message = Some(
                    self.locale
                        .text(
                            "UiOnly disable requested (awaiting daemon shutdown confirmation)...",
                            "UiOnly無効化を要求しました（デーモン停止確認を待機中）...",
                        )
                        .to_string(),
                );
            } else {
                self.inline_status_message = Some(format!(
                    "Lifecycle updated: {} (tray={}, autostart={})",
                    mode.label(self.locale),
                    self.keep_in_tray_on_close,
                    self.autostart_on_login
                ));
            }
            self.dispatched_local_actions.push(action);
            return Ok(());
        }

        // Enforce default-off UiOnly guard for all local IPC actions.
        if action.is_local_agent_action() && !self.launch_mode.should_connect_ipc() {
            let msg = self
                .locale
                .text(
                    "Local Device Agent is disabled (UiOnly mode). Switch lifecycle to Unified or Headless first.",
                    "ローカルデバイスエージェントは無効（UiOnlyモード）です。先に統合またはヘッドレスモードへ切り替えてください。",
                )
                .to_string();
            self.inline_error_message = Some(msg.clone());
            return Err(msg);
        }

        match &action {
            DevicePanelAction::ResumeLocal => {
                if matches!(
                    self.local_status,
                    LocalDeviceStatusBadge::Stopped | LocalDeviceStatusBadge::Revoked
                ) {
                    let msg = "LOCAL_STOP_OR_REVOKED: Cannot resume a stopped or revoked device."
                        .to_string();
                    self.inline_error_message = Some(msg.clone());
                    return Err(msg);
                }
                if self.unresolved_unknown_count() > 0 {
                    let msg = "UNKNOWN_OPERATIONS_REQUIRE_CONFIRMATION: Resolve all UNKNOWN operations before resuming."
                        .to_string();
                    self.inline_error_message = Some(msg.clone());
                    return Err(msg);
                }
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::Resume,
                    "ResumeLocal",
                )?;
                self.pending_local_action = Some("ResumeLocal".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Resume requested (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::PauseLocal => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::Pause { reason: None },
                    "PauseLocal",
                )?;
                self.pending_local_action = Some("PauseLocal".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Pause requested (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::ConnectGateway => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::ConnectGateway,
                    "ConnectGateway",
                )?;
                self.pending_local_action = Some("ConnectGateway".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Gateway connection requested (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::DisconnectGateway => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::DisconnectGateway { reason: None },
                    "DisconnectGateway",
                )?;
                self.pending_local_action = Some("DisconnectGateway".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Gateway disconnect requested (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::UnpairDevice => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::Unpair {
                        reason: Some("user_confirmed_unpair_in_device_panel".to_string()),
                    },
                    "UnpairDevice",
                )?;
                self.pending_destructive_confirm = None;
                self.pending_local_action = Some("UnpairDevice".to_string());
                self.inline_error_message = None;
                self.inline_status_message = Some(
                    "Device unpair requested (awaiting IPC confirmation for enrollment + DPAPI cleanup)."
                        .to_string(),
                );
            }
            DevicePanelAction::RevokeDevice { reason } => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::Revoke {
                        reason: reason.clone(),
                    },
                    "RevokeDevice",
                )?;
                #[cfg(not(target_os = "windows"))]
                let _ = reason;
                self.pending_destructive_confirm = None;
                self.pending_local_action = Some("RevokeDevice".to_string());
                self.inline_error_message = None;
                self.inline_status_message = Some(
                    "Device revoke requested (awaiting IPC confirmation for monotonic revocation)."
                        .to_string(),
                );
            }
            DevicePanelAction::ReconcileUnknown {
                op_id,
                confirmed_applied,
            } => {
                if !self.in_flight_ops.iter().any(|o| &o.op_id == op_id) {
                    let msg = format!("Operation '{op_id}' not found for reconciliation.");
                    self.inline_error_message = Some(msg.clone());
                    return Err(msg);
                }
                #[cfg(target_os = "windows")]
                {
                    let reconcile_action = if *confirmed_applied {
                        client_device_bridge::ReconcileAction::MarkCompleted
                    } else {
                        client_device_bridge::ReconcileAction::MarkFailed
                    };
                    self.dispatch_windows_privileged(
                        client_device_bridge::PrivilegedCommand::ReconcileUnknown {
                            op_id: op_id.clone(),
                            action: reconcile_action,
                        },
                        "ReconcileUnknown",
                    )?;
                }
                // R11-06: Do NOT optimistically mutate in_flight_ops before IPC confirmation arrives.
                self.pending_local_action = Some("ReconcileUnknown".to_string());
                self.inline_error_message = None;
                self.inline_status_message = Some(format!(
                    "Reconciled UNKNOWN op '{op_id}' as {} (awaiting IPC confirmation).",
                    if *confirmed_applied {
                        "Applied (Completed)"
                    } else {
                        "Not Applied (Failed)"
                    }
                ));
            }
            DevicePanelAction::ConfigureConnection {
                server_wss_endpoint,
                ca_pin_sha256,
                auto_reconnect,
            } => {
                let ep = server_wss_endpoint.trim();
                if !ep.starts_with("wss://") || ep.len() <= "wss://".len() {
                    let msg = "Server endpoint must explicitly use wss:// (never inferred via string replacement)."
                        .to_string();
                    self.connection_draft.validation_error = Some(msg.clone());
                    self.inline_error_message = Some(msg.clone());
                    return Err(msg);
                }
                if let Some(pin) = ca_pin_sha256
                    && (pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()))
                {
                    let msg = "ca_pin_sha256 must be 64 hex chars".to_string();
                    self.connection_draft.validation_error = Some(msg.clone());
                    self.inline_error_message = Some(msg.clone());
                    return Err(msg);
                }
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::ConfigureConnection {
                        gateway_url: ep.to_string(),
                        tls_pin_sha256: ca_pin_sha256.clone(),
                        auto_reconnect: *auto_reconnect,
                    },
                    "ConfigureConnection",
                )?;
                #[cfg(not(target_os = "windows"))]
                let _ = auto_reconnect;
                self.connection_draft.validation_error = None;
                self.pending_local_action = Some("ConfigureConnection".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Connection configuration queued for IPC persistence.".to_string());
            }
            DevicePanelAction::StartPairing {
                gateway_url,
                account_scope,
            } => {
                let ep = gateway_url.trim();
                if !ep.starts_with("wss://") || ep.len() <= "wss://".len() {
                    let msg = "Server endpoint must explicitly use wss:// before starting pairing."
                        .to_string();
                    self.connection_draft.validation_error = Some(msg.clone());
                    self.inline_error_message = Some(msg.clone());
                    return Err(msg);
                }
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::StartPairingScoped {
                        gateway_url: ep.to_string(),
                        account_scope: account_scope.clone(),
                        bootstrap_token: None,
                        tenant_id: None,
                        owner_user_id: self.account_binding.ui_account_id.clone(),
                        server_origin: self.account_binding.ui_server_origin.clone(),
                    },
                    "StartPairing",
                )?;
                #[cfg(not(target_os = "windows"))]
                let _ = account_scope;
                self.connection_draft.validation_error = None;
                self.pending_local_action = Some("StartPairing".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Pairing start requested (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::CompletePairing {
                pairing_id,
                confirmation_code,
            } => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::CompletePairing {
                        pairing_id: pairing_id.clone(),
                        confirmation_code: client_device_bridge::RedactedString::new(
                            confirmation_code.clone(),
                        ),
                    },
                    "CompletePairing",
                )?;
                #[cfg(not(target_os = "windows"))]
                let _ = (pairing_id, confirmation_code);
                self.pending_local_action = Some("CompletePairing".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Pairing completion requested (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::ConfigureLocalPolicy {
                workspaces,
                desktop_apps,
                browser_origins,
                allow_screen_capture_opt_in,
                allow_desktop_input_opt_in,
            } => {
                #[cfg(target_os = "windows")]
                {
                    let cfg = client_device_bridge::LocalPolicyConfig {
                        allow_file_read: self.policy_draft.allow_file_read,
                        allow_file_write: self.policy_draft.allow_file_write,
                        allow_browser_relay: self.policy_draft.allow_browser_relay,
                        require_confirmation_for_destructive: self
                            .policy_draft
                            .require_confirmation_for_destructive,
                        allowed_workspace_roots: workspaces.clone(),
                        allowed_desktop_apps: desktop_apps.clone(),
                        allowed_browser_origins: browser_origins.clone(),
                        allow_screen_capture_opt_in: *allow_screen_capture_opt_in,
                        allow_desktop_input_opt_in: *allow_desktop_input_opt_in,
                    };
                    self.dispatch_windows_privileged(
                        client_device_bridge::PrivilegedCommand::ConfigureLocalPolicy(cfg),
                        "ConfigureLocalPolicy",
                    )?;
                }
                #[cfg(not(target_os = "windows"))]
                let _ = (
                    workspaces,
                    desktop_apps,
                    browser_origins,
                    allow_screen_capture_opt_in,
                    allow_desktop_input_opt_in,
                );
                self.pending_local_action = Some("ConfigureLocalPolicy".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Local policy update queued (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::ConfigureNativeExec {
                enabled,
                workspace_root,
                cache_enabled,
                cache_max_entries,
                cache_max_bytes_mb,
                watch_filesystem,
            } => {
                #[cfg(target_os = "windows")]
                {
                    let ws_root = workspace_root.trim();
                    let ws_id = self.native_exec_draft.workspace_id.trim();
                    let enc = self.native_exec_draft.encoding_mode.trim();
                    let cfg = client_device_bridge::NativeExecConfig {
                        enabled: *enabled,
                        max_concurrent_jobs: self.native_exec_draft.max_concurrent_jobs.max(1),
                        timeout_secs: self.native_exec_draft.timeout_secs.max(1),
                        allowlisted_profiles: self.native_exec_draft.parsed_allowlisted_profiles(),
                        workspace_id: (!ws_id.is_empty()).then(|| ws_id.to_string()),
                        workspace_root: (!ws_root.is_empty()).then(|| ws_root.to_string()),
                        allowed_operations: self.native_exec_draft.parsed_allowed_operations(),
                        cache_enabled: *cache_enabled,
                        cache_max_entries: (*cache_max_entries).min(u32::MAX as usize) as u32,
                        cache_max_bytes: u64::from(*cache_max_bytes_mb) * 1024 * 1024,
                        watch_filesystem: *watch_filesystem,
                        max_output_bytes: self.native_exec_draft.max_output_bytes.max(1024),
                        encoding_mode: if enc.is_empty() {
                            "auto".to_string()
                        } else {
                            enc.to_string()
                        },
                    };
                    self.dispatch_windows_privileged(
                        client_device_bridge::PrivilegedCommand::ConfigureNativeExec(cfg),
                        "ConfigureNativeExec",
                    )?;
                }
                #[cfg(not(target_os = "windows"))]
                let _ = (
                    enabled,
                    workspace_root,
                    cache_enabled,
                    cache_max_entries,
                    cache_max_bytes_mb,
                    watch_filesystem,
                );
                self.pending_local_action = Some("ConfigureNativeExec".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Native Exec config queued (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::SwitchAccountScope { account_scope } => {
                #[cfg(target_os = "windows")]
                self.dispatch_windows_privileged(
                    client_device_bridge::PrivilegedCommand::SwitchAccountScope {
                        account_scope: account_scope.clone(),
                    },
                    "SwitchAccountScope",
                )?;
                #[cfg(not(target_os = "windows"))]
                let _ = account_scope;
                self.pending_local_action = Some("SwitchAccountScope".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Account scope switch queued (awaiting IPC confirmation).".to_string());
            }
            DevicePanelAction::OpenSession => {
                self.ipc_connect_attempted = true;
                #[cfg(target_os = "windows")]
                {
                    self.ensure_windows_worker()?;
                    let scope = self.resolved_ipc_account_scope();
                    if let Some(worker) = self.windows_worker.as_ref() {
                        worker.open_session(scope)?;
                    }
                }
                self.pending_local_action = Some("OpenSession".to_string());
                self.inline_error_message = None;
                self.inline_status_message =
                    Some("Local IPC session handshake requested.".to_string());
            }
            DevicePanelAction::RefreshSnapshot => {
                #[cfg(target_os = "windows")]
                {
                    self.ensure_windows_worker()?;
                    if let Some(worker) = self.windows_worker.as_ref() {
                        worker.refresh_snapshot()?;
                    }
                }
                self.pending_local_action = Some("RefreshSnapshot".to_string());
                self.inline_error_message = None;
                self.inline_status_message = Some("Local snapshot refresh requested.".to_string());
            }
            _ => {}
        }

        self.dispatched_local_actions.push(action);
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn windows_snapshot_to_ui(
    snap: &client_device_bridge::DeviceStatusSnapshot,
) -> DeviceUiSnapshotEvent {
    let status = match snap.pairing_state {
        client_device_bridge::PairingState::Revoked => LocalDeviceStatusBadge::Revoked,
        client_device_bridge::PairingState::Unpaired => LocalDeviceStatusBadge::Unpaired,
        client_device_bridge::PairingState::PairingInProgress
        | client_device_bridge::PairingState::Paired => match snap.connection_state {
            client_device_bridge::DeviceConnectionState::Connected => {
                LocalDeviceStatusBadge::Online
            }
            client_device_bridge::DeviceConnectionState::Paused => LocalDeviceStatusBadge::Paused,
            client_device_bridge::DeviceConnectionState::Stopped => LocalDeviceStatusBadge::Stopped,
            client_device_bridge::DeviceConnectionState::Disconnected
            | client_device_bridge::DeviceConnectionState::Connecting
            | client_device_bridge::DeviceConnectionState::Error => LocalDeviceStatusBadge::Offline,
        },
    };
    let mut caps = Vec::new();
    if snap.local_policy.allow_file_read {
        caps.push("file_read".to_string());
    }
    if snap.local_policy.allow_file_write {
        caps.push("file_write".to_string());
    }
    if snap.local_policy.allow_browser_relay {
        caps.push("browser_relay".to_string());
    }
    if snap.native_exec.enabled {
        caps.push("native_exec".to_string());
    }
    let owner_account = snap
        .identity_binding
        .owner_user_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let trimmed = snap.account_scope.trim();
            if trimmed.is_empty() || trimmed == "default" {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
    let registered_origin = snap
        .identity_binding
        .canonical_server_origin
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| snap.gateway_endpoint.clone());

    DeviceUiSnapshotEvent {
        status,
        runtime_lifecycle_state: snap.runtime_lifecycle_state.into(),
        device_id: snap
            .identity_binding
            .device_id
            .clone()
            .or_else(|| snap.device_id.clone()),
        owner_account,
        registered_origin,
        advertised_capabilities: caps,
        control_persisted: snap.control_persisted,
        cloud_authorized: snap.cloud_authorized,
        real_device_io_enabled: snap.real_device_io_enabled,
        capability_revision: snap.capability_revision,
        grant_expires_at_ms: snap.grant_expires_at_ms.clone(),
        target_windows: snap.target_windows.clone(),
        ca_pin_sha256: snap.ca_pin_sha256.clone(),
        auto_reconnect: snap.auto_reconnect,
        keep_in_tray_on_close: snap.keep_in_tray_on_close,
        autostart_on_login: snap.autostart_on_login,
        tray_enabled: snap.tray_enabled,
        local_policy: Some(LocalPolicySnapshotView {
            allow_file_read: snap.local_policy.allow_file_read,
            allow_file_write: snap.local_policy.allow_file_write,
            allow_browser_relay: snap.local_policy.allow_browser_relay,
            require_confirmation_for_destructive: snap
                .local_policy
                .require_confirmation_for_destructive,
            allowed_workspace_roots: snap.local_policy.allowed_workspace_roots.clone(),
            allowed_desktop_apps: snap.local_policy.allowed_desktop_apps.clone(),
            allowed_browser_origins: snap.local_policy.allowed_browser_origins.clone(),
            allow_screen_capture_opt_in: snap.local_policy.allow_screen_capture_opt_in,
            allow_desktop_input_opt_in: snap.local_policy.allow_desktop_input_opt_in,
        }),
        native_exec: Some(NativeExecSnapshotView {
            enabled: snap.native_exec.enabled,
            workspace_id: snap.native_exec.workspace_id.clone(),
            workspace_root: snap.native_exec.workspace_root.clone(),
            allowed_operations: snap.native_exec.allowed_operations.clone(),
            allowlisted_profiles: snap.native_exec.allowlisted_profiles.clone(),
            cache_enabled: snap.native_exec.cache_enabled,
            cache_max_entries: snap.native_exec.cache_max_entries,
            cache_max_bytes: snap.native_exec.cache_max_bytes,
            watch_filesystem: snap.native_exec.watch_filesystem,
            max_concurrent_jobs: snap.native_exec.max_concurrent_jobs,
            timeout_secs: snap.native_exec.timeout_secs,
            max_output_bytes: snap.native_exec.max_output_bytes,
            encoding_mode: snap.native_exec.encoding_mode.clone(),
        }),
        updated_at_ms: snap.updated_at_epoch_ms,
    }
}

/// Render telemetry returned by `render_device_panel`.
#[derive(Debug, Clone, Default)]
pub struct DevicePanelTelemetry {
    pub actions: Vec<DevicePanelAction>,
    pub local_controls_rendered: bool,
    pub remote_panel_rendered: bool,
    pub mismatch_banner_rendered: bool,
    pub unreachable_stop_warning_rendered: bool,
}

/// Renders the unified Device panel using the current platform's capability:
/// - On Windows (`cfg!(target_os = "windows")`): Local Windows Device Agent + Remote Cloud Windows PCs.
/// - On Linux/macOS (`!cfg!(target_os = "windows")`): ONLY Server-Mediated Remote Cloud Windows PCs
///   with zero local IPC/Agent controls.
pub fn render_device_panel(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    remote_state: &RemoteDevicesState,
    theme: &ThemeSnapshot,
    invariants: &ProtectedShellInvariants,
) -> DevicePanelTelemetry {
    render_device_panel_with_platform(
        ui,
        state,
        remote_state,
        theme,
        invariants,
        cfg!(target_os = "windows"),
    )
}

/// Platform-parameterized renderer allowing cross-platform tests to verify both the
/// non-Windows (remote-only, zero local IPC) surface and the full Windows local agent UI.
pub fn render_device_panel_with_platform(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    remote_state: &RemoteDevicesState,
    theme: &ThemeSnapshot,
    invariants: &ProtectedShellInvariants,
    local_agent_supported: bool,
) -> DevicePanelTelemetry {
    let mut telemetry = DevicePanelTelemetry::default();
    let pal = &theme.palette;
    let locale = state.locale;

    // Header + JA/EN locale toggle
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(locale.text("Device Management", "デバイス管理"))
                .strong()
                .size(16.0)
                .color(to_color32(pal.text)),
        );
        ui.separator();
        if ui
            .selectable_label(state.locale == UiLocale::En, "EN")
            .clicked()
        {
            state.locale = UiLocale::En;
        }
        if ui
            .selectable_label(state.locale == UiLocale::Ja, "日本語")
            .clicked()
        {
            state.locale = UiLocale::Ja;
        }
    });
    ui.add_space(6.0);

    if !local_agent_supported {
        // Non-Windows platforms: strictly server-mediated remote Windows PC management only.
        // Zero local IPC or local Windows Device Agent controls are rendered.
        Frame::new()
            .fill(to_color32(pal.elevated))
            .stroke(Stroke::new(1.0, to_color32(pal.border)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(locale.text(
                        "Remote Cloud Windows PC Management (Server-Mediated /v1/devices/* — no local IPC on this OS)",
                        "リモート Windows PC 管理（サーバー経由 /v1/devices/* — このOSではローカルIPCを使用しません）",
                    ))
                    .size(12.0)
                    .strong()
                    .color(to_color32(pal.info)),
                );
            });
        ui.add_space(6.0);
        render_remote_windows_pcs_section(ui, state, remote_state, theme, &mut telemetry);
        return telemetry;
    }

    // --- Windows Local Device Agent + Remote Cloud Windows PCs ---
    telemetry.local_controls_rendered = true;

    // Fail-closed Unreachable Stop warning banner if active
    if let LocalStopStatus::Unreachable { reason } = &state.local_stop_status {
        telemetry.unreachable_stop_warning_rendered = true;
        render_protected_alert_banner(
            ui,
            invariants,
            &format!(
                "{}: {reason}",
                locale.text(UNREACHABLE_STOP_WARNING_EN, UNREACHABLE_STOP_WARNING_JA)
            ),
        );
        ui.add_space(4.0);
    }

    // Account / Origin mismatch banner blocking local device actions
    let mismatch = state.account_origin_mismatch();
    if let Some(ref m) = mismatch {
        telemetry.mismatch_banner_rendered = true;
        render_protected_alert_banner(ui, invariants, &m.describe(locale));
        ui.add_space(4.0);
    }

    // Sub-tab bar (maps ui_01, ui_02, ui_03 + Native Exec + Lifecycle + Remote PCs)
    ui.horizontal_wrapped(|ui| {
        for (tab, en, ja) in [
            (DeviceSubTab::Status, "Status & Pairing", "状態・ペアリング"),
            (
                DeviceSubTab::Permissions,
                "Permissions & Policy",
                "権限・ポリシー",
            ),
            (
                DeviceSubTab::NativeExec,
                "Native Exec & Cache",
                "Native Exec・キャッシュ",
            ),
            (
                DeviceSubTab::Journal,
                "Audit & Operations",
                "監査ログ・操作履歴",
            ),
            (DeviceSubTab::Lifecycle, "Lifecycle Mode", "起動モード"),
            (
                DeviceSubTab::RemotePcs,
                "Remote Windows PCs",
                "リモートPC管理",
            ),
        ] {
            let label = locale.text(en, ja);
            let resp = ui.selectable_label(state.active_tab == tab, label);
            attach_accesskit_label(&resp, egui::Role::Button, true, label);
            if resp.clicked() {
                state.active_tab = tab;
                telemetry.actions.push(DevicePanelAction::SelectSubTab(tab));
            }
        }
    });
    ui.separator();

    if let Some(err) = &state.inline_error_message {
        ui.label(
            RichText::new(err)
                .size(12.0)
                .strong()
                .color(Color32::from_rgb(220, 72, 72)),
        );
    } else if let Some(msg) = &state.inline_status_message {
        ui.label(RichText::new(msg).size(12.0).color(to_color32(pal.muted)));
    }

    let local_blocked = mismatch.is_some() || !state.launch_mode.should_connect_ipc();

    ScrollArea::vertical()
        .id_salt("device_panel_scroll")
        .show(ui, |ui| match state.active_tab {
            DeviceSubTab::Status => {
                render_local_status_and_pairing_tab(
                    ui,
                    state,
                    theme,
                    local_blocked,
                    &mut telemetry,
                );
            }
            DeviceSubTab::Permissions => {
                render_local_permissions_tab(ui, state, theme, local_blocked, &mut telemetry);
            }
            DeviceSubTab::NativeExec => {
                render_native_exec_tab(ui, state, theme, local_blocked, &mut telemetry);
            }
            DeviceSubTab::Journal => {
                render_journal_and_ops_tab(ui, state, theme, local_blocked, &mut telemetry);
            }
            DeviceSubTab::Lifecycle => {
                render_lifecycle_tab(ui, state, theme, mismatch.is_some(), &mut telemetry);
            }
            DeviceSubTab::RemotePcs => {
                render_remote_windows_pcs_section(ui, state, remote_state, theme, &mut telemetry);
            }
        });

    // Destructive confirmation modal (Unpair / Revoke)
    if let Some(kind) = state.pending_destructive_confirm {
        let (title, body) = match kind {
            DestructiveConfirmKind::Unpair => (
                locale.text("Confirm Local Device Unpair", "ローカルデバイスのペアリング解除確認"),
                locale.text(
                    "Unpairing disconnects the gateway and deletes local enrollment and DPAPI key material.",
                    "ペアリングを解除するとゲートウェイ接続を終了し、ローカル登録情報とDPAPI鍵を削除します。",
                ),
            ),
            DestructiveConfirmKind::Revoke => (
                locale.text("Danger Zone: Confirm Device Revoke", "危険操作: デバイス失効確認"),
                locale.text(
                    "Revoking permanently latches local revocation, shuts down WSS, and deletes enrollment + DPAPI keys.",
                    "失効するとローカル失効が永続化され、WSSが停止し、登録情報とDPAPI鍵が削除されます。",
                ),
            ),
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ui.ctx(), |ui| {
                ui.label(body);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(locale.text("Confirm", "実行する")).clicked() {
                        match kind {
                            DestructiveConfirmKind::Unpair => {
                                telemetry.actions.push(DevicePanelAction::UnpairDevice);
                            }
                            DestructiveConfirmKind::Revoke => {
                                telemetry.actions.push(DevicePanelAction::RevokeDevice {
                                    reason: "user_confirmed_revoke_in_device_panel".to_string(),
                                });
                            }
                        }
                        state.pending_destructive_confirm = None;
                    }
                    if ui.button(locale.text("Cancel", "キャンセル")).clicked() {
                        state.pending_destructive_confirm = None;
                    }
                });
            });
    }

    telemetry
}

fn render_protected_alert_banner(
    ui: &mut egui::Ui,
    invariants: &ProtectedShellInvariants,
    text: &str,
) {
    let pal = invariants.palette;
    Frame::new()
        .fill(to_color32(pal.stop_bg))
        .stroke(Stroke::new(2.0, to_color32(pal.focus_ring)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .strong()
                    .size(invariants.min_protected_button_font_size_px.max(12.0))
                    .color(to_color32(pal.stop_fg)),
            );
        });
}

fn render_local_status_and_pairing_tab(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    theme: &ThemeSnapshot,
    local_blocked: bool,
    telemetry: &mut DevicePanelTelemetry,
) {
    let pal = &theme.palette;
    let locale = state.locale;

    // Status badge + capabilities
    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(locale.text("Local Device Status:", "ローカルデバイス状態:"))
                        .strong(),
                );
                Frame::new()
                    .fill(state.local_status.badge_color())
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(8, 2))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(state.local_status.label(locale))
                                .strong()
                                .color(Color32::WHITE),
                        );
                    });
                ui.label(format!(
                    "{}: {}",
                    locale.text("Mode", "モード"),
                    state.launch_mode.label(locale)
                ));
                ui.label(format!(
                    "{}: {}",
                    locale.text("Lifecycle", "ライフサイクル"),
                    state.runtime_lifecycle_state.label(locale)
                ));
            });

            if let Some(dev_id) = &state.local_device_id {
                ui.label(format!("Device ID: {dev_id}"));
            }
            ui.label(format!(
                "control_persisted={} | cloud_authorized={} | real_device_io={} | cap_rev={}",
                state.control_persisted,
                state.cloud_authorized,
                state.real_device_io_enabled,
                state.capability_revision
            ));
            if let Some(grant_exp) = &state.grant_expires_at_ms {
                ui.label(format!("Grant Expires: {grant_exp}"));
            }
            if !state.target_windows.is_empty() {
                ui.label(format!(
                    "{}: {}",
                    locale.text("Target Windows", "対象ウィンドウ"),
                    state.target_windows.join(", ")
                ));
            }
            if !state.advertised_capabilities.is_empty() {
                ui.label(format!(
                    "{}: {}",
                    locale.text("Capabilities", "有効な機能"),
                    state.advertised_capabilities.join(", ")
                ));
            }
            ui.add_space(6.0);

            // Control buttons: Pause, Resume, Connect, Disconnect, Stop, Unpair, Revoke
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !local_blocked,
                        egui::Button::new(locale.text("Refresh Snapshot", "状態更新")),
                    )
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::RefreshSnapshot);
                }
                if ui
                    .add_enabled(
                        !local_blocked,
                        egui::Button::new(locale.text("Connect Gateway", "ゲートウェイ接続")),
                    )
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::ConnectGateway);
                }
                let pause_allowed = !local_blocked
                    && !matches!(
                        state.local_status,
                        LocalDeviceStatusBadge::Paused
                            | LocalDeviceStatusBadge::Stopped
                            | LocalDeviceStatusBadge::Revoked
                    );
                if ui
                    .add_enabled(
                        pause_allowed,
                        egui::Button::new(locale.text("Pause", "一時停止")),
                    )
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::PauseLocal);
                }
                let resume_allowed = !local_blocked
                    && state.local_status == LocalDeviceStatusBadge::Paused
                    && state.control_persisted
                    && state.unresolved_unknown_count() == 0;
                if ui
                    .add_enabled(
                        resume_allowed,
                        egui::Button::new(locale.text("Resume", "再開")),
                    )
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::ResumeLocal);
                }
                if ui
                    .add_enabled(
                        !local_blocked,
                        egui::Button::new(locale.text("Disconnect", "切断")),
                    )
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::DisconnectGateway);
                }
                // Emergency Stop is NEVER disabled by account mismatch or pause state
                if ui
                    .button(
                        RichText::new(locale.text("Emergency Stop", "緊急停止"))
                            .strong()
                            .color(Color32::from_rgb(235, 90, 90)),
                    )
                    .clicked()
                {
                    telemetry
                        .actions
                        .push(DevicePanelAction::EmergencyStopLocal {
                            reason: "device_panel_emergency_stop".to_string(),
                        });
                }
                if ui
                    .add_enabled(
                        !local_blocked,
                        egui::Button::new(locale.text("Unpair", "ペアリング解除")),
                    )
                    .clicked()
                {
                    state.pending_destructive_confirm = Some(DestructiveConfirmKind::Unpair);
                }
                if ui
                    .add_enabled(
                        !local_blocked,
                        egui::Button::new(locale.text("Revoke Device", "デバイス失効")),
                    )
                    .clicked()
                {
                    state.pending_destructive_confirm = Some(DestructiveConfirmKind::Revoke);
                }
            });
        });

    ui.add_space(8.0);

    // Connection settings (WSS endpoint + ca_pin_sha256)
    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                RichText::new(locale.text("Gateway Connection (WSS)", "ゲートウェイ接続 (WSS)"))
                    .strong(),
            );
            ui.horizontal(|ui| {
                ui.label(locale.text("Server WSS Endpoint:", "サーバーWSSエンドポイント:"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.connection_draft.server_wss_endpoint)
                        .hint_text("wss://example.com/v1/device-gateway/ws")
                        .desired_width(340.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label(locale.text("CA Pin SHA-256 (optional):", "CAピン SHA-256 (任意):"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.connection_draft.ca_pin_sha256)
                        .hint_text("64-hex SHA-256")
                        .desired_width(340.0),
                );
            });
            ui.checkbox(
                &mut state.connection_draft.auto_reconnect,
                locale.text("Auto-reconnect gateway", "自動再接続を有効化"),
            );
            if let Some(err) = &state.connection_draft.validation_error {
                ui.label(RichText::new(err).color(Color32::from_rgb(220, 72, 72)));
            }
            if ui
                .add_enabled(
                    !local_blocked,
                    egui::Button::new(locale.text("Save Connection", "接続設定を保存")),
                )
                .clicked()
            {
                match state.connection_draft.validate() {
                    Ok((ep, pin)) => {
                        state.connection_draft.validation_error = None;
                        telemetry
                            .actions
                            .push(DevicePanelAction::ConfigureConnection {
                                server_wss_endpoint: ep,
                                ca_pin_sha256: pin,
                                auto_reconnect: state.connection_draft.auto_reconnect,
                            });
                    }
                    Err(err) => {
                        state.connection_draft.validation_error = Some(err);
                    }
                }
            }
        });

    ui.add_space(8.0);

    // Local Pairing Wizard (StartPairing / CompletePairing)
    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                RichText::new(locale.text("Device Pairing Wizard", "デバイスペアリング")).strong(),
            );
            if let Some(code) = &state.pairing_draft.active_challenge_code {
                ui.label(
                    RichText::new(format!(
                        "{}: {code}",
                        locale.text("Pairing Code", "ペアリングコード")
                    ))
                    .strong()
                    .color(to_color32(pal.info)),
                );
            }
            ui.horizontal(|ui| {
                ui.label(locale.text("Pairing ID:", "ペアリングID:"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.pairing_draft.pairing_id)
                        .desired_width(180.0),
                );
                ui.label(locale.text("Confirmation Code:", "確認コード:"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.pairing_draft.confirmation_code)
                        .password(true)
                        .desired_width(140.0),
                );
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !local_blocked,
                        egui::Button::new(locale.text("Start Pairing", "ペアリング開始")),
                    )
                    .clicked()
                {
                    match state.connection_draft.validate() {
                        Ok((ep, _pin)) => {
                            state.connection_draft.validation_error = None;
                            let account_scope = state
                                .account_binding
                                .ui_account_id
                                .clone()
                                .unwrap_or_default();
                            telemetry.actions.push(DevicePanelAction::StartPairing {
                                gateway_url: ep,
                                account_scope,
                            });
                        }
                        Err(err) => {
                            state.connection_draft.validation_error = Some(err.clone());
                            state.inline_error_message = Some(err);
                        }
                    }
                }
                if ui
                    .add_enabled(
                        !local_blocked && !state.pairing_draft.pairing_id.trim().is_empty(),
                        egui::Button::new(locale.text("Complete Pairing", "ペアリング完了")),
                    )
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::CompletePairing {
                        pairing_id: state.pairing_draft.pairing_id.trim().to_string(),
                        confirmation_code: state.pairing_draft.confirmation_code.trim().to_string(),
                    });
                }
            });
        });
}

fn render_local_permissions_tab(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    theme: &ThemeSnapshot,
    local_blocked: bool,
    telemetry: &mut DevicePanelTelemetry,
) {
    let pal = &theme.palette;
    let locale = state.locale;

    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                RichText::new(
                    locale.text("Local Policy & Allowlists", "ローカルポリシー・許可リスト"),
                )
                .strong(),
            );
            ui.label(locale.text(
                "Allowed Workspaces (comma or newline separated):",
                "許可ワークスペース（カンマまたは改行区切り）:",
            ));
            ui.add(
                egui::TextEdit::multiline(&mut state.policy_draft.workspaces_csv)
                    .desired_rows(2)
                    .desired_width(480.0),
            );
            ui.label(locale.text(
                "Allowed Desktop Apps (desktop_apps):",
                "許可デスクトップアプリ (desktop_apps):",
            ));
            ui.add(
                egui::TextEdit::singleline(&mut state.policy_draft.desktop_apps_csv)
                    .desired_width(480.0),
            );
            ui.label(locale.text(
                "Allowed Browser Origins (browser_origins):",
                "許可ブラウザオリジン (browser_origins):",
            ));
            ui.add(
                egui::TextEdit::singleline(&mut state.policy_draft.browser_origins_csv)
                    .desired_width(480.0),
            );
            ui.checkbox(
                &mut state.policy_draft.allow_file_read,
                locale.text(
                    "Allow workspace file read",
                    "ワークスペースのファイル読取を許可",
                ),
            );
            ui.checkbox(
                &mut state.policy_draft.allow_file_write,
                locale.text(
                    "Allow workspace file write",
                    "ワークスペースのファイル書込を許可",
                ),
            );
            ui.checkbox(
                &mut state.policy_draft.allow_browser_relay,
                locale.text("Allow browser relay", "ブラウザリレーを許可"),
            );
            ui.checkbox(
                &mut state.policy_draft.require_confirmation_for_destructive,
                locale.text(
                    "Require confirmation for destructive operations",
                    "破壊的操作の前に確認を必須化",
                ),
            );
            ui.checkbox(
                &mut state.policy_draft.allow_screen_capture_opt_in,
                locale.text(
                    "Opt-in: Allow ROI Screen Capture (default off)",
                    "オプトイン: ROI画面キャプチャを許可（デフォルト無効）",
                ),
            );
            ui.checkbox(
                &mut state.policy_draft.allow_desktop_input_opt_in,
                locale.text(
                    "Opt-in: Allow Desktop Input (default off)",
                    "オプトイン: デスクトップ入力を許可（デフォルト無効）",
                ),
            );
            let save_policy_allowed = !local_blocked
                && !matches!(
                    state.local_status,
                    LocalDeviceStatusBadge::Stopped | LocalDeviceStatusBadge::Revoked
                );
            if ui
                .add_enabled(
                    save_policy_allowed,
                    egui::Button::new(locale.text("Save Local Policy", "ローカルポリシーを保存")),
                )
                .clicked()
            {
                telemetry
                    .actions
                    .push(DevicePanelAction::ConfigureLocalPolicy {
                        workspaces: state.policy_draft.parsed_workspaces(),
                        desktop_apps: state.policy_draft.parsed_desktop_apps(),
                        browser_origins: state.policy_draft.parsed_browser_origins(),
                        allow_screen_capture_opt_in: state.policy_draft.allow_screen_capture_opt_in,
                        allow_desktop_input_opt_in: state.policy_draft.allow_desktop_input_opt_in,
                    });
            }
        });
}

fn render_native_exec_tab(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    theme: &ThemeSnapshot,
    local_blocked: bool,
    telemetry: &mut DevicePanelTelemetry,
) {
    let pal = &theme.palette;
    let locale = state.locale;

    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                RichText::new(locale.text(
                    "Native Exec & Sharded Cache Settings",
                    "Native Exec・キャッシュ設定",
                ))
                .strong(),
            );
            ui.checkbox(
                &mut state.native_exec_draft.enabled,
                locale.text(
                    "Enable Native Exec workspace fence",
                    "Native Exec ワークスペース制限を有効化",
                ),
            );
            ui.horizontal(|ui| {
                ui.label(locale.text("Workspace ID:", "ワークスペースID:"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.native_exec_draft.workspace_id)
                        .desired_width(220.0),
                );
                ui.label(locale.text("Encoding:", "文字コード:"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.native_exec_draft.encoding_mode)
                        .desired_width(100.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label(locale.text("Workspace Root:", "ワークスペースルート:"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.native_exec_draft.workspace_root)
                        .desired_width(360.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label(locale.text("Allowed Operations (CSV):", "許可操作 (CSV):"));
                ui.add(
                    egui::TextEdit::singleline(&mut state.native_exec_draft.allowed_operations_csv)
                        .desired_width(360.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label(locale.text("Allowlisted Profiles (CSV):", "許可プロファイル (CSV):"));
                ui.add(
                    egui::TextEdit::singleline(
                        &mut state.native_exec_draft.allowlisted_profiles_csv,
                    )
                    .desired_width(360.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label(locale.text("Concurrency:", "並列数:"));
                ui.add(
                    egui::DragValue::new(&mut state.native_exec_draft.max_concurrent_jobs)
                        .range(1..=32),
                );
                ui.label(locale.text("Timeout (s):", "タイムアウト(秒):"));
                ui.add(
                    egui::DragValue::new(&mut state.native_exec_draft.timeout_secs).range(1..=600),
                );
                ui.label(locale.text("Max Output (bytes):", "最大出力(bytes):"));
                ui.add(
                    egui::DragValue::new(&mut state.native_exec_draft.max_output_bytes)
                        .range(1024..=16_777_216),
                );
            });
            ui.checkbox(
                &mut state.native_exec_draft.cache_enabled,
                locale.text(
                    "Enable sharded file cache",
                    "シャードファイルキャッシュを有効化",
                ),
            );
            ui.checkbox(
                &mut state.native_exec_draft.watch_filesystem,
                locale.text(
                    "Watch filesystem for cache invalidation",
                    "キャッシュ無効化のためファイル変更を監視",
                ),
            );
            ui.horizontal(|ui| {
                ui.label(locale.text("Max Cache Entries:", "最大キャッシュ件数:"));
                ui.add(
                    egui::DragValue::new(&mut state.native_exec_draft.cache_max_entries)
                        .range(64..=65536),
                );
                ui.label(locale.text("Max Cache (MB):", "最大キャッシュ(MB):"));
                ui.add(
                    egui::DragValue::new(&mut state.native_exec_draft.cache_max_bytes_mb)
                        .range(16..=4096),
                );
            });
            if ui
                .add_enabled(
                    !local_blocked,
                    egui::Button::new(
                        locale.text("Save Native Exec Config", "Native Exec設定を保存"),
                    ),
                )
                .clicked()
            {
                telemetry
                    .actions
                    .push(DevicePanelAction::ConfigureNativeExec {
                        enabled: state.native_exec_draft.enabled,
                        workspace_root: state.native_exec_draft.workspace_root.trim().to_string(),
                        cache_enabled: state.native_exec_draft.cache_enabled,
                        cache_max_entries: state.native_exec_draft.cache_max_entries,
                        cache_max_bytes_mb: state.native_exec_draft.cache_max_bytes_mb,
                        watch_filesystem: state.native_exec_draft.watch_filesystem,
                    });
            }
        });
}

fn render_journal_and_ops_tab(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    theme: &ThemeSnapshot,
    local_blocked: bool,
    telemetry: &mut DevicePanelTelemetry,
) {
    let pal = &theme.palette;
    let locale = state.locale;

    ui.label(
        RichText::new(locale.text(
            "In-Flight & UNKNOWN Operations",
            "実行中・状態不明 (UNKNOWN) 操作",
        ))
        .strong(),
    );
    if state.in_flight_ops.is_empty() {
        ui.label(
            RichText::new(locale.text(
                "No active or UNKNOWN operations.",
                "進行中またはUNKNOWN操作はありません。",
            ))
            .color(to_color32(pal.muted)),
        );
    } else {
        let ops_snapshot = state.in_flight_ops.clone();
        for op in ops_snapshot {
            Frame::new()
                .fill(to_color32(pal.elevated))
                .stroke(Stroke::new(1.0, to_color32(pal.border)))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "[{:?}] {} ({})",
                                op.state, op.operation, op.op_id
                            ))
                            .strong(),
                        );
                        ui.label(format!("target: {}", op.target));
                        if op.state == OperationExecutionState::Unknown {
                            if ui
                                .add_enabled(
                                    !local_blocked,
                                    egui::Button::new(
                                        locale.text("Confirm Applied", "適用済みとして確認"),
                                    ),
                                )
                                .clicked()
                            {
                                telemetry.actions.push(DevicePanelAction::ReconcileUnknown {
                                    op_id: op.op_id.clone(),
                                    confirmed_applied: true,
                                });
                            }
                            if ui
                                .add_enabled(
                                    !local_blocked,
                                    egui::Button::new(
                                        locale.text("Confirm Not Applied", "未適用として確認"),
                                    ),
                                )
                                .clicked()
                            {
                                telemetry.actions.push(DevicePanelAction::ReconcileUnknown {
                                    op_id: op.op_id.clone(),
                                    confirmed_applied: false,
                                });
                            }
                        }
                    });
                });
            ui.add_space(4.0);
        }
    }

    ui.separator();
    ui.label(RichText::new(locale.text("Audit Log", "監査ログ")).strong());
    if state.audit_log.is_empty() {
        ui.label(
            RichText::new(locale.text("No audit log entries yet.", "監査ログはまだありません。"))
                .color(to_color32(pal.muted)),
        );
    } else {
        for entry in state.audit_log.iter().take(50) {
            ui.label(format!(
                "[{}] {} | {} | {} — {}",
                entry.timestamp_epoch_ms, entry.operation, entry.actor, entry.outcome, entry.detail
            ));
        }
    }
}

fn render_lifecycle_tab(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    theme: &ThemeSnapshot,
    mismatch_blocked: bool,
    telemetry: &mut DevicePanelTelemetry,
) {
    let pal = &theme.palette;
    let locale = state.locale;

    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                RichText::new(locale.text(
                    "Local Device Agent Lifecycle (Default Off)",
                    "ローカルデバイスエージェント起動モード（デフォルト無効）",
                ))
                .strong(),
            );
            for candidate in [
                DesktopAgentLaunchMode::UiOnly,
                DesktopAgentLaunchMode::Unified,
                DesktopAgentLaunchMode::Headless,
            ] {
                ui.radio_value(
                    &mut state.lifecycle_draft.mode,
                    candidate,
                    candidate.label(locale),
                );
            }
            ui.checkbox(
                &mut state.lifecycle_draft.tray_enabled,
                locale.text(
                    "Enable Windows system tray icon",
                    "Windows システムトレイアイコンを有効化",
                ),
            );
            ui.checkbox(
                &mut state.lifecycle_draft.keep_in_tray_on_close,
                locale.text(
                    "Opt-in: Keep local agent in tray/background after GUI close",
                    "オプトイン: GUIを閉じた後もトレイ/バックグラウンドで継続実行",
                ),
            );
            ui.checkbox(
                &mut state.lifecycle_draft.autostart_on_login,
                locale.text(
                    "Opt-in: Start local agent on per-user Windows login",
                    "オプトイン: ユーザーログイン時にローカルエージェントを自動起動",
                ),
            );
            if ui
                .add_enabled(
                    !mismatch_blocked,
                    egui::Button::new(locale.text("Apply Lifecycle Settings", "起動設定を適用")),
                )
                .clicked()
            {
                telemetry
                    .actions
                    .push(DevicePanelAction::ConfigureLifecycle {
                        mode: state.lifecycle_draft.mode,
                        keep_in_tray_on_close: state.lifecycle_draft.keep_in_tray_on_close,
                        autostart_on_login: state.lifecycle_draft.autostart_on_login,
                    });
            }
        });
}

fn render_remote_windows_pcs_section(
    ui: &mut egui::Ui,
    state: &mut DevicePanelState,
    remote_state: &RemoteDevicesState,
    theme: &ThemeSnapshot,
    telemetry: &mut DevicePanelTelemetry,
) {
    telemetry.remote_panel_rendered = true;
    let pal = &theme.palette;
    let locale = state.locale;
    let vm = RemoteDevicesViewModel::from_core(remote_state);

    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, to_color32(pal.border)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(locale.text(
                        "Remote Cloud Windows PCs (/v1/devices/*)",
                        "リモート Windows PC 管理 (/v1/devices/*)",
                    ))
                    .strong()
                    .size(14.0),
                );
                if ui
                    .button(locale.text("Refresh Devices", "デバイス一覧を更新"))
                    .clicked()
                {
                    telemetry.actions.push(DevicePanelAction::RemoteRefreshDevices);
                }
                ui.label(format!(
                    "{}: {} | {}: {} | {}: {}",
                    locale.text("Online", "オンライン"),
                    vm.online_count,
                    locale.text("Paused", "一時停止"),
                    vm.paused_count,
                    locale.text("Stopped/Revoked", "停止/失効"),
                    vm.stopped_or_revoked_count
                ));
            });

            if let Some(caps) = &vm.capabilities {
                ui.label(
                    RichText::new(format!(
                        "Gateway posture: state={} mode={} enabled={} managementAvailable={}",
                        caps.state, caps.mode, caps.enabled, caps.management_available
                    ))
                    .size(11.5)
                    .color(to_color32(pal.muted)),
                );
            }
            if let Some(err) = &vm.error {
                ui.label(RichText::new(err).color(Color32::from_rgb(220, 72, 72)));
            }

            ui.add_space(6.0);
            if vm.devices.is_empty() {
                ui.label(
                    RichText::new(locale.text(
                        "No registered Windows PCs found. Use server-side pairing below or refresh.",
                        "登録済みの Windows PC がありません。下のサーバー経由ペアリングか更新を実行してください。",
                    ))
                    .color(to_color32(pal.muted)),
                );
            } else {
                for dev in &vm.devices {
                    let selected = vm.selected_device_id.as_deref() == Some(dev.device_id.as_str());
                    Frame::new()
                        .fill(to_color32(pal.elevated))
                        .stroke(Stroke::new(
                            if selected { 1.5 } else { 1.0 },
                            to_color32(if selected { pal.info } else { pal.border }),
                        ))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .selectable_label(
                                        selected,
                                        format!("🖥 {} ({})", dev.display_name, dev.device_id),
                                    )
                                    .clicked()
                                {
                                    telemetry.actions.push(DevicePanelAction::RemoteSelectDevice {
                                        device_id: dev.device_id.clone(),
                                    });
                                }
                                ui.label(format!("[{}]", dev.status().as_label()));
                                ui.label(format!("origin: {}", dev.origin));
                                if ui.small_button(locale.text("Pause", "一時停止")).clicked() {
                                    telemetry.actions.push(DevicePanelAction::RemoteControlDevice {
                                        device_id: dev.device_id.clone(),
                                        control: RemoteDeviceControlAction::Pause,
                                    });
                                }
                                if ui.small_button(locale.text("Resume", "再開")).clicked() {
                                    telemetry.actions.push(DevicePanelAction::RemoteControlDevice {
                                        device_id: dev.device_id.clone(),
                                        control: RemoteDeviceControlAction::Resume,
                                    });
                                }
                                if ui.small_button(locale.text("Stop", "緊急停止")).clicked() {
                                    telemetry.actions.push(DevicePanelAction::RemoteControlDevice {
                                        device_id: dev.device_id.clone(),
                                        control: RemoteDeviceControlAction::EmergencyStop,
                                    });
                                }
                                if state.pending_remote_revoke_device_id.as_deref()
                                    == Some(dev.device_id.as_str())
                                {
                                    if ui
                                        .small_button(
                                            RichText::new(
                                                locale.text("Confirm Revoke", "失効を確定"),
                                            )
                                            .strong()
                                            .color(Color32::from_rgb(235, 90, 90)),
                                        )
                                        .clicked()
                                    {
                                        state.pending_remote_revoke_device_id = None;
                                        telemetry.actions.push(
                                            DevicePanelAction::RemoteControlDevice {
                                                device_id: dev.device_id.clone(),
                                                control: RemoteDeviceControlAction::Revoke,
                                            },
                                        );
                                    }
                                    if ui.small_button(locale.text("Cancel", "キャンセル")).clicked()
                                    {
                                        state.pending_remote_revoke_device_id = None;
                                    }
                                } else if ui.small_button(locale.text("Revoke", "失効")).clicked() {
                                    state.pending_remote_revoke_device_id =
                                        Some(dev.device_id.clone());
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            }

            // Server-side pairing initiation & approval
            ui.separator();
            ui.label(
                RichText::new(locale.text(
                    "Server-Side Pairing (/v1/devices/pair/start & approve)",
                    "サーバー経由ペアリング (/v1/devices/pair/start & approve)",
                ))
                .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.remote_drafts.pair_display_name)
                        .hint_text(locale.text("PC display name", "PC表示名"))
                        .desired_width(160.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.remote_drafts.pair_origin)
                        .hint_text("https://server.example.com")
                        .desired_width(220.0),
                );
                if ui
                    .button(locale.text("Start Server Pairing", "ペアリング開始"))
                    .clicked()
                    && !state.remote_drafts.pair_display_name.trim().is_empty()
                    && !state.remote_drafts.pair_origin.trim().is_empty()
                {
                    telemetry.actions.push(DevicePanelAction::RemoteStartPairing {
                        display_name: state.remote_drafts.pair_display_name.trim().to_string(),
                        origin: state.remote_drafts.pair_origin.trim().to_string(),
                    });
                }
            });
            if let Some(active) = &vm.active_pairing {
                ui.label(format!(
                    "Active pairing: id={} device={} state={} expires={}",
                    active.pairing_id, active.device_id, active.state, active.expires_at
                ));
            }
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.remote_drafts.approve_pairing_id)
                        .hint_text("pairing_id")
                        .desired_width(160.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.remote_drafts.approve_verification_code)
                        .hint_text(locale.text("Verification code", "検証コード"))
                        .password(true)
                        .desired_width(140.0),
                );
                if ui
                    .button(locale.text("Approve Pairing", "ペアリング承認"))
                    .clicked()
                    && !state.remote_drafts.approve_pairing_id.trim().is_empty()
                    && !state.remote_drafts.approve_verification_code.trim().is_empty()
                {
                    telemetry.actions.push(DevicePanelAction::RemoteApprovePairing {
                        pairing_id: state.remote_drafts.approve_pairing_id.trim().to_string(),
                        verification_code: state
                            .remote_drafts
                            .approve_verification_code
                            .trim()
                            .to_string(),
                    });
                }
            });

            // Server-approved remote task submission (Sentinel / Approval mandatory)
            if let Some(selected_id) = vm.selected_device_id.clone() {
                ui.separator();
                ui.label(
                    RichText::new(locale.text(
                        "Submit Server-Approved Remote Task (Device Gateway + Sentinel/Approval)",
                        "サーバー承認済みリモートタスク送信（Device Gateway + Sentinel/Approval）",
                    ))
                    .strong(),
                );
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("remote_task_capability_combo")
                        .selected_text(&state.remote_drafts.task_capability_kind)
                        .show_ui(ui, |ui| {
                            for cap in ALLOWED_REMOTE_DEVICE_CAPABILITIES {
                                ui.selectable_value(
                                    &mut state.remote_drafts.task_capability_kind,
                                    (*cap).to_string(),
                                    *cap,
                                );
                            }
                        });
                    ui.add(
                        egui::TextEdit::singleline(&mut state.remote_drafts.task_goal)
                            .hint_text(locale.text("Describe task goal...", "タスク内容を入力..."))
                            .desired_width(280.0),
                    );
                    if ui
                        .button(locale.text("Submit Remote Task", "リモートタスク送信"))
                        .clicked()
                        && !state.remote_drafts.task_goal.trim().is_empty()
                    {
                        telemetry.actions.push(DevicePanelAction::RemoteSubmitTask {
                            request: RemoteDeviceActionRequest {
                                device_id: selected_id.clone(),
                                capability_kind: state.remote_drafts.task_capability_kind.clone(),
                                goal: state.remote_drafts.task_goal.trim().to_string(),
                                profile: None,
                                model: None,
                                // Mandatory fail-closed server-side Sentinel/Approval
                                require_server_approval: true,
                                logical_op_id: format!("remote-task-{selected_id}"),
                            },
                        });
                    }
                });

                if !vm.selected_consents.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(locale.text("Consents", "同意設定")).strong());
                    for consent in &vm.selected_consents {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "{} (granted={}, v{})",
                                consent.capability_kind, consent.granted, consent.consent_version
                            ));
                            let btn_lbl = if consent.granted {
                                locale.text("Revoke Consent", "同意解除")
                            } else {
                                locale.text("Grant Consent", "同意付与")
                            };
                            if ui.small_button(btn_lbl).clicked() {
                                telemetry.actions.push(DevicePanelAction::RemoteUpdateConsent {
                                    device_id: selected_id.clone(),
                                    capability_kind: consent.capability_kind.clone(),
                                    granted: !consent.granted,
                                    target_scope_json: if consent.target_scope_json.is_empty() {
                                        "{}".to_string()
                                    } else {
                                        consent.target_scope_json.clone()
                                    },
                                });
                            }
                        });
                    }
                }
            }
        });
}

/// Renders the shared Workspace Hub Development Cycle Evidence (test / review / performance /
/// ntlint / SCIP), Device Selection, and approved Local Windows vs Cloud/Remote Execution section
/// directly from [`client_view_model::WorkspaceHubViewModel`].
pub fn render_workspace_hub_dev_and_device_section(
    ui: &mut egui::Ui,
    vm: &client_view_model::WorkspaceHubViewModel,
    invariants: &ProtectedShellInvariants,
) -> Vec<client_view_model::WorkspaceHubAction> {
    let mut actions = Vec::new();
    let ja = vm.locale.is_ja();
    let pal = invariants.palette;

    ui.heading(if ja {
        "ワークスペースハブ: 開発サイクル・端末実行"
    } else {
        "Workspace Hub: Development Cycle & Approved Execution"
    });
    Frame::new()
        .fill(to_color32(pal.shell_bg))
        .stroke(Stroke::new(1.0, to_color32(pal.focus_ring)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.label(
                RichText::new(&vm.platform_constraint_banner)
                    .strong()
                    .color(to_color32(pal.shell_text)),
            );
            let dev_exec = &vm.development_execution.device_execution;
            ui.label(format!(
                "{}: {} ({})",
                if ja {
                    "実行ターゲット"
                } else {
                    "Execution Target"
                },
                dev_exec.execution_target.label(vm.locale),
                dev_exec.approval_status,
            ));
        });

    ui.add_space(6.0);
    ui.strong(if ja {
        "開発サイクル証跡（test / review / perf / ntlint / SCIP）"
    } else {
        "Development Cycle Evidence (test / review / perf / ntlint / SCIP)"
    });
    for cycle in &vm.development_execution.dev_cycles {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} [{}] | test: {} | review: {} | perf: {} | ntlint: {} | scip: {}",
                cycle.cycle_id,
                cycle.status,
                cycle.test_summary,
                cycle.review_summary,
                cycle.performance_summary,
                cycle.ntlint_summary,
                cycle.scip_summary,
            ));
            if ui
                .button(if ja {
                    "サイクル実行"
                } else {
                    "Run Dev Cycle"
                })
                .clicked()
            {
                actions.push(client_view_model::WorkspaceHubAction::RunDevCycle {
                    project_id: cycle.project_id.clone(),
                });
            }
        });
    }

    ui.add_space(6.0);
    ui.strong(if ja {
        "端末選択・承認済み実行"
    } else {
        "Device Selection & Approved Execution"
    });
    let dev_exec = &vm.development_execution.device_execution;
    for dev in &dev_exec.remote_devices.devices {
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(
                    dev.selected,
                    format!("{} [{}]", dev.display_name, dev.status_label),
                )
                .clicked()
            {
                actions.push(client_view_model::WorkspaceHubAction::SelectDevice {
                    device_id: dev.device_id.clone(),
                });
            }
        });
    }

    if ui
        .button(if ja {
            "承認済みタスクを実行"
        } else {
            "Execute Approved Task"
        })
        .clicked()
    {
        actions.push(client_view_model::WorkspaceHubAction::ExecuteApprovedTask {
            target: dev_exec.execution_target,
            device_id: dev_exec.selected_device_id.clone(),
            task_summary: "Approved workspace execution".to_string(),
        });
    }

    actions
}
