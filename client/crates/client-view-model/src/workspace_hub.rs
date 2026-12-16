//! Unified cross-platform Workspace Hub ViewModel shared across Desktop (Windows `egui`),
//! Web (Rust/WASM DOM), Android, and iOS.
//!
//! Models all required user-facing backend journeys in one typed, pure-Rust projection:
//! 1. **Autonomy & Monitoring**: Persistent Goals, Watches, Change Diffs, Notifications & Digests,
//!    and Pause / Resume / Cancel controls.
//! 2. **Memory, Feedback & Privacy**: Feedback corrections, Managed Memory approvals, and
//!    Privacy Erasure & DSAR workflows (without exposing internal/admin-only endpoints).
//! 3. **Integrations & Connectors**: Telegram linking and Connector OAuth + Quota states.
//! 4. **Development Cycle, Devices & Handoff**: Development Cycle evidence
//!    (test / review / performance / ntlint / SCIP), Device Selection, approved Local vs Cloud/Remote
//!    execution with explicit platform constraint labeling, and Handoff / Artifact preview.
//!
//! Enforces:
//! - Full Japanese (`ja`) and English (`en`) localization.
//! - Explicit platform capability constraints (Windows local execution vs server-mediated remote
//!   device management on Web, Android, and iOS).
//! - Zero fake success: mutations enter `PendingServerConfirmation` until an authoritative server
//!   response is applied; unknown/failed outcomes fail closed.
//! - Zero internal/admin route exposure: every action resolves strictly to a public `/v1/...` route.

use crate::autonomy::PersistentGoalControlVm;
use crate::markdown::escape_html;
use crate::privacy::{PrivacyControlViewModel, PrivacyViewModelState};
use crate::remote_devices::{
    RemoteDevicesProjectionInput, RemoteDevicesViewModel, project_remote_devices,
};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};

/// Target client platform consuming [`WorkspaceHubViewModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePlatform {
    DesktopWindows,
    DesktopNonWindows,
    #[default]
    Web,
    Android,
    Ios,
}

impl WorkspacePlatform {
    #[must_use]
    pub const fn all() -> [Self; 5] {
        [
            Self::DesktopWindows,
            Self::DesktopNonWindows,
            Self::Web,
            Self::Android,
            Self::Ios,
        ]
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DesktopWindows => "desktop_windows",
            Self::DesktopNonWindows => "desktop_non_windows",
            Self::Web => "web",
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }

    /// Only Windows Desktop supports direct local device execution; non-Windows Desktop,
    /// Web, Android, and iOS manage devices strictly via Server-Mediated Remote Device
    /// Management (`/v1/devices/*`) or approved Cloud Sandbox.
    #[must_use]
    pub const fn supports_local_device_execution(self) -> bool {
        matches!(self, Self::DesktopWindows)
    }

    #[must_use]
    pub const fn display_name(self, locale: WorkspaceLocale) -> &'static str {
        match (self, locale) {
            (Self::DesktopWindows, WorkspaceLocale::En) => "Desktop (Windows)",
            (Self::DesktopWindows, WorkspaceLocale::Ja) => "デスクトップ (Windows)",
            (Self::DesktopNonWindows, WorkspaceLocale::En) => "Desktop (Non-Windows)",
            (Self::DesktopNonWindows, WorkspaceLocale::Ja) => "デスクトップ (非Windows)",
            (Self::Web, WorkspaceLocale::En) => "Web",
            (Self::Web, WorkspaceLocale::Ja) => "Web",
            (Self::Android, WorkspaceLocale::En) => "Android",
            (Self::Android, WorkspaceLocale::Ja) => "Android",
            (Self::Ios, WorkspaceLocale::En) => "iOS",
            (Self::Ios, WorkspaceLocale::Ja) => "iOS",
        }
    }

    /// Explicit, user-visible platform execution constraint notice.
    #[must_use]
    pub const fn device_execution_constraint_notice(self, locale: WorkspaceLocale) -> &'static str {
        match (self, locale) {
            (Self::DesktopWindows, WorkspaceLocale::En) => {
                "Windows Desktop: local device execution and approved cloud/remote device dispatch are available (server approval required)."
            }
            (Self::DesktopWindows, WorkspaceLocale::Ja) => {
                "Windows デスクトップ: ローカル端末実行および承認済みクラウド/リモート端末実行を利用できます（サーバー承認必須）。"
            }
            (Self::DesktopNonWindows, WorkspaceLocale::En) => {
                "Desktop (Non-Windows): local Windows device execution is unavailable; use server-mediated remote device management (/v1/devices/*) or approved cloud sandbox."
            }
            (Self::DesktopNonWindows, WorkspaceLocale::Ja) => {
                "デスクトップ (非Windows): ローカル Windows 端末実行は利用できません。サーバー仲介リモート端末管理（/v1/devices/*）または承認済みクラウドサンドボックスを利用してください。"
            }
            (Self::Web, WorkspaceLocale::En) => {
                "Web: local device execution is unavailable; device actions run via server-mediated remote device management (/v1/devices/*) or approved cloud execution."
            }
            (Self::Web, WorkspaceLocale::Ja) => {
                "Web: ローカル端末実行は利用できません。端末操作はサーバー仲介リモート端末管理（/v1/devices/*）または承認済みクラウド実行で行います。"
            }
            (Self::Android, WorkspaceLocale::En) => {
                "Android: local PC execution is unavailable; manage paired Windows devices via server-mediated remote device management (/v1/devices/*) or approved cloud execution."
            }
            (Self::Android, WorkspaceLocale::Ja) => {
                "Android: ローカル PC 実行は利用できません。ペアリング済み Windows 端末はサーバー仲介リモート端末管理（/v1/devices/*）または承認済みクラウド実行で管理します。"
            }
            (Self::Ios, WorkspaceLocale::En) => {
                "iOS: local PC execution is unavailable; manage paired Windows devices via server-mediated remote device management (/v1/devices/*) or approved cloud execution."
            }
            (Self::Ios, WorkspaceLocale::Ja) => {
                "iOS: ローカル PC 実行は利用できません。ペアリング済み Windows 端末はサーバー仲介リモート端末管理（/v1/devices/*）または承認済みクラウド実行で管理します。"
            }
        }
    }
}

/// Supported UI locales for Workspace Hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceLocale {
    #[default]
    Ja,
    En,
}

impl WorkspaceLocale {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ja => "ja",
            Self::En => "en",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if raw.trim().to_ascii_lowercase().starts_with("en") {
            Self::En
        } else {
            Self::Ja
        }
    }

    #[must_use]
    pub const fn is_ja(self) -> bool {
        matches!(self, Self::Ja)
    }
}

/// Top-level Workspace Hub sections shared identically across all 4 platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceHubSection {
    #[default]
    Autonomy,
    MemoryPrivacy,
    Integrations,
    DevelopmentExecution,
}

impl WorkspaceHubSection {
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::Autonomy,
            Self::MemoryPrivacy,
            Self::Integrations,
            Self::DevelopmentExecution,
        ]
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Autonomy => "autonomy",
            Self::MemoryPrivacy => "memory_privacy",
            Self::Integrations => "integrations",
            Self::DevelopmentExecution => "development_execution",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "autonomy" | "goals" | "watches" => Some(Self::Autonomy),
            "memory_privacy" | "memory" | "privacy" | "feedback" => Some(Self::MemoryPrivacy),
            "integrations" | "connectors" | "telegram" => Some(Self::Integrations),
            "development_execution" | "development" | "devices" | "handoff" => {
                Some(Self::DevelopmentExecution)
            }
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self, locale: WorkspaceLocale) -> &'static str {
        match (self, locale) {
            (Self::Autonomy, WorkspaceLocale::En) => "Goals, Watches & Digest",
            (Self::Autonomy, WorkspaceLocale::Ja) => "ゴール・監視・ダイジェスト",
            (Self::MemoryPrivacy, WorkspaceLocale::En) => "Feedback, Memory & Privacy",
            (Self::MemoryPrivacy, WorkspaceLocale::Ja) => "フィードバック・メモリ・プライバシー",
            (Self::Integrations, WorkspaceLocale::En) => "Telegram & Connectors",
            (Self::Integrations, WorkspaceLocale::Ja) => "Telegram・コネクタ",
            (Self::DevelopmentExecution, WorkspaceLocale::En) => "Dev Cycle, Devices & Handoff",
            (Self::DevelopmentExecution, WorkspaceLocale::Ja) => "開発サイクル・端末・ハンドオフ",
        }
    }

    #[must_use]
    pub const fn aria_label(self, locale: WorkspaceLocale) -> &'static str {
        match (self, locale) {
            (Self::Autonomy, WorkspaceLocale::En) => {
                "Workspace Hub Autonomy: Goals, Watches, Change Diffs, and Notification Digest"
            }
            (Self::Autonomy, WorkspaceLocale::Ja) => {
                "ワークスペースハブ自律実行: ゴール・監視・変更差分・通知ダイジェスト"
            }
            (Self::MemoryPrivacy, WorkspaceLocale::En) => {
                "Workspace Hub Governance: Feedback Corrections, Managed Memory Approvals, and Privacy DSAR"
            }
            (Self::MemoryPrivacy, WorkspaceLocale::Ja) => {
                "ワークスペースハブ管理: フィードバック修正・メモリ承認・プライバシー消去とDSAR"
            }
            (Self::Integrations, WorkspaceLocale::En) => {
                "Workspace Hub Integrations: Telegram Linking and Connector OAuth Quota"
            }
            (Self::Integrations, WorkspaceLocale::Ja) => {
                "ワークスペースハブ連携: Telegram連携とコネクタOAuth・クォータ状態"
            }
            (Self::DevelopmentExecution, WorkspaceLocale::En) => {
                "Workspace Hub Engineering: Development Cycle Evidence, Device Execution, and Artifact Handoff"
            }
            (Self::DevelopmentExecution, WorkspaceLocale::Ja) => {
                "ワークスペースハブ開発: 開発サイクル証跡・端末実行・アーティファクトハンドオフ"
            }
        }
    }
}

// ============================================================================
// Journey 1: Goal / Watch / Change Diff / Notification & Digest / Pause-Resume-Cancel
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceWatchVm {
    pub watch_id: String,
    pub title: String,
    pub status: String,
    pub interval_seconds: Option<u64>,
    pub last_checked_at: Option<String>,
    pub unread_diff_count: u32,
}

impl WorkspaceWatchVm {
    #[must_use]
    pub fn can_pause(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_uppercase().as_str(),
            "ACTIVE" | "RUNNING" | "WATCHING"
        )
    }

    #[must_use]
    pub fn can_resume(&self) -> bool {
        self.status.trim().eq_ignore_ascii_case("PAUSED")
    }

    #[must_use]
    pub fn can_cancel(&self) -> bool {
        !matches!(
            self.status.trim().to_ascii_uppercase().as_str(),
            "CANCELED" | "CANCELLED" | "DELETED" | "RETIRED"
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchChangeDiffVm {
    pub diff_id: String,
    pub watch_id: String,
    pub summary: String,
    pub changed_fields: Vec<String>,
    pub severity: String,
    pub detected_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationDigestVm {
    pub channel: String,
    pub unread_count: u32,
    pub digest_schedule: String,
    pub quiet_hours_active: bool,
    pub latest_digest_summary: Option<String>,
    pub pending_deliveries: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutonomyJourneyVm {
    pub goals: Vec<PersistentGoalControlVm>,
    pub watches: Vec<WorkspaceWatchVm>,
    pub change_diffs: Vec<WatchChangeDiffVm>,
    pub digest: NotificationDigestVm,
}

// ============================================================================
// Journey 2: Feedback Correction / Managed Memory Approvals / Privacy Erasure & DSAR
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedbackCorrectionVm {
    pub feedback_id: String,
    pub target_run_id: String,
    pub correction_summary: String,
    pub status: String,
    pub submitted_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryApprovalVm {
    pub consent_id: String,
    pub memory_key: String,
    pub scope: String,
    pub proposed_summary: String,
    pub status: String,
    pub requires_explicit_approval: bool,
}

impl MemoryApprovalVm {
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.status.trim().eq_ignore_ascii_case("PENDING")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryPrivacyJourneyVm {
    pub feedback_corrections: Vec<FeedbackCorrectionVm>,
    pub memory_approvals: Vec<MemoryApprovalVm>,
    pub privacy: PrivacyControlViewModel,
}

impl Default for MemoryPrivacyJourneyVm {
    fn default() -> Self {
        Self {
            feedback_corrections: Vec::new(),
            memory_approvals: Vec::new(),
            privacy: PrivacyViewModelState::new().project(),
        }
    }
}

// ============================================================================
// Journey 3: Telegram Linking & Connector OAuth / Quota State
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramLinkVm {
    pub linked: bool,
    pub bot_username: Option<String>,
    pub chat_label: Option<String>,
    pub status: String,
    pub pending_code_expires_at: Option<String>,
}

impl TelegramLinkVm {
    #[must_use]
    pub const fn can_start_link(&self) -> bool {
        !self.linked
    }

    #[must_use]
    pub const fn can_unlink(&self) -> bool {
        self.linked
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorOAuthState {
    Connected,
    Expired,
    #[default]
    NotConnected,
    Revoked,
    Error,
}

impl ConnectorOAuthState {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "connected" | "active" | "ok" | "authorized" => Self::Connected,
            "expired" | "refresh_required" => Self::Expired,
            "revoked" => Self::Revoked,
            "error" | "failed" | "degraded" => Self::Error,
            _ => Self::NotConnected,
        }
    }

    #[must_use]
    pub const fn label(self, locale: WorkspaceLocale) -> &'static str {
        match (self, locale) {
            (Self::Connected, WorkspaceLocale::En) => "Connected",
            (Self::Connected, WorkspaceLocale::Ja) => "接続済み",
            (Self::Expired, WorkspaceLocale::En) => "Token Expired",
            (Self::Expired, WorkspaceLocale::Ja) => "トークン期限切れ",
            (Self::NotConnected, WorkspaceLocale::En) => "Not Connected",
            (Self::NotConnected, WorkspaceLocale::Ja) => "未接続",
            (Self::Revoked, WorkspaceLocale::En) => "Revoked",
            (Self::Revoked, WorkspaceLocale::Ja) => "失効済み",
            (Self::Error, WorkspaceLocale::En) => "Error",
            (Self::Error, WorkspaceLocale::Ja) => "エラー",
        }
    }

    #[must_use]
    pub const fn requires_reconnect(self) -> bool {
        !matches!(self, Self::Connected)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorQuotaVm {
    pub connector_id: String,
    pub provider: String,
    pub display_name: String,
    pub oauth_state: ConnectorOAuthState,
    pub quota_used: u64,
    pub quota_limit: Option<u64>,
    pub quota_reset_at: Option<String>,
    pub degraded_reason: Option<String>,
}

impl ConnectorQuotaVm {
    #[must_use]
    pub fn is_quota_exhausted(&self) -> bool {
        matches!(self.quota_limit, Some(limit) if limit > 0 && self.quota_used >= limit)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationsJourneyVm {
    pub telegram: TelegramLinkVm,
    pub connectors: Vec<ConnectorQuotaVm>,
}

// ============================================================================
// Journey 4: Development Cycle + Device Selection + Execution + Handoff/Artifact
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevCycleEvidenceVm {
    pub project_id: String,
    pub cycle_id: String,
    pub status: String,
    pub test_summary: String,
    pub review_summary: String,
    pub performance_summary: String,
    pub ntlint_summary: String,
    pub scip_summary: String,
    pub evidence_complete: bool,
    pub blocking_issues: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTargetKind {
    LocalWindowsDevice,
    RemoteApprovedDevice,
    #[default]
    CloudSandbox,
}

impl ExecutionTargetKind {
    #[must_use]
    pub const fn label(self, locale: WorkspaceLocale) -> &'static str {
        match (self, locale) {
            (Self::LocalWindowsDevice, WorkspaceLocale::En) => "Local Windows Device (Approved)",
            (Self::LocalWindowsDevice, WorkspaceLocale::Ja) => "ローカル Windows 端末（承認済み）",
            (Self::RemoteApprovedDevice, WorkspaceLocale::En) => {
                "Remote Windows Device via Server Relay (/v1/devices/*)"
            }
            (Self::RemoteApprovedDevice, WorkspaceLocale::Ja) => {
                "サーバー仲介リモート Windows 端末（/v1/devices/*）"
            }
            (Self::CloudSandbox, WorkspaceLocale::En) => "Cloud Execution Sandbox (Approved)",
            (Self::CloudSandbox, WorkspaceLocale::Ja) => "クラウド実行サンドボックス（承認済み）",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceExecutionVm {
    pub remote_devices: RemoteDevicesViewModel,
    pub selected_device_id: Option<String>,
    pub execution_target: ExecutionTargetKind,
    pub local_execution_allowed: bool,
    pub approval_required: bool,
    pub approval_status: String,
    pub platform_constraint_notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactHandoffVm {
    pub artifact_id: String,
    pub file_name: String,
    pub mime_type: String,
    pub byte_length: u64,
    pub preview_kind: String,
    pub handoff_target: Option<String>,
    pub handoff_status: String,
    pub requires_confirmation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevelopmentExecutionJourneyVm {
    pub dev_cycles: Vec<DevCycleEvidenceVm>,
    pub device_execution: DeviceExecutionVm,
    pub handoff_artifacts: Vec<ArtifactHandoffVm>,
}

// ============================================================================
// Zero-Fake-Success Action Lifecycle & Public Route Guard
// ============================================================================

/// Explicit, zero-fake-success lifecycle state for user-initiated Workspace Hub mutations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorkspaceActionState {
    #[default]
    Idle,
    /// Mutation sent to backend; awaiting authoritative server confirmation (never optimistic success).
    PendingServerConfirmation {
        action_kind: String,
        request_path: String,
    },
    /// Authoritative server confirmation received.
    Confirmed { summary: String },
    /// Authoritative rejection or transport failure.
    Failed { detail: String },
    /// Fail-closed state when outcome could not be confirmed (retry locked until reconciled).
    OutcomeUnknown { detail: String },
}

/// Canonical public user-facing HTTP route specification emitted by [`WorkspaceHubAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRouteSpec {
    pub action_kind: String,
    pub method: String,
    pub path: String,
    pub body_json: Option<String>,
    pub requires_approval: bool,
}

/// Typed validation/policy error when dispatching a [`WorkspaceHubAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum WorkspaceActionError {
    InvalidIdentifier { field: String },
    PlatformConstraintViolation { detail: String },
    ForbiddenInternalOrAdminRoute { path: String },
    ConfirmationRequired { detail: String },
}

impl fmt::Display for WorkspaceActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field } => write!(f, "invalid identifier for '{field}'"),
            Self::PlatformConstraintViolation { detail } => {
                write!(f, "platform constraint violation: {detail}")
            }
            Self::ForbiddenInternalOrAdminRoute { path } => {
                write!(
                    f,
                    "internal or admin route is forbidden in Workspace Hub: {path}"
                )
            }
            Self::ConfirmationRequired { detail } => {
                write!(f, "explicit confirmation required: {detail}")
            }
        }
    }
}

impl std::error::Error for WorkspaceActionError {}

/// Returns `true` if a path targets an internal, admin, or debug endpoint that must NEVER
/// be exposed in the user-facing Workspace Hub.
#[must_use]
pub fn is_forbidden_internal_or_admin_route(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    lower.starts_with("/internal/")
        || lower.starts_with("/admin/")
        || lower.starts_with("/debug/")
        || lower.starts_with("/v1/admin/")
        || lower.starts_with("/v1/internal/")
        || lower.contains("/../")
}

fn validate_safe_id<'a>(raw: &'a str, field: &str) -> Result<&'a str, WorkspaceActionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WorkspaceActionError::InvalidIdentifier {
            field: field.to_string(),
        });
    }
    Ok(trimmed)
}

/// Typed user-facing actions across all 4 Workspace Hub journeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WorkspaceHubAction {
    PauseGoal {
        goal_id: String,
    },
    ResumeGoal {
        goal_id: String,
    },
    CancelGoal {
        goal_id: String,
    },
    PauseWatch {
        watch_id: String,
    },
    ResumeWatch {
        watch_id: String,
    },
    CancelWatch {
        watch_id: String,
    },
    AcknowledgeNotificationDigest {
        channel: String,
    },
    SubmitFeedbackCorrection {
        target_run_id: String,
        correction_summary: String,
    },
    ApproveMemoryConsent {
        consent_id: String,
    },
    RejectMemoryConsent {
        consent_id: String,
    },
    RequestDsarExport,
    RequestPrivacyErasure {
        confirmation_phrase: String,
    },
    StartTelegramLink,
    UnlinkTelegram,
    ReconnectConnector {
        connector_id: String,
    },
    RunDevCycle {
        project_id: String,
    },
    SelectDevice {
        device_id: String,
    },
    ExecuteApprovedTask {
        target: ExecutionTargetKind,
        device_id: Option<String>,
        task_summary: String,
    },
    HandoffArtifact {
        artifact_id: String,
        target_channel: String,
    },
}

impl WorkspaceHubAction {
    /// Resolves this action to a canonical public user-facing `/v1/...` route while enforcing
    /// platform constraints, input validation, and the internal/admin route ban.
    pub fn canonical_public_route(
        &self,
        platform: WorkspacePlatform,
    ) -> Result<WorkspaceRouteSpec, WorkspaceActionError> {
        let spec = match self {
            Self::PauseGoal { goal_id } => {
                let id = validate_safe_id(goal_id, "goal_id")?;
                WorkspaceRouteSpec {
                    action_kind: "pause_goal".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/goals/{id}/pause"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::ResumeGoal { goal_id } => {
                let id = validate_safe_id(goal_id, "goal_id")?;
                WorkspaceRouteSpec {
                    action_kind: "resume_goal".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/goals/{id}/resume"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::CancelGoal { goal_id } => {
                let id = validate_safe_id(goal_id, "goal_id")?;
                WorkspaceRouteSpec {
                    action_kind: "cancel_goal".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/goals/{id}/cancel"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::PauseWatch { watch_id } => {
                let id = validate_safe_id(watch_id, "watch_id")?;
                WorkspaceRouteSpec {
                    action_kind: "pause_watch".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/watches/{id}/pause"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::ResumeWatch { watch_id } => {
                let id = validate_safe_id(watch_id, "watch_id")?;
                WorkspaceRouteSpec {
                    action_kind: "resume_watch".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/watches/{id}/resume"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::CancelWatch { watch_id } => {
                let id = validate_safe_id(watch_id, "watch_id")?;
                WorkspaceRouteSpec {
                    action_kind: "cancel_watch".to_string(),
                    method: "DELETE".to_string(),
                    path: format!("/v1/watches/{id}"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::AcknowledgeNotificationDigest { channel } => {
                let ch = validate_safe_id(channel, "channel")?;
                WorkspaceRouteSpec {
                    action_kind: "ack_notification_digest".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/notifications/digest/flush".to_string(),
                    body_json: Some(serde_json::json!({ "channel": ch }).to_string()),
                    requires_approval: false,
                }
            }
            Self::SubmitFeedbackCorrection {
                target_run_id,
                correction_summary,
            } => {
                let run_id = validate_safe_id(target_run_id, "target_run_id")?;
                let summary = correction_summary.trim();
                if summary.is_empty() {
                    return Err(WorkspaceActionError::InvalidIdentifier {
                        field: "correction_summary".to_string(),
                    });
                }
                WorkspaceRouteSpec {
                    action_kind: "submit_feedback_correction".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/feedback-learning".to_string(),
                    body_json: Some(
                        serde_json::json!({
                            "key": format!("run_correction.{run_id}"),
                            "intent": "correction",
                            "scope": "task",
                            "scope_id": run_id,
                            "value": {
                                "correctionSummary": summary,
                            },
                            "source_task_id": run_id,
                            "reason": summary,
                        })
                        .to_string(),
                    ),
                    requires_approval: false,
                }
            }
            Self::ApproveMemoryConsent { consent_id } => {
                let id = validate_safe_id(consent_id, "consent_id")?;
                WorkspaceRouteSpec {
                    action_kind: "approve_memory_consent".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/memory/consents/{id}"),
                    body_json: None,
                    requires_approval: true,
                }
            }
            Self::RejectMemoryConsent { consent_id } => {
                let id = validate_safe_id(consent_id, "consent_id")?;
                WorkspaceRouteSpec {
                    action_kind: "reject_memory_consent".to_string(),
                    method: "DELETE".to_string(),
                    path: format!("/v1/memory/consents/{id}"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::RequestDsarExport => WorkspaceRouteSpec {
                action_kind: "request_dsar_export".to_string(),
                method: "POST".to_string(),
                path: "/v1/privacy/dsar/export".to_string(),
                body_json: None,
                requires_approval: false,
            },
            Self::RequestPrivacyErasure {
                confirmation_phrase,
            } => {
                if confirmation_phrase.trim() != crate::privacy::ERASURE_CONFIRMATION_PHRASE {
                    return Err(WorkspaceActionError::ConfirmationRequired {
                        detail: format!(
                            "erasure requires exact phrase '{}'",
                            crate::privacy::ERASURE_CONFIRMATION_PHRASE
                        ),
                    });
                }
                WorkspaceRouteSpec {
                    action_kind: "request_privacy_erasure".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/privacy/erasure/preview".to_string(),
                    body_json: Some(
                        serde_json::json!({
                            "confirmationPhrase": confirmation_phrase.trim(),
                        })
                        .to_string(),
                    ),
                    requires_approval: true,
                }
            }
            Self::StartTelegramLink => WorkspaceRouteSpec {
                action_kind: "start_telegram_link".to_string(),
                method: "POST".to_string(),
                path: "/v1/channels/telegram/pairing/challenge".to_string(),
                body_json: None,
                requires_approval: false,
            },
            Self::UnlinkTelegram => WorkspaceRouteSpec {
                action_kind: "unlink_telegram".to_string(),
                method: "POST".to_string(),
                path: "/v1/channels/telegram/pairing/revoke".to_string(),
                body_json: Some(serde_json::json!({ "chat_id": 0 }).to_string()),
                requires_approval: true,
            },
            Self::ReconnectConnector { connector_id } => {
                let id = validate_safe_id(connector_id, "connector_id")?;
                WorkspaceRouteSpec {
                    action_kind: "reconnect_connector".to_string(),
                    method: "POST".to_string(),
                    path: format!("/v1/connectors/providers/{id}/oauth/start"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::RunDevCycle { project_id } => {
                let id = validate_safe_id(project_id, "project_id")?;
                WorkspaceRouteSpec {
                    action_kind: "run_dev_cycle".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/development/cycles".to_string(),
                    body_json: Some(serde_json::json!({ "projectId": id }).to_string()),
                    requires_approval: true,
                }
            }
            Self::SelectDevice { device_id } => {
                let id = validate_safe_id(device_id, "device_id")?;
                WorkspaceRouteSpec {
                    action_kind: "select_device".to_string(),
                    method: "GET".to_string(),
                    path: format!("/v1/devices/{id}"),
                    body_json: None,
                    requires_approval: false,
                }
            }
            Self::ExecuteApprovedTask {
                target,
                device_id,
                task_summary,
            } => {
                let summary = task_summary.trim();
                if summary.is_empty() {
                    return Err(WorkspaceActionError::InvalidIdentifier {
                        field: "task_summary".to_string(),
                    });
                }
                if *target == ExecutionTargetKind::LocalWindowsDevice
                    && !platform.supports_local_device_execution()
                {
                    return Err(WorkspaceActionError::PlatformConstraintViolation {
                        detail: format!(
                            "local Windows device execution is unavailable on {}; use remote device management (/v1/devices/*) or cloud sandbox",
                            platform.as_str()
                        ),
                    });
                }
                match target {
                    ExecutionTargetKind::LocalWindowsDevice
                    | ExecutionTargetKind::RemoteApprovedDevice => {
                        let raw_id = device_id.as_deref().ok_or_else(|| {
                            WorkspaceActionError::InvalidIdentifier {
                                field: "device_id".to_string(),
                            }
                        })?;
                        let id = validate_safe_id(raw_id, "device_id")?;
                        WorkspaceRouteSpec {
                            action_kind: "execute_approved_device_task".to_string(),
                            method: "POST".to_string(),
                            path: "/v1/devices/route".to_string(),
                            body_json: Some(
                                serde_json::json!({
                                    "requiredCapability": "desktop.execute",
                                    "taskId": format!("device-exec-{id}"),
                                    "requiredOs": "windows",
                                    "routingPolicy": "local_only",
                                    "allowCloudFallback": false,
                                })
                                .to_string(),
                            ),
                            requires_approval: true,
                        }
                    }
                    ExecutionTargetKind::CloudSandbox => WorkspaceRouteSpec {
                        action_kind: "execute_approved_cloud_task".to_string(),
                        method: "POST".to_string(),
                        path: "/v1/tasks".to_string(),
                        body_json: Some(
                            serde_json::json!({
                                "executionTarget": "cloud_sandbox",
                                "taskSummary": summary,
                            })
                            .to_string(),
                        ),
                        requires_approval: true,
                    },
                }
            }
            Self::HandoffArtifact {
                artifact_id,
                target_channel,
            } => {
                let aid = validate_safe_id(artifact_id, "artifact_id")?;
                let ch = validate_safe_id(target_channel, "target_channel")?;
                WorkspaceRouteSpec {
                    action_kind: "handoff_artifact".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/devices/handoffs".to_string(),
                    body_json: Some(
                        serde_json::json!({
                            "taskId": format!("handoff-{aid}"),
                            "workspaceRevision": "rev-1",
                            "checkpointId": format!("cp-{aid}"),
                            "checkpointSha256": "0000000000000000000000000000000000000000000000000000000000000000",
                            "artifactRefs": [{ "artifactId": aid, "targetChannel": ch }],
                            "routingPolicy": "local_only",
                        })
                        .to_string(),
                    ),
                    requires_approval: true,
                }
            }
        };

        if is_forbidden_internal_or_admin_route(&spec.path) {
            return Err(WorkspaceActionError::ForbiddenInternalOrAdminRoute { path: spec.path });
        }
        Ok(spec)
    }
}

// ============================================================================
// Unified Projection Input & WorkspaceHubViewModel
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceHubInput {
    pub active_section: WorkspaceHubSection,
    pub autonomy: AutonomyJourneyVm,
    pub feedback_corrections: Vec<FeedbackCorrectionVm>,
    pub memory_approvals: Vec<MemoryApprovalVm>,
    pub privacy: Option<PrivacyControlViewModel>,
    pub integrations: IntegrationsJourneyVm,
    pub dev_cycles: Vec<DevCycleEvidenceVm>,
    pub remote_devices_input: RemoteDevicesProjectionInput,
    pub preferred_execution_target: Option<ExecutionTargetKind>,
    pub execution_approval_status: Option<String>,
    pub handoff_artifacts: Vec<ArtifactHandoffVm>,
    pub action_state: WorkspaceActionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceHubSectionTabVm {
    pub section: WorkspaceHubSection,
    pub label: String,
    pub aria_label: String,
    pub badge_count: usize,
    pub active: bool,
}

/// Unified, renderer-agnostic Workspace Hub ViewModel consumed by Desktop (`egui`),
/// Web (WASM DOM), Android, and iOS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceHubViewModel {
    pub platform: WorkspacePlatform,
    pub locale: WorkspaceLocale,
    pub active_section: WorkspaceHubSection,
    pub section_tabs: Vec<WorkspaceHubSectionTabVm>,
    pub platform_constraint_banner: String,
    pub accessible_summary: String,
    pub autonomy: AutonomyJourneyVm,
    pub memory_privacy: MemoryPrivacyJourneyVm,
    pub integrations: IntegrationsJourneyVm,
    pub development_execution: DevelopmentExecutionJourneyVm,
    pub action_state: WorkspaceActionState,
}

impl WorkspaceHubViewModel {
    /// Projects raw cross-platform inputs into a normalized, localized, constraint-aware
    /// [`WorkspaceHubViewModel`].
    #[must_use]
    pub fn project(
        input: WorkspaceHubInput,
        platform: WorkspacePlatform,
        locale: WorkspaceLocale,
    ) -> Self {
        let privacy = input
            .privacy
            .unwrap_or_else(|| PrivacyViewModelState::new().project());
        let remote_devices = project_remote_devices(&input.remote_devices_input);
        let local_execution_allowed = platform.supports_local_device_execution();

        // Fail-closed execution target normalization: never select LocalWindowsDevice on Web/Mobile.
        let execution_target = match input.preferred_execution_target {
            Some(ExecutionTargetKind::LocalWindowsDevice) if local_execution_allowed => {
                ExecutionTargetKind::LocalWindowsDevice
            }
            Some(ExecutionTargetKind::LocalWindowsDevice) => {
                ExecutionTargetKind::RemoteApprovedDevice
            }
            Some(other) => other,
            None if local_execution_allowed => ExecutionTargetKind::LocalWindowsDevice,
            None if !remote_devices.devices.is_empty() => ExecutionTargetKind::RemoteApprovedDevice,
            None => ExecutionTargetKind::CloudSandbox,
        };

        let platform_constraint_banner = platform
            .device_execution_constraint_notice(locale)
            .to_string();

        let autonomy_badge = input.autonomy.goals.len()
            + input.autonomy.watches.len()
            + input.autonomy.change_diffs.len()
            + input.autonomy.digest.unread_count as usize;
        let memory_privacy_badge = input
            .memory_approvals
            .iter()
            .filter(|m| m.is_pending())
            .count()
            + input.feedback_corrections.len();
        let integrations_badge = input
            .integrations
            .connectors
            .iter()
            .filter(|c| c.oauth_state.requires_reconnect() || c.is_quota_exhausted())
            .count()
            + usize::from(!input.integrations.telegram.linked);
        let dev_exec_badge =
            input.dev_cycles.len() + remote_devices.devices.len() + input.handoff_artifacts.len();

        let section_tabs = WorkspaceHubSection::all()
            .into_iter()
            .map(|section| {
                let badge_count = match section {
                    WorkspaceHubSection::Autonomy => autonomy_badge,
                    WorkspaceHubSection::MemoryPrivacy => memory_privacy_badge,
                    WorkspaceHubSection::Integrations => integrations_badge,
                    WorkspaceHubSection::DevelopmentExecution => dev_exec_badge,
                };
                WorkspaceHubSectionTabVm {
                    section,
                    label: section.label(locale).to_string(),
                    aria_label: section.aria_label(locale).to_string(),
                    badge_count,
                    active: section == input.active_section,
                }
            })
            .collect();

        let accessible_summary = match locale {
            WorkspaceLocale::Ja => format!(
                "ワークスペースハブ（{}）: ゴール{}件、監視{}件、変更差分{}件、未承認メモリ{}件、コネクタ{}件、開発サイクル{}件、端末{}台、ハンドオフ{}件",
                platform.display_name(locale),
                input.autonomy.goals.len(),
                input.autonomy.watches.len(),
                input.autonomy.change_diffs.len(),
                input
                    .memory_approvals
                    .iter()
                    .filter(|m| m.is_pending())
                    .count(),
                input.integrations.connectors.len(),
                input.dev_cycles.len(),
                remote_devices.devices.len(),
                input.handoff_artifacts.len(),
            ),
            WorkspaceLocale::En => format!(
                "Workspace Hub ({}): {} goals, {} watches, {} change diffs, {} pending memory approvals, {} connectors, {} dev cycles, {} devices, {} handoff artifacts",
                platform.display_name(locale),
                input.autonomy.goals.len(),
                input.autonomy.watches.len(),
                input.autonomy.change_diffs.len(),
                input
                    .memory_approvals
                    .iter()
                    .filter(|m| m.is_pending())
                    .count(),
                input.integrations.connectors.len(),
                input.dev_cycles.len(),
                remote_devices.devices.len(),
                input.handoff_artifacts.len(),
            ),
        };

        Self {
            platform,
            locale,
            active_section: input.active_section,
            section_tabs,
            platform_constraint_banner: platform_constraint_banner.clone(),
            accessible_summary,
            autonomy: input.autonomy,
            memory_privacy: MemoryPrivacyJourneyVm {
                feedback_corrections: input.feedback_corrections,
                memory_approvals: input.memory_approvals,
                privacy,
            },
            integrations: input.integrations,
            development_execution: DevelopmentExecutionJourneyVm {
                dev_cycles: input.dev_cycles,
                device_execution: DeviceExecutionVm {
                    selected_device_id: remote_devices.selected_device_id.clone(),
                    remote_devices,
                    execution_target,
                    local_execution_allowed,
                    approval_required: true,
                    approval_status: input
                        .execution_approval_status
                        .unwrap_or_else(|| "approval_required".to_string()),
                    platform_constraint_notice: platform_constraint_banner,
                },
                handoff_artifacts: input.handoff_artifacts,
            },
            action_state: input.action_state,
        }
    }

    /// Transitions [`Self::action_state`] to [`WorkspaceActionState::PendingServerConfirmation`]
    /// and returns the validated public route spec. Never applies optimistic/fake success.
    pub fn prepare_action(
        &mut self,
        action: &WorkspaceHubAction,
    ) -> Result<WorkspaceRouteSpec, WorkspaceActionError> {
        let route = action.canonical_public_route(self.platform)?;
        self.action_state = WorkspaceActionState::PendingServerConfirmation {
            action_kind: route.action_kind.clone(),
            request_path: route.path.clone(),
        };
        Ok(route)
    }

    /// Applies an authoritative backend outcome to [`Self::action_state`].
    pub fn apply_server_outcome(&mut self, status_code: u16, detail: impl Into<String>) {
        let msg = detail.into();
        self.action_state = if (200..300).contains(&status_code) {
            WorkspaceActionState::Confirmed { summary: msg }
        } else if status_code == 0 || status_code == 408 || status_code == 504 {
            WorkspaceActionState::OutcomeUnknown { detail: msg }
        } else {
            WorkspaceActionState::Failed { detail: msg }
        };
    }

    /// Renders a strictly CSP-compliant, accessible HTML view of the shared Workspace Hub
    /// (zero inline `<script>`, zero inline `style`, all text escaped via [`escape_html`])
    /// for Web, Android WebView, and iOS WKWebView parity.
    #[must_use]
    pub fn render_accessible_html(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = write!(
            out,
            "<section class=\"v8-workspace-hub-parity\" data-platform=\"{}\" data-locale=\"{}\" aria-label=\"{}\">",
            self.platform.as_str(),
            self.locale.as_str(),
            escape_html(&self.accessible_summary),
        );

        let _ = write!(
            out,
            "<div class=\"v8-hub-constraint-banner\" role=\"note\" data-testid=\"workspace-platform-constraint\">{}</div>",
            escape_html(&self.platform_constraint_banner),
        );

        // Action status banner (zero fake success)
        match &self.action_state {
            WorkspaceActionState::Idle => {}
            WorkspaceActionState::PendingServerConfirmation {
                action_kind,
                request_path,
            } => {
                let text = if self.locale.is_ja() {
                    format!("サーバー確認待ち: {action_kind} ({request_path})")
                } else {
                    format!("Awaiting server confirmation: {action_kind} ({request_path})")
                };
                let _ = write!(
                    out,
                    "<div class=\"v8-hub-status v8-status-pending\" role=\"status\" aria-live=\"polite\">{}</div>",
                    escape_html(&text)
                );
            }
            WorkspaceActionState::Confirmed { summary } => {
                let _ = write!(
                    out,
                    "<div class=\"v8-hub-status v8-status-ok\" role=\"status\" aria-live=\"polite\">{}</div>",
                    escape_html(summary)
                );
            }
            WorkspaceActionState::Failed { detail } => {
                let _ = write!(
                    out,
                    "<div class=\"v8-hub-status v8-status-error\" role=\"alert\">{}</div>",
                    escape_html(detail)
                );
            }
            WorkspaceActionState::OutcomeUnknown { detail } => {
                let prefix = if self.locale.is_ja() {
                    "結果未確認（再試行ロック）: "
                } else {
                    "Outcome unknown (retry locked): "
                };
                let _ = write!(
                    out,
                    "<div class=\"v8-hub-status v8-status-unknown\" role=\"alert\">{}{}</div>",
                    escape_html(prefix),
                    escape_html(detail)
                );
            }
        }

        // Locale toggle controls
        let _ = write!(
            out,
            "<div class=\"v8-hub-locale-switch\" role=\"group\" aria-label=\"{}\"><button type=\"button\" class=\"v8-hub-btn\" data-workspace-hub-locale=\"ja\" aria-pressed=\"{}\">日本語</button><button type=\"button\" class=\"v8-hub-btn\" data-workspace-hub-locale=\"en\" aria-pressed=\"{}\">English</button></div>",
            if self.locale.is_ja() {
                "表示言語"
            } else {
                "Display Language"
            },
            if self.locale == WorkspaceLocale::Ja {
                "true"
            } else {
                "false"
            },
            if self.locale == WorkspaceLocale::En {
                "true"
            } else {
                "false"
            },
        );

        // Accessible section tablist with full id/aria-controls/aria-labelledby linkage
        out.push_str("<div class=\"v8-hub-tablist\" role=\"tablist\">");
        for tab in &self.section_tabs {
            let sec = tab.section.as_str();
            let _ = write!(
                out,
                "<button type=\"button\" id=\"v8-hub-tab-{sec}\" role=\"tab\" data-workspace-hub-section=\"{sec}\" aria-selected=\"{}\" aria-controls=\"v8-hub-panel-{sec}\" aria-label=\"{}\" tabindex=\"{}\">{} ({})</button>",
                if tab.active { "true" } else { "false" },
                escape_html(&tab.aria_label),
                if tab.active { "0" } else { "-1" },
                escape_html(&tab.label),
                tab.badge_count,
            );
        }
        out.push_str("</div>");

        // Active section panel
        let active_sec = self.active_section.as_str();
        let _ = write!(
            out,
            "<div id=\"v8-hub-panel-{active_sec}\" class=\"v8-hub-panel\" role=\"tabpanel\" aria-labelledby=\"v8-hub-tab-{active_sec}\" data-active-section=\"{active_sec}\" tabindex=\"0\">",
        );
        match self.active_section {
            WorkspaceHubSection::Autonomy => self.render_autonomy_html(&mut out),
            WorkspaceHubSection::MemoryPrivacy => self.render_memory_privacy_html(&mut out),
            WorkspaceHubSection::Integrations => self.render_integrations_html(&mut out),
            WorkspaceHubSection::DevelopmentExecution => self.render_dev_exec_html(&mut out),
        }
        out.push_str("</div></section>");
        out
    }

    fn push_action_button(
        out: &mut String,
        action_kind: &str,
        action: &WorkspaceHubAction,
        label: &str,
    ) {
        let payload = serde_json::to_string(action).unwrap_or_default();
        let _ = write!(
            out,
            " <button type=\"button\" class=\"v8-hub-btn\" data-workspace-hub-action=\"{}\" data-workspace-hub-payload=\"{}\">{}</button>",
            escape_html(action_kind),
            escape_html(&payload),
            escape_html(label),
        );
    }

    fn render_autonomy_html(&self, out: &mut String) {
        let ja = self.locale.is_ja();
        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja { "ゴール" } else { "Goals" },
            self.autonomy.goals.len()
        );
        for g in &self.autonomy.goals {
            let _ = write!(
                out,
                "<li><span>{} [{}] — {}</span>",
                escape_html(&g.objective),
                escape_html(&g.state),
                escape_html(&g.budget_summary())
            );
            if g.state.eq_ignore_ascii_case("paused") {
                Self::push_action_button(
                    out,
                    "resume_goal",
                    &WorkspaceHubAction::ResumeGoal {
                        goal_id: g.goal_id.clone(),
                    },
                    if ja { "再開" } else { "Resume" },
                );
            } else {
                Self::push_action_button(
                    out,
                    "pause_goal",
                    &WorkspaceHubAction::PauseGoal {
                        goal_id: g.goal_id.clone(),
                    },
                    if ja { "一時停止" } else { "Pause" },
                );
            }
            Self::push_action_button(
                out,
                "cancel_goal",
                &WorkspaceHubAction::CancelGoal {
                    goal_id: g.goal_id.clone(),
                },
                if ja { "キャンセル" } else { "Cancel" },
            );
            out.push_str("</li>");
        }
        out.push_str("</ul>");

        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja {
                "監視・変更差分"
            } else {
                "Watches & Change Diffs"
            },
            self.autonomy.watches.len()
        );
        for w in &self.autonomy.watches {
            let _ = write!(
                out,
                "<li><span>{} [{}] (diffs={})</span>",
                escape_html(&w.title),
                escape_html(&w.status),
                w.unread_diff_count
            );
            if w.can_pause() {
                Self::push_action_button(
                    out,
                    "pause_watch",
                    &WorkspaceHubAction::PauseWatch {
                        watch_id: w.watch_id.clone(),
                    },
                    if ja { "一時停止" } else { "Pause" },
                );
            }
            if w.can_resume() {
                Self::push_action_button(
                    out,
                    "resume_watch",
                    &WorkspaceHubAction::ResumeWatch {
                        watch_id: w.watch_id.clone(),
                    },
                    if ja { "再開" } else { "Resume" },
                );
            }
            if w.can_cancel() {
                Self::push_action_button(
                    out,
                    "cancel_watch",
                    &WorkspaceHubAction::CancelWatch {
                        watch_id: w.watch_id.clone(),
                    },
                    if ja { "停止" } else { "Cancel" },
                );
            }
            out.push_str("</li>");
        }
        for d in &self.autonomy.change_diffs {
            let _ = write!(
                out,
                "<li data-diff-id=\"{}\">[{}] {}</li>",
                escape_html(&d.diff_id),
                escape_html(&d.severity),
                escape_html(&d.summary)
            );
        }
        out.push_str("</ul>");

        let _ = write!(
            out,
            "<div class=\"v8-hub-digest-row\"><p>{}: unread={} / schedule={}</p>",
            if ja {
                "通知ダイジェスト"
            } else {
                "Notification Digest"
            },
            self.autonomy.digest.unread_count,
            escape_html(&self.autonomy.digest.digest_schedule),
        );
        let digest_channel = if self.autonomy.digest.channel.trim().is_empty() {
            "default".to_string()
        } else {
            self.autonomy.digest.channel.clone()
        };
        Self::push_action_button(
            out,
            "ack_notification_digest",
            &WorkspaceHubAction::AcknowledgeNotificationDigest {
                channel: digest_channel,
            },
            if ja {
                "ダイジェスト確認済み"
            } else {
                "Acknowledge Digest"
            },
        );
        out.push_str("</div>");
    }

    fn render_memory_privacy_html(&self, out: &mut String) {
        let ja = self.locale.is_ja();
        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja {
                "フィードバック修正"
            } else {
                "Feedback Corrections"
            },
            self.memory_privacy.feedback_corrections.len()
        );
        for f in &self.memory_privacy.feedback_corrections {
            let _ = write!(
                out,
                "<li>{} [{}]</li>",
                escape_html(&f.correction_summary),
                escape_html(&f.status)
            );
        }
        out.push_str("</ul>");
        let _ = write!(
            out,
            "<form class=\"v8-hub-form\" data-workspace-hub-action=\"submit_feedback_correction\"><input type=\"text\" name=\"target_run_id\" placeholder=\"{}\" aria-label=\"{}\" /><input type=\"text\" name=\"correction_summary\" placeholder=\"{}\" aria-label=\"{}\" /><button type=\"submit\" class=\"v8-hub-btn\">{}</button></form>",
            if ja {
                "対象実行ID"
            } else {
                "Target Run ID"
            },
            if ja {
                "対象実行ID"
            } else {
                "Target Run ID"
            },
            if ja {
                "修正内容"
            } else {
                "Correction summary"
            },
            if ja {
                "修正内容"
            } else {
                "Correction summary"
            },
            if ja {
                "フィードバック送信"
            } else {
                "Submit Feedback"
            },
        );

        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja {
                "管理メモリ承認"
            } else {
                "Managed Memory Approvals"
            },
            self.memory_privacy.memory_approvals.len()
        );
        for m in &self.memory_privacy.memory_approvals {
            let _ = write!(
                out,
                "<li><span>{} ({}) [{}]</span>",
                escape_html(&m.memory_key),
                escape_html(&m.scope),
                escape_html(&m.status)
            );
            if m.is_pending() {
                Self::push_action_button(
                    out,
                    "approve_memory_consent",
                    &WorkspaceHubAction::ApproveMemoryConsent {
                        consent_id: m.consent_id.clone(),
                    },
                    if ja { "承認" } else { "Approve" },
                );
                Self::push_action_button(
                    out,
                    "reject_memory_consent",
                    &WorkspaceHubAction::RejectMemoryConsent {
                        consent_id: m.consent_id.clone(),
                    },
                    if ja { "却下" } else { "Reject" },
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");

        let _ = write!(
            out,
            "<div class=\"v8-hub-privacy-row\"><p>{}: DSAR / Erasure ({})</p>",
            if ja {
                "プライバシー管理"
            } else {
                "Privacy Lifecycle"
            },
            if self.memory_privacy.privacy.is_privacy_admin {
                "admin"
            } else {
                "member"
            }
        );
        Self::push_action_button(
            out,
            "request_dsar_export",
            &WorkspaceHubAction::RequestDsarExport,
            if ja {
                "DSAR エクスポート依頼"
            } else {
                "Request DSAR Export"
            },
        );
        let _ = write!(
            out,
            "<form class=\"v8-hub-form\" data-workspace-hub-action=\"request_privacy_erasure\"><input type=\"text\" name=\"confirmation_phrase\" placeholder=\"{}\" aria-label=\"{}\" /><button type=\"submit\" class=\"v8-hub-btn\">{}</button></form></div>",
            escape_html(crate::privacy::ERASURE_CONFIRMATION_PHRASE),
            if ja {
                "消去確認フレーズ"
            } else {
                "Erasure confirmation phrase"
            },
            if ja {
                "データ消去を依頼"
            } else {
                "Request Privacy Erasure"
            },
        );
    }

    fn render_integrations_html(&self, out: &mut String) {
        let ja = self.locale.is_ja();
        let tg_status = if self.integrations.telegram.linked {
            if ja { "連携済み" } else { "Linked" }
        } else if ja {
            "未連携"
        } else {
            "Not Linked"
        };
        let _ = write!(
            out,
            "<h4>Telegram</h4><div class=\"v8-hub-telegram-row\"><p>{}: {}</p>",
            if ja { "ステータス" } else { "Status" },
            escape_html(tg_status)
        );
        if self.integrations.telegram.can_start_link() {
            Self::push_action_button(
                out,
                "start_telegram_link",
                &WorkspaceHubAction::StartTelegramLink,
                if ja {
                    "Telegram を連携"
                } else {
                    "Link Telegram"
                },
            );
        } else {
            Self::push_action_button(
                out,
                "unlink_telegram",
                &WorkspaceHubAction::UnlinkTelegram,
                if ja {
                    "Telegram 連携解除"
                } else {
                    "Unlink Telegram"
                },
            );
        }
        out.push_str("</div>");
        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja {
                "コネクタ OAuth / クォータ"
            } else {
                "Connectors OAuth & Quota"
            },
            self.integrations.connectors.len()
        );
        for c in &self.integrations.connectors {
            let limit = c
                .quota_limit
                .map(|l| l.to_string())
                .unwrap_or_else(|| "∞".to_string());
            let _ = write!(
                out,
                "<li><span>{} [{}] ({}/{})</span>",
                escape_html(&c.display_name),
                escape_html(c.oauth_state.label(self.locale)),
                c.quota_used,
                escape_html(&limit),
            );
            if c.oauth_state.requires_reconnect() {
                Self::push_action_button(
                    out,
                    "reconnect_connector",
                    &WorkspaceHubAction::ReconnectConnector {
                        connector_id: c.connector_id.clone(),
                    },
                    if ja { "再接続" } else { "Reconnect OAuth" },
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }

    fn render_dev_exec_html(&self, out: &mut String) {
        let ja = self.locale.is_ja();
        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja {
                "開発サイクル証跡"
            } else {
                "Development Cycle Evidence"
            },
            self.development_execution.dev_cycles.len()
        );
        for c in &self.development_execution.dev_cycles {
            let _ = write!(
                out,
                "<li><span>{} [{}] test={} | review={} | perf={} | ntlint={} | scip={}</span>",
                escape_html(&c.cycle_id),
                escape_html(&c.status),
                escape_html(&c.test_summary),
                escape_html(&c.review_summary),
                escape_html(&c.performance_summary),
                escape_html(&c.ntlint_summary),
                escape_html(&c.scip_summary),
            );
            Self::push_action_button(
                out,
                "run_dev_cycle",
                &WorkspaceHubAction::RunDevCycle {
                    project_id: c.project_id.clone(),
                },
                if ja {
                    "開発サイクル実行"
                } else {
                    "Run Dev Cycle"
                },
            );
            out.push_str("</li>");
        }
        out.push_str("</ul>");

        let dev_exec = &self.development_execution.device_execution;
        let _ = write!(
            out,
            "<div class=\"v8-hub-device-row\"><p>{}: {} ({})</p><ul>",
            if ja {
                "実行ターゲット"
            } else {
                "Execution Target"
            },
            escape_html(dev_exec.execution_target.label(self.locale)),
            escape_html(&dev_exec.approval_status),
        );
        for d in &dev_exec.remote_devices.devices {
            let _ = write!(
                out,
                "<li><span>{} ({})</span>",
                escape_html(&d.device_id),
                escape_html(&format!("{:?}", d.status)),
            );
            Self::push_action_button(
                out,
                "select_device",
                &WorkspaceHubAction::SelectDevice {
                    device_id: d.device_id.clone(),
                },
                if ja {
                    "端末を選択"
                } else {
                    "Select Device"
                },
            );
            out.push_str("</li>");
        }
        out.push_str("</ul>");
        let exec_target = if dev_exec.local_execution_allowed {
            dev_exec.execution_target
        } else if dev_exec.execution_target == ExecutionTargetKind::LocalWindowsDevice {
            ExecutionTargetKind::RemoteApprovedDevice
        } else {
            dev_exec.execution_target
        };
        let default_device = dev_exec.selected_device_id.clone();
        Self::push_action_button(
            out,
            "execute_approved_task",
            &WorkspaceHubAction::ExecuteApprovedTask {
                target: exec_target,
                device_id: default_device,
                task_summary: if ja {
                    "承認済みタスクを実行".to_string()
                } else {
                    "Execute approved task".to_string()
                },
            },
            if ja {
                "承認済み実行"
            } else {
                "Execute Approved Task"
            },
        );
        out.push_str("</div>");

        let _ = write!(
            out,
            "<h4>{} ({})</h4><ul>",
            if ja {
                "ハンドオフ・アーティファクト"
            } else {
                "Handoff & Artifacts"
            },
            self.development_execution.handoff_artifacts.len()
        );
        for a in &self.development_execution.handoff_artifacts {
            let _ = write!(
                out,
                "<li><span>{} ({}, {} B) [{}]</span>",
                escape_html(&a.file_name),
                escape_html(&a.mime_type),
                a.byte_length,
                escape_html(&a.handoff_status),
            );
            let target_channel = a
                .handoff_target
                .as_deref()
                .map(|s| s.replace(':', "-"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "default-channel".to_string());
            Self::push_action_button(
                out,
                "handoff_artifact",
                &WorkspaceHubAction::HandoffArtifact {
                    artifact_id: a.artifact_id.clone(),
                    target_channel,
                },
                if ja { "ハンドオフ" } else { "Handoff" },
            );
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
}
