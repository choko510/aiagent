//! Core iOS session state machine bridging `client-core`, `client-view-model`,
//! `client-theme`, `client-ui-model`, the production `AppleUrlSessionTransportQueue`,
//! and strict HTTPS / lifecycle security invariants.

use crate::dom_patch::{MobileDomPatch, MobileDomPatchTracker, build_ios_dom_snapshot};
use crate::routes::{SessionInstanceId, TransportIdentityEnvelope};
use crate::shell_html::{
    render_ios_shell_css, render_ios_shell_html_with_customization_v2, render_ios_shell_js,
};
use crate::transport_policy::{
    IOS_APP_SCHEME, IosKeychainContract, is_allowed_webview_navigation, validate_session_origin,
};
use crate::worker::{
    AttachmentOperationSnapshot, AttachmentScopeFence, DEFAULT_ATTACHMENT_CHUNK_BYTES,
    IosPollTransportRequestsResponse, IosSseChunk, IosTransportBackend, IosTransportResponse,
    IosTransportSubmitResult, IosWorkerCommand, IosWorkerEvent, MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENT_CHUNK_BYTES, cleanup_staged_attachment_file, next_attachment_operation_id,
};
use client_core::{
    Action, ActivityItemKind, AppState, ApprovalItem, ApprovalStatus, AttachmentDraft,
    AttachmentUploadStatus, AuthStatus, Effect, ObserveFrameMeta, ObserveFreshness, PrimarySection,
    RightPanel, SecretString, TakeoverTrustedState, reduce,
};
#[cfg(debug_assertions)]
use client_core::{ChannelSummary, SpaceSummary};
use client_mobile_shell::MobilePlatform;
use client_mobile_shell::customization_v2::MobileCustomizationV2State;
use client_theme::{builtin_dark, builtin_high_contrast, builtin_light, builtin_oled};
use client_ui_model::validate_surface_str;
use client_view_model::{
    ChannelDrawerEdge, LayoutFormFactor, MobileNavigationLayout, SpaceRailOrientation,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static NEXT_DRAFT_IDENTITY: AtomicU64 = AtomicU64::new(1);

fn next_draft_identity() -> String {
    format!(
        "draft-{}",
        NEXT_DRAFT_IDENTITY.fetch_add(1, Ordering::Relaxed)
    )
}

/// Apple HIG minimum touch target size in points (`>= 44pt`).
pub const MIN_TOUCH_TARGET_PT: u32 = 44;

/// iOS safe area insets reported from UIKit / SwiftUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SafeAreaInsets {
    pub top_pt: u32,
    pub bottom_pt: u32,
    pub left_pt: u32,
    pub right_pt: u32,
}

/// Supported built-in iOS theme presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IosThemePreset {
    #[default]
    Dark,
    Light,
    Oled,
    HighContrast,
}

/// JSON-serialized action envelope dispatched from Swift/WKWebView into Rust via `aiagent_ios_dispatch_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IosAction {
    GetState,
    /// Authenticates via real backend `POST /v1/auth/session`.
    LoginWithToken {
        token: String,
    },
    /// Verifies Keychain-stored credentials against real backend `GET /v1/auth/session`.
    VerifySessionWithServer {
        #[serde(default)]
        bearer_token: Option<String>,
        #[serde(default)]
        session_cookie: Option<String>,
        #[serde(default)]
        csrf_token: Option<String>,
    },
    /// Loads Spaces, Channels, Chats, Activity, Models, and Studio state from real backend endpoints.
    LoadWorkspace,
    /// Fetches channel message page from real backend `GET /v1/ui/channels/{id}/messages`.
    FetchMessages {
        channel_id: String,
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        after: Option<String>,
    },
    /// Selects the active LLM model for subsequent chat messages.
    SelectModel {
        model: String,
    },
    /// Uploads an attachment via the 3-step `/v1/multimodal/uploads` pipeline (small inline Base64).
    UploadAttachment {
        local_id: String,
        filename: String,
        mime_type: String,
        byte_length: u64,
        content_base64: String,
        sha256: String,
    },
    /// Captures an immutable attachment operation snapshot at file-picker selection time.
    CaptureAttachmentOperationSnapshot,
    /// Uploads an attachment up to 25 MiB via the 3-step `/v1/multimodal/uploads` pipeline using
    /// file-slice chunk streaming (zero >4 MiB Base64 JSON blowup across FFI).
    StartChunkedAttachmentUpload {
        local_id: String,
        filename: String,
        mime_type: String,
        byte_length: u64,
        sha256: String,
        file_path: String,
        #[serde(default)]
        chunk_size: Option<usize>,
        chunk_sha256s: Vec<String>,
        #[serde(default)]
        operation_snapshot: Option<AttachmentOperationSnapshot>,
    },
    /// Cancels an active attachment upload and deterministically deletes its staged temp file.
    CancelAttachmentUpload {
        #[serde(default)]
        local_id: Option<String>,
        #[serde(default)]
        attachment_operation_id: Option<u64>,
    },
    /// Requests real backend cancellation of a task (`POST /v1/tasks/{task_id}/cancel`).
    CancelTask {
        task_id: String,
        #[serde(default)]
        emergency: bool,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    /// Alias for stopping a task (`POST /v1/tasks/{task_id}/cancel`).
    StopTask {
        task_id: String,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    /// Emergency stop for a task (`POST /v1/tasks/{task_id}/cancel` with emergency=true).
    EmergencyStopTask {
        task_id: String,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    /// Reconciles task status against real backend `GET /v1/tasks/{task_id}` (e.g. after OutcomeUnknown).
    ReconcileTaskStatus {
        task_id: String,
    },
    /// Downloads an artifact preview from `GET /v1/artifacts/generated/{id}/download`.
    DownloadArtifact {
        artifact_id: String,
    },
    /// Submits an approval decision to real backend `POST /v1/approvals/{id}/decision`.
    SubmitApprovalDecision {
        approval_id: String,
        approved: bool,
        now_ms: u64,
    },
    /// Deprecated/forbidden local-only auth action (always rejected fail-closed).
    LoginSucceeded {
        principal_label: Option<String>,
        account_id: String,
        tenant_id: Option<String>,
        workspace_id: String,
        revocation_epoch: u64,
    },
    LogoutAndPurge {
        reason: Option<String>,
    },
    /// Deprecated/forbidden local-only reauth bypass (always rejected fail-closed).
    AcknowledgeReauth,
    OpenHome,
    SelectSpace {
        space_id: String,
    },
    SelectChannel {
        space_id: String,
        channel_id: String,
    },
    ToggleChannelDrawer,
    SetChannelDrawer {
        open: bool,
    },
    OpenSection {
        section: PrimarySection,
    },
    OpenRightPanel {
        panel: RightPanel,
    },
    CloseRightPanel,
    UpdateDraft {
        text: String,
    },
    ImeCompositionStart,
    ImeCompositionEnd {
        now_ms: u64,
    },
    SubmitDraft {
        logical_op_id: String,
        now_ms: u64,
        text: Option<String>,
    },
    AttachFile {
        local_id: String,
        filename: String,
        mime_type: String,
        size_bytes: u64,
    },
    SetTheme {
        preset: IosThemePreset,
    },
    SetSafeAreaInsets {
        top_pt: u32,
        bottom_pt: u32,
        left_pt: u32,
        right_pt: u32,
    },
    ConnectStreams {
        connect_sse: bool,
        connect_observe_ws: bool,
    },
    EnableObserveDevOverride {
        task_id: String,
        session_id: String,
        subscription_id: String,
        revocation_epoch: u64,
    },
    IngestObserveFrame {
        task_id: String,
        revocation_epoch: u64,
        meta: ObserveFrameMeta,
        frame_bytes: Vec<u8>,
    },
    ObserveCheckStatus {
        session_id: String,
    },
    ObserveStart {
        session_id: String,
    },
    ObserveSwitchTab {
        session_id: String,
        tab_id: String,
    },
    ObserveClose {
        session_id: String,
    },
    ObserveTakeoverStart {
        session_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    ObserveTakeoverInput {
        session_id: String,
        kind: String,
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        delta_x: Option<i32>,
        #[serde(default)]
        delta_y: Option<i32>,
        #[serde(default)]
        url: Option<String>,
    },
    ObserveTakeoverHandback {
        session_id: String,
    },
    ObserveWsStatusReceived {
        session_id: String,
        status_json: String,
    },
    ObserveWsDisconnected {
        session_id: String,
        reason: String,
    },
    ValidateNavigationUrl {
        url: String,
    },
    ValidateSurfaceJson {
        surface_json: String,
    },
    SeedDemoWorkspace,
    // F2-02: Thread Management
    ListThreads {
        #[serde(default)]
        channel_id: Option<String>,
    },
    CreateThread {
        #[serde(default)]
        channel_id: Option<String>,
        title: String,
        #[serde(default)]
        origin_message_id: Option<String>,
    },
    SelectThread {
        thread_id: String,
    },
    ReplyInThread {
        #[serde(default)]
        thread_id: Option<String>,
        content: String,
        #[serde(default)]
        idempotency_key: Option<String>,
        #[serde(default)]
        model: Option<String>,
    },
    ReturnToParentChannel,
    ReloadThreadHistory {
        #[serde(default)]
        thread_id: Option<String>,
    },
    // F2-03: Note Management
    SetNoteScope {
        scope_kind: String,
        scope_id: String,
    },
    ListNotes {
        #[serde(default)]
        scope_kind: Option<String>,
        #[serde(default)]
        scope_id: Option<String>,
    },
    CreateNote {
        #[serde(default)]
        scope_kind: Option<String>,
        #[serde(default)]
        scope_id: Option<String>,
        title: String,
        body: String,
    },
    SelectNote {
        note_id: String,
    },
    UpdateNote {
        note_id: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default)]
        expected_revision: Option<i64>,
    },
    RequestDeleteNote {
        note_id: String,
    },
    CancelDeleteNote,
    ConfirmDeleteNote {
        note_id: String,
    },
    // F2-04: Watch Management
    ListWatches,
    CreateWatch {
        title: String,
        prompt: String,
        #[serde(default)]
        interval_seconds: Option<u64>,
        #[serde(default)]
        channel_id: Option<String>,
    },
    PauseWatch {
        watch_id: String,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    ResumeWatch {
        watch_id: String,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    DeleteWatch {
        watch_id: String,
    },
    // F2-05: Declarative Studio (CUI-T18 compliant: Tier 0/1 only, zero dynamic Guest WASM)
    StudioRefreshState,
    StudioGenerate {
        #[serde(default)]
        tier: Option<String>,
        prompt: String,
    },
    StudioPreviewDraft {
        #[serde(default)]
        tier: Option<String>,
        draft_json: String,
    },
    StudioApproveRelease {
        release_id: String,
        #[serde(default)]
        artifact_sha256: Option<String>,
    },
    StudioReleaseAction {
        release_id: String,
        action: String,
        #[serde(default)]
        artifact_sha256: Option<String>,
    },
    StudioRollback {
        #[serde(default)]
        target_release_id: Option<String>,
    },
    StudioEnterSafeStart {
        #[serde(default)]
        reason: Option<String>,
    },
    StudioRecoverLkg,
    WorkspaceHubSelectSection {
        section: client_view_model::WorkspaceHubSection,
    },
    WorkspaceHubSetLocale {
        locale: client_view_model::WorkspaceLocale,
    },
    WorkspaceHubDispatch {
        action: client_view_model::WorkspaceHubAction,
    },
    // R10-04: Customization Platform 2.0 real /v1/ui/v2/* product path
    EnterSafeModeV2 {
        #[serde(default)]
        reason: Option<String>,
    },
    ExitSafeModeV2,
    StudioV2Generate {
        prompt: String,
    },
    StudioV2Patch {
        base_release_id: String,
        prompt: String,
    },
    StudioV2Approve {
        #[serde(alias = "release_id")]
        draft_id: String,
    },
    StudioV2Activate {
        release_id: String,
    },
    StudioV2Rollback,
    ExtensionV2Toggle {
        extension_id: String,
        enabled: bool,
    },
    ExtensionV2Revoke {
        extension_id: String,
    },
    ExtensionV2Quarantine {
        extension_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    ExtensionV2Recover {
        extension_id: String,
    },
    ExtensionV2Uninstall {
        extension_id: String,
        #[serde(default)]
        purge_storage: Option<bool>,
        #[serde(default)]
        force: Option<bool>,
    },
    MarketplaceV2List {
        #[serde(default)]
        visibility: Option<String>,
    },
    MarketplaceV2Search {
        #[serde(default)]
        query: String,
    },
    MarketplaceV2Install {
        package_id: String,
    },
    MarketplaceV2Publish {
        release_id: String,
        #[serde(default)]
        visibility: Option<String>,
        #[serde(default)]
        license: Option<String>,
    },
    ReleaseV2Export {
        release_id: String,
    },
    ReleaseV2Import {
        bundle_json: String,
    },
    ReleaseV2List {
        #[serde(default)]
        extension_id: Option<String>,
    },
    ReleaseV2Create {
        payload_json: String,
    },
    KvV2List {
        extension_id: String,
    },
    KvV2Get {
        extension_id: String,
        key: String,
    },
    KvV2Put {
        extension_id: String,
        key: String,
        value_json: String,
    },
    KvV2Delete {
        extension_id: String,
        key: String,
    },
    KvV2Purge {
        extension_id: String,
    },
    ComposeV2Preview {
        #[serde(default)]
        release_ids: Vec<String>,
    },
    CapabilityV2Reconcile {
        extension_id: String,
        #[serde(default)]
        operation_id: Option<String>,
    },
    ReferenceV2List,
    SyncV2 {
        #[serde(default)]
        since_revision: Option<u64>,
    },
    LkgV2Promote {
        #[serde(default)]
        release_id: Option<String>,
    },
    CapabilityV2Execute {
        extension_id: String,
        capability: String,
        #[serde(default)]
        payload_json: String,
        #[serde(default)]
        message_id: Option<String>,
    },
    ConfirmCapabilityV2 {
        challenge_id: String,
    },
    CancelCapabilityConfirmV2,
    SetDeclarativeFormInputV2 {
        surface_id: String,
        extension_id: String,
        node_id: String,
        #[serde(default)]
        field_name: String,
        #[serde(default)]
        action_id: Option<String>,
        #[serde(default)]
        message_id: Option<String>,
        value_json: String,
    },
    FetchCapabilityReceiptV2 {
        operation_key: String,
        #[serde(default)]
        extension_id: String,
    },
}

/// Security and UX invariants exposed in every snapshot for automated verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosSecurityInvariants {
    pub https_only: bool,
    pub observe_hard_off_default: bool,
    pub observe_production_hard_off: bool,
    pub observe_read_only: bool,
    pub observe_has_frame: bool,
    pub observe_frame_bytes_len: usize,
    pub min_touch_target_pt: u32,
    pub space_rail_orientation: SpaceRailOrientation,
    pub channel_drawer_edge: ChannelDrawerEdge,
    pub app_scheme: String,
    pub keychain: IosKeychainContract,
}

/// Task Control status tracked per task_id in [`IosSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IosTaskControlStatus {
    Cancelling,
    Cancelled,
    WaitingReconciliation,
    Rejected { status: u16, reason: String },
    OutcomeUnknown { reason: String },
    Reconciled { state: String },
}

/// Task Control record exposed in [`IosSessionSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosTaskControlRecord {
    pub task_id: String,
    pub status: IosTaskControlStatus,
    pub emergency: bool,
    pub idempotency_key: String,
    pub last_error: Option<String>,
    pub updated_epoch: u64,
}

/// Serializable state snapshot returned to Swift after any dispatch or poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosSessionSnapshot {
    pub base_url: String,
    pub session_instance_id: u64,
    pub transport_instance_id: u64,
    pub form_factor: LayoutFormFactor,
    pub auth_status: AuthStatus,
    pub session_epoch: u64,
    pub revocation_epoch: u64,
    pub principal_identity: Option<String>,
    pub workspace_scope: String,
    pub draft_identity: String,
    pub active_space_id: Option<String>,
    pub active_channel_id: Option<String>,
    pub spaces_count: usize,
    pub message_count: usize,
    pub mobile_layout: MobileNavigationLayout,
    pub safe_area_insets: SafeAreaInsets,
    pub draft_text: String,
    pub ime_composing: bool,
    pub attachments_count: usize,
    pub uploaded_artifacts_count: usize,
    pub approvals_count: usize,
    pub sse_connected: bool,
    pub observe_ws_connected: bool,
    pub observe_freshness: ObserveFreshness,
    pub reauth_required: bool,
    pub pending_reauth_on_resume: bool,
    pub observe_wipe_count: u64,
    pub active_theme_id: String,
    pub available_models: Vec<String>,
    pub selected_model: Option<String>,
    pub task_controls: BTreeMap<String, IosTaskControlRecord>,
    pub active_thread_id: Option<String>,
    pub threads_count: usize,
    pub notes_count: usize,
    pub watches_count: usize,
    pub studio_releases_count: usize,
    pub studio_cui_t18_guest_wasm_banned: bool,
    pub security_invariants: IosSecurityInvariants,
}

/// Response returned from `aiagent_ios_dispatch_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosDispatchResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub navigation_allowed: Option<bool>,
    pub surface_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_operation_snapshot: Option<AttachmentOperationSnapshot>,
    pub effect_count: usize,
    pub state: IosSessionSnapshot,
}

/// Summary of an asynchronous backend event processed by `poll_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosPolledEventSummary {
    pub kind: String,
    pub detail: Option<String>,
}

/// Pending security and resource-cleanup effects that MUST be executed and acknowledged
/// by the Swift/iOS host. Unlike UI `notices`, these effects are never silently dropped on
/// queue length; if unacknowledged KV purge prefixes grow past the coalescing threshold,
/// `purge_all_kv` escalates fail-closed to a full KV wipe.
/// Upper bound for queued object URL revocations before fail-closed overflow escalation.
pub const MAX_REVOKED_OBJECT_URLS: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosSecurityEffectsBatch {
    #[serde(default)]
    pub session_instance_id: Option<String>,
    #[serde(default)]
    pub generation: u64,
    pub purge_secret_store: bool,
    pub purge_all_kv: bool,
    pub purge_kv_prefixes: Vec<String>,
    pub revoke_object_urls: Vec<String>,
    #[serde(default)]
    pub revoked_object_urls_overflowed: bool,
}

/// Host acknowledgment payload confirming which security/resource effects completed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosSecurityEffectsAck {
    #[serde(default)]
    pub session_instance_id: Option<String>,
    #[serde(default)]
    pub generation: Option<u64>,
    #[serde(default)]
    pub purged_secret_store: bool,
    #[serde(default)]
    pub purged_all_kv: bool,
    #[serde(default)]
    pub purged_kv_prefixes: Vec<String>,
    #[serde(default)]
    pub revoked_object_urls: Vec<String>,
    #[serde(default)]
    pub acknowledged_url_overflow: bool,
}

/// Response returned from `aiagent_ios_poll_events_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosPollEventsResponse {
    pub ok: bool,
    pub event_count: usize,
    pub events: Vec<IosPolledEventSummary>,
    #[serde(default)]
    pub pending_security_effects: IosSecurityEffectsBatch,
    pub state: IosSessionSnapshot,
}

/// Lifecycle transition report returned from `aiagent_ios_on_background` and `aiagent_ios_on_resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct IosLifecycleReport {
    pub event: String,
    pub sse_connected: bool,
    pub observe_ws_connected: bool,
    pub observe_frame_wiped: bool,
    pub observe_frame_bytes_len: usize,
    pub observe_production_hard_off: bool,
    pub reauth_required: bool,
    pub pending_reauth_on_resume: bool,
    pub observe_wipe_count: u64,
}

/// Complete iOS application session owned behind the opaque C-FFI handle.
#[derive(Debug)]
pub struct IosSession {
    pub base_url: String,
    pub session_instance_id: SessionInstanceId,
    pub app: AppState,
    pub mobile_layout: MobileNavigationLayout,
    pub safe_area_insets: SafeAreaInsets,
    pub sse_connected: bool,
    pub observe_ws_connected: bool,
    pub reauth_required: bool,
    pub pending_reauth_on_resume: bool,
    pub observe_wipe_count: u64,
    pub keychain_contract: IosKeychainContract,
    pub available_models: Vec<String>,
    pub security_effects_generation: u64,
    pub pending_secret_store_purge: bool,
    pub pending_full_kv_purge: bool,
    pub pending_kv_purge_prefixes: Vec<String>,
    pub revoked_object_urls: Vec<String>,
    pub revoked_object_urls_overflowed: bool,
    pub notices: Vec<String>,
    pub task_controls: BTreeMap<String, IosTaskControlRecord>,
    pub parity: crate::parity::IosParityController,
    pub customization_v2: MobileCustomizationV2State,
    last_capability_request: Option<(
        String,
        String,
        serde_json::Value,
        Option<client_ui_model::MessageExtensionScopeKey>,
    )>,
    last_capability_operation_id: Option<String>,
    last_capability_receipt_expectation: Option<(String, String)>,
    next_capability_op_seq: u64,
    draft_identity: String,
    dom_patch_tracker: MobileDomPatchTracker,
    logged_out: bool,
    sse_cancel_flag: Arc<AtomicBool>,
    observe_cancel_flag: Arc<AtomicBool>,
    active_observe_session_id: Option<String>,
    active_observe_subscription_id: Option<String>,
    active_observe_lease_id: Option<String>,
    worker: IosTransportBackend,
}

impl IosSession {
    /// Creates a new iOS session, enforcing strict HTTPS-only `base_url` validation in release
    /// and fail-closed defaults (Observe hard-off, Discord left vertical Space rail,
    /// left channel drawer, >= 44pt touch targets).
    pub fn new(base_url: &str) -> Result<Self, String> {
        Self::new_internal(base_url, false)
    }

    /// Creates an iOS session unconditionally backed by [`crate::AppleUrlSessionTransportQueue`]
    /// (used by the Linux-hosted Apple Transport Queue contract harness to exercise the exact
    /// iOS request/response/SSE queue against a real loopback backend).
    pub fn new_with_url_session_queue(base_url: &str) -> Result<Self, String> {
        Self::new_internal(base_url, true)
    }

    fn new_internal(base_url: &str, force_url_session_queue: bool) -> Result<Self, String> {
        let normalized_origin = validate_session_origin(base_url)?;
        let session_instance_id = SessionInstanceId::next();
        let mut app = AppState::default();
        let unlock_all = client_core::unlock_all_enabled();
        app.browser_observe.production_hard_off = !unlock_all;
        app.browser_observe.wipe();
        app.studio.wasm_enabled = unlock_all;

        let mobile_layout = MobileNavigationLayout {
            space_rail_orientation: SpaceRailOrientation::LeftVertical,
            space_rail_visible: true,
            channel_drawer_open: false,
            channel_drawer_edge: ChannelDrawerEdge::Left,
            right_panel_sheet_open: false,
        };

        let mut worker = if force_url_session_queue {
            IosTransportBackend::new_url_session_queue(
                normalized_origin.clone(),
                session_instance_id,
            )
        } else {
            IosTransportBackend::new(normalized_origin.clone(), session_instance_id)
        };
        worker.sync_session_epoch(app.session.scope.session_epoch);

        let parity_ctrl = crate::parity::IosParityController::new(normalized_origin.clone());
        let mut session = Self {
            base_url: normalized_origin,
            session_instance_id,
            app,
            mobile_layout,
            safe_area_insets: SafeAreaInsets::default(),
            sse_connected: false,
            observe_ws_connected: false,
            reauth_required: false,
            pending_reauth_on_resume: false,
            observe_wipe_count: 0,
            keychain_contract: IosKeychainContract::default(),
            available_models: Vec::new(),
            security_effects_generation: 0,
            pending_secret_store_purge: false,
            pending_full_kv_purge: false,
            pending_kv_purge_prefixes: Vec::new(),
            revoked_object_urls: Vec::new(),
            revoked_object_urls_overflowed: false,
            notices: Vec::new(),
            task_controls: BTreeMap::new(),
            parity: parity_ctrl,
            customization_v2: MobileCustomizationV2State::default_for_platform(MobilePlatform::Ios),
            last_capability_request: None,
            last_capability_receipt_expectation: None,
            last_capability_operation_id: None,
            next_capability_op_seq: 1,
            draft_identity: next_draft_identity(),
            dom_patch_tracker: MobileDomPatchTracker::default(),
            logged_out: false,
            sse_cancel_flag: Arc::new(AtomicBool::new(false)),
            observe_cancel_flag: Arc::new(AtomicBool::new(false)),
            active_observe_session_id: None,
            active_observe_subscription_id: None,
            active_observe_lease_id: None,
            worker,
        };
        session.sync_worker_attachment_fence();
        Ok(session)
    }

    /// Records throttled live render telemetry for an extension (R11-04).
    /// Background, low-power, and OS-stall frames are excluded from blaming extensions.
    pub fn record_render_telemetry(
        &mut self,
        extension_id: &str,
        render_ms: f32,
        is_background: bool,
        is_low_power: bool,
        is_os_stall: bool,
        now_ms: u64,
    ) -> serde_json::Value {
        let outcome = self.customization_v2.record_render_telemetry(
            extension_id,
            f64::from(render_ms),
            now_ms,
            is_background,
            is_low_power,
            is_os_stall,
        );
        serde_json::json!({
            "ok": true,
            "extensionId": extension_id,
            "recorded": matches!(outcome, client_theme::TelemetrySampleOutcome::Recorded(_)),
            "quarantined": self.customization_v2.watchdog.is_extension_quarantined(extension_id),
            "safeMode": self.customization_v2.watchdog.is_global_safe_mode()
                || self.customization_v2.safe_mode.active,
        })
    }

    /// Records per-extension phase-accurate render telemetry (`ir_or_html_ms`, `dom_apply_ms`,
    /// `frame_ms`) into `ExtensionWatchdog` without equal-split cross-blame (R12-05).
    #[allow(clippy::too_many_arguments)]
    pub fn record_render_phase_telemetry(
        &mut self,
        extension_id: &str,
        ir_or_html_ms: f32,
        dom_apply_ms: f32,
        frame_ms: f32,
        is_background: bool,
        is_low_power: bool,
        is_os_stall: bool,
        now_ms: u64,
    ) -> serde_json::Value {
        let timing = client_theme::ExtensionRenderPhaseTiming::new(
            f64::from(ir_or_html_ms),
            f64::from(dom_apply_ms),
            f64::from(frame_ms),
        );
        let outcome = self.customization_v2.record_render_phase_telemetry(
            extension_id,
            timing,
            now_ms,
            is_background,
            is_low_power,
            is_os_stall,
        );
        let quarantined = self
            .customization_v2
            .watchdog
            .is_extension_quarantined(extension_id);
        let safe_mode = self.customization_v2.watchdog.is_global_safe_mode()
            || self.customization_v2.safe_mode.active;
        serde_json::json!({
            "ok": true,
            "extensionId": extension_id,
            "outcome": outcome,
            "quarantined": quarantined,
            "safeMode": safe_mode,
        })
    }

    /// Returns the current transport identity envelope bound to this session instance.
    #[must_use]
    pub fn identity_envelope(&self) -> TransportIdentityEnvelope {
        self.worker
            .identity_envelope(self.session_instance_id, &self.base_url)
    }

    /// Canonical principal identity string for scope isolation.
    #[must_use]
    pub fn principal_identity(&self) -> Option<String> {
        let scope = &self.app.session.scope;
        let account = scope
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let workspace = scope
            .workspace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if account.is_none() && workspace.is_none() {
            return None;
        }
        let tenant = scope.tenant_id.as_deref().unwrap_or("-");
        Some(format!(
            "{}:{}:{}",
            tenant,
            account.unwrap_or("-"),
            workspace.unwrap_or("-")
        ))
    }

    /// Canonical workspace/space/channel/chat scope string for attachment fencing.
    #[must_use]
    pub fn workspace_scope_key(&self) -> String {
        match &self.app.navigation.section {
            PrimarySection::Space {
                space_id,
                channel_id,
            } => format!(
                "space:{}/channel:{}",
                space_id,
                channel_id.as_deref().unwrap_or("-")
            ),
            PrimarySection::PersonalChat {
                chat_id,
                channel_id,
            } => format!("chat:{chat_id}/channel:{channel_id}"),
            PrimarySection::Home => match self.app.chat.channel_id.as_deref() {
                Some(cid) => format!("home/channel:{cid}"),
                None => "home".to_owned(),
            },
            other => format!("section:{other:?}"),
        }
    }

    fn current_attachment_fence(&self) -> AttachmentScopeFence {
        AttachmentScopeFence {
            revocation_epoch: self.app.session.scope.revocation_epoch,
            principal_identity: self.principal_identity(),
            workspace_scope: self.workspace_scope_key(),
            draft_identity: self.draft_identity.clone(),
        }
    }

    fn dispatch_parity_action(&mut self, action: crate::parity::IosParityAction) -> Option<String> {
        if !self.is_authenticated_and_ready() {
            return Some("session must be server-verified before parity operations".to_owned());
        }
        self.parity.identity = self.identity_envelope();
        let res = self.parity.dispatch(action);
        if !res.accepted {
            return res.error;
        }
        let epoch = self.app.session.scope.session_epoch;
        for req in res.requests {
            if let Err(err) = self.worker.send(IosWorkerCommand::ParityHttpRequest {
                session_epoch: epoch,
                request: req,
            }) {
                return Some(err);
            }
        }
        None
    }

    fn sync_worker_attachment_fence(&mut self) {
        let fence = self.current_attachment_fence();
        self.worker.sync_attachment_fence(fence);
    }

    fn rotate_draft_identity(&mut self) {
        self.draft_identity = next_draft_identity();
        self.sync_worker_attachment_fence();
    }

    /// Captures an immutable [`AttachmentOperationSnapshot`] bound to the live session,
    /// transport, auth/revocation epochs, origin, principal, workspace/channel, and draft.
    /// Fails closed if the session is not server-verified and ready.
    pub fn capture_attachment_operation_snapshot(
        &self,
    ) -> Result<AttachmentOperationSnapshot, String> {
        if !self.is_authenticated_and_ready() {
            return Err(
                "session must be server-verified before capturing attachment snapshot".to_owned(),
            );
        }
        let identity = self.identity_envelope();
        Ok(AttachmentOperationSnapshot {
            session_instance_id: identity.session_instance_id.as_u64(),
            transport_instance_id: identity.transport_instance_id.as_u64(),
            session_epoch: self.app.session.scope.session_epoch,
            revocation_epoch: self.app.session.scope.revocation_epoch,
            backend_origin: self.base_url.clone(),
            principal_identity: self.principal_identity(),
            workspace_scope: self.workspace_scope_key(),
            draft_identity: self.draft_identity.clone(),
            attachment_operation_id: next_attachment_operation_id(),
        })
    }

    fn live_attachment_snapshot(
        &self,
        attachment_operation_id: u64,
    ) -> AttachmentOperationSnapshot {
        let identity = self.identity_envelope();
        AttachmentOperationSnapshot {
            session_instance_id: identity.session_instance_id.as_u64(),
            transport_instance_id: identity.transport_instance_id.as_u64(),
            session_epoch: self.app.session.scope.session_epoch,
            revocation_epoch: self.app.session.scope.revocation_epoch,
            backend_origin: self.base_url.clone(),
            principal_identity: self.principal_identity(),
            workspace_scope: self.workspace_scope_key(),
            draft_identity: self.draft_identity.clone(),
            attachment_operation_id,
        }
    }

    /// Computes minimal incremental DOM patch diffs since the last applied snapshot.
    pub fn compute_dom_patch(&mut self) -> MobileDomPatch {
        let snapshot = build_ios_dom_snapshot(self);
        self.dom_patch_tracker.diff_and_commit(snapshot)
    }

    /// Resets the incremental DOM patch tracker (e.g., on full WebView skeleton remount).
    pub fn reset_dom_patch_tracker(&mut self) {
        self.dom_patch_tracker.reset();
    }

    /// Returns the currently selected Space ID, if the active section is a Space.
    #[must_use]
    pub fn active_space_id(&self) -> Option<String> {
        match &self.app.navigation.section {
            PrimarySection::Space { space_id, .. } => Some(space_id.clone()),
            PrimarySection::Home
            | PrimarySection::PersonalChat { .. }
            | PrimarySection::Activity
            | PrimarySection::Studio
            | PrimarySection::Console
            | PrimarySection::Ntlint
            | PrimarySection::Marketplace
            | PrimarySection::Device => None,
        }
    }

    /// Captures a serializable snapshot of the current session and security invariants.
    #[must_use]
    pub fn snapshot(&self) -> IosSessionSnapshot {
        let uploaded_artifacts_count = self
            .app
            .chat
            .attachments
            .iter()
            .filter(|a| a.artifact_id.is_some())
            .count();
        let identity = self.identity_envelope();
        IosSessionSnapshot {
            base_url: self.base_url.clone(),
            session_instance_id: identity.session_instance_id.as_u64(),
            transport_instance_id: identity.transport_instance_id.as_u64(),
            form_factor: LayoutFormFactor::Mobile,
            auth_status: self.app.session.status.clone(),
            session_epoch: self.app.session.scope.session_epoch,
            revocation_epoch: self.app.session.scope.revocation_epoch,
            principal_identity: self.principal_identity(),
            workspace_scope: self.workspace_scope_key(),
            draft_identity: self.draft_identity.clone(),
            active_space_id: self.active_space_id(),
            active_channel_id: self
                .app
                .navigation
                .active_channel_id()
                .map(str::to_owned)
                .or_else(|| self.app.chat.channel_id.clone()),
            spaces_count: self.app.navigation.spaces.len(),
            message_count: self.app.chat.messages.len(),
            mobile_layout: self.mobile_layout.clone(),
            safe_area_insets: self.safe_area_insets,
            draft_text: self.app.chat.draft_text.clone(),
            ime_composing: self.app.chat.ime_guard.is_composing,
            attachments_count: self.app.chat.attachments.len(),
            uploaded_artifacts_count,
            approvals_count: self.app.activity.approvals.len(),
            sse_connected: self.sse_connected,
            observe_ws_connected: self.observe_ws_connected,
            observe_freshness: self.app.browser_observe.freshness,
            reauth_required: self.reauth_required,
            pending_reauth_on_resume: self.pending_reauth_on_resume,
            observe_wipe_count: self.observe_wipe_count,
            active_theme_id: self.app.active_theme.id.clone(),
            available_models: self.available_models.clone(),
            selected_model: self.app.chat.selected_model.clone(),
            task_controls: self.task_controls.clone(),
            active_thread_id: self.parity.active_thread_id.clone(),
            threads_count: self.parity.threads_by_channel.values().map(Vec::len).sum(),
            notes_count: self.parity.notes.len(),
            watches_count: self.parity.watches.len(),
            studio_releases_count: self.parity.studio.releases.len(),
            studio_cui_t18_guest_wasm_banned: self.parity.studio.cui_t18_guest_wasm_banned,
            security_invariants: IosSecurityInvariants {
                https_only: self.base_url.starts_with("https://"),
                observe_hard_off_default: true,
                observe_production_hard_off: self.app.browser_observe.production_hard_off,
                observe_read_only: self.app.browser_observe.is_read_only(),
                observe_has_frame: self.app.browser_observe.has_frame(),
                observe_frame_bytes_len: self.app.browser_observe.frame_bytes().len(),
                min_touch_target_pt: MIN_TOUCH_TARGET_PT,
                space_rail_orientation: self.mobile_layout.space_rail_orientation,
                channel_drawer_edge: self.mobile_layout.channel_drawer_edge,
                app_scheme: IOS_APP_SCHEME.to_string(),
                keychain: self.keychain_contract.clone(),
            },
        }
    }

    /// Renders the zero-React Rust-authored HTML shell for `aiagent-app://`.
    #[must_use]
    pub fn render_shell_html(&self) -> String {
        render_ios_shell_html_with_customization_v2(self, &self.customization_v2)
    }

    /// Renders the static local-scheme stylesheet served at `aiagent-app://shell/app.css`.
    #[must_use]
    pub fn render_shell_css(&self) -> String {
        render_ios_shell_css(self)
    }

    /// Renders the static local-scheme script served at `aiagent-app://shell/app.js`.
    #[must_use]
    pub fn render_shell_js() -> String {
        render_ios_shell_js()
    }

    fn enqueue_v2_http_request(
        &mut self,
        op: &str,
        method: &str,
        path: String,
        body_json: Option<String>,
        idempotency_key: Option<String>,
    ) -> Result<(), String> {
        let req = crate::parity::IosParityTransportRequest {
            identity: self.identity_envelope(),
            request_kind: format!("v2:{op}"),
            method: method.to_owned(),
            path,
            body_json,
            idempotency_key: idempotency_key.filter(|k| !k.trim().is_empty()),
        };
        self.worker.send(IosWorkerCommand::ParityHttpRequest {
            session_epoch: self.app.session.scope.session_epoch,
            request: req,
        })
    }

    fn reconcile_v2_http_response(
        &mut self,
        identity: &crate::routes::TransportIdentityEnvelope,
        op: &str,
        status: u16,
        body: &str,
    ) -> bool {
        if self.identity_envelope().verify_match(identity).is_err() {
            return false;
        }
        if !(200..300).contains(&status) {
            if op == "capability_v2_execute"
                && let Some(challenge) =
                    client_transport::customization_v2::parse_confirmation_challenge_from_error(
                        status, body,
                    )
            {
                let (payload, message_scope_key) = self
                    .last_capability_request
                    .as_ref()
                    .map(|(_, _, p, scope)| (p.clone(), scope.clone()))
                    .unwrap_or_else(|| (serde_json::json!({}), None));
                let session_epoch = message_scope_key
                    .as_ref()
                    .map(|s| s.session_epoch)
                    .unwrap_or(self.app.session.scope.session_epoch);
                let chat_id = message_scope_key.as_ref().map(|s| s.chat_id.clone());
                let message_id = message_scope_key.as_ref().map(|s| s.message_id.clone());
                let preview = challenge.confirmation_preview.as_ref().map(|p| {
                    client_core::ConfirmationPreview {
                        action_title: p.action_title.clone(),
                        summary: p.summary.clone(),
                        target: p.target.clone(),
                        destination: p.destination.clone(),
                        side_effects: p.side_effects.clone(),
                        risk_level: p.risk_level.clone(),
                        structured_fields: p
                            .structured_fields
                            .iter()
                            .map(|f| client_core::ConfirmationPreviewField {
                                label: f.label.clone(),
                                value: f.value.clone(),
                            })
                            .collect(),
                        capability_id: p.capability_id.clone(),
                        extension_id: p.extension_id.clone(),
                        payload_sha256: p.payload_sha256.clone(),
                    }
                });
                let stable_op_id = challenge
                    .operation_id
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| self.last_capability_operation_id.clone())
                    .unwrap_or_else(|| {
                        let seq = self.next_capability_op_seq;
                        self.next_capability_op_seq = self.next_capability_op_seq.saturating_add(1);
                        format!("ios-cap-op-{}-{seq}", self.app.session.scope.session_epoch)
                    });
                let pending =
                    client_mobile_shell::customization_v2::MobilePendingCapabilityConfirmation {
                        challenge_id: challenge.challenge_id.clone(),
                        extension_id: challenge.extension_id.clone(),
                        capability_id: challenge.capability_id.clone(),
                        release_id: challenge.release_id.clone(),
                        artifact_sha256: challenge.artifact_sha256.clone(),
                        payload_sha256: challenge.payload_sha256.clone(),
                        config_revision: challenge.config_revision,
                        revocation_epoch: challenge.revocation_epoch,
                        expires_at: challenge.expires_at.clone(),
                        summary: challenge.summary.clone(),
                        original_payload_json: payload.to_string(),
                        idempotency_key: stable_op_id.clone(),
                        session_epoch,
                        chat_id,
                        message_id,
                        confirmation_preview: preview,
                        auth_session_binding: challenge.auth_session_binding.clone(),
                        operation_id: Some(stable_op_id),
                        confirmation_generation: 0,
                    };
                match self.customization_v2.open_pending_confirmation(pending) {
                    Ok(_) => {
                        self.customization_v2.studio.status_message = format!(
                            "Trusted confirmation required for {}::{}",
                            challenge.extension_id, challenge.capability_id
                        );
                    }
                    Err(err) => {
                        self.customization_v2.studio.status_message = format!(
                            "Ignored concurrent confirmation for {}::{}: {err}",
                            challenge.extension_id, challenge.capability_id
                        );
                    }
                }
                return true;
            }
            if op == "capability_v2_confirm"
                && self.customization_v2.confirmation_guard.is_in_flight()
            {
                let gen_now = self.customization_v2.confirmation_guard.generation();
                let _ = self
                    .customization_v2
                    .confirmation_guard
                    .fail_in_flight(gen_now);
            }
            self.customization_v2.studio.status_message =
                format!("Server rejected {op} (HTTP {status})");
            return false;
        }
        let parsed: serde_json::Value = if body.trim().is_empty() {
            serde_json::json!({})
        } else {
            match serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => {
                    self.customization_v2.studio.status_message =
                        format!("Invalid server JSON for {op}");
                    return false;
                }
            }
        };
        let release_obj = parsed
            .get("release")
            .filter(|v| v.is_object())
            .unwrap_or(&parsed);

        if let Some(rev) = parsed
            .get("config_revision")
            .or_else(|| parsed.get("configRevision"))
            .or_else(|| release_obj.get("configRevision"))
            .and_then(serde_json::Value::as_u64)
        {
            self.customization_v2.config_revision = rev;
        }
        if let Some(epoch) = parsed
            .get("revocation_epoch")
            .or_else(|| parsed.get("revocationEpoch"))
            .or_else(|| release_obj.get("revocationEpoch"))
            .and_then(serde_json::Value::as_u64)
        {
            self.customization_v2.revocation_epoch = epoch;
        }

        let extracted_release_id = release_obj
            .get("releaseId")
            .or_else(|| release_obj.get("release_id"))
            .or_else(|| release_obj.get("id"))
            .or_else(|| release_obj.get("draftId"))
            .or_else(|| release_obj.get("draft_id"))
            .or_else(|| parsed.get("releaseId"))
            .or_else(|| parsed.get("release_id"))
            .or_else(|| parsed.get("draftId"))
            .or_else(|| parsed.get("draft_id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let extracted_sha = release_obj
            .get("artifactSha256")
            .or_else(|| release_obj.get("artifact_sha256"))
            .or_else(|| parsed.get("artifactSha256"))
            .or_else(|| parsed.get("artifact_sha256"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let extracted_caps: Option<Vec<String>> = release_obj
            .get("permissions")
            .or_else(|| release_obj.get("requestedCapabilities"))
            .or_else(|| parsed.get("permissions"))
            .or_else(|| parsed.get("requestedCapabilities"))
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });

        let extracted_ext_id = release_obj
            .get("extensionId")
            .or_else(|| release_obj.get("extension_id"))
            .or_else(|| parsed.get("extensionId"))
            .or_else(|| parsed.get("extension_id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        if let Some(sha) = extracted_sha.as_ref() {
            self.customization_v2.studio.artifact_sha256 = Some(sha.clone());
        }
        if let Some(caps) = extracted_caps {
            self.customization_v2.studio.requested_capabilities = caps;
        }
        if let Some(ext_id) = extracted_ext_id.as_deref()
            && let Some(ext) = self
                .customization_v2
                .extensions
                .iter_mut()
                .find(|e| e.extension_id == ext_id)
        {
            if let Some(rel) = extracted_release_id.as_ref() {
                ext.active_release_id = Some(rel.clone());
            }
            if let Some(sha) = extracted_sha.as_ref() {
                ext.artifact_sha256 = Some(sha.clone());
            }
        }

        match op {
            "studio_v2_generate" | "studio_v2_patch" => {
                if let Some(rel) = extracted_release_id {
                    self.customization_v2.studio.base_release_id = Some(rel.clone());
                    self.customization_v2.studio.status_message =
                        format!("Server draft ready: {rel}");
                }
            }
            "studio_v2_approve" => {
                let draft = extracted_release_id.as_deref().unwrap_or("draft");
                if let Some(rel) = extracted_release_id.as_ref() {
                    self.customization_v2.studio.base_release_id = Some(rel.clone());
                }
                self.customization_v2.studio.status_message =
                    format!("Server approved draft: {draft}");
            }
            "studio_v2_activate" => {
                if parsed.get("contributions").is_some()
                    || parsed.get("themeOverrides").is_some()
                    || parsed.get("loadReferenceExtensions").is_some()
                    || parsed.get("extensions").is_some()
                {
                    let _ = self.customization_v2.apply_json_payload(body);
                }
                let rel = extracted_release_id.as_deref().unwrap_or("active");
                self.customization_v2.studio.base_release_id = Some(rel.to_owned());
                if let Some(ext_id) = extracted_ext_id.as_deref()
                    && let Some(ext) = self
                        .customization_v2
                        .extensions
                        .iter_mut()
                        .find(|e| e.extension_id == ext_id)
                {
                    ext.active_release_id = Some(rel.to_owned());
                    if let Some(sha) = extracted_sha.as_ref() {
                        ext.artifact_sha256 = Some(sha.clone());
                    }
                    ext.enabled = true;
                }
                self.customization_v2.studio.status_message =
                    format!("Server activated release: {rel}");
            }
            "studio_v2_rollback" => {
                if parsed.get("contributions").is_some()
                    || parsed.get("themeOverrides").is_some()
                    || parsed.get("loadReferenceExtensions").is_some()
                    || parsed.get("extensions").is_some()
                {
                    let _ = self.customization_v2.apply_json_payload(body);
                }
                self.customization_v2.exit_safe_mode();
                let rel = extracted_release_id.as_deref().unwrap_or("lkg");
                self.customization_v2.studio.status_message =
                    format!("Server rolled back to LKG release: {rel}");
            }
            "extension_v2_toggle" => {
                let ext_id = extracted_ext_id.as_deref().unwrap_or_default();
                let enabled = parsed
                    .get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                for contrib in &mut self.customization_v2.contributions {
                    if contrib.extension_id == ext_id {
                        contrib.enabled = enabled;
                    }
                }
                for ext in &mut self.customization_v2.extensions {
                    if ext.extension_id == ext_id {
                        ext.enabled = enabled;
                    }
                }
                self.customization_v2.studio.status_message = format!(
                    "Server toggled {ext_id}: {}",
                    if enabled { "enabled" } else { "disabled" }
                );
            }
            "extension_v2_revoke" => {
                let ext_id = extracted_ext_id.as_deref().unwrap_or_default();
                self.customization_v2
                    .contributions
                    .retain(|c| c.extension_id != ext_id);
                self.customization_v2
                    .extensions
                    .retain(|e| e.extension_id != ext_id);
                self.customization_v2.studio.status_message =
                    format!("Server revoked extension: {ext_id}");
            }
            "extension_v2_quarantine" => {
                let ext_id = extracted_ext_id.as_deref().unwrap_or_default();
                for ext in &mut self.customization_v2.extensions {
                    if ext.extension_id == ext_id {
                        ext.enabled = false;
                        ext.quarantined = true;
                    }
                }
                for contrib in &mut self.customization_v2.contributions {
                    if contrib.extension_id == ext_id {
                        contrib.enabled = false;
                    }
                }
                self.customization_v2.studio.status_message =
                    format!("Quarantined extension: {ext_id}");
            }
            "extension_v2_recover" => {
                let ext_id = extracted_ext_id.as_deref().unwrap_or_default();
                for ext in &mut self.customization_v2.extensions {
                    if ext.extension_id == ext_id {
                        ext.enabled = true;
                        ext.quarantined = false;
                    }
                }
                for contrib in &mut self.customization_v2.contributions {
                    if contrib.extension_id == ext_id {
                        contrib.enabled = true;
                    }
                }
                self.customization_v2.studio.status_message =
                    format!("Recovered extension: {ext_id}");
            }
            "extension_v2_uninstall" => {
                if let Some(epoch) = parsed
                    .get("revocationEpoch")
                    .and_then(serde_json::Value::as_u64)
                {
                    self.customization_v2.revocation_epoch =
                        self.customization_v2.revocation_epoch.max(epoch);
                }
                let ext_id = parsed
                    .get("uninstalled")
                    .and_then(serde_json::Value::as_str)
                    .or(extracted_ext_id.as_deref())
                    .unwrap_or_default()
                    .to_owned();
                if !ext_id.is_empty() {
                    self.customization_v2.purge_extension_local_state(&ext_id);
                }
                self.customization_v2.studio.status_message =
                    format!("Uninstalled extension: {ext_id}");
            }
            "marketplace_v2_list" | "marketplace_v2_search" => {
                let count = self
                    .customization_v2
                    .apply_marketplace_packages_json(&parsed);
                self.customization_v2.studio.status_message =
                    format!("Loaded {count} marketplace package(s)");
            }
            "marketplace_v2_install" => {
                let pkg_id = parsed
                    .get("packageId")
                    .or_else(|| parsed.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("package");
                let ext_id = parsed
                    .get("extensionId")
                    .and_then(serde_json::Value::as_str)
                    .or(extracted_ext_id.as_deref());
                for pkg in &mut self.customization_v2.marketplace_packages {
                    if pkg.package_id == pkg_id || ext_id.is_some_and(|e| pkg.extension_id == e) {
                        pkg.installed = true;
                    }
                }
                self.customization_v2.studio.status_message =
                    format!("Installed marketplace package: {pkg_id}");
            }
            "marketplace_v2_publish" => {
                self.customization_v2.studio.status_message =
                    "Published release to marketplace".to_owned();
            }
            "release_v2_export" => {
                self.customization_v2.studio.status_message =
                    format!("Exported release bundle ({} bytes)", body.len());
            }
            "release_v2_import" => {
                let rel_obj = parsed.get("release").unwrap_or(&parsed);
                if let Some(rid) = rel_obj
                    .get("releaseId")
                    .or_else(|| rel_obj.get("id"))
                    .and_then(serde_json::Value::as_str)
                {
                    self.customization_v2.studio.base_release_id = Some(rid.to_owned());
                }
                if let Some(sha) = rel_obj
                    .get("artifactSha256")
                    .and_then(serde_json::Value::as_str)
                {
                    self.customization_v2.studio.artifact_sha256 = Some(sha.to_owned());
                }
                self.customization_v2.studio.status_message =
                    "Imported signed release bundle".to_owned();
            }
            "kv_v2_list" => {
                let ext_id = parsed
                    .get("extensionId")
                    .and_then(serde_json::Value::as_str)
                    .or(extracted_ext_id.as_deref())
                    .unwrap_or_default()
                    .to_owned();
                let count = self
                    .customization_v2
                    .apply_kv_entries_json(&ext_id, &parsed);
                self.customization_v2.studio.status_message =
                    format!("Loaded {count} KV entries for {ext_id}");
            }
            "kv_v2_get" | "kv_v2_put" => {
                self.customization_v2.studio.status_message = format!("Completed {op}");
            }
            "kv_v2_delete" => {
                let ext_id = parsed
                    .get("extensionId")
                    .and_then(serde_json::Value::as_str)
                    .or(extracted_ext_id.as_deref())
                    .unwrap_or_default();
                let key = parsed
                    .get("key")
                    .or_else(|| parsed.get("storageKey"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if !ext_id.is_empty() && !key.is_empty() {
                    self.customization_v2
                        .extension_kv_entries
                        .retain(|e| !(e.extension_id == ext_id && e.key == key));
                }
                self.customization_v2.studio.status_message =
                    format!("Deleted KV key {ext_id}/{key}");
            }
            "kv_v2_purge" => {
                let ext_id = parsed
                    .get("extensionId")
                    .and_then(serde_json::Value::as_str)
                    .or(extracted_ext_id.as_deref())
                    .unwrap_or_default();
                if !ext_id.is_empty() {
                    self.customization_v2
                        .extension_kv_entries
                        .retain(|e| e.extension_id != ext_id);
                    self.customization_v2.extension_data_models.remove(ext_id);
                }
                self.customization_v2.studio.status_message =
                    format!("Purged KV storage for {ext_id}");
            }
            "compose_v2_preview"
            | "capability_v2_reconcile"
            | "reference_v2_list"
            | "release_v2_list"
            | "release_v2_create" => {
                self.customization_v2.studio.status_message = format!("Completed {op}");
            }
            "sync_v2" => {
                if parsed.get("contributions").is_some()
                    || parsed.get("themeOverrides").is_some()
                    || parsed.get("loadReferenceExtensions").is_some()
                    || parsed.get("safeMode").is_some()
                    || parsed.get("extensions").is_some()
                {
                    let _ = self.customization_v2.apply_json_payload(body);
                }
                self.customization_v2.studio.status_message = format!(
                    "Synced v2 config revision {}",
                    self.customization_v2.config_revision
                );
            }
            "lkg_v2_promote" => {
                let rel = extracted_release_id.as_deref().unwrap_or("lkg");
                self.customization_v2.studio.status_message =
                    format!("Server promoted LKG release: {rel}");
            }
            "capability_v2_confirm" => {
                let gen_now = self.customization_v2.confirmation_guard.generation();
                if let Some(token) = parsed
                    .get("confirmationToken")
                    .or_else(|| parsed.get("confirmation_token"))
                    .and_then(serde_json::Value::as_str)
                    && let Ok(pending) =
                        self.customization_v2.complete_pending_confirmation(gen_now)
                {
                    let stable_op_id = parsed
                        .get("operationId")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| pending.stable_operation_id().to_owned());
                    self.last_capability_operation_id = Some(stable_op_id.clone());
                    let retry_payload: serde_json::Value =
                        serde_json::from_str(&pending.original_payload_json)
                            .unwrap_or_else(|_| serde_json::json!({}));
                    let retry_body = serde_json::json!({
                        "extensionId": pending.extension_id,
                        "capabilityId": pending.capability_id,
                        "releaseSha256": pending.artifact_sha256,
                        "artifactSha256": pending.artifact_sha256,
                        "configRevision": pending.config_revision,
                        "revocationEpoch": pending.revocation_epoch,
                        "payload": retry_payload,
                        "confirmationToken": token,
                        "idempotencyKey": stable_op_id,
                    })
                    .to_string();
                    let scope_opt = pending.message_id.clone().map(|mid| {
                        client_ui_model::MessageExtensionScopeKey::new(
                            pending.session_epoch,
                            pending
                                .chat_id
                                .clone()
                                .unwrap_or_else(|| "default".to_owned()),
                            mid,
                        )
                    });
                    self.last_capability_request = Some((
                        pending.extension_id.clone(),
                        pending.capability_id.clone(),
                        retry_payload,
                        scope_opt,
                    ));
                    let _ = self.enqueue_v2_http_request(
                        "capability_v2_execute",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_EXECUTE
                            .to_owned(),
                        Some(retry_body),
                        (!stable_op_id.is_empty()).then_some(stable_op_id),
                    );
                    self.customization_v2.studio.status_message = format!(
                        "Confirmed capability {}; re-executing with single-use token",
                        pending.capability_id
                    );
                }
            }
            "capability_v2_receipt" => {
                let Some((exp_key, exp_ext)) = self.last_capability_receipt_expectation.as_ref()
                else {
                    self.customization_v2.studio.status_message =
                        "Capability receipt rejected (fail-closed): no pending receipt expectation"
                            .to_owned();
                    return false;
                };
                match client_transport::verify_capability_receipt_json(&parsed, exp_key, exp_ext) {
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::CommittedSuccess {
                        ..
                    }) => {
                        self.customization_v2.studio.status_message =
                            "Capability receipt verified: COMMITTED_SUCCESS".to_owned();
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::CommittedFailure {
                        reason,
                        ..
                    }) => {
                        self.customization_v2.studio.status_message =
                            format!("Capability receipt verified: COMMITTED_FAILURE ({reason})");
                    }
                    Ok(
                        client_transport::VerifiedCapabilityReceiptOutcome::ReconciledNotExecuted {
                            reason,
                        },
                    ) => {
                        self.customization_v2.studio.status_message = format!(
                            "Capability receipt verified: RECONCILED_NOT_EXECUTED ({reason})"
                        );
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::InProgress) => {
                        self.customization_v2.studio.status_message =
                            "Capability receipt status: IN_PROGRESS (locked)".to_owned();
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::OutcomeUnknown {
                        reason,
                    }) => {
                        self.customization_v2.studio.status_message =
                            format!("Capability receipt status: OUTCOME_UNKNOWN ({reason})");
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::NotFoundOrExpired {
                        status,
                    }) => {
                        self.customization_v2.studio.status_message =
                            format!("Capability receipt status: {status} (locked)");
                    }
                    Err(err) => {
                        self.customization_v2.studio.status_message = format!(
                            "Capability receipt verification rejected (fail-closed): {err}"
                        );
                        return false;
                    }
                }
            }
            "capability_v2_execute" => {
                let gen_now = self.customization_v2.confirmation_guard.generation();
                let _ = self.customization_v2.complete_pending_confirmation(gen_now);
                let cap = parsed
                    .get("capabilityId")
                    .or_else(|| parsed.get("capability"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("capability");
                let result_val = parsed.get("result").unwrap_or(&parsed);
                if let Some((ext_id, req_cap, _, scope_opt)) = self.last_capability_request.clone()
                {
                    let mut scoped_tmp: BTreeMap<
                        client_ui_model::MessageExtensionScopeKey,
                        BTreeMap<String, serde_json::Value>,
                    > = BTreeMap::new();
                    {
                        let model = self
                            .customization_v2
                            .extension_data_models
                            .entry(ext_id.clone())
                            .or_default();
                        let _ = client_core::apply_capability_result_to_bindings(
                            &ext_id,
                            &req_cap,
                            result_val,
                            model,
                            &mut scoped_tmp,
                            scope_opt.as_ref(),
                        );
                    }
                    for (scope_key, kv) in scoped_tmp {
                        for (k, v) in kv {
                            self.customization_v2.set_message_scoped_binding(
                                &ext_id,
                                scope_key.session_epoch,
                                &scope_key.chat_id,
                                &scope_key.message_id,
                                k,
                                v,
                            );
                        }
                    }
                }
                self.customization_v2.studio.status_message =
                    format!("Server executed capability: {cap}");
            }
            _ => {}
        }
        true
    }

    /// Polls queued HTTP/SSE requests for execution by Swift `URLSession`.
    pub fn poll_transport_requests(&mut self) -> IosPollTransportRequestsResponse {
        self.worker.poll_transport_requests()
    }

    /// Submits a raw HTTP response from Swift `URLSession` into Rust.
    pub fn submit_transport_response(
        &mut self,
        resp: IosTransportResponse,
    ) -> IosTransportSubmitResult {
        self.worker.submit_transport_response(resp)
    }

    /// Submits a raw SSE chunk / lifecycle update from Swift `URLSessionDataDelegate` into Rust.
    pub fn submit_sse_chunk(&mut self, sse: IosSseChunk) -> IosTransportSubmitResult {
        self.worker.submit_sse_chunk(sse)
    }

    pub(crate) fn cancel_active_sse_stream(&mut self) {
        self.sse_cancel_flag.store(true, Ordering::SeqCst);
        self.sse_connected = false;
        self.worker.cancel_sse_streams();
    }

    pub(crate) fn cancel_all_transport(&mut self) {
        self.sse_cancel_flag.store(true, Ordering::SeqCst);
        self.sse_connected = false;
        self.worker.cancel_all_in_flight();
    }

    fn is_authenticated_and_ready(&self) -> bool {
        !self.logged_out
            && !self.reauth_required
            && matches!(self.app.session.status, AuthStatus::Authenticated)
    }

    fn start_real_sse_stream(
        &mut self,
        session_epoch: u64,
        channel_id: String,
        last_event_id: Option<String>,
    ) {
        if !self.is_authenticated_and_ready() {
            return;
        }
        self.cancel_active_sse_stream();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.sse_cancel_flag = Arc::clone(&cancel_flag);
        let _ = self.worker.send(IosWorkerCommand::ConnectSse {
            session_epoch,
            channel_id,
            last_event_id,
            revocation_epoch: self.app.session.scope.revocation_epoch,
            cancel_flag,
        });
    }

    fn execute_effects(&mut self, effects: &[Effect], now_ms: u64) {
        for effect in effects {
            match effect {
                Effect::CancelAllInFlightRequests { .. } => {
                    self.cancel_all_transport();
                }
                Effect::CloseSseStream => {
                    self.cancel_active_sse_stream();
                }
                Effect::CloseBrowserObserveSocket => {
                    self.observe_cancel_flag.store(true, Ordering::SeqCst);
                    self.observe_ws_connected = false;
                    self.active_observe_subscription_id = None;
                    self.active_observe_lease_id = None;
                    self.app.browser_observe.wipe();
                }
                Effect::FetchChannelMessages {
                    session_epoch,
                    channel_id,
                    before,
                    after,
                    ..
                } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(IosWorkerCommand::FetchMessages {
                            session_epoch: *session_epoch,
                            channel_id: channel_id.clone(),
                            before: before.clone(),
                            after: after.clone(),
                        });
                    }
                }
                Effect::PurgeSecretStore => {
                    self.pending_secret_store_purge = true;
                    self.security_effects_generation =
                        self.security_effects_generation.saturating_add(1);
                }
                Effect::PurgeKvPrefix { prefix } => {
                    self.enqueue_kv_purge_prefix(prefix);
                }
                Effect::RevokeObjectUrls { urls } => {
                    self.enqueue_revoked_object_urls(urls);
                }
                Effect::PostMessage {
                    session_epoch,
                    channel_id,
                    content,
                    model,
                    artifact_ids,
                    idempotency_key,
                    logical_op_id,
                    ..
                } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(IosWorkerCommand::SendMessage {
                            session_epoch: *session_epoch,
                            channel_id: channel_id.clone(),
                            content: content.clone(),
                            model: model.clone(),
                            artifact_ids: artifact_ids.clone(),
                            idempotency_key: idempotency_key.clone(),
                            logical_op_id: logical_op_id.clone(),
                        });
                    }
                }
                Effect::CreatePersonalChatAndPostMessage {
                    session_epoch,
                    chat_id,
                    channel_id,
                    content,
                    model,
                    artifact_ids,
                    idempotency_key,
                    logical_op_id,
                } => {
                    if self.is_authenticated_and_ready() {
                        let _ =
                            self.worker
                                .send(IosWorkerCommand::CreatePersonalChatAndSendMessage {
                                    session_epoch: *session_epoch,
                                    chat_id: chat_id.clone(),
                                    channel_id: channel_id.clone(),
                                    content: content.clone(),
                                    model: model.clone(),
                                    artifact_ids: artifact_ids.clone(),
                                    idempotency_key: idempotency_key.clone(),
                                    logical_op_id: logical_op_id.clone(),
                                });
                    }
                }
                Effect::ConnectSseStream {
                    session_epoch,
                    channel_id,
                    last_event_id,
                } => {
                    if self.is_authenticated_and_ready() {
                        self.start_real_sse_stream(
                            *session_epoch,
                            channel_id.clone(),
                            last_event_id.clone(),
                        );
                    }
                }
                Effect::PostApprovalDecision {
                    session_epoch,
                    approval_id,
                    decision,
                    request_sha256,
                    record_version,
                    goal_revision,
                    idempotency_key,
                    logical_op_id,
                } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(IosWorkerCommand::SubmitApprovalDecision {
                            session_epoch: *session_epoch,
                            approval_id: approval_id.clone(),
                            decision: decision.clone(),
                            request_sha256: request_sha256.clone(),
                            record_version: *record_version,
                            goal_revision: *goal_revision,
                            idempotency_key: idempotency_key.clone(),
                            logical_op_id: logical_op_id.clone(),
                            now_ms,
                        });
                    }
                }
                Effect::ReloadFullSnapshot { session_epoch, .. } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(IosWorkerCommand::LoadWorkspace {
                            session_epoch: *session_epoch,
                        });
                        if let Some(ch_id) = self
                            .app
                            .navigation
                            .active_channel_id()
                            .map(str::to_owned)
                            .or_else(|| self.app.chat.channel_id.clone())
                        {
                            let _ = self.worker.send(IosWorkerCommand::FetchMessages {
                                session_epoch: *session_epoch,
                                channel_id: ch_id,
                                before: None,
                                after: None,
                            });
                        }
                    }
                }
                Effect::PersistStudioRelease { draft_id, .. } => {
                    if self.app.studio.wasm_enabled && !client_core::unlock_all_enabled() {
                        self.notices.push(format!(
                            "CUI-T18 dynamic Guest WASM ban: Studio release '{draft_id}' blocked on iOS"
                        ));
                    } else if self.is_authenticated_and_ready() {
                        let res =
                            self.parity
                                .dispatch(crate::parity::IosParityAction::StudioGenerate {
                                    tier: "client-ui".to_owned(),
                                    prompt: format!("declarative-release:{draft_id}"),
                                });
                        for req in res.requests {
                            let _ = self.worker.send(IosWorkerCommand::ParityHttpRequest {
                                session_epoch: self.app.session.scope.session_epoch,
                                request: req,
                            });
                        }
                    }
                }
                Effect::RollbackStudioToLkg {
                    session_epoch,
                    release_id,
                } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(IosWorkerCommand::RollbackStudioToLkg {
                            session_epoch: *session_epoch,
                            release_id: release_id.clone(),
                        });
                    }
                }
                Effect::FetchRemoteDevices { .. }
                | Effect::FetchRemoteDeviceDetail { .. }
                | Effect::StartRemoteDevicePairing { .. }
                | Effect::ApproveRemoteDevicePairing { .. }
                | Effect::ControlRemoteDevice { .. }
                | Effect::UpdateRemoteDeviceConsent { .. }
                | Effect::SubmitRemoteDeviceTask { .. } => {
                    // Server-mediated /v1/devices/* REST management (no direct local IPC).
                }
                Effect::EmitNotice { message } => {
                    if self.notices.len() >= 64 {
                        self.notices.remove(0);
                    }
                    self.notices.push(message.clone());
                }
            }
        }
    }

    /// Handles iOS `.background` lifecycle transition:
    /// - Cancels all in-flight HTTP & SSE requests immediately and advances generation fence
    /// - Disconnects SSE and Observe WebSocket immediately
    /// - Immediately wipes Observe frame/texture buffer and metadata
    /// - Requires server re-verification upon next `.active` resume
    pub fn on_background(&mut self) -> IosLifecycleReport {
        let _ = reduce(&mut self.app, Action::AppBackgrounded);
        let _ = reduce(
            &mut self.app,
            Action::AppVisibilityChanged { visible: false },
        );

        self.cancel_all_transport();
        self.observe_cancel_flag.store(true, Ordering::SeqCst);
        self.observe_ws_connected = false;
        self.active_observe_subscription_id = None;
        self.active_observe_lease_id = None;
        self.app.browser_observe.wipe();
        self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
        self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
        self.pending_reauth_on_resume = true;
        self.reauth_required = true;
        self.rotate_draft_identity();
        self.worker.cleanup_all_staged_files();

        IosLifecycleReport {
            event: "background".to_string(),
            sse_connected: self.sse_connected,
            observe_ws_connected: self.observe_ws_connected,
            observe_frame_wiped: !self.app.browser_observe.has_frame()
                && self.app.browser_observe.frame_bytes().is_empty(),
            observe_frame_bytes_len: self.app.browser_observe.frame_bytes().len(),
            observe_production_hard_off: self.app.browser_observe.production_hard_off,
            reauth_required: self.reauth_required,
            pending_reauth_on_resume: self.pending_reauth_on_resume,
            observe_wipe_count: self.observe_wipe_count,
        }
    }

    /// Handles iOS `.active` resume lifecycle transition:
    /// - Marks surface visible in `client-core`
    /// - Keeps SSE and Observe WS disconnected fail-closed until `GET /v1/auth/session` 200 OK completes
    /// - Requires re-authorization (`reauth_required = true`)
    pub fn on_resume(&mut self) -> IosLifecycleReport {
        let _ = reduce(
            &mut self.app,
            Action::AppVisibilityChanged { visible: true },
        );

        self.cancel_active_sse_stream();
        self.observe_ws_connected = false;
        self.reauth_required = true;
        if matches!(self.app.session.status, AuthStatus::Authenticated) {
            self.app.session.status = AuthStatus::NeedsReauth {
                reason: "ios_resume_reauth_required".to_owned(),
            };
        }

        IosLifecycleReport {
            event: "resume".to_string(),
            sse_connected: self.sse_connected,
            observe_ws_connected: self.observe_ws_connected,
            observe_frame_wiped: !self.app.browser_observe.has_frame()
                && self.app.browser_observe.frame_bytes().is_empty(),
            observe_frame_bytes_len: self.app.browser_observe.frame_bytes().len(),
            observe_production_hard_off: self.app.browser_observe.production_hard_off,
            reauth_required: self.reauth_required,
            pending_reauth_on_resume: self.pending_reauth_on_resume,
            observe_wipe_count: self.observe_wipe_count,
        }
    }

    /// Triggers real server session verification (`GET /v1/auth/session`) with Keychain credentials.
    pub fn verify_session_with_server(
        &mut self,
        bearer_token: Option<String>,
        session_cookie: Option<String>,
        csrf_token: Option<String>,
    ) -> IosDispatchResponse {
        let has_cred = bearer_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || session_cookie
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !has_cred {
            return IosDispatchResponse {
                ok: false,
                error: Some("credentials required for server session verification".to_owned()),
                navigation_allowed: None,
                surface_valid: None,
                attachment_operation_snapshot: None,
                effect_count: 0,
                state: self.snapshot(),
            };
        }
        self.logged_out = false;
        self.app.session.status = AuthStatus::Authenticating;
        let epoch = self.app.session.scope.session_epoch;
        self.worker.sync_session_epoch(epoch);
        if let Err(err) = self.worker.send(IosWorkerCommand::VerifySession {
            bearer_token,
            session_cookie,
            csrf_token,
            session_epoch: epoch,
        }) {
            return IosDispatchResponse {
                ok: false,
                error: Some(err),
                navigation_allowed: None,
                surface_valid: None,
                attachment_operation_snapshot: None,
                effect_count: 0,
                state: self.snapshot(),
            };
        }
        IosDispatchResponse {
            ok: true,
            error: None,
            navigation_allowed: None,
            surface_valid: None,
            attachment_operation_snapshot: None,
            effect_count: 1,
            state: self.snapshot(),
        }
    }

    /// Dispatches a JSON-encoded [`IosAction`] and returns a structured [`IosDispatchResponse`].
    pub fn dispatch_json(&mut self, action_json: &str) -> IosDispatchResponse {
        let action: IosAction = match serde_json::from_str(action_json) {
            Ok(parsed) => parsed,
            Err(err) => {
                return IosDispatchResponse {
                    ok: false,
                    error: Some(format!("invalid action JSON: {err}")),
                    navigation_allowed: None,
                    surface_valid: None,
                    attachment_operation_snapshot: None,
                    effect_count: 0,
                    state: self.snapshot(),
                };
            }
        };

        let mut effects: Vec<Effect> = Vec::new();
        let mut extra_effects_count: usize = 0;
        let mut navigation_allowed: Option<bool> = None;
        let mut surface_valid: Option<bool> = None;
        let mut attachment_operation_snapshot: Option<AttachmentOperationSnapshot> = None;
        let mut error: Option<String> = None;

        match action {
            IosAction::GetState => {}
            IosAction::LoginWithToken { token } => {
                if token.trim().is_empty() {
                    error = Some("login token cannot be empty".to_owned());
                } else {
                    self.logged_out = false;
                    self.app.session.status = AuthStatus::Authenticating;
                    let epoch = self.app.session.scope.session_epoch;
                    self.worker.sync_session_epoch(epoch);
                    if let Err(err) = self.worker.send(IosWorkerCommand::LoginWithToken {
                        token,
                        session_epoch: epoch,
                    }) {
                        error = Some(err);
                    }
                }
            }
            IosAction::VerifySessionWithServer {
                bearer_token,
                session_cookie,
                csrf_token,
            } => {
                return self.verify_session_with_server(bearer_token, session_cookie, csrf_token);
            }
            IosAction::LoadWorkspace => {
                if !self.is_authenticated_and_ready() {
                    error =
                        Some("session must be server-verified before loading workspace".to_owned());
                } else if let Err(err) = self.worker.send(IosWorkerCommand::LoadWorkspace {
                    session_epoch: self.app.session.scope.session_epoch,
                }) {
                    error = Some(err);
                }
            }
            IosAction::FetchMessages {
                channel_id,
                before,
                after,
            } => {
                if !self.is_authenticated_and_ready() {
                    error =
                        Some("session must be server-verified before fetching messages".to_owned());
                } else if let Err(err) = self.worker.send(IosWorkerCommand::FetchMessages {
                    session_epoch: self.app.session.scope.session_epoch,
                    channel_id,
                    before,
                    after,
                }) {
                    error = Some(err);
                }
            }
            IosAction::SelectModel { model } => {
                effects = reduce(&mut self.app, Action::SelectModel { model });
            }
            IosAction::UploadAttachment {
                local_id,
                filename,
                mime_type,
                byte_length,
                content_base64,
                sha256,
            } => {
                if !self.is_authenticated_and_ready() {
                    error = Some(
                        "session must be server-verified before uploading attachments".to_owned(),
                    );
                } else {
                    let draft = AttachmentDraft {
                        local_id: local_id.clone(),
                        file_name: filename.clone(),
                        media_type: mime_type.clone(),
                        byte_length,
                        sha256: Some(sha256.clone()),
                        upload_id: None,
                        artifact_id: None,
                        progress_bytes: 0,
                        status: AttachmentUploadStatus::Uploading,
                        preview_object_url: None,
                    };
                    let _ = reduce(&mut self.app, Action::AddAttachmentDraft { draft });
                    if let Err(err) = self.worker.send(IosWorkerCommand::UploadAttachment {
                        session_epoch: self.app.session.scope.session_epoch,
                        local_id,
                        filename,
                        mime_type,
                        byte_length,
                        content_base64,
                        sha256,
                    }) {
                        error = Some(err);
                    }
                }
            }
            IosAction::CaptureAttachmentOperationSnapshot => {
                match self.capture_attachment_operation_snapshot() {
                    Ok(snap) => {
                        attachment_operation_snapshot = Some(snap);
                    }
                    Err(err) => {
                        error = Some(err);
                    }
                }
            }
            IosAction::StartChunkedAttachmentUpload {
                local_id,
                filename,
                mime_type,
                byte_length,
                sha256,
                file_path,
                chunk_size,
                chunk_sha256s,
                operation_snapshot,
            } => {
                let resolved_chunk_size = chunk_size
                    .unwrap_or(DEFAULT_ATTACHMENT_CHUNK_BYTES)
                    .clamp(1, MAX_ATTACHMENT_CHUNK_BYTES);
                let expected_chunks = byte_length.div_ceil(resolved_chunk_size as u64) as usize;
                if !self.is_authenticated_and_ready() {
                    cleanup_staged_attachment_file(&file_path);
                    error = Some(
                        "session must be server-verified before uploading attachments".to_owned(),
                    );
                } else if byte_length == 0 || byte_length > MAX_ATTACHMENT_BYTES {
                    cleanup_staged_attachment_file(&file_path);
                    error = Some(format!(
                        "attachment byte_length must be 1..={MAX_ATTACHMENT_BYTES} bytes (25 MiB cap)"
                    ));
                } else if file_path.trim().is_empty() || file_path.chars().any(char::is_control) {
                    error = Some("invalid attachment file_path".to_owned());
                } else if chunk_sha256s.len() != expected_chunks
                    || chunk_sha256s.iter().any(|h| h.trim().len() != 64)
                {
                    cleanup_staged_attachment_file(&file_path);
                    error = Some(format!(
                        "chunk_sha256s count ({}) must equal expected chunks ({expected_chunks}) with 64-hex digests",
                        chunk_sha256s.len()
                    ));
                } else {
                    let verified_snapshot = match operation_snapshot {
                        Some(snap) => {
                            let live = self.live_attachment_snapshot(snap.attachment_operation_id);
                            match snap.verify_matches(&live) {
                                Ok(()) => Ok(snap),
                                Err(mismatch) => {
                                    Err(format!("attachment_scope_fence_rejected: {mismatch:?}"))
                                }
                            }
                        }
                        None => self.capture_attachment_operation_snapshot(),
                    };
                    match verified_snapshot {
                        Err(fence_err) => {
                            cleanup_staged_attachment_file(&file_path);
                            error = Some(fence_err);
                        }
                        Ok(snap) => {
                            let draft = AttachmentDraft {
                                local_id: local_id.clone(),
                                file_name: filename.clone(),
                                media_type: mime_type.clone(),
                                byte_length,
                                sha256: Some(sha256.clone()),
                                upload_id: None,
                                artifact_id: None,
                                progress_bytes: 0,
                                status: AttachmentUploadStatus::Uploading,
                                preview_object_url: None,
                            };
                            let _ = reduce(&mut self.app, Action::AddAttachmentDraft { draft });
                            let idempotency_key = format!("ios-upload-{local_id}");
                            attachment_operation_snapshot = Some(snap.clone());
                            if let Err(err) =
                                self.worker
                                    .send(IosWorkerCommand::StartChunkedAttachmentUpload {
                                        session_epoch: self.app.session.scope.session_epoch,
                                        local_id,
                                        filename,
                                        mime_type,
                                        byte_length,
                                        sha256,
                                        file_path: file_path.clone(),
                                        chunk_size: resolved_chunk_size,
                                        chunk_sha256s,
                                        idempotency_key,
                                        operation_snapshot: snap,
                                    })
                            {
                                cleanup_staged_attachment_file(&file_path);
                                error = Some(err);
                            }
                        }
                    }
                }
            }
            IosAction::CancelAttachmentUpload {
                local_id,
                attachment_operation_id,
            } => {
                if let Some(ref lid) = local_id {
                    self.app.chat.attachments.retain(|a| a.local_id != *lid);
                }
                let _ = self.worker.send(IosWorkerCommand::CancelAttachmentUpload {
                    local_id,
                    attachment_operation_id,
                });
            }
            IosAction::CancelTask {
                task_id,
                emergency,
                idempotency_key,
            } => {
                self.handle_task_cancel_action(
                    task_id,
                    emergency,
                    idempotency_key,
                    &mut extra_effects_count,
                    &mut error,
                );
            }
            IosAction::StopTask {
                task_id,
                idempotency_key,
            } => {
                self.handle_task_cancel_action(
                    task_id,
                    false,
                    idempotency_key,
                    &mut extra_effects_count,
                    &mut error,
                );
            }
            IosAction::EmergencyStopTask {
                task_id,
                idempotency_key,
            } => {
                self.handle_task_cancel_action(
                    task_id,
                    true,
                    idempotency_key,
                    &mut extra_effects_count,
                    &mut error,
                );
            }
            IosAction::ReconcileTaskStatus { task_id } => {
                let clean = task_id.trim().to_owned();
                if !self.is_authenticated_and_ready() {
                    error = Some(
                        "session must be server-verified before reconciling task status".to_owned(),
                    );
                } else if clean.is_empty()
                    || clean.contains('/')
                    || clean.contains('\\')
                    || clean.contains('?')
                    || clean.contains('#')
                    || clean.contains("..")
                    || clean.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    error = Some("invalid task_id".to_owned());
                } else if let Err(err) = self.worker.send(IosWorkerCommand::ReconcileTaskStatus {
                    session_epoch: self.app.session.scope.session_epoch,
                    task_id: clean,
                }) {
                    error = Some(err);
                } else {
                    extra_effects_count = extra_effects_count.saturating_add(1);
                }
            }
            IosAction::DownloadArtifact { artifact_id } => {
                if !self.is_authenticated_and_ready() {
                    error = Some(
                        "session must be server-verified before downloading artifacts".to_owned(),
                    );
                } else if let Err(err) = self.worker.send(IosWorkerCommand::DownloadArtifact {
                    session_epoch: self.app.session.scope.session_epoch,
                    artifact_id,
                }) {
                    error = Some(err);
                }
            }
            IosAction::SubmitApprovalDecision {
                approval_id,
                approved,
                now_ms,
            } => {
                if !self.is_authenticated_and_ready() {
                    error = Some(
                        "session must be server-verified before submitting approvals".to_owned(),
                    );
                } else {
                    let op_id = format!("ios-approval-{approval_id}-{now_ms}");
                    effects = reduce(
                        &mut self.app,
                        Action::SubmitApprovalDecision {
                            approval_id,
                            logical_op_id: op_id,
                            approved,
                            now_ms,
                        },
                    );
                    self.execute_effects(&effects, now_ms);
                }
            }
            IosAction::LoginSucceeded { .. } | IosAction::AcknowledgeReauth => {
                error = Some(
                    "local authentication/reauthorization without server verification is forbidden; use login_with_token or verify_session_with_server"
                        .to_owned(),
                );
            }
            IosAction::LogoutAndPurge { reason } => {
                self.logged_out = true;
                self.customization_v2 =
                    MobileCustomizationV2State::default_for_platform(MobilePlatform::Ios);
                self.last_capability_request = None;
                self.last_capability_receipt_expectation = None;
                self.last_capability_operation_id = None;
                self.cancel_all_transport();
                effects = reduce(&mut self.app, Action::LogoutAndPurge { reason });
                let next_epoch = self.app.session.scope.session_epoch;
                self.worker.sync_session_epoch(next_epoch);
                let _ = self.worker.send(IosWorkerCommand::Logout {
                    session_epoch: next_epoch,
                });
                self.observe_ws_connected = false;
                self.reauth_required = true;
                self.pending_reauth_on_resume = true;
                self.available_models.clear();
                self.task_controls.clear();
                self.parity.purge_and_rotate_origin(&self.base_url);
                self.parity.identity = self.identity_envelope();
                self.app.browser_observe.wipe();
                self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                self.rotate_draft_identity();
            }
            IosAction::OpenHome => {
                effects = reduce(&mut self.app, Action::OpenHome);
                self.mobile_layout.channel_drawer_open = false;
                self.rotate_draft_identity();
                self.execute_effects(&effects, 0);
            }
            IosAction::SelectSpace { space_id } => {
                effects = reduce(
                    &mut self.app,
                    Action::SelectSpace {
                        space_id: space_id.clone(),
                    },
                );
                self.mobile_layout.space_rail_orientation = SpaceRailOrientation::LeftVertical;
                self.mobile_layout.channel_drawer_edge = ChannelDrawerEdge::Left;
                self.mobile_layout.channel_drawer_open = true;
                self.rotate_draft_identity();
                self.execute_effects(&effects, 0);
                if self.is_authenticated_and_ready() {
                    let _ = self.worker.send(IosWorkerCommand::LoadSpaceChannels {
                        session_epoch: self.app.session.scope.session_epoch,
                        space_id,
                    });
                }
            }
            IosAction::SelectChannel {
                space_id,
                channel_id,
            } => {
                effects = reduce(
                    &mut self.app,
                    Action::SelectChannel {
                        space_id,
                        channel_id,
                    },
                );
                self.mobile_layout.channel_drawer_open = false;
                self.rotate_draft_identity();
                self.execute_effects(&effects, 0);
            }
            IosAction::ToggleChannelDrawer => {
                self.mobile_layout.channel_drawer_open = !self.mobile_layout.channel_drawer_open;
            }
            IosAction::SetChannelDrawer { open } => {
                self.mobile_layout.channel_drawer_open = open;
            }
            IosAction::OpenSection { section } => {
                self.rotate_draft_identity();
                effects = reduce(&mut self.app, Action::OpenSection { section });
                self.execute_effects(&effects, 0);
            }
            IosAction::OpenRightPanel { panel } => {
                effects = reduce(&mut self.app, Action::OpenRightPanel { panel });
                self.mobile_layout.right_panel_sheet_open = true;
            }
            IosAction::CloseRightPanel => {
                effects = reduce(&mut self.app, Action::CloseRightPanel);
                self.mobile_layout.right_panel_sheet_open = false;
            }
            IosAction::UpdateDraft { text } => {
                effects = reduce(&mut self.app, Action::UpdateDraft { text });
            }
            IosAction::ImeCompositionStart => {
                effects = reduce(&mut self.app, Action::ImeCompositionStart);
            }
            IosAction::ImeCompositionEnd { now_ms } => {
                effects = reduce(&mut self.app, Action::ImeCompositionEnd { now_ms });
            }
            IosAction::SubmitDraft {
                logical_op_id,
                now_ms,
                text,
            } => {
                if !self.is_authenticated_and_ready() {
                    error =
                        Some("session must be server-verified before sending messages".to_owned());
                } else {
                    if let Some(t) = text {
                        let _ = reduce(&mut self.app, Action::UpdateDraft { text: t });
                    }
                    effects = reduce(
                        &mut self.app,
                        Action::SubmitDraft {
                            logical_op_id,
                            now_ms,
                        },
                    );
                    self.execute_effects(&effects, now_ms);
                    self.rotate_draft_identity();
                }
            }
            IosAction::AttachFile {
                local_id,
                filename,
                mime_type,
                size_bytes,
            } => {
                let draft = AttachmentDraft {
                    local_id,
                    file_name: filename,
                    media_type: mime_type,
                    byte_length: size_bytes,
                    sha256: None,
                    upload_id: None,
                    artifact_id: None,
                    progress_bytes: 0,
                    status: AttachmentUploadStatus::Pending,
                    preview_object_url: None,
                };
                effects = reduce(&mut self.app, Action::AddAttachmentDraft { draft });
            }
            IosAction::SetTheme { preset } => {
                self.app.active_theme = match preset {
                    IosThemePreset::Dark => builtin_dark(),
                    IosThemePreset::Light => builtin_light(),
                    IosThemePreset::Oled => builtin_oled(),
                    IosThemePreset::HighContrast => builtin_high_contrast(),
                };
            }
            IosAction::SetSafeAreaInsets {
                top_pt,
                bottom_pt,
                left_pt,
                right_pt,
            } => {
                self.safe_area_insets = SafeAreaInsets {
                    top_pt,
                    bottom_pt,
                    left_pt,
                    right_pt,
                };
            }
            IosAction::ConnectStreams {
                connect_sse,
                connect_observe_ws,
            } => {
                if self.logged_out {
                    error = Some("cannot reconnect streams after logout".to_string());
                } else if self.reauth_required {
                    error = Some(
                        "cannot connect streams while re-authorization is required".to_string(),
                    );
                } else if !matches!(self.app.session.status, AuthStatus::Authenticated) {
                    error = Some(
                        "server-verified session required before connecting streams".to_string(),
                    );
                } else {
                    if connect_sse {
                        if let Some(channel_id) = self
                            .app
                            .navigation
                            .active_channel_id()
                            .map(str::to_owned)
                            .or_else(|| self.app.chat.channel_id.clone())
                        {
                            self.start_real_sse_stream(
                                self.app.session.scope.session_epoch,
                                channel_id,
                                self.app.sse.last_event_id().map(str::to_owned),
                            );
                        } else {
                            error = Some(
                                "active channel required before connecting SSE stream".to_string(),
                            );
                        }
                    }
                    if connect_observe_ws {
                        if self.app.browser_observe.production_hard_off {
                            error = Some(
                                "browser observation is hard-off by default in production"
                                    .to_string(),
                            );
                            self.observe_ws_connected = false;
                        } else if let Some(session_id) = self
                            .active_observe_session_id
                            .clone()
                            .or_else(|| self.app.browser_observe.session_id.clone())
                        {
                            self.observe_cancel_flag.store(true, Ordering::SeqCst);
                            let cancel_flag = Arc::new(AtomicBool::new(false));
                            self.observe_cancel_flag = Arc::clone(&cancel_flag);
                            let _ = self.worker.send(IosWorkerCommand::ObserveStart {
                                session_epoch: self.app.session.scope.session_epoch,
                                session_id,
                                cancel_flag,
                            });
                        } else {
                            error = Some(
                                "active browser session_id required before connecting Observe WS"
                                    .to_string(),
                            );
                            self.observe_ws_connected = false;
                        }
                    }
                }
            }
            IosAction::EnableObserveDevOverride {
                task_id,
                session_id,
                subscription_id,
                revocation_epoch,
            } => {
                #[cfg(debug_assertions)]
                {
                    self.app.browser_observe.production_hard_off = false;
                    self.app.browser_observe.bind_scope(
                        task_id,
                        session_id,
                        subscription_id,
                        revocation_epoch,
                    );
                }
                #[cfg(not(debug_assertions))]
                {
                    if client_core::unlock_all_enabled() {
                        self.app.browser_observe.production_hard_off = false;
                        self.app.browser_observe.bind_scope(
                            task_id,
                            session_id,
                            subscription_id,
                            revocation_epoch,
                        );
                    } else {
                        let _ = (task_id, session_id, subscription_id, revocation_epoch);
                        return IosDispatchResponse {
                            ok: false,
                            error: Some("Observe dev override is disabled in release builds (production hard-off enforced)".to_string()),
                            navigation_allowed: None,
                            surface_valid: None,
                            effect_count: 0,
                            state: self.snapshot(),
                            attachment_operation_snapshot: None,
                        };
                    }
                }
            }
            IosAction::IngestObserveFrame {
                task_id,
                revocation_epoch,
                meta,
                frame_bytes,
            } => {
                let session_epoch = self.app.session.scope.session_epoch;
                effects = reduce(
                    &mut self.app,
                    Action::BrowserObserveFrameReceived {
                        session_epoch,
                        task_id,
                        revocation_epoch,
                        meta,
                        bytes: frame_bytes,
                    },
                );
            }
            IosAction::ObserveCheckStatus { session_id } => {
                if self.logged_out
                    || self.reauth_required
                    || !matches!(self.app.session.status, AuthStatus::Authenticated)
                {
                    error = Some("authenticated session required for Observe status".to_string());
                } else {
                    self.active_observe_session_id = Some(session_id.clone());
                    if let Err(err) = self.worker.send(IosWorkerCommand::ObserveCheckStatus {
                        session_epoch: self.app.session.scope.session_epoch,
                        session_id,
                    }) {
                        error = Some(err);
                    }
                }
            }
            IosAction::ObserveStart { session_id } => {
                if self.logged_out
                    || self.reauth_required
                    || !matches!(self.app.session.status, AuthStatus::Authenticated)
                {
                    error = Some("authenticated session required to start Observe".to_string());
                } else {
                    self.observe_cancel_flag.store(true, Ordering::SeqCst);
                    let cancel_flag = Arc::new(AtomicBool::new(false));
                    self.observe_cancel_flag = Arc::clone(&cancel_flag);
                    self.active_observe_session_id = Some(session_id.clone());
                    if let Err(err) = self.worker.send(IosWorkerCommand::ObserveStart {
                        session_epoch: self.app.session.scope.session_epoch,
                        session_id,
                        cancel_flag,
                    }) {
                        error = Some(err);
                    }
                }
            }
            IosAction::ObserveSwitchTab { session_id, tab_id } => {
                if self.logged_out
                    || self.reauth_required
                    || !matches!(self.app.session.status, AuthStatus::Authenticated)
                {
                    error =
                        Some("authenticated session required to switch Observe tab".to_string());
                } else if let Some(subscription_id) = self.active_observe_subscription_id.clone() {
                    if let Err(err) = self.worker.send(IosWorkerCommand::ObserveSwitchTab {
                        session_epoch: self.app.session.scope.session_epoch,
                        session_id,
                        subscription_id,
                        tab_id,
                    }) {
                        error = Some(err);
                    }
                } else {
                    error = Some("active observe subscription required to switch tab".to_string());
                }
            }
            IosAction::ObserveClose { session_id } => {
                self.observe_cancel_flag.store(true, Ordering::SeqCst);
                self.observe_ws_connected = false;
                let subscription_id = self.active_observe_subscription_id.take();
                self.active_observe_lease_id = None;
                self.app.browser_observe.wipe();
                self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
                self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                let _ = self.worker.send(IosWorkerCommand::ObserveClose {
                    session_epoch: self.app.session.scope.session_epoch,
                    session_id,
                    subscription_id,
                });
            }
            IosAction::ObserveTakeoverStart { session_id, reason } => {
                if self.logged_out
                    || self.reauth_required
                    || !matches!(self.app.session.status, AuthStatus::Authenticated)
                {
                    error = Some("authenticated session required for takeover".to_string());
                } else if self.app.browser_observe.production_hard_off {
                    error = Some(
                        "browser observation must be enabled by server capability before takeover"
                            .to_string(),
                    );
                } else {
                    self.app.browser_observe.takeover = TakeoverTrustedState::Requested {
                        session_id: session_id.clone(),
                    };
                    if let Err(err) = self.worker.send(IosWorkerCommand::ObserveTakeoverStart {
                        session_epoch: self.app.session.scope.session_epoch,
                        session_id,
                        reason,
                    }) {
                        error = Some(err);
                    }
                }
            }
            IosAction::ObserveTakeoverInput {
                session_id,
                kind,
                x,
                y,
                text,
                key,
                delta_x,
                delta_y,
                url,
            } => {
                if self.logged_out
                    || self.reauth_required
                    || !matches!(self.app.session.status, AuthStatus::Authenticated)
                {
                    error = Some("authenticated session required for takeover input".to_string());
                } else if let Some(lease_id) = self.active_observe_lease_id.clone() {
                    let input = client_transport::observe_ws::TakeoverInputRequestDto {
                        lease_id,
                        kind,
                        x: x.map(f64::from),
                        y: y.map(f64::from),
                        selector: None,
                        text,
                        key,
                        delta_x,
                        delta_y,
                        url,
                        sensitive: false,
                        sequence: None,
                        idempotency_key: None,
                    };
                    if let Err(err) = self.worker.send(IosWorkerCommand::ObserveTakeoverInput {
                        session_epoch: self.app.session.scope.session_epoch,
                        session_id,
                        input,
                    }) {
                        error = Some(err);
                    }
                } else {
                    error = Some(
                        "active human takeover lease required before sending input".to_string(),
                    );
                }
            }
            IosAction::ObserveTakeoverHandback { session_id } => {
                if self.logged_out
                    || self.reauth_required
                    || !matches!(self.app.session.status, AuthStatus::Authenticated)
                {
                    error =
                        Some("authenticated session required for takeover handback".to_string());
                } else {
                    let lease_id = self.active_observe_lease_id.clone();
                    if let Err(err) = self.worker.send(IosWorkerCommand::ObserveTakeoverHandback {
                        session_epoch: self.app.session.scope.session_epoch,
                        session_id,
                        lease_id,
                    }) {
                        error = Some(err);
                    }
                }
            }
            IosAction::ObserveWsStatusReceived { status_json, .. } => {
                let should_wipe = serde_json::from_str::<serde_json::Value>(&status_json)
                    .map(|v| {
                        let st = v
                            .get("status")
                            .or_else(|| v.get("state"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        let priv_blocked = v
                            .get("privacyBlocked")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let wipe_frame = v
                            .get("wipeFrame")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        priv_blocked
                            || wipe_frame
                            || matches!(
                                st,
                                "PRIVACY_BLOCKED" | "REVOKED" | "DISCONNECTED" | "CLOSED"
                            )
                    })
                    .unwrap_or(true);
                if should_wipe {
                    self.app.browser_observe.wipe();
                    self.observe_ws_connected = false;
                    self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
                    self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                }
            }
            IosAction::ObserveWsDisconnected { .. } => {
                self.observe_ws_connected = false;
                self.active_observe_subscription_id = None;
                self.app.browser_observe.wipe();
                self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
                self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
            }
            IosAction::ValidateNavigationUrl { url } => {
                navigation_allowed = Some(is_allowed_webview_navigation(&url));
            }
            IosAction::ValidateSurfaceJson { surface_json } => {
                let res = validate_surface_str(&surface_json);
                surface_valid = Some(res.valid);
                if !res.valid {
                    error = Some(format!(
                        "surface rejected: {:?} ({})",
                        res.reject_code,
                        res.message.unwrap_or_default()
                    ));
                }
            }
            IosAction::SeedDemoWorkspace => {
                #[cfg(debug_assertions)]
                {
                    self.app.navigation.spaces = vec![
                        SpaceSummary {
                            space_id: "space-core".to_string(),
                            name: "Core".to_string(),
                            default_channel_id: Some("ch-general".to_string()),
                            pinned: true,
                            archived: false,
                        },
                        SpaceSummary {
                            space_id: "space-ops".to_string(),
                            name: "Ops".to_string(),
                            default_channel_id: Some("ch-releases".to_string()),
                            pinned: false,
                            archived: false,
                        },
                    ];
                    self.app.navigation.channels_by_space.insert(
                        "space-core".to_string(),
                        vec![ChannelSummary {
                            channel_id: "ch-general".to_string(),
                            space_id: "space-core".to_string(),
                            name: "general".to_string(),
                            topic: Some("Core discussion".to_string()),
                            unread_count: 0,
                            pinned: true,
                            archived: false,
                        }],
                    );
                    self.app.navigation.channels_by_space.insert(
                        "space-ops".to_string(),
                        vec![ChannelSummary {
                            channel_id: "ch-releases".to_string(),
                            space_id: "space-ops".to_string(),
                            name: "releases".to_string(),
                            topic: Some("Release status".to_string()),
                            unread_count: 0,
                            pinned: false,
                            archived: false,
                        }],
                    );
                    self.app.navigation.section = PrimarySection::Space {
                        space_id: "space-core".to_string(),
                        channel_id: Some("ch-general".to_string()),
                    };
                }
                #[cfg(not(debug_assertions))]
                {
                    error = Some("seed_demo_workspace is disabled in release builds".to_string());
                }
            }
            IosAction::ListThreads { channel_id } => {
                let cid = channel_id
                    .or_else(|| self.app.navigation.active_channel_id().map(str::to_owned))
                    .or_else(|| self.app.chat.channel_id.clone())
                    .unwrap_or_default();
                error = self.dispatch_parity_action(crate::parity::IosParityAction::ListThreads {
                    channel_id: cid,
                });
            }
            IosAction::CreateThread {
                channel_id,
                title,
                origin_message_id,
            } => {
                let cid = channel_id
                    .or_else(|| self.app.navigation.active_channel_id().map(str::to_owned))
                    .or_else(|| self.app.chat.channel_id.clone())
                    .unwrap_or_default();
                error = self.dispatch_parity_action(crate::parity::IosParityAction::CreateThread {
                    channel_id: cid,
                    title,
                    origin_message_id,
                });
            }
            IosAction::SelectThread { thread_id } => {
                error = self.dispatch_parity_action(crate::parity::IosParityAction::SelectThread {
                    thread_id,
                });
            }
            IosAction::ReplyInThread {
                thread_id,
                content,
                idempotency_key,
                model,
            } => {
                let tid = thread_id
                    .or_else(|| self.parity.active_thread_id.clone())
                    .unwrap_or_default();
                let idem = idempotency_key.unwrap_or_else(|| {
                    format!("ios-th-{}-{}", self.app.session.scope.session_epoch, tid)
                });
                error =
                    self.dispatch_parity_action(crate::parity::IosParityAction::ReplyInThread {
                        thread_id: tid,
                        content,
                        idempotency_key: idem,
                        model,
                    });
            }
            IosAction::ReturnToParentChannel => {
                error = self
                    .dispatch_parity_action(crate::parity::IosParityAction::ReturnToParentChannel);
            }
            IosAction::ReloadThreadHistory { thread_id } => {
                let tid = thread_id
                    .or_else(|| self.parity.active_thread_id.clone())
                    .unwrap_or_default();
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::ReloadThreadHistory { thread_id: tid },
                );
            }
            IosAction::SetNoteScope {
                scope_kind,
                scope_id,
            } => {
                error = self.dispatch_parity_action(crate::parity::IosParityAction::SetNoteScope {
                    scope_kind,
                    scope_id,
                });
            }
            IosAction::ListNotes {
                scope_kind,
                scope_id,
            } => {
                let sk = scope_kind.unwrap_or_else(|| self.parity.note_scope_kind.clone());
                let sid = scope_id.unwrap_or_else(|| self.parity.note_scope_id.clone());
                error = self.dispatch_parity_action(crate::parity::IosParityAction::ListNotes {
                    scope_kind: sk,
                    scope_id: sid,
                });
            }
            IosAction::CreateNote {
                scope_kind,
                scope_id,
                title,
                body,
            } => {
                let sk = scope_kind.unwrap_or_else(|| self.parity.note_scope_kind.clone());
                let sid = scope_id.unwrap_or_else(|| self.parity.note_scope_id.clone());
                error = self.dispatch_parity_action(crate::parity::IosParityAction::CreateNote {
                    scope_kind: sk,
                    scope_id: sid,
                    title,
                    body,
                });
            }
            IosAction::SelectNote { note_id } => {
                error = self
                    .dispatch_parity_action(crate::parity::IosParityAction::SelectNote { note_id });
            }
            IosAction::UpdateNote {
                note_id,
                title,
                body,
                expected_revision,
            } => {
                error = self.dispatch_parity_action(crate::parity::IosParityAction::UpdateNote {
                    note_id,
                    title,
                    body,
                    expected_revision,
                });
            }
            IosAction::RequestDeleteNote { note_id } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::RequestDeleteNote { note_id },
                );
            }
            IosAction::CancelDeleteNote => {
                error =
                    self.dispatch_parity_action(crate::parity::IosParityAction::CancelDeleteNote);
            }
            IosAction::ConfirmDeleteNote { note_id } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::ConfirmDeleteNote { note_id },
                );
            }
            IosAction::ListWatches => {
                error = self.dispatch_parity_action(crate::parity::IosParityAction::ListWatches);
            }
            IosAction::CreateWatch {
                title,
                prompt,
                interval_seconds,
                channel_id,
            } => {
                error = self.dispatch_parity_action(crate::parity::IosParityAction::CreateWatch {
                    title,
                    prompt,
                    interval_seconds,
                    channel_id,
                });
            }
            IosAction::PauseWatch {
                watch_id,
                idempotency_key,
            } => {
                let idem = idempotency_key.unwrap_or_else(|| {
                    format!(
                        "ios-wp-{}-{}",
                        self.app.session.scope.session_epoch, watch_id
                    )
                });
                error = self.dispatch_parity_action(crate::parity::IosParityAction::PauseWatch {
                    watch_id,
                    idempotency_key: idem,
                });
            }
            IosAction::ResumeWatch {
                watch_id,
                idempotency_key,
            } => {
                let idem = idempotency_key.unwrap_or_else(|| {
                    format!(
                        "ios-wr-{}-{}",
                        self.app.session.scope.session_epoch, watch_id
                    )
                });
                error = self.dispatch_parity_action(crate::parity::IosParityAction::ResumeWatch {
                    watch_id,
                    idempotency_key: idem,
                });
            }
            IosAction::DeleteWatch { watch_id } => {
                error = self.dispatch_parity_action(crate::parity::IosParityAction::DeleteWatch {
                    watch_id,
                });
            }
            IosAction::StudioRefreshState => {
                error =
                    self.dispatch_parity_action(crate::parity::IosParityAction::StudioRefreshState);
            }
            IosAction::StudioGenerate { tier, prompt } => {
                error =
                    self.dispatch_parity_action(crate::parity::IosParityAction::StudioGenerate {
                        tier: tier.unwrap_or_else(|| "client-ui".to_owned()),
                        prompt,
                    });
            }
            IosAction::StudioPreviewDraft { tier, draft_json } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::StudioPreviewDraft {
                        tier: tier.unwrap_or_else(|| "client-ui".to_owned()),
                        draft_json,
                    },
                );
            }
            IosAction::StudioApproveRelease {
                release_id,
                artifact_sha256,
            } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::StudioApproveRelease {
                        release_id,
                        artifact_sha256,
                    },
                );
            }
            IosAction::StudioReleaseAction {
                release_id,
                action,
                artifact_sha256,
            } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::StudioReleaseAction {
                        release_id,
                        action,
                        artifact_sha256,
                    },
                );
            }
            IosAction::StudioRollback { target_release_id } => {
                error =
                    self.dispatch_parity_action(crate::parity::IosParityAction::StudioRollback {
                        target_release_id,
                    });
            }
            IosAction::StudioEnterSafeStart { reason } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::StudioEnterSafeStart {
                        reason: reason.unwrap_or_else(|| "manual_safe_start".to_owned()),
                    },
                );
            }
            IosAction::StudioRecoverLkg => {
                error =
                    self.dispatch_parity_action(crate::parity::IosParityAction::StudioRecoverLkg);
            }
            IosAction::WorkspaceHubSelectSection { section } => {
                let res = self.parity.dispatch(
                    crate::parity::IosParityAction::WorkspaceHubSelectSection { section },
                );
                error = res.error;
            }
            IosAction::WorkspaceHubSetLocale { locale } => {
                let res = self
                    .parity
                    .dispatch(crate::parity::IosParityAction::WorkspaceHubSetLocale { locale });
                error = res.error;
            }
            IosAction::WorkspaceHubDispatch { action } => {
                error = self.dispatch_parity_action(
                    crate::parity::IosParityAction::WorkspaceHubDispatch { action },
                );
            }
            IosAction::EnterSafeModeV2 { reason } => {
                self.customization_v2.enter_safe_mode(
                    reason.unwrap_or_else(|| "iOS Safe Mode entered by operator".to_owned()),
                );
            }
            IosAction::ExitSafeModeV2 => {
                self.customization_v2.exit_safe_mode();
            }
            IosAction::StudioV2Generate { prompt } => {
                if prompt.trim().is_empty() {
                    error = Some("studio_v2_prompt_required".to_owned());
                } else {
                    self.customization_v2.studio.open = true;
                    self.customization_v2.studio.prompt_draft = prompt.clone();
                    let body = serde_json::json!({
                        "prompt": prompt,
                        "packageKind": "client-ui",
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "studio_v2_generate",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_STUDIO_GENERATE.to_owned(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            "Pending server response: POST /v1/ui/v2/studio/generate".to_owned();
                    }
                }
            }
            IosAction::StudioV2Patch {
                base_release_id,
                prompt,
            } => {
                if base_release_id.trim().is_empty() || prompt.trim().is_empty() {
                    error = Some("studio_v2_patch_args_required".to_owned());
                } else {
                    self.customization_v2.studio.open = true;
                    self.customization_v2.studio.base_release_id = Some(base_release_id.clone());
                    self.customization_v2.studio.prompt_draft = prompt.clone();
                    let expected_sha = self
                        .customization_v2
                        .studio
                        .artifact_sha256
                        .clone()
                        .unwrap_or_default();
                    let body = serde_json::json!({
                        "baseReleaseId": base_release_id,
                        "expectedBaseArtifactSha256": expected_sha,
                        "prompt": prompt,
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "studio_v2_patch",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_STUDIO_PATCH.to_owned(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            "Pending server response: POST /v1/ui/v2/studio/patch".to_owned();
                    }
                }
            }
            IosAction::StudioV2Approve { draft_id } => {
                if draft_id.trim().is_empty() {
                    error = Some("studio_v2_draft_id_required".to_owned());
                } else {
                    let path = client_transport::customization_v2::route_ui_v2_release_approve(
                        draft_id.trim(),
                    );
                    let expected_sha = self
                        .customization_v2
                        .studio
                        .artifact_sha256
                        .clone()
                        .unwrap_or_default();
                    let body = serde_json::json!({
                        "expectedArtifactSha256": expected_sha,
                        "approvedCapabilities": self.customization_v2.studio.requested_capabilities,
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "studio_v2_approve",
                        "POST",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                }
            }
            IosAction::StudioV2Activate { release_id } => {
                if release_id.trim().is_empty() {
                    error = Some("studio_v2_release_id_required".to_owned());
                } else {
                    let path = client_transport::customization_v2::route_ui_v2_release_activate(
                        release_id.trim(),
                    );
                    let expected_sha = self
                        .customization_v2
                        .studio
                        .artifact_sha256
                        .clone()
                        .unwrap_or_default();
                    let body = serde_json::json!({
                        "expectedArtifactSha256": expected_sha,
                        "expectedConfigRevision": self.customization_v2.config_revision,
                        "platform": "ios_wkwebview",
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "studio_v2_activate",
                        "POST",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                }
            }
            IosAction::StudioV2Rollback => {
                // Fail-closed: NEVER exit Safe Mode before real 2xx server response.
                let body = serde_json::json!({
                    "target": "lkg",
                    "expectedConfigRevision": self.customization_v2.config_revision,
                })
                .to_string();
                if let Err(err) = self.enqueue_v2_http_request(
                    "studio_v2_rollback",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_ROLLBACK.to_owned(),
                    Some(body),
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: POST /v1/ui/v2/rollback".to_owned();
                }
            }
            IosAction::ExtensionV2Toggle {
                extension_id,
                enabled,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else if enabled {
                    let resolved = self
                        .customization_v2
                        .extensions
                        .iter()
                        .find(|e| e.extension_id == ext_id)
                        .and_then(|e| {
                            let rel = e
                                .active_release_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())?
                                .to_owned();
                            let sha = e
                                .artifact_sha256
                                .clone()
                                .or_else(|| self.customization_v2.studio.artifact_sha256.clone())
                                .unwrap_or_default();
                            Some((rel, sha))
                        });
                    if let Some((release_id, expected_sha)) = resolved {
                        let path = client_transport::customization_v2::route_ui_v2_release_activate(
                            &release_id,
                        );
                        let body = serde_json::json!({
                            "expectedArtifactSha256": expected_sha,
                            "expectedConfigRevision": self.customization_v2.config_revision,
                            "platform": "ios_wkwebview",
                        })
                        .to_string();
                        if let Err(err) = self.enqueue_v2_http_request(
                            "extension_v2_toggle",
                            "POST",
                            path.clone(),
                            Some(body),
                            None,
                        ) {
                            error = Some(err);
                        } else {
                            self.customization_v2.studio.status_message =
                                format!("Pending server response: POST {path}");
                        }
                    } else {
                        error = Some(format!("extension_active_release_id_missing:{ext_id}"));
                    }
                } else {
                    let path =
                        client_transport::customization_v2::route_ui_v2_extension_disable(ext_id);
                    let body = serde_json::json!({
                        "expectedConfigRevision": self.customization_v2.config_revision,
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "extension_v2_toggle",
                        "POST",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                }
            }
            IosAction::ExtensionV2Revoke { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else if let Some(release_id) = self
                    .customization_v2
                    .extensions
                    .iter()
                    .find(|e| e.extension_id == ext_id)
                    .and_then(|e| e.active_release_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                {
                    let path =
                        client_transport::customization_v2::route_ui_v2_release_revoke(&release_id);
                    let body = serde_json::json!({ "reason": "user_revoked" }).to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "extension_v2_revoke",
                        "POST",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                } else {
                    error = Some(format!("extension_active_release_id_missing:{ext_id}"));
                }
            }
            IosAction::ExtensionV2Quarantine {
                extension_id,
                reason,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else {
                    let path = client_transport::customization_v2::route_ui_v2_extension_quarantine(
                        ext_id,
                    );
                    let body = serde_json::json!({
                        "reason": reason.as_deref().unwrap_or("operator_quarantine"),
                        "expectedConfigRevision": self.customization_v2.config_revision,
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "extension_v2_quarantine",
                        "POST",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                }
            }
            IosAction::ExtensionV2Recover { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else {
                    let ext_entry = self
                        .customization_v2
                        .extensions
                        .iter()
                        .find(|e| e.extension_id == ext_id);
                    let release_id = ext_entry
                        .and_then(|e| e.active_release_id.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .or_else(|| self.customization_v2.studio.base_release_id.clone());
                    if let Some(release_id) = release_id {
                        let sha = ext_entry
                            .and_then(|e| e.artifact_sha256.clone())
                            .or_else(|| self.customization_v2.studio.artifact_sha256.clone())
                            .unwrap_or_default();
                        let path = client_transport::customization_v2::route_ui_v2_release_activate(
                            &release_id,
                        );
                        let body = serde_json::json!({
                            "expectedArtifactSha256": sha,
                            "expectedConfigRevision": self.customization_v2.config_revision,
                            "platform": "ios",
                        })
                        .to_string();
                        if let Err(err) = self.enqueue_v2_http_request(
                            "extension_v2_recover",
                            "POST",
                            path.clone(),
                            Some(body),
                            None,
                        ) {
                            error = Some(err);
                        } else {
                            self.customization_v2.studio.status_message =
                                format!("Pending server response: POST {path}");
                        }
                    } else {
                        error = Some(format!("extension_active_release_id_missing:{ext_id}"));
                    }
                }
            }
            IosAction::ExtensionV2Uninstall {
                extension_id,
                purge_storage,
                force,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else {
                    let path =
                        client_transport::customization_v2::route_ui_v2_extension_uninstall(ext_id);
                    let body = serde_json::json!({
                        "expectedConfigRevision": self.customization_v2.config_revision,
                        "purgeStorage": purge_storage.unwrap_or(true),
                        "force": force.unwrap_or(false),
                        "reason": "uninstalled_from_ios",
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "extension_v2_uninstall",
                        "POST",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                }
            }
            IosAction::MarketplaceV2List { visibility } => {
                let path = client_transport::customization_v2::route_ui_v2_marketplace_packages(
                    visibility.as_deref(),
                );
                if let Err(err) = self.enqueue_v2_http_request(
                    "marketplace_v2_list",
                    "GET",
                    path.clone(),
                    None,
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        format!("Pending server response: GET {path}");
                }
            }
            IosAction::MarketplaceV2Search { query } => {
                self.customization_v2.marketplace_query = query.trim().to_owned();
                let path =
                    client_transport::customization_v2::route_ui_v2_marketplace_packages(None);
                if let Err(err) = self.enqueue_v2_http_request(
                    "marketplace_v2_search",
                    "GET",
                    path.clone(),
                    None,
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message = format!(
                        "Searching marketplace: {}",
                        self.customization_v2.marketplace_query
                    );
                }
            }
            IosAction::MarketplaceV2Install { package_id } => {
                let pkg = package_id.trim();
                if pkg.is_empty() {
                    error = Some("package_id_required".to_owned());
                } else {
                    let path =
                        client_transport::customization_v2::route_ui_v2_marketplace_install(pkg);
                    if let Err(err) = self.enqueue_v2_http_request(
                        "marketplace_v2_install",
                        "POST",
                        path.clone(),
                        Some("{}".to_owned()),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: POST {path}");
                    }
                }
            }
            IosAction::MarketplaceV2Publish {
                release_id,
                visibility,
                license,
            } => {
                let rid = release_id.trim();
                if rid.is_empty() {
                    error = Some("release_id_required".to_owned());
                } else {
                    let body = serde_json::json!({
                        "releaseId": rid,
                        "visibility": visibility.as_deref().unwrap_or("workspace"),
                        "license": license.as_deref().unwrap_or("MIT"),
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "marketplace_v2_publish",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_MARKETPLACE_PUBLISH
                            .to_owned(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            "Pending server response: POST /v1/ui/v2/marketplace/publish"
                                .to_owned();
                    }
                }
            }
            IosAction::ReleaseV2Export { release_id } => {
                let rid = release_id.trim();
                if rid.is_empty() {
                    error = Some("release_id_required".to_owned());
                } else {
                    let path = client_transport::customization_v2::route_ui_v2_release_export(rid);
                    if let Err(err) = self.enqueue_v2_http_request(
                        "release_v2_export",
                        "GET",
                        path.clone(),
                        None,
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: GET {path}");
                    }
                }
            }
            IosAction::ReleaseV2Import { bundle_json } => {
                let trimmed = bundle_json.trim();
                if trimmed.is_empty() {
                    error = Some("bundle_json_required".to_owned());
                } else if let Err(err) = self.enqueue_v2_http_request(
                    "release_v2_import",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_IMPORT.to_owned(),
                    Some(trimmed.to_owned()),
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: POST /v1/ui/v2/releases/import".to_owned();
                }
            }
            IosAction::ReleaseV2List { extension_id } => {
                let path = client_transport::customization_v2::route_ui_v2_releases_for_extension(
                    extension_id.as_deref(),
                );
                if let Err(err) =
                    self.enqueue_v2_http_request("release_v2_list", "GET", path.clone(), None, None)
                {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        format!("Pending server response: GET {path}");
                }
            }
            IosAction::ReleaseV2Create { payload_json } => {
                let trimmed = payload_json.trim();
                if trimmed.is_empty() {
                    error = Some("payload_json_required".to_owned());
                } else if let Err(err) = self.enqueue_v2_http_request(
                    "release_v2_create",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_RELEASES.to_owned(),
                    Some(trimmed.to_owned()),
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: POST /v1/ui/v2/releases".to_owned();
                }
            }
            IosAction::KvV2List { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else {
                    let path = client_transport::customization_v2::route_ui_v2_kv_list(ext_id);
                    if let Err(err) =
                        self.enqueue_v2_http_request("kv_v2_list", "GET", path.clone(), None, None)
                    {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: GET {path}");
                    }
                }
            }
            IosAction::KvV2Get { extension_id, key } => {
                let ext_id = extension_id.trim();
                let k = key.trim();
                if ext_id.is_empty() || k.is_empty() {
                    error = Some("extension_id_and_key_required".to_owned());
                } else {
                    let path =
                        client_transport::customization_v2::route_ui_v2_extension_storage_key(
                            ext_id, k,
                        );
                    if let Err(err) =
                        self.enqueue_v2_http_request("kv_v2_get", "GET", path.clone(), None, None)
                    {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: GET {path}");
                    }
                }
            }
            IosAction::KvV2Put {
                extension_id,
                key,
                value_json,
            } => {
                let ext_id = extension_id.trim();
                let k = key.trim();
                if ext_id.is_empty() || k.is_empty() {
                    error = Some("extension_id_and_key_required".to_owned());
                } else {
                    let val: serde_json::Value = serde_json::from_str(value_json.trim())
                        .unwrap_or_else(|_| serde_json::Value::String(value_json.clone()));
                    let path =
                        client_transport::customization_v2::route_ui_v2_extension_storage_key(
                            ext_id, k,
                        );
                    let body = serde_json::json!({ "value": val }).to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "kv_v2_put",
                        "PUT",
                        path.clone(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: PUT {path}");
                    }
                }
            }
            IosAction::KvV2Delete { extension_id, key } => {
                let ext_id = extension_id.trim();
                let k = key.trim();
                if ext_id.is_empty() || k.is_empty() {
                    error = Some("extension_id_and_key_required".to_owned());
                } else {
                    let path =
                        client_transport::customization_v2::route_ui_v2_extension_storage_key(
                            ext_id, k,
                        );
                    if let Err(err) = self.enqueue_v2_http_request(
                        "kv_v2_delete",
                        "DELETE",
                        path.clone(),
                        None,
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            format!("Pending server response: DELETE {path}");
                    }
                }
            }
            IosAction::KvV2Purge { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else {
                    let keys: Vec<String> = self
                        .customization_v2
                        .extension_kv_entries
                        .iter()
                        .filter(|e| e.extension_id == ext_id)
                        .map(|e| e.key.clone())
                        .collect();
                    if keys.is_empty() {
                        let path = client_transport::customization_v2::route_ui_v2_kv_list(ext_id);
                        if let Err(err) =
                            self.enqueue_v2_http_request("kv_v2_purge", "GET", path, None, None)
                        {
                            error = Some(err);
                        }
                    } else {
                        for k in keys {
                            let path =
                                client_transport::customization_v2::route_ui_v2_extension_storage_key(
                                    ext_id, &k,
                                );
                            if let Err(err) = self.enqueue_v2_http_request(
                                "kv_v2_purge",
                                "DELETE",
                                path,
                                None,
                                None,
                            ) {
                                error = Some(err);
                                break;
                            }
                        }
                    }
                    self.customization_v2.studio.status_message =
                        format!("Purging KV storage for {ext_id}");
                }
            }
            IosAction::ComposeV2Preview { release_ids } => {
                let body = serde_json::json!({
                    "platform": "ios",
                    "viewportWidthPx": 390,
                    "releaseIds": release_ids,
                })
                .to_string();
                if let Err(err) = self.enqueue_v2_http_request(
                    "compose_v2_preview",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_COMPOSE_PREVIEW.to_owned(),
                    Some(body),
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: POST /v1/ui/v2/compose/preview".to_owned();
                }
            }
            IosAction::CapabilityV2Reconcile {
                extension_id,
                operation_id,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    error = Some("extension_id_required".to_owned());
                } else {
                    let body = serde_json::json!({
                        "extensionId": ext_id,
                        "operationId": operation_id,
                        "markNotExecutedIfAbsent": true,
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "capability_v2_reconcile",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_RECONCILE
                            .to_owned(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            "Pending server response: POST /v1/ui/v2/capabilities/reconcile"
                                .to_owned();
                    }
                }
            }
            IosAction::ReferenceV2List => {
                if let Err(err) = self.enqueue_v2_http_request(
                    "reference_v2_list",
                    "GET",
                    client_transport::customization_v2::ROUTE_UI_V2_REFERENCE_EXTENSIONS.to_owned(),
                    None,
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: GET /v1/ui/v2/reference-extensions".to_owned();
                }
            }
            IosAction::SyncV2 { since_revision } => {
                if let Some(rev) = since_revision {
                    let body = serde_json::json!({
                        "deviceId": "ios-wkwebview",
                        "platform": "ios_wkwebview",
                        "appliedConfigRevision": rev,
                        "appliedRevocationEpoch": self.customization_v2.revocation_epoch,
                    })
                    .to_string();
                    if let Err(err) = self.enqueue_v2_http_request(
                        "sync_v2",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_DEVICES_SYNC.to_owned(),
                        Some(body),
                        None,
                    ) {
                        error = Some(err);
                    } else {
                        self.customization_v2.studio.status_message =
                            "Pending server response: POST /v1/ui/v2/devices/sync".to_owned();
                    }
                } else if let Err(err) = self.enqueue_v2_http_request(
                    "sync_v2",
                    "GET",
                    client_transport::customization_v2::ROUTE_UI_V2_STATE.to_owned(),
                    None,
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: GET /v1/ui/v2/state".to_owned();
                }
            }
            IosAction::LkgV2Promote { release_id: _ } => {
                let body = serde_json::json!({
                    "expectedConfigRevision": self.customization_v2.config_revision,
                })
                .to_string();
                if let Err(err) = self.enqueue_v2_http_request(
                    "lkg_v2_promote",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_PROMOTE_LKG.to_owned(),
                    Some(body),
                    None,
                ) {
                    error = Some(err);
                } else {
                    self.customization_v2.studio.status_message =
                        "Pending server response: POST /v1/ui/v2/lkg/promote".to_owned();
                }
            }
            IosAction::CapabilityV2Execute {
                extension_id,
                capability,
                payload_json,
                message_id,
            } => {
                let ext_id = extension_id.trim();
                let cap_id = capability.trim();
                if ext_id.is_empty() || cap_id.is_empty() {
                    error = Some("capability_v2_args_required".to_owned());
                } else {
                    let parsed_map = serde_json::from_str::<serde_json::Value>(&payload_json)
                        .ok()
                        .and_then(|v| v.as_object().cloned())
                        .unwrap_or_default();
                    let surface_id = parsed_map
                        .get("surfaceId")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let action_id = parsed_map
                        .get("actionId")
                        .and_then(serde_json::Value::as_str);
                    let mut form_inputs = if !surface_id.is_empty() {
                        self.customization_v2.collect_declarative_form_inputs(
                            surface_id,
                            ext_id,
                            action_id,
                            message_id.as_deref(),
                        )
                    } else {
                        BTreeMap::new()
                    };
                    for (k, v) in parsed_map {
                        if !matches!(k.as_str(), "surfaceId" | "actionId") {
                            form_inputs.insert(k, v);
                        }
                    }
                    let matched_msg = message_id
                        .as_deref()
                        .and_then(|mid| self.app.chat.messages.iter().find(|m| m.id == mid));
                    let chat_id = self.app.chat.channel_id.clone();
                    let action_ctx = client_ui_model::ActionExecutionContext {
                        chat_id: chat_id.clone(),
                        channel_id: self.app.chat.channel_id.clone(),
                        message_id: message_id.clone(),
                        message_text: matched_msg.map(|m| m.content.clone()),
                        message_role: matched_msg.map(|m| match m.role {
                            client_core::MessageRole::User => "user".to_owned(),
                            client_core::MessageRole::Assistant => "assistant".to_owned(),
                            client_core::MessageRole::System => "system".to_owned(),
                        }),
                        composer_text: Some(self.app.chat.draft_text.clone()),
                        form_inputs,
                        extension_local_state: self
                            .customization_v2
                            .extension_data_models
                            .get(ext_id)
                            .cloned()
                            .unwrap_or_default(),
                    };
                    let scope_key = message_id.as_ref().map(|mid| {
                        client_ui_model::MessageExtensionScopeKey::new(
                            self.app.session.scope.session_epoch,
                            chat_id.clone().unwrap_or_else(|| "default".to_owned()),
                            mid.clone(),
                        )
                    });
                    match client_core::resolve_capability_execution_target(
                        cap_id,
                        None,
                        &action_ctx,
                    ) {
                        Ok(client_core::CapabilityExecutionTarget::LocalUiAction(effect)) => {
                            match effect {
                                client_core::LocalUiActionEffect::InsertComposerText { text } => {
                                    if self.app.chat.draft_text.is_empty() {
                                        self.app.chat.draft_text = text;
                                    } else {
                                        self.app.chat.draft_text.push(' ');
                                        self.app.chat.draft_text.push_str(&text);
                                    }
                                    self.customization_v2.studio.status_message =
                                        format!("Inserted text into composer via {ext_id}");
                                }
                                client_core::LocalUiActionEffect::NavigateRoute { route } => {
                                    self.customization_v2.studio.status_message =
                                        format!("Navigated locally to route: {route}");
                                }
                            }
                        }
                        Ok(client_core::CapabilityExecutionTarget::ServerCapability {
                            capability_id,
                            payload,
                            ..
                        }) => {
                            let release_sha256 = self
                                .customization_v2
                                .extensions
                                .iter()
                                .find(|e| e.extension_id == ext_id)
                                .and_then(|e| e.artifact_sha256.clone())
                                .or_else(|| self.customization_v2.studio.artifact_sha256.clone())
                                .unwrap_or_default();
                            let op_seq = self.next_capability_op_seq;
                            self.next_capability_op_seq =
                                self.next_capability_op_seq.saturating_add(1);
                            let idempotency_key = format!(
                                "ios-cap-op-{}-{op_seq}",
                                self.app.session.scope.session_epoch
                            );
                            let body = serde_json::json!({
                                "extensionId": ext_id,
                                "capabilityId": capability_id,
                                "releaseSha256": release_sha256,
                                "artifactSha256": release_sha256,
                                "configRevision": self.customization_v2.config_revision,
                                "revocationEpoch": self.customization_v2.revocation_epoch,
                                "payload": payload,
                                "idempotencyKey": idempotency_key,
                            })
                            .to_string();
                            self.last_capability_operation_id = Some(idempotency_key.clone());
                            self.last_capability_request =
                                Some((ext_id.to_owned(), capability_id, payload, scope_key));
                            if let Err(err) = self.enqueue_v2_http_request(
                                "capability_v2_execute",
                                "POST",
                                client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_EXECUTE
                                    .to_owned(),
                                Some(body),
                                Some(idempotency_key),
                            ) {
                                error = Some(err);
                            } else {
                                self.customization_v2.studio.status_message =
                                    "Pending server response: POST /v1/ui/v2/capabilities/execute"
                                        .to_owned();
                            }
                        }
                        Err(err) => {
                            error = Some(err);
                        }
                    }
                }
            }
            IosAction::ConfirmCapabilityV2 { challenge_id } => {
                match self
                    .customization_v2
                    .begin_confirm_capability(challenge_id.trim())
                {
                    Ok(pending) => {
                        let stable_op_id = pending.stable_operation_id().to_owned();
                        let body = serde_json::json!({
                            "challengeId": pending.challenge_id,
                            "extensionId": pending.extension_id,
                            "capabilityId": pending.capability_id,
                            "artifactSha256": pending.artifact_sha256,
                            "payloadSha256": pending.payload_sha256,
                            "configRevision": pending.config_revision,
                            "revocationEpoch": pending.revocation_epoch,
                            "operationId": stable_op_id,
                        })
                        .to_string();
                        if let Err(err) = self.enqueue_v2_http_request(
                            "capability_v2_confirm",
                            "POST",
                            client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_CONFIRM
                                .to_owned(),
                            Some(body),
                            (!stable_op_id.is_empty()).then_some(stable_op_id),
                        ) {
                            let gen_now = self.customization_v2.confirmation_guard.generation();
                            let _ = self
                                .customization_v2
                                .confirmation_guard
                                .fail_in_flight(gen_now);
                            error = Some(err);
                        } else {
                            self.customization_v2.studio.status_message =
                                "Pending server response: POST /v1/ui/v2/capabilities/confirm"
                                    .to_owned();
                        }
                    }
                    Err(err) => {
                        error = Some(err);
                    }
                }
            }
            IosAction::CancelCapabilityConfirmV2 => {
                let _ = self.customization_v2.cancel_pending_confirmation();
                self.customization_v2.studio.status_message =
                    "Capability confirmation cancelled by user".to_owned();
            }
            IosAction::SetDeclarativeFormInputV2 {
                surface_id,
                extension_id,
                node_id,
                field_name,
                action_id,
                message_id,
                value_json,
            } => {
                let val: serde_json::Value = serde_json::from_str(&value_json)
                    .unwrap_or_else(|_| serde_json::Value::String(value_json.clone()));
                let fname = if field_name.trim().is_empty() {
                    node_id.as_str()
                } else {
                    field_name.as_str()
                };
                if let Err(err) = self.customization_v2.set_declarative_form_input(
                    &surface_id,
                    &extension_id,
                    &node_id,
                    fname,
                    message_id.as_deref(),
                    action_id.as_deref(),
                    val,
                ) {
                    error = Some(format!("declarative_form_input_rejected:{err}"));
                }
            }
            IosAction::FetchCapabilityReceiptV2 {
                operation_key,
                extension_id,
            } => {
                match client_transport::customization_v2::build_capability_receipt_request(
                    &operation_key,
                    &extension_id,
                ) {
                    Ok(req) => {
                        if let Err(err) = self.enqueue_v2_http_request(
                            "capability_v2_receipt",
                            &req.method,
                            req.path.clone(),
                            None,
                            None,
                        ) {
                            error = Some(err);
                        } else {
                            self.last_capability_receipt_expectation = Some((
                                operation_key.trim().to_owned(),
                                extension_id.trim().to_owned(),
                            ));
                            self.customization_v2.studio.status_message =
                                format!("Pending server response: {} {}", req.method, req.path);
                        }
                    }
                    Err(err) => {
                        error = Some(format!("capability_receipt_request_invalid:{err}"));
                    }
                }
            }
        }

        // Re-assert fail-closed Studio WASM invariant unless unlock_all is enabled.
        if !client_core::unlock_all_enabled() {
            self.app.studio.wasm_enabled = false;
            self.app.session.capabilities.wasm_guest_enabled = false;
        }

        IosDispatchResponse {
            ok: error.is_none(),
            error,
            navigation_allowed,
            surface_valid,
            attachment_operation_snapshot,
            effect_count: effects.len().saturating_add(extra_effects_count),
            state: self.snapshot(),
        }
    }

    fn handle_task_cancel_action(
        &mut self,
        task_id: String,
        emergency: bool,
        idempotency_key: Option<String>,
        extra_effects_count: &mut usize,
        error: &mut Option<String>,
    ) {
        let clean_id = task_id.trim().to_owned();
        if !self.is_authenticated_and_ready() {
            *error = Some("session must be server-verified before cancelling tasks".to_owned());
            return;
        }
        if clean_id.is_empty() || clean_id.contains('/') || clean_id.chars().any(char::is_control) {
            *error = Some("invalid task_id".to_owned());
            return;
        }
        // Idempotent against double-tap: if a cancel for this task is already in-flight
        // or confirmed cancelled, do not enqueue a duplicate backend request.
        if let Some(existing) = self.task_controls.get(&clean_id)
            && matches!(
                existing.status,
                IosTaskControlStatus::Cancelling | IosTaskControlStatus::Cancelled
            )
        {
            return;
        }
        let session_epoch = self.app.session.scope.session_epoch;
        let idem_key = idempotency_key
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| format!("ios-task-cancel-{clean_id}-{session_epoch}"));
        // Never treat local-only mutation as stop success: mark in-flight `Cancelling` only.
        self.task_controls.insert(
            clean_id.clone(),
            IosTaskControlRecord {
                task_id: clean_id.clone(),
                status: IosTaskControlStatus::Cancelling,
                emergency,
                idempotency_key: idem_key.clone(),
                last_error: None,
                updated_epoch: session_epoch,
            },
        );
        match self.worker.send(IosWorkerCommand::CancelTask {
            session_epoch,
            task_id: clean_id.clone(),
            idempotency_key: idem_key,
            emergency,
        }) {
            Ok(()) => {
                *extra_effects_count = extra_effects_count.saturating_add(1);
            }
            Err(err) => {
                if let Some(rec) = self.task_controls.get_mut(&clean_id) {
                    rec.status = IosTaskControlStatus::OutcomeUnknown {
                        reason: err.clone(),
                    };
                    rec.last_error = Some(err.clone());
                }
                *error = Some(err);
            }
        }
    }

    /// Drains asynchronous worker events without blocking and applies them to `client-core::AppState`.
    pub fn poll_events(&mut self) -> IosPollEventsResponse {
        let raw_events = self.worker.drain_events();
        let mut summaries = Vec::with_capacity(raw_events.len());

        for evt in raw_events {
            let current_epoch = self.app.session.scope.session_epoch;
            match evt {
                IosWorkerEvent::SessionVerified {
                    session_epoch,
                    auth_mode,
                    principal_label,
                    account_id,
                    tenant_id,
                    workspace_id,
                    revocation_epoch,
                    capabilities,
                    csrf_token,
                } => {
                    if session_epoch != current_epoch || self.logged_out {
                        continue;
                    }
                    self.reauth_required = false;
                    self.pending_reauth_on_resume = false;
                    let _ = reduce(
                        &mut self.app,
                        Action::LoginSucceeded {
                            auth_mode,
                            principal_label: principal_label.clone(),
                            account_id,
                            tenant_id,
                            workspace_id,
                            revocation_epoch,
                            capabilities,
                            csrf_token: csrf_token.map(SecretString::new),
                            expires_at_ms: None,
                        },
                    );
                    self.worker
                        .sync_session_epoch(self.app.session.scope.session_epoch);
                    self.sync_worker_attachment_fence();
                    // Reconcile any tasks left in OutcomeUnknown/Cancelling upon reconnect.
                    let to_reconcile: Vec<String> = self
                        .task_controls
                        .iter()
                        .filter(|(_, rec)| {
                            matches!(
                                rec.status,
                                IosTaskControlStatus::OutcomeUnknown { .. }
                                    | IosTaskControlStatus::Cancelling
                            )
                        })
                        .map(|(tid, _)| tid.clone())
                        .collect();
                    let new_epoch = self.app.session.scope.session_epoch;
                    for tid in to_reconcile {
                        let _ = self.worker.send(IosWorkerCommand::ReconcileTaskStatus {
                            session_epoch: new_epoch,
                            task_id: tid,
                        });
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "session_verified".to_owned(),
                        detail: principal_label,
                    });
                }
                IosWorkerEvent::SessionVerificationFailed {
                    session_epoch,
                    reason,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.cancel_active_sse_stream();
                    self.worker.cleanup_all_staged_files();
                    self.observe_ws_connected = false;
                    self.app.browser_observe.wipe();
                    self.reauth_required = true;
                    self.app.session.scope.revocation_epoch =
                        self.app.session.scope.revocation_epoch.saturating_add(1);
                    self.sync_worker_attachment_fence();
                    let _ = reduce(
                        &mut self.app,
                        Action::AuthFailed {
                            reason: reason.clone(),
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "session_verification_failed".to_owned(),
                        detail: Some(reason),
                    });
                }
                IosWorkerEvent::WorkspaceLoaded {
                    session_epoch,
                    spaces,
                    channels_by_space,
                    chats,
                    activity_items,
                    badge_counts,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.app.navigation.spaces = spaces;
                    self.app.navigation.channels_by_space = channels_by_space;
                    self.app.navigation.personal_chats = chats;
                    self.sync_approvals_from_activity(&activity_items);
                    let _ = reduce(
                        &mut self.app,
                        Action::ActivityLoaded {
                            session_epoch,
                            items: activity_items,
                            badge_counts,
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "workspace_loaded".to_owned(),
                        detail: Some(format!("spaces={}", self.app.navigation.spaces.len())),
                    });
                }
                IosWorkerEvent::SpacesLoaded {
                    session_epoch,
                    spaces,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = spaces.len();
                    self.app.navigation.spaces = spaces;
                    summaries.push(IosPolledEventSummary {
                        kind: "spaces_loaded".to_owned(),
                        detail: Some(format!("spaces={count}")),
                    });
                }
                IosWorkerEvent::SpaceChannelsLoaded {
                    session_epoch,
                    space_id,
                    channels,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = channels.len();
                    self.app
                        .navigation
                        .channels_by_space
                        .insert(space_id.clone(), channels);
                    summaries.push(IosPolledEventSummary {
                        kind: "space_channels_loaded".to_owned(),
                        detail: Some(format!("{space_id}:{count}")),
                    });
                }
                IosWorkerEvent::ChatsLoaded {
                    session_epoch,
                    chats,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = chats.len();
                    self.app.navigation.personal_chats = chats;
                    summaries.push(IosPolledEventSummary {
                        kind: "chats_loaded".to_owned(),
                        detail: Some(format!("chats={count}")),
                    });
                }
                IosWorkerEvent::ActivityLoaded {
                    session_epoch,
                    items,
                    badge_counts,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = items.len();
                    self.sync_approvals_from_activity(&items);
                    let _ = reduce(
                        &mut self.app,
                        Action::ActivityLoaded {
                            session_epoch,
                            items,
                            badge_counts,
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "activity_loaded".to_owned(),
                        detail: Some(format!("items={count}")),
                    });
                }
                IosWorkerEvent::ModelsLoaded {
                    session_epoch,
                    models,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = models.len();
                    self.available_models = models;
                    summaries.push(IosPolledEventSummary {
                        kind: "models_loaded".to_owned(),
                        detail: Some(format!("models={count}")),
                    });
                }
                IosWorkerEvent::StudioStateLoaded {
                    session_epoch,
                    active_release_id,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.app.studio.wasm_enabled = client_core::unlock_all_enabled();
                    summaries.push(IosPolledEventSummary {
                        kind: "studio_state_loaded".to_owned(),
                        detail: active_release_id,
                    });
                }
                IosWorkerEvent::MessagesLoaded {
                    session_epoch,
                    channel_id,
                    items,
                    page_info,
                    preserve_older,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = items.len();
                    let _ = reduce(
                        &mut self.app,
                        Action::MessagesPageLoaded {
                            session_epoch,
                            channel_id: channel_id.clone(),
                            items,
                            page_info,
                            preserve_older,
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "messages_loaded".to_owned(),
                        detail: Some(format!("{channel_id}:{count}")),
                    });
                }
                IosWorkerEvent::MessageSent {
                    session_epoch,
                    channel_id,
                    logical_op_id,
                    message,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let msg_id = message.id.clone();
                    if self.app.chat.channel_id.as_deref() == Some(channel_id.as_str())
                        || self.app.chat.channel_id.is_none()
                    {
                        self.app.chat.channel_id = Some(channel_id);
                        if !self.app.chat.messages.iter().any(|m| m.id == msg_id) {
                            self.app.chat.messages.push(*message);
                        }
                    }
                    let _ = reduce(
                        &mut self.app,
                        Action::ReconcileOperation {
                            logical_op_id,
                            server_confirmed: true,
                            now_ms: 0,
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "message_sent".to_owned(),
                        detail: Some(msg_id),
                    });
                }
                IosWorkerEvent::MessageSendFailed {
                    session_epoch,
                    logical_op_id,
                    reason,
                    outcome_unknown,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if !outcome_unknown {
                        let _ = reduce(
                            &mut self.app,
                            Action::ReconcileOperation {
                                logical_op_id,
                                server_confirmed: false,
                                now_ms: 0,
                            },
                        );
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "message_send_failed".to_owned(),
                        detail: Some(reason),
                    });
                }
                IosWorkerEvent::PersonalChatCreated {
                    session_epoch,
                    chat,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let chat_id = chat.chat_id.clone();
                    let channel_id = chat.channel_id.clone();
                    if !self
                        .app
                        .navigation
                        .personal_chats
                        .iter()
                        .any(|c| c.chat_id == chat_id)
                    {
                        self.app.navigation.personal_chats.push(chat);
                    }
                    self.app.navigation.section = PrimarySection::PersonalChat {
                        chat_id: chat_id.clone(),
                        channel_id: channel_id.clone(),
                    };
                    self.app.chat.channel_id = Some(channel_id.clone());
                    self.rotate_draft_identity();
                    summaries.push(IosPolledEventSummary {
                        kind: "personal_chat_created".to_owned(),
                        detail: Some(format!("{chat_id}:{channel_id}")),
                    });
                }
                IosWorkerEvent::AttachmentUploadProgress {
                    session_epoch,
                    local_id,
                    upload_id,
                    uploaded_bytes,
                    total_bytes,
                    operation_snapshot,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if let Some(ref snap) = operation_snapshot {
                        let live = self.live_attachment_snapshot(snap.attachment_operation_id);
                        if snap.verify_matches(&live).is_err() {
                            continue;
                        }
                    }
                    if let Some(att) = self
                        .app
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|a| a.local_id == local_id)
                    {
                        att.upload_id = Some(upload_id);
                        att.progress_bytes = uploaded_bytes.min(total_bytes);
                        att.status = AttachmentUploadStatus::Uploading;
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "attachment_upload_progress".to_owned(),
                        detail: Some(format!("{uploaded_bytes}/{total_bytes}")),
                    });
                }
                IosWorkerEvent::AttachmentUploaded {
                    session_epoch,
                    local_id,
                    upload_id,
                    artifact_id,
                    operation_snapshot,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if let Some(ref snap) = operation_snapshot {
                        let live = self.live_attachment_snapshot(snap.attachment_operation_id);
                        if snap.verify_matches(&live).is_err() {
                            continue;
                        }
                    }
                    if let Some(att) = self
                        .app
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|a| a.local_id == local_id)
                    {
                        att.upload_id = Some(upload_id);
                        att.artifact_id = Some(artifact_id.clone());
                        att.progress_bytes = att.byte_length;
                        att.status = AttachmentUploadStatus::Completed;
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "attachment_uploaded".to_owned(),
                        detail: Some(artifact_id),
                    });
                }
                IosWorkerEvent::AttachmentUploadFailed {
                    session_epoch,
                    local_id,
                    reason,
                    operation_snapshot,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if let Some(ref snap) = operation_snapshot {
                        let live = self.live_attachment_snapshot(snap.attachment_operation_id);
                        if snap.verify_matches(&live).is_err() {
                            continue;
                        }
                    }
                    if let Some(att) = self
                        .app
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|a| a.local_id == local_id)
                    {
                        att.status = AttachmentUploadStatus::Failed {
                            reason: reason.clone(),
                        };
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "attachment_upload_failed".to_owned(),
                        detail: Some(reason),
                    });
                }
                IosWorkerEvent::TaskControlConfirmed {
                    session_epoch,
                    task_id,
                    state,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let upper = state.to_ascii_uppercase();
                    let next_status = if upper == "WAITING_RECONCILIATION" {
                        IosTaskControlStatus::WaitingReconciliation
                    } else if upper == "CANCELLING" {
                        IosTaskControlStatus::Cancelling
                    } else {
                        IosTaskControlStatus::Cancelled
                    };
                    if let Some(rec) = self.task_controls.get_mut(&task_id) {
                        rec.status = next_status;
                        rec.last_error = None;
                        rec.updated_epoch = current_epoch;
                    } else {
                        self.task_controls.insert(
                            task_id.clone(),
                            IosTaskControlRecord {
                                task_id: task_id.clone(),
                                status: next_status,
                                emergency: false,
                                idempotency_key: String::new(),
                                last_error: None,
                                updated_epoch: current_epoch,
                            },
                        );
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "task_control_confirmed".to_owned(),
                        detail: Some(format!("{task_id}:{state}")),
                    });
                }
                IosWorkerEvent::TaskControlRejected {
                    session_epoch,
                    task_id,
                    status,
                    reason,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let rec = self
                        .task_controls
                        .entry(task_id.clone())
                        .or_insert_with(|| IosTaskControlRecord {
                            task_id: task_id.clone(),
                            status: IosTaskControlStatus::Rejected {
                                status,
                                reason: reason.clone(),
                            },
                            emergency: false,
                            idempotency_key: String::new(),
                            last_error: Some(reason.clone()),
                            updated_epoch: current_epoch,
                        });
                    rec.status = IosTaskControlStatus::Rejected {
                        status,
                        reason: reason.clone(),
                    };
                    rec.last_error = Some(reason.clone());
                    rec.updated_epoch = current_epoch;
                    summaries.push(IosPolledEventSummary {
                        kind: "task_control_rejected".to_owned(),
                        detail: Some(format!("{task_id}:{status}:{reason}")),
                    });
                }
                IosWorkerEvent::TaskControlOutcomeUnknown {
                    session_epoch,
                    task_id,
                    reason,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let rec = self
                        .task_controls
                        .entry(task_id.clone())
                        .or_insert_with(|| IosTaskControlRecord {
                            task_id: task_id.clone(),
                            status: IosTaskControlStatus::OutcomeUnknown {
                                reason: reason.clone(),
                            },
                            emergency: false,
                            idempotency_key: String::new(),
                            last_error: Some(reason.clone()),
                            updated_epoch: current_epoch,
                        });
                    rec.status = IosTaskControlStatus::OutcomeUnknown {
                        reason: reason.clone(),
                    };
                    rec.last_error = Some(reason.clone());
                    rec.updated_epoch = current_epoch;
                    summaries.push(IosPolledEventSummary {
                        kind: "task_control_outcome_unknown".to_owned(),
                        detail: Some(format!("{task_id}:{reason}")),
                    });
                }
                IosWorkerEvent::ParityHttpResponse {
                    session_epoch,
                    identity,
                    request_kind,
                    status,
                    body,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if let Some(op) = request_kind.strip_prefix("v2:") {
                        let ok = self.reconcile_v2_http_response(&identity, op, status, &body);
                        summaries.push(IosPolledEventSummary {
                            kind: if ok {
                                "customization_v2_reconciled".to_owned()
                            } else {
                                "customization_v2_rejected".to_owned()
                            },
                            detail: Some(format!("{op}:{status}")),
                        });
                        continue;
                    }
                    self.parity.identity = self.identity_envelope();
                    if self
                        .parity
                        .apply_response(&identity, &request_kind, status, &body)
                        .is_ok()
                    {
                        summaries.push(IosPolledEventSummary {
                            kind: "parity_http_response".to_owned(),
                            detail: Some(format!("{request_kind}:{status}")),
                        });
                    }
                }
                IosWorkerEvent::TaskControlReconciled {
                    session_epoch,
                    task_id,
                    state,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let upper = state.to_ascii_uppercase();
                    let next_status = if upper == "CANCELLED" {
                        IosTaskControlStatus::Cancelled
                    } else if upper == "CANCELLING" {
                        IosTaskControlStatus::Cancelling
                    } else if upper == "WAITING_RECONCILIATION" {
                        IosTaskControlStatus::WaitingReconciliation
                    } else {
                        IosTaskControlStatus::Reconciled {
                            state: state.clone(),
                        }
                    };
                    let rec = self
                        .task_controls
                        .entry(task_id.clone())
                        .or_insert_with(|| IosTaskControlRecord {
                            task_id: task_id.clone(),
                            status: next_status.clone(),
                            emergency: false,
                            idempotency_key: String::new(),
                            last_error: None,
                            updated_epoch: current_epoch,
                        });
                    rec.status = next_status;
                    rec.last_error = None;
                    rec.updated_epoch = current_epoch;
                    summaries.push(IosPolledEventSummary {
                        kind: "task_control_reconciled".to_owned(),
                        detail: Some(format!("{task_id}:{state}")),
                    });
                }
                IosWorkerEvent::ArtifactDownloaded {
                    session_epoch,
                    artifact_id,
                    mime_type,
                    bytes,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let _ = reduce(
                        &mut self.app,
                        Action::ArtifactPreviewLoaded {
                            session_epoch,
                            artifact_id: artifact_id.clone(),
                            mime_type,
                            bytes,
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "artifact_downloaded".to_owned(),
                        detail: Some(artifact_id),
                    });
                }
                IosWorkerEvent::ApprovalSettled {
                    session_epoch,
                    approval_id,
                    logical_op_id,
                    result,
                    now_ms,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let _ = reduce(
                        &mut self.app,
                        Action::ApprovalDecisionSettled {
                            session_epoch,
                            approval_id: approval_id.clone(),
                            logical_op_id,
                            result,
                            now_ms,
                        },
                    );
                    summaries.push(IosPolledEventSummary {
                        kind: "approval_settled".to_owned(),
                        detail: Some(approval_id),
                    });
                }
                IosWorkerEvent::SseConnected {
                    session_epoch,
                    channel_id,
                } => {
                    if session_epoch != current_epoch || self.reauth_required || self.logged_out {
                        continue;
                    }
                    self.sse_connected = true;
                    summaries.push(IosPolledEventSummary {
                        kind: "sse_connected".to_owned(),
                        detail: Some(channel_id),
                    });
                }
                IosWorkerEvent::SseEvent {
                    session_epoch,
                    event,
                } => {
                    if session_epoch != current_epoch || self.reauth_required || self.logged_out {
                        continue;
                    }
                    let effects = reduce(
                        &mut self.app,
                        Action::SseEventReceived {
                            session_epoch,
                            event,
                        },
                    );
                    self.execute_effects(&effects, 0);
                    let _ = reduce(&mut self.app, Action::DrainSseQueue { max_items: 32 });
                    summaries.push(IosPolledEventSummary {
                        kind: "sse_event".to_owned(),
                        detail: None,
                    });
                }
                IosWorkerEvent::SseHttpStatus {
                    session_epoch,
                    status_code,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let effects = reduce(
                        &mut self.app,
                        Action::SseHttpStatus {
                            session_epoch,
                            status_code,
                        },
                    );
                    self.execute_effects(&effects, 0);
                    summaries.push(IosPolledEventSummary {
                        kind: "sse_http_status".to_owned(),
                        detail: Some(status_code.to_string()),
                    });
                }
                IosWorkerEvent::SseDisconnected {
                    session_epoch,
                    reason,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.sse_connected = false;
                    summaries.push(IosPolledEventSummary {
                        kind: "sse_disconnected".to_owned(),
                        detail: Some(reason),
                    });
                }
                IosWorkerEvent::LoggedOut { session_epoch } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.sse_connected = false;
                    self.observe_ws_connected = false;
                    self.logged_out = true;
                    summaries.push(IosPolledEventSummary {
                        kind: "logged_out".to_owned(),
                        detail: None,
                    });
                }
                IosWorkerEvent::RetryScheduled {
                    session_epoch,
                    operation,
                    status,
                    attempt,
                    delay_ms,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "retry_scheduled".to_owned(),
                        detail: Some(format!(
                            "{operation}:status={status}:attempt={attempt}:delay_ms={delay_ms}"
                        )),
                    });
                }
                IosWorkerEvent::ObserveStatusLoaded {
                    session_epoch,
                    session_id,
                    observation_available,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if observation_available {
                        self.app.browser_observe.production_hard_off = false;
                        let task_id = self
                            .app
                            .browser_observe
                            .scoped_task_id
                            .clone()
                            .unwrap_or_else(|| session_id.clone());
                        let sub_id = self
                            .active_observe_subscription_id
                            .clone()
                            .unwrap_or_default();
                        self.app.browser_observe.bind_scope(
                            task_id,
                            session_id,
                            sub_id,
                            self.app.session.scope.revocation_epoch,
                        );
                    } else {
                        self.app.browser_observe.production_hard_off = true;
                        self.app.browser_observe.wipe();
                        self.observe_ws_connected = false;
                        self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "observe_status_loaded".to_owned(),
                        detail: Some(format!("available={observation_available}")),
                    });
                }
                IosWorkerEvent::ObserveSubscribed {
                    session_epoch,
                    session_id,
                    subscription_id,
                    stream_generation,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.active_observe_session_id = Some(session_id.clone());
                    self.active_observe_subscription_id = Some(subscription_id.clone());
                    let task_id = self
                        .app
                        .browser_observe
                        .scoped_task_id
                        .clone()
                        .unwrap_or_else(|| session_id.clone());
                    self.app.browser_observe.bind_scope(
                        task_id,
                        session_id,
                        subscription_id.clone(),
                        self.app.session.scope.revocation_epoch,
                    );
                    self.app.browser_observe.freshness = ObserveFreshness::Stale;
                    summaries.push(IosPolledEventSummary {
                        kind: "observe_subscribed".to_owned(),
                        detail: Some(format!("{subscription_id}:gen={stream_generation}")),
                    });
                }
                IosWorkerEvent::ObserveBinaryFrame {
                    session_epoch,
                    session_id,
                    frame,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if frame.meta.privacy_blocked
                        || frame
                            .meta
                            .revocation_epoch
                            .is_some_and(|e| e > self.app.session.scope.revocation_epoch)
                    {
                        self.app.browser_observe.wipe();
                        self.observe_ws_connected = false;
                        self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
                        self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                        summaries.push(IosPolledEventSummary {
                            kind: "observe_frame_wiped".to_owned(),
                            detail: Some("privacy_or_revocation".to_owned()),
                        });
                    } else {
                        self.observe_ws_connected = true;
                        let task_id = self
                            .app
                            .browser_observe
                            .scoped_task_id
                            .clone()
                            .unwrap_or_else(|| session_id.clone());
                        let meta = ObserveFrameMeta {
                            session_id: frame.meta.session_id,
                            subscription_id: frame.meta.subscription_id,
                            tab_id: frame.meta.tab_id.unwrap_or_default(),
                            frame_seq: frame.meta.frame_seq,
                            captured_at: frame.meta.captured_at.unwrap_or_default(),
                            width: frame.meta.width,
                            height: frame.meta.height,
                            mime_type: frame.meta.mime_type,
                            session_generation: frame.meta.session_generation,
                            page_generation: frame.meta.page_generation,
                            safe_origin: frame.meta.safe_origin,
                        };
                        let rev_epoch = self.app.session.scope.revocation_epoch;
                        let effects = reduce(
                            &mut self.app,
                            Action::BrowserObserveFrameReceived {
                                session_epoch,
                                task_id,
                                revocation_epoch: rev_epoch,
                                meta,
                                bytes: frame.image_bytes,
                            },
                        );
                        self.execute_effects(&effects, 0);
                        summaries.push(IosPolledEventSummary {
                            kind: "observe_binary_frame".to_owned(),
                            detail: Some(format!("seq={}", frame.meta.frame_seq)),
                        });
                    }
                }
                IosWorkerEvent::ObserveStatusFrame {
                    session_epoch,
                    status_json,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let should_wipe = serde_json::from_str::<serde_json::Value>(&status_json)
                        .map(|v| {
                            let st = v
                                .get("status")
                                .or_else(|| v.get("state"))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            let priv_blocked = v
                                .get("privacyBlocked")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let wipe_frame = v
                                .get("wipeFrame")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            priv_blocked
                                || wipe_frame
                                || matches!(
                                    st,
                                    "PRIVACY_BLOCKED" | "REVOKED" | "DISCONNECTED" | "CLOSED"
                                )
                        })
                        .unwrap_or(true);
                    if should_wipe {
                        self.app.browser_observe.wipe();
                        self.observe_ws_connected = false;
                        self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
                        self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "observe_status_frame".to_owned(),
                        detail: Some(if should_wipe {
                            "wiped".to_owned()
                        } else {
                            "ok".to_owned()
                        }),
                    });
                }
                IosWorkerEvent::ObserveWsDisconnected {
                    session_epoch,
                    reason,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.observe_ws_connected = false;
                    self.active_observe_subscription_id = None;
                    self.app.browser_observe.wipe();
                    self.app.browser_observe.freshness = ObserveFreshness::Disconnected;
                    self.observe_wipe_count = self.observe_wipe_count.saturating_add(1);
                    summaries.push(IosPolledEventSummary {
                        kind: "observe_ws_disconnected".to_owned(),
                        detail: Some(reason),
                    });
                }
                IosWorkerEvent::ObserveTabSwitched {
                    session_epoch,
                    tab_id,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "observe_tab_switched".to_owned(),
                        detail: Some(tab_id),
                    });
                }
                IosWorkerEvent::ObserveTakeoverUpdated {
                    session_epoch,
                    session_id,
                    lease_id,
                    active,
                    detail,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if active {
                        self.active_observe_lease_id = lease_id;
                        self.app.browser_observe.takeover =
                            TakeoverTrustedState::Active { session_id };
                    } else {
                        self.active_observe_lease_id = None;
                        self.app.browser_observe.takeover = TakeoverTrustedState::Idle;
                    }
                    summaries.push(IosPolledEventSummary {
                        kind: "observe_takeover_updated".to_owned(),
                        detail: Some(detail),
                    });
                }
                IosWorkerEvent::TransportError {
                    operation, message, ..
                } => {
                    summaries.push(IosPolledEventSummary {
                        kind: "transport_error".to_owned(),
                        detail: Some(format!("{operation}: {message}")),
                    });
                }
            }
        }

        if !client_core::unlock_all_enabled() {
            self.app.studio.wasm_enabled = false;
            self.app.session.capabilities.wasm_guest_enabled = false;
        }

        IosPollEventsResponse {
            ok: true,
            event_count: summaries.len(),
            events: summaries,
            pending_security_effects: self.pending_security_effects(),
            state: self.snapshot(),
        }
    }

    /// Enqueues a KV prefix purge without ever silently dropping unacknowledged entries.
    /// Deduplicates identical prefixes and escalates fail-closed to `pending_full_kv_purge`
    /// if a wildcard/empty prefix arrives or unacknowledged entries exceed 256.
    pub fn enqueue_kv_purge_prefix(&mut self, prefix: &str) {
        self.security_effects_generation = self.security_effects_generation.saturating_add(1);
        if self.pending_full_kv_purge {
            return;
        }
        if prefix.is_empty() || prefix == "*" {
            self.pending_full_kv_purge = true;
            self.pending_kv_purge_prefixes.clear();
            return;
        }
        if !self.pending_kv_purge_prefixes.iter().any(|p| p == prefix) {
            if self.pending_kv_purge_prefixes.len() >= 256 {
                // Fail-closed escalation: never drop an unacknowledged purge prefix;
                // coalesce into a full KV wipe instead.
                self.pending_full_kv_purge = true;
                self.pending_kv_purge_prefixes.clear();
            } else {
                self.pending_kv_purge_prefixes.push(prefix.to_owned());
            }
        }
    }

    /// Enqueues object URLs for revocation with bounded capacity; escalates fail-closed
    /// via `revoked_object_urls_overflowed` if unacknowledged URLs exceed `MAX_REVOKED_OBJECT_URLS`.
    pub fn enqueue_revoked_object_urls(&mut self, urls: &[String]) {
        let mut changed = false;
        for url in urls {
            if url.is_empty() {
                continue;
            }
            if self.revoked_object_urls_overflowed {
                changed = true;
                continue;
            }
            if !self.revoked_object_urls.iter().any(|u| u == url) {
                if self.revoked_object_urls.len() >= MAX_REVOKED_OBJECT_URLS {
                    self.revoked_object_urls_overflowed = true;
                    self.revoked_object_urls.clear();
                } else {
                    self.revoked_object_urls.push(url.clone());
                }
                changed = true;
            }
        }
        if changed {
            self.security_effects_generation = self.security_effects_generation.saturating_add(1);
        }
    }

    /// Returns a non-destructive snapshot of all pending security/resource-cleanup effects.
    #[must_use]
    pub fn pending_security_effects(&self) -> IosSecurityEffectsBatch {
        IosSecurityEffectsBatch {
            session_instance_id: Some(self.session_instance_id.as_u64().to_string()),
            generation: self.security_effects_generation,
            purge_secret_store: self.pending_secret_store_purge,
            purge_all_kv: self.pending_full_kv_purge,
            purge_kv_prefixes: self.pending_kv_purge_prefixes.clone(),
            revoke_object_urls: self.revoked_object_urls.clone(),
            revoked_object_urls_overflowed: self.revoked_object_urls_overflowed,
        }
    }

    /// Clears only the security/resource-cleanup effects explicitly acknowledged as completed
    /// by the host. Rejects stale ACKs whose `generation` or `session_instance_id` does not
    /// match the current session so a delayed ACK from an older generation or previous session
    /// cannot erase a newer purge request.
    pub fn ack_security_effects(&mut self, ack: &IosSecurityEffectsAck) -> IosSecurityEffectsBatch {
        let expected_sid = self.session_instance_id.as_u64().to_string();
        if ack.session_instance_id.as_deref() != Some(expected_sid.as_str()) {
            return self.pending_security_effects();
        }
        if self.security_effects_generation > 0
            && ack.generation != Some(self.security_effects_generation)
        {
            return self.pending_security_effects();
        }
        if ack.purged_secret_store {
            self.pending_secret_store_purge = false;
        }
        if ack.purged_all_kv {
            self.pending_full_kv_purge = false;
            self.pending_kv_purge_prefixes.clear();
        } else if !ack.purged_kv_prefixes.is_empty() {
            self.pending_kv_purge_prefixes
                .retain(|p| !ack.purged_kv_prefixes.iter().any(|done| done == p));
        }
        if ack.acknowledged_url_overflow {
            self.revoked_object_urls_overflowed = false;
            self.revoked_object_urls.clear();
        } else if !ack.revoked_object_urls.is_empty() {
            self.revoked_object_urls
                .retain(|u| !ack.revoked_object_urls.iter().any(|done| done == u));
        }
        self.pending_security_effects()
    }

    fn sync_approvals_from_activity(&mut self, items: &[client_core::ActivityItem]) {
        for item in items {
            if item.kind == ActivityItemKind::Approval {
                self.app
                    .activity
                    .approvals
                    .entry(item.id.clone())
                    .or_insert_with(|| ApprovalItem {
                        approval_id: item.id.clone(),
                        task_id: item.task_id.clone().unwrap_or_else(|| "task-0".to_owned()),
                        summary: item.title.clone(),
                        request_sha256: format!("sha256:{}", item.id),
                        record_version: 1,
                        goal_revision: 1,
                        expires_at_ms: None,
                        status: ApprovalStatus::Pending,
                        idempotency_key: None,
                        last_error: None,
                    });
            }
        }
    }
}

#[cfg(test)]
mod r11_security_effect_fencing_tests {
    use super::*;

    #[test]
    fn stale_security_effect_ack_generation_does_not_clear_newer_purge() {
        let mut session = IosSession::new("https://example.test").expect("valid https session");
        session.enqueue_kv_purge_prefix("tenant_a:");
        let gen1 = session.pending_security_effects().generation;
        assert!(gen1 >= 1);

        // New purge arrives before host acknowledges gen1.
        session.pending_secret_store_purge = true;
        session.security_effects_generation = session.security_effects_generation.saturating_add(1);
        let gen2 = session.pending_security_effects().generation;
        assert!(gen2 > gen1);

        // Stale ACK for gen1 must be rejected.
        let after_stale = session.ack_security_effects(&IosSecurityEffectsAck {
            session_instance_id: Some(session.session_instance_id.as_u64().to_string()),
            generation: Some(gen1),
            purged_secret_store: true,
            purged_all_kv: true,
            purged_kv_prefixes: vec!["tenant_a:".to_owned()],
            revoked_object_urls: Vec::new(),
            acknowledged_url_overflow: false,
        });
        assert!(after_stale.purge_secret_store);
        assert_eq!(after_stale.purge_kv_prefixes, vec!["tenant_a:".to_owned()]);

        // Matching gen2 ACK clears effects.
        let after_current = session.ack_security_effects(&IosSecurityEffectsAck {
            session_instance_id: Some(session.session_instance_id.as_u64().to_string()),
            generation: Some(gen2),
            purged_secret_store: true,
            purged_all_kv: false,
            purged_kv_prefixes: vec!["tenant_a:".to_owned()],
            revoked_object_urls: Vec::new(),
            acknowledged_url_overflow: false,
        });
        assert!(!after_current.purge_secret_store);
        assert!(after_current.purge_kv_prefixes.is_empty());
    }

    #[test]
    fn revoked_object_urls_caps_at_256_and_escalates_overflow() {
        let mut session = IosSession::new("https://example.test").expect("valid https session");
        let urls: Vec<String> = (0..=MAX_REVOKED_OBJECT_URLS)
            .map(|i| format!("blob:https://example.test/{i}"))
            .collect();
        session.enqueue_revoked_object_urls(&urls);
        let batch = session.pending_security_effects();
        assert!(batch.revoked_object_urls_overflowed);
        assert!(batch.revoke_object_urls.is_empty());

        let cleared = session.ack_security_effects(&IosSecurityEffectsAck {
            session_instance_id: batch.session_instance_id.clone(),
            generation: Some(batch.generation),
            acknowledged_url_overflow: true,
            ..Default::default()
        });
        assert!(!cleared.revoked_object_urls_overflowed);
    }

    #[test]
    fn stale_session_instance_id_ack_is_rejected() {
        let mut session = IosSession::new("https://example.test").expect("valid https session");
        session.enqueue_kv_purge_prefix("tenant_a:");
        session.pending_secret_store_purge = true;
        let batch = session.pending_security_effects();
        assert!(batch.session_instance_id.is_some());

        let after_wrong_sid = session.ack_security_effects(&IosSecurityEffectsAck {
            session_instance_id: Some("ios-session-stale-999".to_owned()),
            generation: Some(batch.generation),
            purged_secret_store: true,
            purged_all_kv: true,
            purged_kv_prefixes: vec!["tenant_a:".to_owned()],
            revoked_object_urls: Vec::new(),
            acknowledged_url_overflow: false,
        });
        assert!(after_wrong_sid.purge_secret_store);
        assert_eq!(
            after_wrong_sid.purge_kv_prefixes,
            vec!["tenant_a:".to_owned()]
        );

        let after_valid_sid = session.ack_security_effects(&IosSecurityEffectsAck {
            session_instance_id: batch.session_instance_id.clone(),
            generation: Some(batch.generation),
            purged_secret_store: true,
            purged_all_kv: false,
            purged_kv_prefixes: vec!["tenant_a:".to_owned()],
            revoked_object_urls: Vec::new(),
            acknowledged_url_overflow: false,
        });
        assert!(!after_valid_sid.purge_secret_store);
        assert!(after_valid_sid.purge_kv_prefixes.is_empty());
    }
}
