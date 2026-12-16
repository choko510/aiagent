//! Android Rust-first shared core and JNI bridge (`client-app-android`).
//!
//! Directly shares `client-core`, `client-view-model`, `client-theme`, `client-ui-model`,
//! and `client-transport` with zero React WebView wrapping.
//!
//! Enforced Mobile UX & Security Invariants:
//! - Discord-style left vertical Space rail + left-edge channel drawer (top horizontal server rail forbidden)
//! - Touch target floor `>= 48dp` (`MIN_TOUCH_TARGET_DP = 48`)
//! - `onBackground()`: immediately cancels real SSE (`AtomicBool`), disconnects Observe WS, and zeroizes/wipes Observe frames
//! - `onResume()`: enforces `requires_reauth = true` until real `GET /v1/auth/session` 200 OK verification completes
//! - Observe is default hard-off in production (`production_hard_off = true`)
//! - HTTPS-only transport origin validation (`ProductOrigin::parse`, plaintext HTTP forbidden in release)
//! - Strict 3-way WebView bridge contract (`bridge_contract`) rejecting duplicate keys, Unicode escapes,
//!   oversized payloads, and all privileged actions from WebView JS
//! - Incremental DOM patching (`MobileDomPatch`) that NEVER rebuilds `#v8-composer` or `#v8-input`
//! - Real SAF 3-step attachment uploads (`ProductClient::upload_attachment_bytes`) with 25 MiB cap and RAII cleanup

pub mod bridge_contract;
pub mod jni_bridge;
pub mod render;
pub mod worker;

use crate::bridge_contract::{
    validate_customization_v2_bridge_json, validate_strict_bridge_json,
    validate_webview_bridge_json,
};
use crate::render::{MobileDomPatch, MobileDomPatchTracker};
use crate::worker::{
    AndroidTransportWorker, MAX_ATTACHMENT_UPLOAD_BYTES, WorkerCommand, WorkerEvent,
    is_valid_attachment_mime,
};
use client_core::{
    Action, AppState, ApprovalStatus, AttachmentDraft, AttachmentUploadStatus, AuthStatus, Effect,
    ObserveFrameMeta, ObserveFreshness, PrimarySection, RightPanel, SecretString,
    TakeoverTrustedState, reduce,
};
use client_mobile_shell::MobilePlatform;
use client_mobile_shell::customization_v2::MobileCustomizationV2State;
use client_theme::{ThemeSnapshot, builtin_dark, builtin_light, parse_and_validate_theme};
pub use client_transport::routes::{
    SessionInstanceId, TransportIdentityEnvelope, TransportIdentityMismatch, TransportInstanceId,
};
use client_transport::{
    AndroidKeystoreAdapter, AndroidKeystorePolicy, DurableSseState, OriginPolicy, ProductOrigin,
    SseReconnectPolicy, TransportError,
};
use client_ui_model::validate_surface_str;
use client_view_model::{
    BrowserTakeoverBanner, BrowserTakeoverState, ChannelDrawerEdge, EmergencyStopControl,
    ImeCompositionGuard, MobileNavigationLayout, SpaceRailOrientation, TrustedApprovalBanner,
    TrustedAuthStatus, TrustedShellViewModel,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Minimum Android Material / accessibility touch target size in density-independent pixels (dp).
pub const MIN_TOUCH_TARGET_DP: u32 = 48;

/// Local bundled asset origin served by `WebViewAssetLoader`.
pub const ANDROID_LOCAL_ASSET_ORIGIN: &str = "https://appassets.androidplatform.net/assets/";

/// Built-in theme presets supported on Android.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AndroidThemePreset {
    #[default]
    Dark,
    Light,
}

impl AndroidThemePreset {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    #[must_use]
    pub fn to_snapshot(self) -> ThemeSnapshot {
        match self {
            Self::Dark => builtin_dark(),
            Self::Light => builtin_light(),
        }
    }
}

/// Mobile layout contract exported to Kotlin/WebView and verified by tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidMobileLayoutContract {
    pub space_rail_orientation: SpaceRailOrientation,
    pub space_rail_visible: bool,
    pub channel_drawer_edge: ChannelDrawerEdge,
    pub channel_drawer_open: bool,
    pub right_panel_sheet_open: bool,
    pub min_touch_target_dp: u32,
}

impl AndroidMobileLayoutContract {
    #[must_use]
    pub fn from_mobile_nav(nav: MobileNavigationLayout) -> Self {
        Self {
            // Invariant: Discord-style left vertical Space rail is mandatory.
            space_rail_orientation: SpaceRailOrientation::LeftVertical,
            space_rail_visible: nav.space_rail_visible,
            channel_drawer_edge: ChannelDrawerEdge::Left,
            channel_drawer_open: nav.channel_drawer_open,
            right_panel_sheet_open: nav.right_panel_sheet_open,
            min_touch_target_dp: MIN_TOUCH_TARGET_DP,
        }
    }
}

/// JSON command dispatched from Kotlin / WebView JS bridge into Rust core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AndroidCommand {
    OpenHome,
    SelectSpace {
        space_id: String,
    },
    SelectChannel {
        space_id: String,
        channel_id: String,
    },
    ToggleChannelDrawer,
    CloseChannelDrawer,
    CycleTheme,
    SetThemeJson {
        theme_json: String,
    },
    UpdateDraft {
        text: String,
    },
    SubmitDraft {
        text: String,
        now_ms: u64,
    },
    CompositionStart,
    CompositionEnd {
        now_ms: u64,
    },
    BackPressed,
    SetBackendOrigin {
        origin_url: String,
    },
    /// Authenticates via real backend `POST /v1/auth/session`.
    LoginWithToken {
        token: String,
    },
    /// Verifies Keystore-stored credentials against real backend `GET /v1/auth/session`.
    VerifySessionWithServer {
        #[serde(default)]
        bearer_token: Option<String>,
        #[serde(default)]
        session_cookie: Option<String>,
        #[serde(default)]
        csrf_token: Option<String>,
    },
    /// Loads Spaces, Channels, Personal Chats, and Activity from real backend endpoints.
    LoadWorkspace,
    /// Fetches channel message page from real backend `GET /v1/ui/channels/{id}/messages`.
    FetchMessages {
        channel_id: String,
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        after: Option<String>,
    },
    /// Submits an approval decision to real backend `POST /v1/approvals/{id}/decision`.
    SubmitApprovalDecision {
        approval_id: String,
        approved: bool,
        now_ms: u64,
    },
    /// Deprecated/forbidden local-only auth command (always rejected fail-closed).
    AuthenticateSession {
        principal: String,
        account_id: String,
        workspace_id: String,
        csrf_token: Option<String>,
    },
    /// Deprecated/forbidden local-only reauth command (always rejected fail-closed).
    ReauthorizeSession {
        principal: String,
    },
    /// Forbidden production Observe enable command (always rejected fail-closed).
    EnableObserve,
    ConnectStreams,
    OpenObservePanel {
        session_id: String,
        task_id: String,
    },
    /// Queries server `GET /v1/browser/sessions/{id}/live-observation` capability.
    ObserveCheckStatus {
        session_id: String,
    },
    /// Starts live Browser Observe after verifying server capability & creating subscription.
    ObserveStart {
        session_id: String,
    },
    /// Switches the observed browser tab on the backend.
    ObserveSwitchTab {
        session_id: String,
        tab_id: String,
    },
    /// Closes the active Browser Observe WS and subscription and wipes frames immediately.
    ObserveClose {
        session_id: String,
    },
    /// Requests human takeover handoff on the observed browser session.
    ObserveTakeoverStart {
        session_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    /// Sends human input during an active takeover lease.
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
    /// Hands browser control back to the agent and releases the takeover lease.
    ObserveTakeoverHandback {
        session_id: String,
    },
    CloseRightPanel,
    ValidateSurface {
        surface_json: String,
    },
    RemoveAttachmentDraft {
        local_id: String,
    },
    CancelAttachmentUpload {
        local_id: String,
    },
    FetchModels,
    CreatePersonalChat {
        title: String,
    },
    UpdatePersonalChat {
        chat_id: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        pinned: Option<bool>,
        #[serde(default)]
        archived: Option<bool>,
    },
    DeletePersonalChat {
        chat_id: String,
    },
    CreateSpace {
        name: String,
        #[serde(default)]
        description: Option<String>,
    },
    UpdateSpace {
        space_id: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        pinned: Option<bool>,
        #[serde(default)]
        archived: Option<bool>,
    },
    DeleteSpace {
        space_id: String,
    },
    CreateSpaceChannel {
        space_id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
    },
    UpdateChannel {
        space_id: String,
        channel_id: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        pinned: Option<bool>,
        #[serde(default)]
        archived: Option<bool>,
    },
    DeleteChannel {
        space_id: String,
        channel_id: String,
    },
    ListThreads {
        channel_id: String,
    },
    CreateThread {
        channel_id: String,
        title: String,
        #[serde(default)]
        root_message_id: Option<String>,
    },
    FetchThreadMessages {
        thread_id: String,
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        after: Option<String>,
    },
    SendThreadMessage {
        thread_id: String,
        content: String,
        now_ms: u64,
    },
    ListNotes {
        scope_kind: String,
        scope_id: String,
    },
    CreateNote {
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
    },
    UpdateNote {
        note_id: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        body: Option<String>,
    },
    DeleteNote {
        note_id: String,
    },
    ListWatches,
    WorkspaceHubSelectSection {
        section: client_view_model::WorkspaceHubSection,
    },
    WorkspaceHubSetLocale {
        locale: client_view_model::WorkspaceLocale,
    },
    WorkspaceHubDispatch {
        action: client_view_model::WorkspaceHubAction,
    },
    CreateWatch {
        title: String,
        prompt: String,
        #[serde(default)]
        interval_seconds: Option<u64>,
        #[serde(default)]
        channel_id: Option<String>,
    },
    ControlWatch {
        watch_id: String,
        action: String,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    DeleteWatch {
        watch_id: String,
    },
    RefreshActivity {
        #[serde(default)]
        filter: Option<String>,
    },
    ControlTask {
        task_id: String,
        action: String,
        idempotency_key: String,
    },
    DownloadArtifact {
        artifact_id: String,
    },
    GetStudioState,
    StudioGenerate {
        package_kind: String,
        prompt: String,
        #[serde(default)]
        model: Option<String>,
    },
    StudioRollback {
        confirm_reauth: bool,
        #[serde(default)]
        target_release_id: Option<String>,
    },
    ApplyCustomizationV2 {
        #[serde(default)]
        payload_json: String,
    },
    RenderExtensionsV2,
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
    Logout,
}

/// Lifecycle transition report returned by `nativeOnLifecycleBackground` / `nativeOnLifecycleResume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidLifecycleReport {
    pub phase: String,
    pub sse_connected: bool,
    pub observe_ws_connected: bool,
    pub observe_frame_wiped: bool,
    pub observe_has_frame: bool,
    pub observe_freshness: ObserveFreshness,
    pub requires_reauth: bool,
}

/// Serializable status snapshot for diagnostics and host/JNI assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidStatusSnapshot {
    pub theme_id: String,
    pub theme_preset: AndroidThemePreset,
    pub section: PrimarySection,
    pub auth_status: AuthStatus,
    pub active_space_id: Option<String>,
    pub active_channel_id: Option<String>,
    pub layout: AndroidMobileLayoutContract,
    pub message_count: usize,
    pub spaces_count: usize,
    pub pending_attachments_count: usize,
    pub sse_connected: bool,
    pub observe_ws_connected: bool,
    pub observe_hard_off: bool,
    pub observe_freshness: ObserveFreshness,
    pub observe_has_frame: bool,
    pub requires_reauth: bool,
    pub https_only_enforced: bool,
    pub backend_origin: Option<String>,
    pub keystore_backup_excluded: bool,
}

/// Dispatch response JSON returned by `nativeDispatchJson` / `nativeDispatchWebViewJson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidDispatchResponse {
    pub ok: bool,
    pub consumed: bool,
    pub error: Option<String>,
    #[serde(rename = "requires_reauth", alias = "requiresReauth", default)]
    pub requires_reauth: bool,
    #[serde(rename = "outcome_unknown", alias = "outcomeUnknown", default)]
    pub outcome_unknown: bool,
    pub effect_count: usize,
    pub status: AndroidStatusSnapshot,
}

/// Summary of an asynchronous backend event processed by `poll_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPolledEventSummary {
    pub kind: String,
    pub detail: Option<String>,
    #[serde(default)]
    pub outcome_unknown: bool,
}

/// JSON response returned by `nativePollEventsJson`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPollEventsResponse {
    pub ok: bool,
    pub event_count: usize,
    pub events: Vec<AndroidPolledEventSummary>,
    pub status: AndroidStatusSnapshot,
}

/// Outbound `/v1/ui/v2/*` HTTP request queued by [`AndroidAppSession`] for the Android host transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidV2TransportRequest {
    pub request_id: String,
    pub operation: String,
    pub method: String,
    pub path: String,
    pub url: String,
    pub body_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub session_epoch: u64,
    pub identity: TransportIdentityEnvelope,
}

/// Raw HTTP response delivered back to [`AndroidAppSession`] after executing an outbound `/v1/ui/v2/*` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidV2TransportResponse {
    pub request_id: String,
    pub status: u16,
    pub body_json: String,
}

/// Per-Activity Android session owning shared `client-core` state, background transport worker,
/// incremental DOM patch tracker, and fail-closed security guards.
#[derive(Debug)]
pub struct AndroidAppSession {
    pub state: AppState,
    pub theme_preset: AndroidThemePreset,
    pub channel_drawer_open: bool,
    pub ime_guard: ImeCompositionGuard,
    pub sse_state: DurableSseState,
    pub sse_connected: bool,
    pub observe_ws_connected: bool,
    pub requires_reauth: bool,
    pub backend_origin: Option<ProductOrigin>,
    pub keystore_policy: AndroidKeystorePolicy,
    pub patch_tracker: MobileDomPatchTracker,
    pub parity: client_mobile_shell::MobileParityState,
    pub selectable_models: Vec<String>,
    pub customization_v2: MobileCustomizationV2State,
    pending_v2_requests: Vec<AndroidV2TransportRequest>,
    inflight_v2_requests: BTreeMap<String, AndroidV2TransportRequest>,
    last_capability_receipt_expectation: Option<(String, String)>,
    next_v2_request_seq: u64,
    session_instance_id: SessionInstanceId,
    transport_instance_id: TransportInstanceId,
    session_generation: u64,
    identity: TransportIdentityEnvelope,
    active_upload_cancels: BTreeMap<String, Arc<AtomicBool>>,
    next_upload_seq: u64,
    last_outcome_unknown: bool,
    sse_cancel_flag: Arc<AtomicBool>,
    observe_cancel_flag: Arc<AtomicBool>,
    active_observe_session_id: Option<String>,
    active_observe_subscription_id: Option<String>,
    active_observe_lease_id: Option<String>,
    worker: AndroidTransportWorker,
}

impl Default for AndroidAppSession {
    fn default() -> Self {
        Self::new()
    }
}

impl AndroidAppSession {
    /// Creates a new Android session with fail-closed security defaults and a live background worker.
    #[must_use]
    pub fn new() -> Self {
        let mut state = AppState::default();
        let unlock_all = client_core::unlock_all_enabled();
        state.browser_observe.production_hard_off = !unlock_all;
        state.studio.wasm_enabled = unlock_all;
        let session_instance_id = SessionInstanceId::next();
        let transport_instance_id = TransportInstanceId::next();
        let identity = TransportIdentityEnvelope::new(
            session_instance_id,
            transport_instance_id,
            1,
            String::new(),
        );

        Self {
            state,
            theme_preset: AndroidThemePreset::Dark,
            channel_drawer_open: false,
            ime_guard: ImeCompositionGuard::default(),
            sse_state: DurableSseState::new(0, SseReconnectPolicy::default()),
            sse_connected: false,
            observe_ws_connected: false,
            requires_reauth: false,
            backend_origin: None,
            keystore_policy: AndroidKeystorePolicy::default(),
            patch_tracker: MobileDomPatchTracker::default(),
            parity: client_mobile_shell::MobileParityState::new(1),
            selectable_models: Vec::new(),
            customization_v2: MobileCustomizationV2State::default_for_platform(
                MobilePlatform::Android,
            ),
            pending_v2_requests: Vec::new(),
            inflight_v2_requests: BTreeMap::new(),
            last_capability_receipt_expectation: None,
            next_v2_request_seq: 1,
            session_instance_id,
            transport_instance_id,
            session_generation: 1,
            identity,
            active_upload_cancels: BTreeMap::new(),
            next_upload_seq: 1,
            last_outcome_unknown: false,
            sse_cancel_flag: Arc::new(AtomicBool::new(false)),
            observe_cancel_flag: Arc::new(AtomicBool::new(false)),
            active_observe_session_id: None,
            active_observe_subscription_id: None,
            active_observe_lease_id: None,
            worker: AndroidTransportWorker::spawn(),
        }
    }

    /// Returns the active [`TransportIdentityEnvelope`] stamped on all outbound commands
    /// and verified on all inbound worker events.
    #[must_use]
    pub fn identity_envelope(&self) -> &TransportIdentityEnvelope {
        &self.identity
    }

    /// Verifies an incoming [`TransportIdentityEnvelope`] against the active session identity.
    pub fn verify_event_identity(
        &self,
        incoming: &TransportIdentityEnvelope,
    ) -> Result<(), TransportIdentityMismatch> {
        self.identity.verify_match(incoming)
    }

    fn rotate_transport_identity(&mut self, canonical_origin: String) {
        self.transport_instance_id = TransportInstanceId::next();
        self.session_generation = self.session_generation.saturating_add(1);
        self.identity = TransportIdentityEnvelope::new(
            self.session_instance_id,
            self.transport_instance_id,
            self.session_generation,
            canonical_origin,
        );
    }

    /// Returns the currently active Space ID, if the navigation section is a Space.
    #[must_use]
    pub fn active_space_id(&self) -> Option<String> {
        match &self.state.navigation.section {
            PrimarySection::Space { space_id, .. } => Some(space_id.clone()),
            _ => None,
        }
    }

    /// Returns the mobile layout contract enforcing Discord-style left vertical Space rail and `>= 48dp` targets.
    #[must_use]
    pub fn mobile_layout(&self) -> AndroidMobileLayoutContract {
        let nav = MobileNavigationLayout {
            space_rail_orientation: SpaceRailOrientation::LeftVertical,
            space_rail_visible: true,
            channel_drawer_open: self.channel_drawer_open,
            channel_drawer_edge: ChannelDrawerEdge::Left,
            right_panel_sheet_open: !matches!(
                self.state.navigation.right_panel,
                RightPanel::Closed
            ),
        };
        AndroidMobileLayoutContract::from_mobile_nav(nav)
    }

    /// Builds the non-overridable [`TrustedShellViewModel`].
    #[must_use]
    pub fn trusted_shell_view_model(&self) -> TrustedShellViewModel {
        let auth_status = match &self.state.session.status {
            AuthStatus::Authenticated if !self.requires_reauth => {
                TrustedAuthStatus::Authenticated {
                    principal_label: self
                        .state
                        .session
                        .principal_label
                        .clone()
                        .unwrap_or_else(|| "operator".to_owned()),
                    tenant_id: self
                        .state
                        .session
                        .scope
                        .tenant_id
                        .clone()
                        .unwrap_or_else(|| "tenant-default".to_owned()),
                    workspace_id: self
                        .state
                        .session
                        .scope
                        .workspace_id
                        .clone()
                        .unwrap_or_else(|| "ws-default".to_owned()),
                }
            }
            AuthStatus::NeedsReauth { reason } => TrustedAuthStatus::NeedsReauth {
                reason: reason.clone(),
            },
            _ if self.requires_reauth => TrustedAuthStatus::NeedsReauth {
                reason: "android_resume_reauth_required".to_owned(),
            },
            _ => TrustedAuthStatus::SignedOut,
        };

        let pending_approvals: Vec<TrustedApprovalBanner> = self
            .state
            .activity
            .approvals
            .values()
            .filter(|a| a.status == ApprovalStatus::Pending)
            .map(|a| TrustedApprovalBanner {
                approval_id: a.approval_id.clone(),
                tool_key: a.task_id.clone(),
                summary: a.summary.clone(),
                request_sha256: a.request_sha256.clone(),
                requires_explicit_confirm: true,
            })
            .collect();

        let takeover_banner = match &self.state.browser_observe.takeover {
            TakeoverTrustedState::Active { session_id } => BrowserTakeoverBanner {
                state: BrowserTakeoverState::Active {
                    session_id: session_id.clone(),
                    safe_origin: "trusted-session".to_owned(),
                    operator_label: "Human Operator".to_owned(),
                },
                can_start: false,
                can_complete: true,
                can_abort: true,
            },
            TakeoverTrustedState::Requested { session_id }
            | TakeoverTrustedState::Authenticating { session_id } => BrowserTakeoverBanner {
                state: BrowserTakeoverState::Requested {
                    session_id: session_id.clone(),
                    safe_origin: "trusted-session".to_owned(),
                    reason: "Operator takeover requested".to_owned(),
                },
                can_start: true,
                can_complete: false,
                can_abort: true,
            },
            TakeoverTrustedState::Idle | TakeoverTrustedState::Aborted { .. } => {
                BrowserTakeoverBanner::default()
            }
        };

        let mut vm =
            TrustedShellViewModel::new(auth_status, &self.state.active_theme.protected_shell);
        vm.pending_approvals = pending_approvals;
        vm.emergency_stop = EmergencyStopControl {
            active: self.state.activity.badge_counts.running_runs > 0,
            ..EmergencyStopControl::default()
        };
        vm.browser_takeover = takeover_banner;
        vm.enforce_invariants(&self.state.active_theme.protected_shell);
        vm
    }

    /// Dispatches a `client_core::Action` through the shared pure reducer.
    pub fn dispatch_core(&mut self, action: Action) -> Vec<Effect> {
        let effects = reduce(&mut self.state, action);
        // Re-assert fail-closed Studio WASM invariant when not unlocked.
        if !client_core::unlock_all_enabled() {
            self.state.studio.wasm_enabled = false;
            self.state.session.capabilities.wasm_guest_enabled = false;
        }
        effects
    }

    fn cancel_active_sse_stream(&mut self) {
        self.sse_cancel_flag.store(true, Ordering::SeqCst);
        self.sse_state.cancel();
        self.sse_connected = false;
    }

    fn cancel_all_active_uploads(&mut self) {
        for flag in self.active_upload_cancels.values() {
            flag.store(true, Ordering::SeqCst);
        }
        self.active_upload_cancels.clear();
    }

    /// Computes the next minimal incremental DOM patch against the previous snapshot.
    pub fn render_dom_patch(&mut self) -> MobileDomPatch {
        let snap = render::snapshot_from_session(self);
        self.patch_tracker.diff_and_commit(snap)
    }

    /// Handles Android `Activity.onStop()` / background transition:
    /// - Sets `AtomicBool` SSE cancel flag to interrupt the real SSE reader immediately
    /// - Disconnects SSE and Observe WebSocket immediately
    /// - Zeroizes and wipes Observe frame/texture buffer immediately
    pub fn on_background(&mut self) -> AndroidLifecycleReport {
        self.cancel_active_sse_stream();
        self.cancel_all_active_uploads();
        self.observe_cancel_flag.store(true, Ordering::SeqCst);
        self.observe_ws_connected = false;
        self.active_observe_subscription_id = None;
        self.active_observe_lease_id = None;
        self.state.browser_observe.on_app_backgrounded();
        self.state.browser_observe.freshness = ObserveFreshness::Disconnected;
        let _ = self.dispatch_core(Action::AppBackgrounded);

        AndroidLifecycleReport {
            phase: "background".to_owned(),
            sse_connected: self.sse_connected,
            observe_ws_connected: self.observe_ws_connected,
            observe_frame_wiped: !self.state.browser_observe.has_frame(),
            observe_has_frame: self.state.browser_observe.has_frame(),
            observe_freshness: self.state.browser_observe.freshness,
            requires_reauth: self.requires_reauth,
        }
    }

    /// Handles Android `Activity.onResume()` / foreground transition:
    /// - Enforces `requires_reauth = true` until real server `GET /v1/auth/session` 200 OK completes
    /// - Keeps SSE and Observe WS disconnected fail-closed until re-authorization succeeds
    pub fn on_resume(&mut self) -> AndroidLifecycleReport {
        self.requires_reauth = true;
        self.cancel_active_sse_stream();
        self.observe_ws_connected = false;
        if matches!(self.state.session.status, AuthStatus::Authenticated) {
            self.state.session.status = AuthStatus::NeedsReauth {
                reason: "android_resume_reauth_required".to_owned(),
            };
        }
        let _ = self.dispatch_core(Action::AppVisibilityChanged { visible: true });

        AndroidLifecycleReport {
            phase: "resume".to_owned(),
            sse_connected: self.sse_connected,
            observe_ws_connected: self.observe_ws_connected,
            observe_frame_wiped: !self.state.browser_observe.has_frame(),
            observe_has_frame: self.state.browser_observe.has_frame(),
            observe_freshness: self.state.browser_observe.freshness,
            requires_reauth: self.requires_reauth,
        }
    }

    fn is_authenticated_and_ready(&self) -> bool {
        !self.requires_reauth
            && matches!(self.state.session.status, AuthStatus::Authenticated)
            && self.backend_origin.is_some()
    }

    /// Configures a new backend origin, purging any prior scope/session/uploads if the origin changed.
    fn configure_backend_origin(&mut self, origin_url: &str) -> Result<(), String> {
        let origin = parse_backend_origin(origin_url).map_err(|e| e.to_string())?;
        let origin_changed = self
            .backend_origin
            .as_ref()
            .is_some_and(|prev| prev.origin() != origin.origin());

        if origin_changed {
            self.cancel_active_sse_stream();
            self.cancel_all_active_uploads();
            self.observe_ws_connected = false;
            self.requires_reauth = false;
            self.last_outcome_unknown = false;
            self.state.browser_observe.purge();
            let _ = self.dispatch_core(Action::LogoutAndPurge {
                reason: Some("android_backend_origin_changed".to_owned()),
            });
            self.customization_v2 =
                MobileCustomizationV2State::default_for_platform(MobilePlatform::Android);
            self.pending_v2_requests.clear();
            self.inflight_v2_requests.clear();
            self.last_capability_receipt_expectation = None;
            self.patch_tracker.reset();
            self.parity =
                client_mobile_shell::MobileParityState::new(self.state.session.scope.session_epoch);
        }

        self.selectable_models.clear();
        self.rotate_transport_identity(origin.origin().to_owned());
        self.backend_origin = Some(origin.clone());
        self.worker.send(WorkerCommand::ConfigureOrigin {
            origin,
            identity: self.identity.clone(),
        })
    }

    /// Native fresh-install login helper combining HTTPS origin validation, origin-change purge,
    /// and real `POST /v1/auth/session` dispatch on the background worker.
    pub fn login_with_origin_and_token(
        &mut self,
        origin_url: &str,
        token: String,
    ) -> AndroidDispatchResponse {
        if token.trim().is_empty() {
            return self.err_response("login token cannot be empty".to_owned());
        }
        if let Err(err) = self.configure_backend_origin(origin_url) {
            return self.err_response(err);
        }
        self.state.session.status = AuthStatus::Authenticating;
        if let Err(err) = self.worker.send(WorkerCommand::LoginWithToken {
            token,
            session_epoch: self.state.session.scope.session_epoch,
            identity: self.identity.clone(),
        }) {
            return self.err_response(err);
        }
        self.ok_response(true, 1)
    }

    /// Initiates a real 3-step SAF attachment upload from a private staged file path.
    /// The staged file is always deleted on completion, failure, or cancellation.
    pub fn upload_attachment_file(
        &mut self,
        file_path: String,
        file_name: String,
        mime_type: String,
        idempotency_key: String,
    ) -> AndroidDispatchResponse {
        if !self.is_authenticated_and_ready() {
            let _ = fs::remove_file(&file_path);
            return self.err_response(
                "session must be server-verified before uploading attachments".to_owned(),
            );
        }
        if file_name.trim().is_empty() {
            let _ = fs::remove_file(&file_path);
            return self.err_response("attachment file name cannot be empty".to_owned());
        }
        if !is_valid_attachment_mime(&mime_type) {
            let _ = fs::remove_file(&file_path);
            return self.err_response(format!("invalid attachment MIME type: {mime_type}"));
        }
        if idempotency_key.trim().is_empty() {
            let _ = fs::remove_file(&file_path);
            return self.err_response("attachment idempotency key cannot be empty".to_owned());
        }
        if file_path.trim().is_empty() || file_path.chars().any(char::is_control) {
            return self.err_response("invalid attachment file path".to_owned());
        }
        match fs::symlink_metadata(&file_path) {
            Ok(meta) if !meta.file_type().is_file() => {
                let _ = fs::remove_file(&file_path);
                self.err_response("staged attachment must be a regular file".to_owned())
            }
            Ok(meta) if meta.len() == 0 => {
                let _ = fs::remove_file(&file_path);
                self.err_response("attachment file cannot be empty".to_owned())
            }
            Ok(meta) if meta.len() > MAX_ATTACHMENT_UPLOAD_BYTES => {
                let _ = fs::remove_file(&file_path);
                self.err_response(format!(
                    "attachment exceeds maximum size of {} bytes",
                    MAX_ATTACHMENT_UPLOAD_BYTES
                ))
            }
            Ok(meta) => {
                let seq = self.next_upload_seq;
                self.next_upload_seq = self.next_upload_seq.saturating_add(1);
                let local_id = format!("android-att-{seq}");
                let draft = AttachmentDraft {
                    local_id: local_id.clone(),
                    file_name: file_name.clone(),
                    media_type: mime_type.clone(),
                    byte_length: meta.len(),
                    sha256: None,
                    upload_id: None,
                    artifact_id: None,
                    progress_bytes: 0,
                    status: AttachmentUploadStatus::Uploading,
                    preview_object_url: None,
                };
                let _ = self.dispatch_core(Action::AddAttachmentDraft { draft });

                let cancel_flag = Arc::new(AtomicBool::new(false));
                self.active_upload_cancels
                    .insert(local_id.clone(), Arc::clone(&cancel_flag));

                if let Err(err) = self.worker.send(WorkerCommand::UploadAttachmentFile {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    local_id: local_id.clone(),
                    file_path: file_path.clone(),
                    file_name,
                    mime_type,
                    idempotency_key,
                    cancel_flag,
                }) {
                    self.active_upload_cancels.remove(&local_id);
                    let _ = fs::remove_file(&file_path);
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            Err(err) => {
                let _ = fs::remove_file(&file_path);
                self.err_response(format!("cannot read staged attachment file: {err}"))
            }
        }
    }

    fn execute_effects(&mut self, effects: &[Effect], now_ms: u64) {
        let identity = self.identity.clone();
        for effect in effects {
            match effect {
                Effect::CancelAllInFlightRequests { .. } => {
                    self.cancel_active_sse_stream();
                    self.cancel_all_active_uploads();
                }
                Effect::CloseSseStream => {
                    self.cancel_active_sse_stream();
                }
                Effect::CloseBrowserObserveSocket => {
                    self.observe_cancel_flag.store(true, Ordering::SeqCst);
                    self.observe_ws_connected = false;
                    self.active_observe_subscription_id = None;
                    self.active_observe_lease_id = None;
                    self.state.browser_observe.wipe();
                }
                Effect::PurgeSecretStore | Effect::PurgeKvPrefix { .. } => {
                    // Keystore & local cache purge are enforced by Kotlin host on logout/origin change;
                    // Rust side guarantees in-memory credentials/streams/uploads are purged fail-closed.
                    self.cancel_active_sse_stream();
                    self.cancel_all_active_uploads();
                    self.state.browser_observe.purge();
                }
                Effect::RevokeObjectUrls { .. } => {
                    // Android uses private temp files with RAII cleanup rather than browser blob URLs.
                }
                Effect::FetchChannelMessages {
                    session_epoch,
                    channel_id,
                    thread_id,
                    before,
                    after,
                } => {
                    if self.is_authenticated_and_ready() {
                        if let Some(tid) = thread_id {
                            let _ = self.worker.send(WorkerCommand::FetchThreadMessages {
                                session_epoch: *session_epoch,
                                identity: identity.clone(),
                                thread_id: tid.clone(),
                                before: before.clone(),
                                after: after.clone(),
                            });
                        } else {
                            let _ = self.worker.send(WorkerCommand::FetchMessages {
                                session_epoch: *session_epoch,
                                identity: identity.clone(),
                                channel_id: channel_id.clone(),
                                before: before.clone(),
                                after: after.clone(),
                            });
                        }
                    }
                }
                Effect::PostMessage {
                    session_epoch,
                    channel_id,
                    thread_id,
                    content,
                    model,
                    artifact_ids,
                    idempotency_key,
                    logical_op_id,
                } => {
                    if self.is_authenticated_and_ready() {
                        if let Some(tid) = thread_id {
                            let _ = self.worker.send(WorkerCommand::SendThreadMessage {
                                session_epoch: *session_epoch,
                                identity: identity.clone(),
                                thread_id: tid.clone(),
                                content: content.clone(),
                                model: model.clone(),
                                artifact_ids: artifact_ids.clone(),
                                idempotency_key: idempotency_key.clone(),
                                logical_op_id: logical_op_id.clone(),
                            });
                        } else {
                            let _ = self.worker.send(WorkerCommand::SendMessage {
                                session_epoch: *session_epoch,
                                identity: identity.clone(),
                                channel_id: channel_id.clone(),
                                content: content.clone(),
                                model: model.clone(),
                                artifact_ids: artifact_ids.clone(),
                                idempotency_key: idempotency_key.clone(),
                                logical_op_id: logical_op_id.clone(),
                            });
                        }
                    }
                }
                Effect::CreatePersonalChatAndPostMessage {
                    session_epoch,
                    content,
                    model,
                    artifact_ids,
                    idempotency_key,
                    logical_op_id,
                    ..
                } => {
                    if self.is_authenticated_and_ready() {
                        let derived_title: String = content.trim().chars().take(48).collect();
                        let title = if derived_title.is_empty() {
                            "New Chat".to_owned()
                        } else {
                            derived_title
                        };
                        let _ = self
                            .worker
                            .send(WorkerCommand::CreatePersonalChatAndSendMessage {
                                session_epoch: *session_epoch,
                                identity: identity.clone(),
                                title,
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
                        let _ = self.worker.send(WorkerCommand::SubmitApprovalDecision {
                            session_epoch: *session_epoch,
                            identity: identity.clone(),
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
                        let _ = self.worker.send(WorkerCommand::LoadWorkspace {
                            session_epoch: *session_epoch,
                            identity: identity.clone(),
                        });
                    }
                }
                Effect::PersistStudioRelease { session_epoch, .. } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(WorkerCommand::GetStudioState {
                            session_epoch: *session_epoch,
                            identity: identity.clone(),
                        });
                    }
                }
                Effect::RollbackStudioToLkg {
                    session_epoch,
                    release_id,
                } => {
                    if self.is_authenticated_and_ready() {
                        let _ = self.worker.send(WorkerCommand::StudioRollback {
                            session_epoch: *session_epoch,
                            identity: identity.clone(),
                            confirm_reauth: true,
                            target_release_id: release_id.clone(),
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
                Effect::EmitNotice { .. } => {
                    // Surfaced via status snapshot / incremental DOM patch.
                }
            }
        }
    }

    fn start_real_sse_stream(
        &mut self,
        session_epoch: u64,
        channel_id: String,
        last_event_id: Option<String>,
    ) {
        self.cancel_active_sse_stream();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.sse_cancel_flag = Arc::clone(&cancel_flag);
        self.sse_state = DurableSseState::new(
            self.state.session.scope.revocation_epoch,
            SseReconnectPolicy::default(),
        );
        let _ = self.worker.send(WorkerCommand::ConnectSse {
            session_epoch,
            identity: self.identity.clone(),
            channel_id,
            last_event_id,
            revocation_epoch: self.state.session.scope.revocation_epoch,
            cancel_flag,
        });
    }

    /// Executes an [`AndroidCommand`] and returns a structured [`AndroidDispatchResponse`].
    pub fn execute_command(&mut self, cmd: AndroidCommand) -> AndroidDispatchResponse {
        match cmd {
            AndroidCommand::OpenHome => {
                let effects = self.dispatch_core(Action::OpenHome);
                self.channel_drawer_open = false;
                self.execute_effects(&effects, 0);
                self.ok_response(true, effects.len())
            }
            AndroidCommand::SelectSpace { space_id } => {
                let effects = self.dispatch_core(Action::SelectSpace {
                    space_id: space_id.clone(),
                });
                self.execute_effects(&effects, 0);
                if self.is_authenticated_and_ready() {
                    let _ = self.worker.send(WorkerCommand::LoadSpaceChannels {
                        session_epoch: self.state.session.scope.session_epoch,
                        identity: self.identity.clone(),
                        space_id,
                    });
                }
                self.ok_response(true, effects.len())
            }
            AndroidCommand::SelectChannel {
                space_id,
                channel_id,
            } => {
                let effects = self.dispatch_core(Action::SelectChannel {
                    space_id,
                    channel_id,
                });
                self.channel_drawer_open = false;
                self.execute_effects(&effects, 0);
                self.ok_response(true, effects.len())
            }
            AndroidCommand::ToggleChannelDrawer => {
                self.channel_drawer_open = !self.channel_drawer_open;
                self.ok_response(true, 0)
            }
            AndroidCommand::CloseChannelDrawer => {
                let was_open = self.channel_drawer_open;
                self.channel_drawer_open = false;
                self.ok_response(was_open, 0)
            }
            AndroidCommand::CycleTheme => {
                self.theme_preset = self.theme_preset.next();
                self.state.active_theme = self.theme_preset.to_snapshot();
                self.ok_response(true, 0)
            }
            AndroidCommand::SetThemeJson { theme_json } => {
                match parse_and_validate_theme(&theme_json) {
                    Ok(snapshot) => {
                        self.state.active_theme = snapshot;
                        self.ok_response(true, 0)
                    }
                    Err(err) => self.err_response(format!("invalid theme manifest: {err:?}")),
                }
            }
            AndroidCommand::UpdateDraft { text } => {
                let effects = self.dispatch_core(Action::UpdateDraft { text });
                self.ok_response(true, effects.len())
            }
            AndroidCommand::SubmitDraft { text, now_ms } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response(
                        "session must be server-verified before sending messages".to_owned(),
                    );
                }
                let has_uploading = self.state.chat.attachments.iter().any(|a| {
                    matches!(
                        a.status,
                        AttachmentUploadStatus::Pending | AttachmentUploadStatus::Uploading
                    )
                });
                if has_uploading {
                    return self.err_response(
                        "wait for active attachment uploads to finish before sending".to_owned(),
                    );
                }
                let _ = self.dispatch_core(Action::UpdateDraft { text: text.clone() });
                let has_completed_attachments = self
                    .state
                    .chat
                    .attachments
                    .iter()
                    .any(|a| a.artifact_id.is_some());
                if text.trim().is_empty() && !has_completed_attachments {
                    return self.err_response("message cannot be empty".to_owned());
                }
                let op_id = format!("android-msg-{now_ms}-{}", self.state.chat.messages.len());
                let effects = self.dispatch_core(Action::SubmitDraft {
                    logical_op_id: op_id,
                    now_ms,
                });
                let effect_count = effects.len();
                self.execute_effects(&effects, now_ms);
                self.ok_response(true, effect_count)
            }
            AndroidCommand::CompositionStart => {
                self.ime_guard.on_composition_start();
                self.ok_response(true, 0)
            }
            AndroidCommand::CompositionEnd { now_ms } => {
                self.ime_guard.on_composition_end(now_ms);
                self.ok_response(true, 0)
            }
            AndroidCommand::BackPressed => {
                if !matches!(self.state.navigation.right_panel, RightPanel::Closed) {
                    let effects = self.dispatch_core(Action::CloseRightPanel);
                    return self.ok_response(true, effects.len());
                }
                if self.channel_drawer_open {
                    self.channel_drawer_open = false;
                    return self.ok_response(true, 0);
                }
                self.ok_response(false, 0)
            }
            AndroidCommand::SetBackendOrigin { origin_url } => {
                match self.configure_backend_origin(&origin_url) {
                    Ok(()) => self.ok_response(true, 0),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::LoginWithToken { token } => {
                if self.backend_origin.is_none() {
                    return self.err_response("backend origin must be configured first".to_owned());
                }
                if token.trim().is_empty() {
                    return self.err_response("login token cannot be empty".to_owned());
                }
                self.state.session.status = AuthStatus::Authenticating;
                if let Err(err) = self.worker.send(WorkerCommand::LoginWithToken {
                    token,
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::VerifySessionWithServer {
                bearer_token,
                session_cookie,
                csrf_token,
            } => {
                if self.backend_origin.is_none() {
                    return self.err_response("backend origin must be configured first".to_owned());
                }
                let has_cred = bearer_token
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || session_cookie
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if !has_cred {
                    return self.err_response(
                        "credentials required to verify session with server".to_owned(),
                    );
                }
                if let Err(err) = self.worker.send(WorkerCommand::VerifySession {
                    bearer_token,
                    session_cookie,
                    csrf_token,
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::LoadWorkspace => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response(
                        "session must be server-verified before loading workspace".to_owned(),
                    );
                }
                if let Err(err) = self.worker.send(WorkerCommand::LoadWorkspace {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::FetchMessages {
                channel_id,
                before,
                after,
            } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response(
                        "session must be server-verified before fetching messages".to_owned(),
                    );
                }
                if let Err(err) = self.worker.send(WorkerCommand::FetchMessages {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    channel_id,
                    before,
                    after,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::SubmitApprovalDecision {
                approval_id,
                approved,
                now_ms,
            } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response(
                        "session must be server-verified before submitting approvals".to_owned(),
                    );
                }
                let op_id = format!("android-approval-{approval_id}-{now_ms}");
                let effects = self.dispatch_core(Action::SubmitApprovalDecision {
                    approval_id,
                    logical_op_id: op_id,
                    approved,
                    now_ms,
                });
                let count = effects.len();
                self.execute_effects(&effects, now_ms);
                self.ok_response(true, count)
            }
            AndroidCommand::AuthenticateSession { .. }
            | AndroidCommand::ReauthorizeSession { .. } => self.err_response(
                "local authentication/reauthorization without server verification is forbidden; use login_with_token or verify_session_with_server"
                    .to_owned(),
            ),
            AndroidCommand::EnableObserve => {
                if client_core::unlock_all_enabled() {
                    self.state.browser_observe.production_hard_off = false;
                    self.ok_response(true, 1)
                } else {
                    self.err_response(
                        "enabling Browser Observe is forbidden (production hard-off enforced)"
                            .to_owned(),
                    )
                }
            }
            AndroidCommand::ConnectStreams => {
                if self.requires_reauth {
                    return self.err_response(
                        "session re-authorization required before connecting SSE/Observe"
                            .to_owned(),
                    );
                }
                if !matches!(self.state.session.status, AuthStatus::Authenticated) {
                    return self.err_response(
                        "server-verified session required before connecting SSE/Observe".to_owned(),
                    );
                }
                if self.backend_origin.is_none() {
                    return self.err_response(
                        "backend origin must be configured before connecting SSE/Observe"
                            .to_owned(),
                    );
                }
                let Some(channel_id) = self
                    .state
                    .navigation
                    .active_channel_id()
                    .map(str::to_owned)
                    .or_else(|| self.state.chat.channel_id.clone())
                else {
                    return self.err_response(
                        "active channel required before connecting SSE stream".to_owned(),
                    );
                };
                self.start_real_sse_stream(
                    self.state.session.scope.session_epoch,
                    channel_id,
                    self.state.sse.last_event_id().map(str::to_owned),
                );
                // Observe WS remains fail-closed when production_hard_off is true.
                self.observe_ws_connected = false;
                self.ok_response(true, 1)
            }
            AndroidCommand::OpenObservePanel {
                session_id,
                task_id,
            } => {
                self.active_observe_session_id = Some(session_id.clone());
                let effects = self.dispatch_core(Action::OpenRightPanel {
                    panel: RightPanel::BrowserObserve {
                        session_id: session_id.clone(),
                        task_id,
                    },
                });
                if !self.requires_reauth
                    && matches!(self.state.session.status, AuthStatus::Authenticated)
                    && self.backend_origin.is_some()
                {
                    let _ = self.worker.send(WorkerCommand::ObserveCheckStatus {
                        session_epoch: self.state.session.scope.session_epoch,
                        identity: self.identity.clone(),
                        session_id,
                    });
                }
                self.ok_response(true, effects.len())
            }
            AndroidCommand::ObserveCheckStatus { session_id } => {
                if self.requires_reauth
                    || !matches!(self.state.session.status, AuthStatus::Authenticated)
                    || self.backend_origin.is_none()
                {
                    return self.err_response(
                        "authenticated session and backend origin required for Observe status"
                            .to_owned(),
                    );
                }
                self.active_observe_session_id = Some(session_id.clone());
                match self.worker.send(WorkerCommand::ObserveCheckStatus {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                }) {
                    Ok(()) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::ObserveStart { session_id } => {
                if self.requires_reauth
                    || !matches!(self.state.session.status, AuthStatus::Authenticated)
                    || self.backend_origin.is_none()
                {
                    return self.err_response(
                        "authenticated session and backend origin required to start Observe"
                            .to_owned(),
                    );
                }
                self.observe_cancel_flag.store(true, Ordering::SeqCst);
                let cancel_flag = Arc::new(AtomicBool::new(false));
                self.observe_cancel_flag = Arc::clone(&cancel_flag);
                self.active_observe_session_id = Some(session_id.clone());
                match self.worker.send(WorkerCommand::ObserveStart {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                    cancel_flag,
                }) {
                    Ok(()) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::ObserveSwitchTab { session_id, tab_id } => {
                if self.requires_reauth
                    || !matches!(self.state.session.status, AuthStatus::Authenticated)
                    || self.backend_origin.is_none()
                {
                    return self.err_response(
                        "authenticated session required to switch Observe tab".to_owned(),
                    );
                }
                let Some(subscription_id) = self.active_observe_subscription_id.clone() else {
                    return self.err_response(
                        "active observe subscription required to switch tab".to_owned(),
                    );
                };
                match self.worker.send(WorkerCommand::ObserveSwitchTab {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                    subscription_id,
                    tab_id,
                }) {
                    Ok(()) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::ObserveClose { session_id } => {
                self.observe_cancel_flag.store(true, Ordering::SeqCst);
                self.observe_ws_connected = false;
                let sub_id = self.active_observe_subscription_id.take();
                self.active_observe_lease_id = None;
                self.state.browser_observe.wipe();
                self.state.browser_observe.freshness = ObserveFreshness::Disconnected;
                let _ = self.worker.send(WorkerCommand::ObserveClose {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                    subscription_id: sub_id,
                });
                self.ok_response(true, 1)
            }
            AndroidCommand::ObserveTakeoverStart { session_id, reason } => {
                if self.requires_reauth
                    || !matches!(self.state.session.status, AuthStatus::Authenticated)
                    || self.backend_origin.is_none()
                {
                    return self.err_response(
                        "authenticated session required for browser takeover".to_owned(),
                    );
                }
                if self.state.browser_observe.production_hard_off {
                    return self.err_response(
                        "browser observation must be enabled by server capability before takeover"
                            .to_owned(),
                    );
                }
                self.state.browser_observe.takeover = TakeoverTrustedState::Requested {
                    session_id: session_id.clone(),
                };
                match self.worker.send(WorkerCommand::ObserveTakeoverStart {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                    reason,
                }) {
                    Ok(()) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::ObserveTakeoverInput {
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
                if self.requires_reauth
                    || !matches!(self.state.session.status, AuthStatus::Authenticated)
                    || self.backend_origin.is_none()
                {
                    return self.err_response(
                        "authenticated session required for takeover input".to_owned(),
                    );
                }
                let Some(lease_id) = self.active_observe_lease_id.clone() else {
                    return self.err_response(
                        "active human takeover lease required before sending input".to_owned(),
                    );
                };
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
                match self.worker.send(WorkerCommand::ObserveTakeoverInput {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                    input,
                }) {
                    Ok(()) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::ObserveTakeoverHandback { session_id } => {
                if self.requires_reauth
                    || !matches!(self.state.session.status, AuthStatus::Authenticated)
                    || self.backend_origin.is_none()
                {
                    return self.err_response(
                        "authenticated session required for takeover handback".to_owned(),
                    );
                }
                let lease_id = self.active_observe_lease_id.clone();
                match self.worker.send(WorkerCommand::ObserveTakeoverHandback {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    session_id,
                    lease_id,
                }) {
                    Ok(()) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::CloseRightPanel => {
                let effects = self.dispatch_core(Action::CloseRightPanel);
                self.ok_response(true, effects.len())
            }
            AndroidCommand::ValidateSurface { surface_json } => {
                let res = validate_surface_str(&surface_json);
                if res.valid {
                    self.ok_response(true, 0)
                } else {
                    self.err_response(format!(
                        "surface rejected: {:?} ({})",
                        res.reject_code,
                        res.message.unwrap_or_default()
                    ))
                }
            }
            AndroidCommand::RemoveAttachmentDraft { local_id } => {
                if let Some(flag) = self.active_upload_cancels.remove(&local_id) {
                    flag.store(true, Ordering::SeqCst);
                }
                let effects = self.dispatch_core(Action::RemoveAttachmentDraft { local_id });
                self.ok_response(true, effects.len())
            }
            AndroidCommand::CancelAttachmentUpload { local_id } => {
                if let Some(flag) = self.active_upload_cancels.remove(&local_id) {
                    flag.store(true, Ordering::SeqCst);
                }
                let effects = self.dispatch_core(Action::RemoveAttachmentDraft { local_id });
                self.ok_response(true, effects.len())
            }
            AndroidCommand::FetchModels => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before fetching models".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::FetchModels {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::CreatePersonalChat { title } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before creating personal chat".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::CreatePersonalChat {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    title,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::UpdatePersonalChat { chat_id, title, pinned, archived } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before updating personal chat".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::UpdatePersonalChat {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    chat_id,
                    title,
                    pinned,
                    archived,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::DeletePersonalChat { chat_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before deleting personal chat".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::DeletePersonalChat {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    chat_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::CreateSpace { name, description } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before creating space".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::CreateSpace {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    name,
                    description,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::UpdateSpace { space_id, name, pinned, archived } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before updating space".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::UpdateSpace {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    space_id,
                    name,
                    pinned,
                    archived,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::DeleteSpace { space_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before deleting space".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::DeleteSpace {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    space_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::CreateSpaceChannel { space_id, name, description } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before creating channel".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::CreateSpaceChannel {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    space_id,
                    name,
                    description,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::UpdateChannel { space_id, channel_id, name, pinned, archived } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before updating channel".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::UpdateChannel {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    space_id,
                    channel_id,
                    name,
                    pinned,
                    archived,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::DeleteChannel { space_id, channel_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before deleting channel".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::DeleteChannel {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    space_id,
                    channel_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::ListThreads { channel_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before listing threads".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::ListThreads {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    channel_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::CreateThread { channel_id, title, root_message_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before creating thread".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::CreateThread {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    channel_id,
                    title,
                    root_message_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::FetchThreadMessages { thread_id, before, after } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before fetching thread messages".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::FetchThreadMessages {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    thread_id,
                    before,
                    after,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::SendThreadMessage { thread_id, content, now_ms } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before sending thread message".to_owned());
                }
                let op_id = format!("android-thread-msg-{now_ms}");
                if let Err(err) = self.worker.send(WorkerCommand::SendThreadMessage {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    thread_id,
                    content,
                    model: None,
                    artifact_ids: Vec::new(),
                    idempotency_key: op_id.clone(),
                    logical_op_id: op_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::ListNotes { scope_kind, scope_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before listing notes".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::ListNotes {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    scope_kind,
                    scope_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::CreateNote { scope_kind, scope_id, title, body } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before creating note".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::CreateNote {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    scope_kind,
                    scope_id,
                    title,
                    body,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::UpdateNote { note_id, title, body } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before updating note".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::UpdateNote {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    note_id,
                    title,
                    body,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::DeleteNote { note_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before deleting note".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::DeleteNote {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    note_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::WorkspaceHubSelectSection { section } => {
                let res = self.parity.dispatch(
                    client_mobile_shell::MobileParityAction::WorkspaceHubSelectSection { section },
                );
                if !res.accepted {
                    return self.err_response(
                        res.error
                            .unwrap_or_else(|| "failed to select workspace hub section".to_owned()),
                    );
                }
                self.ok_response(true, 0)
            }
            AndroidCommand::WorkspaceHubSetLocale { locale } => {
                let res = self.parity.dispatch(
                    client_mobile_shell::MobileParityAction::WorkspaceHubSetLocale { locale },
                );
                if !res.accepted {
                    return self.err_response(
                        res.error
                            .unwrap_or_else(|| "failed to set workspace hub locale".to_owned()),
                    );
                }
                self.ok_response(true, 0)
            }
            AndroidCommand::WorkspaceHubDispatch { action } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response(
                        "session must be server-verified before workspace hub actions".to_owned(),
                    );
                }
                self.parity.session_epoch = self.state.session.scope.session_epoch;
                let res = self.parity.dispatch(
                    client_mobile_shell::MobileParityAction::WorkspaceHubDispatch {
                        platform: client_view_model::WorkspacePlatform::Android,
                        action,
                    },
                );
                if !res.accepted {
                    return self.err_response(
                        res.error
                            .unwrap_or_else(|| "workspace hub action rejected".to_owned()),
                    );
                }
                let count = res.requests.len();
                for req in res.requests {
                    if let Err(err) = self.worker.send(WorkerCommand::WorkspaceHubHttpRequest {
                        session_epoch: self.state.session.scope.session_epoch,
                        identity: self.identity.clone(),
                        request: req,
                    }) {
                        return self.err_response(err);
                    }
                }
                self.ok_response(true, count)
            }
            AndroidCommand::ListWatches => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before listing watches".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::ListWatches {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::CreateWatch { title, prompt, interval_seconds, channel_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before creating watch".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::CreateWatch {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    title,
                    prompt,
                    interval_seconds,
                    channel_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::ControlWatch { watch_id, action, idempotency_key } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before controlling watch".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::ControlWatch {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    watch_id,
                    action,
                    idempotency_key,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::DeleteWatch { watch_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before deleting watch".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::DeleteWatch {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    watch_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::RefreshActivity { filter } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before refreshing activity".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::RefreshActivity {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    filter,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::ControlTask { task_id, action, idempotency_key } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before controlling task".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::ControlTask {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    task_id,
                    action,
                    idempotency_key,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::DownloadArtifact { artifact_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before downloading artifact".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::DownloadArtifact {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    artifact_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::GetStudioState => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before fetching studio state".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::GetStudioState {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioGenerate { package_kind, prompt, model } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before generating studio package".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::StudioGenerate {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    package_kind,
                    prompt,
                    model,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioRollback { confirm_reauth, target_release_id } => {
                if !self.is_authenticated_and_ready() {
                    return self.err_response("session must be server-verified before rolling back studio".to_owned());
                }
                if let Err(err) = self.worker.send(WorkerCommand::StudioRollback {
                    session_epoch: self.state.session.scope.session_epoch,
                    identity: self.identity.clone(),
                    confirm_reauth,
                    target_release_id,
                }) {
                    return self.err_response(err);
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::ApplyCustomizationV2 { payload_json } => {
                let raw = if payload_json.trim().is_empty() {
                    "{}"
                } else {
                    payload_json.as_str()
                };
                if let Err(err) = validate_customization_v2_bridge_json(raw) {
                    return self.err_response(err);
                }
                match self.customization_v2.apply_json_payload(raw) {
                    Ok(_) => self.ok_response(true, 1),
                    Err(err) => self.err_response(err),
                }
            }
            AndroidCommand::RenderExtensionsV2 => {
                let _ = render::render_android_customization_v2_html(&self.customization_v2);
                self.ok_response(true, 0)
            }
            AndroidCommand::EnterSafeModeV2 { reason } => {
                self.customization_v2.enter_safe_mode(
                    reason.unwrap_or_else(|| "Android Safe Mode entered by operator".to_owned()),
                );
                self.ok_response(true, 1)
            }
            AndroidCommand::ExitSafeModeV2 => {
                self.customization_v2.exit_safe_mode();
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioV2Generate { prompt } => {
                if prompt.trim().is_empty() {
                    return self.err_response("studio_v2_prompt_required".to_string());
                }
                self.customization_v2.studio.open = true;
                self.customization_v2.studio.prompt_draft = prompt.clone();
                let body = serde_json::json!({
                    "prompt": prompt,
                    "packageKind": "client-ui",
                })
                .to_string();
                self.enqueue_v2_request(
                    "studio_v2_generate",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_STUDIO_GENERATE,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/studio/generate".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioV2Patch {
                base_release_id,
                prompt,
            } => {
                if base_release_id.trim().is_empty() || prompt.trim().is_empty() {
                    return self.err_response("studio_v2_patch_args_required".to_string());
                }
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
                self.enqueue_v2_request(
                    "studio_v2_patch",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_STUDIO_PATCH,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/studio/patch".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioV2Approve { draft_id } => {
                if draft_id.trim().is_empty() {
                    return self.err_response("studio_v2_draft_id_required".to_string());
                }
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
                self.enqueue_v2_request("studio_v2_approve", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioV2Activate { release_id } => {
                if release_id.trim().is_empty() {
                    return self.err_response("studio_v2_release_id_required".to_string());
                }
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
                    "platform": "android_webview",
                })
                .to_string();
                self.enqueue_v2_request("studio_v2_activate", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::StudioV2Rollback => {
                // Fail-closed: NEVER exit Safe Mode or mutate active state before real 2xx server response.
                let body = serde_json::json!({
                    "target": "lkg",
                    "expectedConfigRevision": self.customization_v2.config_revision,
                })
                .to_string();
                self.enqueue_v2_request(
                    "studio_v2_rollback",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_ROLLBACK,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/rollback".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::ExtensionV2Toggle {
                extension_id,
                enabled,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let (path, body) = if enabled {
                    let Some(ext) = self
                        .customization_v2
                        .extensions
                        .iter()
                        .find(|e| e.extension_id == ext_id)
                    else {
                        return self.err_response(format!(
                            "extension_active_release_id_missing:{ext_id}"
                        ));
                    };
                    let Some(release_id) = ext
                        .active_release_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return self.err_response(format!(
                            "extension_active_release_id_missing:{ext_id}"
                        ));
                    };
                    let expected_sha = ext
                        .artifact_sha256
                        .clone()
                        .or_else(|| self.customization_v2.studio.artifact_sha256.clone())
                        .unwrap_or_default();
                    let p = client_transport::customization_v2::route_ui_v2_release_activate(
                        release_id,
                    );
                    let b = serde_json::json!({
                        "expectedArtifactSha256": expected_sha,
                        "expectedConfigRevision": self.customization_v2.config_revision,
                        "platform": "android_webview",
                    })
                    .to_string();
                    (p, b)
                } else {
                    let p = client_transport::customization_v2::route_ui_v2_extension_disable(
                        ext_id,
                    );
                    let b = serde_json::json!({
                        "expectedConfigRevision": self.customization_v2.config_revision,
                    })
                    .to_string();
                    (p, b)
                };
                self.enqueue_v2_request("extension_v2_toggle", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ExtensionV2Revoke { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let Some(release_id) = self
                    .customization_v2
                    .extensions
                    .iter()
                    .find(|e| e.extension_id == ext_id)
                    .and_then(|e| e.active_release_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                else {
                    return self.err_response(format!(
                        "extension_active_release_id_missing:{ext_id}"
                    ));
                };
                let path = client_transport::customization_v2::route_ui_v2_release_revoke(
                    &release_id,
                );
                let body = serde_json::json!({ "reason": "user_revoked" }).to_string();
                self.enqueue_v2_request("extension_v2_revoke", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ExtensionV2Quarantine {
                extension_id,
                reason,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let path =
                    client_transport::customization_v2::route_ui_v2_extension_quarantine(ext_id);
                let body = serde_json::json!({
                    "reason": reason.as_deref().unwrap_or("operator_quarantine"),
                    "expectedConfigRevision": self.customization_v2.config_revision,
                })
                .to_string();
                self.enqueue_v2_request("extension_v2_quarantine", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ExtensionV2Recover { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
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
                let Some(release_id) = release_id else {
                    return self.err_response(format!(
                        "extension_active_release_id_missing:{ext_id}"
                    ));
                };
                let sha = ext_entry
                    .and_then(|e| e.artifact_sha256.clone())
                    .or_else(|| self.customization_v2.studio.artifact_sha256.clone())
                    .unwrap_or_default();
                let path =
                    client_transport::customization_v2::route_ui_v2_release_activate(&release_id);
                let body = serde_json::json!({
                    "expectedArtifactSha256": sha,
                    "expectedConfigRevision": self.customization_v2.config_revision,
                    "platform": "android",
                })
                .to_string();
                self.enqueue_v2_request("extension_v2_recover", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ExtensionV2Uninstall {
                extension_id,
                purge_storage,
                force,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let path =
                    client_transport::customization_v2::route_ui_v2_extension_uninstall(ext_id);
                let body = serde_json::json!({
                    "expectedConfigRevision": self.customization_v2.config_revision,
                    "purgeStorage": purge_storage.unwrap_or(true),
                    "force": force.unwrap_or(false),
                    "reason": "uninstalled_from_android",
                })
                .to_string();
                self.enqueue_v2_request("extension_v2_uninstall", "POST", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::MarketplaceV2List { visibility } => {
                let path = client_transport::customization_v2::route_ui_v2_marketplace_packages(
                    visibility.as_deref(),
                );
                self.enqueue_v2_request("marketplace_v2_list", "GET", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: GET {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::MarketplaceV2Search { query } => {
                self.customization_v2.marketplace_query = query.trim().to_owned();
                let path =
                    client_transport::customization_v2::route_ui_v2_marketplace_packages(None);
                self.enqueue_v2_request("marketplace_v2_search", "GET", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Searching marketplace: {}", self.customization_v2.marketplace_query);
                self.ok_response(true, 1)
            }
            AndroidCommand::MarketplaceV2Install { package_id } => {
                let pkg = package_id.trim();
                if pkg.is_empty() {
                    return self.err_response("package_id_required".to_string());
                }
                let path = client_transport::customization_v2::route_ui_v2_marketplace_install(pkg);
                self.enqueue_v2_request(
                    "marketplace_v2_install",
                    "POST",
                    &path,
                    Some("{}".to_owned()),
                );
                self.customization_v2.studio.status_message =
                    format!("Pending server response: POST {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::MarketplaceV2Publish {
                release_id,
                visibility,
                license,
            } => {
                let rid = release_id.trim();
                if rid.is_empty() {
                    return self.err_response("release_id_required".to_string());
                }
                let body = serde_json::json!({
                    "releaseId": rid,
                    "visibility": visibility.as_deref().unwrap_or("workspace"),
                    "license": license.as_deref().unwrap_or("MIT"),
                })
                .to_string();
                self.enqueue_v2_request(
                    "marketplace_v2_publish",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_MARKETPLACE_PUBLISH,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/marketplace/publish".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::ReleaseV2Export { release_id } => {
                let rid = release_id.trim();
                if rid.is_empty() {
                    return self.err_response("release_id_required".to_string());
                }
                let path = client_transport::customization_v2::route_ui_v2_release_export(rid);
                self.enqueue_v2_request("release_v2_export", "GET", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: GET {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ReleaseV2Import { bundle_json } => {
                let trimmed = bundle_json.trim();
                if trimmed.is_empty() {
                    return self.err_response("bundle_json_required".to_string());
                }
                self.enqueue_v2_request(
                    "release_v2_import",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_IMPORT,
                    Some(trimmed.to_owned()),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/releases/import".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::ReleaseV2List { extension_id } => {
                let path = client_transport::customization_v2::route_ui_v2_releases_for_extension(
                    extension_id.as_deref(),
                );
                self.enqueue_v2_request("release_v2_list", "GET", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: GET {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ReleaseV2Create { payload_json } => {
                let trimmed = payload_json.trim();
                if trimmed.is_empty() {
                    return self.err_response("payload_json_required".to_string());
                }
                self.enqueue_v2_request(
                    "release_v2_create",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_RELEASES,
                    Some(trimmed.to_owned()),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/releases".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::KvV2List { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let path = client_transport::customization_v2::route_ui_v2_kv_list(ext_id);
                self.enqueue_v2_request("kv_v2_list", "GET", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: GET {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::KvV2Get { extension_id, key } => {
                let ext_id = extension_id.trim();
                let k = key.trim();
                if ext_id.is_empty() || k.is_empty() {
                    return self.err_response("extension_id_and_key_required".to_string());
                }
                let path =
                    client_transport::customization_v2::route_ui_v2_extension_storage_key(ext_id, k);
                self.enqueue_v2_request("kv_v2_get", "GET", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: GET {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::KvV2Put {
                extension_id,
                key,
                value_json,
            } => {
                let ext_id = extension_id.trim();
                let k = key.trim();
                if ext_id.is_empty() || k.is_empty() {
                    return self.err_response("extension_id_and_key_required".to_string());
                }
                let val: serde_json::Value = serde_json::from_str(value_json.trim())
                    .unwrap_or_else(|_| serde_json::Value::String(value_json.clone()));
                let path =
                    client_transport::customization_v2::route_ui_v2_extension_storage_key(ext_id, k);
                let body = serde_json::json!({ "value": val }).to_string();
                self.enqueue_v2_request("kv_v2_put", "PUT", &path, Some(body));
                self.customization_v2.studio.status_message =
                    format!("Pending server response: PUT {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::KvV2Delete { extension_id, key } => {
                let ext_id = extension_id.trim();
                let k = key.trim();
                if ext_id.is_empty() || k.is_empty() {
                    return self.err_response("extension_id_and_key_required".to_string());
                }
                let path =
                    client_transport::customization_v2::route_ui_v2_extension_storage_key(ext_id, k);
                self.enqueue_v2_request("kv_v2_delete", "DELETE", &path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: DELETE {path}");
                self.ok_response(true, 1)
            }
            AndroidCommand::KvV2Purge { extension_id } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let keys: Vec<String> = self
                    .customization_v2
                    .extension_kv_entries
                    .iter()
                    .filter(|e| e.extension_id == ext_id)
                    .map(|e| e.key.clone())
                    .collect();
                if keys.is_empty() {
                    let path = client_transport::customization_v2::route_ui_v2_kv_list(ext_id);
                    self.enqueue_v2_request("kv_v2_purge", "GET", &path, None);
                } else {
                    for k in keys {
                        let path =
                            client_transport::customization_v2::route_ui_v2_extension_storage_key(
                                ext_id, &k,
                            );
                        self.enqueue_v2_request("kv_v2_purge", "DELETE", &path, None);
                    }
                }
                self.customization_v2.studio.status_message =
                    format!("Purging KV storage for {ext_id}");
                self.ok_response(true, 1)
            }
            AndroidCommand::ComposeV2Preview { release_ids } => {
                let body = serde_json::json!({
                    "platform": "android",
                    "viewportWidthPx": 412,
                    "releaseIds": release_ids,
                })
                .to_string();
                self.enqueue_v2_request(
                    "compose_v2_preview",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_COMPOSE_PREVIEW,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/compose/preview".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::CapabilityV2Reconcile {
                extension_id,
                operation_id,
            } => {
                let ext_id = extension_id.trim();
                if ext_id.is_empty() {
                    return self.err_response("extension_id_required".to_string());
                }
                let body = serde_json::json!({
                    "extensionId": ext_id,
                    "operationId": operation_id,
                    "markNotExecutedIfAbsent": true,
                })
                .to_string();
                self.enqueue_v2_request(
                    "capability_v2_reconcile",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_RECONCILE,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/capabilities/reconcile".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::ReferenceV2List => {
                self.enqueue_v2_request(
                    "reference_v2_list",
                    "GET",
                    client_transport::customization_v2::ROUTE_UI_V2_REFERENCE_EXTENSIONS,
                    None,
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: GET /v1/ui/v2/reference-extensions".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::SyncV2 { since_revision } => {
                if let Some(rev) = since_revision {
                    let body = serde_json::json!({
                        "deviceId": "android-webview",
                        "platform": "android_webview",
                        "appliedConfigRevision": rev,
                        "appliedRevocationEpoch": self.customization_v2.revocation_epoch,
                    })
                    .to_string();
                    self.enqueue_v2_request(
                        "sync_v2",
                        "POST",
                        client_transport::customization_v2::ROUTE_UI_V2_DEVICES_SYNC,
                        Some(body),
                    );
                    self.customization_v2.studio.status_message =
                        "Pending server response: POST /v1/ui/v2/devices/sync".to_owned();
                } else {
                    self.enqueue_v2_request(
                        "sync_v2",
                        "GET",
                        client_transport::customization_v2::ROUTE_UI_V2_STATE,
                        None,
                    );
                    self.customization_v2.studio.status_message =
                        "Pending server response: GET /v1/ui/v2/state".to_owned();
                }
                self.ok_response(true, 1)
            }
            AndroidCommand::LkgV2Promote { release_id: _ } => {
                let body = serde_json::json!({
                    "expectedConfigRevision": self.customization_v2.config_revision,
                })
                .to_string();
                self.enqueue_v2_request(
                    "lkg_v2_promote",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_PROMOTE_LKG,
                    Some(body),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/lkg/promote".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::CapabilityV2Execute {
                extension_id,
                capability,
                payload_json,
            } => {
                let ext_id = extension_id.trim();
                let cap_id = capability.trim();
                if ext_id.is_empty() || cap_id.is_empty() {
                    return self.err_response("capability_v2_args_required".to_string());
                }
                let input_val: serde_json::Value = serde_json::from_str(&payload_json)
                    .ok()
                    .filter(serde_json::Value::is_object)
                    .unwrap_or_else(|| serde_json::json!({}));
                let input_map = input_val.as_object().cloned().unwrap_or_default();
                let surface_id = input_map
                    .get("surfaceId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let action_id = input_map
                    .get("actionId")
                    .and_then(serde_json::Value::as_str);
                let msg_id_scope = input_map
                    .get("messageId")
                    .and_then(serde_json::Value::as_str);
                let mut form_inputs = if !surface_id.is_empty() {
                    self.customization_v2.collect_declarative_form_inputs(
                        surface_id,
                        ext_id,
                        action_id,
                        msg_id_scope,
                    )
                } else {
                    std::collections::BTreeMap::new()
                };
                for (k, v) in &input_map {
                    if !matches!(
                        k.as_str(),
                        "chatId"
                            | "channelId"
                            | "messageId"
                            | "messageText"
                            | "messageRole"
                            | "surfaceId"
                            | "actionId"
                    ) {
                        form_inputs.insert(k.clone(), v.clone());
                    }
                }
                let action_ctx = client_ui_model::ActionExecutionContext {
                    chat_id: input_map
                        .get("chatId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| self.state.chat.channel_id.clone()),
                    channel_id: input_map
                        .get("channelId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| self.state.chat.channel_id.clone()),
                    message_id: input_map
                        .get("messageId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    message_text: input_map
                        .get("messageText")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    message_role: input_map
                        .get("messageRole")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    composer_text: Some(self.state.chat.draft_text.clone()),
                    form_inputs,
                    extension_local_state: self
                        .customization_v2
                        .extension_data_models
                        .get(ext_id)
                        .cloned()
                        .unwrap_or_default(),
                };
                match client_core::resolve_capability_execution_target(cap_id, None, &action_ctx) {
                    Ok(client_core::CapabilityExecutionTarget::LocalUiAction(
                        client_core::LocalUiActionEffect::InsertComposerText { text },
                    )) => {
                        if !self.state.chat.draft_text.is_empty()
                            && !self.state.chat.draft_text.ends_with(' ')
                        {
                            self.state.chat.draft_text.push(' ');
                        }
                        self.state.chat.draft_text.push_str(&text);
                        self.customization_v2.studio.status_message =
                            format!("Inserted local composer text from {ext_id}");
                        self.ok_response(true, 1)
                    }
                    Ok(client_core::CapabilityExecutionTarget::LocalUiAction(
                        client_core::LocalUiActionEffect::NavigateRoute { route },
                    )) => {
                        self.customization_v2.studio.status_message =
                            format!("Navigated locally to {route}");
                        self.ok_response(true, 1)
                    }
                    Ok(client_core::CapabilityExecutionTarget::ServerCapability {
                        capability_id: resolved_cap,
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
                        let idempotency_key = format!("android-cap-{}", self.next_v2_request_seq);
                        let req = client_transport::CapabilityExecuteV2Request {
                            extension_id: ext_id.to_owned(),
                            release_sha256: release_sha256.clone(),
                            capability_id: resolved_cap,
                            payload,
                            confirmation_token: None,
                            artifact_sha256: Some(release_sha256),
                            config_revision: Some(self.customization_v2.config_revision as i64),
                            revocation_epoch: Some(self.customization_v2.revocation_epoch as i64),
                            idempotency_key: Some(idempotency_key.clone()),
                            approval_binding_sha256: None,
                        };
                        let body = serde_json::to_string(&req).unwrap_or_else(|_| "{}".to_owned());
                        self.enqueue_v2_request_with_idempotency_key(
                            "capability_v2_execute",
                            "POST",
                            client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_EXECUTE,
                            Some(body),
                            Some(idempotency_key),
                        );
                        self.customization_v2.studio.status_message =
                            "Pending server response: POST /v1/ui/v2/capabilities/execute"
                                .to_owned();
                        self.ok_response(true, 1)
                    }
                    Err(err) => self.err_response(format!("capability_v2_payload_rejected:{err}")),
                }
            }
            AndroidCommand::ConfirmCapabilityV2 { challenge_id } => {
                let cid = challenge_id.trim();
                let pending = match self.customization_v2.begin_confirm_capability(cid) {
                    Ok(p) => p,
                    Err(err) => return self.err_response(err),
                };
                let stable_op_id = pending.stable_operation_id().to_owned();
                let confirm_req = client_transport::CapabilityConfirmRequest {
                    challenge_id: pending.challenge_id,
                    extension_id: pending.extension_id,
                    capability_id: pending.capability_id,
                    release_id: pending.release_id,
                    artifact_sha256: pending.artifact_sha256,
                    payload_sha256: pending.payload_sha256,
                    config_revision: pending.config_revision,
                    revocation_epoch: pending.revocation_epoch,
                    operation_id: (!stable_op_id.is_empty()).then_some(stable_op_id.clone()),
                };
                let body = serde_json::to_string(&confirm_req).unwrap_or_else(|_| "{}".to_owned());
                self.enqueue_v2_request_with_idempotency_key(
                    "confirm_capability_v2",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_CONFIRM,
                    Some(body),
                    (!stable_op_id.is_empty()).then_some(stable_op_id),
                );
                self.customization_v2.studio.status_message =
                    "Pending server response: POST /v1/ui/v2/capabilities/confirm".to_owned();
                self.ok_response(true, 1)
            }
            AndroidCommand::CancelCapabilityConfirmV2 => {
                let _ = self.customization_v2.cancel_pending_confirmation();
                self.customization_v2.studio.status_message =
                    "Capability confirmation cancelled by user.".to_owned();
                self.ok_response(true, 0)
            }
            AndroidCommand::SetDeclarativeFormInputV2 {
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
                match self.customization_v2.set_declarative_form_input(
                    &surface_id,
                    &extension_id,
                    &node_id,
                    fname,
                    message_id.as_deref(),
                    action_id.as_deref(),
                    val,
                ) {
                    Ok(()) => self.ok_response(false, 0),
                    Err(err) => self.err_response(format!("declarative_form_input_rejected:{err}")),
                }
            }
            AndroidCommand::FetchCapabilityReceiptV2 {
                operation_key,
                extension_id,
            } => {
                let req = match client_transport::customization_v2::build_capability_receipt_request(
                    &operation_key,
                    &extension_id,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        return self.err_response(format!(
                            "capability_receipt_request_invalid:{err}"
                        ));
                    }
                };
                self.last_capability_receipt_expectation = Some((
                    operation_key.trim().to_owned(),
                    extension_id.trim().to_owned(),
                ));
                self.enqueue_v2_request("capability_v2_receipt", &req.method, &req.path, None);
                self.customization_v2.studio.status_message =
                    format!("Pending server response: {} {}", req.method, req.path);
                self.ok_response(true, 1)
            }
            AndroidCommand::Logout => {
                let current_epoch = self.state.session.scope.session_epoch;
                let logout_identity = self.identity.clone();
                let current_origin = self
                    .backend_origin
                    .as_ref()
                    .map(|o| o.origin().to_owned())
                    .unwrap_or_default();
                self.cancel_active_sse_stream();
                self.cancel_all_active_uploads();
                self.observe_ws_connected = false;
                self.requires_reauth = false;
                self.last_outcome_unknown = false;
                self.selectable_models.clear();
                self.customization_v2 =
                    MobileCustomizationV2State::default_for_platform(MobilePlatform::Android);
                self.pending_v2_requests.clear();
                self.inflight_v2_requests.clear();
            self.last_capability_receipt_expectation = None;
                self.state.browser_observe.purge();
                let _ = self.worker.send(WorkerCommand::Logout {
                    session_epoch: current_epoch,
                    identity: logout_identity,
                });
                let effects = self.dispatch_core(Action::LogoutAndPurge {
                    reason: Some("android_user_logout".to_owned()),
                });
                // Rotate transport identity so any in-flight responses from before logout are rejected.
                self.rotate_transport_identity(current_origin);
                self.patch_tracker.reset();
                self.parity = client_mobile_shell::MobileParityState::new(self.state.session.scope.session_epoch);
                self.ok_response(true, effects.len())
            }
        }
    }

    /// Drains asynchronous worker events without blocking, reduces them into `client-core::AppState`,
    /// and returns a structured poll report.
    pub fn poll_events(&mut self) -> AndroidPollEventsResponse {
        let raw_events = self.worker.drain_events();
        let mut summaries = Vec::with_capacity(raw_events.len());

        for evt in raw_events {
            // B-02: Strict TransportIdentityEnvelope verification on EVERY inbound worker event.
            // Logout emits with the pre-rotation identity, so allow LoggedOut through after epoch check;
            // all other events MUST strictly match session_instance_id, transport_instance_id,
            // session_generation, and canonical_origin (rejecting A->B->A stale replies).
            let is_logout_evt = matches!(evt, WorkerEvent::LoggedOut { .. });
            if !is_logout_evt && self.verify_event_identity(evt.identity()).is_err() {
                continue;
            }
            let current_epoch = self.state.session.scope.session_epoch;
            match evt {
                WorkerEvent::SessionVerified {
                    session_epoch,
                    auth_mode,
                    principal_label,
                    account_id,
                    tenant_id,
                    workspace_id,
                    revocation_epoch,
                    capabilities,
                    csrf_token,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.requires_reauth = false;
                    self.last_outcome_unknown = false;
                    let _ = self.dispatch_core(Action::LoginSucceeded {
                        auth_mode,
                        principal_label: principal_label.clone(),
                        account_id,
                        tenant_id,
                        workspace_id,
                        revocation_epoch,
                        capabilities,
                        csrf_token: csrf_token.map(SecretString::new),
                        expires_at_ms: None,
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "session_verified".to_owned(),
                        detail: principal_label,
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SessionVerificationFailed {
                    session_epoch,
                    reason,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.cancel_active_sse_stream();
                    self.cancel_all_active_uploads();
                    self.observe_ws_connected = false;
                    self.requires_reauth = true;
                    let _ = self.dispatch_core(Action::AuthFailed {
                        reason: reason.clone(),
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "session_verification_failed".to_owned(),
                        detail: Some(reason),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ModelsLoaded {
                    session_epoch,
                    models_count,
                    selectable_models,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.selectable_models = selectable_models;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "models_loaded".to_owned(),
                        detail: Some(format!("models={models_count}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::WorkspaceLoaded {
                    session_epoch,
                    spaces,
                    channels_by_space,
                    chats,
                    activity_items,
                    badge_counts,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.state.navigation.spaces = spaces;
                    self.state.navigation.channels_by_space = channels_by_space;
                    self.state.navigation.personal_chats = chats;
                    let _ = self.dispatch_core(Action::ActivityLoaded {
                        session_epoch,
                        items: activity_items,
                        badge_counts,
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "workspace_loaded".to_owned(),
                        detail: Some(format!("spaces={}", self.state.navigation.spaces.len())),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::PersonalChatCreated {
                    session_epoch,
                    chat,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let id = chat.chat_id.clone();
                    self.state.navigation.personal_chats.push(chat);
                    summaries.push(AndroidPolledEventSummary {
                        kind: "personal_chat_created".to_owned(),
                        detail: Some(id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::PersonalChatsUpdated {
                    session_epoch,
                    chats,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = chats.len();
                    self.state.navigation.personal_chats = chats;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "personal_chats_updated".to_owned(),
                        detail: Some(format!("count={count}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SpaceCreated {
                    session_epoch,
                    space,
                    default_channel,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let space_id = space.space_id.clone();
                    self.state.navigation.spaces.push(space);
                    if let Some(ch) = default_channel {
                        self.state
                            .navigation
                            .channels_by_space
                            .entry(space_id.clone())
                            .or_default()
                            .push(ch);
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "space_created".to_owned(),
                        detail: Some(space_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SpacesUpdated {
                    session_epoch,
                    spaces,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = spaces.len();
                    self.state.navigation.spaces = spaces;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "spaces_updated".to_owned(),
                        detail: Some(format!("count={count}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SpaceChannelsLoaded {
                    session_epoch,
                    space_id,
                    channels,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = channels.len();
                    self.state
                        .navigation
                        .channels_by_space
                        .insert(space_id.clone(), channels);
                    summaries.push(AndroidPolledEventSummary {
                        kind: "space_channels_loaded".to_owned(),
                        detail: Some(format!("{space_id}:{count}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ChannelCreated {
                    session_epoch,
                    space_id,
                    channel,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let ch_id = channel.channel_id.clone();
                    self.state
                        .navigation
                        .channels_by_space
                        .entry(space_id)
                        .or_default()
                        .push(channel);
                    summaries.push(AndroidPolledEventSummary {
                        kind: "channel_created".to_owned(),
                        detail: Some(ch_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::MessagesLoaded {
                    session_epoch,
                    channel_id,
                    items,
                    page_info,
                    preserve_older,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = items.len();
                    let _ = self.dispatch_core(Action::MessagesPageLoaded {
                        session_epoch,
                        channel_id: channel_id.clone(),
                        items,
                        page_info,
                        preserve_older,
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "messages_loaded".to_owned(),
                        detail: Some(format!("{channel_id}:{count}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::MessageSent {
                    session_epoch,
                    channel_id,
                    logical_op_id,
                    message,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.last_outcome_unknown = false;
                    let msg_id = message.id.clone();
                    if self.state.chat.channel_id.as_deref() == Some(channel_id.as_str())
                        || self.state.chat.channel_id.is_none()
                    {
                        self.state.chat.channel_id = Some(channel_id);
                        if !self.state.chat.messages.iter().any(|m| m.id == msg_id) {
                            self.state.chat.messages.push(*message);
                        }
                    }
                    let _ = self.dispatch_core(Action::ReconcileOperation {
                        logical_op_id,
                        server_confirmed: true,
                        now_ms: 0,
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "message_sent".to_owned(),
                        detail: Some(msg_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::MessageSendFailed {
                    session_epoch,
                    logical_op_id,
                    reason,
                    outcome_unknown,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.last_outcome_unknown = outcome_unknown;
                    if !outcome_unknown {
                        let _ = self.dispatch_core(Action::ReconcileOperation {
                            logical_op_id,
                            server_confirmed: false,
                            now_ms: 0,
                        });
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "message_send_failed".to_owned(),
                        detail: Some(reason),
                        outcome_unknown,
                    });
                }
                WorkerEvent::ThreadsLoaded {
                    session_epoch,
                    channel_id,
                    thread_ids,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "threads_loaded".to_owned(),
                        detail: Some(format!("{channel_id}:{}", thread_ids.len())),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ThreadCreated {
                    session_epoch,
                    thread_id,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "thread_created".to_owned(),
                        detail: Some(thread_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::NotesLoaded {
                    session_epoch,
                    note_ids,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "notes_loaded".to_owned(),
                        detail: Some(format!("count={}", note_ids.len())),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::NoteMutated {
                    session_epoch,
                    operation,
                    note_id,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: format!("note_{operation}"),
                        detail: Some(note_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::WorkspaceHubHttpResponse {
                    session_epoch,
                    identity: _,
                    request_kind,
                    status,
                    body,
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.parity.session_epoch = current_epoch;
                    let _ = self.parity.apply_workspace_hub_response(
                        client_view_model::WorkspacePlatform::Android,
                        session_epoch,
                        status,
                        &body,
                    );
                    summaries.push(AndroidPolledEventSummary {
                        kind: "workspace_hub_response".to_owned(),
                        detail: Some(format!("{request_kind}:{status}")),
                        outcome_unknown: status == 0,
                    });
                }
                WorkerEvent::WatchesLoaded {
                    session_epoch,
                    watch_ids,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "watches_loaded".to_owned(),
                        detail: Some(format!("count={}", watch_ids.len())),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::WatchMutated {
                    session_epoch,
                    operation,
                    watch_id,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: format!("watch_{operation}"),
                        detail: Some(watch_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ActivityRefreshed {
                    session_epoch,
                    activity_items,
                    badge_counts,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let count = activity_items.len();
                    let _ = self.dispatch_core(Action::ActivityLoaded {
                        session_epoch,
                        items: activity_items,
                        badge_counts,
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "activity_refreshed".to_owned(),
                        detail: Some(format!("count={count}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ApprovalSettled {
                    session_epoch,
                    approval_id,
                    logical_op_id,
                    result,
                    now_ms,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let _ = self.dispatch_core(Action::ApprovalDecisionSettled {
                        session_epoch,
                        approval_id: approval_id.clone(),
                        logical_op_id,
                        result,
                        now_ms,
                    });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "approval_settled".to_owned(),
                        detail: Some(approval_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::TaskControlled {
                    session_epoch,
                    task_id,
                    action,
                    status,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "task_controlled".to_owned(),
                        detail: Some(format!("{task_id}:{action}:{status}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ArtifactDownloaded {
                    session_epoch,
                    artifact_id,
                    media_type,
                    byte_length,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "artifact_downloaded".to_owned(),
                        detail: Some(format!("{artifact_id}:{media_type}:{byte_length}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::StudioStateLoaded {
                    session_epoch,
                    revocation_epoch,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    // Studio WASM stays disabled on Android only when not unlocked.
                    if !client_core::unlock_all_enabled() {
                        self.state.studio.wasm_enabled = false;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "studio_state_loaded".to_owned(),
                        detail: Some(format!("revocation_epoch={revocation_epoch}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::StudioMutated {
                    session_epoch,
                    operation,
                    detail,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: format!("studio_{operation}"),
                        detail: Some(detail),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::AttachmentUploaded {
                    session_epoch,
                    local_id,
                    artifact_id,
                    sha256,
                    byte_length,
                    media_type,
                    ..
                } => {
                    self.active_upload_cancels.remove(&local_id);
                    if session_epoch != current_epoch || self.requires_reauth {
                        continue;
                    }
                    if let Some(att) = self
                        .state
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|a| a.local_id == local_id)
                    {
                        att.artifact_id = Some(artifact_id.clone());
                        att.sha256 = sha256;
                        att.byte_length = byte_length;
                        att.media_type = media_type;
                        att.progress_bytes = byte_length;
                        att.status = AttachmentUploadStatus::Completed;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "attachment_uploaded".to_owned(),
                        detail: Some(artifact_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::AttachmentUploadFailed {
                    session_epoch,
                    local_id,
                    reason,
                    cancelled,
                    ..
                } => {
                    self.active_upload_cancels.remove(&local_id);
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if cancelled {
                        let _ = self.dispatch_core(Action::RemoveAttachmentDraft { local_id });
                    } else if let Some(att) = self
                        .state
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|a| a.local_id == local_id)
                    {
                        att.status = AttachmentUploadStatus::Failed {
                            reason: reason.clone(),
                        };
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "attachment_upload_failed".to_owned(),
                        detail: Some(reason),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SseConnected {
                    session_epoch,
                    channel_id,
                    ..
                } => {
                    if session_epoch != current_epoch || self.requires_reauth {
                        continue;
                    }
                    self.sse_connected = true;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "sse_connected".to_owned(),
                        detail: Some(channel_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SseEvent {
                    session_epoch,
                    event,
                    ..
                } => {
                    if session_epoch != current_epoch || self.requires_reauth {
                        continue;
                    }
                    let effects = self.dispatch_core(Action::SseEventReceived {
                        session_epoch,
                        event,
                    });
                    self.execute_effects(&effects, 0);
                    let _ = self.dispatch_core(Action::DrainSseQueue { max_items: 32 });
                    summaries.push(AndroidPolledEventSummary {
                        kind: "sse_event".to_owned(),
                        detail: None,
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SseHttpStatus {
                    session_epoch,
                    status_code,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    let effects = self.dispatch_core(Action::SseHttpStatus {
                        session_epoch,
                        status_code,
                    });
                    self.execute_effects(&effects, 0);
                    summaries.push(AndroidPolledEventSummary {
                        kind: "sse_http_status".to_owned(),
                        detail: Some(status_code.to_string()),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::SseDisconnected {
                    session_epoch,
                    reason,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.sse_connected = false;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "sse_disconnected".to_owned(),
                        detail: Some(reason),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ObserveStatusLoaded {
                    session_epoch,
                    session_id,
                    status,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if status.observation_available {
                        self.state.browser_observe.production_hard_off = false;
                        let task_id = self
                            .state
                            .browser_observe
                            .scoped_task_id
                            .clone()
                            .unwrap_or_else(|| session_id.clone());
                        let sub_id = self
                            .active_observe_subscription_id
                            .clone()
                            .unwrap_or_default();
                        self.state.browser_observe.bind_scope(
                            task_id,
                            session_id.clone(),
                            sub_id,
                            self.state.session.scope.revocation_epoch,
                        );
                    } else {
                        self.state.browser_observe.production_hard_off = true;
                        self.state.browser_observe.wipe();
                        self.observe_ws_connected = false;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "observe_status_loaded".to_owned(),
                        detail: Some(format!("available={}", status.observation_available)),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ObserveSubscribed {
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
                        .state
                        .browser_observe
                        .scoped_task_id
                        .clone()
                        .unwrap_or_else(|| session_id.clone());
                    self.state.browser_observe.bind_scope(
                        task_id,
                        session_id,
                        subscription_id.clone(),
                        self.state.session.scope.revocation_epoch,
                    );
                    // HTTP 201 alone is NOT Live; wait for first valid frame.
                    self.state.browser_observe.freshness = ObserveFreshness::Stale;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "observe_subscribed".to_owned(),
                        detail: Some(format!("{subscription_id}:gen={stream_generation}")),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ObserveBinaryFrame {
                    session_epoch,
                    session_id,
                    frame,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    if frame.meta.privacy_blocked
                        || frame
                            .meta
                            .revocation_epoch
                            .is_some_and(|e| e > self.state.session.scope.revocation_epoch)
                    {
                        self.state.browser_observe.wipe();
                        self.observe_ws_connected = false;
                        self.state.browser_observe.freshness = ObserveFreshness::Disconnected;
                        summaries.push(AndroidPolledEventSummary {
                            kind: "observe_frame_wiped".to_owned(),
                            detail: Some("privacy_or_revocation".to_owned()),
                            outcome_unknown: false,
                        });
                    } else {
                        self.observe_ws_connected = true;
                        let task_id = self
                            .state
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
                        let effects = self.dispatch_core(Action::BrowserObserveFrameReceived {
                            session_epoch,
                            task_id,
                            revocation_epoch: self.state.session.scope.revocation_epoch,
                            meta,
                            bytes: frame.image_bytes,
                        });
                        self.execute_effects(&effects, 0);
                        summaries.push(AndroidPolledEventSummary {
                            kind: "observe_binary_frame".to_owned(),
                            detail: Some(format!("seq={}", frame.meta.frame_seq)),
                            outcome_unknown: false,
                        });
                    }
                }
                WorkerEvent::ObserveStatusFrame {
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
                        .unwrap_or(true); // Fail-closed on unparseable status JSON
                    if should_wipe {
                        self.state.browser_observe.wipe();
                        self.observe_ws_connected = false;
                        self.state.browser_observe.freshness = ObserveFreshness::Disconnected;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "observe_status_frame".to_owned(),
                        detail: Some(if should_wipe {
                            "wiped".to_owned()
                        } else {
                            "ok".to_owned()
                        }),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ObserveWsDisconnected {
                    session_epoch,
                    reason,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    self.observe_ws_connected = false;
                    self.active_observe_subscription_id = None;
                    self.state.browser_observe.wipe();
                    self.state.browser_observe.freshness = ObserveFreshness::Disconnected;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "observe_ws_disconnected".to_owned(),
                        detail: Some(reason),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ObserveTabSwitched {
                    session_epoch,
                    tab_id,
                    ..
                } => {
                    if session_epoch != current_epoch {
                        continue;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "observe_tab_switched".to_owned(),
                        detail: Some(tab_id),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::ObserveTakeoverUpdated {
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
                        self.state.browser_observe.takeover =
                            TakeoverTrustedState::Active { session_id };
                    } else {
                        self.active_observe_lease_id = None;
                        self.state.browser_observe.takeover = TakeoverTrustedState::Idle;
                    }
                    summaries.push(AndroidPolledEventSummary {
                        kind: "observe_takeover_updated".to_owned(),
                        detail: Some(detail),
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::LoggedOut { .. } => {
                    self.sse_connected = false;
                    self.observe_ws_connected = false;
                    self.active_observe_subscription_id = None;
                    self.active_observe_lease_id = None;
                    summaries.push(AndroidPolledEventSummary {
                        kind: "logged_out".to_owned(),
                        detail: None,
                        outcome_unknown: false,
                    });
                }
                WorkerEvent::TransportError {
                    operation, message, ..
                } => {
                    summaries.push(AndroidPolledEventSummary {
                        kind: "transport_error".to_owned(),
                        detail: Some(format!("{operation}: {message}")),
                        outcome_unknown: false,
                    });
                }
            }
        }

        AndroidPollEventsResponse {
            ok: true,
            event_count: summaries.len(),
            events: summaries,
            status: self.status_snapshot(),
        }
    }

    /// Evaluates Gboard / Android WebView IME Enter key submission guard.
    #[must_use]
    pub fn should_submit_on_enter(
        &self,
        event_is_composing: bool,
        key_code: u32,
        shift_key: bool,
        now_ms: u64,
    ) -> bool {
        if shift_key {
            return false;
        }
        self.ime_guard
            .should_submit_on_enter(event_is_composing, Some(key_code), now_ms)
    }

    /// Returns a serializable [`AndroidStatusSnapshot`].
    #[must_use]
    pub fn status_snapshot(&self) -> AndroidStatusSnapshot {
        AndroidStatusSnapshot {
            theme_id: self.state.active_theme.id.clone(),
            theme_preset: self.theme_preset,
            section: self.state.navigation.section.clone(),
            auth_status: self.state.session.status.clone(),
            active_space_id: self.active_space_id(),
            active_channel_id: self
                .state
                .navigation
                .active_channel_id()
                .map(str::to_owned)
                .or_else(|| self.state.chat.channel_id.clone()),
            layout: self.mobile_layout(),
            message_count: self.state.chat.messages.len(),
            spaces_count: self.state.navigation.spaces.len(),
            pending_attachments_count: self.state.chat.attachments.len(),
            sse_connected: self.sse_connected,
            observe_ws_connected: self.observe_ws_connected,
            observe_hard_off: self.state.browser_observe.production_hard_off,
            observe_freshness: self.state.browser_observe.freshness,
            observe_has_frame: self.state.browser_observe.has_frame(),
            requires_reauth: self.requires_reauth,
            https_only_enforced: !cfg!(feature = "allow-loopback-http"),
            backend_origin: self.backend_origin.as_ref().map(|o| o.origin().to_owned()),
            keystore_backup_excluded: self.keystore_policy.require_backup_excluded,
        }
    }

    fn enqueue_v2_request(
        &mut self,
        operation: &str,
        method: &str,
        path: &str,
        body_json: Option<String>,
    ) {
        self.enqueue_v2_request_with_idempotency_key(operation, method, path, body_json, None);
    }

    fn enqueue_v2_request_with_idempotency_key(
        &mut self,
        operation: &str,
        method: &str,
        path: &str,
        body_json: Option<String>,
        idempotency_key: Option<String>,
    ) {
        let seq = self.next_v2_request_seq;
        self.next_v2_request_seq = self.next_v2_request_seq.saturating_add(1);
        let request_id = format!("android-v2-req-{seq}");
        let url = match &self.backend_origin {
            Some(origin) => format!("{}{}", origin.origin().trim_end_matches('/'), path),
            None => path.to_owned(),
        };
        let req = AndroidV2TransportRequest {
            request_id,
            operation: operation.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            url,
            body_json,
            idempotency_key: idempotency_key.filter(|k| !k.trim().is_empty()),
            session_epoch: self.state.session.scope.session_epoch,
            identity: self.identity.clone(),
        };
        self.pending_v2_requests.push(req);
    }

    /// Drains queued outbound `/v1/ui/v2/*` HTTP requests for the Android host transport.
    pub fn poll_requests(&mut self) -> Vec<AndroidV2TransportRequest> {
        let drained = std::mem::take(&mut self.pending_v2_requests);
        for req in &drained {
            self.inflight_v2_requests
                .insert(req.request_id.clone(), req.clone());
        }
        drained
    }

    /// Reconciles authoritative Customization Platform 2.0 state strictly from a real `/v1/ui/v2/*`
    /// server HTTP response. Non-2xx responses fail closed without mutating authoritative state.
    pub fn deliver_response(&mut self, response: AndroidV2TransportResponse) -> Result<(), String> {
        let req = self
            .inflight_v2_requests
            .remove(&response.request_id)
            .ok_or_else(|| format!("unknown_v2_request_id:{}", response.request_id))?;

        if req.session_epoch != self.state.session.scope.session_epoch
            || self.identity.verify_match(&req.identity).is_err()
        {
            return Err("stale_v2_response_identity_mismatch".to_owned());
        }

        if req.operation == "capability_v2_execute"
            && response.status == 409
            && let Some(challenge) = client_transport::parse_confirmation_challenge_from_error(
                response.status,
                &response.body_json,
            )
        {
            let orig_req: serde_json::Value = req
                .body_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| serde_json::json!({}));
            let orig_payload = orig_req
                .get("payload")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let orig_idem = orig_req
                .get("idempotencyKey")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let chat_id = orig_payload
                .get("chatId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let message_id = orig_payload
                .get("messageId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let preview =
                challenge
                    .confirmation_preview
                    .as_ref()
                    .map(|p| client_core::ConfirmationPreview {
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
                    });
            let stable_op_id = challenge
                .operation_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| (!orig_idem.is_empty()).then_some(orig_idem.clone()));
            let pending = client_mobile_shell::MobilePendingCapabilityConfirmation {
                challenge_id: challenge.challenge_id,
                extension_id: challenge.extension_id.clone(),
                capability_id: challenge.capability_id.clone(),
                release_id: challenge.release_id,
                artifact_sha256: challenge.artifact_sha256,
                payload_sha256: challenge.payload_sha256,
                config_revision: challenge.config_revision,
                revocation_epoch: challenge.revocation_epoch,
                expires_at: challenge.expires_at,
                summary: challenge.summary,
                original_payload_json: orig_payload.to_string(),
                idempotency_key: orig_idem,
                session_epoch: self.state.session.scope.session_epoch,
                chat_id,
                message_id,
                confirmation_preview: preview,
                auth_session_binding: challenge.auth_session_binding,
                operation_id: stable_op_id,
                confirmation_generation: 0,
            };
            match self.customization_v2.open_pending_confirmation(pending) {
                Ok(_) => {
                    self.customization_v2.studio.status_message = format!(
                        "Confirmation required: {} ({})",
                        challenge.capability_id, challenge.extension_id
                    );
                }
                Err(err) => {
                    self.customization_v2.studio.status_message = format!(
                        "Ignored concurrent confirmation for {} ({}): {err}",
                        challenge.capability_id, challenge.extension_id
                    );
                }
            }
            return Ok(());
        }

        if !(200..300).contains(&response.status) {
            if req.operation == "confirm_capability_v2"
                && self.customization_v2.confirmation_guard.is_in_flight()
            {
                let gen_now = self.customization_v2.confirmation_guard.generation();
                let _ = self
                    .customization_v2
                    .confirmation_guard
                    .fail_in_flight(gen_now);
            }
            self.customization_v2.studio.status_message =
                format!("Server rejected {} (HTTP {})", req.path, response.status);
            return Err(format!("server_http_error:{}", response.status));
        }

        let parsed: serde_json::Value = if response.body_json.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&response.body_json)
                .map_err(|err| format!("invalid_v2_response_json:{err}"))?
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

        match req.operation.as_str() {
            "studio_v2_generate" | "studio_v2_patch" => {
                if let Some(rel) = extracted_release_id {
                    self.customization_v2.studio.base_release_id = Some(rel.clone());
                    self.customization_v2.studio.status_message =
                        format!("Server draft ready: {rel}");
                } else {
                    self.customization_v2.studio.status_message =
                        format!("Server accepted {}", req.operation);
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
                    let _ = self
                        .customization_v2
                        .apply_json_payload(&response.body_json)?;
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
                    let _ = self
                        .customization_v2
                        .apply_json_payload(&response.body_json)?;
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
                self.customization_v2.studio.status_message = format!(
                    "Exported release bundle ({} bytes)",
                    response.body_json.len()
                );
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
                let ext_id = req
                    .path
                    .trim_start_matches("/v1/ui/v2/kv/")
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let count = self
                    .customization_v2
                    .apply_kv_entries_json(&ext_id, &parsed);
                self.customization_v2.studio.status_message =
                    format!("Loaded {count} KV entries for {ext_id}");
            }
            "kv_v2_get" | "kv_v2_put" => {
                self.customization_v2.studio.status_message =
                    format!("Completed {}", req.operation);
            }
            "kv_v2_delete" => {
                let mut parts = req.path.trim_start_matches("/v1/ui/v2/kv/").split('/');
                let ext_id = parts.next().unwrap_or_default();
                let key = parts.next().unwrap_or_default();
                self.customization_v2
                    .extension_kv_entries
                    .retain(|e| !(e.extension_id == ext_id && e.key == key));
                self.customization_v2.studio.status_message =
                    format!("Deleted KV key {ext_id}/{key}");
            }
            "kv_v2_purge" => {
                let ext_id = req
                    .path
                    .trim_start_matches("/v1/ui/v2/kv/")
                    .split('/')
                    .next()
                    .unwrap_or_default();
                self.customization_v2
                    .extension_kv_entries
                    .retain(|e| e.extension_id != ext_id);
                self.customization_v2.extension_data_models.remove(ext_id);
                self.customization_v2.studio.status_message =
                    format!("Purged KV storage for {ext_id}");
            }
            "compose_v2_preview"
            | "capability_v2_reconcile"
            | "reference_v2_list"
            | "release_v2_list"
            | "release_v2_create" => {
                self.customization_v2.studio.status_message =
                    format!("Completed {}", req.operation);
            }
            "sync_v2" => {
                if parsed.get("contributions").is_some()
                    || parsed.get("themeOverrides").is_some()
                    || parsed.get("loadReferenceExtensions").is_some()
                    || parsed.get("safeMode").is_some()
                    || parsed.get("extensions").is_some()
                {
                    let _ = self
                        .customization_v2
                        .apply_json_payload(&response.body_json)?;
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
            "confirm_capability_v2" => {
                let token = parsed
                    .get("confirmationToken")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "missing_confirmation_token".to_owned())?
                    .to_owned();
                let gen_now = self.customization_v2.confirmation_guard.generation();
                let Ok(pending) = self.customization_v2.complete_pending_confirmation(gen_now)
                else {
                    return Err("missing_pending_capability_confirmation".to_owned());
                };
                let stable_op_id = parsed
                    .get("operationId")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| pending.stable_operation_id().to_owned());
                let orig_payload: serde_json::Value =
                    serde_json::from_str(&pending.original_payload_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                let retry_req = client_transport::CapabilityExecuteV2Request {
                    extension_id: pending.extension_id,
                    release_sha256: pending.artifact_sha256.clone(),
                    capability_id: pending.capability_id,
                    payload: orig_payload,
                    confirmation_token: Some(token),
                    artifact_sha256: Some(pending.artifact_sha256),
                    config_revision: pending.config_revision,
                    revocation_epoch: pending.revocation_epoch,
                    idempotency_key: Some(stable_op_id.clone()),
                    approval_binding_sha256: None,
                };
                let body = serde_json::to_string(&retry_req).unwrap_or_else(|_| "{}".to_owned());
                self.enqueue_v2_request_with_idempotency_key(
                    "capability_v2_execute",
                    "POST",
                    client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_EXECUTE,
                    Some(body),
                    (!stable_op_id.is_empty()).then_some(stable_op_id),
                );
                self.customization_v2.studio.status_message =
                    "Confirmation accepted; executing capability with single-use token.".to_owned();
            }
            "capability_v2_receipt" => {
                let Some((exp_key, exp_ext)) = self.last_capability_receipt_expectation.as_ref()
                else {
                    self.customization_v2.studio.status_message =
                        "Capability receipt rejected (fail-closed): no pending receipt expectation"
                            .to_owned();
                    return Err(
                        "capability_receipt_verification_failed:missing_expectation".to_owned()
                    );
                };
                match client_transport::verify_capability_receipt_json(&parsed, exp_key, exp_ext) {
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::CommittedSuccess {
                        ..
                    }) => {
                        self.last_outcome_unknown = false;
                        self.customization_v2.studio.status_message =
                            "Capability receipt verified: COMMITTED_SUCCESS".to_owned();
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::CommittedFailure {
                        reason,
                        ..
                    }) => {
                        self.last_outcome_unknown = false;
                        self.customization_v2.studio.status_message =
                            format!("Capability receipt verified: COMMITTED_FAILURE ({reason})");
                    }
                    Ok(
                        client_transport::VerifiedCapabilityReceiptOutcome::ReconciledNotExecuted {
                            reason,
                        },
                    ) => {
                        self.last_outcome_unknown = false;
                        self.customization_v2.studio.status_message = format!(
                            "Capability receipt verified: RECONCILED_NOT_EXECUTED ({reason})"
                        );
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::InProgress) => {
                        self.last_outcome_unknown = true;
                        self.customization_v2.studio.status_message =
                            "Capability receipt status: IN_PROGRESS (locked)".to_owned();
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::OutcomeUnknown {
                        reason,
                    }) => {
                        self.last_outcome_unknown = true;
                        self.customization_v2.studio.status_message =
                            format!("Capability receipt status: OUTCOME_UNKNOWN ({reason})");
                    }
                    Ok(client_transport::VerifiedCapabilityReceiptOutcome::NotFoundOrExpired {
                        status,
                    }) => {
                        self.last_outcome_unknown = true;
                        self.customization_v2.studio.status_message =
                            format!("Capability receipt status: {status} (locked)");
                    }
                    Err(err) => {
                        self.last_outcome_unknown = true;
                        self.customization_v2.studio.status_message = format!(
                            "Capability receipt verification rejected (fail-closed): {err}"
                        );
                        return Err(format!("capability_receipt_verification_failed:{err}"));
                    }
                }
            }
            "capability_v2_execute" => {
                let gen_now = self.customization_v2.confirmation_guard.generation();
                let _ = self.customization_v2.complete_pending_confirmation(gen_now);
                let orig_req: serde_json::Value = req
                    .body_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| serde_json::json!({}));
                let ext_id = parsed
                    .get("extensionId")
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| {
                        orig_req
                            .get("extensionId")
                            .and_then(serde_json::Value::as_str)
                    })
                    .unwrap_or_default();
                let cap = parsed
                    .get("capabilityId")
                    .or_else(|| parsed.get("capability"))
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| {
                        orig_req
                            .get("capabilityId")
                            .and_then(serde_json::Value::as_str)
                    })
                    .unwrap_or("capability");
                if !ext_id.is_empty()
                    && let Some(output) = parsed.get("output").filter(|v| v.is_object())
                {
                    let orig_payload = orig_req.get("payload");
                    let chat_id = orig_payload
                        .and_then(|p| p.get("chatId"))
                        .and_then(serde_json::Value::as_str)
                        .or(self.state.chat.channel_id.as_deref());
                    let message_id = orig_payload
                        .and_then(|p| p.get("messageId"))
                        .and_then(serde_json::Value::as_str);
                    let scope_key = match (chat_id, message_id) {
                        (Some(c), Some(m)) if !c.is_empty() && !m.is_empty() => {
                            Some(client_ui_model::MessageExtensionScopeKey::new(
                                self.state.session.scope.session_epoch,
                                c,
                                m,
                            ))
                        }
                        _ => None,
                    };
                    let ext_model = self
                        .customization_v2
                        .extension_data_models
                        .entry(ext_id.to_owned())
                        .or_default();
                    let mut tmp_msg_map = std::collections::BTreeMap::new();
                    if client_core::apply_capability_result_to_bindings(
                        ext_id,
                        cap,
                        output,
                        ext_model,
                        &mut tmp_msg_map,
                        scope_key.as_ref(),
                    )
                    .is_ok()
                    {
                        for (sk, vals) in tmp_msg_map {
                            for (k, v) in vals {
                                self.customization_v2.set_message_scoped_binding(
                                    ext_id,
                                    sk.session_epoch,
                                    &sk.chat_id,
                                    &sk.message_id,
                                    k,
                                    v,
                                );
                            }
                        }
                    }
                }
                self.customization_v2.studio.status_message =
                    format!("Server executed capability: {cap}");
            }
            _ => {}
        }
        Ok(())
    }

    /// Returns an unattached fail-closed [`AndroidKeystoreAdapter`] reflecting this session's policy.
    #[must_use]
    pub fn unattached_keystore_adapter(&self) -> AndroidKeystoreAdapter {
        AndroidKeystoreAdapter::unattached(self.keystore_policy.clone())
    }

    fn ok_response(&self, consumed: bool, effect_count: usize) -> AndroidDispatchResponse {
        AndroidDispatchResponse {
            ok: true,
            consumed,
            error: None,
            requires_reauth: self.requires_reauth,
            outcome_unknown: self.last_outcome_unknown,
            effect_count,
            status: self.status_snapshot(),
        }
    }

    fn err_response(&self, message: String) -> AndroidDispatchResponse {
        AndroidDispatchResponse {
            ok: false,
            consumed: false,
            error: Some(message),
            requires_reauth: self.requires_reauth,
            outcome_unknown: self.last_outcome_unknown,
            effect_count: 0,
            status: self.status_snapshot(),
        }
    }
}

/// Validates a backend origin strictly under HTTPS-only policy (plaintext HTTP always forbidden).
pub fn validate_origin_https_only(raw_url: &str) -> Result<ProductOrigin, TransportError> {
    ProductOrigin::parse_with_policy(raw_url, OriginPolicy::StrictHttps)
}

/// Parses a backend origin using strict HTTPS-only in release/default builds,
/// and allowing loopback-only HTTP strictly when `allow-loopback-http` feature is enabled.
pub fn parse_backend_origin(raw_url: &str) -> Result<ProductOrigin, TransportError> {
    #[cfg(feature = "allow-loopback-http")]
    {
        ProductOrigin::parse_allowing_loopback_http(raw_url)
    }
    #[cfg(not(feature = "allow-loopback-http"))]
    {
        ProductOrigin::parse_with_policy(raw_url, OriginPolicy::StrictHttps)
    }
}

// ============================================================================
// Global Session Registry (used by JNI entrypoints & host tests)
// ============================================================================

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static SESSIONS: OnceLock<Mutex<BTreeMap<u64, AndroidAppSession>>> = OnceLock::new();

fn session_map() -> &'static Mutex<BTreeMap<u64, AndroidAppSession>> {
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Allocates a new [`AndroidAppSession`] and returns its numeric handle.
#[must_use]
pub fn create_session() -> u64 {
    let handle = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = session_map()
        .lock()
        .expect("android session registry poisoned");
    guard.insert(handle, AndroidAppSession::new());
    handle
}

/// Executes a closure against an existing session handle if present.
pub fn with_session<F, R>(handle: u64, f: F) -> Option<R>
where
    F: FnOnce(&mut AndroidAppSession) -> R,
{
    let mut guard = session_map()
        .lock()
        .expect("android session registry poisoned");
    guard.get_mut(&handle).map(f)
}

fn error_json_without_session(error: impl Into<String>, requires_reauth: bool) -> String {
    serde_json::json!({
        "ok": false,
        "consumed": false,
        "error": error.into(),
        "requires_reauth": requires_reauth,
        "outcome_unknown": false,
    })
    .to_string()
}

/// Dispatches a JSON [`AndroidCommand`] from native Kotlin / host tests (enforcing strict JSON validation).
#[must_use]
pub fn dispatch_json(handle: u64, command_json: &str) -> String {
    if let Err(err) = validate_strict_bridge_json(command_json) {
        return error_json_without_session(err, false);
    }
    let parsed: Result<AndroidCommand, _> = serde_json::from_str(command_json);
    match parsed {
        Ok(cmd) => with_session(handle, |session| {
            let resp = session.execute_command(cmd);
            serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
        })
        .unwrap_or_else(|| error_json_without_session("unknown_session_handle", false)),
        Err(err) => error_json_without_session(format!("invalid_command_json: {err}"), false),
    }
}

/// Dispatches a JSON command originating from the untrusted WebView JS boundary.
/// Enforces payload size cap, duplicate-key rejection, Unicode-escape immunity,
/// and `BridgeActionPrivilege::WebViewAllowed` contract gating.
#[must_use]
pub fn dispatch_webview_json(handle: u64, command_json: &str) -> String {
    if let Err(err) = validate_webview_bridge_json(command_json) {
        return error_json_without_session(err, false);
    }
    let parsed: Result<AndroidCommand, _> = serde_json::from_str(command_json);
    match parsed {
        Ok(cmd) => with_session(handle, |session| {
            let resp = session.execute_command(cmd);
            serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
        })
        .unwrap_or_else(|| error_json_without_session("unknown_session_handle", false)),
        Err(err) => error_json_without_session(format!("invalid_command_json: {err}"), false),
    }
}

/// Native-only login entrypoint validating HTTPS origin, purging prior origin scope if changed,
/// and executing real `POST /v1/auth/session` on the background worker.
#[must_use]
pub fn login_with_token_json(handle: u64, origin_url: &str, token: &str) -> String {
    with_session(handle, |session| {
        let resp = session.login_with_origin_and_token(origin_url, token.to_owned());
        serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    })
    .unwrap_or_else(|| error_json_without_session("unknown_session_handle", false))
}

/// Native-only SAF attachment upload entrypoint backed by `ProductClient::upload_attachment_bytes`.
#[must_use]
pub fn upload_attachment_file_json(
    handle: u64,
    file_path: &str,
    file_name: &str,
    mime_type: &str,
    idempotency_key: &str,
) -> String {
    with_session(handle, |session| {
        let resp = session.upload_attachment_file(
            file_path.to_owned(),
            file_name.to_owned(),
            mime_type.to_owned(),
            idempotency_key.to_owned(),
        );
        serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    })
    .unwrap_or_else(|| {
        let _ = fs::remove_file(file_path);
        error_json_without_session("unknown_session_handle", false)
    })
}

/// Drains queued outbound `/v1/ui/v2/*` HTTP requests for the session as JSON.
#[must_use]
pub fn poll_v2_requests_json(handle: u64) -> String {
    with_session(handle, |session| {
        let reqs = session.poll_requests();
        serde_json::to_string(&reqs).unwrap_or_else(|_| "[]".to_owned())
    })
    .unwrap_or_else(|| "[]".to_owned())
}

/// Delivers a real `/v1/ui/v2/*` HTTP response JSON back to the session for authoritative reconciliation.
#[must_use]
pub fn deliver_v2_response_json(handle: u64, response_json: &str) -> String {
    let parsed: Result<AndroidV2TransportResponse, _> = serde_json::from_str(response_json);
    match parsed {
        Ok(resp) => with_session(handle, |session| match session.deliver_response(resp) {
            Ok(()) => serde_json::json!({
                "ok": true,
                "configRevision": session.customization_v2.config_revision,
                "safeMode": session.customization_v2.safe_mode,
                "statusMessage": session.customization_v2.studio.status_message,
            })
            .to_string(),
            Err(err) => error_json_without_session(err, false),
        })
        .unwrap_or_else(|| error_json_without_session("unknown_session_handle", false)),
        Err(err) => error_json_without_session(format!("invalid_v2_response_json:{err}"), false),
    }
}

/// Drains pending background transport events for the session and returns serialized JSON.
#[must_use]
pub fn poll_events_json(handle: u64) -> String {
    with_session(handle, |session| {
        let resp = session.poll_events();
        serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    })
    .unwrap_or_else(|| error_json_without_session("unknown_session_handle", false))
}

/// Renders the static skeleton DOM HTML ONCE for initial WebView mount and resets the patch tracker.
#[must_use]
pub fn render_skeleton_html(handle: u64) -> String {
    with_session(handle, |session| {
        session.patch_tracker.reset();
        render::render_skeleton_with_customization_v2(session, &session.customization_v2)
    })
    .unwrap_or_else(|| "<div class=\"v8-error\">Session unavailable</div>".to_owned())
}

/// Renders the active Platform 2.0 extensions/Studio/Safe Mode HTML fragment for the session.
#[must_use]
pub fn render_extensions_v2_html(handle: u64) -> String {
    with_session(handle, |session| {
        render::render_android_customization_v2_html(&session.customization_v2)
    })
    .unwrap_or_else(|| "<div class=\"v8-error\">Session unavailable</div>".to_owned())
}

/// Computes and returns the minimal incremental [`MobileDomPatch`] JSON for the given session.
#[must_use]
pub fn render_patch_json(handle: u64) -> String {
    with_session(handle, |session| {
        let patch = session.render_dom_patch();
        serde_json::to_string(&patch).unwrap_or_else(|_| "{}".to_owned())
    })
    .unwrap_or_else(|| "{\"changedRegions\":[],\"attrsChanged\":false}".to_owned())
}

/// Handles `Activity.onStop()` background transition for the given session handle.
#[must_use]
pub fn on_lifecycle_background(handle: u64) -> String {
    with_session(handle, |session| {
        let report = session.on_background();
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
    })
    .unwrap_or_else(|| "{\"error\":\"unknown_session_handle\"}".to_owned())
}

/// Handles `Activity.onResume()` foreground transition for the given session handle.
#[must_use]
pub fn on_lifecycle_resume(handle: u64) -> String {
    with_session(handle, |session| {
        let report = session.on_resume();
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
    })
    .unwrap_or_else(|| "{\"error\":\"unknown_session_handle\"}".to_owned())
}

/// Handles Android `ConnectivityManager.NetworkCallback` recovery notifications by
/// resetting SSE reconnect backoff and waking the background stream immediately.
#[must_use]
pub fn on_network_changed(handle: u64) -> String {
    with_session(handle, |session| {
        let _ = session.worker.send(WorkerCommand::NotifyNetworkChanged);
        "{\"ok\":true}".to_owned()
    })
    .unwrap_or_else(|| "{\"ok\":false,\"error\":\"unknown_session_handle\"}".to_owned())
}

/// Destroys and purges the given session handle, cancelling SSE & uploads and zeroizing Observe frames.
pub fn destroy_session(handle: u64) {
    let mut guard = session_map()
        .lock()
        .expect("android session registry poisoned");
    if let Some(mut session) = guard.remove(&handle) {
        session.cancel_active_sse_stream();
        session.cancel_all_active_uploads();
        session.state.browser_observe.purge();
        session.observe_ws_connected = false;
    }
}

/// Returns the current JSON [`AndroidStatusSnapshot`] for the given session handle.
#[must_use]
pub fn get_status_json(handle: u64) -> String {
    with_session(handle, |session| {
        serde_json::to_string(&session.status_snapshot()).unwrap_or_else(|_| "{}".to_owned())
    })
    .unwrap_or_else(|| "{\"error\":\"unknown_session_handle\"}".to_owned())
}

/// Evaluates IME Enter key submission guard for the given session handle.
#[must_use]
pub fn should_submit_on_enter(
    handle: u64,
    event_is_composing: bool,
    key_code: u32,
    shift_key: bool,
    now_ms: u64,
) -> bool {
    with_session(handle, |session| {
        session.should_submit_on_enter(event_is_composing, key_code, shift_key, now_ms)
    })
    .unwrap_or(false)
}

/// Records throttled live render telemetry for an extension from Android WebView / native frame
/// callbacks into `ExtensionWatchdog` (R11-04). Excludes background, low-power, and OS stalls.
#[must_use]
pub fn record_render_telemetry_json(
    handle: u64,
    ext_id: &str,
    render_ms: f64,
    now_ms: u64,
    is_background: bool,
    is_low_power: bool,
    is_os_stall: bool,
) -> String {
    with_session(handle, |session| {
        let outcome = session.customization_v2.record_render_telemetry(
            ext_id,
            render_ms,
            now_ms,
            is_background,
            is_low_power,
            is_os_stall,
        );
        let safe_mode = session.customization_v2.watchdog.is_global_safe_mode()
            || session.customization_v2.safe_mode.active;
        serde_json::json!({
            "ok": true,
            "outcome": outcome,
            "quarantined": session.customization_v2.watchdog.is_extension_quarantined(ext_id),
            "safeMode": safe_mode,
            "globalSafeMode": safe_mode,
        })
        .to_string()
    })
    .unwrap_or_else(|| {
        serde_json::json!({"ok": false, "error": "invalid_session_handle"}).to_string()
    })
}

/// Records per-extension phase-accurate render telemetry (`ir_or_html_ms`, `dom_apply_ms`,
/// `frame_ms`) into `ExtensionWatchdog` without equal-split cross-blame (R12-05).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn record_render_phase_telemetry_json(
    handle: u64,
    ext_id: &str,
    ir_or_html_ms: f64,
    dom_apply_ms: f64,
    frame_ms: f64,
    now_ms: u64,
    is_background: bool,
    is_low_power: bool,
    is_os_stall: bool,
) -> String {
    with_session(handle, |session| {
        let timing =
            client_theme::ExtensionRenderPhaseTiming::new(ir_or_html_ms, dom_apply_ms, frame_ms);
        let outcome = session.customization_v2.record_render_phase_telemetry(
            ext_id,
            timing,
            now_ms,
            is_background,
            is_low_power,
            is_os_stall,
        );
        let safe_mode = session.customization_v2.watchdog.is_global_safe_mode()
            || session.customization_v2.safe_mode.active;
        serde_json::json!({
            "ok": true,
            "outcome": outcome,
            "quarantined": session.customization_v2.watchdog.is_extension_quarantined(ext_id),
            "safeMode": safe_mode,
            "globalSafeMode": safe_mode,
        })
        .to_string()
    })
    .unwrap_or_else(|| {
        serde_json::json!({"ok": false, "error": "invalid_session_handle"}).to_string()
    })
}
