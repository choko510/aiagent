use crate::studio_panel::{
    StudioCommand, StudioCommandOutcome, StudioV2Command, StudioV2CommandOutcome,
    execute_studio_command, execute_studio_v2_command,
};
use client_core::{
    RemoteDeviceActionRequest, RemoteDeviceCapabilities, RemoteDeviceConsent,
    RemoteDeviceControlAction, RemoteDeviceDetail, RemoteDeviceDispatch,
    RemoteDevicePairingSession, RemoteDeviceSummary, SseIncomingEvent,
};
pub use client_runtime::{
    LiveSyncPayload, chat_sse_to_incoming_event, core_to_dto_message, dto_to_core_activity,
    dto_to_core_channel, dto_to_core_chat, dto_to_core_message, dto_to_core_note,
    dto_to_core_page_info, dto_to_core_space, dto_to_core_thread, is_stale_epoch,
    make_login_action,
};
pub use client_runtime::{
    ModelCatalogDto, SessionInstanceId, TransportIdentityEnvelope, TransportIdentityMismatch,
    TransportInstanceId,
};
use client_runtime::{
    ServerProfile, SyncFailure, build_runtime_client_with_store, fetch_model_catalog,
    perform_full_sync,
};
use client_transport::ProductClientConfig;
use client_transport::autonomy::{
    CampaignControlResponseDto, CampaignSummaryDto, CreateCampaignRequestDto, CreateGoalRequestDto,
    CreateScheduleRequestDto, GoalDto, ReviseGoalRequestDto, ScheduleDto, SteerGoalRequestDto,
    UpdateScheduleRequestDto,
};
use client_transport::customization_v2::CustomizationV2HttpClient;
use client_transport::privacy::{
    CreateLegalHoldRequest, DsarCancelResponse, DsarDownloadResponse, DsarExportRequest,
    DsarExportResponse, ErasureConfirmRequest, ErasureConfirmResponse, ErasurePreviewRequest,
    ErasurePreviewResponse, LegalHoldSummary, PrivacyDataCategory, PrivacyJobKind,
    PrivacyJobStatus, PrivacyJobSummary, PrivacySubjectType, ReleaseLegalHoldResponse,
    RetentionPolicySummary, RunRetentionGcRequest, RunRetentionGcResponse,
    UpdateRetentionPolicyRequest,
};
use client_transport::{
    ActivityResponseDto, ApprovalDecisionRequest, AttachmentUploadCompleteResponse,
    AuthCredentials, ChannelDto, ChatSseEvent, CreateChannelRequest, CreateNoteRequest,
    CreatePersonalChatRequest, CreateSpaceRequest, CreateThreadRequest, CreateWatchRequest,
    DeviceCapabilitiesDto, DeviceConsentDto, DeviceConsentUpdateRequestDto,
    DeviceDetailResponseDto, DeviceDispatchDto, DevicePairApproveRequestDto,
    DevicePairStartRequestDto, DeviceSummaryDto, DurableSseState, LoginRequestDto, MessagePageDto,
    MessagePageQuery, NoteDto, PersonalChatDto, ProductClient, RemoteDeviceTaskSubmitRequestDto,
    SendMessageRequest, SendMessageResponse, SpaceDto, SseDisconnectReason, SseReconnectPolicy,
    TaskControlRequest, ThreadDto, TransportError, UpdateChannelRequest, UpdateNoteRequest,
    UpdatePersonalChatRequest, UpdateSpaceRequest, WatchDto,
};
use client_view_model::PrivacyActionIntent;
use client_view_model::autonomy::{AutonomyActionIntent, GoalKindVm};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, Receiver, Sender},
};
use std::thread::{self, JoinHandle};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedDesktopUiState {
    pub server_url: Option<String>,
    pub selected_space_id: Option<String>,
    pub selected_channel_id: Option<String>,
    pub selected_model: Option<String>,
    #[serde(default)]
    pub profiles: Vec<ServerProfile>,
    #[serde(default)]
    pub active_profile_id: Option<String>,
}

/// Returns `(store, ephemeral_warning)`. On Windows, OS Credential Manager/DPAPI initialization
/// failures are never silently hidden: `store` is `None` (ephemeral in-memory session only,
/// never plaintext disk fallback) and `ephemeral_warning` carries the diagnostic reason.
pub fn desktop_platform_secret_store_checked() -> (
    Option<Arc<dyn client_transport::SecretStore>>,
    Option<String>,
) {
    #[cfg(target_os = "windows")]
    {
        match crate::windows_secret_store::create_windows_secret_store() {
            Ok(store) => (Some(store), None),
            Err(err) => (
                None,
                Some(format!(
                    "Windows Credential Manager/DPAPI unavailable (ephemeral session only, no plaintext fallback): {err}"
                )),
            ),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        (
            Some(Arc::new(
                client_transport::MemorySecretStore::desktop_fail_closed(),
            )),
            None,
        )
    }
}

pub fn desktop_platform_secret_store() -> Option<Arc<dyn client_transport::SecretStore>> {
    desktop_platform_secret_store_checked().0
}

pub fn load_persisted_ui_state(dir: &Path) -> PersistedDesktopUiState {
    let path = dir.join("desktop_ui_state.json");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_persisted_ui_state(dir: &Path, state: &PersistedDesktopUiState) {
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join("desktop_ui_state.json");
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = std::fs::write(path, json);
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum PrivacyBridgeOutcome {
    Refreshed {
        jobs: Vec<PrivacyJobSummary>,
        retention_policies: Vec<RetentionPolicySummary>,
        legal_holds: Vec<LegalHoldSummary>,
    },
    DsarExportRequested(DsarExportResponse),
    DsarExportCancelled(DsarCancelResponse),
    DsarExportDownloaded(DsarDownloadResponse),
    ErasurePreviewed(ErasurePreviewResponse),
    ErasureConfirmed(ErasureConfirmResponse),
    ErasureRetried(ErasureConfirmResponse),
    RetentionPolicyUpdated(RetentionPolicySummary),
    LegalHoldPlaced(LegalHoldSummary),
    LegalHoldReleased(ReleaseLegalHoldResponse),
    RetentionGcTriggered(RunRetentionGcResponse),
    Failed {
        context: String,
        message: String,
    },
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum BridgeCommand {
    ConnectAndSync {
        session_epoch: u64,
        server_url: String,
        bearer_token: Option<String>,
        cookie: Option<String>,
        csrf_token: Option<String>,
    },
    Login {
        session_epoch: u64,
        server_url: String,
        token: String,
        ttl_seconds: Option<u64>,
    },
    ListSpaces {
        session_epoch: u64,
    },
    CreateSpace {
        session_epoch: u64,
        name: String,
        description: Option<String>,
    },
    UpdateSpace {
        session_epoch: u64,
        space_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteSpace {
        session_epoch: u64,
        space_id: String,
    },
    ListSpaceChannels {
        session_epoch: u64,
        space_id: String,
    },
    CreateSpaceChannel {
        session_epoch: u64,
        space_id: String,
        name: String,
        description: Option<String>,
    },
    UpdateChannel {
        session_epoch: u64,
        space_id: String,
        channel_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteChannel {
        session_epoch: u64,
        space_id: String,
        channel_id: String,
    },
    CreatePersonalChat {
        session_epoch: u64,
        title: String,
    },
    UpdatePersonalChat {
        session_epoch: u64,
        chat_id: String,
        title: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeletePersonalChat {
        session_epoch: u64,
        chat_id: String,
    },
    FetchChannelMessagesPage {
        session_epoch: u64,
        channel_id: String,
        thread_id: Option<String>,
        before: Option<String>,
        after: Option<String>,
        limit: Option<usize>,
        preserve_older: bool,
    },
    SendChannelMessage {
        session_epoch: u64,
        channel_id: String,
        thread_id: Option<String>,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    CreatePersonalChatAndPostMessage {
        session_epoch: u64,
        chat_id: String,
        channel_id: String,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    OpenChannelSse {
        session_epoch: u64,
        channel_id: String,
        thread_id: Option<String>,
        last_event_id: Option<String>,
        revocation_epoch: u64,
    },
    CloseChannelSse,
    UploadAttachment {
        session_epoch: u64,
        local_id: String,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
        idempotency_key: String,
    },
    ListChannelThreads {
        session_epoch: u64,
        channel_id: String,
    },
    CreateThread {
        session_epoch: u64,
        channel_id: String,
        title: String,
        root_message_id: Option<String>,
    },
    ListNotes {
        session_epoch: u64,
        scope_kind: String,
        scope_id: String,
    },
    CreateNote {
        session_epoch: u64,
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
    },
    RefreshActivity {
        session_epoch: u64,
        filter: Option<String>,
    },
    SubmitApprovalDecision {
        session_epoch: u64,
        approval_id: String,
        decision: String,
        idempotency_key: String,
    },
    ControlTask {
        session_epoch: u64,
        task_id: String,
        action: String,
        idempotency_key: String,
    },
    ControlWatch {
        session_epoch: u64,
        watch_id: String,
        action: String,
        idempotency_key: String,
    },
    DeleteWatch {
        session_epoch: u64,
        watch_id: String,
    },
    ExecuteStudio {
        session_epoch: u64,
        command: StudioCommand,
    },
    FetchModels {
        session_epoch: u64,
    },
    UpdateNote {
        session_epoch: u64,
        note_id: String,
        title: Option<String>,
        body: Option<String>,
    },
    DeleteNote {
        session_epoch: u64,
        note_id: String,
    },
    ListWatches {
        session_epoch: u64,
    },
    CreateWatch {
        session_epoch: u64,
        title: String,
        prompt: String,
        interval_seconds: Option<u64>,
        channel_id: Option<String>,
    },
    DownloadArtifact {
        session_epoch: u64,
        artifact_id: String,
    },
    ExecuteWorkspaceHubAction {
        session_epoch: u64,
        platform: client_view_model::WorkspacePlatform,
        action: client_view_model::WorkspaceHubAction,
        idempotency_key: Option<String>,
    },
    RefreshWorkspaceHubDomains {
        session_epoch: u64,
    },
    FetchArtifactDetail {
        session_epoch: u64,
        artifact_id: String,
    },
    CompareArtifactVersions {
        session_epoch: u64,
        base_artifact_id: String,
        other_artifact_id: String,
    },
    Logout {
        session_epoch: u64,
    },
    ExecuteStudioV2 {
        session_epoch: u64,
        command: StudioV2Command,
    },
    ExecutePrivacy {
        session_epoch: u64,
        intent: PrivacyActionIntent,
    },
    ExecuteAutonomy {
        session_epoch: u64,
        intent: AutonomyActionIntent,
    },
    FetchRemoteDevices {
        session_epoch: u64,
    },
    FetchRemoteDeviceDetail {
        session_epoch: u64,
        device_id: String,
    },
    StartRemoteDevicePairing {
        session_epoch: u64,
        display_name: String,
        origin: String,
        device_id: Option<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    ApproveRemoteDevicePairing {
        session_epoch: u64,
        pairing_id: String,
        verification_code: String,
        idempotency_key: String,
        logical_op_id: String,
    },
    ControlRemoteDevice {
        session_epoch: u64,
        device_id: String,
        control: RemoteDeviceControlAction,
        idempotency_key: String,
        logical_op_id: String,
    },
    UpdateRemoteDeviceConsent {
        session_epoch: u64,
        device_id: String,
        capability_kind: String,
        granted: bool,
        target_scope_json: String,
        ttl_seconds: Option<u64>,
        idempotency_key: String,
        logical_op_id: String,
    },
    SubmitRemoteDeviceTask {
        session_epoch: u64,
        request: RemoteDeviceActionRequest,
        idempotency_key: String,
    },
    /// Restores persisted credentials from the OS `SecretStore` and runs initial sync.
    RestoreSession {
        session_epoch: u64,
        server_url: String,
        profile_id: Option<String>,
    },
    /// Switches active server/workspace, purging stale credentials if requested and rotating identity.
    SwitchServerOrWorkspace {
        session_epoch: u64,
        server_url: String,
        profile_id: Option<String>,
        purge_previous_credentials: bool,
    },
    /// Browser Live Observation & Takeover lifecycle commands (SPEC-GAP-0084).
    ObserveCheckStatus {
        session_epoch: u64,
        session_id: String,
    },
    ObserveStart {
        session_epoch: u64,
        session_id: String,
        task_id: String,
        tab_id: Option<String>,
        fps: Option<f32>,
        format: Option<String>,
        idempotency_key: Option<String>,
    },
    ObserveSwitchTab {
        session_epoch: u64,
        session_id: String,
        subscription_id: String,
        tab_id: String,
    },
    ObserveClose {
        session_epoch: u64,
        session_id: String,
        subscription_id: String,
    },
    ObserveTakeoverStart {
        session_epoch: u64,
        session_id: String,
        reason: String,
        ticket_ttl_seconds: Option<u32>,
        lease_ttl_seconds: Option<u32>,
    },
    ObserveTakeoverInput {
        session_epoch: u64,
        session_id: String,
        request: client_transport::observe_ws::TakeoverInputRequestDto,
    },
    ObserveTakeoverHandback {
        session_epoch: u64,
        session_id: String,
        storage_state_attached: bool,
    },
    ObserveControl {
        session_epoch: u64,
        command: client_transport::ObserveClientCommand,
    },
    ObserveReconnect {
        session_epoch: u64,
    },
    Shutdown,
}

impl std::fmt::Debug for BridgeCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectAndSync {
                session_epoch,
                server_url,
                bearer_token,
                cookie,
                csrf_token,
            } => f
                .debug_struct("ConnectAndSync")
                .field("session_epoch", session_epoch)
                .field("server_url", server_url)
                .field("bearer_token", &bearer_token.as_ref().map(|_| "[REDACTED]"))
                .field("cookie", &cookie.as_ref().map(|_| "[REDACTED]"))
                .field("csrf_token", &csrf_token.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Login {
                session_epoch,
                server_url,
                ttl_seconds,
                ..
            } => f
                .debug_struct("Login")
                .field("session_epoch", session_epoch)
                .field("server_url", server_url)
                .field("token", &"[REDACTED]")
                .field("ttl_seconds", ttl_seconds)
                .finish(),
            Self::ObserveControl {
                session_epoch,
                command,
            } => f
                .debug_struct("ObserveControl")
                .field("session_epoch", session_epoch)
                .field("command", command)
                .finish(),
            Self::ObserveReconnect { session_epoch } => f
                .debug_struct("ObserveReconnect")
                .field("session_epoch", session_epoch)
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
            _ => f.write_str("BridgeCommand(<redacted>)"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum BridgeEvent {
    LiveSyncCompleted {
        session_epoch: u64,
        payload: Box<LiveSyncPayload>,
    },
    Unauthenticated {
        session_epoch: u64,
        reason: String,
    },
    Error {
        session_epoch: u64,
        context: String,
        message: String,
    },
    SpacesLoaded {
        session_epoch: u64,
        spaces: Vec<SpaceDto>,
    },
    SpaceCreated {
        session_epoch: u64,
        space: SpaceDto,
        default_channel: Option<ChannelDto>,
    },
    ChannelsLoaded {
        session_epoch: u64,
        space_id: String,
        channels: Vec<ChannelDto>,
    },
    ChannelCreated {
        session_epoch: u64,
        space_id: String,
        channel: ChannelDto,
    },
    PersonalChatsLoaded {
        session_epoch: u64,
        chats: Vec<PersonalChatDto>,
    },
    PersonalChatCreated {
        session_epoch: u64,
        chat: PersonalChatDto,
    },
    MessagesPageLoaded {
        session_epoch: u64,
        channel_id: String,
        thread_id: Option<String>,
        page: MessagePageDto,
        preserve_older: bool,
    },
    MessageSent {
        session_epoch: u64,
        channel_id: String,
        response: SendMessageResponse,
        logical_op_id: String,
    },
    MessageSendFailed {
        session_epoch: u64,
        logical_op_id: String,
        reason: String,
    },
    SseEvent {
        session_epoch: u64,
        event: SseIncomingEvent,
    },
    SseStatus {
        session_epoch: u64,
        status_code: u16,
    },
    AttachmentUploaded {
        session_epoch: u64,
        local_id: String,
        response: AttachmentUploadCompleteResponse,
    },
    AttachmentUploadFailed {
        session_epoch: u64,
        local_id: String,
        reason: String,
    },
    ThreadsLoaded {
        session_epoch: u64,
        channel_id: String,
        threads: Vec<ThreadDto>,
    },
    ThreadCreated {
        session_epoch: u64,
        channel_id: String,
        thread: ThreadDto,
    },
    NotesLoaded {
        session_epoch: u64,
        scope_kind: String,
        scope_id: String,
        notes: Vec<NoteDto>,
    },
    NoteCreated {
        session_epoch: u64,
        note: NoteDto,
    },
    ActivityRefreshed {
        session_epoch: u64,
        activity: ActivityResponseDto,
    },
    ApprovalOutcomeUnknown {
        session_epoch: u64,
        approval_id: String,
        reason: String,
    },
    StudioOutcome {
        session_epoch: u64,
        outcome: StudioCommandOutcome,
    },
    StudioV2Outcome {
        session_epoch: u64,
        outcome: StudioV2CommandOutcome,
    },
    ModelsLoaded {
        session_epoch: u64,
        catalog: ModelCatalogDto,
    },
    NoteUpdated {
        session_epoch: u64,
        note: NoteDto,
    },
    NoteDeleted {
        session_epoch: u64,
        note_id: String,
    },
    WatchesLoaded {
        session_epoch: u64,
        watches: Vec<WatchDto>,
    },
    WatchCreated {
        session_epoch: u64,
        watch: WatchDto,
    },
    ArtifactDownloaded {
        session_epoch: u64,
        artifact_id: String,
        content_type: Option<String>,
        byte_length: usize,
        bytes: Vec<u8>,
        sha256: String,
    },
    WorkspaceHubActionOutcome {
        session_epoch: u64,
        action_kind: String,
        request_path: String,
        status_code: u16,
        detail: String,
    },
    WorkspaceHubDomainsLoaded {
        session_epoch: u64,
        input: Box<client_view_model::WorkspaceHubInput>,
    },
    ArtifactDetailLoaded {
        session_epoch: u64,
        artifact_id: String,
        response_json: String,
    },
    ArtifactComparisonLoaded {
        session_epoch: u64,
        base_artifact_id: String,
        other_artifact_id: String,
        response_json: String,
    },
    ArtifactOperationFailed {
        session_epoch: u64,
        artifact_id: String,
        operation: String,
        error: String,
    },
    RemoteDevicesLoaded {
        session_epoch: u64,
        capabilities: Option<RemoteDeviceCapabilities>,
        devices: Vec<RemoteDeviceSummary>,
    },
    RemoteDeviceDetailLoaded {
        session_epoch: u64,
        detail: RemoteDeviceDetail,
    },
    RemoteDevicePairingStarted {
        session_epoch: u64,
        logical_op_id: String,
        pairing: RemoteDevicePairingSession,
    },
    RemoteDevicePairingApproved {
        session_epoch: u64,
        logical_op_id: String,
        pairing_id: String,
        device: RemoteDeviceSummary,
    },
    RemoteDeviceControlSettled {
        session_epoch: u64,
        logical_op_id: String,
        device: RemoteDeviceSummary,
    },
    RemoteDeviceConsentUpdated {
        session_epoch: u64,
        logical_op_id: String,
        device_id: String,
        consent: RemoteDeviceConsent,
    },
    RemoteDeviceTaskAccepted {
        session_epoch: u64,
        logical_op_id: String,
        device_id: String,
        task_id: String,
        run_id: Option<String>,
    },
    RemoteDeviceOperationOutcomeUnknown {
        session_epoch: u64,
        logical_op_id: String,
        reason: String,
    },
    RemoteDeviceRequestFailed {
        session_epoch: u64,
        logical_op_id: Option<String>,
        error: String,
    },
    PrivacyOutcome {
        session_epoch: u64,
        outcome: PrivacyBridgeOutcome,
    },
    AutonomyOutcome {
        session_epoch: u64,
        outcome: AutonomyBridgeOutcome,
    },
    LoggedOut {
        session_epoch: u64,
    },
}

impl BridgeEvent {
    #[must_use]
    pub fn session_epoch(&self) -> u64 {
        match self {
            Self::LiveSyncCompleted { session_epoch, .. }
            | Self::Unauthenticated { session_epoch, .. }
            | Self::Error { session_epoch, .. }
            | Self::SpacesLoaded { session_epoch, .. }
            | Self::SpaceCreated { session_epoch, .. }
            | Self::ChannelsLoaded { session_epoch, .. }
            | Self::ChannelCreated { session_epoch, .. }
            | Self::PersonalChatsLoaded { session_epoch, .. }
            | Self::PersonalChatCreated { session_epoch, .. }
            | Self::MessagesPageLoaded { session_epoch, .. }
            | Self::MessageSent { session_epoch, .. }
            | Self::MessageSendFailed { session_epoch, .. }
            | Self::SseEvent { session_epoch, .. }
            | Self::SseStatus { session_epoch, .. }
            | Self::AttachmentUploaded { session_epoch, .. }
            | Self::AttachmentUploadFailed { session_epoch, .. }
            | Self::ThreadsLoaded { session_epoch, .. }
            | Self::ThreadCreated { session_epoch, .. }
            | Self::NotesLoaded { session_epoch, .. }
            | Self::NoteCreated { session_epoch, .. }
            | Self::ActivityRefreshed { session_epoch, .. }
            | Self::ApprovalOutcomeUnknown { session_epoch, .. }
            | Self::StudioOutcome { session_epoch, .. }
            | Self::StudioV2Outcome { session_epoch, .. }
            | Self::ModelsLoaded { session_epoch, .. }
            | Self::NoteUpdated { session_epoch, .. }
            | Self::NoteDeleted { session_epoch, .. }
            | Self::WatchesLoaded { session_epoch, .. }
            | Self::WatchCreated { session_epoch, .. }
            | Self::ArtifactDownloaded { session_epoch, .. }
            | Self::WorkspaceHubActionOutcome { session_epoch, .. }
            | Self::WorkspaceHubDomainsLoaded { session_epoch, .. }
            | Self::ArtifactDetailLoaded { session_epoch, .. }
            | Self::ArtifactComparisonLoaded { session_epoch, .. }
            | Self::ArtifactOperationFailed { session_epoch, .. }
            | Self::RemoteDevicesLoaded { session_epoch, .. }
            | Self::RemoteDeviceDetailLoaded { session_epoch, .. }
            | Self::RemoteDevicePairingStarted { session_epoch, .. }
            | Self::RemoteDevicePairingApproved { session_epoch, .. }
            | Self::RemoteDeviceControlSettled { session_epoch, .. }
            | Self::RemoteDeviceConsentUpdated { session_epoch, .. }
            | Self::RemoteDeviceTaskAccepted { session_epoch, .. }
            | Self::RemoteDeviceOperationOutcomeUnknown { session_epoch, .. }
            | Self::RemoteDeviceRequestFailed { session_epoch, .. }
            | Self::PrivacyOutcome { session_epoch, .. }
            | Self::AutonomyOutcome { session_epoch, .. }
            | Self::LoggedOut { session_epoch, .. } => *session_epoch,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ObserveBridgeEvent {
    StatusLoaded {
        session_epoch: u64,
        status: client_transport::observe_ws::LiveObservationStatusDto,
    },
    SubscriptionStarted {
        session_epoch: u64,
        session_id: String,
        subscription_id: String,
        tab_id: String,
        ws_url: String,
    },
    TabSwitched {
        session_epoch: u64,
        response: client_transport::observe_ws::SwitchObservationTabResponseDto,
    },
    SubscriptionClosed {
        session_epoch: u64,
        response: client_transport::observe_ws::CloseObservationResponseDto,
    },
    TakeoverActive {
        session_epoch: u64,
        response: client_transport::observe_ws::RedeemTakeoverTicketResponseDto,
    },
    TakeoverInputApplied {
        session_epoch: u64,
        response: client_transport::observe_ws::TakeoverInputResponseDto,
    },
    TakeoverHandedBack {
        session_epoch: u64,
        response: client_transport::observe_ws::TakeoverHandbackResponseDto,
    },
    BinaryFrame {
        session_epoch: u64,
        session_id: String,
        subscription_id: String,
        raw_frame: Vec<u8>,
    },
    StatusFrame {
        session_epoch: u64,
        session_id: String,
        subscription_id: String,
        status_json: String,
    },
    WsDisconnected {
        session_epoch: u64,
        session_id: String,
        reason: String,
    },
}

impl ObserveBridgeEvent {
    #[must_use]
    pub fn session_epoch(&self) -> u64 {
        match self {
            Self::StatusLoaded { session_epoch, .. }
            | Self::SubscriptionStarted { session_epoch, .. }
            | Self::TabSwitched { session_epoch, .. }
            | Self::SubscriptionClosed { session_epoch, .. }
            | Self::TakeoverActive { session_epoch, .. }
            | Self::TakeoverInputApplied { session_epoch, .. }
            | Self::TakeoverHandedBack { session_epoch, .. }
            | Self::BinaryFrame { session_epoch, .. }
            | Self::StatusFrame { session_epoch, .. }
            | Self::WsDisconnected { session_epoch, .. } => *session_epoch,
        }
    }
}

pub struct ProductBridge {
    cmd_tx: Sender<BridgeCommand>,
    event_rx: Receiver<(TransportIdentityEnvelope, BridgeEvent)>,
    observe_event_rx: Receiver<(TransportIdentityEnvelope, ObserveBridgeEvent)>,
    active_identity: Arc<Mutex<TransportIdentityEnvelope>>,
    min_session_epoch: Arc<AtomicU64>,
    worker_handle: Option<JoinHandle<()>>,
}

impl ProductBridge {
    pub fn spawn(ctx: egui::Context) -> Self {
        Self::spawn_with_secret_store(ctx, desktop_platform_secret_store())
    }

    pub fn spawn_with_secret_store(
        ctx: egui::Context,
        secret_store: Option<Arc<dyn client_transport::SecretStore>>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<BridgeCommand>();
        let (raw_event_tx, event_rx) = mpsc::channel::<(TransportIdentityEnvelope, BridgeEvent)>();
        let (observe_event_tx, observe_event_rx) =
            mpsc::channel::<(TransportIdentityEnvelope, ObserveBridgeEvent)>();
        let initial_identity = TransportIdentityEnvelope::new(
            SessionInstanceId::next(),
            TransportInstanceId::next(),
            1,
            String::new(),
        );
        let active_identity = Arc::new(Mutex::new(initial_identity));
        let identity_for_worker = Arc::clone(&active_identity);
        let min_session_epoch = Arc::new(AtomicU64::new(0));
        let epoch_for_worker = Arc::clone(&min_session_epoch);
        let event_tx = IdentityEventSender {
            tx: raw_event_tx,
            active_identity: Arc::clone(&active_identity),
            pinned_identity: None,
            revoked_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let worker_handle = thread::spawn(move || {
            run_worker_loop(
                cmd_rx,
                event_tx,
                observe_event_tx,
                ctx,
                identity_for_worker,
                epoch_for_worker,
                secret_store,
            );
        });
        Self {
            cmd_tx,
            event_rx,
            observe_event_rx,
            active_identity,
            min_session_epoch,
            worker_handle: Some(worker_handle),
        }
    }

    /// Returns the minimum accepted `session_epoch` currently enforced by this bridge.
    #[must_use]
    pub fn min_session_epoch(&self) -> u64 {
        self.min_session_epoch.load(Ordering::SeqCst)
    }

    /// Returns the active [`TransportIdentityEnvelope`] tracked by this bridge.
    #[must_use]
    pub fn identity_envelope(&self) -> TransportIdentityEnvelope {
        self.active_identity
            .lock()
            .expect("product bridge identity mutex poisoned")
            .clone()
    }

    /// Verifies an incoming [`TransportIdentityEnvelope`] against the active bridge identity.
    pub fn verify_event_identity(
        &self,
        incoming: &TransportIdentityEnvelope,
    ) -> Result<(), TransportIdentityMismatch> {
        self.identity_envelope().verify_match(incoming)
    }

    pub fn send(&self, cmd: BridgeCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn try_recv_events(&self) -> Vec<BridgeEvent> {
        let mut out = Vec::new();
        let active_session_instance = self.identity_envelope().session_instance_id;
        while let Ok((ev_identity, ev)) = self.event_rx.try_recv() {
            let allow_revocation_notice = matches!(ev, BridgeEvent::Unauthenticated { .. })
                && ev_identity.session_instance_id == active_session_instance;
            if self.verify_event_identity(&ev_identity).is_ok() || allow_revocation_notice {
                out.push(ev);
            }
        }
        out
    }

    pub fn try_recv_observe_events(&self) -> Vec<ObserveBridgeEvent> {
        let mut out = Vec::new();
        while let Ok((ev_identity, ev)) = self.observe_event_rx.try_recv() {
            if self.verify_event_identity(&ev_identity).is_ok() {
                out.push(ev);
            }
        }
        out
    }
}

impl Drop for ProductBridge {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(BridgeCommand::Shutdown);
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}

fn rotate_bridge_identity(
    active_identity: &Arc<Mutex<TransportIdentityEnvelope>>,
    canonical_origin: String,
) {
    let mut guard = active_identity
        .lock()
        .expect("product bridge identity mutex poisoned");
    let next_gen = guard.session_generation.saturating_add(1);
    *guard = TransportIdentityEnvelope::new(
        guard.session_instance_id,
        TransportInstanceId::next(),
        next_gen,
        canonical_origin,
    );
}

#[derive(Clone)]
struct IdentityEventSender {
    tx: Sender<(TransportIdentityEnvelope, BridgeEvent)>,
    active_identity: Arc<Mutex<TransportIdentityEnvelope>>,
    pinned_identity: Option<TransportIdentityEnvelope>,
    revoked_epoch: Arc<std::sync::atomic::AtomicU64>,
}

impl IdentityEventSender {
    fn send(&self, ev: BridgeEvent) -> bool {
        let id = self.pinned_identity.clone().unwrap_or_else(|| {
            self.active_identity
                .lock()
                .expect("product bridge identity mutex poisoned")
                .clone()
        });
        self.tx.send((id, ev)).is_ok()
    }

    fn pinned_for_current(&self) -> Self {
        let current = self
            .active_identity
            .lock()
            .expect("product bridge identity mutex poisoned")
            .clone();
        Self {
            tx: self.tx.clone(),
            active_identity: Arc::clone(&self.active_identity),
            pinned_identity: Some(current),
            revoked_epoch: Arc::clone(&self.revoked_epoch),
        }
    }

    fn mark_revoked(&self, session_epoch: u64) {
        self.revoked_epoch.store(
            session_epoch.saturating_add(1),
            std::sync::atomic::Ordering::Release,
        );
    }

    fn take_revoked_epoch(&self) -> u64 {
        self.revoked_epoch
            .swap(0, std::sync::atomic::Ordering::AcqRel)
    }
}

fn run_worker_loop(
    cmd_rx: Receiver<BridgeCommand>,
    event_tx: IdentityEventSender,
    observe_event_tx: Sender<(TransportIdentityEnvelope, ObserveBridgeEvent)>,
    ctx: egui::Context,
    active_identity: Arc<Mutex<TransportIdentityEnvelope>>,
    min_session_epoch: Arc<AtomicU64>,
    secret_store: Option<Arc<dyn client_transport::SecretStore>>,
) {
    let send_observe = |ev: ObserveBridgeEvent| {
        let id = active_identity
            .lock()
            .expect("product bridge identity mutex poisoned")
            .clone();
        let _ = observe_event_tx.send((id, ev));
    };
    let mut client: Option<Arc<ProductClient>> = None;
    let mut v2_client: Option<Arc<CustomizationV2HttpClient>> = None;
    let mut active_sse_cancel: Option<Arc<AtomicBool>> = None;
    let mut active_observe_ws_cancel: Option<Arc<AtomicBool>> = None;
    let mut active_observe_cmd_tx: Option<mpsc::Sender<client_transport::ObserveClientCommand>> =
        None;
    let mut active_profile_id: Option<String> = None;
    let mut observe_lifecycle = client_runtime::observe::ObserveSubscriptionLifecycle::new(0, 0);
    let cancel_observe_stream =
        |cancel_slot: &mut Option<Arc<AtomicBool>>,
         cmd_slot: &mut Option<mpsc::Sender<client_transport::ObserveClientCommand>>| {
            if let Some(cancel) = cancel_slot.take() {
                cancel.store(true, Ordering::SeqCst);
            }
            *cmd_slot = None;
        };

    while let Ok(cmd) = cmd_rx.recv() {
        let pending_revoke_epoch = event_tx.take_revoked_epoch();
        if pending_revoke_epoch > 0 {
            if let Some(cancel) = active_sse_cancel.take() {
                cancel.store(true, Ordering::SeqCst);
            }
            cancel_observe_stream(&mut active_observe_ws_cancel, &mut active_observe_cmd_tx);
            if let Some(c) = client.take() {
                c.purge_credentials();
            }
            v2_client = None;
            let new_min_epoch = min_session_epoch
                .fetch_max(pending_revoke_epoch, Ordering::SeqCst)
                .max(pending_revoke_epoch);
            observe_lifecycle.on_session_epoch_changed(new_min_epoch);
            rotate_bridge_identity(&active_identity, String::new());
        }
        match cmd {
            BridgeCommand::Shutdown => {
                if let Some(cancel) = active_sse_cancel.take() {
                    cancel.store(true, Ordering::SeqCst);
                }
                cancel_observe_stream(&mut active_observe_ws_cancel, &mut active_observe_cmd_tx);
                break;
            }
            BridgeCommand::CloseChannelSse => {
                if let Some(cancel) = active_sse_cancel.take() {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
            BridgeCommand::ConnectAndSync {
                session_epoch,
                server_url,
                bearer_token,
                cookie,
                csrf_token,
            } => {
                let v2_creds = if let Some(b) =
                    bearer_token.as_ref().filter(|s| !s.trim().is_empty())
                {
                    AuthCredentials::bearer(b.clone()).unwrap_or(AuthCredentials::None)
                } else if let Some(ck) = cookie.as_ref().filter(|s| !s.trim().is_empty()) {
                    match client_transport::SecretString::new(ck.clone()) {
                        Ok(cookie_sec) => AuthCredentials::SessionCookie {
                            cookie: cookie_sec,
                            csrf_token: csrf_token
                                .as_ref()
                                .filter(|s| !s.trim().is_empty())
                                .and_then(|s| client_transport::SecretString::new(s.clone()).ok()),
                        },
                        Err(_) => AuthCredentials::None,
                    }
                } else {
                    AuthCredentials::None
                };
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                let had_explicit_creds = bearer_token
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || cookie.as_deref().is_some_and(|s| !s.trim().is_empty());
                match build_runtime_client_with_store(
                    &server_url,
                    bearer_token,
                    cookie,
                    csrf_token,
                    secret_store.clone(),
                ) {
                    Ok(c) => {
                        if !had_explicit_creds {
                            let _ = c.restore_credentials_from_store();
                        } else if !matches!(v2_creds, AuthCredentials::None) {
                            let _ = c.set_credentials(v2_creds.clone());
                        }
                        let effective_v2_creds = c.current_credentials();
                        v2_client = CustomizationV2HttpClient::new(
                            ProductClientConfig::new(
                                c.origin().clone(),
                                effective_v2_creds.clone(),
                            ),
                            effective_v2_creds,
                        )
                        .ok()
                        .map(Arc::new);
                        if let Some(cancel) = active_sse_cancel.take() {
                            cancel.store(true, Ordering::SeqCst);
                        }
                        rotate_bridge_identity(&active_identity, c.origin().origin().to_owned());
                        observe_lifecycle.on_session_epoch_changed(session_epoch);
                        let c = Arc::new(c);
                        let res = perform_full_sync(&c);
                        match res {
                            Ok(payload) => {
                                client = Some(c);
                                let _ = event_tx.send(BridgeEvent::LiveSyncCompleted {
                                    session_epoch,
                                    payload: Box::new(payload),
                                });
                            }
                            Err(SyncFailure::Unauthenticated(reason)) => {
                                c.purge_credentials();
                                client = None;
                                v2_client = None;
                                rotate_bridge_identity(&active_identity, String::new());
                                let _ = event_tx.send(BridgeEvent::Unauthenticated {
                                    session_epoch,
                                    reason,
                                });
                            }
                            Err(SyncFailure::Transport(err)) => {
                                let _ = event_tx.send(BridgeEvent::Error {
                                    session_epoch,
                                    context: "sync".to_string(),
                                    message: err.to_string(),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        let _ = event_tx.send(BridgeEvent::Error {
                            session_epoch,
                            context: "connect".to_string(),
                            message: err.to_string(),
                        });
                    }
                }
                ctx.request_repaint();
            }
            BridgeCommand::Login {
                session_epoch,
                server_url,
                token,
                ttl_seconds,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                match build_runtime_client_with_store(
                    &server_url,
                    None,
                    None,
                    None,
                    secret_store.clone(),
                ) {
                    Ok(c) => {
                        if let Some(cancel) = active_sse_cancel.take() {
                            cancel.store(true, Ordering::SeqCst);
                        }
                        rotate_bridge_identity(&active_identity, c.origin().origin().to_owned());
                        observe_lifecycle.on_session_epoch_changed(session_epoch);
                        let c = Arc::new(c);
                        let login_bearer = token.clone();
                        let req = LoginRequestDto { token, ttl_seconds };
                        match c.create_session(&req) {
                            Ok(_) => {
                                if !c.has_credentials()
                                    && let Ok(bearer_creds) =
                                        AuthCredentials::bearer(login_bearer.clone())
                                {
                                    let _ = c.set_credentials(bearer_creds);
                                }
                                match perform_full_sync(&c) {
                                    Ok(payload) => {
                                        let v2_creds =
                                            AuthCredentials::bearer(login_bearer.clone())
                                                .unwrap_or(AuthCredentials::None);
                                        v2_client = CustomizationV2HttpClient::new(
                                            ProductClientConfig::new(
                                                c.origin().clone(),
                                                v2_creds.clone(),
                                            ),
                                            v2_creds,
                                        )
                                        .ok()
                                        .map(Arc::new);
                                        client = Some(c);
                                        let _ = event_tx.send(BridgeEvent::LiveSyncCompleted {
                                            session_epoch,
                                            payload: Box::new(payload),
                                        });
                                    }
                                    Err(SyncFailure::Unauthenticated(reason)) => {
                                        c.purge_credentials();
                                        client = None;
                                        v2_client = None;
                                        rotate_bridge_identity(&active_identity, String::new());
                                        let _ = event_tx.send(BridgeEvent::Unauthenticated {
                                            session_epoch,
                                            reason,
                                        });
                                    }
                                    Err(SyncFailure::Transport(err)) => {
                                        let _ = event_tx.send(BridgeEvent::Error {
                                            session_epoch,
                                            context: "login_sync".to_string(),
                                            message: err.to_string(),
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = event_tx.send(BridgeEvent::Unauthenticated {
                                    session_epoch,
                                    reason: err.to_string(),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        let _ = event_tx.send(BridgeEvent::Error {
                            session_epoch,
                            context: "login".to_string(),
                            message: err.to_string(),
                        });
                    }
                }
                ctx.request_repaint();
            }
            BridgeCommand::ListSpaces { session_epoch } => {
                if let Some(c) = &client {
                    match c.list_spaces() {
                        Ok(spaces) => {
                            let _ = event_tx.send(BridgeEvent::SpacesLoaded {
                                session_epoch,
                                spaces,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "list_spaces", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreateSpace {
                session_epoch,
                name,
                description,
            } => {
                if let Some(c) = &client {
                    let req = CreateSpaceRequest {
                        name,
                        description,
                        ..Default::default()
                    };
                    match c.create_space(&req) {
                        Ok(resp) => {
                            let _ = event_tx.send(BridgeEvent::SpaceCreated {
                                session_epoch,
                                space: resp.space,
                                default_channel: resp.default_channel,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "create_space", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::UpdateSpace {
                session_epoch,
                space_id,
                name,
                pinned,
                archived,
            } => {
                if let Some(c) = &client {
                    let req = UpdateSpaceRequest {
                        name,
                        pinned,
                        archived,
                        ..Default::default()
                    };
                    if let Err(e) = c.update_space(&space_id, &req) {
                        send_err(&event_tx, session_epoch, "update_space", e);
                    } else if let Ok(spaces) = c.list_spaces() {
                        let _ = event_tx.send(BridgeEvent::SpacesLoaded {
                            session_epoch,
                            spaces,
                        });
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::DeleteSpace {
                session_epoch,
                space_id,
            } => {
                if let Some(c) = &client {
                    if let Err(e) = c.delete_space(&space_id) {
                        send_err(&event_tx, session_epoch, "delete_space", e);
                    } else if let Ok(spaces) = c.list_spaces() {
                        let _ = event_tx.send(BridgeEvent::SpacesLoaded {
                            session_epoch,
                            spaces,
                        });
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ListSpaceChannels {
                session_epoch,
                space_id,
            } => {
                if let Some(c) = &client {
                    match c.list_space_channels(&space_id) {
                        Ok(channels) => {
                            let _ = event_tx.send(BridgeEvent::ChannelsLoaded {
                                session_epoch,
                                space_id,
                                channels,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "list_space_channels", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreateSpaceChannel {
                session_epoch,
                space_id,
                name,
                description,
            } => {
                if let Some(c) = &client {
                    let req = CreateChannelRequest {
                        name,
                        kind: Some("text".to_string()),
                        description,
                    };
                    match c.create_space_channel(&space_id, &req) {
                        Ok(channel) => {
                            let _ = event_tx.send(BridgeEvent::ChannelCreated {
                                session_epoch,
                                space_id,
                                channel,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "create_space_channel", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::UpdateChannel {
                session_epoch,
                space_id,
                channel_id,
                name,
                pinned,
                archived,
            } => {
                if let Some(c) = &client {
                    let req = UpdateChannelRequest {
                        name,
                        pinned,
                        archived,
                        ..Default::default()
                    };
                    if let Err(e) = c.update_channel(&channel_id, &req) {
                        send_err(&event_tx, session_epoch, "update_channel", e);
                    } else if let Ok(channels) = c.list_space_channels(&space_id) {
                        let _ = event_tx.send(BridgeEvent::ChannelsLoaded {
                            session_epoch,
                            space_id,
                            channels,
                        });
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::DeleteChannel {
                session_epoch,
                space_id,
                channel_id,
            } => {
                if let Some(c) = &client {
                    if let Err(e) = c.delete_channel(&channel_id) {
                        send_err(&event_tx, session_epoch, "delete_channel", e);
                    } else if let Ok(channels) = c.list_space_channels(&space_id) {
                        let _ = event_tx.send(BridgeEvent::ChannelsLoaded {
                            session_epoch,
                            space_id,
                            channels,
                        });
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreatePersonalChat {
                session_epoch,
                title,
            } => {
                if let Some(c) = &client {
                    let req = CreatePersonalChatRequest {
                        title,
                        ..Default::default()
                    };
                    match c.create_chat(&req) {
                        Ok(chat) => {
                            let _ = event_tx.send(BridgeEvent::PersonalChatCreated {
                                session_epoch,
                                chat,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "create_chat", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::UpdatePersonalChat {
                session_epoch,
                chat_id,
                title,
                pinned,
                archived,
            } => {
                if let Some(c) = &client {
                    let req = UpdatePersonalChatRequest {
                        title,
                        pinned,
                        archived,
                        ..Default::default()
                    };
                    if let Err(e) = c.update_chat(&chat_id, &req) {
                        send_err(&event_tx, session_epoch, "update_chat", e);
                    } else if let Ok(chats) = c.list_chats() {
                        let _ = event_tx.send(BridgeEvent::PersonalChatsLoaded {
                            session_epoch,
                            chats,
                        });
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::DeletePersonalChat {
                session_epoch,
                chat_id,
            } => {
                if let Some(c) = &client {
                    if let Err(e) = c.delete_chat(&chat_id) {
                        send_err(&event_tx, session_epoch, "delete_chat", e);
                    } else if let Ok(chats) = c.list_chats() {
                        let _ = event_tx.send(BridgeEvent::PersonalChatsLoaded {
                            session_epoch,
                            chats,
                        });
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::FetchChannelMessagesPage {
                session_epoch,
                channel_id,
                thread_id,
                before,
                after,
                limit,
                preserve_older,
            } => {
                if let Some(c) = &client {
                    let query = MessagePageQuery {
                        before,
                        after,
                        limit: limit.or(Some(50)),
                    };
                    let res = if let Some(tid) = &thread_id {
                        c.list_thread_messages_page(tid, &query)
                    } else {
                        c.list_channel_messages_page(&channel_id, &query)
                    };
                    match res {
                        Ok(page) => {
                            let _ = event_tx.send(BridgeEvent::MessagesPageLoaded {
                                session_epoch,
                                channel_id,
                                thread_id,
                                page,
                                preserve_older,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "list_messages_page", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::SendChannelMessage {
                session_epoch,
                channel_id,
                thread_id,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                if let Some(c) = &client {
                    let req = SendMessageRequest {
                        content,
                        model,
                        artifact_ids,
                        idempotency_key: Some(idempotency_key),
                        dispatch_task: Some(true),
                        reply_to_message_id: None,
                    };
                    let res = if let Some(tid) = &thread_id {
                        c.send_thread_message(tid, &req)
                    } else {
                        c.send_channel_message(&channel_id, &req)
                    };
                    match res {
                        Ok(response) => {
                            let _ = event_tx.send(BridgeEvent::MessageSent {
                                session_epoch,
                                channel_id,
                                response,
                                logical_op_id,
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::MessageSendFailed {
                                session_epoch,
                                logical_op_id,
                                reason: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreatePersonalChatAndPostMessage {
                session_epoch,
                chat_id: _,
                channel_id: _,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                if let Some(c) = &client {
                    let title: String = content.chars().take(48).collect();
                    let chat_req = CreatePersonalChatRequest {
                        title: if title.is_empty() {
                            "New Chat".to_string()
                        } else {
                            title
                        },
                        ..Default::default()
                    };
                    match c.create_chat(&chat_req) {
                        Ok(chat) => {
                            let target_channel_id = chat
                                .default_channel_id
                                .clone()
                                .unwrap_or_else(|| chat.id.clone());
                            let _ = event_tx.send(BridgeEvent::PersonalChatCreated {
                                session_epoch,
                                chat,
                            });
                            let msg_req = SendMessageRequest {
                                content,
                                model,
                                artifact_ids,
                                idempotency_key: Some(idempotency_key),
                                dispatch_task: Some(true),
                                reply_to_message_id: None,
                            };
                            match c.send_channel_message(&target_channel_id, &msg_req) {
                                Ok(response) => {
                                    let _ = event_tx.send(BridgeEvent::MessageSent {
                                        session_epoch,
                                        channel_id: target_channel_id,
                                        response,
                                        logical_op_id,
                                    });
                                }
                                Err(e) => {
                                    let _ = event_tx.send(BridgeEvent::MessageSendFailed {
                                        session_epoch,
                                        logical_op_id,
                                        reason: e.to_string(),
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::MessageSendFailed {
                                session_epoch,
                                logical_op_id,
                                reason: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::OpenChannelSse {
                session_epoch,
                channel_id,
                thread_id,
                last_event_id,
                revocation_epoch,
            } => {
                if let Some(prev) = active_sse_cancel.take() {
                    prev.store(true, Ordering::SeqCst);
                }
                if let Some(c) = &client {
                    let c_clone = Arc::clone(c);
                    let mut durable =
                        DurableSseState::new(revocation_epoch, SseReconnectPolicy::default());
                    if let Some(id) = last_event_id {
                        durable = durable.with_cursor(id);
                    }
                    let cancel = durable.cancel_handle();
                    active_sse_cancel = Some(Arc::clone(&cancel));
                    let tx = event_tx.pinned_for_current();
                    let ctx_clone = ctx.clone();

                    thread::spawn(move || {
                        run_durable_channel_sse_loop(
                            c_clone,
                            channel_id,
                            thread_id,
                            durable,
                            cancel,
                            tx,
                            ctx_clone,
                            session_epoch,
                        );
                    });
                }
            }
            BridgeCommand::UploadAttachment {
                session_epoch,
                local_id,
                file_name,
                media_type,
                bytes,
                idempotency_key,
            } => {
                if let Some(c) = &client {
                    match c.upload_attachment_bytes(
                        &file_name,
                        &media_type,
                        &bytes,
                        &idempotency_key,
                    ) {
                        Ok(response) => {
                            let _ = event_tx.send(BridgeEvent::AttachmentUploaded {
                                session_epoch,
                                local_id,
                                response,
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::AttachmentUploadFailed {
                                session_epoch,
                                local_id,
                                reason: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ListChannelThreads {
                session_epoch,
                channel_id,
            } => {
                if let Some(c) = &client {
                    match c.list_channel_threads(&channel_id) {
                        Ok(threads) => {
                            let _ = event_tx.send(BridgeEvent::ThreadsLoaded {
                                session_epoch,
                                channel_id,
                                threads,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "list_threads", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreateThread {
                session_epoch,
                channel_id,
                title,
                root_message_id,
            } => {
                if let Some(c) = &client {
                    let req = CreateThreadRequest {
                        title,
                        root_message_id,
                    };
                    match c.create_thread(&channel_id, &req) {
                        Ok(thread) => {
                            let _ = event_tx.send(BridgeEvent::ThreadCreated {
                                session_epoch,
                                channel_id,
                                thread,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "create_thread", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ListNotes {
                session_epoch,
                scope_kind,
                scope_id,
            } => {
                if let Some(c) = &client {
                    match c.list_notes(&scope_kind, &scope_id) {
                        Ok(notes) => {
                            let _ = event_tx.send(BridgeEvent::NotesLoaded {
                                session_epoch,
                                scope_kind,
                                scope_id,
                                notes,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "list_notes", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreateNote {
                session_epoch,
                scope_kind,
                scope_id,
                title,
                body,
            } => {
                if let Some(c) = &client {
                    let req = CreateNoteRequest {
                        scope_kind,
                        scope_id,
                        title,
                        body,
                    };
                    match c.create_note(&req) {
                        Ok(note) => {
                            let _ = event_tx.send(BridgeEvent::NoteCreated {
                                session_epoch,
                                note,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "create_note", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::RefreshActivity {
                session_epoch,
                filter,
            } => {
                if let Some(c) = &client {
                    match c.get_activity(filter.as_deref(), Some(50)) {
                        Ok(activity) => {
                            let _ = event_tx.send(BridgeEvent::ActivityRefreshed {
                                session_epoch,
                                activity,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "refresh_activity", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::SubmitApprovalDecision {
                session_epoch,
                approval_id,
                decision,
                idempotency_key,
            } => {
                if let Some(c) = &client {
                    let req = ApprovalDecisionRequest {
                        schema_version: "1.0".to_string(),
                        decision,
                        request_sha256: String::new(),
                        record_version: 1,
                        goal_revision: 1,
                        idempotency_key,
                        reason: None,
                    };
                    match c.submit_approval_decision(&approval_id, &req) {
                        Ok(_) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                let _ = event_tx.send(BridgeEvent::ActivityRefreshed {
                                    session_epoch,
                                    activity,
                                });
                            }
                        }
                        Err(TransportError::OutcomeUnknown {
                            message: detail, ..
                        }) => {
                            let _ = event_tx.send(BridgeEvent::ApprovalOutcomeUnknown {
                                session_epoch,
                                approval_id,
                                reason: detail,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "approval_decision", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ControlTask {
                session_epoch,
                task_id,
                action,
                idempotency_key,
            } => {
                if let Some(c) = &client {
                    let req = TaskControlRequest {
                        instruction: None,
                        idempotency_key,
                    };
                    match c.control_task(&task_id, &action, &req) {
                        Ok(_) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                let _ = event_tx.send(BridgeEvent::ActivityRefreshed {
                                    session_epoch,
                                    activity,
                                });
                            }
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "control_task", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ControlWatch {
                session_epoch,
                watch_id,
                action,
                idempotency_key,
            } => {
                if let Some(c) = &client {
                    match c.control_watch(&watch_id, &action, Some(&idempotency_key)) {
                        Ok(_) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                let _ = event_tx.send(BridgeEvent::ActivityRefreshed {
                                    session_epoch,
                                    activity,
                                });
                            }
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "control_watch", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::DeleteWatch {
                session_epoch,
                watch_id,
            } => {
                if let Some(c) = &client {
                    match c.delete_watch(&watch_id) {
                        Ok(()) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                let _ = event_tx.send(BridgeEvent::ActivityRefreshed {
                                    session_epoch,
                                    activity,
                                });
                            }
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "delete_watch", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ExecuteStudio {
                session_epoch,
                command,
            } => {
                if let Some(c) = &client {
                    match execute_studio_command(c.as_ref(), &command) {
                        Ok(outcome) => {
                            let _ = event_tx.send(BridgeEvent::StudioOutcome {
                                session_epoch,
                                outcome,
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::Error {
                                session_epoch,
                                context: "studio".to_string(),
                                message: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ExecuteStudioV2 {
                session_epoch,
                command,
            } => {
                if let Some(v2c) = &v2_client {
                    match execute_studio_v2_command(v2c.as_ref(), &command) {
                        Ok(outcome) => {
                            let _ = event_tx.send(BridgeEvent::StudioV2Outcome {
                                session_epoch,
                                outcome,
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::Error {
                                session_epoch,
                                context: "studio_v2".to_string(),
                                message: e,
                            });
                        }
                    }
                } else {
                    let _ = event_tx.send(BridgeEvent::Error {
                        session_epoch,
                        context: "studio_v2".to_string(),
                        message: "not connected to backend server".to_string(),
                    });
                }
                ctx.request_repaint();
            }
            BridgeCommand::ExecutePrivacy {
                session_epoch,
                intent,
            } => {
                if let Some(c) = &client {
                    let outcome = execute_privacy_intent(c.as_ref(), intent);
                    let _ = event_tx.send(BridgeEvent::PrivacyOutcome {
                        session_epoch,
                        outcome,
                    });
                } else {
                    let _ = event_tx.send(BridgeEvent::PrivacyOutcome {
                        session_epoch,
                        outcome: PrivacyBridgeOutcome::Failed {
                            context: "privacy".to_string(),
                            message: "not connected to backend server".to_string(),
                        },
                    });
                }
                ctx.request_repaint();
            }
            BridgeCommand::ExecuteAutonomy {
                session_epoch,
                intent,
            } => {
                if let Some(c) = &client {
                    let outcome = execute_autonomy_intent(c.as_ref(), intent);
                    let _ = event_tx.send(BridgeEvent::AutonomyOutcome {
                        session_epoch,
                        outcome,
                    });
                } else {
                    let _ = event_tx.send(BridgeEvent::AutonomyOutcome {
                        session_epoch,
                        outcome: AutonomyBridgeOutcome::Failed {
                            code: "OFFLINE".to_string(),
                            message: "not connected to backend server".to_string(),
                        },
                    });
                }
                ctx.request_repaint();
            }
            BridgeCommand::FetchModels { session_epoch } => {
                if let Some(c) = &client {
                    match fetch_model_catalog(c.as_ref()) {
                        Ok(catalog) => {
                            let _ = event_tx.send(BridgeEvent::ModelsLoaded {
                                session_epoch,
                                catalog,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "fetch_models", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::UpdateNote {
                session_epoch,
                note_id,
                title,
                body,
            } => {
                if let Some(c) = &client {
                    let req = UpdateNoteRequest {
                        title,
                        body,
                        expected_revision: None,
                    };
                    match c.update_note(&note_id, &req) {
                        Ok(note) => {
                            let _ = event_tx.send(BridgeEvent::NoteUpdated {
                                session_epoch,
                                note,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "update_note", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::DeleteNote {
                session_epoch,
                note_id,
            } => {
                if let Some(c) = &client {
                    match c.delete_note(&note_id) {
                        Ok(()) => {
                            let _ = event_tx.send(BridgeEvent::NoteDeleted {
                                session_epoch,
                                note_id,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "delete_note", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ListWatches { session_epoch } => {
                if let Some(c) = &client {
                    match list_watches_compat(c.as_ref()) {
                        Ok(watches) => {
                            let _ = event_tx.send(BridgeEvent::WatchesLoaded {
                                session_epoch,
                                watches,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "list_watches", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CreateWatch {
                session_epoch,
                title,
                prompt,
                interval_seconds,
                channel_id,
            } => {
                if let Some(c) = &client {
                    let req = CreateWatchRequest {
                        title: title.clone(),
                        prompt,
                        interval_seconds,
                        channel_id,
                    };
                    match c.create_watch(&req) {
                        Ok(watch) => {
                            let _ = event_tx.send(BridgeEvent::WatchCreated {
                                session_epoch,
                                watch,
                            });
                        }
                        Err(TransportError::Parse(_)) => {
                            // Backend POST /v1/watches returns `watchId` (HTTP 201); reconcile via GET /v1/watches.
                            match list_watches_compat(c.as_ref()) {
                                Ok(mut watches) if !watches.is_empty() => {
                                    let mut watch = watches.remove(0);
                                    if watch.title.is_empty() {
                                        watch.title = title;
                                    }
                                    let _ = event_tx.send(BridgeEvent::WatchCreated {
                                        session_epoch,
                                        watch,
                                    });
                                }
                                Ok(_) => send_err(
                                    &event_tx,
                                    session_epoch,
                                    "create_watch",
                                    TransportError::Parse(
                                        "watch created but not returned in list".to_owned(),
                                    ),
                                ),
                                Err(e) => send_err(&event_tx, session_epoch, "create_watch", e),
                            }
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "create_watch", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::DownloadArtifact {
                session_epoch,
                artifact_id,
            } => {
                if let Some(c) = &client {
                    match c.download_artifact(&artifact_id) {
                        Ok(art) => {
                            let sha256 = client_transport::sha256_hex(&art.bytes);
                            let byte_length = art.bytes.len();
                            let _ = event_tx.send(BridgeEvent::ArtifactDownloaded {
                                session_epoch,
                                artifact_id,
                                content_type: art.content_type,
                                byte_length,
                                bytes: art.bytes,
                                sha256,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "download_artifact", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ExecuteWorkspaceHubAction {
                session_epoch,
                platform,
                action,
                idempotency_key,
            } => {
                match action.canonical_public_route(platform) {
                    Ok(route) => {
                        if let Some(c) = &client {
                            match c.execute_workspace_hub_request(
                                &route.method,
                                &route.path,
                                route.body_json.as_deref(),
                                idempotency_key.as_deref(),
                            ) {
                                Ok((status_code, body)) => {
                                    let detail = if body.trim().is_empty() {
                                        format!(
                                            "{} {} -> HTTP {status_code}",
                                            route.method, route.path
                                        )
                                    } else {
                                        body
                                    };
                                    let _ = event_tx.send(BridgeEvent::WorkspaceHubActionOutcome {
                                        session_epoch,
                                        action_kind: route.action_kind,
                                        request_path: route.path,
                                        status_code,
                                        detail,
                                    });
                                }
                                Err(TransportError::OutcomeUnknown { message, .. }) => {
                                    let _ = event_tx.send(BridgeEvent::WorkspaceHubActionOutcome {
                                        session_epoch,
                                        action_kind: route.action_kind,
                                        request_path: route.path,
                                        status_code: 0,
                                        detail: message,
                                    });
                                }
                                Err(err) => {
                                    let status_code = match &err {
                                        TransportError::HttpStatus { status, .. } => *status,
                                        _ => 500,
                                    };
                                    let _ = event_tx.send(BridgeEvent::WorkspaceHubActionOutcome {
                                        session_epoch,
                                        action_kind: route.action_kind,
                                        request_path: route.path,
                                        status_code,
                                        detail: err.to_string(),
                                    });
                                }
                            }
                        } else {
                            let _ = event_tx.send(BridgeEvent::WorkspaceHubActionOutcome {
                                session_epoch,
                                action_kind: route.action_kind,
                                request_path: route.path,
                                status_code: 503,
                                detail: "No active HTTP client configured".to_string(),
                            });
                        }
                    }
                    Err(err) => {
                        let _ = event_tx.send(BridgeEvent::WorkspaceHubActionOutcome {
                            session_epoch,
                            action_kind: "invalid_action".to_string(),
                            request_path: String::new(),
                            status_code: 400,
                            detail: err.to_string(),
                        });
                    }
                }
                ctx.request_repaint();
            }
            BridgeCommand::RefreshWorkspaceHubDomains { session_epoch } => {
                if let Some(c) = &client {
                    let mut input = client_view_model::WorkspaceHubInput::default();
                    if let Ok(watches) = list_watches_compat(c.as_ref()) {
                        input.autonomy.watches = watches
                            .into_iter()
                            .map(|w| client_view_model::WorkspaceWatchVm {
                                watch_id: w.id,
                                title: w.title,
                                status: w.status,
                                interval_seconds: w.interval_seconds,
                                last_checked_at: w.updated_at,
                                unread_diff_count: 0,
                            })
                            .collect();
                    }
                    if let Ok(val) = c.get_json::<serde_json::Value>("/v1/goals")
                        && let Some(arr) = val
                            .get("items")
                            .or_else(|| val.get("goals"))
                            .and_then(|v| v.as_array())
                    {
                        for g in arr {
                            let goal_id = g
                                .get("goalId")
                                .or_else(|| g.get("id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            if !goal_id.is_empty() {
                                input
                                    .autonomy
                                    .goals
                                    .push(client_view_model::autonomy::PersistentGoalControlVm {
                                    goal_id: goal_id.to_string(),
                                    objective: g
                                        .get("objective")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or(goal_id)
                                        .to_string(),
                                    state: g
                                        .get("state")
                                        .or_else(|| g.get("status"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("active")
                                        .to_string(),
                                    ..client_view_model::autonomy::PersistentGoalControlVm::default(
                                    )
                                });
                            }
                        }
                    }
                    if let Ok(val) = c.get_json::<serde_json::Value>("/v1/development/cycles")
                        && let Some(arr) = val
                            .get("items")
                            .or_else(|| val.get("cycles"))
                            .and_then(|v| v.as_array())
                    {
                        for cyc in arr {
                            let cycle_id = cyc
                                .get("cycleId")
                                .or_else(|| cyc.get("id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            if !cycle_id.is_empty() {
                                input
                                    .dev_cycles
                                    .push(client_view_model::DevCycleEvidenceVm {
                                        project_id: cyc
                                            .get("projectId")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("default")
                                            .to_string(),
                                        cycle_id: cycle_id.to_string(),
                                        status: cyc
                                            .get("status")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("unknown")
                                            .to_string(),
                                        test_summary: cyc
                                            .get("testSummary")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("pending")
                                            .to_string(),
                                        review_summary: cyc
                                            .get("reviewSummary")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("pending")
                                            .to_string(),
                                        performance_summary: cyc
                                            .get("performanceSummary")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("pending")
                                            .to_string(),
                                        ntlint_summary: cyc
                                            .get("ntlintSummary")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("pending")
                                            .to_string(),
                                        scip_summary: cyc
                                            .get("scipSummary")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("pending")
                                            .to_string(),
                                        evidence_complete: cyc
                                            .get("evidenceComplete")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(false),
                                        blocking_issues: Vec::new(),
                                    });
                            }
                        }
                    }
                    let _ = event_tx.send(BridgeEvent::WorkspaceHubDomainsLoaded {
                        session_epoch,
                        input: Box::new(input),
                    });
                    ctx.request_repaint();
                }
            }
            BridgeCommand::FetchArtifactDetail {
                session_epoch,
                artifact_id,
            } => {
                if let Some(c) = &client {
                    let valid_id = !artifact_id.trim().is_empty()
                        && !artifact_id.contains('/')
                        && !artifact_id.contains("..")
                        && !artifact_id.contains('?')
                        && !artifact_id.contains('#');
                    if !valid_id {
                        let _ = event_tx.send(BridgeEvent::ArtifactOperationFailed {
                            session_epoch,
                            artifact_id,
                            operation: "fetch_detail".to_string(),
                            error: "invalid artifact_id".to_string(),
                        });
                    } else {
                        let endpoint = format!("/v1/artifacts/generated/{artifact_id}");
                        match c.get_json::<serde_json::Value>(&endpoint) {
                            Ok(val) => {
                                let _ = event_tx.send(BridgeEvent::ArtifactDetailLoaded {
                                    session_epoch,
                                    artifact_id,
                                    response_json: val.to_string(),
                                });
                            }
                            Err(e) => {
                                let _ = event_tx.send(BridgeEvent::ArtifactOperationFailed {
                                    session_epoch,
                                    artifact_id,
                                    operation: "fetch_detail".to_string(),
                                    error: e.to_string(),
                                });
                            }
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::CompareArtifactVersions {
                session_epoch,
                base_artifact_id,
                other_artifact_id,
            } => {
                if let Some(c) = &client {
                    let is_safe = |id: &str| {
                        !id.trim().is_empty()
                            && !id.contains('/')
                            && !id.contains("..")
                            && !id.contains('?')
                            && !id.contains('#')
                            && !id.contains('&')
                    };
                    if !is_safe(&base_artifact_id) || !is_safe(&other_artifact_id) {
                        let _ = event_tx.send(BridgeEvent::ArtifactOperationFailed {
                            session_epoch,
                            artifact_id: base_artifact_id,
                            operation: "compare".to_string(),
                            error: "invalid artifact_id for comparison".to_string(),
                        });
                    } else {
                        let endpoint = format!(
                            "/v1/artifacts/generated/{base_artifact_id}/compare?other_id={other_artifact_id}"
                        );
                        match c.get_json::<serde_json::Value>(&endpoint) {
                            Ok(val) => {
                                let _ = event_tx.send(BridgeEvent::ArtifactComparisonLoaded {
                                    session_epoch,
                                    base_artifact_id,
                                    other_artifact_id,
                                    response_json: val.to_string(),
                                });
                            }
                            Err(e) => {
                                let _ = event_tx.send(BridgeEvent::ArtifactOperationFailed {
                                    session_epoch,
                                    artifact_id: base_artifact_id,
                                    operation: "compare".to_string(),
                                    error: e.to_string(),
                                });
                            }
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::FetchRemoteDevices { session_epoch } => {
                if let Some(c) = &client {
                    let caps = c
                        .get_device_capabilities()
                        .ok()
                        .map(dto_to_core_remote_capabilities);
                    match c.list_devices() {
                        Ok(list) => {
                            let devices = list
                                .devices
                                .into_iter()
                                .map(dto_to_core_remote_device)
                                .collect();
                            let _ = event_tx.send(BridgeEvent::RemoteDevicesLoaded {
                                session_epoch,
                                capabilities: caps,
                                devices,
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::FetchRemoteDeviceDetail {
                session_epoch,
                device_id,
            } => {
                if let Some(c) = &client {
                    match c.get_device_detail(&device_id) {
                        Ok(detail) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceDetailLoaded {
                                session_epoch,
                                detail: dto_to_core_remote_detail(detail),
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::StartRemoteDevicePairing {
                session_epoch,
                display_name,
                origin,
                device_id,
                idempotency_key,
                logical_op_id,
            } => {
                if let Some(c) = &client {
                    let req = DevicePairStartRequestDto {
                        device_id,
                        display_name: display_name.clone(),
                        origin: origin.clone(),
                    };
                    match c.start_device_pairing(&req, Some(&idempotency_key)) {
                        Ok(resp) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDevicePairingStarted {
                                session_epoch,
                                logical_op_id,
                                pairing: RemoteDevicePairingSession {
                                    pairing_id: resp.pairing_id,
                                    identity_id: resp.identity_id,
                                    device_id: resp.device_id,
                                    display_name,
                                    origin,
                                    pairing_token_hex: resp.pairing_token_hex,
                                    expires_at: resp.expires_at,
                                    state: "started".to_string(),
                                },
                            });
                        }
                        Err(e) if e.is_outcome_unknown() => {
                            let _ =
                                event_tx.send(BridgeEvent::RemoteDeviceOperationOutcomeUnknown {
                                    session_epoch,
                                    logical_op_id,
                                    reason: e.to_string(),
                                });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ApproveRemoteDevicePairing {
                session_epoch,
                pairing_id,
                verification_code,
                idempotency_key,
                logical_op_id,
            } => {
                if let Some(c) = &client {
                    let req = DevicePairApproveRequestDto {
                        pairing_id: pairing_id.clone(),
                        verification_code,
                    };
                    match c.approve_device_pairing(&req, Some(&idempotency_key)) {
                        Ok(resp) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDevicePairingApproved {
                                session_epoch,
                                logical_op_id,
                                pairing_id: resp.pairing_id,
                                device: dto_to_core_remote_device(resp.device),
                            });
                        }
                        Err(e) if e.is_outcome_unknown() => {
                            let _ =
                                event_tx.send(BridgeEvent::RemoteDeviceOperationOutcomeUnknown {
                                    session_epoch,
                                    logical_op_id,
                                    reason: e.to_string(),
                                });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ControlRemoteDevice {
                session_epoch,
                device_id,
                control,
                idempotency_key,
                logical_op_id,
            } => {
                if let Some(c) = &client {
                    let res = match control {
                        RemoteDeviceControlAction::Pause => {
                            c.pause_device(&device_id, Some(&idempotency_key))
                        }
                        RemoteDeviceControlAction::Resume => {
                            c.resume_device(&device_id, Some(&idempotency_key))
                        }
                        RemoteDeviceControlAction::EmergencyStop => {
                            c.emergency_stop_device(&device_id, Some(&idempotency_key))
                        }
                        RemoteDeviceControlAction::Revoke => {
                            c.revoke_device(&device_id, Some(&idempotency_key))
                        }
                    };
                    match res {
                        Ok(env) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceControlSettled {
                                session_epoch,
                                logical_op_id,
                                device: dto_to_core_remote_device(env.device),
                            });
                        }
                        Err(e) if e.is_outcome_unknown() => {
                            let _ =
                                event_tx.send(BridgeEvent::RemoteDeviceOperationOutcomeUnknown {
                                    session_epoch,
                                    logical_op_id,
                                    reason: e.to_string(),
                                });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::UpdateRemoteDeviceConsent {
                session_epoch,
                device_id,
                capability_kind,
                granted,
                target_scope_json,
                ttl_seconds,
                idempotency_key,
                logical_op_id,
            } => {
                if let Some(c) = &client {
                    let target_scope = serde_json::from_str(&target_scope_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    let req = DeviceConsentUpdateRequestDto {
                        capability_kind,
                        granted,
                        target_scope,
                        ttl_seconds,
                    };
                    match c.update_device_consent(&device_id, &req, Some(&idempotency_key)) {
                        Ok(env) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceConsentUpdated {
                                session_epoch,
                                logical_op_id,
                                device_id,
                                consent: dto_to_core_remote_consent(env.consent),
                            });
                        }
                        Err(e) if e.is_outcome_unknown() => {
                            let _ =
                                event_tx.send(BridgeEvent::RemoteDeviceOperationOutcomeUnknown {
                                    session_epoch,
                                    logical_op_id,
                                    reason: e.to_string(),
                                });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::SubmitRemoteDeviceTask {
                session_epoch,
                request,
                idempotency_key,
            } => {
                if let Some(c) = &client {
                    let req_dto = RemoteDeviceTaskSubmitRequestDto {
                        schema_version: "task_submit_command.v1".to_string(),
                        goal: format!(
                            "[device:{} capability:{}] {}",
                            request.device_id, request.capability_kind, request.goal
                        ),
                        profile: request.profile.clone(),
                        model: request.model.clone(),
                        deadline_at: None,
                    };
                    match c.submit_remote_device_task(&req_dto, &idempotency_key) {
                        Ok(resp) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceTaskAccepted {
                                session_epoch,
                                logical_op_id: request.logical_op_id,
                                device_id: request.device_id,
                                task_id: resp.task_id,
                                run_id: resp.run_id,
                            });
                        }
                        Err(e) if e.is_outcome_unknown() => {
                            let _ =
                                event_tx.send(BridgeEvent::RemoteDeviceOperationOutcomeUnknown {
                                    session_epoch,
                                    logical_op_id: request.logical_op_id,
                                    reason: e.to_string(),
                                });
                        }
                        Err(e) => {
                            let _ = event_tx.send(BridgeEvent::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(request.logical_op_id),
                                error: e.to_string(),
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::Logout { session_epoch } => {
                if let Some(cancel) = active_sse_cancel.take() {
                    cancel.store(true, Ordering::SeqCst);
                }
                cancel_observe_stream(&mut active_observe_ws_cancel, &mut active_observe_cmd_tx);
                let mut logout_server_warning: Option<String> = None;
                if let Some(c) = client.take() {
                    if let Err(err) = c.logout() {
                        logout_server_warning = Some(format!(
                            "Local credentials purged, but server session revocation failed: {err}"
                        ));
                    }
                    c.purge_credentials();
                    rotate_bridge_identity(&active_identity, c.origin().origin().to_owned());
                } else {
                    if let Some(ref store) = secret_store
                        && let Err(err) = client_transport::secret_store::purge_profile_credentials(
                            store.as_ref(),
                            active_profile_id.as_deref(),
                        )
                    {
                        logout_server_warning =
                            Some(format!("OS credential store purge returned error: {err}"));
                    }
                    rotate_bridge_identity(&active_identity, String::new());
                }
                v2_client = None;
                let next_epoch = session_epoch.saturating_add(1);
                observe_lifecycle.on_session_epoch_changed(next_epoch);
                min_session_epoch.fetch_max(next_epoch, Ordering::SeqCst);
                if let Some(warn_msg) = logout_server_warning {
                    let _ = event_tx.send(BridgeEvent::Error {
                        session_epoch,
                        context: "logout_server_revoke".to_string(),
                        message: warn_msg,
                    });
                }
                let _ = event_tx.send(BridgeEvent::LoggedOut { session_epoch });
                ctx.request_repaint();
            }
            BridgeCommand::RestoreSession {
                session_epoch,
                server_url,
                profile_id,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                match build_runtime_client_with_store(
                    &server_url,
                    None,
                    None,
                    None,
                    secret_store.clone(),
                ) {
                    Ok(mut c) => {
                        if let Some(ref pid) = profile_id {
                            let mut cfg =
                                ProductClientConfig::new(c.origin().clone(), AuthCredentials::None)
                                    .with_profile_id(pid.clone());
                            cfg.redirect_policy = client_transport::RedirectPolicy::Forbid;
                            if let Ok(profiled) =
                                ProductClient::with_secret_store(cfg, secret_store.clone())
                            {
                                c = profiled;
                            }
                        }
                        if let Some(cancel) = active_sse_cancel.take() {
                            cancel.store(true, Ordering::SeqCst);
                        }
                        active_profile_id = profile_id;
                        rotate_bridge_identity(&active_identity, c.origin().origin().to_owned());
                        observe_lifecycle.on_session_epoch_changed(session_epoch);
                        cancel_observe_stream(
                            &mut active_observe_ws_cancel,
                            &mut active_observe_cmd_tx,
                        );
                        let restored_res = match c.restore_credentials_from_store() {
                            Ok(true) => Ok(true),
                            Ok(false) if active_profile_id.is_some() => {
                                // Bounded migration fallback for legacy unprofiled credentials on the exact same origin.
                                let mut legacy_cfg = ProductClientConfig::new(
                                    c.origin().clone(),
                                    AuthCredentials::None,
                                );
                                legacy_cfg.redirect_policy =
                                    client_transport::RedirectPolicy::Forbid;
                                if let Ok(legacy_client) = ProductClient::with_secret_store(
                                    legacy_cfg,
                                    secret_store.clone(),
                                ) && legacy_client
                                    .restore_credentials_from_store()
                                    .unwrap_or(false)
                                {
                                    let migrated = legacy_client.current_credentials();
                                    let _ = c.set_credentials(migrated);
                                    Ok(true)
                                } else {
                                    Ok(false)
                                }
                            }
                            other => other,
                        };
                        match restored_res {
                            Ok(true) => {
                                let restored_creds = c.current_credentials();
                                v2_client = CustomizationV2HttpClient::new(
                                    ProductClientConfig::new(
                                        c.origin().clone(),
                                        restored_creds.clone(),
                                    ),
                                    restored_creds,
                                )
                                .ok()
                                .map(Arc::new);
                                let c = Arc::new(c);
                                match perform_full_sync(&c) {
                                    Ok(payload) => {
                                        client = Some(c);
                                        let _ = event_tx.send(BridgeEvent::LiveSyncCompleted {
                                            session_epoch,
                                            payload: Box::new(payload),
                                        });
                                    }
                                    Err(SyncFailure::Unauthenticated(reason)) => {
                                        // Remote revoke or expired session: purge stale OS credentials and rotate epoch.
                                        c.purge_credentials();
                                        client = None;
                                        v2_client = None;
                                        rotate_bridge_identity(&active_identity, String::new());
                                        min_session_epoch.fetch_max(
                                            session_epoch.saturating_add(1),
                                            Ordering::SeqCst,
                                        );
                                        let _ = event_tx.send(BridgeEvent::Unauthenticated {
                                            session_epoch,
                                            reason,
                                        });
                                    }
                                    Err(SyncFailure::Transport(err)) => {
                                        let _ = event_tx.send(BridgeEvent::Error {
                                            session_epoch,
                                            context: "restore_session".to_string(),
                                            message: err.to_string(),
                                        });
                                    }
                                }
                            }
                            Ok(false) => {
                                client = None;
                                v2_client = None;
                                let _ = event_tx.send(BridgeEvent::Unauthenticated {
                                    session_epoch,
                                    reason: "no persisted credentials in OS secret store"
                                        .to_string(),
                                });
                            }
                            Err(err) => {
                                client = None;
                                v2_client = None;
                                let _ = event_tx.send(BridgeEvent::Error {
                                    session_epoch,
                                    context: "restore_session_store".to_string(),
                                    message: err.to_string(),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        let _ = event_tx.send(BridgeEvent::Error {
                            session_epoch,
                            context: "restore_session".to_string(),
                            message: err.to_string(),
                        });
                    }
                }
                ctx.request_repaint();
            }
            BridgeCommand::SwitchServerOrWorkspace {
                session_epoch,
                server_url,
                profile_id,
                purge_previous_credentials,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(cancel) = active_sse_cancel.take() {
                    cancel.store(true, Ordering::SeqCst);
                }
                if let Some(prev) = client.take()
                    && purge_previous_credentials
                {
                    prev.purge_credentials();
                } else if purge_previous_credentials && let Some(ref store) = secret_store {
                    let _ = client_transport::secret_store::purge_profile_credentials(
                        store.as_ref(),
                        active_profile_id.as_deref(),
                    );
                }
                v2_client = None;
                min_session_epoch.fetch_max(session_epoch, Ordering::SeqCst);
                observe_lifecycle.on_session_epoch_changed(session_epoch);
                active_profile_id = profile_id.clone();

                match build_runtime_client_with_store(
                    &server_url,
                    None,
                    None,
                    None,
                    secret_store.clone(),
                ) {
                    Ok(mut c) => {
                        cancel_observe_stream(
                            &mut active_observe_ws_cancel,
                            &mut active_observe_cmd_tx,
                        );
                        if let Some(ref pid) = profile_id {
                            let mut cfg =
                                ProductClientConfig::new(c.origin().clone(), AuthCredentials::None)
                                    .with_profile_id(pid.clone());
                            cfg.redirect_policy = client_transport::RedirectPolicy::Forbid;
                            if let Ok(profiled) =
                                ProductClient::with_secret_store(cfg, secret_store.clone())
                            {
                                c = profiled;
                            }
                        }
                        rotate_bridge_identity(&active_identity, c.origin().origin().to_owned());
                        min_session_epoch.fetch_max(session_epoch, Ordering::SeqCst);
                        let restored = c.restore_credentials_from_store().unwrap_or(false);
                        let effective_creds = c.current_credentials();
                        v2_client = if restored {
                            CustomizationV2HttpClient::new(
                                ProductClientConfig::new(
                                    c.origin().clone(),
                                    effective_creds.clone(),
                                ),
                                effective_creds,
                            )
                            .ok()
                            .map(Arc::new)
                        } else {
                            None
                        };
                        let c = Arc::new(c);
                        if restored {
                            match perform_full_sync(&c) {
                                Ok(payload) => {
                                    client = Some(c);
                                    let _ = event_tx.send(BridgeEvent::LiveSyncCompleted {
                                        session_epoch,
                                        payload: Box::new(payload),
                                    });
                                }
                                Err(SyncFailure::Unauthenticated(reason)) => {
                                    c.purge_credentials();
                                    client = None;
                                    v2_client = None;
                                    let next_epoch = session_epoch.saturating_add(1);
                                    let new_min_epoch = min_session_epoch
                                        .fetch_max(next_epoch, Ordering::SeqCst)
                                        .max(next_epoch);
                                    observe_lifecycle.on_session_epoch_changed(new_min_epoch);
                                    rotate_bridge_identity(&active_identity, String::new());
                                    let _ = event_tx.send(BridgeEvent::Unauthenticated {
                                        session_epoch,
                                        reason,
                                    });
                                }
                                Err(SyncFailure::Transport(err)) => {
                                    client = Some(c);
                                    let _ = event_tx.send(BridgeEvent::Error {
                                        session_epoch,
                                        context: "switch_server".to_string(),
                                        message: err.to_string(),
                                    });
                                }
                            }
                        } else {
                            client = Some(c);
                            let next_epoch = session_epoch.saturating_add(1);
                            min_session_epoch.fetch_max(next_epoch, Ordering::SeqCst);
                            observe_lifecycle.on_session_epoch_changed(next_epoch);
                            let _ = event_tx.send(BridgeEvent::LoggedOut { session_epoch });
                        }
                    }
                    Err(err) => {
                        rotate_bridge_identity(&active_identity, String::new());
                        let _ = event_tx.send(BridgeEvent::Error {
                            session_epoch,
                            context: "switch_server".to_string(),
                            message: err.to_string(),
                        });
                    }
                }
                ctx.request_repaint();
            }
            BridgeCommand::ObserveCheckStatus {
                session_epoch,
                session_id,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    match c.get_live_observation_status(&session_id) {
                        Ok(status) => {
                            send_observe(ObserveBridgeEvent::StatusLoaded {
                                session_epoch,
                                status,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "observe_status", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveStart {
                session_epoch,
                session_id,
                task_id,
                tab_id,
                fps,
                format,
                idempotency_key,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    observe_lifecycle.session_epoch = session_epoch;
                    match observe_lifecycle.create_subscription(
                        c,
                        &session_id,
                        &task_id,
                        tab_id.as_deref(),
                        fps,
                        format.as_deref(),
                        idempotency_key.as_deref(),
                    ) {
                        Ok(req) => {
                            cancel_observe_stream(
                                &mut active_observe_ws_cancel,
                                &mut active_observe_cmd_tx,
                            );
                            let ws_cancel = Arc::new(AtomicBool::new(false));
                            let (ws_cmd_tx, ws_cmd_rx) =
                                mpsc::channel::<client_transport::ObserveClientCommand>();
                            active_observe_ws_cancel = Some(Arc::clone(&ws_cancel));
                            active_observe_cmd_tx = Some(ws_cmd_tx);

                            let ws_url_for_thread = req.ws_url.clone();
                            let ticket_for_thread = req.ticket.clone();
                            let sid_for_thread = req.session_id.clone();
                            let sub_for_thread = req.subscription_id.clone();
                            let origin_for_thread = c.origin().clone();
                            let obs_tx_thread = observe_event_tx.clone();
                            let id_thread = Arc::clone(&active_identity);
                            let ctx_thread = ctx.clone();

                            let _ = std::thread::Builder::new()
                                .name("desktop-observe-ws".to_string())
                                .spawn(move || {
                                    let dial_cfg = client_transport::observe_ws_client::ObserveWsDialConfig {
                                        expected_origin: Some(origin_for_thread),
                                        ..client_transport::observe_ws_client::ObserveWsDialConfig::default()
                                    };
                                    let res = client_transport::observe_ws_client::stream_observe_ws(
                                        &ws_url_for_thread,
                                        &ticket_for_thread,
                                        &dial_cfg,
                                        || {},
                                        || {
                                            if ws_cancel.load(Ordering::Acquire) {
                                                return client_transport::observe_ws_client::ObserveWsPollControl::Cancel;
                                            }
                                            if let Ok(cmd) = ws_cmd_rx.try_recv() {
                                                return client_transport::observe_ws_client::ObserveWsPollControl::SendCommand(cmd);
                                            }
                                            client_transport::observe_ws_client::ObserveWsPollControl::Continue
                                        },
                                        |incoming| {
                                            if ws_cancel.load(Ordering::Acquire) {
                                                return false;
                                            }
                                            let id_snap = match id_thread.lock() { Ok(g) => g.clone(), Err(p) => p.into_inner().clone() };
                                            match incoming {
                                                client_transport::observe_ws_client::ObserveWsIncoming::Binary(raw_frame) => {
                                                    let _ = obs_tx_thread.send((
                                                        id_snap,
                                                        ObserveBridgeEvent::BinaryFrame {
                                                            session_epoch,
                                                            session_id: sid_for_thread.clone(),
                                                            subscription_id: sub_for_thread.clone(),
                                                            raw_frame,
                                                        },
                                                    ));
                                                }
                                                client_transport::observe_ws_client::ObserveWsIncoming::Text(status_json) => {
                                                    let _ = obs_tx_thread.send((
                                                        id_snap,
                                                        ObserveBridgeEvent::StatusFrame {
                                                            session_epoch,
                                                            session_id: sid_for_thread.clone(),
                                                            subscription_id: sub_for_thread.clone(),
                                                            status_json,
                                                        },
                                                    ));
                                                }
                                            }
                                            ctx_thread.request_repaint();
                                            true
                                        },
                                    );
                                    if let Err(err) = res {
                                        let id_snap = match id_thread.lock() { Ok(g) => g.clone(), Err(p) => p.into_inner().clone() };
                                        let _ = obs_tx_thread.send((
                                            id_snap,
                                            ObserveBridgeEvent::WsDisconnected {
                                                session_epoch,
                                                session_id: sid_for_thread,
                                                reason: err.to_string(),
                                            },
                                        ));
                                        ctx_thread.request_repaint();
                                    }
                                });

                            send_observe(ObserveBridgeEvent::SubscriptionStarted {
                                session_epoch,
                                session_id: req.session_id,
                                subscription_id: req.subscription_id,
                                tab_id: observe_lifecycle.active_tab_id.clone().unwrap_or_default(),
                                ws_url: req.ws_url,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "observe_start", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveSwitchTab {
                session_epoch,
                session_id,
                subscription_id,
                tab_id,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    observe_lifecycle.session_id = Some(session_id);
                    observe_lifecycle.subscription_id = Some(subscription_id);
                    match observe_lifecycle.switch_tab(c, &tab_id) {
                        Ok(response) => {
                            send_observe(ObserveBridgeEvent::TabSwitched {
                                session_epoch,
                                response,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "observe_switch_tab", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveControl {
                session_epoch,
                command,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(ref tx) = active_observe_cmd_tx {
                    let _ = tx.send(command);
                }
                if command == client_transport::ObserveClientCommand::Close {
                    cancel_observe_stream(
                        &mut active_observe_ws_cancel,
                        &mut active_observe_cmd_tx,
                    );
                }
            }
            BridgeCommand::ObserveReconnect { session_epoch } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    let policy = client_runtime::observe::ObserveReconnectPolicy::default();
                    match observe_lifecycle.prepare_reconnect(c, session_epoch, &policy) {
                        Ok(Some((_delay, req))) => {
                            cancel_observe_stream(
                                &mut active_observe_ws_cancel,
                                &mut active_observe_cmd_tx,
                            );
                            send_observe(ObserveBridgeEvent::SubscriptionStarted {
                                session_epoch,
                                session_id: req.session_id,
                                subscription_id: req.subscription_id,
                                tab_id: observe_lifecycle.active_tab_id.clone().unwrap_or_default(),
                                ws_url: req.ws_url,
                            });
                        }
                        Ok(None) => {
                            send_observe(ObserveBridgeEvent::WsDisconnected {
                                session_epoch,
                                session_id: observe_lifecycle
                                    .session_id
                                    .clone()
                                    .unwrap_or_default(),
                                reason: "RECONNECT_BOUND_OR_FENCED".to_string(),
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "observe_reconnect", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveClose {
                session_epoch,
                session_id,
                subscription_id,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                cancel_observe_stream(&mut active_observe_ws_cancel, &mut active_observe_cmd_tx);
                if let Some(c) = &client {
                    observe_lifecycle.session_id = Some(session_id);
                    observe_lifecycle.subscription_id = Some(subscription_id);
                    match observe_lifecycle.close_subscription(c) {
                        Ok(Some(response)) => {
                            send_observe(ObserveBridgeEvent::SubscriptionClosed {
                                session_epoch,
                                response,
                            });
                        }
                        Ok(None) => {}
                        Err(e) => send_err(&event_tx, session_epoch, "observe_close", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveTakeoverStart {
                session_epoch,
                session_id,
                reason,
                ticket_ttl_seconds,
                lease_ttl_seconds,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    match observe_lifecycle.start_takeover_handoff(
                        c,
                        &session_id,
                        &reason,
                        ticket_ttl_seconds,
                        lease_ttl_seconds,
                    ) {
                        Ok(response) => {
                            send_observe(ObserveBridgeEvent::TakeoverActive {
                                session_epoch,
                                response,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "observe_takeover_start", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveTakeoverInput {
                session_epoch,
                session_id,
                request,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    observe_lifecycle.session_id = Some(session_id);
                    match observe_lifecycle.send_takeover_input(c, request) {
                        Ok(response) => {
                            send_observe(ObserveBridgeEvent::TakeoverInputApplied {
                                session_epoch,
                                response,
                            });
                        }
                        Err(e) => send_err(&event_tx, session_epoch, "observe_takeover_input", e),
                    }
                    ctx.request_repaint();
                }
            }
            BridgeCommand::ObserveTakeoverHandback {
                session_epoch,
                session_id,
                storage_state_attached,
            } => {
                if session_epoch < min_session_epoch.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(c) = &client {
                    observe_lifecycle.session_id = Some(session_id);
                    match observe_lifecycle.handback_takeover(c, storage_state_attached) {
                        Ok(response) => {
                            send_observe(ObserveBridgeEvent::TakeoverHandedBack {
                                session_epoch,
                                response,
                            });
                        }
                        Err(e) => {
                            send_err(&event_tx, session_epoch, "observe_takeover_handback", e)
                        }
                    }
                    ctx.request_repaint();
                }
            }
        }
        let post_revoke_epoch = event_tx.take_revoked_epoch();
        if post_revoke_epoch > 0 {
            if let Some(cancel) = active_sse_cancel.take() {
                cancel.store(true, Ordering::SeqCst);
            }
            cancel_observe_stream(&mut active_observe_ws_cancel, &mut active_observe_cmd_tx);
            if let Some(c) = client.take() {
                c.purge_credentials();
            }
            v2_client = None;
            let new_min_epoch = min_session_epoch
                .fetch_max(post_revoke_epoch, Ordering::SeqCst)
                .max(post_revoke_epoch);
            observe_lifecycle.on_session_epoch_changed(new_min_epoch);
            rotate_bridge_identity(&active_identity, String::new());
            ctx.request_repaint();
        }
    }
}

fn dto_to_core_remote_capabilities(dto: DeviceCapabilitiesDto) -> RemoteDeviceCapabilities {
    RemoteDeviceCapabilities {
        state: dto.state,
        enabled: dto.enabled,
        reason: dto.reason,
        real_drivers_flag_enabled: dto.real_drivers_flag_enabled,
        management_available: dto.management_available,
        profile: dto.profile,
        real_drivers_default_off: dto.real_drivers_default_off,
        real_drivers_wired: dto.real_drivers_wired,
        mode: dto.mode,
        production_ready: dto.production_ready,
    }
}

fn dto_to_core_remote_device(dto: DeviceSummaryDto) -> RemoteDeviceSummary {
    RemoteDeviceSummary {
        device_id: dto.device_id,
        identity_id: dto.identity_id,
        display_name: dto.display_name,
        origin: dto.origin,
        device_claim_epoch: dto.device_claim_epoch,
        connection_generation: dto.connection_generation,
        revocation_generation: dto.revocation_generation,
        online: dto.online,
        paused: dto.paused,
        emergency_stopped: dto.emergency_stopped,
        revoked: dto.revoked,
        last_seen_at: dto.last_seen_at,
        updated_at: dto.updated_at,
    }
}

fn dto_to_core_remote_consent(dto: DeviceConsentDto) -> RemoteDeviceConsent {
    RemoteDeviceConsent {
        capability_kind: dto.capability_kind,
        granted: dto.granted,
        target_scope_json: dto.target_scope.to_string(),
        consent_version: dto.consent_version,
        expires_at: dto.expires_at,
        revoked_at: dto.revoked_at,
        updated_at: dto.updated_at,
    }
}

fn dto_to_core_remote_dispatch(dto: DeviceDispatchDto) -> RemoteDeviceDispatch {
    RemoteDeviceDispatch {
        dispatch_id: dto.dispatch_id,
        tool_intent_id: dto.tool_intent_id,
        operation: dto.operation,
        status: dto.status,
        window_identity: dto.window_identity,
        window_generation: dto.window_generation,
        receipt_ref: dto.receipt_ref,
        expires_at: dto.expires_at,
        created_at: dto.created_at,
        updated_at: dto.updated_at,
    }
}

fn dto_to_core_remote_detail(dto: DeviceDetailResponseDto) -> RemoteDeviceDetail {
    RemoteDeviceDetail {
        device: dto_to_core_remote_device(dto.device),
        consents: dto
            .consents
            .into_iter()
            .map(dto_to_core_remote_consent)
            .collect(),
        dispatches: dto
            .dispatches
            .into_iter()
            .map(dto_to_core_remote_dispatch)
            .collect(),
        unknown_count: dto.unknown_count,
    }
}

fn sleep_cancellable(cancel: &AtomicBool, total_ms: u64) -> bool {
    let mut remaining = total_ms;
    while remaining > 0 {
        if cancel.load(Ordering::SeqCst) {
            return false;
        }
        let step = remaining.min(25);
        thread::sleep(std::time::Duration::from_millis(step));
        remaining = remaining.saturating_sub(step);
    }
    !cancel.load(Ordering::SeqCst)
}

#[allow(clippy::too_many_arguments)]
fn run_durable_channel_sse_loop(
    client: Arc<ProductClient>,
    channel_id: String,
    thread_id: Option<String>,
    mut durable: DurableSseState,
    cancel: Arc<AtomicBool>,
    tx: IdentityEventSender,
    ctx: egui::Context,
    session_epoch: u64,
) {
    const IDLE_EOF_BASE_MS: u64 = 150;
    const IDLE_EOF_MAX_MS: u64 = 3_000;
    let mut consecutive_idle_eofs: u32 = 0;
    let mut jitter_seed = session_epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95;

    while !cancel.load(Ordering::SeqCst) {
        let state_snapshot = durable.clone();
        match client.open_channel_sse(&channel_id, thread_id.as_deref(), None, state_snapshot) {
            Ok(mut stream) => {
                let mut disconnect_reason: Option<SseDisconnectReason> = None;
                let mut saw_frame = false;
                while !cancel.load(Ordering::SeqCst) {
                    match stream.next_frame() {
                        Ok(Some(frame)) => {
                            saw_frame = true;
                            consecutive_idle_eofs = 0;
                            if let Ok(parsed) = ChatSseEvent::from_frame(&frame)
                                && let Some(incoming) = chat_sse_to_incoming_event(frame.id, parsed)
                            {
                                let _ = tx.send(BridgeEvent::SseEvent {
                                    session_epoch,
                                    event: incoming,
                                });
                                ctx.request_repaint();
                            }
                        }
                        Ok(None) => {
                            disconnect_reason = Some(SseDisconnectReason::EndOfStream);
                            break;
                        }
                        Err(reason) => {
                            disconnect_reason = Some(reason);
                            break;
                        }
                    }
                }
                durable = stream.into_state();
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                match disconnect_reason {
                    Some(SseDisconnectReason::EndOfStream) | None => {
                        // Backend closes SSE cleanly when no run is currently active or after maxPolls.
                        // Preserve Last-Event-ID / afterCursor and back off exponentially when idle.
                        durable.reset_attempts();
                        let delay_ms = if saw_frame {
                            IDLE_EOF_BASE_MS
                        } else {
                            let shift = consecutive_idle_eofs.min(5);
                            consecutive_idle_eofs = consecutive_idle_eofs.saturating_add(1);
                            (IDLE_EOF_BASE_MS.saturating_mul(1u64 << shift)).min(IDLE_EOF_MAX_MS)
                        };
                        if !sleep_cancellable(&cancel, delay_ms) {
                            break;
                        }
                    }
                    Some(SseDisconnectReason::CursorExpired410) => {
                        let _ = tx.send(BridgeEvent::SseStatus {
                            session_epoch,
                            status_code: 410,
                        });
                        ctx.request_repaint();
                        break;
                    }
                    Some(SseDisconnectReason::Unauthorized)
                    | Some(SseDisconnectReason::RevocationEpochAdvanced { .. }) => {
                        let _ = tx.send(BridgeEvent::SseStatus {
                            session_epoch,
                            status_code: 401,
                        });
                        ctx.request_repaint();
                        break;
                    }
                    Some(SseDisconnectReason::Cancelled) => break,
                    Some(reason) if reason.should_auto_reconnect() => {
                        jitter_seed = jitter_seed.wrapping_add(1);
                        let Some(delay_ms) = durable.next_backoff_ms(jitter_seed) else {
                            break;
                        };
                        if !sleep_cancellable(&cancel, delay_ms) {
                            break;
                        }
                    }
                    Some(_) => break,
                }
            }
            Err(TransportError::CursorExpired410 { .. }) => {
                let _ = tx.send(BridgeEvent::SseStatus {
                    session_epoch,
                    status_code: 410,
                });
                ctx.request_repaint();
                break;
            }
            Err(TransportError::HttpStatus { status, .. }) => {
                let _ = tx.send(BridgeEvent::SseStatus {
                    session_epoch,
                    status_code: status,
                });
                ctx.request_repaint();
                if status == 401 || status == 403 || status == 404 || status == 410 {
                    break;
                }
                jitter_seed = jitter_seed.wrapping_add(1);
                let Some(delay_ms) = durable.next_backoff_ms(jitter_seed) else {
                    break;
                };
                if !sleep_cancellable(&cancel, delay_ms) {
                    break;
                }
            }
            Err(_) => {
                jitter_seed = jitter_seed.wrapping_add(1);
                let Some(delay_ms) = durable.next_backoff_ms(jitter_seed) else {
                    break;
                };
                if !sleep_cancellable(&cancel, delay_ms) {
                    break;
                }
            }
        }
    }
}

fn list_watches_compat(c: &ProductClient) -> Result<Vec<WatchDto>, TransportError> {
    let raw = c.get_json::<serde_json::Value>(client_transport::routes::ROUTE_WATCHES)?;
    let arr = raw
        .get("items")
        .or_else(|| raw.get("watches"))
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item
            .get("id")
            .or_else(|| item.get("watchId"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if id.is_empty() {
            continue;
        }
        let title = item
            .get("title")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let status = item
            .get("lifecycleState")
            .or_else(|| item.get("status"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("active")
            .to_owned();
        out.push(WatchDto {
            id,
            title,
            status,
            interval_seconds: item
                .get("intervalSeconds")
                .and_then(serde_json::Value::as_u64),
            created_at: item
                .get("createdAt")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            updated_at: item
                .get("updatedAt")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok(out)
}

fn send_err(tx: &IdentityEventSender, session_epoch: u64, context: &str, err: TransportError) {
    if err.is_session_revocation() {
        tx.mark_revoked(session_epoch);
        let _ = tx.send(BridgeEvent::Unauthenticated {
            session_epoch,
            reason: err.to_string(),
        });
    } else {
        let _ = tx.send(BridgeEvent::Error {
            session_epoch,
            context: context.to_string(),
            message: err.to_string(),
        });
    }
}

fn parse_privacy_subject_type(raw: &str) -> Result<PrivacySubjectType, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(PrivacySubjectType::User),
        "workspace" => Ok(PrivacySubjectType::Workspace),
        "tenant" => Ok(PrivacySubjectType::Tenant),
        other => Err(format!("unsupported privacy subject_type: {other}")),
    }
}

fn parse_privacy_data_category(raw: &str) -> Result<PrivacyDataCategory, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "messages" => Ok(PrivacyDataCategory::Messages),
        "runs" => Ok(PrivacyDataCategory::Runs),
        "domain_events" => Ok(PrivacyDataCategory::DomainEvents),
        "artifacts" => Ok(PrivacyDataCategory::Artifacts),
        "memories" => Ok(PrivacyDataCategory::Memories),
        "audit_logs" => Ok(PrivacyDataCategory::AuditLogs),
        "privacy_jobs" => Ok(PrivacyDataCategory::PrivacyJobs),
        other => Err(format!("unsupported privacy data_category: {other}")),
    }
}

pub fn privacy_subject_type_str(subject_type: PrivacySubjectType) -> &'static str {
    match subject_type {
        PrivacySubjectType::User => "user",
        PrivacySubjectType::Workspace => "workspace",
        PrivacySubjectType::Tenant => "tenant",
    }
}

pub fn privacy_job_kind_str(kind: PrivacyJobKind) -> &'static str {
    match kind {
        PrivacyJobKind::DsarExport => "dsar_export",
        PrivacyJobKind::Erasure => "erasure",
        PrivacyJobKind::RetentionGc => "retention_gc",
    }
}

pub fn privacy_data_category_str(category: PrivacyDataCategory) -> &'static str {
    match category {
        PrivacyDataCategory::Messages => "messages",
        PrivacyDataCategory::Runs => "runs",
        PrivacyDataCategory::DomainEvents => "domain_events",
        PrivacyDataCategory::Artifacts => "artifacts",
        PrivacyDataCategory::Memories => "memories",
        PrivacyDataCategory::AuditLogs => "audit_logs",
        PrivacyDataCategory::PrivacyJobs => "privacy_jobs",
    }
}

pub fn privacy_job_status_is_in_progress(status: PrivacyJobStatus) -> bool {
    matches!(status, PrivacyJobStatus::Queued | PrivacyJobStatus::Running)
}

fn execute_privacy_intent(
    client: &ProductClient,
    intent: PrivacyActionIntent,
) -> PrivacyBridgeOutcome {
    match intent {
        PrivacyActionIntent::RefreshAll => {
            let jobs = match client.list_privacy_jobs() {
                Ok(resp) => resp.jobs,
                Err(e) => {
                    return PrivacyBridgeOutcome::Failed {
                        context: "privacy.refresh.jobs".to_string(),
                        message: e.to_string(),
                    };
                }
            };
            let retention_policies = match client.list_privacy_retention_policies() {
                Ok(resp) => resp.policies,
                Err(e) => {
                    return PrivacyBridgeOutcome::Failed {
                        context: "privacy.refresh.retention".to_string(),
                        message: e.to_string(),
                    };
                }
            };
            let legal_holds = client
                .list_privacy_legal_holds()
                .map(|resp| resp.legal_holds)
                .unwrap_or_default();
            PrivacyBridgeOutcome::Refreshed {
                jobs,
                retention_policies,
                legal_holds,
            }
        }
        PrivacyActionIntent::TriggerDsarExport {
            subject_type,
            subject_id,
        } => {
            let parsed = match parse_privacy_subject_type(&subject_type) {
                Ok(v) => v,
                Err(message) => {
                    return PrivacyBridgeOutcome::Failed {
                        context: "privacy.dsar.export".to_string(),
                        message,
                    };
                }
            };
            let req = DsarExportRequest {
                subject_type: parsed,
                subject_id,
                categories: None,
            };
            match client.request_dsar_export(&req, None) {
                Ok(resp) => PrivacyBridgeOutcome::DsarExportRequested(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.dsar.export".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::CancelDsarExport { job_id } => {
            match client.cancel_dsar_export(&job_id, None) {
                Ok(resp) => PrivacyBridgeOutcome::DsarExportCancelled(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.dsar.cancel".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::DownloadDsarExport { job_id, .. } => {
            match client.download_dsar_export(&job_id) {
                Ok(resp) => PrivacyBridgeOutcome::DsarExportDownloaded(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.dsar.download".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::PreviewErasure {
            subject_type,
            subject_id,
            reason,
        } => {
            let parsed = match parse_privacy_subject_type(&subject_type) {
                Ok(v) => v,
                Err(message) => {
                    return PrivacyBridgeOutcome::Failed {
                        context: "privacy.erasure.preview".to_string(),
                        message,
                    };
                }
            };
            let req = ErasurePreviewRequest {
                subject_type: parsed,
                subject_id,
                categories: None,
                reason,
            };
            match client.preview_privacy_erasure(&req, None) {
                Ok(resp) => PrivacyBridgeOutcome::ErasurePreviewed(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.erasure.preview".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::ConfirmErasure {
            job_id,
            confirm_token,
        } => {
            let req = ErasureConfirmRequest { confirm_token };
            match client.confirm_privacy_erasure(&job_id, &req, None) {
                Ok(resp) => PrivacyBridgeOutcome::ErasureConfirmed(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.erasure.confirm".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::RetryErasure { job_id } => {
            match client.retry_privacy_erasure(&job_id, None) {
                Ok(resp) => PrivacyBridgeOutcome::ErasureRetried(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.erasure.retry".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::UpdateRetentionPolicy {
            data_category,
            retention_days,
            enabled,
        } => {
            let parsed = match parse_privacy_data_category(&data_category) {
                Ok(v) => v,
                Err(message) => {
                    return PrivacyBridgeOutcome::Failed {
                        context: "privacy.retention.update".to_string(),
                        message,
                    };
                }
            };
            let req = UpdateRetentionPolicyRequest {
                data_category: parsed,
                retention_days,
                enabled,
            };
            match client.update_privacy_retention_policy(&req, None) {
                Ok(resp) => PrivacyBridgeOutcome::RetentionPolicyUpdated(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.retention.update".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::PlaceLegalHold {
            subject_type,
            subject_id,
            reason,
        } => {
            let parsed = match parse_privacy_subject_type(&subject_type) {
                Ok(v) => v,
                Err(message) => {
                    return PrivacyBridgeOutcome::Failed {
                        context: "privacy.legal_hold.place".to_string(),
                        message,
                    };
                }
            };
            let req = CreateLegalHoldRequest {
                subject_type: parsed,
                subject_id,
                reason,
            };
            match client.create_privacy_legal_hold(&req, None) {
                Ok(resp) => PrivacyBridgeOutcome::LegalHoldPlaced(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.legal_hold.place".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::ReleaseLegalHold { hold_id } => {
            match client.release_privacy_legal_hold(&hold_id, None) {
                Ok(resp) => PrivacyBridgeOutcome::LegalHoldReleased(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.legal_hold.release".to_string(),
                    message: e.to_string(),
                },
            }
        }
        PrivacyActionIntent::TriggerRetentionGc { batch_limit } => {
            let req = RunRetentionGcRequest { batch_limit };
            match client.run_privacy_retention_gc(&req, None) {
                Ok(resp) => PrivacyBridgeOutcome::RetentionGcTriggered(resp),
                Err(e) => PrivacyBridgeOutcome::Failed {
                    context: "privacy.retention_gc.run".to_string(),
                    message: e.to_string(),
                },
            }
        }
    }
}

/// Result of executing an [`AutonomyActionIntent`] against [`ProductClient`] (C-P1 #5).
#[derive(Debug, Clone)]
pub enum AutonomyBridgeOutcome {
    RefreshedAll {
        goals: Vec<GoalDto>,
        schedules: Vec<ScheduleDto>,
        campaigns: Vec<CampaignSummaryDto>,
    },
    GoalsRefreshed(Vec<GoalDto>),
    SchedulesRefreshed(Vec<ScheduleDto>),
    CampaignsRefreshed(Vec<CampaignSummaryDto>),
    GoalUpserted {
        goal: GoalDto,
        status_message: String,
    },
    GoalLifecycleUpdated {
        goal_id: String,
        new_state: String,
        status_message: String,
    },
    ScheduleUpserted {
        schedule: ScheduleDto,
        status_message: String,
    },
    CampaignUpdated {
        campaign: CampaignControlResponseDto,
        status_message: String,
    },
    RevisionConflict {
        resource: String,
        resource_id: String,
        message: String,
    },
    Failed {
        code: String,
        message: String,
    },
}

fn map_autonomy_transport_error(err: TransportError, fallback_code: &str) -> AutonomyBridgeOutcome {
    match err {
        TransportError::RevisionConflict {
            resource,
            resource_id,
            message,
            ..
        } => AutonomyBridgeOutcome::RevisionConflict {
            resource,
            resource_id,
            message,
        },
        other => AutonomyBridgeOutcome::Failed {
            code: fallback_code.to_string(),
            message: other.to_string(),
        },
    }
}

/// Dispatches an [`AutonomyActionIntent`] to the corresponding [`ProductClient`] HTTP API method,
/// preserving Endless Run default-off guards and mapping HTTP 409 [`TransportError::RevisionConflict`].
pub fn execute_autonomy_intent(
    client: &ProductClient,
    intent: AutonomyActionIntent,
) -> AutonomyBridgeOutcome {
    match intent {
        AutonomyActionIntent::RefreshAll => {
            let goals = match client.list_goals(None, None) {
                Ok(resp) => resp.goals,
                Err(err) => return map_autonomy_transport_error(err, "GOALS_REFRESH_FAILED"),
            };
            let schedules = match client.list_schedules(None, None) {
                Ok(resp) => resp.schedules,
                Err(err) => return map_autonomy_transport_error(err, "SCHEDULES_REFRESH_FAILED"),
            };
            let campaigns = match client.list_campaigns(None) {
                Ok(resp) => resp.items,
                Err(err) => return map_autonomy_transport_error(err, "CAMPAIGNS_REFRESH_FAILED"),
            };
            AutonomyBridgeOutcome::RefreshedAll {
                goals,
                schedules,
                campaigns,
            }
        }
        AutonomyActionIntent::RefreshGoals => match client.list_goals(None, None) {
            Ok(resp) => AutonomyBridgeOutcome::GoalsRefreshed(resp.goals),
            Err(err) => map_autonomy_transport_error(err, "GOALS_REFRESH_FAILED"),
        },
        AutonomyActionIntent::RefreshSchedules => match client.list_schedules(None, None) {
            Ok(resp) => AutonomyBridgeOutcome::SchedulesRefreshed(resp.schedules),
            Err(err) => map_autonomy_transport_error(err, "SCHEDULES_REFRESH_FAILED"),
        },
        AutonomyActionIntent::RefreshCampaigns => match client.list_campaigns(None) {
            Ok(resp) => AutonomyBridgeOutcome::CampaignsRefreshed(resp.items),
            Err(err) => map_autonomy_transport_error(err, "CAMPAIGNS_REFRESH_FAILED"),
        },
        AutonomyActionIntent::CreateGoal {
            objective,
            goal_kind,
            endless_run_enabled,
            timezone_id,
            budget_micro_usd,
            daily_budget_micro_usd,
            cycle_budget_micro_usd,
            max_cycles,
        } => {
            if goal_kind == GoalKindVm::UntilStopped && !endless_run_enabled {
                return AutonomyBridgeOutcome::Failed {
                    code: "ENDLESS_RUN_OPT_IN_REQUIRED".to_string(),
                    message: "Endless Run is OFF by default; explicit opt-in is required."
                        .to_string(),
                };
            }
            let req = CreateGoalRequestDto {
                objective,
                goal_kind: goal_kind.as_api_str().to_string(),
                budget_micro_usd,
                timezone_id,
                daily_budget_micro_usd,
                cycle_budget_micro_usd,
                max_cycles,
                ..CreateGoalRequestDto::default()
            };
            match client.create_goal(&req) {
                Ok(goal) => AutonomyBridgeOutcome::GoalUpserted {
                    status_message: format!("Created goal '{}' (rev {}).", goal.id, goal.revision),
                    goal,
                },
                Err(err) => map_autonomy_transport_error(err, "GOAL_CREATE_FAILED"),
            }
        }
        AutonomyActionIntent::EditGoal {
            goal_id,
            expected_revision,
            objective,
            budget_micro_usd,
            daily_budget_micro_usd,
            cycle_budget_micro_usd,
            max_cycles,
        } => {
            let req = ReviseGoalRequestDto {
                expected_revision,
                objective,
                budget_micro_usd,
                constraints: None,
                timezone_id: None,
                daily_budget_micro_usd,
                cycle_budget_micro_usd,
                max_cycles,
                max_consecutive_failures: None,
            };
            match client.revise_goal(&goal_id, &req) {
                Ok(goal) => AutonomyBridgeOutcome::GoalUpserted {
                    status_message: format!("Updated goal '{}' to rev {}.", goal.id, goal.revision),
                    goal,
                },
                Err(err) => map_autonomy_transport_error(err, "GOAL_EDIT_FAILED"),
            }
        }
        AutonomyActionIntent::SteerGoal {
            goal_id,
            expected_revision,
            steer_note,
        } => {
            let req = SteerGoalRequestDto {
                expected_revision,
                objective: None,
                constraints: None,
                steer_note,
            };
            match client.steer_goal(&goal_id, &req) {
                Ok(goal) => AutonomyBridgeOutcome::GoalUpserted {
                    status_message: format!("Steered goal '{}' to rev {}.", goal.id, goal.revision),
                    goal,
                },
                Err(err) => map_autonomy_transport_error(err, "GOAL_STEER_FAILED"),
            }
        }
        AutonomyActionIntent::PauseGoal { goal_id } => match client.pause_goal(&goal_id) {
            Ok(resp) => AutonomyBridgeOutcome::GoalLifecycleUpdated {
                status_message: format!("Paused goal '{}'.", resp.goal_id),
                goal_id: resp.goal_id,
                new_state: "paused".to_string(),
            },
            Err(err) => map_autonomy_transport_error(err, "GOAL_PAUSE_FAILED"),
        },
        AutonomyActionIntent::ResumeGoal { goal_id } => match client.resume_goal(&goal_id) {
            Ok(resp) => AutonomyBridgeOutcome::GoalLifecycleUpdated {
                status_message: format!("Resumed goal '{}'.", resp.goal_id),
                goal_id: resp.goal_id,
                new_state: "active".to_string(),
            },
            Err(err) => map_autonomy_transport_error(err, "GOAL_RESUME_FAILED"),
        },
        AutonomyActionIntent::CancelGoal { goal_id } => match client.cancel_goal(&goal_id) {
            Ok(resp) => AutonomyBridgeOutcome::GoalLifecycleUpdated {
                status_message: format!("Cancelled goal '{}'.", resp.goal_id),
                goal_id: resp.goal_id,
                new_state: "cancelled".to_string(),
            },
            Err(err) => map_autonomy_transport_error(err, "GOAL_CANCEL_FAILED"),
        },
        AutonomyActionIntent::CreateSchedule {
            goal,
            cron_expr,
            timezone_id,
            catchup_policy,
        } => {
            let req = CreateScheduleRequestDto {
                goal,
                cron_expr: Some(cron_expr),
                run_at: None,
                timezone_id,
                catchup_policy,
                max_catchup: 3,
                profile_code: "default".to_string(),
            };
            match client.create_schedule(&req, None) {
                Ok(schedule) => AutonomyBridgeOutcome::ScheduleUpserted {
                    status_message: format!("Created schedule '{}'.", schedule.schedule_id),
                    schedule,
                },
                Err(err) => map_autonomy_transport_error(err, "SCHEDULE_CREATE_FAILED"),
            }
        }
        AutonomyActionIntent::EditSchedule {
            schedule_id,
            expected_record_version,
            goal,
            cron_expr,
            timezone_id,
        } => {
            let req = UpdateScheduleRequestDto {
                expected_record_version: Some(expected_record_version),
                goal,
                cron_expr,
                run_at: None,
                timezone_id,
                catchup_policy: None,
                max_catchup: None,
            };
            match client.patch_schedule(&schedule_id, expected_record_version, &req) {
                Ok(schedule) => AutonomyBridgeOutcome::ScheduleUpserted {
                    status_message: format!(
                        "Updated schedule '{}' (ver {}).",
                        schedule.schedule_id, schedule.record_version
                    ),
                    schedule,
                },
                Err(err) => map_autonomy_transport_error(err, "SCHEDULE_EDIT_FAILED"),
            }
        }
        AutonomyActionIntent::PauseSchedule {
            schedule_id,
            expected_record_version,
        } => match client.pause_schedule(&schedule_id, expected_record_version) {
            Ok(schedule) => AutonomyBridgeOutcome::ScheduleUpserted {
                status_message: format!("Paused schedule '{}'.", schedule.schedule_id),
                schedule,
            },
            Err(err) => map_autonomy_transport_error(err, "SCHEDULE_PAUSE_FAILED"),
        },
        AutonomyActionIntent::ResumeSchedule {
            schedule_id,
            expected_record_version,
        } => match client.resume_schedule(&schedule_id, expected_record_version) {
            Ok(schedule) => AutonomyBridgeOutcome::ScheduleUpserted {
                status_message: format!("Resumed schedule '{}'.", schedule.schedule_id),
                schedule,
            },
            Err(err) => map_autonomy_transport_error(err, "SCHEDULE_RESUME_FAILED"),
        },
        AutonomyActionIntent::DisableSchedule {
            schedule_id,
            expected_record_version,
        } => match client.disable_schedule(&schedule_id, expected_record_version) {
            Ok(schedule) => AutonomyBridgeOutcome::ScheduleUpserted {
                status_message: format!("Disabled schedule '{}'.", schedule.schedule_id),
                schedule,
            },
            Err(err) => map_autonomy_transport_error(err, "SCHEDULE_DISABLE_FAILED"),
        },
        AutonomyActionIntent::CreateCampaign {
            goal_text,
            endless_run_enabled,
            max_cycles,
            max_cost_micro_usd,
        } => {
            if !endless_run_enabled {
                return AutonomyBridgeOutcome::Failed {
                    code: "ENDLESS_RUN_OPT_IN_REQUIRED".to_string(),
                    message: "Endless Run is OFF by default; explicit opt-in is required."
                        .to_string(),
                };
            }
            let req = CreateCampaignRequestDto {
                goal_text,
                max_cycles,
                deadline_hours: 24,
                max_cost_micro_usd,
                profile: "default".to_string(),
            };
            match client.create_campaign(&req) {
                Ok(campaign) => AutonomyBridgeOutcome::CampaignUpdated {
                    status_message: format!(
                        "Started campaign '{}' (state {}).",
                        campaign.campaign_id, campaign.state
                    ),
                    campaign,
                },
                Err(err) => map_autonomy_transport_error(err, "CAMPAIGN_CREATE_FAILED"),
            }
        }
        AutonomyActionIntent::PauseCampaign {
            campaign_id,
            expected_control_version,
        } => match client.pause_campaign(&campaign_id, expected_control_version) {
            Ok(campaign) => AutonomyBridgeOutcome::CampaignUpdated {
                status_message: format!("Paused campaign '{}'.", campaign.campaign_id),
                campaign,
            },
            Err(err) => map_autonomy_transport_error(err, "CAMPAIGN_PAUSE_FAILED"),
        },
        AutonomyActionIntent::ResumeCampaign {
            campaign_id,
            expected_control_version,
        } => match client.resume_campaign(&campaign_id, expected_control_version) {
            Ok(campaign) => AutonomyBridgeOutcome::CampaignUpdated {
                status_message: format!("Resumed campaign '{}'.", campaign.campaign_id),
                campaign,
            },
            Err(err) => map_autonomy_transport_error(err, "CAMPAIGN_RESUME_FAILED"),
        },
        AutonomyActionIntent::CancelCampaign {
            campaign_id,
            expected_control_version,
        } => match client.cancel_campaign(&campaign_id, expected_control_version) {
            Ok(campaign) => AutonomyBridgeOutcome::CampaignUpdated {
                status_message: format!("Cancelled campaign '{}'.", campaign.campaign_id),
                campaign,
            },
            Err(err) => map_autonomy_transport_error(err, "CAMPAIGN_CANCEL_FAILED"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliConfig;
    use client_runtime::build_runtime_client;
    #[cfg(feature = "allow-loopback-http")]
    use serde_json::json;
    #[cfg(feature = "allow-loopback-http")]
    use std::io::{BufRead, BufReader, Write};
    #[cfg(feature = "allow-loopback-http")]
    use std::net::TcpListener;
    #[cfg(feature = "allow-loopback-http")]
    use std::time::{Duration, Instant};

    #[cfg(feature = "allow-loopback-http")]
    fn spawn_mock_product_server<F>(handler: F) -> (String, impl FnOnce())
    where
        F: Fn(&str, &str) -> (u16, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("GET");
                        let path = parts.next().unwrap_or("");
                        let mut content_len = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            if line.to_ascii_lowercase().starts_with("content-length:")
                                && let Some(v) = line.split(':').nth(1)
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                            if line.trim_end_matches(['\r', '\n']).is_empty() {
                                break;
                            }
                        }
                        if content_len > 0 {
                            let mut buf = vec![0u8; content_len];
                            let _ = std::io::Read::read_exact(&mut reader, &mut buf);
                        }

                        let (status, body) = handler(method, path);
                        let reason = if status == 200 { "OK" } else { "Error" };
                        let head = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&body);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let origin = format!("http://127.0.0.1:{port}");
        let shutdown = move || {
            stop.store(true, Ordering::SeqCst);
            let _ = handle.join();
        };
        (origin, shutdown)
    }

    #[test]
    #[cfg(not(feature = "allow-loopback-http"))]
    fn default_build_rejects_plaintext_loopback_http() {
        let err = build_runtime_client("http://127.0.0.1:8080", None, None, None).unwrap_err();
        assert!(err.to_string().contains("https://"));
    }

    #[test]
    #[cfg(feature = "allow-loopback-http")]
    fn non_blocking_worker_executes_product_requests_and_discards_stale_epoch() {
        let (origin, shutdown) = spawn_mock_product_server(|method, path| {
            match (method, path) {
            ("GET", client_transport::routes::ROUTE_AUTH_SESSION) => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "authenticated": true,
                    "authMode": "bearer",
                    "userId": "u-bridge"
                }))
                .unwrap(),
            ),
            ("GET", client_transport::routes::ROUTE_UI_CHATS) | ("GET", client_transport::routes::ROUTE_UI_SPACES) => (
                200,
                serde_json::to_vec(&json!({ "schemaVersion": "1.0", "items": [] })).unwrap(),
            ),
            ("GET", p) if p == client_transport::routes::route_ui_activity("all", 50) => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "filter": "all",
                    "badgeCounts": { "pendingApprovals": 0, "runningRuns": 0, "activeWatches": 0 },
                    "items": []
                }))
                .unwrap(),
            ),
            ("GET", client_transport::routes::ROUTE_UI_STUDIO_STATE) => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "activeThemeRelease": null,
                    "activeWidgetReleases": [],
                    "lkgThemeRelease": null,
                    "revocationEpoch": 1,
                    "quarantineEvents": [],
                    "policy": { "wasmEnabled": false }
                }))
                .unwrap(),
            ),
            ("POST", client_transport::routes::ROUTE_UI_SPACES) => (
                200,
                serde_json::to_vec(&json!({
                    "space": { "id": "sp-1", "name": "Engineering" },
                    "defaultChannel": { "id": "ch-1", "spaceId": "sp-1", "name": "general", "isDefault": true }
                }))
                .unwrap(),
            ),
            ("POST", p) if p == client_transport::routes::route_ui_channel_messages("ch-1", None) => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "message": {
                        "id": "m-1",
                        "spaceId": "sp-1",
                        "channelId": "ch-1",
                        "role": "user",
                        "content": "hello product"
                    }
                }))
                .unwrap(),
            ),
            _ => (404, b"{}".to_vec()),
        }
        });

        let ctx = egui::Context::default();
        let bridge = ProductBridge::spawn(ctx);
        let send_t0 = Instant::now();
        bridge.send(BridgeCommand::ConnectAndSync {
            session_epoch: 1,
            server_url: origin,
            bearer_token: Some("tok-1".to_string()),
            cookie: None,
            csrf_token: None,
        });
        assert!(
            send_t0.elapsed() < Duration::from_millis(20),
            "sending command to worker must never block UI thread"
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got_sync = false;
        while Instant::now() < deadline {
            for ev in bridge.try_recv_events() {
                if let BridgeEvent::LiveSyncCompleted { session_epoch, .. } = ev {
                    assert_eq!(session_epoch, 1);
                    got_sync = true;
                }
            }
            if got_sync {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_sync);

        // Send CreateSpace with stale epoch=1 while current_epoch=2 -> must be flagged stale.
        bridge.send(BridgeCommand::CreateSpace {
            session_epoch: 1,
            name: "Engineering".to_string(),
            description: None,
        });
        let deadline2 = Instant::now() + Duration::from_secs(3);
        let mut saw_space_created = false;
        while Instant::now() < deadline2 {
            for ev in bridge.try_recv_events() {
                if let BridgeEvent::SpaceCreated { session_epoch, .. } = ev {
                    assert!(is_stale_epoch(2, session_epoch));
                    saw_space_created = true;
                }
            }
            if saw_space_created {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_space_created);
        shutdown();
    }

    #[test]
    fn cli_server_mode_never_mixes_sample_data() {
        let live_cli = CliConfig::parse_from([
            "--server".to_string(),
            "http://127.0.0.1:8080".to_string(),
            "--offline-sample".to_string(),
            "--fixture".to_string(),
            "10k".to_string(),
        ]);
        assert!(!live_cli.should_load_sample_data());
        assert!(live_cli.is_product_mode());

        let product_no_args = CliConfig::parse_from(std::iter::empty::<String>());
        assert!(!product_no_args.should_load_sample_data());

        let sample_cli = CliConfig::parse_from(["--offline-sample".to_string()]);
        assert!(sample_cli.should_load_sample_data());
        assert!(!sample_cli.is_product_mode());

        let bench_cli = CliConfig::parse_from(["--bench".to_string()]);
        assert!(bench_cli.should_load_sample_data());
    }

    #[test]
    fn r8_b04_b07_product_bridge_identity_envelope_and_no_query_token() {
        // Query token in server URL must be rejected.
        let err = build_runtime_client("https://example.invalid/?token=secret", None, None, None)
            .unwrap_err();
        assert!(!err.to_string().is_empty());

        let ctx = egui::Context::default();
        let bridge = ProductBridge::spawn(ctx);
        let id1 = bridge.identity_envelope();
        assert!(bridge.verify_event_identity(&id1).is_ok());

        // Logout rotates transport_instance_id and session_generation so stale replies are rejected.
        bridge.send(BridgeCommand::Logout { session_epoch: 1 });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut saw_logout = false;
        while std::time::Instant::now() < deadline {
            for ev in bridge.try_recv_events() {
                if matches!(ev, BridgeEvent::LoggedOut { session_epoch: 1 }) {
                    saw_logout = true;
                }
            }
            if saw_logout {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(saw_logout);
        assert!(bridge.verify_event_identity(&id1).is_err());
    }

    #[cfg(feature = "allow-loopback-http")]
    #[test]
    fn f2_06_product_bridge_sse_idle_eof_reconnect_last_event_id_410_and_logout() {
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let sse_hits = Arc::new(AtomicUsize::new(0));
        let sse_hits_srv = Arc::clone(&sse_hits);
        let saw_last_event_id = Arc::new(AtomicBool::new(false));
        let saw_last_event_id_srv = Arc::clone(&saw_last_event_id);

        let srv_handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let _method = parts.next().unwrap_or("GET");
                        let path = parts.next().unwrap_or("").to_string();
                        let mut last_ev_hdr: Option<String> = None;
                        let mut content_len = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let lower = line.to_ascii_lowercase();
                            if lower.starts_with("last-event-id:") {
                                last_ev_hdr = line.split(':').nth(1).map(|v| v.trim().to_string());
                            } else if lower.starts_with("content-length:") {
                                content_len = line
                                    .split(':')
                                    .nth(1)
                                    .and_then(|v| v.trim().parse().ok())
                                    .unwrap_or(0);
                            }
                            if line.trim_end_matches(['\r', '\n']).is_empty() {
                                break;
                            }
                        }
                        if content_len > 0 {
                            let mut buf = vec![0u8; content_len];
                            let _ = std::io::Read::read_exact(&mut reader, &mut buf);
                        }

                        let (status, ct, body) = if path == "/v1/auth/session" {
                            (
                                200,
                                "application/json",
                                r#"{"authenticated":true,"authMode":"bearer","principalLabel":"f2","accountId":"a1","workspaceId":"w1","revocationEpoch":1}"#.as_bytes().to_vec(),
                            )
                        } else if path == "/v1/ui/spaces"
                            || path == "/v1/ui/chats"
                            || path.starts_with("/v1/ui/activity")
                        {
                            (
                                200,
                                "application/json",
                                r#"{"items":[]}"#.as_bytes().to_vec(),
                            )
                        } else if path == "/v1/ui/studio/state" {
                            (
                                200,
                                "application/json",
                                r#"{"revocationEpoch":1,"policy":{"wasmEnabled":false},"releases":[]}"#.as_bytes().to_vec(),
                            )
                        } else if path.starts_with("/v1/ui/channels/ch-sse/stream") {
                            let n = sse_hits_srv.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                // First poll: idle EOF (no active run yet) -> must auto-reconnect!
                                (200, "text/event-stream", Vec::new())
                            } else if n == 1 {
                                // Second poll: emit delta with id + final inheriting id.
                                let sse_body = concat!(
                                    "id: cur-42\n",
                                    "event: message.delta\n",
                                    "data: {\"runId\":\"r1\",\"chunkId\":\"c1\",\"cursor\":\"cur-42\",\"seq\":1,\"delta\":\"Hi\"}\n\n",
                                    "event: message.final\n",
                                    "data: {\"message\":{\"id\":\"m-final\",\"spaceId\":\"sp1\",\"channelId\":\"ch-sse\",\"role\":\"assistant\",\"content\":\"Hi there\",\"createdAt\":\"2026-12-09T00:00:00Z\"}}\n\n"
                                );
                                (200, "text/event-stream", sse_body.as_bytes().to_vec())
                            } else {
                                // Third poll: verify Last-Event-ID / afterCursor propagated, then return 410 Gone.
                                if last_ev_hdr.as_deref() == Some("cur-42")
                                    || path.contains("afterCursor=cur-42")
                                {
                                    saw_last_event_id_srv.store(true, Ordering::SeqCst);
                                }
                                (
                                    410,
                                    "application/json",
                                    r#"{"error":"cursor_expired"}"#.as_bytes().to_vec(),
                                )
                            }
                        } else {
                            (404, "application/json", b"{}".to_vec())
                        };

                        let reason = match status {
                            200 => "OK",
                            410 => "Gone",
                            _ => "Error",
                        };
                        let head = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&body);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let base_url = format!("http://127.0.0.1:{port}");
        let ctx = egui::Context::default();
        let bridge = ProductBridge::spawn(ctx);
        bridge.send(BridgeCommand::ConnectAndSync {
            session_epoch: 1,
            server_url: base_url,
            bearer_token: Some("tok-sse".to_owned()),
            cookie: None,
            csrf_token: None,
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut synced = false;
        while Instant::now() < deadline && !synced {
            for ev in bridge.try_recv_events() {
                if matches!(
                    ev,
                    BridgeEvent::LiveSyncCompleted {
                        session_epoch: 1,
                        ..
                    }
                ) {
                    synced = true;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(synced, "ConnectAndSync did not complete");

        bridge.send(BridgeCommand::OpenChannelSse {
            session_epoch: 1,
            channel_id: "ch-sse".to_owned(),
            thread_id: None,
            last_event_id: None,
            revocation_epoch: 1,
        });

        let mut sse_count = 0usize;
        let mut saw_410 = false;
        let sse_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < sse_deadline && (!saw_410 || sse_count < 2) {
            for ev in bridge.try_recv_events() {
                match ev {
                    BridgeEvent::SseEvent {
                        session_epoch: 1, ..
                    } => sse_count += 1,
                    BridgeEvent::SseStatus {
                        session_epoch: 1,
                        status_code: 410,
                    } => saw_410 = true,
                    _ => {}
                }
            }
            thread::sleep(Duration::from_millis(10));
        }

        assert!(
            sse_count >= 2,
            "expected >= 2 SSE events after idle EOF reconnect, got {sse_count}"
        );
        assert!(
            saw_last_event_id.load(Ordering::SeqCst),
            "expected Last-Event-ID=cur-42 on reconnect"
        );
        assert!(
            saw_410,
            "expected BridgeEvent::SseStatus(410) on cursor expiration"
        );

        // Logout must cleanly cancel SSE and rotate identity.
        bridge.send(BridgeCommand::Logout { session_epoch: 1 });
        let logout_deadline = Instant::now() + Duration::from_secs(3);
        let mut logged_out = false;
        while Instant::now() < logout_deadline && !logged_out {
            for ev in bridge.try_recv_events() {
                if matches!(ev, BridgeEvent::LoggedOut { session_epoch: 1 }) {
                    logged_out = true;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(logged_out);

        stop.store(true, Ordering::SeqCst);
        let _ = srv_handle.join();
    }

    #[cfg(feature = "allow-loopback-http")]
    #[test]
    fn spec_gap_0083_restart_restore_remote_revoke_and_server_switch_purge() {
        use client_transport::{MemorySecretStore, SecretStore};

        let store = Arc::new(MemorySecretStore::desktop_fail_closed());
        let revoked = Arc::new(AtomicBool::new(false));
        let revoked_srv = Arc::clone(&revoked);

        let (origin, shutdown) = spawn_mock_product_server(move |method, path| {
            let is_revoked = revoked_srv.load(Ordering::SeqCst);
            match (method, path) {
                ("POST", "/v1/auth/session") => (
                    200,
                    serde_json::to_vec(&json!({
                        "authenticated": true,
                        "authMode": "bearer",
                        "principalLabel": "desktop-user",
                        "accountId": "acct-1",
                        "workspaceId": "ws-1",
                        "revocationEpoch": 1
                    }))
                    .unwrap(),
                ),
                ("GET", "/v1/auth/session") if is_revoked => (
                    401,
                    serde_json::to_vec(&json!({"error": "session_revoked"})).unwrap(),
                ),
                ("GET", "/v1/auth/session") => (
                    200,
                    serde_json::to_vec(&json!({
                        "authenticated": true,
                        "authMode": "bearer",
                        "principalLabel": "desktop-user",
                        "accountId": "acct-1",
                        "workspaceId": "ws-1",
                        "revocationEpoch": 1
                    }))
                    .unwrap(),
                ),
                ("GET", "/v1/ui/spaces")
                | ("GET", "/v1/ui/chats")
                | ("GET", "/v1/ui/activity?filter=all&limit=50") => {
                    (200, serde_json::to_vec(&json!({"items": []})).unwrap())
                }
                ("GET", "/v1/ui/studio/state") => (
                    200,
                    serde_json::to_vec(&json!({
                        "revocationEpoch": 1,
                        "policy": {"wasmEnabled": false},
                        "releases": []
                    }))
                    .unwrap(),
                ),
                ("DELETE", "/v1/auth/session") => (200, b"{}".to_vec()),
                _ => (404, b"{}".to_vec()),
            }
        });

        // 1. First session: login persists credentials into shared OS SecretStore.
        {
            let bridge1 = ProductBridge::spawn_with_secret_store(
                egui::Context::default(),
                Some(Arc::clone(&store) as Arc<dyn SecretStore>),
            );
            bridge1.send(BridgeCommand::Login {
                session_epoch: 1,
                server_url: origin.clone(),
                token: "persisted-desktop-token".to_string(),
                ttl_seconds: Some(3600),
            });
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut synced = false;
            while Instant::now() < deadline && !synced {
                for ev in bridge1.try_recv_events() {
                    if matches!(
                        ev,
                        BridgeEvent::LiveSyncCompleted {
                            session_epoch: 1,
                            ..
                        }
                    ) {
                        synced = true;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(synced, "initial login did not complete");
            assert!(
                !store.is_empty(),
                "OS secret store must hold persisted credentials after login"
            );
        }

        // 2. Simulated restart: new ProductBridge restores credentials from OS SecretStore.
        let bridge2 = ProductBridge::spawn_with_secret_store(
            egui::Context::default(),
            Some(Arc::clone(&store) as Arc<dyn SecretStore>),
        );
        bridge2.send(BridgeCommand::RestoreSession {
            session_epoch: 2,
            server_url: origin.clone(),
            profile_id: None,
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut restored = false;
        while Instant::now() < deadline && !restored {
            for ev in bridge2.try_recv_events() {
                if matches!(
                    ev,
                    BridgeEvent::LiveSyncCompleted {
                        session_epoch: 2,
                        ..
                    }
                ) {
                    restored = true;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            restored,
            "restart RestoreSession must succeed from OS SecretStore"
        );

        // 3. Server/workspace switch purges previous credentials and rotates identity + epoch.
        let id_before_switch = bridge2.identity_envelope();
        bridge2.send(BridgeCommand::SwitchServerOrWorkspace {
            session_epoch: 3,
            server_url: origin.clone(),
            profile_id: None,
            purge_previous_credentials: true,
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut switched = false;
        while Instant::now() < deadline && !switched {
            for ev in bridge2.try_recv_events() {
                if matches!(ev, BridgeEvent::LoggedOut { session_epoch: 3 }) {
                    switched = true;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(switched, "SwitchServerOrWorkspace must complete");
        assert!(
            store.is_empty(),
            "previous credentials must be purged on server switch"
        );
        assert!(
            bridge2.verify_event_identity(&id_before_switch).is_err(),
            "stale identity envelope must be rejected after server switch"
        );
        assert!(bridge2.min_session_epoch() >= 3);

        // 4. Remote revoke: persist a token, flip server to 401, RestoreSession purges it.
        store
            .set(
                client_transport::SECRET_KEY_BEARER_TOKEN,
                &client_transport::SecretString::new("revoked-token").unwrap(),
            )
            .unwrap();
        revoked.store(true, Ordering::SeqCst);
        bridge2.send(BridgeCommand::RestoreSession {
            session_epoch: 4,
            server_url: origin,
            profile_id: None,
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got_unauth = false;
        while Instant::now() < deadline && !got_unauth {
            for ev in bridge2.try_recv_events() {
                if matches!(
                    ev,
                    BridgeEvent::Unauthenticated {
                        session_epoch: 4,
                        ..
                    }
                ) {
                    got_unauth = true;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_unauth, "remote revoke must emit Unauthenticated");
        assert!(
            store.is_empty(),
            "remote revoke must purge stale credentials from OS SecretStore"
        );
        assert!(bridge2.min_session_epoch() >= 5);

        shutdown();
    }

    #[cfg(feature = "allow-loopback-http")]
    #[test]
    fn spec_gap_0084_product_bridge_browser_observe_and_takeover_lifecycle() {
        let sess_id = "0193a5b0-1111-7000-8000-000000000011";
        let sub_id = "0193a5b0-2222-7000-8000-000000000022";

        let (origin, shutdown) = spawn_mock_product_server(move |method, path| {
            match (method, path) {
            ("GET", "/v1/auth/session") => (
                200,
                serde_json::to_vec(&json!({
                    "authenticated": true,
                    "authMode": "bearer",
                    "principalLabel": "obs-user",
                    "accountId": "acct-1",
                    "workspaceId": "ws-1",
                    "revocationEpoch": 1
                }))
                .unwrap(),
            ),
            ("GET", "/v1/ui/spaces")
            | ("GET", "/v1/ui/chats")
            | ("GET", "/v1/ui/activity?filter=all&limit=50") => (
                200,
                serde_json::to_vec(&json!({"items": []})).unwrap(),
            ),
            ("GET", "/v1/ui/studio/state") => (
                200,
                serde_json::to_vec(&json!({
                    "revocationEpoch": 1,
                    "policy": {"wasmEnabled": false},
                    "releases": []
                }))
                .unwrap(),
            ),
            ("GET", p) if p.ends_with("/live-observation") => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "sessionId": sess_id,
                    "taskId": "task-obs",
                    "observationAvailable": true,
                    "state": "ACTIVE",
                    "mode": "AGENT",
                    "sessionGeneration": 1,
                    "activeTabId": "tab-1",
                    "tabs": [{"tabId": "tab-1", "active": true, "pageGeneration": 1}],
                    "supportedTransports": ["aiagent-observe-v1"],
                    "observeOnly": true
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/observations") => (
                201,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "subscriptionId": sub_id,
                    "sessionId": sess_id,
                    "tabId": "tab-1",
                    "sessionGeneration": 1,
                    "pageGeneration": 1,
                    "transport": "ws_frames",
                    "subprotocol": "aiagent-observe-v1",
                    "wsPath": format!("/v1/browser/sessions/{sess_id}/observations/{sub_id}/frames"),
                    "ticket": "obs-ticket-abc123",
                    "expiresAt": "2026-12-15T06:00:00Z",
                    "observeOnly": true
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/tab") => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "subscriptionId": sub_id,
                    "sessionId": sess_id,
                    "tabId": "tab-2",
                    "pageGeneration": 2,
                    "observeOnly": true
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/close") => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "subscriptionId": sub_id,
                    "sessionId": sess_id,
                    "state": "ENDED",
                    "observeOnly": true
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/takeover/ticket") => (
                201,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "sessionId": sess_id,
                    "ticketId": "tk-9",
                    "ticket": "takeover-ticket-xyz999",
                    "expiresAt": "2026-12-15T06:05:00Z"
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/takeover/redeem") => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "leaseId": "lease-9",
                    "sessionId": sess_id,
                    "mode": "HUMAN",
                    "generation": 2
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/takeover/input") => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "accepted": true,
                    "status": "APPLIED",
                    "sequence": 1,
                    "deduplicated": false,
                    "inputCount": 1
                }))
                .unwrap(),
            ),
            ("POST", p) if p.ends_with("/takeover/handback") => (
                200,
                serde_json::to_vec(&json!({
                    "schemaVersion": "1.0",
                    "leaseId": "lease-9",
                    "mode": "AGENT",
                    "generation": 3,
                    "state": "ACTIVE"
                }))
                .unwrap(),
            ),
            _ => (404, b"{}".to_vec()),
        }
        });

        let bridge = ProductBridge::spawn(egui::Context::default());
        bridge.send(BridgeCommand::ConnectAndSync {
            session_epoch: 1,
            server_url: origin,
            bearer_token: Some("tok-obs".to_string()),
            cookie: None,
            csrf_token: None,
        });
        let wait_for = |pred: &dyn Fn(&BridgeEvent) -> bool| -> bool {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                for ev in bridge.try_recv_events() {
                    if pred(&ev) {
                        return true;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            false
        };
        let wait_for_obs = |pred: &dyn Fn(&ObserveBridgeEvent) -> bool| -> bool {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                for ev in bridge.try_recv_observe_events() {
                    if pred(&ev) {
                        return true;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            false
        };
        assert!(wait_for(&|ev| matches!(
            ev,
            BridgeEvent::LiveSyncCompleted {
                session_epoch: 1,
                ..
            }
        )));

        bridge.send(BridgeCommand::ObserveCheckStatus {
            session_epoch: 1,
            session_id: sess_id.to_string(),
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::StatusLoaded { status, .. } if status.observation_available
        )));

        bridge.send(BridgeCommand::ObserveStart {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            task_id: "task-obs".to_string(),
            tab_id: Some("tab-1".to_string()),
            fps: Some(2.0),
            format: Some("jpeg".to_string()),
            idempotency_key: Some("idem-start-1".to_string()),
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::SubscriptionStarted { subscription_id, .. } if subscription_id == sub_id
        )));

        bridge.send(BridgeCommand::ObserveSwitchTab {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            subscription_id: sub_id.to_string(),
            tab_id: "tab-2".to_string(),
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::TabSwitched { response, .. } if response.tab_id == "tab-2"
        )));

        bridge.send(BridgeCommand::ObserveClose {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            subscription_id: sub_id.to_string(),
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::SubscriptionClosed { response, .. } if response.state == "ENDED"
        )));

        bridge.send(BridgeCommand::ObserveTakeoverStart {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            reason: "NEEDS_LOGIN".to_string(),
            ticket_ttl_seconds: Some(60),
            lease_ttl_seconds: Some(300),
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::TakeoverActive { response, .. } if response.lease_id == "lease-9"
        )));

        let input_req = client_transport::observe_ws::TakeoverInputRequestDto {
            lease_id: "lease-9".to_string(),
            kind: "click".to_string(),
            x: Some(40.0),
            y: Some(80.0),
            selector: None,
            text: None,
            key: None,
            delta_x: None,
            delta_y: None,
            url: None,
            sensitive: false,
            sequence: Some(1),
            idempotency_key: Some("idem-click-1".to_string()),
        };
        bridge.send(BridgeCommand::ObserveTakeoverInput {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            request: input_req.clone(),
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::TakeoverInputApplied { response, .. } if response.status == "APPLIED"
        )));

        // Re-sending the exact same idempotency_key must be rejected locally (no duplicate input).
        bridge.send(BridgeCommand::ObserveTakeoverInput {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            request: input_req,
        });
        assert!(wait_for(&|ev| matches!(
            ev,
            BridgeEvent::Error { context, message, .. } if context == "observe_takeover_input" && message.contains("duplicate")
        )));

        bridge.send(BridgeCommand::ObserveTakeoverHandback {
            session_epoch: 1,
            session_id: sess_id.to_string(),
            storage_state_attached: true,
        });
        assert!(wait_for_obs(&|ev| matches!(
            ev,
            ObserveBridgeEvent::TakeoverHandedBack { response, .. } if response.generation == 3
        )));

        shutdown();
    }
}
