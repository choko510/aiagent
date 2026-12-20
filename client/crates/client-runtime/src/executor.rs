use crate::artifact::{
    ArtifactPolicy, ArtifactPreviewDisposition, fetch_artifact_download, fetch_artifact_preview,
};
use crate::mapping::{
    chat_sse_to_incoming_event, dto_to_core_activity, dto_to_core_device_capabilities,
    dto_to_core_device_consent, dto_to_core_device_detail, dto_to_core_device_summary,
    dto_to_core_message, dto_to_core_page_info, dto_to_core_pairing_session,
    dto_to_core_studio_release, make_login_action,
};
#[cfg(feature = "allow-loopback-http")]
use crate::observe::stream_loopback_observe_ws;
#[cfg(not(target_arch = "wasm32"))]
#[cfg(not(feature = "allow-loopback-http"))]
use crate::observe::stream_observe_ws_production;
use crate::observe::{
    ObserveConnectRequest, ObservePolicy, ObserveStreamControl, prepare_observe_handshake,
};
use crate::scope::{
    RuntimeCredentials, RuntimeScope, RuntimeScopeEnvelope, build_runtime_client,
    build_runtime_client_with_options, is_stale_epoch,
};
use crate::studio::{StudioRuntimeCommand, StudioRuntimeOutcome, execute_studio_runtime_command};
use crate::sync::{
    LiveSyncPayload, ModelCatalogDto, SyncFailure, fetch_model_catalog, perform_full_sync,
};
use client_core::{
    Action, ApprovalSettleResult, Effect, ObserveFreshness, RemoteDeviceActionRequest,
    RemoteDeviceControlAction, SseIncomingEvent,
};
use client_transport::{
    ActivityResponseDto, ApprovalDecisionRequest, AttachmentUploadCompleteResponse, AuthSessionDto,
    ChannelDto, ChatSseEvent, CreateChannelRequest, CreateNoteRequest, CreatePersonalChatRequest,
    CreateSpaceRequest, CreateThreadRequest, CreateWatchRequest, DeviceConsentUpdateRequestDto,
    DevicePairApproveRequestDto, DevicePairStartRequestDto, DownloadedArtifact, DurableSseState,
    LoginRequestDto, MessagePageDto, MessagePageQuery, NoteDto, PersonalChatDto, ProductClient,
    RemoteDeviceTaskSubmitRequestDto, SECRET_KEY_BEARER_TOKEN, SECRET_KEY_CSRF_TOKEN,
    SECRET_KEY_SESSION_COOKIE, SecretStore, SendMessageRequest, SendMessageResponse,
    ServerConnectionState, ServerProfile, SpaceDto, SseDisconnectReason, SseReconnectPolicy,
    TaskControlRequest, ThreadDto, TlsTrustPolicy, TransportError, UpdateChannelRequest,
    UpdateNoteRequest, UpdatePersonalChatRequest, UpdateSpaceRequest, WatchDto, redact_secret_text,
    scoped_secret_key,
};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, Sender},
};
use std::thread::{self, JoinHandle};

/// OS-independent runtime command dispatched to [`RuntimeExecutor`] or [`RuntimeWorker`].
///
/// Manual `Debug` implementation strictly redacts all credentials, tokens, cookies,
/// CSRF tokens, observe tickets, and raw binary upload bytes.
#[derive(Clone)]
pub enum RuntimeCommand {
    UpdateActiveEnvelope {
        envelope: RuntimeScopeEnvelope,
    },
    ConnectAndSync {
        envelope: RuntimeScopeEnvelope,
        server_url: String,
        credentials: RuntimeCredentials,
    },
    Login {
        envelope: RuntimeScopeEnvelope,
        server_url: String,
        token: String,
        ttl_seconds: Option<u64>,
    },
    ValidateSession {
        envelope: RuntimeScopeEnvelope,
    },
    Logout {
        envelope: RuntimeScopeEnvelope,
    },
    FetchModels {
        envelope: RuntimeScopeEnvelope,
    },
    ListSpaces {
        envelope: RuntimeScopeEnvelope,
    },
    CreateSpace {
        envelope: RuntimeScopeEnvelope,
        name: String,
        description: Option<String>,
    },
    UpdateSpace {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteSpace {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
    },
    ListSpaceChannels {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
    },
    CreateSpaceChannel {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
        name: String,
        description: Option<String>,
    },
    UpdateChannel {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
        channel_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteChannel {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
        channel_id: String,
    },
    ListPersonalChats {
        envelope: RuntimeScopeEnvelope,
    },
    CreatePersonalChat {
        envelope: RuntimeScopeEnvelope,
        title: String,
    },
    UpdatePersonalChat {
        envelope: RuntimeScopeEnvelope,
        chat_id: String,
        title: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeletePersonalChat {
        envelope: RuntimeScopeEnvelope,
        chat_id: String,
    },
    FetchChannelMessagesPage {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        thread_id: Option<String>,
        before: Option<String>,
        after: Option<String>,
        limit: Option<usize>,
        preserve_older: bool,
    },
    SendChannelMessage {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        thread_id: Option<String>,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    CreatePersonalChatAndPostMessage {
        envelope: RuntimeScopeEnvelope,
        chat_id: String,
        channel_id: String,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    OpenChannelSse {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        thread_id: Option<String>,
        last_event_id: Option<String>,
    },
    CloseChannelSse,
    UploadAttachment {
        envelope: RuntimeScopeEnvelope,
        local_id: String,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
        idempotency_key: String,
    },
    ListChannelThreads {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
    },
    CreateThread {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        title: String,
        root_message_id: Option<String>,
    },
    ListNotes {
        envelope: RuntimeScopeEnvelope,
        scope_kind: String,
        scope_id: String,
    },
    CreateNote {
        envelope: RuntimeScopeEnvelope,
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
    },
    UpdateNote {
        envelope: RuntimeScopeEnvelope,
        note_id: String,
        title: Option<String>,
        body: Option<String>,
    },
    DeleteNote {
        envelope: RuntimeScopeEnvelope,
        note_id: String,
    },
    RefreshActivity {
        envelope: RuntimeScopeEnvelope,
        filter: Option<String>,
    },
    ListWatches {
        envelope: RuntimeScopeEnvelope,
    },
    CreateWatch {
        envelope: RuntimeScopeEnvelope,
        request: CreateWatchRequest,
    },
    ControlWatch {
        envelope: RuntimeScopeEnvelope,
        watch_id: String,
        action: String,
        idempotency_key: String,
    },
    DeleteWatch {
        envelope: RuntimeScopeEnvelope,
        watch_id: String,
    },
    ControlTask {
        envelope: RuntimeScopeEnvelope,
        task_id: String,
        action: String,
        idempotency_key: String,
    },
    SubmitApprovalDecision {
        envelope: RuntimeScopeEnvelope,
        approval_id: String,
        decision: String,
        request_sha256: String,
        record_version: u64,
        goal_revision: u64,
        idempotency_key: String,
        logical_op_id: String,
    },
    FetchArtifactPreview {
        envelope: RuntimeScopeEnvelope,
        artifact_id: String,
    },
    DownloadArtifact {
        envelope: RuntimeScopeEnvelope,
        artifact_id: String,
    },
    ExecuteStudio {
        envelope: RuntimeScopeEnvelope,
        command: StudioRuntimeCommand,
    },
    OpenObserveStream {
        envelope: RuntimeScopeEnvelope,
        request: ObserveConnectRequest,
    },
    CloseObserveStream,
    SetObserveVisible {
        visible: bool,
    },
    RefreshRemoteDevices {
        envelope: RuntimeScopeEnvelope,
    },
    FetchRemoteDeviceDetail {
        envelope: RuntimeScopeEnvelope,
        device_id: String,
    },
    StartRemoteDevicePairing {
        envelope: RuntimeScopeEnvelope,
        display_name: String,
        origin: String,
        device_id: Option<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    ApproveRemoteDevicePairing {
        envelope: RuntimeScopeEnvelope,
        pairing_id: String,
        verification_code: String,
        idempotency_key: String,
        logical_op_id: String,
    },
    ControlRemoteDevice {
        envelope: RuntimeScopeEnvelope,
        device_id: String,
        control: RemoteDeviceControlAction,
        idempotency_key: String,
        logical_op_id: String,
    },
    UpdateRemoteDeviceConsent {
        envelope: RuntimeScopeEnvelope,
        device_id: String,
        capability_kind: String,
        granted: bool,
        target_scope_json: String,
        ttl_seconds: Option<u64>,
        idempotency_key: String,
        logical_op_id: String,
    },
    SubmitRemoteDeviceTask {
        envelope: RuntimeScopeEnvelope,
        request: RemoteDeviceActionRequest,
        idempotency_key: String,
    },
    SwitchServerProfile {
        envelope: RuntimeScopeEnvelope,
        profile_id: String,
        credentials: RuntimeCredentials,
    },
    ListServerProfiles {
        envelope: RuntimeScopeEnvelope,
    },
    SaveServerProfile {
        envelope: RuntimeScopeEnvelope,
        profile: ServerProfile,
    },
    DeleteServerProfile {
        envelope: RuntimeScopeEnvelope,
        profile_id: String,
    },
    NotifyNetworkChanged {
        envelope: RuntimeScopeEnvelope,
    },
    NotifyForegroundResume {
        envelope: RuntimeScopeEnvelope,
    },
    ExecuteEffect {
        effect: Effect,
    },
    Shutdown,
}

impl fmt::Debug for RuntimeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpdateActiveEnvelope { envelope } => f
                .debug_struct("UpdateActiveEnvelope")
                .field("envelope", envelope)
                .finish(),
            Self::ConnectAndSync {
                envelope,
                server_url,
                credentials,
            } => f
                .debug_struct("ConnectAndSync")
                .field("envelope", envelope)
                .field("server_url", server_url)
                .field("credentials", credentials)
                .finish(),
            Self::Login {
                envelope,
                server_url,
                ttl_seconds,
                ..
            } => f
                .debug_struct("Login")
                .field("envelope", envelope)
                .field("server_url", server_url)
                .field("token", &"[REDACTED]")
                .field("ttl_seconds", ttl_seconds)
                .finish(),
            Self::OpenObserveStream { envelope, request } => f
                .debug_struct("OpenObserveStream")
                .field("envelope", envelope)
                .field("request", request)
                .finish(),
            Self::UploadAttachment {
                envelope,
                local_id,
                file_name,
                media_type,
                bytes,
                ..
            } => f
                .debug_struct("UploadAttachment")
                .field("envelope", envelope)
                .field("local_id", local_id)
                .field("file_name", file_name)
                .field("media_type", media_type)
                .field("bytes_len", &bytes.len())
                .finish(),
            Self::ExecuteEffect { effect } => f
                .debug_struct("ExecuteEffect")
                .field("effect", effect)
                .finish(),
            Self::CloseChannelSse => f.write_str("CloseChannelSse"),
            Self::CloseObserveStream => f.write_str("CloseObserveStream"),
            Self::SetObserveVisible { visible } => f
                .debug_struct("SetObserveVisible")
                .field("visible", visible)
                .finish(),
            Self::SwitchServerProfile {
                envelope,
                profile_id,
                credentials,
            } => f
                .debug_struct("SwitchServerProfile")
                .field("envelope", envelope)
                .field("profile_id", profile_id)
                .field("credentials", credentials)
                .finish(),
            Self::ListServerProfiles { envelope } => f
                .debug_struct("ListServerProfiles")
                .field("envelope", envelope)
                .finish(),
            Self::SaveServerProfile { envelope, profile } => f
                .debug_struct("SaveServerProfile")
                .field("envelope", envelope)
                .field("profile_id", &profile.profile_id)
                .finish(),
            Self::DeleteServerProfile {
                envelope,
                profile_id,
            } => f
                .debug_struct("DeleteServerProfile")
                .field("envelope", envelope)
                .field("profile_id", profile_id)
                .finish(),
            Self::NotifyNetworkChanged { envelope } => f
                .debug_struct("NotifyNetworkChanged")
                .field("envelope", envelope)
                .finish(),
            Self::NotifyForegroundResume { envelope } => f
                .debug_struct("NotifyForegroundResume")
                .field("envelope", envelope)
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
            _ => f.write_str("RuntimeCommand(<redacted>)"),
        }
    }
}

/// Typed event emitted by [`RuntimeExecutor`] / [`RuntimeWorker`].
///
/// Every event carries a [`RuntimeScopeEnvelope`] so callers can enforce
/// epoch, revocation, principal, and tenant/workspace fencing.
#[derive(Debug, Clone)]
pub enum RuntimeEvent {
    CoreAction {
        envelope: RuntimeScopeEnvelope,
        action: Box<Action>,
    },
    HostBridgeRequired {
        envelope: RuntimeScopeEnvelope,
        effect: Effect,
    },
    LiveSyncCompleted {
        envelope: RuntimeScopeEnvelope,
        payload: Box<LiveSyncPayload>,
    },
    SessionValidated {
        envelope: RuntimeScopeEnvelope,
        session: AuthSessionDto,
    },
    LoggedOut {
        envelope: RuntimeScopeEnvelope,
    },
    Unauthenticated {
        envelope: RuntimeScopeEnvelope,
        reason: String,
    },
    ModelsLoaded {
        envelope: RuntimeScopeEnvelope,
        catalog: ModelCatalogDto,
    },
    SpacesLoaded {
        envelope: RuntimeScopeEnvelope,
        spaces: Vec<SpaceDto>,
    },
    SpaceCreated {
        envelope: RuntimeScopeEnvelope,
        space: SpaceDto,
        default_channel: Option<ChannelDto>,
    },
    ChannelsLoaded {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
        channels: Vec<ChannelDto>,
    },
    ChannelCreated {
        envelope: RuntimeScopeEnvelope,
        space_id: String,
        channel: ChannelDto,
    },
    PersonalChatsLoaded {
        envelope: RuntimeScopeEnvelope,
        chats: Vec<PersonalChatDto>,
    },
    PersonalChatCreated {
        envelope: RuntimeScopeEnvelope,
        chat: PersonalChatDto,
    },
    MessagesPageLoaded {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        thread_id: Option<String>,
        page: MessagePageDto,
        preserve_older: bool,
    },
    MessageSent {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        response: SendMessageResponse,
        logical_op_id: String,
    },
    MessageSendFailed {
        envelope: RuntimeScopeEnvelope,
        logical_op_id: String,
        reason: String,
    },
    OperationOutcomeUnknown {
        envelope: RuntimeScopeEnvelope,
        operation: String,
        logical_op_id: Option<String>,
        idempotency_key: Option<String>,
        reason: String,
    },
    SseEvent {
        envelope: RuntimeScopeEnvelope,
        event: SseIncomingEvent,
    },
    SseStatus {
        envelope: RuntimeScopeEnvelope,
        status_code: u16,
    },
    AttachmentUploaded {
        envelope: RuntimeScopeEnvelope,
        local_id: String,
        response: AttachmentUploadCompleteResponse,
    },
    AttachmentUploadFailed {
        envelope: RuntimeScopeEnvelope,
        local_id: String,
        reason: String,
    },
    ThreadsLoaded {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        threads: Vec<ThreadDto>,
    },
    ThreadCreated {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        thread: ThreadDto,
    },
    NotesLoaded {
        envelope: RuntimeScopeEnvelope,
        scope_kind: String,
        scope_id: String,
        notes: Vec<NoteDto>,
    },
    NoteCreated {
        envelope: RuntimeScopeEnvelope,
        note: NoteDto,
    },
    NoteUpdated {
        envelope: RuntimeScopeEnvelope,
        note: NoteDto,
    },
    NoteDeleted {
        envelope: RuntimeScopeEnvelope,
        note_id: String,
    },
    ActivityRefreshed {
        envelope: RuntimeScopeEnvelope,
        activity: ActivityResponseDto,
    },
    WatchesLoaded {
        envelope: RuntimeScopeEnvelope,
        watches: Vec<WatchDto>,
    },
    WatchCreated {
        envelope: RuntimeScopeEnvelope,
        watch: WatchDto,
    },
    ApprovalOutcomeUnknown {
        envelope: RuntimeScopeEnvelope,
        approval_id: String,
        logical_op_id: Option<String>,
        reason: String,
    },
    ArtifactPreviewReady {
        envelope: RuntimeScopeEnvelope,
        disposition: ArtifactPreviewDisposition,
    },
    ArtifactDownloaded {
        envelope: RuntimeScopeEnvelope,
        artifact: DownloadedArtifact,
    },
    StudioOutcome {
        envelope: RuntimeScopeEnvelope,
        outcome: StudioRuntimeOutcome,
    },
    ObserveAction {
        envelope: RuntimeScopeEnvelope,
        action: Box<Action>,
    },
    ObserveRejected {
        envelope: RuntimeScopeEnvelope,
        reason: String,
    },
    ServerProfilesListed {
        envelope: RuntimeScopeEnvelope,
        profiles: Vec<ServerProfile>,
        active_profile_id: Option<String>,
    },
    ServerProfileSaved {
        envelope: RuntimeScopeEnvelope,
        profile: ServerProfile,
    },
    ServerProfileDeleted {
        envelope: RuntimeScopeEnvelope,
        profile_id: String,
    },
    ServerProfileSwitched {
        envelope: RuntimeScopeEnvelope,
        profile: ServerProfile,
    },
    SseReconnectExhausted {
        envelope: RuntimeScopeEnvelope,
        channel_id: String,
        attempts: u32,
        last_error: Option<String>,
    },
    StaleDiscarded {
        envelope: RuntimeScopeEnvelope,
        context: String,
    },
    Error {
        envelope: RuntimeScopeEnvelope,
        context: String,
        message: String,
    },
}

impl RuntimeEvent {
    #[must_use]
    pub fn envelope(&self) -> &RuntimeScopeEnvelope {
        match self {
            Self::CoreAction { envelope, .. }
            | Self::HostBridgeRequired { envelope, .. }
            | Self::LiveSyncCompleted { envelope, .. }
            | Self::SessionValidated { envelope, .. }
            | Self::LoggedOut { envelope }
            | Self::Unauthenticated { envelope, .. }
            | Self::ModelsLoaded { envelope, .. }
            | Self::SpacesLoaded { envelope, .. }
            | Self::SpaceCreated { envelope, .. }
            | Self::ChannelsLoaded { envelope, .. }
            | Self::ChannelCreated { envelope, .. }
            | Self::PersonalChatsLoaded { envelope, .. }
            | Self::PersonalChatCreated { envelope, .. }
            | Self::MessagesPageLoaded { envelope, .. }
            | Self::MessageSent { envelope, .. }
            | Self::MessageSendFailed { envelope, .. }
            | Self::OperationOutcomeUnknown { envelope, .. }
            | Self::SseEvent { envelope, .. }
            | Self::SseStatus { envelope, .. }
            | Self::AttachmentUploaded { envelope, .. }
            | Self::AttachmentUploadFailed { envelope, .. }
            | Self::ThreadsLoaded { envelope, .. }
            | Self::ThreadCreated { envelope, .. }
            | Self::NotesLoaded { envelope, .. }
            | Self::NoteCreated { envelope, .. }
            | Self::NoteUpdated { envelope, .. }
            | Self::NoteDeleted { envelope, .. }
            | Self::ActivityRefreshed { envelope, .. }
            | Self::WatchesLoaded { envelope, .. }
            | Self::WatchCreated { envelope, .. }
            | Self::ApprovalOutcomeUnknown { envelope, .. }
            | Self::ArtifactPreviewReady { envelope, .. }
            | Self::ArtifactDownloaded { envelope, .. }
            | Self::StudioOutcome { envelope, .. }
            | Self::ObserveAction { envelope, .. }
            | Self::ObserveRejected { envelope, .. }
            | Self::ServerProfilesListed { envelope, .. }
            | Self::ServerProfileSaved { envelope, .. }
            | Self::ServerProfileDeleted { envelope, .. }
            | Self::ServerProfileSwitched { envelope, .. }
            | Self::SseReconnectExhausted { envelope, .. }
            | Self::StaleDiscarded { envelope, .. }
            | Self::Error { envelope, .. } => envelope,
        }
    }

    #[must_use]
    pub fn session_epoch(&self) -> u64 {
        self.envelope().session_epoch
    }
}

/// Exhaustive outcome of executing a single [`client_core::Effect`].
///
/// Unhandled effects are NEVER silently dropped as success; OS-specific effects
/// are explicitly surfaced as [`EffectExecutionReport::RequiresHostBridge`].
#[derive(Debug, Clone)]
pub enum EffectExecutionReport {
    Executed {
        envelope: RuntimeScopeEnvelope,
        actions: Vec<Action>,
        events: Vec<RuntimeEvent>,
    },
    RequiresHostBridge(Effect),
    StaleDiscarded {
        active_envelope: RuntimeScopeEnvelope,
        effect_session_epoch: u64,
        effect_name: &'static str,
    },
    Failed {
        envelope: RuntimeScopeEnvelope,
        context: String,
        message: String,
        actions: Vec<Action>,
        events: Vec<RuntimeEvent>,
    },
}

#[derive(Debug, Default)]
struct SseSignalState {
    cancelled: bool,
    reset_backoff_seq: u64,
}

/// Condvar-backed cancellation and immediate-reconnect signal for long-lived SSE loops
/// (eliminating 25ms busy-polling sleeps).
#[derive(Debug, Default)]
struct SseControlSignal {
    state: Mutex<SseSignalState>,
    condvar: Condvar,
}

impl SseControlSignal {
    fn new() -> Self {
        Self::default()
    }

    fn cancel(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.cancelled = true;
            self.condvar.notify_all();
        }
    }

    fn trigger_immediate_reconnect(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.reset_backoff_seq = guard.reset_backoff_seq.wrapping_add(1);
            self.condvar.notify_all();
        }
    }

    fn current_reset_seq(&self) -> u64 {
        self.state.lock().map(|g| g.reset_backoff_seq).unwrap_or(0)
    }

    /// Waits up to `total_ms` without polling.
    /// Returns `Ok(true)` if woken early by a network/foreground reset signal,
    /// `Ok(false)` if the full backoff elapsed, or `Err(())` if cancelled.
    fn wait_backoff(
        &self,
        total_ms: u64,
        cancel_flag: &AtomicBool,
        seen_reset_seq: &mut u64,
    ) -> Result<bool, ()> {
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(());
        }
        let Ok(guard) = self.state.lock() else {
            return Err(());
        };
        if guard.cancelled || cancel_flag.load(Ordering::SeqCst) {
            return Err(());
        }
        if guard.reset_backoff_seq != *seen_reset_seq {
            *seen_reset_seq = guard.reset_backoff_seq;
            return Ok(true);
        }
        if total_ms == 0 {
            return Ok(false);
        }
        let target_seq = *seen_reset_seq;
        let (guard, _timeout_res) = self
            .condvar
            .wait_timeout_while(guard, std::time::Duration::from_millis(total_ms), |st| {
                !st.cancelled
                    && !cancel_flag.load(Ordering::SeqCst)
                    && st.reset_backoff_seq == target_seq
            })
            .unwrap_or_else(|e| e.into_inner());

        if guard.cancelled || cancel_flag.load(Ordering::SeqCst) {
            return Err(());
        }
        if guard.reset_backoff_seq != *seen_reset_seq {
            *seen_reset_seq = guard.reset_backoff_seq;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Shared, OS-independent synchronous Effect & Command Executor backed by [`ProductClient`].
pub struct RuntimeExecutor {
    client: Option<Arc<ProductClient>>,
    secret_store: Option<Arc<dyn SecretStore>>,
    profiles: BTreeMap<String, ServerProfile>,
    active_profile_id: Option<String>,
    active_envelope: RuntimeScopeEnvelope,
    artifact_policy: ArtifactPolicy,
    observe_policy: ObservePolicy,
    sse_reconnect_policy: SseReconnectPolicy,
    active_sse_cancel: Option<Arc<AtomicBool>>,
    active_sse_signal: Option<Arc<SseControlSignal>>,
    active_observe_control: Option<ObserveStreamControl>,
    cancellation_generation: u64,
}

impl fmt::Debug for RuntimeExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeExecutor")
            .field("has_client", &self.client.is_some())
            .field("active_envelope", &self.active_envelope)
            .field("artifact_policy", &self.artifact_policy)
            .field("observe_policy", &self.observe_policy)
            .field("has_active_sse", &self.active_sse_cancel.is_some())
            .field("has_active_observe", &self.active_observe_control.is_some())
            .field("cancellation_generation", &self.cancellation_generation)
            .finish()
    }
}

impl Default for RuntimeExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: None,
            secret_store: None,
            profiles: BTreeMap::new(),
            active_profile_id: None,
            active_envelope: RuntimeScopeEnvelope::default(),
            artifact_policy: ArtifactPolicy::default(),
            observe_policy: ObservePolicy::default(),
            sse_reconnect_policy: SseReconnectPolicy::default(),
            active_sse_cancel: None,
            active_sse_signal: None,
            active_observe_control: None,
            cancellation_generation: 0,
        }
    }

    #[must_use]
    pub fn with_secret_store(mut self, store: Arc<dyn SecretStore>) -> Self {
        self.secret_store = Some(store);
        self
    }

    pub fn set_secret_store(&mut self, store: Option<Arc<dyn SecretStore>>) {
        self.secret_store = store;
    }

    pub fn set_sse_reconnect_policy(&mut self, policy: SseReconnectPolicy) {
        self.sse_reconnect_policy = policy;
    }

    #[must_use]
    pub fn sse_reconnect_policy(&self) -> &SseReconnectPolicy {
        &self.sse_reconnect_policy
    }

    #[must_use]
    pub fn active_profile_id(&self) -> Option<&str> {
        self.active_profile_id.as_deref()
    }

    #[must_use]
    pub fn profiles(&self) -> Vec<ServerProfile> {
        self.profiles.values().cloned().collect()
    }

    #[must_use]
    pub fn with_client(mut self, client: Arc<ProductClient>) -> Self {
        self.client = Some(client);
        self
    }

    pub fn set_client(&mut self, client: Arc<ProductClient>) {
        self.client = Some(client);
    }

    #[must_use]
    pub fn client(&self) -> Option<&Arc<ProductClient>> {
        self.client.as_ref()
    }

    pub fn set_active_envelope(&mut self, envelope: RuntimeScopeEnvelope) {
        if envelope.session_epoch != self.active_envelope.session_epoch
            || envelope.revocation_epoch > self.active_envelope.revocation_epoch
        {
            self.cancel_all_streams();
        }
        self.active_envelope = envelope;
    }

    #[must_use]
    pub fn active_envelope(&self) -> &RuntimeScopeEnvelope {
        &self.active_envelope
    }

    pub fn set_artifact_policy(&mut self, policy: ArtifactPolicy) {
        self.artifact_policy = policy;
    }

    pub fn set_observe_policy(&mut self, policy: ObservePolicy) {
        self.observe_policy = policy;
    }

    #[must_use]
    pub fn observe_policy(&self) -> ObservePolicy {
        self.observe_policy
    }

    #[must_use]
    pub fn cancellation_generation(&self) -> u64 {
        self.cancellation_generation
    }

    pub fn cancel_sse_stream(&mut self) {
        if let Some(cancel) = self.active_sse_cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        if let Some(sig) = self.active_sse_signal.take() {
            sig.cancel();
        }
    }

    pub fn notify_sse_immediate_reconnect(&self) {
        if let Some(ref sig) = self.active_sse_signal {
            sig.trigger_immediate_reconnect();
        }
    }

    pub fn cancel_observe_stream(&mut self) {
        if let Some(ctrl) = self.active_observe_control.take() {
            ctrl.cancel();
        }
    }

    pub fn cancel_all_streams(&mut self) {
        self.cancellation_generation = self.cancellation_generation.saturating_add(1);
        self.cancel_sse_stream();
        self.cancel_observe_stream();
    }

    fn require_client(&self) -> Result<Arc<ProductClient>, TransportError> {
        self.client
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| TransportError::Protocol("runtime client is not connected".to_string()))
    }

    fn is_envelope_stale(&self, candidate: &RuntimeScopeEnvelope) -> bool {
        self.active_envelope.is_stale(candidate)
    }

    fn envelope_for_sync(
        &self,
        base: &RuntimeScopeEnvelope,
        payload: &LiveSyncPayload,
    ) -> RuntimeScopeEnvelope {
        RuntimeScopeEnvelope {
            session_epoch: base.session_epoch,
            revocation_epoch: base.revocation_epoch.max(payload.studio.revocation_epoch),
            principal: Some(payload.auth_label.clone()),
            scope: RuntimeScope {
                account_id: Some(payload.user_id.clone()),
                tenant_id: payload.tenant_id.clone(),
                workspace_id: Some(payload.workspace_id.clone()),
                channel_id: payload.channels.first().map(|c| c.id.clone()),
                task_id: None,
            },
            transport_identity: base.transport_identity.clone(),
        }
    }

    /// Executes a [`client_core::Effect`] exhaustively.
    ///
    /// Every variant of [`Effect`] is explicitly handled:
    /// - Network / stream effects execute via [`ProductClient`] and return typed `Action`s.
    /// - Stale `session_epoch` effects are discarded via [`EffectExecutionReport::StaleDiscarded`].
    /// - OS/host-specific effects (`PurgeSecretStore`, `PurgeKvPrefix`, `RevokeObjectUrls`,
    ///   `EmitNotice`) return [`EffectExecutionReport::RequiresHostBridge`].
    pub fn execute_effect(&mut self, effect: Effect) -> EffectExecutionReport {
        match effect {
            Effect::CancelAllInFlightRequests { .. } => {
                self.cancel_all_streams();
                EffectExecutionReport::Executed {
                    envelope: self.active_envelope.clone(),
                    actions: Vec::new(),
                    events: Vec::new(),
                }
            }
            Effect::CloseSseStream => {
                self.cancel_sse_stream();
                EffectExecutionReport::Executed {
                    envelope: self.active_envelope.clone(),
                    actions: Vec::new(),
                    events: Vec::new(),
                }
            }
            Effect::CloseBrowserObserveSocket => {
                self.cancel_observe_stream();
                EffectExecutionReport::Executed {
                    envelope: self.active_envelope.clone(),
                    actions: vec![Action::BrowserObserveFreshnessChanged {
                        session_epoch: self.active_envelope.session_epoch,
                        freshness: ObserveFreshness::Disconnected,
                    }],
                    events: Vec::new(),
                }
            }
            Effect::PurgeSecretStore => {
                if let Some(c) = &self.client {
                    c.purge_credentials();
                }
                EffectExecutionReport::RequiresHostBridge(Effect::PurgeSecretStore)
            }
            Effect::PurgeKvPrefix { prefix } => {
                EffectExecutionReport::RequiresHostBridge(Effect::PurgeKvPrefix { prefix })
            }
            Effect::RevokeObjectUrls { urls } => {
                EffectExecutionReport::RequiresHostBridge(Effect::RevokeObjectUrls { urls })
            }
            Effect::EmitNotice { message } => {
                EffectExecutionReport::RequiresHostBridge(Effect::EmitNotice { message })
            }
            Effect::FetchChannelMessages {
                session_epoch,
                channel_id,
                thread_id,
                before,
                after,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "FetchChannelMessages",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "fetch_channel_messages".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                let preserve_older = before.is_some();
                let query = MessagePageQuery {
                    before,
                    after,
                    limit: Some(50),
                };
                let res = if let Some(tid) = thread_id.as_deref() {
                    client.list_thread_messages_page(tid, &query)
                } else {
                    client.list_channel_messages_page(&channel_id, &query)
                };
                match res {
                    Ok(page) => {
                        let action = Action::MessagesPageLoaded {
                            session_epoch,
                            channel_id: channel_id.clone(),
                            items: page.items.iter().map(dto_to_core_message).collect(),
                            page_info: dto_to_core_page_info(&page.page_info),
                            preserve_older,
                        };
                        let event = RuntimeEvent::MessagesPageLoaded {
                            envelope: env.clone(),
                            channel_id,
                            thread_id,
                            page,
                            preserve_older,
                        };
                        EffectExecutionReport::Executed {
                            envelope: env,
                            actions: vec![action],
                            events: vec![event],
                        }
                    }
                    Err(err) => self.fail_transport_report(env, "fetch_channel_messages", err),
                }
            }
            Effect::CreatePersonalChatAndPostMessage {
                session_epoch,
                chat_id: _,
                channel_id: _,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "CreatePersonalChatAndPostMessage",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "create_chat_and_post".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                let title: String = content.chars().take(48).collect();
                let chat_req = CreatePersonalChatRequest {
                    title: if title.trim().is_empty() {
                        "New Chat".to_string()
                    } else {
                        title
                    },
                    ..Default::default()
                };
                match client.create_chat(&chat_req) {
                    Ok(chat) => {
                        let target_channel_id = chat
                            .default_channel_id
                            .clone()
                            .unwrap_or_else(|| chat.id.clone());
                        let mut events = vec![RuntimeEvent::PersonalChatCreated {
                            envelope: env.clone(),
                            chat,
                        }];
                        let msg_req = SendMessageRequest {
                            content,
                            model,
                            artifact_ids,
                            idempotency_key: Some(idempotency_key.clone()),
                            dispatch_task: Some(true),
                            reply_to_message_id: None,
                            referenced_channel_ids: Vec::new(),
                            referenced_message_ids: Vec::new(),
                        };
                        match client.send_channel_message(&target_channel_id, &msg_req) {
                            Ok(response) => {
                                events.push(RuntimeEvent::MessageSent {
                                    envelope: env.clone(),
                                    channel_id: target_channel_id,
                                    response,
                                    logical_op_id: logical_op_id.clone(),
                                });
                                EffectExecutionReport::Executed {
                                    envelope: env,
                                    actions: vec![Action::ReconcileOperation {
                                        logical_op_id,
                                        server_confirmed: true,
                                        now_ms: 0,
                                    }],
                                    events,
                                }
                            }
                            Err(TransportError::OutcomeUnknown {
                                operation,
                                idempotency_key: key,
                                message,
                            }) => {
                                events.push(RuntimeEvent::OperationOutcomeUnknown {
                                    envelope: env.clone(),
                                    operation,
                                    logical_op_id: Some(logical_op_id),
                                    idempotency_key: key.or(Some(idempotency_key)),
                                    reason: message.clone(),
                                });
                                EffectExecutionReport::Failed {
                                    envelope: env,
                                    context: "create_chat_and_post".to_string(),
                                    message,
                                    actions: Vec::new(),
                                    events,
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                events.push(RuntimeEvent::MessageSendFailed {
                                    envelope: env.clone(),
                                    logical_op_id,
                                    reason: msg.clone(),
                                });
                                EffectExecutionReport::Failed {
                                    envelope: env,
                                    context: "create_chat_and_post".to_string(),
                                    message: msg,
                                    actions: Vec::new(),
                                    events,
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        EffectExecutionReport::Failed {
                            envelope: env.clone(),
                            context: "create_chat_and_post".to_string(),
                            message: msg.clone(),
                            actions: Vec::new(),
                            events: vec![RuntimeEvent::MessageSendFailed {
                                envelope: env,
                                logical_op_id,
                                reason: msg,
                            }],
                        }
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
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "PostMessage",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "post_message".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                let req = SendMessageRequest {
                    content,
                    model,
                    artifact_ids,
                    idempotency_key: Some(idempotency_key.clone()),
                    dispatch_task: Some(true),
                    reply_to_message_id: None,
                    referenced_channel_ids: Vec::new(),
                    referenced_message_ids: Vec::new(),
                };
                let res = if let Some(tid) = thread_id.as_deref() {
                    client.send_thread_message(tid, &req)
                } else {
                    client.send_channel_message(&channel_id, &req)
                };
                match res {
                    Ok(response) => EffectExecutionReport::Executed {
                        envelope: env.clone(),
                        actions: vec![Action::ReconcileOperation {
                            logical_op_id: logical_op_id.clone(),
                            server_confirmed: true,
                            now_ms: 0,
                        }],
                        events: vec![RuntimeEvent::MessageSent {
                            envelope: env,
                            channel_id,
                            response,
                            logical_op_id,
                        }],
                    },
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => EffectExecutionReport::Failed {
                        envelope: env.clone(),
                        context: "post_message".to_string(),
                        message: message.clone(),
                        actions: Vec::new(),
                        events: vec![RuntimeEvent::OperationOutcomeUnknown {
                            envelope: env,
                            operation,
                            logical_op_id: Some(logical_op_id),
                            idempotency_key: key.or(Some(idempotency_key)),
                            reason: message,
                        }],
                    },
                    Err(e) => {
                        let msg = e.to_string();
                        EffectExecutionReport::Failed {
                            envelope: env.clone(),
                            context: "post_message".to_string(),
                            message: msg.clone(),
                            actions: Vec::new(),
                            events: vec![RuntimeEvent::MessageSendFailed {
                                envelope: env,
                                logical_op_id,
                                reason: msg,
                            }],
                        }
                    }
                }
            }
            Effect::ConnectSseStream {
                session_epoch,
                channel_id,
                last_event_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "ConnectSseStream",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "connect_sse_stream".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                self.cancel_sse_stream();
                let mut durable =
                    DurableSseState::new(env.revocation_epoch, SseReconnectPolicy::default());
                if let Some(id) = last_event_id {
                    durable = durable.with_cursor(id);
                }
                let cancel = durable.cancel_handle();
                self.active_sse_cancel = Some(Arc::clone(&cancel));
                match client.open_channel_sse(&channel_id, None, None, durable) {
                    Ok(mut stream) => {
                        let mut actions = Vec::new();
                        let mut events = Vec::new();
                        while !cancel.load(Ordering::SeqCst) {
                            match stream.next_frame() {
                                Ok(Some(frame)) => {
                                    if let Ok(parsed) = ChatSseEvent::from_frame(&frame)
                                        && let Some(incoming) =
                                            chat_sse_to_incoming_event(frame.id, parsed)
                                    {
                                        actions.push(Action::SseEventReceived {
                                            session_epoch,
                                            event: incoming.clone(),
                                        });
                                        events.push(RuntimeEvent::SseEvent {
                                            envelope: env.clone(),
                                            event: incoming,
                                        });
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => break,
                            }
                        }
                        EffectExecutionReport::Executed {
                            envelope: env,
                            actions,
                            events,
                        }
                    }
                    Err(TransportError::CursorExpired410 { .. }) => {
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::SseHttpStatus {
                                session_epoch,
                                status_code: 410,
                            }],
                            events: vec![RuntimeEvent::SseStatus {
                                envelope: env,
                                status_code: 410,
                            }],
                        }
                    }
                    Err(TransportError::HttpStatus { status, .. }) => {
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::SseHttpStatus {
                                session_epoch,
                                status_code: status,
                            }],
                            events: vec![RuntimeEvent::SseStatus {
                                envelope: env,
                                status_code: status,
                            }],
                        }
                    }
                    Err(err) => self.fail_transport_report(env, "connect_sse_stream", err),
                }
            }
            Effect::ReloadFullSnapshot {
                session_epoch,
                reason: _,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "ReloadFullSnapshot",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "reload_full_snapshot".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                match perform_full_sync(&client) {
                    Ok(payload) => {
                        let next_env = self.envelope_for_sync(&env, &payload);
                        let actions = self.actions_from_live_sync(&next_env, &payload);
                        self.active_envelope = next_env.clone();
                        EffectExecutionReport::Executed {
                            envelope: next_env.clone(),
                            actions,
                            events: vec![RuntimeEvent::LiveSyncCompleted {
                                envelope: next_env,
                                payload: Box::new(payload),
                            }],
                        }
                    }
                    Err(SyncFailure::Unauthenticated(reason)) => EffectExecutionReport::Failed {
                        envelope: env.clone(),
                        context: "reload_full_snapshot".to_string(),
                        message: reason.clone(),
                        actions: vec![Action::AuthFailed {
                            reason: reason.clone(),
                        }],
                        events: vec![RuntimeEvent::Unauthenticated {
                            envelope: env,
                            reason,
                        }],
                    },
                    Err(SyncFailure::Transport(err)) => {
                        self.fail_transport_report(env, "reload_full_snapshot", err)
                    }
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
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "PostApprovalDecision",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "post_approval_decision".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                let req = ApprovalDecisionRequest {
                    schema_version: "1.0".to_string(),
                    decision: decision.clone(),
                    request_sha256,
                    record_version: i64::try_from(record_version).unwrap_or(i64::MAX),
                    goal_revision: i64::try_from(goal_revision).unwrap_or(i64::MAX),
                    idempotency_key,
                    reason: None,
                };
                match client.submit_approval_decision(&approval_id, &req) {
                    Ok(resp) => {
                        let settle = match resp.status.to_ascii_lowercase().as_str() {
                            "approved" => ApprovalSettleResult::ConfirmedApproved,
                            "rejected" | "denied" => ApprovalSettleResult::ConfirmedRejected,
                            "expired" => ApprovalSettleResult::Expired,
                            "timed_out" | "timeout" => ApprovalSettleResult::TimedOut {
                                reason: "approval timed out on server".to_string(),
                            },
                            _ => {
                                if decision.eq_ignore_ascii_case("approve") {
                                    ApprovalSettleResult::ConfirmedApproved
                                } else {
                                    ApprovalSettleResult::ConfirmedRejected
                                }
                            }
                        };
                        let mut actions = vec![Action::ApprovalDecisionSettled {
                            session_epoch,
                            approval_id,
                            logical_op_id,
                            result: settle,
                            now_ms: 0,
                        }];
                        let mut events = Vec::new();
                        if let Ok(activity) = client.get_activity(Some("all"), Some(50)) {
                            let (items, badge_counts) = dto_to_core_activity(&activity);
                            actions.push(Action::ActivityLoaded {
                                session_epoch,
                                items,
                                badge_counts,
                            });
                            events.push(RuntimeEvent::ActivityRefreshed {
                                envelope: env.clone(),
                                activity,
                            });
                        }
                        EffectExecutionReport::Executed {
                            envelope: env,
                            actions,
                            events,
                        }
                    }
                    Err(TransportError::OutcomeUnknown { message, .. }) => {
                        // Never blindly retry: transition into TransportUnknown so UI/core reconciles.
                        let action = Action::ApprovalDecisionSettled {
                            session_epoch,
                            approval_id: approval_id.clone(),
                            logical_op_id: logical_op_id.clone(),
                            result: ApprovalSettleResult::TransportUnknown {
                                reason: message.clone(),
                            },
                            now_ms: 0,
                        };
                        let event = RuntimeEvent::ApprovalOutcomeUnknown {
                            envelope: env.clone(),
                            approval_id,
                            logical_op_id: Some(logical_op_id),
                            reason: message.clone(),
                        };
                        EffectExecutionReport::Executed {
                            envelope: env,
                            actions: vec![action],
                            events: vec![event],
                        }
                    }
                    Err(err) => self.fail_transport_report(env, "post_approval_decision", err),
                }
            }
            Effect::PersistStudioRelease {
                session_epoch,
                draft_id,
                artifact_sha256,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "PersistStudioRelease",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "persist_studio_release".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                let cmd = StudioRuntimeCommand::Approve {
                    release_id: draft_id,
                    expected_artifact_sha256: Some(artifact_sha256),
                };
                match execute_studio_runtime_command(&client, &cmd) {
                    Ok(outcome) => {
                        let mut actions = Vec::new();
                        if let StudioRuntimeOutcome::Approved(ref resp) = outcome
                            && let Some(ref rel) = resp.release
                        {
                            actions.push(Action::StudioActivateRelease {
                                session_epoch,
                                release: dto_to_core_studio_release(rel),
                            });
                        }
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions,
                            events: vec![RuntimeEvent::StudioOutcome {
                                envelope: env,
                                outcome,
                            }],
                        }
                    }
                    Err(e) => EffectExecutionReport::Failed {
                        envelope: env,
                        context: "persist_studio_release".to_string(),
                        message: e.to_string(),
                        actions: Vec::new(),
                        events: Vec::new(),
                    },
                }
            }
            Effect::RollbackStudioToLkg {
                session_epoch,
                release_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "RollbackStudioToLkg",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "rollback_studio_to_lkg".to_string(),
                            message: e.to_string(),
                            actions: Vec::new(),
                            events: Vec::new(),
                        };
                    }
                };
                let cmd = StudioRuntimeCommand::Rollback {
                    confirm_reauth: true,
                    target_release_id: release_id,
                };
                match execute_studio_runtime_command(&client, &cmd) {
                    Ok(outcome) => EffectExecutionReport::Executed {
                        envelope: env.clone(),
                        actions: Vec::new(),
                        events: vec![RuntimeEvent::StudioOutcome {
                            envelope: env,
                            outcome,
                        }],
                    },
                    Err(e) => EffectExecutionReport::Failed {
                        envelope: env,
                        context: "rollback_studio_to_lkg".to_string(),
                        message: e.to_string(),
                        actions: Vec::new(),
                        events: Vec::new(),
                    },
                }
            }
            Effect::FetchRemoteDevices { session_epoch } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "FetchRemoteDevices",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "fetch_remote_devices".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                let capabilities = match client.get_device_capabilities() {
                    Ok(dto) => Some(dto_to_core_device_capabilities(&dto)),
                    Err(TransportError::HttpStatus { status: 404, .. }) => None,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "fetch_remote_devices_capabilities".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                if capabilities
                    .as_ref()
                    .is_some_and(|cap| !cap.management_available)
                {
                    return EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDevicesLoaded {
                            session_epoch,
                            capabilities,
                            devices: Vec::new(),
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    };
                }
                match client.list_devices() {
                    Ok(list) => {
                        let devices = list
                            .devices
                            .iter()
                            .map(dto_to_core_device_summary)
                            .collect();
                        EffectExecutionReport::Executed {
                            envelope: env,
                            actions: vec![Action::RemoteDevicesLoaded {
                                session_epoch,
                                capabilities,
                                devices,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: "fetch_remote_devices".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
            Effect::FetchRemoteDeviceDetail {
                session_epoch,
                device_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "FetchRemoteDeviceDetail",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "fetch_remote_device_detail".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                match client.get_device_detail(&device_id) {
                    Ok(dto) => EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDeviceDetailLoaded {
                            session_epoch,
                            detail: dto_to_core_device_detail(&dto),
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    },
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: "fetch_remote_device_detail".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: None,
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
            Effect::StartRemoteDevicePairing {
                session_epoch,
                display_name,
                origin,
                device_id,
                idempotency_key,
                logical_op_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "StartRemoteDevicePairing",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "start_remote_device_pairing".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                let req = DevicePairStartRequestDto {
                    device_id,
                    display_name: display_name.clone(),
                    origin: origin.clone(),
                };
                match client.start_device_pairing(&req, Some(&idempotency_key)) {
                    Ok(resp) => EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDevicePairingStarted {
                            session_epoch,
                            logical_op_id,
                            pairing: dto_to_core_pairing_session(&resp, display_name, origin),
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    },
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => {
                        let reason = redact_secret_text(&message);
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::RemoteDeviceOperationOutcomeUnknown {
                                session_epoch,
                                logical_op_id: logical_op_id.clone(),
                                reason: reason.clone(),
                                now_ms: 0,
                            }],
                            events: vec![RuntimeEvent::OperationOutcomeUnknown {
                                envelope: env,
                                operation,
                                logical_op_id: Some(logical_op_id),
                                idempotency_key: key.or(Some(idempotency_key)),
                                reason,
                            }],
                        }
                    }
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: "start_remote_device_pairing".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
            Effect::ApproveRemoteDevicePairing {
                session_epoch,
                pairing_id,
                verification_code,
                idempotency_key,
                logical_op_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "ApproveRemoteDevicePairing",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "approve_remote_device_pairing".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                let req = DevicePairApproveRequestDto {
                    pairing_id: pairing_id.clone(),
                    verification_code,
                };
                match client.approve_device_pairing(&req, Some(&idempotency_key)) {
                    Ok(resp) => EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDevicePairingApproved {
                            session_epoch,
                            logical_op_id,
                            pairing_id: resp.pairing_id,
                            device: dto_to_core_device_summary(&resp.device),
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    },
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => {
                        let reason = redact_secret_text(&message);
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::RemoteDeviceOperationOutcomeUnknown {
                                session_epoch,
                                logical_op_id: logical_op_id.clone(),
                                reason: reason.clone(),
                                now_ms: 0,
                            }],
                            events: vec![RuntimeEvent::OperationOutcomeUnknown {
                                envelope: env,
                                operation,
                                logical_op_id: Some(logical_op_id),
                                idempotency_key: key.or(Some(idempotency_key)),
                                reason,
                            }],
                        }
                    }
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: "approve_remote_device_pairing".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
            Effect::ControlRemoteDevice {
                session_epoch,
                device_id,
                control,
                idempotency_key,
                logical_op_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "ControlRemoteDevice",
                    };
                }
                let env = self.active_envelope.clone();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: control.operation_name().to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                let res = match control {
                    RemoteDeviceControlAction::Pause => {
                        client.pause_device(&device_id, Some(&idempotency_key))
                    }
                    RemoteDeviceControlAction::Resume => {
                        client.resume_device(&device_id, Some(&idempotency_key))
                    }
                    RemoteDeviceControlAction::EmergencyStop => {
                        client.emergency_stop_device(&device_id, Some(&idempotency_key))
                    }
                    RemoteDeviceControlAction::Revoke => {
                        client.revoke_device(&device_id, Some(&idempotency_key))
                    }
                };
                match res {
                    Ok(resp) => EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDeviceControlSettled {
                            session_epoch,
                            logical_op_id,
                            device: dto_to_core_device_summary(&resp.device),
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    },
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => {
                        let reason = redact_secret_text(&message);
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::RemoteDeviceOperationOutcomeUnknown {
                                session_epoch,
                                logical_op_id: logical_op_id.clone(),
                                reason: reason.clone(),
                                now_ms: 0,
                            }],
                            events: vec![RuntimeEvent::OperationOutcomeUnknown {
                                envelope: env,
                                operation,
                                logical_op_id: Some(logical_op_id),
                                idempotency_key: key.or(Some(idempotency_key)),
                                reason,
                            }],
                        }
                    }
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: control.operation_name().to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
            Effect::UpdateRemoteDeviceConsent {
                session_epoch,
                device_id,
                capability_kind,
                granted,
                target_scope_json,
                ttl_seconds,
                idempotency_key,
                logical_op_id,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "UpdateRemoteDeviceConsent",
                    };
                }
                let env = self.active_envelope.clone();
                let target_scope =
                    match serde_json::from_str::<serde_json::Value>(&target_scope_json) {
                        Ok(v) if v.is_object() => v,
                        _ => {
                            let msg =
                                "consent target_scope_json must be a valid JSON object".to_string();
                            return EffectExecutionReport::Failed {
                                envelope: env,
                                context: "update_remote_device_consent".to_string(),
                                message: msg.clone(),
                                actions: vec![Action::RemoteDeviceRequestFailed {
                                    session_epoch,
                                    logical_op_id: Some(logical_op_id),
                                    error: msg,
                                    now_ms: 0,
                                }],
                                events: Vec::new(),
                            };
                        }
                    };
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "update_remote_device_consent".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                let req = DeviceConsentUpdateRequestDto {
                    capability_kind,
                    granted,
                    target_scope,
                    ttl_seconds,
                };
                match client.update_device_consent(&device_id, &req, Some(&idempotency_key)) {
                    Ok(resp) => EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDeviceConsentUpdated {
                            session_epoch,
                            logical_op_id,
                            device_id,
                            consent: dto_to_core_device_consent(&resp.consent),
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    },
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => {
                        let reason = redact_secret_text(&message);
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::RemoteDeviceOperationOutcomeUnknown {
                                session_epoch,
                                logical_op_id: logical_op_id.clone(),
                                reason: reason.clone(),
                                now_ms: 0,
                            }],
                            events: vec![RuntimeEvent::OperationOutcomeUnknown {
                                envelope: env,
                                operation,
                                logical_op_id: Some(logical_op_id),
                                idempotency_key: key.or(Some(idempotency_key)),
                                reason,
                            }],
                        }
                    }
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: "update_remote_device_consent".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
            Effect::SubmitRemoteDeviceTask {
                session_epoch,
                request,
                idempotency_key,
            } => {
                if is_stale_epoch(self.active_envelope.session_epoch, session_epoch) {
                    return EffectExecutionReport::StaleDiscarded {
                        active_envelope: self.active_envelope.clone(),
                        effect_session_epoch: session_epoch,
                        effect_name: "SubmitRemoteDeviceTask",
                    };
                }
                let env = self.active_envelope.clone();
                if let Err(msg) = request.validate() {
                    return EffectExecutionReport::Failed {
                        envelope: env,
                        context: "submit_remote_device_task".to_string(),
                        message: msg.clone(),
                        actions: vec![Action::RemoteDeviceRequestFailed {
                            session_epoch,
                            logical_op_id: Some(request.logical_op_id),
                            error: msg,
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    };
                }
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        return EffectExecutionReport::Failed {
                            envelope: env,
                            context: "submit_remote_device_task".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(request.logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        };
                    }
                };
                let task_req = RemoteDeviceTaskSubmitRequestDto {
                    schema_version: "1.0".to_string(),
                    goal: format!(
                        "[remote-device:{} capability:{}] {}",
                        request.device_id, request.capability_kind, request.goal
                    ),
                    profile: request.profile.clone(),
                    model: request.model.clone(),
                    deadline_at: None,
                };
                match client.submit_remote_device_task(&task_req, &idempotency_key) {
                    Ok(resp) => EffectExecutionReport::Executed {
                        envelope: env,
                        actions: vec![Action::RemoteDeviceTaskAccepted {
                            session_epoch,
                            logical_op_id: request.logical_op_id,
                            device_id: request.device_id,
                            task_id: resp.task_id,
                            run_id: resp.run_id,
                            now_ms: 0,
                        }],
                        events: Vec::new(),
                    },
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => {
                        let reason = redact_secret_text(&message);
                        EffectExecutionReport::Executed {
                            envelope: env.clone(),
                            actions: vec![Action::RemoteDeviceOperationOutcomeUnknown {
                                session_epoch,
                                logical_op_id: request.logical_op_id.clone(),
                                reason: reason.clone(),
                                now_ms: 0,
                            }],
                            events: vec![RuntimeEvent::OperationOutcomeUnknown {
                                envelope: env,
                                operation,
                                logical_op_id: Some(request.logical_op_id),
                                idempotency_key: key.or(Some(idempotency_key)),
                                reason,
                            }],
                        }
                    }
                    Err(e) => {
                        let msg = redact_secret_text(&e.to_string());
                        EffectExecutionReport::Failed {
                            envelope: env,
                            context: "submit_remote_device_task".to_string(),
                            message: msg.clone(),
                            actions: vec![Action::RemoteDeviceRequestFailed {
                                session_epoch,
                                logical_op_id: Some(request.logical_op_id),
                                error: msg,
                                now_ms: 0,
                            }],
                            events: Vec::new(),
                        }
                    }
                }
            }
        }
    }

    fn actions_from_live_sync(
        &self,
        envelope: &RuntimeScopeEnvelope,
        payload: &LiveSyncPayload,
    ) -> Vec<Action> {
        let mut actions = vec![make_login_action(payload, None)];
        if let Some(ch) = payload.channels.first() {
            actions.push(Action::MessagesPageLoaded {
                session_epoch: envelope.session_epoch,
                channel_id: ch.id.clone(),
                items: payload.messages.iter().map(dto_to_core_message).collect(),
                page_info: dto_to_core_page_info(&payload.page_info),
                preserve_older: false,
            });
        }
        let (items, badge_counts) = dto_to_core_activity(&payload.activity);
        actions.push(Action::ActivityLoaded {
            session_epoch: envelope.session_epoch,
            items,
            badge_counts,
        });
        actions
    }

    fn fail_transport_report(
        &self,
        envelope: RuntimeScopeEnvelope,
        context: &str,
        err: TransportError,
    ) -> EffectExecutionReport {
        match err {
            TransportError::HttpStatus {
                status: 401 | 403,
                message,
                ..
            } => EffectExecutionReport::Failed {
                envelope: envelope.clone(),
                context: context.to_string(),
                message: message.clone(),
                actions: vec![Action::AuthFailed {
                    reason: message.clone(),
                }],
                events: vec![RuntimeEvent::Unauthenticated {
                    envelope,
                    reason: message,
                }],
            },
            other => {
                let message = redact_secret_text(&other.to_string());
                EffectExecutionReport::Failed {
                    envelope: envelope.clone(),
                    context: context.to_string(),
                    message: message.clone(),
                    actions: Vec::new(),
                    events: vec![RuntimeEvent::Error {
                        envelope,
                        context: context.to_string(),
                        message,
                    }],
                }
            }
        }
    }

    /// Executes a [`RuntimeCommand`], emitting resulting [`RuntimeEvent`]s to `emit`.
    ///
    /// Commands whose `envelope` is stale relative to `self.active_envelope` are
    /// discarded (emitting [`RuntimeEvent::StaleDiscarded`]) without touching the server.
    pub fn execute_command<F>(&mut self, cmd: RuntimeCommand, emit: &mut F)
    where
        F: FnMut(RuntimeEvent),
    {
        match cmd {
            RuntimeCommand::Shutdown => {
                self.cancel_all_streams();
            }
            RuntimeCommand::NotifyNetworkChanged { envelope }
            | RuntimeCommand::NotifyForegroundResume { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "notify_reconnect".to_string(),
                    });
                    return;
                }
                self.notify_sse_immediate_reconnect();
            }
            RuntimeCommand::ListServerProfiles { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_server_profiles".to_string(),
                    });
                    return;
                }
                emit(RuntimeEvent::ServerProfilesListed {
                    envelope,
                    profiles: self.profiles.values().cloned().collect(),
                    active_profile_id: self.active_profile_id.clone(),
                });
            }
            RuntimeCommand::SaveServerProfile { envelope, profile } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "save_server_profile".to_string(),
                    });
                    return;
                }
                if let Err(err) = profile.validate() {
                    emit(RuntimeEvent::Error {
                        envelope,
                        context: "save_server_profile".to_string(),
                        message: redact_secret_text(&err.to_string()),
                    });
                    return;
                }
                self.profiles
                    .insert(profile.profile_id.clone(), profile.clone());
                emit(RuntimeEvent::ServerProfileSaved { envelope, profile });
            }
            RuntimeCommand::DeleteServerProfile {
                envelope,
                profile_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "delete_server_profile".to_string(),
                    });
                    return;
                }
                self.profiles.remove(&profile_id);
                if let Some(ref store) = self.secret_store {
                    for base in [
                        SECRET_KEY_SESSION_COOKIE,
                        SECRET_KEY_CSRF_TOKEN,
                        SECRET_KEY_BEARER_TOKEN,
                    ] {
                        if let Ok(scoped) = scoped_secret_key(&profile_id, base) {
                            let _ = store.delete(&scoped);
                        }
                    }
                }
                if self.active_profile_id.as_deref() == Some(profile_id.as_str()) {
                    self.cancel_all_streams();
                    self.client = None;
                    self.active_profile_id = None;
                }
                emit(RuntimeEvent::ServerProfileDeleted {
                    envelope,
                    profile_id,
                });
            }
            RuntimeCommand::SwitchServerProfile {
                envelope,
                profile_id,
                credentials,
            } => {
                let Some(mut profile) = self.profiles.get(&profile_id).cloned() else {
                    emit(RuntimeEvent::Error {
                        envelope,
                        context: "switch_server_profile".to_string(),
                        message: format!("unknown server profile '{profile_id}'"),
                    });
                    return;
                };
                // Clean teardown of previous SSE/WSS streams and active client without purging
                // other profiles' isolated credentials in the shared SecretStore.
                self.cancel_all_streams();
                self.client = None;
                self.active_envelope = envelope.clone();

                let tls_policy = match profile.explicit_ca_pem_path.as_deref() {
                    Some(ca_path) if !ca_path.trim().is_empty() => match std::fs::read(ca_path) {
                        Ok(pem_bytes) => TlsTrustPolicy::ExplicitCaPem { pem_bytes },
                        Err(err) => {
                            emit(RuntimeEvent::Error {
                                envelope,
                                context: "switch_server_profile".to_string(),
                                message: format!(
                                    "failed to read explicit CA PEM: {}",
                                    redact_secret_text(&err.to_string())
                                ),
                            });
                            return;
                        }
                    },
                    _ => TlsTrustPolicy::SystemRoots,
                };

                let has_explicit_creds =
                    credentials.bearer_token.is_some() || credentials.cookie.is_some();

                match build_runtime_client_with_options(
                    &profile.canonical_origin,
                    credentials.bearer_token,
                    credentials.cookie,
                    credentials.csrf_token,
                    self.secret_store.clone(),
                    tls_policy,
                    Some(profile.profile_id.clone()),
                ) {
                    Ok(client) => {
                        if !has_explicit_creds {
                            let _ = client.restore_credentials_from_store();
                        }
                        self.client = Some(Arc::new(client));
                        self.active_profile_id = Some(profile.profile_id.clone());
                        profile.connection_state = ServerConnectionState::Connecting;
                        if let Some(acct) = envelope.scope.account_id.clone() {
                            profile.account_id = Some(acct);
                        }
                        self.profiles
                            .insert(profile.profile_id.clone(), profile.clone());
                        emit(RuntimeEvent::ServerProfileSwitched { envelope, profile });
                    }
                    Err(err) => {
                        emit(RuntimeEvent::Error {
                            envelope,
                            context: "switch_server_profile".to_string(),
                            message: redact_secret_text(&err.to_string()),
                        });
                    }
                }
            }
            RuntimeCommand::UpdateActiveEnvelope { envelope } => {
                self.set_active_envelope(envelope);
            }
            RuntimeCommand::CloseChannelSse => {
                self.cancel_sse_stream();
            }
            RuntimeCommand::CloseObserveStream => {
                self.cancel_observe_stream();
                emit(RuntimeEvent::ObserveAction {
                    envelope: self.active_envelope.clone(),
                    action: Box::new(Action::BrowserObserveFreshnessChanged {
                        session_epoch: self.active_envelope.session_epoch,
                        freshness: ObserveFreshness::Disconnected,
                    }),
                });
            }
            RuntimeCommand::SetObserveVisible { visible } => {
                if let Some(ctrl) = &self.active_observe_control {
                    ctrl.set_visible(visible);
                }
                emit(RuntimeEvent::ObserveAction {
                    envelope: self.active_envelope.clone(),
                    action: Box::new(Action::AppVisibilityChanged { visible }),
                });
            }
            RuntimeCommand::RefreshRemoteDevices { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "refresh_remote_devices".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::FetchRemoteDevices {
                    session_epoch: envelope.session_epoch,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::FetchRemoteDeviceDetail {
                envelope,
                device_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "fetch_remote_device_detail".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::FetchRemoteDeviceDetail {
                    session_epoch: envelope.session_epoch,
                    device_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::StartRemoteDevicePairing {
                envelope,
                display_name,
                origin,
                device_id,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "start_remote_device_pairing".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::StartRemoteDevicePairing {
                    session_epoch: envelope.session_epoch,
                    display_name,
                    origin,
                    device_id,
                    idempotency_key,
                    logical_op_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::ApproveRemoteDevicePairing {
                envelope,
                pairing_id,
                verification_code,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "approve_remote_device_pairing".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::ApproveRemoteDevicePairing {
                    session_epoch: envelope.session_epoch,
                    pairing_id,
                    verification_code,
                    idempotency_key,
                    logical_op_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::ControlRemoteDevice {
                envelope,
                device_id,
                control,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: control.operation_name().to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::ControlRemoteDevice {
                    session_epoch: envelope.session_epoch,
                    device_id,
                    control,
                    idempotency_key,
                    logical_op_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::UpdateRemoteDeviceConsent {
                envelope,
                device_id,
                capability_kind,
                granted,
                target_scope_json,
                ttl_seconds,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "update_remote_device_consent".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::UpdateRemoteDeviceConsent {
                    session_epoch: envelope.session_epoch,
                    device_id,
                    capability_kind,
                    granted,
                    target_scope_json,
                    ttl_seconds,
                    idempotency_key,
                    logical_op_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::SubmitRemoteDeviceTask {
                envelope,
                request,
                idempotency_key,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "submit_remote_device_task".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::SubmitRemoteDeviceTask {
                    session_epoch: envelope.session_epoch,
                    request,
                    idempotency_key,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::ExecuteEffect { effect } => match self.execute_effect(effect) {
                EffectExecutionReport::Executed {
                    envelope,
                    actions,
                    events,
                } => {
                    for action in actions {
                        emit(RuntimeEvent::CoreAction {
                            envelope: envelope.clone(),
                            action: Box::new(action),
                        });
                    }
                    for ev in events {
                        emit(ev);
                    }
                }
                EffectExecutionReport::RequiresHostBridge(effect) => {
                    emit(RuntimeEvent::HostBridgeRequired {
                        envelope: self.active_envelope.clone(),
                        effect,
                    });
                }
                EffectExecutionReport::StaleDiscarded {
                    active_envelope,
                    effect_name,
                    ..
                } => {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope: active_envelope,
                        context: effect_name.to_string(),
                    });
                }
                EffectExecutionReport::Failed {
                    envelope,
                    context,
                    message,
                    actions,
                    events,
                } => {
                    for action in actions {
                        emit(RuntimeEvent::CoreAction {
                            envelope: envelope.clone(),
                            action: Box::new(action),
                        });
                    }
                    if events.is_empty() {
                        emit(RuntimeEvent::Error {
                            envelope,
                            context,
                            message,
                        });
                    } else {
                        for ev in events {
                            emit(ev);
                        }
                    }
                }
            },
            RuntimeCommand::ConnectAndSync {
                envelope,
                server_url,
                credentials,
            } => {
                self.set_active_envelope(envelope.clone());
                match build_runtime_client(
                    &server_url,
                    credentials.bearer_token,
                    credentials.cookie,
                    credentials.csrf_token,
                ) {
                    Ok(c) => {
                        let c = Arc::new(c);
                        match perform_full_sync(&c) {
                            Ok(payload) => {
                                let synced_env = self.envelope_for_sync(&envelope, &payload);
                                self.client = Some(c);
                                self.active_envelope = synced_env.clone();
                                emit(RuntimeEvent::LiveSyncCompleted {
                                    envelope: synced_env,
                                    payload: Box::new(payload),
                                });
                            }
                            Err(SyncFailure::Unauthenticated(reason)) => {
                                self.client = Some(c);
                                emit(RuntimeEvent::Unauthenticated { envelope, reason });
                            }
                            Err(SyncFailure::Transport(err)) => {
                                emit(RuntimeEvent::Error {
                                    envelope,
                                    context: "sync".to_string(),
                                    message: redact_secret_text(&err.to_string()),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        emit(RuntimeEvent::Error {
                            envelope,
                            context: "connect".to_string(),
                            message: redact_secret_text(&err.to_string()),
                        });
                    }
                }
            }
            RuntimeCommand::Login {
                envelope,
                server_url,
                token,
                ttl_seconds,
            } => {
                self.set_active_envelope(envelope.clone());
                match build_runtime_client(&server_url, None, None, None) {
                    Ok(c) => {
                        let c = Arc::new(c);
                        let req = LoginRequestDto { token, ttl_seconds };
                        match c.create_session(&req) {
                            Ok(_) => match perform_full_sync(&c) {
                                Ok(payload) => {
                                    let synced_env = self.envelope_for_sync(&envelope, &payload);
                                    self.client = Some(c);
                                    self.active_envelope = synced_env.clone();
                                    emit(RuntimeEvent::LiveSyncCompleted {
                                        envelope: synced_env,
                                        payload: Box::new(payload),
                                    });
                                }
                                Err(SyncFailure::Unauthenticated(reason)) => {
                                    emit(RuntimeEvent::Unauthenticated { envelope, reason });
                                }
                                Err(SyncFailure::Transport(err)) => {
                                    emit(RuntimeEvent::Error {
                                        envelope,
                                        context: "login_sync".to_string(),
                                        message: redact_secret_text(&err.to_string()),
                                    });
                                }
                            },
                            Err(err) => {
                                emit(RuntimeEvent::Unauthenticated {
                                    envelope,
                                    reason: redact_secret_text(&err.to_string()),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        emit(RuntimeEvent::Error {
                            envelope,
                            context: "login".to_string(),
                            message: redact_secret_text(&err.to_string()),
                        });
                    }
                }
            }
            RuntimeCommand::ValidateSession { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "validate_session".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| c.get_auth_session()) {
                    Ok(session) => {
                        if session.authenticated {
                            emit(RuntimeEvent::SessionValidated { envelope, session });
                        } else {
                            emit(RuntimeEvent::Unauthenticated {
                                envelope,
                                reason: "Session is not authenticated".to_string(),
                            });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "validate_session", e),
                }
            }
            RuntimeCommand::Logout { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "logout".to_string(),
                    });
                    return;
                }
                self.cancel_all_streams();
                if let Some(c) = &self.client {
                    let _ = c.logout();
                    c.purge_credentials();
                }
                emit(RuntimeEvent::LoggedOut { envelope });
            }
            RuntimeCommand::FetchModels { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "fetch_models".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| fetch_model_catalog(&c)) {
                    Ok(catalog) => emit(RuntimeEvent::ModelsLoaded { envelope, catalog }),
                    Err(e) => emit_transport_error(emit, envelope, "fetch_models", e),
                }
            }
            RuntimeCommand::ListSpaces { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_spaces".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| c.list_spaces()) {
                    Ok(spaces) => emit(RuntimeEvent::SpacesLoaded { envelope, spaces }),
                    Err(e) => emit_transport_error(emit, envelope, "list_spaces", e),
                }
            }
            RuntimeCommand::CreateSpace {
                envelope,
                name,
                description,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_space".to_string(),
                    });
                    return;
                }
                let req = CreateSpaceRequest {
                    name,
                    description,
                    ..Default::default()
                };
                match self.require_client().and_then(|c| c.create_space(&req)) {
                    Ok(resp) => emit(RuntimeEvent::SpaceCreated {
                        envelope,
                        space: resp.space,
                        default_channel: resp.default_channel,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "create_space", e),
                }
            }
            RuntimeCommand::UpdateSpace {
                envelope,
                space_id,
                name,
                pinned,
                archived,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "update_space".to_string(),
                    });
                    return;
                }
                let req = UpdateSpaceRequest {
                    name,
                    pinned,
                    archived,
                    ..Default::default()
                };
                match self.require_client() {
                    Ok(c) => {
                        if let Err(e) = c.update_space(&space_id, &req) {
                            emit_transport_error(emit, envelope, "update_space", e);
                        } else if let Ok(spaces) = c.list_spaces() {
                            emit(RuntimeEvent::SpacesLoaded { envelope, spaces });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "update_space", e),
                }
            }
            RuntimeCommand::DeleteSpace { envelope, space_id } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "delete_space".to_string(),
                    });
                    return;
                }
                match self.require_client() {
                    Ok(c) => {
                        if let Err(e) = c.delete_space(&space_id) {
                            emit_transport_error(emit, envelope, "delete_space", e);
                        } else if let Ok(spaces) = c.list_spaces() {
                            emit(RuntimeEvent::SpacesLoaded { envelope, spaces });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "delete_space", e),
                }
            }
            RuntimeCommand::ListSpaceChannels { envelope, space_id } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_space_channels".to_string(),
                    });
                    return;
                }
                match self
                    .require_client()
                    .and_then(|c| c.list_space_channels(&space_id))
                {
                    Ok(channels) => emit(RuntimeEvent::ChannelsLoaded {
                        envelope,
                        space_id,
                        channels,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "list_space_channels", e),
                }
            }
            RuntimeCommand::CreateSpaceChannel {
                envelope,
                space_id,
                name,
                description,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_space_channel".to_string(),
                    });
                    return;
                }
                let req = CreateChannelRequest {
                    name,
                    kind: Some("text".to_string()),
                    description,
                };
                match self
                    .require_client()
                    .and_then(|c| c.create_space_channel(&space_id, &req))
                {
                    Ok(channel) => emit(RuntimeEvent::ChannelCreated {
                        envelope,
                        space_id,
                        channel,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "create_space_channel", e),
                }
            }
            RuntimeCommand::UpdateChannel {
                envelope,
                space_id,
                channel_id,
                name,
                pinned,
                archived,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "update_channel".to_string(),
                    });
                    return;
                }
                let req = UpdateChannelRequest {
                    name,
                    pinned,
                    archived,
                    ..Default::default()
                };
                match self.require_client() {
                    Ok(c) => {
                        if let Err(e) = c.update_channel(&channel_id, &req) {
                            emit_transport_error(emit, envelope, "update_channel", e);
                        } else if let Ok(channels) = c.list_space_channels(&space_id) {
                            emit(RuntimeEvent::ChannelsLoaded {
                                envelope,
                                space_id,
                                channels,
                            });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "update_channel", e),
                }
            }
            RuntimeCommand::DeleteChannel {
                envelope,
                space_id,
                channel_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "delete_channel".to_string(),
                    });
                    return;
                }
                match self.require_client() {
                    Ok(c) => {
                        if let Err(e) = c.delete_channel(&channel_id) {
                            emit_transport_error(emit, envelope, "delete_channel", e);
                        } else if let Ok(channels) = c.list_space_channels(&space_id) {
                            emit(RuntimeEvent::ChannelsLoaded {
                                envelope,
                                space_id,
                                channels,
                            });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "delete_channel", e),
                }
            }
            RuntimeCommand::ListPersonalChats { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_chats".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| c.list_chats()) {
                    Ok(chats) => emit(RuntimeEvent::PersonalChatsLoaded { envelope, chats }),
                    Err(e) => emit_transport_error(emit, envelope, "list_chats", e),
                }
            }
            RuntimeCommand::CreatePersonalChat { envelope, title } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_chat".to_string(),
                    });
                    return;
                }
                let req = CreatePersonalChatRequest {
                    title,
                    ..Default::default()
                };
                match self.require_client().and_then(|c| c.create_chat(&req)) {
                    Ok(chat) => emit(RuntimeEvent::PersonalChatCreated { envelope, chat }),
                    Err(e) => emit_transport_error(emit, envelope, "create_chat", e),
                }
            }
            RuntimeCommand::UpdatePersonalChat {
                envelope,
                chat_id,
                title,
                pinned,
                archived,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "update_chat".to_string(),
                    });
                    return;
                }
                let req = UpdatePersonalChatRequest {
                    title,
                    pinned,
                    archived,
                    ..Default::default()
                };
                match self.require_client() {
                    Ok(c) => {
                        if let Err(e) = c.update_chat(&chat_id, &req) {
                            emit_transport_error(emit, envelope, "update_chat", e);
                        } else if let Ok(chats) = c.list_chats() {
                            emit(RuntimeEvent::PersonalChatsLoaded { envelope, chats });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "update_chat", e),
                }
            }
            RuntimeCommand::DeletePersonalChat { envelope, chat_id } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "delete_chat".to_string(),
                    });
                    return;
                }
                match self.require_client() {
                    Ok(c) => {
                        if let Err(e) = c.delete_chat(&chat_id) {
                            emit_transport_error(emit, envelope, "delete_chat", e);
                        } else if let Ok(chats) = c.list_chats() {
                            emit(RuntimeEvent::PersonalChatsLoaded { envelope, chats });
                        }
                    }
                    Err(e) => emit_transport_error(emit, envelope, "delete_chat", e),
                }
            }
            RuntimeCommand::FetchChannelMessagesPage {
                envelope,
                channel_id,
                thread_id,
                before,
                after,
                limit,
                preserve_older,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_messages_page".to_string(),
                    });
                    return;
                }
                let query = MessagePageQuery {
                    before,
                    after,
                    limit: limit.or(Some(50)),
                };
                let res = self.require_client().and_then(|c| {
                    if let Some(tid) = thread_id.as_deref() {
                        c.list_thread_messages_page(tid, &query)
                    } else {
                        c.list_channel_messages_page(&channel_id, &query)
                    }
                });
                match res {
                    Ok(page) => emit(RuntimeEvent::MessagesPageLoaded {
                        envelope,
                        channel_id,
                        thread_id,
                        page,
                        preserve_older,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "list_messages_page", e),
                }
            }
            RuntimeCommand::SendChannelMessage {
                envelope,
                channel_id,
                thread_id,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "send_message".to_string(),
                    });
                    return;
                }
                let req = SendMessageRequest {
                    content,
                    model,
                    artifact_ids,
                    idempotency_key: Some(idempotency_key.clone()),
                    dispatch_task: Some(true),
                    reply_to_message_id: None,
                    referenced_channel_ids: Vec::new(),
                    referenced_message_ids: Vec::new(),
                };
                let res = self.require_client().and_then(|c| {
                    if let Some(tid) = thread_id.as_deref() {
                        c.send_thread_message(tid, &req)
                    } else {
                        c.send_channel_message(&channel_id, &req)
                    }
                });
                match res {
                    Ok(response) => emit(RuntimeEvent::MessageSent {
                        envelope,
                        channel_id,
                        response,
                        logical_op_id,
                    }),
                    Err(TransportError::OutcomeUnknown {
                        operation,
                        idempotency_key: key,
                        message,
                    }) => emit(RuntimeEvent::OperationOutcomeUnknown {
                        envelope,
                        operation,
                        logical_op_id: Some(logical_op_id),
                        idempotency_key: key.or(Some(idempotency_key)),
                        reason: message,
                    }),
                    Err(e) => emit(RuntimeEvent::MessageSendFailed {
                        envelope,
                        logical_op_id,
                        reason: redact_secret_text(&e.to_string()),
                    }),
                }
            }
            RuntimeCommand::CreatePersonalChatAndPostMessage {
                envelope,
                chat_id,
                channel_id,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_chat_and_post".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::CreatePersonalChatAndPostMessage {
                    session_epoch: envelope.session_epoch,
                    chat_id,
                    channel_id,
                    content,
                    model,
                    artifact_ids,
                    idempotency_key,
                    logical_op_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::OpenChannelSse {
                envelope,
                channel_id,
                thread_id,
                last_event_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "open_channel_sse".to_string(),
                    });
                    return;
                }
                self.cancel_sse_stream();
                let client = match self.require_client() {
                    Ok(c) => c,
                    Err(e) => {
                        emit_transport_error(emit, envelope, "open_channel_sse", e);
                        return;
                    }
                };
                let mut durable =
                    DurableSseState::new(envelope.revocation_epoch, SseReconnectPolicy::default());
                if let Some(id) = last_event_id {
                    durable = durable.with_cursor(id);
                }
                let cancel = durable.cancel_handle();
                self.active_sse_cancel = Some(Arc::clone(&cancel));
                match client.open_channel_sse(&channel_id, thread_id.as_deref(), None, durable) {
                    Ok(mut stream) => {
                        while !cancel.load(Ordering::SeqCst) {
                            match stream.next_frame() {
                                Ok(Some(frame)) => {
                                    if let Ok(parsed) = ChatSseEvent::from_frame(&frame)
                                        && let Some(incoming) =
                                            chat_sse_to_incoming_event(frame.id, parsed)
                                    {
                                        emit(RuntimeEvent::SseEvent {
                                            envelope: envelope.clone(),
                                            event: incoming,
                                        });
                                    }
                                }
                                Ok(None) | Err(_) => break,
                            }
                        }
                    }
                    Err(TransportError::CursorExpired410 { .. }) => emit(RuntimeEvent::SseStatus {
                        envelope,
                        status_code: 410,
                    }),
                    Err(TransportError::HttpStatus { status, .. }) => {
                        emit(RuntimeEvent::SseStatus {
                            envelope,
                            status_code: status,
                        });
                    }
                    Err(e) => emit_transport_error(emit, envelope, "open_channel_sse", e),
                }
            }
            RuntimeCommand::UploadAttachment {
                envelope,
                local_id,
                file_name,
                media_type,
                bytes,
                idempotency_key,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "upload_attachment".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| {
                    c.upload_attachment_bytes(&file_name, &media_type, &bytes, &idempotency_key)
                }) {
                    Ok(response) => emit(RuntimeEvent::AttachmentUploaded {
                        envelope,
                        local_id,
                        response,
                    }),
                    Err(e) => emit(RuntimeEvent::AttachmentUploadFailed {
                        envelope,
                        local_id,
                        reason: redact_secret_text(&e.to_string()),
                    }),
                }
            }
            RuntimeCommand::ListChannelThreads {
                envelope,
                channel_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_threads".to_string(),
                    });
                    return;
                }
                match self
                    .require_client()
                    .and_then(|c| c.list_channel_threads(&channel_id))
                {
                    Ok(threads) => emit(RuntimeEvent::ThreadsLoaded {
                        envelope,
                        channel_id,
                        threads,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "list_threads", e),
                }
            }
            RuntimeCommand::CreateThread {
                envelope,
                channel_id,
                title,
                root_message_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_thread".to_string(),
                    });
                    return;
                }
                let req = CreateThreadRequest {
                    title,
                    root_message_id,
                };
                match self
                    .require_client()
                    .and_then(|c| c.create_thread(&channel_id, &req))
                {
                    Ok(thread) => emit(RuntimeEvent::ThreadCreated {
                        envelope,
                        channel_id,
                        thread,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "create_thread", e),
                }
            }
            RuntimeCommand::ListNotes {
                envelope,
                scope_kind,
                scope_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_notes".to_string(),
                    });
                    return;
                }
                match self
                    .require_client()
                    .and_then(|c| c.list_notes(&scope_kind, &scope_id))
                {
                    Ok(notes) => emit(RuntimeEvent::NotesLoaded {
                        envelope,
                        scope_kind,
                        scope_id,
                        notes,
                    }),
                    Err(e) => emit_transport_error(emit, envelope, "list_notes", e),
                }
            }
            RuntimeCommand::CreateNote {
                envelope,
                scope_kind,
                scope_id,
                title,
                body,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_note".to_string(),
                    });
                    return;
                }
                let req = CreateNoteRequest {
                    scope_kind,
                    scope_id,
                    title,
                    body,
                };
                match self.require_client().and_then(|c| c.create_note(&req)) {
                    Ok(note) => emit(RuntimeEvent::NoteCreated { envelope, note }),
                    Err(e) => emit_transport_error(emit, envelope, "create_note", e),
                }
            }
            RuntimeCommand::UpdateNote {
                envelope,
                note_id,
                title,
                body,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "update_note".to_string(),
                    });
                    return;
                }
                let req = UpdateNoteRequest {
                    title,
                    body,
                    ..Default::default()
                };
                match self
                    .require_client()
                    .and_then(|c| c.update_note(&note_id, &req))
                {
                    Ok(note) => emit(RuntimeEvent::NoteUpdated { envelope, note }),
                    Err(e) => emit_transport_error(emit, envelope, "update_note", e),
                }
            }
            RuntimeCommand::DeleteNote { envelope, note_id } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "delete_note".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| c.delete_note(&note_id)) {
                    Ok(()) => emit(RuntimeEvent::NoteDeleted { envelope, note_id }),
                    Err(e) => emit_transport_error(emit, envelope, "delete_note", e),
                }
            }
            RuntimeCommand::RefreshActivity { envelope, filter } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "refresh_activity".to_string(),
                    });
                    return;
                }
                match self
                    .require_client()
                    .and_then(|c| c.get_activity(filter.as_deref(), Some(50)))
                {
                    Ok(activity) => emit(RuntimeEvent::ActivityRefreshed { envelope, activity }),
                    Err(e) => emit_transport_error(emit, envelope, "refresh_activity", e),
                }
            }
            RuntimeCommand::ListWatches { envelope } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "list_watches".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| c.list_watches()) {
                    Ok(watches) => emit(RuntimeEvent::WatchesLoaded { envelope, watches }),
                    Err(e) => emit_transport_error(emit, envelope, "list_watches", e),
                }
            }
            RuntimeCommand::CreateWatch { envelope, request } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "create_watch".to_string(),
                    });
                    return;
                }
                match self.require_client().and_then(|c| c.create_watch(&request)) {
                    Ok(watch) => emit(RuntimeEvent::WatchCreated { envelope, watch }),
                    Err(e) => emit_transport_error(emit, envelope, "create_watch", e),
                }
            }
            RuntimeCommand::ControlWatch {
                envelope,
                watch_id,
                action,
                idempotency_key,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "control_watch".to_string(),
                    });
                    return;
                }
                match self.require_client() {
                    Ok(c) => match c.control_watch(&watch_id, &action, Some(&idempotency_key)) {
                        Ok(_) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                emit(RuntimeEvent::ActivityRefreshed { envelope, activity });
                            }
                        }
                        Err(TransportError::OutcomeUnknown {
                            operation,
                            idempotency_key: key,
                            message,
                        }) => emit(RuntimeEvent::OperationOutcomeUnknown {
                            envelope,
                            operation,
                            logical_op_id: None,
                            idempotency_key: key.or(Some(idempotency_key)),
                            reason: message,
                        }),
                        Err(e) => emit_transport_error(emit, envelope, "control_watch", e),
                    },
                    Err(e) => emit_transport_error(emit, envelope, "control_watch", e),
                }
            }
            RuntimeCommand::DeleteWatch { envelope, watch_id } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "delete_watch".to_string(),
                    });
                    return;
                }
                match self.require_client() {
                    Ok(c) => match c.delete_watch(&watch_id) {
                        Ok(()) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                emit(RuntimeEvent::ActivityRefreshed { envelope, activity });
                            }
                        }
                        Err(e) => emit_transport_error(emit, envelope, "delete_watch", e),
                    },
                    Err(e) => emit_transport_error(emit, envelope, "delete_watch", e),
                }
            }
            RuntimeCommand::ControlTask {
                envelope,
                task_id,
                action,
                idempotency_key,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "control_task".to_string(),
                    });
                    return;
                }
                let req = TaskControlRequest {
                    instruction: None,
                    idempotency_key: idempotency_key.clone(),
                };
                match self.require_client() {
                    Ok(c) => match c.control_task(&task_id, &action, &req) {
                        Ok(_) => {
                            if let Ok(activity) = c.get_activity(Some("all"), Some(50)) {
                                emit(RuntimeEvent::ActivityRefreshed { envelope, activity });
                            }
                        }
                        Err(TransportError::OutcomeUnknown {
                            operation,
                            idempotency_key: key,
                            message,
                        }) => emit(RuntimeEvent::OperationOutcomeUnknown {
                            envelope,
                            operation,
                            logical_op_id: None,
                            idempotency_key: key.or(Some(idempotency_key)),
                            reason: message,
                        }),
                        Err(e) => emit_transport_error(emit, envelope, "control_task", e),
                    },
                    Err(e) => emit_transport_error(emit, envelope, "control_task", e),
                }
            }
            RuntimeCommand::SubmitApprovalDecision {
                envelope,
                approval_id,
                decision,
                request_sha256,
                record_version,
                goal_revision,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "approval_decision".to_string(),
                    });
                    return;
                }
                let report = self.execute_effect(Effect::PostApprovalDecision {
                    session_epoch: envelope.session_epoch,
                    approval_id,
                    decision,
                    request_sha256,
                    record_version,
                    goal_revision,
                    idempotency_key,
                    logical_op_id,
                });
                self.emit_report(report, emit);
            }
            RuntimeCommand::FetchArtifactPreview {
                envelope,
                artifact_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "artifact_preview".to_string(),
                    });
                    return;
                }
                let policy = self.artifact_policy;
                match self
                    .require_client()
                    .and_then(|c| fetch_artifact_preview(&c, &artifact_id, policy))
                {
                    Ok(disposition) => {
                        if let ArtifactPreviewDisposition::SafePreview {
                            ref artifact_id,
                            ref mime_type,
                            ref bytes,
                        } = disposition
                        {
                            emit(RuntimeEvent::CoreAction {
                                envelope: envelope.clone(),
                                action: Box::new(Action::ArtifactPreviewLoaded {
                                    session_epoch: envelope.session_epoch,
                                    artifact_id: artifact_id.clone(),
                                    mime_type: mime_type.clone(),
                                    bytes: bytes.clone(),
                                }),
                            });
                        }
                        emit(RuntimeEvent::ArtifactPreviewReady {
                            envelope,
                            disposition,
                        });
                    }
                    Err(e) => emit_transport_error(emit, envelope, "artifact_preview", e),
                }
            }
            RuntimeCommand::DownloadArtifact {
                envelope,
                artifact_id,
            } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "artifact_download".to_string(),
                    });
                    return;
                }
                let policy = self.artifact_policy;
                match self.require_client() {
                    Ok(c) => match fetch_artifact_download(&c, &artifact_id, policy) {
                        Ok(artifact) => {
                            emit(RuntimeEvent::ArtifactDownloaded { envelope, artifact });
                        }
                        Err(e) => emit(RuntimeEvent::Error {
                            envelope,
                            context: "artifact_download".to_string(),
                            message: redact_secret_text(&e.to_string()),
                        }),
                    },
                    Err(e) => emit_transport_error(emit, envelope, "artifact_download", e),
                }
            }
            RuntimeCommand::ExecuteStudio { envelope, command } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "studio".to_string(),
                    });
                    return;
                }
                match self.require_client() {
                    Ok(c) => match execute_studio_runtime_command(&c, &command) {
                        Ok(outcome) => emit(RuntimeEvent::StudioOutcome { envelope, outcome }),
                        Err(e) => emit(RuntimeEvent::Error {
                            envelope,
                            context: "studio".to_string(),
                            message: redact_secret_text(&e.to_string()),
                        }),
                    },
                    Err(e) => emit_transport_error(emit, envelope, "studio", e),
                }
            }
            RuntimeCommand::OpenObserveStream { envelope, request } => {
                if self.is_envelope_stale(&envelope) {
                    emit(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "observe_ws".to_string(),
                    });
                    return;
                }
                self.cancel_observe_stream();
                if let Err(err) = prepare_observe_handshake(self.observe_policy, &request) {
                    emit(RuntimeEvent::ObserveAction {
                        envelope: envelope.clone(),
                        action: Box::new(Action::BrowserObserveFreshnessChanged {
                            session_epoch: envelope.session_epoch,
                            freshness: ObserveFreshness::Disconnected,
                        }),
                    });
                    emit(RuntimeEvent::ObserveRejected {
                        envelope,
                        reason: redact_secret_text(&err.to_string()),
                    });
                    return;
                }

                let control = ObserveStreamControl::new();
                self.active_observe_control = Some(control.clone());

                #[cfg(feature = "allow-loopback-http")]
                {
                    if let Err(err) = stream_loopback_observe_ws(
                        self.observe_policy,
                        &request,
                        envelope.session_epoch,
                        &control,
                        |action| {
                            emit(RuntimeEvent::ObserveAction {
                                envelope: envelope.clone(),
                                action: Box::new(action),
                            });
                        },
                    ) {
                        emit(RuntimeEvent::ObserveRejected {
                            envelope,
                            reason: redact_secret_text(&err.to_string()),
                        });
                    }
                }
                #[cfg(not(feature = "allow-loopback-http"))]
                {
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        if let Err(err) = stream_observe_ws_production(
                            self.observe_policy,
                            &request,
                            envelope.session_epoch,
                            &control,
                            None,
                            None,
                            |action| {
                                emit(RuntimeEvent::ObserveAction {
                                    envelope: envelope.clone(),
                                    action: Box::new(action),
                                });
                            },
                        ) {
                            emit(RuntimeEvent::ObserveRejected {
                                envelope,
                                reason: redact_secret_text(&err.to_string()),
                            });
                        }
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        emit(RuntimeEvent::ObserveRejected {
                            envelope,
                            reason: "WASM uses browser WebSocket bridge".to_string(),
                        });
                    }
                }
            }
        }
    }

    fn emit_report<F>(&self, report: EffectExecutionReport, emit: &mut F)
    where
        F: FnMut(RuntimeEvent),
    {
        match report {
            EffectExecutionReport::Executed {
                envelope,
                actions,
                events,
            } => {
                for action in actions {
                    emit(RuntimeEvent::CoreAction {
                        envelope: envelope.clone(),
                        action: Box::new(action),
                    });
                }
                for ev in events {
                    emit(ev);
                }
            }
            EffectExecutionReport::RequiresHostBridge(effect) => {
                emit(RuntimeEvent::HostBridgeRequired {
                    envelope: self.active_envelope.clone(),
                    effect,
                });
            }
            EffectExecutionReport::StaleDiscarded {
                active_envelope,
                effect_name,
                ..
            } => {
                emit(RuntimeEvent::StaleDiscarded {
                    envelope: active_envelope,
                    context: effect_name.to_string(),
                });
            }
            EffectExecutionReport::Failed {
                envelope,
                context,
                message,
                actions,
                events,
            } => {
                for action in actions {
                    emit(RuntimeEvent::CoreAction {
                        envelope: envelope.clone(),
                        action: Box::new(action),
                    });
                }
                if events.is_empty() {
                    emit(RuntimeEvent::Error {
                        envelope,
                        context,
                        message,
                    });
                } else {
                    for ev in events {
                        emit(ev);
                    }
                }
            }
        }
    }
}

fn emit_transport_error<F>(
    emit: &mut F,
    envelope: RuntimeScopeEnvelope,
    context: &str,
    err: TransportError,
) where
    F: FnMut(RuntimeEvent),
{
    match err {
        TransportError::HttpStatus {
            status: 401 | 403,
            message,
            ..
        } => emit(RuntimeEvent::Unauthenticated {
            envelope,
            reason: redact_secret_text(&message),
        }),
        other => emit(RuntimeEvent::Error {
            envelope,
            context: context.to_string(),
            message: redact_secret_text(&other.to_string()),
        }),
    }
}

/// Optional OS-independent wakeup hook invoked after each emitted [`RuntimeEvent`]
/// (e.g. `ctx.request_repaint()` on egui or JNI/FFI callback on Android/iOS).
pub type WakeupCallback = Arc<dyn Fn() + Send + Sync>;

/// Non-blocking background worker owning a [`RuntimeExecutor`].
///
/// Long-running SSE and Observe streams run on dedicated child threads so the
/// main command loop stays responsive to `CloseChannelSse`, `CloseObserveStream`,
/// and `Shutdown`.
pub struct RuntimeWorker {
    cmd_tx: Sender<RuntimeCommand>,
    event_rx: Receiver<RuntimeEvent>,
    worker_handle: Option<JoinHandle<()>>,
}

impl RuntimeWorker {
    #[must_use]
    pub fn spawn(wakeup: Option<WakeupCallback>) -> Self {
        Self::spawn_with_policies(ArtifactPolicy::default(), ObservePolicy::default(), wakeup)
    }

    #[must_use]
    pub fn spawn_with_policies(
        artifact_policy: ArtifactPolicy,
        observe_policy: ObservePolicy,
        wakeup: Option<WakeupCallback>,
    ) -> Self {
        Self::spawn_with_options(
            artifact_policy,
            observe_policy,
            SseReconnectPolicy::default(),
            None,
            wakeup,
        )
    }

    #[must_use]
    pub fn spawn_with_options(
        artifact_policy: ArtifactPolicy,
        observe_policy: ObservePolicy,
        sse_reconnect_policy: SseReconnectPolicy,
        secret_store: Option<Arc<dyn SecretStore>>,
        wakeup: Option<WakeupCallback>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<RuntimeCommand>();
        let (event_tx, event_rx) = mpsc::channel::<RuntimeEvent>();
        let worker_handle = thread::spawn(move || {
            run_worker_loop(
                cmd_rx,
                event_tx,
                artifact_policy,
                observe_policy,
                sse_reconnect_policy,
                secret_store,
                wakeup,
            );
        });
        Self {
            cmd_tx,
            event_rx,
            worker_handle: Some(worker_handle),
        }
    }

    pub fn send(&self, cmd: RuntimeCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    #[must_use]
    pub fn try_recv_events(&self) -> Vec<RuntimeEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.event_rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

impl Drop for RuntimeWorker {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(RuntimeCommand::Shutdown);
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}

fn notify(wakeup: &Option<WakeupCallback>) {
    if let Some(cb) = wakeup {
        cb();
    }
}

fn run_worker_loop(
    cmd_rx: Receiver<RuntimeCommand>,
    event_tx: Sender<RuntimeEvent>,
    artifact_policy: ArtifactPolicy,
    observe_policy: ObservePolicy,
    sse_reconnect_policy: SseReconnectPolicy,
    secret_store: Option<Arc<dyn SecretStore>>,
    wakeup: Option<WakeupCallback>,
) {
    let mut executor = RuntimeExecutor::new();
    executor.set_artifact_policy(artifact_policy);
    executor.set_observe_policy(observe_policy);
    executor.set_sse_reconnect_policy(sse_reconnect_policy);
    executor.set_secret_store(secret_store);

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            RuntimeCommand::Shutdown => {
                executor.cancel_all_streams();
                break;
            }
            RuntimeCommand::OpenChannelSse {
                envelope,
                channel_id,
                thread_id,
                last_event_id,
            } => {
                if executor.is_envelope_stale(&envelope) {
                    let _ = event_tx.send(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "open_channel_sse".to_string(),
                    });
                    notify(&wakeup);
                    continue;
                }
                executor.cancel_sse_stream();
                let Some(client) = executor.client().cloned() else {
                    let _ = event_tx.send(RuntimeEvent::Error {
                        envelope,
                        context: "open_channel_sse".to_string(),
                        message: "runtime client is not connected".to_string(),
                    });
                    notify(&wakeup);
                    continue;
                };
                let policy = executor.sse_reconnect_policy().clone();
                let max_attempts = policy.max_attempts;
                let mut durable = DurableSseState::new(envelope.revocation_epoch, policy);
                if let Some(id) = last_event_id {
                    durable = durable.with_cursor(id);
                }
                let cancel = durable.cancel_handle();
                let signal = Arc::new(SseControlSignal::new());
                executor.active_sse_cancel = Some(Arc::clone(&cancel));
                executor.active_sse_signal = Some(Arc::clone(&signal));
                let tx = event_tx.clone();
                let wk = wakeup.clone();

                thread::spawn(move || {
                    const IDLE_EOF_BASE_MS: u64 = 150;
                    const IDLE_EOF_MAX_MS: u64 = 3_000;
                    let mut consecutive_idle_eofs: u32 = 0;
                    let mut seen_reset_seq = signal.current_reset_seq();
                    let mut jitter_seed =
                        envelope.session_epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15);

                    while !cancel.load(Ordering::SeqCst) {
                        let cur_seq = signal.current_reset_seq();
                        if cur_seq != seen_reset_seq {
                            seen_reset_seq = cur_seq;
                            durable.reset_attempts();
                            consecutive_idle_eofs = 0;
                        }
                        let state_snap = durable.clone();
                        match client.open_channel_sse(
                            &channel_id,
                            thread_id.as_deref(),
                            None,
                            state_snap,
                        ) {
                            Ok(mut stream) => {
                                let mut disconnect_reason: Option<SseDisconnectReason> = None;
                                let mut saw_frame = false;
                                while !cancel.load(Ordering::SeqCst) {
                                    match stream.next_frame() {
                                        Ok(Some(frame)) => {
                                            saw_frame = true;
                                            consecutive_idle_eofs = 0;
                                            if let Ok(parsed) = ChatSseEvent::from_frame(&frame)
                                                && let Some(incoming) =
                                                    chat_sse_to_incoming_event(frame.id, parsed)
                                            {
                                                let _ = tx.send(RuntimeEvent::SseEvent {
                                                    envelope: envelope.clone(),
                                                    event: incoming,
                                                });
                                                notify(&wk);
                                            }
                                        }
                                        Ok(None) => {
                                            disconnect_reason =
                                                Some(SseDisconnectReason::EndOfStream);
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
                                        durable.reset_attempts();
                                        let delay_ms = if saw_frame {
                                            IDLE_EOF_BASE_MS
                                        } else {
                                            let shift = consecutive_idle_eofs.min(5);
                                            consecutive_idle_eofs =
                                                consecutive_idle_eofs.saturating_add(1);
                                            (IDLE_EOF_BASE_MS.saturating_mul(1u64 << shift))
                                                .min(IDLE_EOF_MAX_MS)
                                        };
                                        match signal.wait_backoff(
                                            delay_ms,
                                            &cancel,
                                            &mut seen_reset_seq,
                                        ) {
                                            Ok(true) => {
                                                durable.reset_attempts();
                                                consecutive_idle_eofs = 0;
                                            }
                                            Ok(false) => {}
                                            Err(()) => break,
                                        }
                                    }
                                    Some(SseDisconnectReason::CursorExpired410) => {
                                        let _ = tx.send(RuntimeEvent::SseStatus {
                                            envelope: envelope.clone(),
                                            status_code: 410,
                                        });
                                        notify(&wk);
                                        break;
                                    }
                                    Some(SseDisconnectReason::Unauthorized)
                                    | Some(SseDisconnectReason::RevocationEpochAdvanced {
                                        ..
                                    }) => {
                                        let _ = tx.send(RuntimeEvent::SseStatus {
                                            envelope: envelope.clone(),
                                            status_code: 401,
                                        });
                                        notify(&wk);
                                        break;
                                    }
                                    Some(SseDisconnectReason::Cancelled) => break,
                                    Some(reason) if reason.should_auto_reconnect() => {
                                        jitter_seed = jitter_seed.wrapping_add(1);
                                        let Some(delay_ms) = durable.next_backoff_ms(jitter_seed)
                                        else {
                                            let _ = tx.send(RuntimeEvent::SseReconnectExhausted {
                                                envelope: envelope.clone(),
                                                channel_id: channel_id.clone(),
                                                attempts: max_attempts,
                                                last_error: Some(format!("{reason:?}")),
                                            });
                                            notify(&wk);
                                            break;
                                        };
                                        match signal.wait_backoff(
                                            delay_ms,
                                            &cancel,
                                            &mut seen_reset_seq,
                                        ) {
                                            Ok(true) => {
                                                durable.reset_attempts();
                                                consecutive_idle_eofs = 0;
                                            }
                                            Ok(false) => {}
                                            Err(()) => break,
                                        }
                                    }
                                    Some(_) => break,
                                }
                            }
                            Err(TransportError::CursorExpired410 { .. }) => {
                                let _ = tx.send(RuntimeEvent::SseStatus {
                                    envelope: envelope.clone(),
                                    status_code: 410,
                                });
                                notify(&wk);
                                break;
                            }
                            Err(TransportError::HttpStatus {
                                status, message, ..
                            }) => {
                                let _ = tx.send(RuntimeEvent::SseStatus {
                                    envelope: envelope.clone(),
                                    status_code: status,
                                });
                                notify(&wk);
                                if status == 401 || status == 403 || status == 404 || status == 410
                                {
                                    break;
                                }
                                jitter_seed = jitter_seed.wrapping_add(1);
                                let Some(delay_ms) = durable.next_backoff_ms(jitter_seed) else {
                                    let _ = tx.send(RuntimeEvent::SseReconnectExhausted {
                                        envelope: envelope.clone(),
                                        channel_id: channel_id.clone(),
                                        attempts: max_attempts,
                                        last_error: Some(format!(
                                            "HTTP {status}: {}",
                                            redact_secret_text(&message)
                                        )),
                                    });
                                    notify(&wk);
                                    break;
                                };
                                match signal.wait_backoff(delay_ms, &cancel, &mut seen_reset_seq) {
                                    Ok(true) => {
                                        durable.reset_attempts();
                                        consecutive_idle_eofs = 0;
                                    }
                                    Ok(false) => {}
                                    Err(()) => break,
                                }
                            }
                            Err(err) => {
                                jitter_seed = jitter_seed.wrapping_add(1);
                                let Some(delay_ms) = durable.next_backoff_ms(jitter_seed) else {
                                    let _ = tx.send(RuntimeEvent::SseReconnectExhausted {
                                        envelope: envelope.clone(),
                                        channel_id: channel_id.clone(),
                                        attempts: max_attempts,
                                        last_error: Some(redact_secret_text(&err.to_string())),
                                    });
                                    notify(&wk);
                                    break;
                                };
                                match signal.wait_backoff(delay_ms, &cancel, &mut seen_reset_seq) {
                                    Ok(true) => {
                                        durable.reset_attempts();
                                        consecutive_idle_eofs = 0;
                                    }
                                    Ok(false) => {}
                                    Err(()) => break,
                                }
                            }
                        }
                    }
                });
            }
            RuntimeCommand::OpenObserveStream { envelope, request } => {
                if executor.is_envelope_stale(&envelope) {
                    let _ = event_tx.send(RuntimeEvent::StaleDiscarded {
                        envelope,
                        context: "observe_ws".to_string(),
                    });
                    notify(&wakeup);
                    continue;
                }
                executor.cancel_observe_stream();
                if let Err(err) = prepare_observe_handshake(executor.observe_policy(), &request) {
                    let _ = event_tx.send(RuntimeEvent::ObserveAction {
                        envelope: envelope.clone(),
                        action: Box::new(Action::BrowserObserveFreshnessChanged {
                            session_epoch: envelope.session_epoch,
                            freshness: ObserveFreshness::Disconnected,
                        }),
                    });
                    let _ = event_tx.send(RuntimeEvent::ObserveRejected {
                        envelope,
                        reason: redact_secret_text(&err.to_string()),
                    });
                    notify(&wakeup);
                    continue;
                }

                let control = ObserveStreamControl::new();
                executor.active_observe_control = Some(control.clone());
                let policy = executor.observe_policy();
                let tx = event_tx.clone();
                let wk = wakeup.clone();

                #[cfg(feature = "allow-loopback-http")]
                thread::spawn(move || {
                    if let Err(err) = stream_loopback_observe_ws(
                        policy,
                        &request,
                        envelope.session_epoch,
                        &control,
                        |action| {
                            let _ = tx.send(RuntimeEvent::ObserveAction {
                                envelope: envelope.clone(),
                                action: Box::new(action),
                            });
                            notify(&wk);
                        },
                    ) {
                        let _ = tx.send(RuntimeEvent::ObserveRejected {
                            envelope,
                            reason: redact_secret_text(&err.to_string()),
                        });
                        notify(&wk);
                    }
                });

                #[cfg(not(feature = "allow-loopback-http"))]
                {
                    #[cfg(not(target_arch = "wasm32"))]
                    thread::spawn(move || {
                        if let Err(err) = stream_observe_ws_production(
                            policy,
                            &request,
                            envelope.session_epoch,
                            &control,
                            None,
                            None,
                            |action| {
                                let _ = tx.send(RuntimeEvent::ObserveAction {
                                    envelope: envelope.clone(),
                                    action: Box::new(action),
                                });
                                notify(&wk);
                            },
                        ) {
                            let _ = tx.send(RuntimeEvent::ObserveRejected {
                                envelope,
                                reason: redact_secret_text(&err.to_string()),
                            });
                            notify(&wk);
                        }
                    });
                    #[cfg(target_arch = "wasm32")]
                    {
                        let _ = (policy, control);
                        let _ = tx.send(RuntimeEvent::ObserveRejected {
                            envelope,
                            reason: "WASM uses browser WebSocket bridge".to_string(),
                        });
                        notify(&wk);
                    }
                }
            }
            other => {
                let tx = &event_tx;
                let wk = &wakeup;
                executor.execute_command(other, &mut |ev| {
                    let _ = tx.send(ev);
                    notify(wk);
                });
            }
        }
    }
}
