//! Non-blocking background transport worker (`std::thread` + `std::sync::mpsc`)
//! backed by `client_transport::ProductClient` for real Spaces V8 backend communication.
//!
//! Security & Memory Invariants (R8 B-01/B-02/B-03):
//! - Every command and event carries a [`TransportIdentityEnvelope`] (`SessionInstanceId`,
//!   `TransportInstanceId`, `session_generation`, `canonical_origin`) so `A -> B -> A` origin
//!   switches and stale async worker replies can never contaminate active state.
//! - SAF attachment uploads stream in bounded chunks (<= 1 MiB) using incremental FIPS 180-4
//!   [`StreamingSha256`] and `upload_attachment_init` -> `upload_attachment_chunk` ->
//!   `upload_attachment_complete`, never buffering entire 25 MiB files in heap or duplicating Base64.
//! - Canonical Backend routes are sourced from [`client_transport::routes`].

use client_core::{
    ActivityBadgeCounts, ActivityItem, ActivityItemKind, ApprovalSettleResult, AuthMode,
    Capabilities, ChannelSummary, ChatMessage, DeliveryStatus, KeysetPageInfo, MessageRole,
    PersonalChatSummary, SpaceSummary, SseEventKind, SseIncomingEvent,
};
use client_transport::observe_ws::{
    CreateObservationRequestDto, IssueTakeoverTicketRequestDto, LiveObservationStatusDto,
    ObserveBinaryFrame, ObserveFrameDecoder, RedeemTakeoverTicketRequestDto,
    TakeoverHandbackRequestDto, TakeoverInputRequestDto,
};
use client_transport::observe_ws_client::{
    ObserveWsDialConfig, ObserveWsIncoming, ObserveWsPollControl, stream_observe_ws,
};
use client_transport::routes::{ROUTE_MODELS, ROUTE_WATCHES, TransportIdentityEnvelope};
use client_transport::{
    ApprovalDecisionRequest, AttachmentUploadInitRequest, AuthCredentials, AuthSessionDto,
    ChatSseEvent, CreateChannelRequest, CreateNoteRequest, CreatePersonalChatRequest,
    CreateSpaceRequest, CreateThreadRequest, CreateWatchRequest, DurableSseState, LoginRequestDto,
    MAX_ATTACHMENT_CHUNK_BYTES, MessageDto, MessagePageQuery, ProductClient, ProductClientConfig,
    ProductOrigin, SendMessageRequest, SseDisconnectReason, SseReconnectPolicy,
    StudioGenerateRequest, StudioRollbackRequest, TaskControlRequest, TransportError,
    UpdateChannelRequest, UpdateNoteRequest, UpdatePersonalChatRequest, UpdateSpaceRequest,
};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard maximum attachment upload size enforced on Android (25 MiB).
pub const MAX_ATTACHMENT_UPLOAD_BYTES: u64 = 25 * 1024 * 1024;

/// Streaming read buffer size used for SHA-256 hashing (64 KiB).
pub const STREAMING_HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum per-chunk heap buffer for streaming attachment uploads (1 MiB).
pub const MAX_STREAMING_UPLOAD_CHUNK_BYTES: usize = 1024 * 1024;

/// Validates a MIME type string (`type/subtype`, no control chars or whitespace).
#[must_use]
pub fn is_valid_attachment_mime(mime: &str) -> bool {
    let trimmed = mime.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    let Some((major, minor)) = trimmed.split_once('/') else {
        return false;
    };
    if major.is_empty() || minor.is_empty() || minor.contains('/') {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'+' | b'_'))
}

// ============================================================================
// Pure-Rust Constant-Memory Streaming SHA-256 (FIPS 180-4)
// ============================================================================

pub use client_ui_model::sha256::StreamingSha256;

/// Streams a staged file in fixed 64 KiB chunks to compute its exact byte length and SHA-256
/// digest without buffering the full file in RAM. Enforces `max_bytes` and `cancel_flag`.
pub fn stream_file_sha256_and_len(
    path: &Path,
    max_bytes: u64,
    cancel_flag: &AtomicBool,
) -> Result<(u64, String), String> {
    let file = File::open(path).map_err(|e| format!("staged_file_open_failed: {e}"))?;
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; STREAMING_HASH_BUFFER_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        if cancel_flag.load(Ordering::SeqCst) {
            return Err("upload_cancelled".to_owned());
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n as u64);
                if total_bytes > max_bytes {
                    return Err(format!("attachment_exceeds_max_size: > {max_bytes} bytes"));
                }
                hasher.update(&buf[..n]);
            }
            Err(err) => return Err(format!("staged_file_read_failed: {err}")),
        }
    }

    if total_bytes == 0 {
        return Err("attachment_file_empty".to_owned());
    }
    Ok((total_bytes, hasher.finalize_hex()))
}

/// Commands sent from the Android session into the background network worker.
#[derive(Debug)]
pub enum WorkerCommand {
    ConfigureOrigin {
        origin: ProductOrigin,
        identity: TransportIdentityEnvelope,
    },
    LoginWithToken {
        token: String,
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    VerifySession {
        bearer_token: Option<String>,
        session_cookie: Option<String>,
        csrf_token: Option<String>,
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    FetchModels {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    LoadWorkspace {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    CreatePersonalChat {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        title: String,
    },
    CreatePersonalChatAndSendMessage {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        title: String,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    UpdatePersonalChat {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        chat_id: String,
        title: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeletePersonalChat {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        chat_id: String,
    },
    CreateSpace {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        name: String,
        description: Option<String>,
    },
    UpdateSpace {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteSpace {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
    },
    LoadSpaceChannels {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
    },
    CreateSpaceChannel {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
        name: String,
        description: Option<String>,
    },
    UpdateChannel {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
        channel_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteChannel {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
        channel_id: String,
    },
    FetchMessages {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        before: Option<String>,
        after: Option<String>,
    },
    SendMessage {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    ListThreads {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
    },
    CreateThread {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        title: String,
        root_message_id: Option<String>,
    },
    FetchThreadMessages {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        thread_id: String,
        before: Option<String>,
        after: Option<String>,
    },
    SendThreadMessage {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        thread_id: String,
        content: String,
        model: Option<String>,
        artifact_ids: Vec<String>,
        idempotency_key: String,
        logical_op_id: String,
    },
    ListNotes {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        scope_kind: String,
        scope_id: String,
    },
    CreateNote {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
    },
    UpdateNote {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        note_id: String,
        title: Option<String>,
        body: Option<String>,
    },
    DeleteNote {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        note_id: String,
    },
    ListWatches {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    WorkspaceHubHttpRequest {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        request: client_mobile_shell::MobileParityTransportRequest,
    },
    CreateWatch {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        title: String,
        prompt: String,
        interval_seconds: Option<u64>,
        channel_id: Option<String>,
    },
    ControlWatch {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        watch_id: String,
        action: String,
        idempotency_key: Option<String>,
    },
    DeleteWatch {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        watch_id: String,
    },
    RefreshActivity {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        filter: Option<String>,
    },
    SubmitApprovalDecision {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        approval_id: String,
        decision: String,
        request_sha256: String,
        record_version: u64,
        goal_revision: u64,
        idempotency_key: String,
        logical_op_id: String,
        now_ms: u64,
    },
    ControlTask {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        task_id: String,
        action: String,
        idempotency_key: String,
    },
    DownloadArtifact {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        artifact_id: String,
    },
    GetStudioState {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    StudioGenerate {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        package_kind: String,
        prompt: String,
        model: Option<String>,
    },
    StudioRollback {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        confirm_reauth: bool,
        target_release_id: Option<String>,
    },
    UploadAttachmentFile {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        local_id: String,
        file_path: String,
        file_name: String,
        mime_type: String,
        idempotency_key: String,
        cancel_flag: Arc<AtomicBool>,
    },
    ConnectSse {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        last_event_id: Option<String>,
        revocation_epoch: u64,
        cancel_flag: Arc<AtomicBool>,
    },
    NotifyNetworkChanged,
    ObserveCheckStatus {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
    },
    ObserveStart {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        cancel_flag: Arc<AtomicBool>,
    },
    ObserveSwitchTab {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        subscription_id: String,
        tab_id: String,
    },
    ObserveClose {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        subscription_id: Option<String>,
    },
    ObserveTakeoverStart {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        reason: Option<String>,
    },
    ObserveTakeoverInput {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        input: TakeoverInputRequestDto,
    },
    ObserveTakeoverHandback {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        lease_id: Option<String>,
    },
    Logout {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    Shutdown,
}

/// Asynchronous results emitted by the background network worker and polled via `poll_events`.
#[derive(Debug)]
pub enum WorkerEvent {
    SessionVerified {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        auth_mode: AuthMode,
        principal_label: Option<String>,
        account_id: String,
        tenant_id: Option<String>,
        workspace_id: String,
        revocation_epoch: u64,
        capabilities: Capabilities,
        csrf_token: Option<String>,
    },
    SessionVerificationFailed {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        reason: String,
    },
    ModelsLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        models_count: usize,
        selectable_models: Vec<String>,
    },
    WorkspaceLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        spaces: Vec<SpaceSummary>,
        channels_by_space: BTreeMap<String, Vec<ChannelSummary>>,
        chats: Vec<PersonalChatSummary>,
        activity_items: Vec<ActivityItem>,
        badge_counts: ActivityBadgeCounts,
    },
    PersonalChatCreated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        chat: PersonalChatSummary,
    },
    PersonalChatsUpdated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        chats: Vec<PersonalChatSummary>,
    },
    SpaceCreated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space: SpaceSummary,
        default_channel: Option<ChannelSummary>,
    },
    SpacesUpdated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        spaces: Vec<SpaceSummary>,
    },
    SpaceChannelsLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
        channels: Vec<ChannelSummary>,
    },
    ChannelCreated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        space_id: String,
        channel: ChannelSummary,
    },
    MessagesLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        items: Vec<ChatMessage>,
        page_info: KeysetPageInfo,
        preserve_older: bool,
    },
    MessageSent {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        logical_op_id: String,
        message: Box<ChatMessage>,
    },
    MessageSendFailed {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        logical_op_id: String,
        reason: String,
        outcome_unknown: bool,
    },
    ThreadsLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        thread_ids: Vec<String>,
    },
    ThreadCreated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
        thread_id: String,
        title: String,
    },
    NotesLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        scope_kind: String,
        scope_id: String,
        note_ids: Vec<String>,
    },
    NoteMutated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        operation: String,
        note_id: String,
    },
    WatchesLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        watch_ids: Vec<String>,
    },
    WorkspaceHubHttpResponse {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        request_kind: String,
        status: u16,
        body: String,
    },
    WatchMutated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        operation: String,
        watch_id: String,
    },
    ActivityRefreshed {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        activity_items: Vec<ActivityItem>,
        badge_counts: ActivityBadgeCounts,
    },
    ApprovalSettled {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        approval_id: String,
        logical_op_id: String,
        result: ApprovalSettleResult,
        now_ms: u64,
    },
    TaskControlled {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        task_id: String,
        action: String,
        status: String,
    },
    ArtifactDownloaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        artifact_id: String,
        media_type: String,
        byte_length: usize,
    },
    StudioStateLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        wasm_enabled: bool,
        revocation_epoch: u64,
    },
    StudioMutated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        operation: String,
        detail: String,
    },
    AttachmentUploaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        local_id: String,
        artifact_id: String,
        sha256: Option<String>,
        byte_length: u64,
        media_type: String,
    },
    AttachmentUploadFailed {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        local_id: String,
        reason: String,
        cancelled: bool,
    },
    SseConnected {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        channel_id: String,
    },
    SseEvent {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        event: SseIncomingEvent,
    },
    SseHttpStatus {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        status_code: u16,
    },
    SseDisconnected {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        reason: String,
    },
    ObserveStatusLoaded {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        status: LiveObservationStatusDto,
    },
    ObserveSubscribed {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        subscription_id: String,
        stream_generation: u64,
    },
    ObserveBinaryFrame {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        frame: ObserveBinaryFrame,
    },
    ObserveStatusFrame {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        status_json: String,
    },
    ObserveWsDisconnected {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        reason: String,
    },
    ObserveTabSwitched {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        tab_id: String,
    },
    ObserveTakeoverUpdated {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        session_id: String,
        lease_id: Option<String>,
        agent_paused: bool,
        active: bool,
        detail: String,
    },
    LoggedOut {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
    },
    TransportError {
        session_epoch: u64,
        identity: TransportIdentityEnvelope,
        operation: String,
        message: String,
    },
}

impl WorkerEvent {
    #[must_use]
    pub fn identity(&self) -> &TransportIdentityEnvelope {
        match self {
            Self::SessionVerified { identity, .. }
            | Self::SessionVerificationFailed { identity, .. }
            | Self::ModelsLoaded { identity, .. }
            | Self::WorkspaceLoaded { identity, .. }
            | Self::PersonalChatCreated { identity, .. }
            | Self::PersonalChatsUpdated { identity, .. }
            | Self::SpaceCreated { identity, .. }
            | Self::SpacesUpdated { identity, .. }
            | Self::SpaceChannelsLoaded { identity, .. }
            | Self::ChannelCreated { identity, .. }
            | Self::MessagesLoaded { identity, .. }
            | Self::MessageSent { identity, .. }
            | Self::MessageSendFailed { identity, .. }
            | Self::ThreadsLoaded { identity, .. }
            | Self::ThreadCreated { identity, .. }
            | Self::NotesLoaded { identity, .. }
            | Self::NoteMutated { identity, .. }
            | Self::WatchesLoaded { identity, .. }
            | Self::WorkspaceHubHttpResponse { identity, .. }
            | Self::WatchMutated { identity, .. }
            | Self::ActivityRefreshed { identity, .. }
            | Self::ApprovalSettled { identity, .. }
            | Self::TaskControlled { identity, .. }
            | Self::ArtifactDownloaded { identity, .. }
            | Self::StudioStateLoaded { identity, .. }
            | Self::StudioMutated { identity, .. }
            | Self::AttachmentUploaded { identity, .. }
            | Self::AttachmentUploadFailed { identity, .. }
            | Self::SseConnected { identity, .. }
            | Self::SseEvent { identity, .. }
            | Self::SseHttpStatus { identity, .. }
            | Self::SseDisconnected { identity, .. }
            | Self::ObserveStatusLoaded { identity, .. }
            | Self::ObserveSubscribed { identity, .. }
            | Self::ObserveBinaryFrame { identity, .. }
            | Self::ObserveStatusFrame { identity, .. }
            | Self::ObserveWsDisconnected { identity, .. }
            | Self::ObserveTabSwitched { identity, .. }
            | Self::ObserveTakeoverUpdated { identity, .. }
            | Self::LoggedOut { identity, .. }
            | Self::TransportError { identity, .. } => identity,
        }
    }
}

/// Handle to the session's dedicated background network worker thread.
#[derive(Debug)]
pub struct AndroidTransportWorker {
    cmd_tx: Sender<WorkerCommand>,
    evt_rx: Receiver<WorkerEvent>,
    join_handle: Option<JoinHandle<()>>,
}

impl AndroidTransportWorker {
    /// Spawns a new background worker thread using `std::thread` + `std::sync::mpsc`.
    #[must_use]
    pub fn spawn() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();

        let join_handle = thread::Builder::new()
            .name("android-transport-worker".to_owned())
            .spawn(move || run_worker_loop(cmd_rx, evt_tx))
            .ok();

        Self {
            cmd_tx,
            evt_rx,
            join_handle,
        }
    }

    /// Sends a command to the background worker without blocking the caller.
    pub fn send(&self, cmd: WorkerCommand) -> Result<(), String> {
        self.cmd_tx
            .send(cmd)
            .map_err(|_| "background transport worker channel closed".to_owned())
    }

    /// Drains all currently queued events from the background worker without blocking.
    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();
        while let Ok(evt) = self.evt_rx.try_recv() {
            events.push(evt);
        }
        events
    }
}

impl Drop for AndroidTransportWorker {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// RAII guard guaranteeing temporary SAF upload files are always deleted on exit.
struct TempFileCleanupGuard {
    path: PathBuf,
}

impl TempFileCleanupGuard {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn list_watch_ids_compat(prod: &ProductClient) -> Result<Vec<String>, TransportError> {
    let raw = prod.get_json::<serde_json::Value>(ROUTE_WATCHES)?;
    let arr = raw
        .get("items")
        .or_else(|| raw.get("watches"))
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(arr
        .into_iter()
        .filter_map(|item| {
            item.get("id")
                .or_else(|| item.get("watchId"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .filter(|id| !id.is_empty())
        .collect())
}

fn emit_transport_err(
    evt_tx: &Sender<WorkerEvent>,
    session_epoch: u64,
    identity: TransportIdentityEnvelope,
    operation: &str,
    message: impl Into<String>,
) {
    let _ = evt_tx.send(WorkerEvent::TransportError {
        session_epoch,
        identity,
        operation: operation.to_owned(),
        message: message.into(),
    });
}

fn map_space_dto(s: client_transport::SpaceDto) -> SpaceSummary {
    SpaceSummary {
        space_id: s.id,
        name: s.name,
        default_channel_id: s.default_channel_id,
        pinned: s.pinned,
        archived: s.archived,
    }
}

fn map_channel_dto(c: client_transport::ChannelDto) -> ChannelSummary {
    ChannelSummary {
        channel_id: c.id,
        space_id: c.space_id,
        name: c.name,
        topic: if c.description.is_empty() {
            None
        } else {
            Some(c.description)
        },
        unread_count: 0,
        pinned: c.pinned,
        archived: c.archived,
    }
}

fn map_chat_dto(c: client_transport::PersonalChatDto) -> PersonalChatSummary {
    PersonalChatSummary {
        chat_id: c.id.clone(),
        channel_id: c.default_channel_id.unwrap_or(c.id),
        title: c.title,
        pinned: c.pinned,
        archived: c.archived,
        updated_at: c.updated_at.unwrap_or_default(),
    }
}

fn map_activity_response(
    act: client_transport::ActivityResponseDto,
) -> (Vec<ActivityItem>, ActivityBadgeCounts) {
    (
        act.items
            .into_iter()
            .map(|item| ActivityItem {
                id: item.id,
                kind: map_activity_kind(&item.kind),
                title: item.title,
                status: item.status,
                created_at: item.created_at.unwrap_or_default(),
                task_id: item.task_id,
                channel_id: item.channel_id,
            })
            .collect(),
        ActivityBadgeCounts {
            pending_approvals: act.badge_counts.pending_approvals as u32,
            running_runs: act.badge_counts.running_runs as u32,
            active_watches: act.badge_counts.active_watches as u32,
        },
    )
}

#[allow(clippy::too_many_lines)]
fn run_worker_loop(cmd_rx: Receiver<WorkerCommand>, evt_tx: Sender<WorkerEvent>) {
    let mut client: Option<Arc<ProductClient>> = None;
    let mut active_sse_signal: Option<Arc<AndroidSseSignal>> = None;
    let mut active_observe_cancel: Option<Arc<AtomicBool>> = None;

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            WorkerCommand::Shutdown => {
                if let Some(prev) = active_observe_cancel.take() {
                    prev.store(true, Ordering::SeqCst);
                }
                break;
            }
            WorkerCommand::ConfigureOrigin { origin, identity } => {
                if let Some(prev) = active_observe_cancel.take() {
                    prev.store(true, Ordering::SeqCst);
                }
                // Always start a fresh ProductClient with AuthCredentials::None on origin switch.
                let config = ProductClientConfig::new(origin, AuthCredentials::None);
                match ProductClient::new(config) {
                    Ok(c) => {
                        client = Some(Arc::new(c));
                    }
                    Err(err) => {
                        client = None;
                        emit_transport_err(
                            &evt_tx,
                            0,
                            identity,
                            "configure_origin",
                            err.to_string(),
                        );
                    }
                }
            }
            WorkerCommand::LoginWithToken {
                token,
                session_epoch,
                identity,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
                        session_epoch,
                        identity,
                        reason: "backend_origin_not_configured".to_owned(),
                    });
                    continue;
                };
                let req = LoginRequestDto {
                    token,
                    ttl_seconds: None,
                };
                match prod.create_session(&req) {
                    Ok(dto) => emit_auth_session_event(&evt_tx, session_epoch, identity, dto),
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
                            session_epoch,
                            identity,
                            reason: err.to_string(),
                        });
                    }
                }
            }
            WorkerCommand::VerifySession {
                bearer_token,
                session_cookie,
                csrf_token,
                session_epoch,
                identity,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
                        session_epoch,
                        identity,
                        reason: "backend_origin_not_configured".to_owned(),
                    });
                    continue;
                };
                let cred_result =
                    if let Some(cookie) = session_cookie.filter(|s| !s.trim().is_empty()) {
                        AuthCredentials::session_cookie(cookie, csrf_token)
                    } else if let Some(token) = bearer_token.filter(|s| !s.trim().is_empty()) {
                        AuthCredentials::bearer(token)
                    } else {
                        Err(TransportError::Protocol(
                            "missing credentials for server session verification".to_owned(),
                        ))
                    };
                match cred_result {
                    Ok(creds) => {
                        if let Err(err) = prod.set_credentials(creds) {
                            let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
                                session_epoch,
                                identity,
                                reason: err.to_string(),
                            });
                            continue;
                        }
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
                            session_epoch,
                            identity,
                            reason: err.to_string(),
                        });
                        continue;
                    }
                }
                match prod.get_auth_session() {
                    Ok(dto) => emit_auth_session_event(&evt_tx, session_epoch, identity, dto),
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
                            session_epoch,
                            identity,
                            reason: err.to_string(),
                        });
                    }
                }
            }
            WorkerCommand::FetchModels {
                session_epoch,
                identity,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "fetch_models",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.get_json::<serde_json::Value>(ROUTE_MODELS) {
                    Ok(val) => {
                        let gateway_connected = val
                            .get("gatewayConnected")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let models_arr = val
                            .get("models")
                            .and_then(serde_json::Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let models_count = models_arr.len();
                        let selectable_models = if gateway_connected {
                            models_arr
                                .iter()
                                .filter(|m| {
                                    m.get("enabled")
                                        .and_then(serde_json::Value::as_bool)
                                        .unwrap_or(false)
                                        && m.get("selectable")
                                            .and_then(serde_json::Value::as_bool)
                                            .unwrap_or(false)
                                })
                                .filter_map(|m| m.get("model").and_then(serde_json::Value::as_str))
                                .map(str::to_owned)
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let _ = evt_tx.send(WorkerEvent::ModelsLoaded {
                            session_epoch,
                            identity,
                            models_count,
                            selectable_models,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "fetch_models",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::LoadWorkspace {
                session_epoch,
                identity,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "load_workspace",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let spaces_res = prod.list_spaces();
                let chats_res = prod.list_chats();
                let activity_res = prod.get_activity(Some("all"), Some(100));

                match spaces_res {
                    Ok(space_dtos) => {
                        let mut spaces = Vec::with_capacity(space_dtos.len());
                        let mut channels_by_space = BTreeMap::new();
                        for s in space_dtos {
                            let space_id = s.id.clone();
                            spaces.push(map_space_dto(s));
                            if let Ok(ch_dtos) = prod.list_space_channels(&space_id) {
                                let mapped = ch_dtos.into_iter().map(map_channel_dto).collect();
                                channels_by_space.insert(space_id, mapped);
                            }
                        }
                        let chats = chats_res
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_chat_dto)
                            .collect();
                        let (activity_items, badge_counts) = match activity_res {
                            Ok(act) => map_activity_response(act),
                            Err(_) => (Vec::new(), ActivityBadgeCounts::default()),
                        };
                        let _ = evt_tx.send(WorkerEvent::WorkspaceLoaded {
                            session_epoch,
                            identity,
                            spaces,
                            channels_by_space,
                            chats,
                            activity_items,
                            badge_counts,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "load_workspace",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreatePersonalChatAndSendMessage {
                session_epoch,
                identity,
                title,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_personal_chat_and_send",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let chat_req = CreatePersonalChatRequest {
                    title,
                    ..Default::default()
                };
                match prod.create_chat(&chat_req) {
                    Ok(chat) => {
                        let real_channel_id = chat
                            .default_channel_id
                            .clone()
                            .unwrap_or_else(|| chat.id.clone());
                        let _ = evt_tx.send(WorkerEvent::PersonalChatCreated {
                            session_epoch,
                            identity: identity.clone(),
                            chat: map_chat_dto(chat),
                        });
                        let req = SendMessageRequest {
                            content,
                            model,
                            artifact_ids,
                            idempotency_key: Some(idempotency_key.clone()),
                            dispatch_task: Some(true),
                            reply_to_message_id: None,
                        };
                        match prod.send_channel_message(&real_channel_id, &req) {
                            Ok(resp) => {
                                let _ = evt_tx.send(WorkerEvent::MessageSent {
                                    session_epoch,
                                    identity,
                                    channel_id: real_channel_id,
                                    logical_op_id,
                                    message: Box::new(map_message_dto(resp.message)),
                                });
                            }
                            Err(err) => emit_transport_err(
                                &evt_tx,
                                session_epoch,
                                identity,
                                "send_message",
                                err.to_string(),
                            ),
                        }
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_personal_chat",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreatePersonalChat {
                session_epoch,
                identity,
                title,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_personal_chat",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = CreatePersonalChatRequest {
                    title,
                    ..Default::default()
                };
                match prod.create_chat(&req) {
                    Ok(chat) => {
                        let _ = evt_tx.send(WorkerEvent::PersonalChatCreated {
                            session_epoch,
                            identity,
                            chat: map_chat_dto(chat),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_personal_chat",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::UpdatePersonalChat {
                session_epoch,
                identity,
                chat_id,
                title,
                pinned,
                archived,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_personal_chat",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = UpdatePersonalChatRequest {
                    title,
                    pinned,
                    archived,
                    ..Default::default()
                };
                match prod.update_chat(&chat_id, &req) {
                    Ok(_) => {
                        let chats = prod
                            .list_chats()
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_chat_dto)
                            .collect();
                        let _ = evt_tx.send(WorkerEvent::PersonalChatsUpdated {
                            session_epoch,
                            identity,
                            chats,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_personal_chat",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::DeletePersonalChat {
                session_epoch,
                identity,
                chat_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_personal_chat",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.delete_chat(&chat_id) {
                    Ok(()) => {
                        let chats = prod
                            .list_chats()
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_chat_dto)
                            .collect();
                        let _ = evt_tx.send(WorkerEvent::PersonalChatsUpdated {
                            session_epoch,
                            identity,
                            chats,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_personal_chat",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreateSpace {
                session_epoch,
                identity,
                name,
                description,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_space",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = CreateSpaceRequest {
                    name,
                    description,
                    ..Default::default()
                };
                match prod.create_space(&req) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::SpaceCreated {
                            session_epoch,
                            identity,
                            space: map_space_dto(resp.space),
                            default_channel: resp.default_channel.map(map_channel_dto),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_space",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::UpdateSpace {
                session_epoch,
                identity,
                space_id,
                name,
                pinned,
                archived,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_space",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = UpdateSpaceRequest {
                    name,
                    pinned,
                    archived,
                    ..Default::default()
                };
                match prod.update_space(&space_id, &req) {
                    Ok(_) => {
                        let spaces = prod
                            .list_spaces()
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_space_dto)
                            .collect();
                        let _ = evt_tx.send(WorkerEvent::SpacesUpdated {
                            session_epoch,
                            identity,
                            spaces,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_space",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::DeleteSpace {
                session_epoch,
                identity,
                space_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_space",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.delete_space(&space_id) {
                    Ok(()) => {
                        let spaces = prod
                            .list_spaces()
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_space_dto)
                            .collect();
                        let _ = evt_tx.send(WorkerEvent::SpacesUpdated {
                            session_epoch,
                            identity,
                            spaces,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_space",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::LoadSpaceChannels {
                session_epoch,
                identity,
                space_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "load_space_channels",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.list_space_channels(&space_id) {
                    Ok(ch_dtos) => {
                        let channels = ch_dtos.into_iter().map(map_channel_dto).collect();
                        let _ = evt_tx.send(WorkerEvent::SpaceChannelsLoaded {
                            session_epoch,
                            identity,
                            space_id,
                            channels,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "load_space_channels",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreateSpaceChannel {
                session_epoch,
                identity,
                space_id,
                name,
                description,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_space_channel",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = CreateChannelRequest {
                    name,
                    kind: Some("text".to_owned()),
                    description,
                };
                match prod.create_space_channel(&space_id, &req) {
                    Ok(ch) => {
                        let _ = evt_tx.send(WorkerEvent::ChannelCreated {
                            session_epoch,
                            identity,
                            space_id,
                            channel: map_channel_dto(ch),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_space_channel",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::UpdateChannel {
                session_epoch,
                identity,
                space_id,
                channel_id,
                name,
                pinned,
                archived,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_channel",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = UpdateChannelRequest {
                    name,
                    pinned,
                    archived,
                    ..Default::default()
                };
                match prod.update_channel(&channel_id, &req) {
                    Ok(_) => {
                        let channels = prod
                            .list_space_channels(&space_id)
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_channel_dto)
                            .collect();
                        let _ = evt_tx.send(WorkerEvent::SpaceChannelsLoaded {
                            session_epoch,
                            identity,
                            space_id,
                            channels,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_channel",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::DeleteChannel {
                session_epoch,
                identity,
                space_id,
                channel_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_channel",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.delete_channel(&channel_id) {
                    Ok(()) => {
                        let channels = prod
                            .list_space_channels(&space_id)
                            .unwrap_or_default()
                            .into_iter()
                            .map(map_channel_dto)
                            .collect();
                        let _ = evt_tx.send(WorkerEvent::SpaceChannelsLoaded {
                            session_epoch,
                            identity,
                            space_id,
                            channels,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_channel",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::FetchMessages {
                session_epoch,
                identity,
                channel_id,
                before,
                after,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "fetch_messages",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let preserve_older = before.is_some();
                let query = MessagePageQuery {
                    before,
                    after,
                    limit: Some(50),
                };
                match prod.list_channel_messages_page(&channel_id, &query) {
                    Ok(page) => {
                        let items = page.items.into_iter().map(map_message_dto).collect();
                        let page_info = KeysetPageInfo {
                            limit: page.page_info.limit as u32,
                            has_more_before: page.page_info.has_more_older,
                            has_more_after: page.page_info.has_more_newer,
                            oldest_cursor: page.page_info.oldest_cursor,
                            newest_cursor: page.page_info.newest_cursor,
                            next_before_cursor: page.page_info.next_before_cursor,
                            next_after_cursor: page.page_info.next_after_cursor,
                        };
                        let _ = evt_tx.send(WorkerEvent::MessagesLoaded {
                            session_epoch,
                            identity,
                            channel_id,
                            items,
                            page_info,
                            preserve_older,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "fetch_messages",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::SendMessage {
                session_epoch,
                identity,
                channel_id,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::MessageSendFailed {
                        session_epoch,
                        identity,
                        logical_op_id,
                        reason: "backend_origin_not_configured".to_owned(),
                        outcome_unknown: false,
                    });
                    continue;
                };
                let req = SendMessageRequest {
                    content,
                    model,
                    artifact_ids,
                    idempotency_key: Some(idempotency_key),
                    dispatch_task: Some(true),
                    reply_to_message_id: None,
                };
                match prod.send_channel_message(&channel_id, &req) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::MessageSent {
                            session_epoch,
                            identity,
                            channel_id,
                            logical_op_id,
                            message: Box::new(map_message_dto(resp.message)),
                        });
                    }
                    Err(err) => {
                        let outcome_unknown = matches!(err, TransportError::OutcomeUnknown { .. });
                        let _ = evt_tx.send(WorkerEvent::MessageSendFailed {
                            session_epoch,
                            identity,
                            logical_op_id,
                            reason: err.to_string(),
                            outcome_unknown,
                        });
                    }
                }
            }
            WorkerCommand::ListThreads {
                session_epoch,
                identity,
                channel_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "list_threads",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.list_channel_threads(&channel_id) {
                    Ok(threads) => {
                        let thread_ids = threads.into_iter().map(|t| t.id).collect();
                        let _ = evt_tx.send(WorkerEvent::ThreadsLoaded {
                            session_epoch,
                            identity,
                            channel_id,
                            thread_ids,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "list_threads",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreateThread {
                session_epoch,
                identity,
                channel_id,
                title,
                root_message_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_thread",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = CreateThreadRequest {
                    title,
                    root_message_id,
                };
                match prod.create_thread(&channel_id, &req) {
                    Ok(t) => {
                        let _ = evt_tx.send(WorkerEvent::ThreadCreated {
                            session_epoch,
                            identity,
                            channel_id,
                            thread_id: t.id,
                            title: t.title,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_thread",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::FetchThreadMessages {
                session_epoch,
                identity,
                thread_id,
                before,
                after,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "fetch_thread_messages",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let preserve_older = before.is_some();
                let query = MessagePageQuery {
                    before,
                    after,
                    limit: Some(50),
                };
                match prod.list_thread_messages_page(&thread_id, &query) {
                    Ok(page) => {
                        let items = page.items.into_iter().map(map_message_dto).collect();
                        let page_info = KeysetPageInfo {
                            limit: page.page_info.limit as u32,
                            has_more_before: page.page_info.has_more_older,
                            has_more_after: page.page_info.has_more_newer,
                            oldest_cursor: page.page_info.oldest_cursor,
                            newest_cursor: page.page_info.newest_cursor,
                            next_before_cursor: page.page_info.next_before_cursor,
                            next_after_cursor: page.page_info.next_after_cursor,
                        };
                        let _ = evt_tx.send(WorkerEvent::MessagesLoaded {
                            session_epoch,
                            identity,
                            channel_id: thread_id,
                            items,
                            page_info,
                            preserve_older,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "fetch_thread_messages",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::SendThreadMessage {
                session_epoch,
                identity,
                thread_id,
                content,
                model,
                artifact_ids,
                idempotency_key,
                logical_op_id,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::MessageSendFailed {
                        session_epoch,
                        identity,
                        logical_op_id,
                        reason: "backend_origin_not_configured".to_owned(),
                        outcome_unknown: false,
                    });
                    continue;
                };
                let req = SendMessageRequest {
                    content,
                    model,
                    artifact_ids,
                    idempotency_key: Some(idempotency_key),
                    dispatch_task: Some(false),
                    reply_to_message_id: None,
                };
                match prod.send_thread_message(&thread_id, &req) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::MessageSent {
                            session_epoch,
                            identity,
                            channel_id: resp.message.channel_id.clone(),
                            logical_op_id,
                            message: Box::new(map_message_dto(resp.message)),
                        });
                    }
                    Err(err) => {
                        let outcome_unknown = matches!(err, TransportError::OutcomeUnknown { .. });
                        let _ = evt_tx.send(WorkerEvent::MessageSendFailed {
                            session_epoch,
                            identity,
                            logical_op_id,
                            reason: err.to_string(),
                            outcome_unknown,
                        });
                    }
                }
            }
            WorkerCommand::ListNotes {
                session_epoch,
                identity,
                scope_kind,
                scope_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "list_notes",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.list_notes(&scope_kind, &scope_id) {
                    Ok(notes) => {
                        let note_ids = notes.into_iter().map(|n| n.id).collect();
                        let _ = evt_tx.send(WorkerEvent::NotesLoaded {
                            session_epoch,
                            identity,
                            scope_kind,
                            scope_id,
                            note_ids,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "list_notes",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreateNote {
                session_epoch,
                identity,
                scope_kind,
                scope_id,
                title,
                body,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_note",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = CreateNoteRequest {
                    scope_kind,
                    scope_id,
                    title,
                    body,
                };
                match prod.create_note(&req) {
                    Ok(note) => {
                        let _ = evt_tx.send(WorkerEvent::NoteMutated {
                            session_epoch,
                            identity,
                            operation: "created".to_owned(),
                            note_id: note.id,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_note",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::UpdateNote {
                session_epoch,
                identity,
                note_id,
                title,
                body,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_note",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = UpdateNoteRequest {
                    title,
                    body,
                    expected_revision: None,
                };
                match prod.update_note(&note_id, &req) {
                    Ok(note) => {
                        let _ = evt_tx.send(WorkerEvent::NoteMutated {
                            session_epoch,
                            identity,
                            operation: "updated".to_owned(),
                            note_id: note.id,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "update_note",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::DeleteNote {
                session_epoch,
                identity,
                note_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_note",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.delete_note(&note_id) {
                    Ok(()) => {
                        let _ = evt_tx.send(WorkerEvent::NoteMutated {
                            session_epoch,
                            identity,
                            operation: "deleted".to_owned(),
                            note_id,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_note",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::WorkspaceHubHttpRequest {
                session_epoch,
                identity,
                request,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        &request.request_kind,
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.execute_workspace_hub_request(
                    &request.method,
                    &request.path,
                    request.body_json.as_deref(),
                    request.idempotency_key.as_deref(),
                ) {
                    Ok((status, body)) => {
                        let _ = evt_tx.send(WorkerEvent::WorkspaceHubHttpResponse {
                            session_epoch,
                            identity,
                            request_kind: request.request_kind,
                            status,
                            body,
                        });
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::WorkspaceHubHttpResponse {
                            session_epoch,
                            identity,
                            request_kind: request.request_kind,
                            status: 0,
                            body: err.to_string(),
                        });
                    }
                }
            }
            WorkerCommand::ListWatches {
                session_epoch,
                identity,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "list_watches",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match list_watch_ids_compat(prod.as_ref()) {
                    Ok(watch_ids) => {
                        let _ = evt_tx.send(WorkerEvent::WatchesLoaded {
                            session_epoch,
                            identity,
                            watch_ids,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "list_watches",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::CreateWatch {
                session_epoch,
                identity,
                title,
                prompt,
                interval_seconds,
                channel_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_watch",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = CreateWatchRequest {
                    title,
                    prompt,
                    interval_seconds,
                    channel_id,
                };
                match prod.create_watch(&req) {
                    Ok(w) => {
                        let _ = evt_tx.send(WorkerEvent::WatchMutated {
                            session_epoch,
                            identity,
                            operation: "created".to_owned(),
                            watch_id: w.id,
                        });
                    }
                    Err(TransportError::Parse(_)) => {
                        // Backend POST /v1/watches returns `watchId` (HTTP 201); reconcile via GET /v1/watches.
                        match list_watch_ids_compat(prod.as_ref()) {
                            Ok(ids) if !ids.is_empty() => {
                                let _ = evt_tx.send(WorkerEvent::WatchMutated {
                                    session_epoch,
                                    identity,
                                    operation: "created".to_owned(),
                                    watch_id: ids[0].clone(),
                                });
                            }
                            Ok(_) => emit_transport_err(
                                &evt_tx,
                                session_epoch,
                                identity,
                                "create_watch",
                                "watch created but not returned in list",
                            ),
                            Err(err) => emit_transport_err(
                                &evt_tx,
                                session_epoch,
                                identity,
                                "create_watch",
                                err.to_string(),
                            ),
                        }
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "create_watch",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::ControlWatch {
                session_epoch,
                identity,
                watch_id,
                action,
                idempotency_key,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "control_watch",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.control_watch(&watch_id, &action, idempotency_key.as_deref()) {
                    Ok(_) => {
                        let _ = evt_tx.send(WorkerEvent::WatchMutated {
                            session_epoch,
                            identity,
                            operation: action,
                            watch_id,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "control_watch",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::DeleteWatch {
                session_epoch,
                identity,
                watch_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_watch",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.delete_watch(&watch_id) {
                    Ok(()) => {
                        let _ = evt_tx.send(WorkerEvent::WatchMutated {
                            session_epoch,
                            identity,
                            operation: "deleted".to_owned(),
                            watch_id,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "delete_watch",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::RefreshActivity {
                session_epoch,
                identity,
                filter,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "refresh_activity",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.get_activity(filter.as_deref(), Some(100)) {
                    Ok(act) => {
                        let (activity_items, badge_counts) = map_activity_response(act);
                        let _ = evt_tx.send(WorkerEvent::ActivityRefreshed {
                            session_epoch,
                            identity,
                            activity_items,
                            badge_counts,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "refresh_activity",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::SubmitApprovalDecision {
                session_epoch,
                identity,
                approval_id,
                decision,
                request_sha256,
                record_version,
                goal_revision,
                idempotency_key,
                logical_op_id,
                now_ms,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::ApprovalSettled {
                        session_epoch,
                        identity,
                        approval_id,
                        logical_op_id,
                        result: ApprovalSettleResult::TransportUnknown {
                            reason: "backend_origin_not_configured".to_owned(),
                        },
                        now_ms,
                    });
                    continue;
                };
                let req = ApprovalDecisionRequest {
                    schema_version: "1".to_owned(),
                    decision: decision.clone(),
                    request_sha256,
                    record_version: record_version as i64,
                    goal_revision: goal_revision as i64,
                    idempotency_key,
                    reason: None,
                };
                let result = match prod.submit_approval_decision(&approval_id, &req) {
                    Ok(resp) => {
                        let st = resp.status.to_ascii_lowercase();
                        if st.contains("approv") || decision.eq_ignore_ascii_case("approve") {
                            ApprovalSettleResult::ConfirmedApproved
                        } else if st.contains("expir") {
                            ApprovalSettleResult::Expired
                        } else {
                            ApprovalSettleResult::ConfirmedRejected
                        }
                    }
                    Err(TransportError::OutcomeUnknown { message, .. }) => {
                        ApprovalSettleResult::TransportUnknown { reason: message }
                    }
                    Err(err) => ApprovalSettleResult::TransportUnknown {
                        reason: err.to_string(),
                    },
                };
                let _ = evt_tx.send(WorkerEvent::ApprovalSettled {
                    session_epoch,
                    identity,
                    approval_id,
                    logical_op_id,
                    result,
                    now_ms,
                });
            }
            WorkerCommand::ControlTask {
                session_epoch,
                identity,
                task_id,
                action,
                idempotency_key,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "control_task",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = TaskControlRequest {
                    instruction: None,
                    idempotency_key,
                };
                match prod.control_task(&task_id, &action, &req) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::TaskControlled {
                            session_epoch,
                            identity,
                            task_id,
                            action,
                            status: resp
                                .get("status")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("ok")
                                .to_owned(),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "control_task",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::DownloadArtifact {
                session_epoch,
                identity,
                artifact_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "download_artifact",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.download_artifact(&artifact_id) {
                    Ok(art) => {
                        let _ = evt_tx.send(WorkerEvent::ArtifactDownloaded {
                            session_epoch,
                            identity,
                            artifact_id,
                            media_type: art
                                .content_type
                                .unwrap_or_else(|| "application/octet-stream".to_owned()),
                            byte_length: art.bytes.len(),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "download_artifact",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::GetStudioState {
                session_epoch,
                identity,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "get_studio_state",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                match prod.get_studio_state() {
                    Ok(studio) => {
                        let _ = evt_tx.send(WorkerEvent::StudioStateLoaded {
                            session_epoch,
                            identity,
                            wasm_enabled: studio.policy.wasm_enabled,
                            revocation_epoch: studio.revocation_epoch,
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "get_studio_state",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::StudioGenerate {
                session_epoch,
                identity,
                package_kind,
                prompt,
                model,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "studio_generate",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = StudioGenerateRequest {
                    package_kind,
                    prompt,
                    generation_mode: None,
                    model,
                    requested_capabilities: Vec::new(),
                };
                match prod.studio_generate(&req) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::StudioMutated {
                            session_epoch,
                            identity,
                            operation: "generate".to_owned(),
                            detail: resp
                                .release
                                .map(|r| r.id)
                                .unwrap_or_else(|| "generated".to_owned()),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "studio_generate",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::StudioRollback {
                session_epoch,
                identity,
                confirm_reauth,
                target_release_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "studio_rollback",
                        "backend_origin_not_configured",
                    );
                    continue;
                };
                let req = StudioRollbackRequest {
                    confirm_reauth,
                    target_release_id,
                };
                match prod.studio_rollback(&req) {
                    Ok(_) => {
                        let _ = evt_tx.send(WorkerEvent::StudioMutated {
                            session_epoch,
                            identity,
                            operation: "rollback".to_owned(),
                            detail: "ok".to_owned(),
                        });
                    }
                    Err(err) => emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "studio_rollback",
                        err.to_string(),
                    ),
                }
            }
            WorkerCommand::UploadAttachmentFile {
                session_epoch,
                identity,
                local_id,
                file_path,
                file_name,
                mime_type,
                idempotency_key,
                cancel_flag,
            } => {
                let Some(ref prod) = client else {
                    let _cleanup = TempFileCleanupGuard::new(&file_path);
                    let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                        session_epoch,
                        identity,
                        local_id,
                        reason: "backend_origin_not_configured".to_owned(),
                        cancelled: false,
                    });
                    continue;
                };
                let prod_clone = Arc::clone(prod);
                let tx_clone = evt_tx.clone();
                let fail_identity = identity.clone();
                let fail_local_id = local_id.clone();
                let fail_path = file_path.clone();
                if let Err(err) = thread::Builder::new()
                    .name("android-attachment-upload".to_owned())
                    .spawn(move || {
                        run_attachment_upload_thread(
                            prod_clone,
                            tx_clone,
                            session_epoch,
                            identity,
                            local_id,
                            file_path,
                            file_name,
                            mime_type,
                            idempotency_key,
                            cancel_flag,
                        );
                    })
                {
                    let _ = fs::remove_file(&fail_path);
                    let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                        session_epoch,
                        identity: fail_identity,
                        local_id: fail_local_id,
                        reason: format!("upload_thread_spawn_failed: {err}"),
                        cancelled: false,
                    });
                }
            }
            WorkerCommand::ConnectSse {
                session_epoch,
                identity,
                channel_id,
                last_event_id,
                revocation_epoch,
                cancel_flag,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                        session_epoch,
                        identity,
                        reason: "backend_origin_not_configured".to_owned(),
                    });
                    continue;
                };
                if let Some(prev_sig) = active_sse_signal.take() {
                    prev_sig.cancel();
                }
                let signal = Arc::new(AndroidSseSignal::new());
                active_sse_signal = Some(Arc::clone(&signal));
                let prod_clone = Arc::clone(prod);
                let tx_clone = evt_tx.clone();
                let _ = thread::Builder::new()
                    .name("android-sse-reader".to_owned())
                    .spawn(move || {
                        run_sse_stream_thread(
                            prod_clone,
                            tx_clone,
                            session_epoch,
                            identity,
                            channel_id,
                            last_event_id,
                            revocation_epoch,
                            cancel_flag,
                            signal,
                        );
                    });
            }
            WorkerCommand::NotifyNetworkChanged => {
                if let Some(ref sig) = active_sse_signal {
                    sig.notify_network_changed();
                }
            }
            WorkerCommand::ObserveCheckStatus {
                session_epoch,
                identity,
                session_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "observe_check_status",
                        "backend_origin_not_configured".to_owned(),
                    );
                    continue;
                };
                match prod.get_live_observation_status(&session_id) {
                    Ok(status) => {
                        let _ = evt_tx.send(WorkerEvent::ObserveStatusLoaded {
                            session_epoch,
                            identity,
                            session_id,
                            status,
                        });
                    }
                    Err(err) => {
                        emit_transport_err(
                            &evt_tx,
                            session_epoch,
                            identity,
                            "observe_check_status",
                            err.to_string(),
                        );
                    }
                }
            }
            WorkerCommand::ObserveStart {
                session_epoch,
                identity,
                session_id,
                cancel_flag,
            } => {
                let Some(ref prod) = client else {
                    let _ = evt_tx.send(WorkerEvent::ObserveWsDisconnected {
                        session_epoch,
                        identity,
                        session_id,
                        reason: "backend_origin_not_configured".to_owned(),
                    });
                    continue;
                };
                if let Some(prev) = active_observe_cancel.take() {
                    prev.store(true, Ordering::SeqCst);
                }
                match prod.get_live_observation_status(&session_id) {
                    Ok(status) => {
                        let available = status.observation_available;
                        let _ = evt_tx.send(WorkerEvent::ObserveStatusLoaded {
                            session_epoch,
                            identity: identity.clone(),
                            session_id: session_id.clone(),
                            status,
                        });
                        if !available {
                            let _ = evt_tx.send(WorkerEvent::ObserveWsDisconnected {
                                session_epoch,
                                identity,
                                session_id,
                                reason: "observation_unavailable_by_server_policy".to_owned(),
                            });
                            continue;
                        }
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::ObserveWsDisconnected {
                            session_epoch,
                            identity,
                            session_id,
                            reason: err.to_string(),
                        });
                        continue;
                    }
                }
                let create_req = CreateObservationRequestDto::default();
                match prod.create_observation(&session_id, &create_req, None) {
                    Ok(sub) => {
                        let subscription_id = sub.subscription_id.clone();
                        let stream_generation = sub.session_generation;
                        let ws_url = match prod.observe_frames_ws_url(&session_id, &subscription_id)
                        {
                            Ok(u) => u,
                            Err(err) => {
                                let _ = evt_tx.send(WorkerEvent::ObserveWsDisconnected {
                                    session_epoch,
                                    identity,
                                    session_id,
                                    reason: err.to_string(),
                                });
                                continue;
                            }
                        };
                        let ws_ticket = sub.ticket.clone();
                        let _ = evt_tx.send(WorkerEvent::ObserveSubscribed {
                            session_epoch,
                            identity: identity.clone(),
                            session_id: session_id.clone(),
                            subscription_id,
                            stream_generation,
                        });
                        active_observe_cancel = Some(Arc::clone(&cancel_flag));
                        let origin = prod.origin().clone();
                        let tx_clone = evt_tx.clone();
                        let sid_clone = session_id.clone();
                        let _ = thread::Builder::new()
                            .name("android-observe-ws".to_owned())
                            .spawn(move || {
                                let cfg = ObserveWsDialConfig {
                                    expected_origin: Some(origin),
                                    ..ObserveWsDialConfig::default()
                                };
                                let mut decoder = ObserveFrameDecoder::new(
                                    client_transport::observe_ws::DEFAULT_MAX_OBSERVE_FRAME_BYTES,
                                    1,
                                );
                                let tx_cb = tx_clone.clone();
                                let sid_cb = sid_clone.clone();
                                let ident_cb = identity.clone();
                                let cancel_poll = Arc::clone(&cancel_flag);
                                let res = stream_observe_ws(
                                    &ws_url,
                                    &ws_ticket,
                                    &cfg,
                                    || {},
                                    move || {
                                        if cancel_poll.load(Ordering::SeqCst) {
                                            ObserveWsPollControl::Cancel
                                        } else {
                                            ObserveWsPollControl::Continue
                                        }
                                    },
                                    move |ws_frame| match ws_frame {
                                        ObserveWsIncoming::Binary(bytes) => {
                                            match decoder.decode_binary_frame(&bytes) {
                                                Ok(frame) => {
                                                    let _ = tx_cb.send(
                                                        WorkerEvent::ObserveBinaryFrame {
                                                            session_epoch,
                                                            identity: ident_cb.clone(),
                                                            session_id: sid_cb.clone(),
                                                            frame,
                                                        },
                                                    );
                                                    true
                                                }
                                                Err(err) => {
                                                    let _ = tx_cb.send(
                                                        WorkerEvent::ObserveWsDisconnected {
                                                            session_epoch,
                                                            identity: ident_cb.clone(),
                                                            session_id: sid_cb.clone(),
                                                            reason: err.to_string(),
                                                        },
                                                    );
                                                    false
                                                }
                                            }
                                        }
                                        ObserveWsIncoming::Text(status_json) => {
                                            let _ = tx_cb.send(WorkerEvent::ObserveStatusFrame {
                                                session_epoch,
                                                identity: ident_cb.clone(),
                                                session_id: sid_cb.clone(),
                                                status_json,
                                            });
                                            true
                                        }
                                    },
                                );
                                let reason = match res {
                                    Ok(()) => "closed".to_owned(),
                                    Err(e) => e.to_string(),
                                };
                                let _ = tx_clone.send(WorkerEvent::ObserveWsDisconnected {
                                    session_epoch,
                                    identity,
                                    session_id: sid_clone,
                                    reason,
                                });
                            });
                    }
                    Err(err) => {
                        let _ = evt_tx.send(WorkerEvent::ObserveWsDisconnected {
                            session_epoch,
                            identity,
                            session_id,
                            reason: err.to_string(),
                        });
                    }
                }
            }
            WorkerCommand::ObserveSwitchTab {
                session_epoch,
                identity,
                session_id,
                subscription_id,
                tab_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "observe_switch_tab",
                        "backend_origin_not_configured".to_owned(),
                    );
                    continue;
                };
                match prod.switch_observation_tab(&session_id, &subscription_id, &tab_id) {
                    Ok(_) => {
                        let _ = evt_tx.send(WorkerEvent::ObserveTabSwitched {
                            session_epoch,
                            identity,
                            session_id,
                            tab_id,
                        });
                    }
                    Err(err) => {
                        emit_transport_err(
                            &evt_tx,
                            session_epoch,
                            identity,
                            "observe_switch_tab",
                            err.to_string(),
                        );
                    }
                }
            }
            WorkerCommand::ObserveClose {
                session_epoch,
                identity,
                session_id,
                subscription_id,
            } => {
                if let Some(prev) = active_observe_cancel.take() {
                    prev.store(true, Ordering::SeqCst);
                }
                if let (Some(prod), Some(sub_id)) = (&client, subscription_id) {
                    let _ = prod.close_observation(&session_id, &sub_id);
                }
                let _ = evt_tx.send(WorkerEvent::ObserveWsDisconnected {
                    session_epoch,
                    identity,
                    session_id,
                    reason: "user_closed".to_owned(),
                });
            }
            WorkerCommand::ObserveTakeoverStart {
                session_epoch,
                identity,
                session_id,
                reason,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "observe_takeover_start",
                        "backend_origin_not_configured".to_owned(),
                    );
                    continue;
                };
                let ticket_req = IssueTakeoverTicketRequestDto {
                    reason: reason.unwrap_or_else(|| "NEEDS_LOGIN".to_owned()),
                    ttl_seconds: None,
                };
                match prod.issue_takeover_ticket(&session_id, &ticket_req) {
                    Ok(ticket_resp) => {
                        let redeem_req = RedeemTakeoverTicketRequestDto {
                            ticket: ticket_resp.ticket,
                            lease_ttl_seconds: None,
                        };
                        match prod.redeem_takeover_ticket(&session_id, &redeem_req) {
                            Ok(redeem_resp) => {
                                let _ = evt_tx.send(WorkerEvent::ObserveTakeoverUpdated {
                                    session_epoch,
                                    identity,
                                    session_id,
                                    lease_id: Some(redeem_resp.lease_id),
                                    agent_paused: true,
                                    active: true,
                                    detail: redeem_resp
                                        .mode
                                        .unwrap_or_else(|| "HUMAN_TAKEOVER".to_owned()),
                                });
                            }
                            Err(err) => {
                                emit_transport_err(
                                    &evt_tx,
                                    session_epoch,
                                    identity,
                                    "observe_takeover_redeem",
                                    err.to_string(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        emit_transport_err(
                            &evt_tx,
                            session_epoch,
                            identity,
                            "observe_takeover_ticket",
                            err.to_string(),
                        );
                    }
                }
            }
            WorkerCommand::ObserveTakeoverInput {
                session_epoch,
                identity,
                session_id,
                input,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "observe_takeover_input",
                        "backend_origin_not_configured".to_owned(),
                    );
                    continue;
                };
                match prod.forward_takeover_input(&session_id, &input) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::ObserveTakeoverUpdated {
                            session_epoch,
                            identity,
                            session_id,
                            lease_id: resp.lease_id,
                            agent_paused: false,
                            active: resp.accepted,
                            detail: format!(
                                "input:{}:{}",
                                resp.kind.as_deref().unwrap_or("unknown"),
                                resp.status
                            ),
                        });
                    }
                    Err(err) => {
                        emit_transport_err(
                            &evt_tx,
                            session_epoch,
                            identity,
                            "observe_takeover_input",
                            err.to_string(),
                        );
                    }
                }
            }
            WorkerCommand::ObserveTakeoverHandback {
                session_epoch,
                identity,
                session_id,
                lease_id,
            } => {
                let Some(ref prod) = client else {
                    emit_transport_err(
                        &evt_tx,
                        session_epoch,
                        identity,
                        "observe_takeover_handback",
                        "backend_origin_not_configured".to_owned(),
                    );
                    continue;
                };
                let req = TakeoverHandbackRequestDto {
                    lease_id,
                    storage_state_attached: false,
                };
                match prod.handback_takeover_control(&session_id, &req) {
                    Ok(resp) => {
                        let _ = evt_tx.send(WorkerEvent::ObserveTakeoverUpdated {
                            session_epoch,
                            identity,
                            session_id,
                            lease_id: None,
                            agent_paused: false,
                            active: false,
                            detail: resp.state.unwrap_or_else(|| "IDLE".to_owned()),
                        });
                    }
                    Err(err) => {
                        emit_transport_err(
                            &evt_tx,
                            session_epoch,
                            identity,
                            "observe_takeover_handback",
                            err.to_string(),
                        );
                    }
                }
            }
            WorkerCommand::Logout {
                session_epoch,
                identity,
            } => {
                if let Some(prev) = active_observe_cancel.take() {
                    prev.store(true, Ordering::SeqCst);
                }
                if let Some(ref prod) = client {
                    let _ = prod.logout();
                    let _ = prod.set_credentials(AuthCredentials::None);
                }
                let _ = evt_tx.send(WorkerEvent::LoggedOut {
                    session_epoch,
                    identity,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_attachment_upload_thread(
    prod: Arc<ProductClient>,
    evt_tx: Sender<WorkerEvent>,
    session_epoch: u64,
    identity: TransportIdentityEnvelope,
    local_id: String,
    file_path: String,
    file_name: String,
    mime_type: String,
    idempotency_key: String,
    cancel_flag: Arc<AtomicBool>,
) {
    // Always remove the temporary staged file on completion, error, or cancellation.
    let _cleanup = TempFileCleanupGuard::new(&file_path);

    if cancel_flag.load(Ordering::SeqCst) {
        let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
            session_epoch,
            identity,
            local_id,
            reason: "upload_cancelled".to_owned(),
            cancelled: true,
        });
        return;
    }

    if file_name.trim().is_empty() {
        let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
            session_epoch,
            identity,
            local_id,
            reason: "attachment_file_name_empty".to_owned(),
            cancelled: false,
        });
        return;
    }

    if !is_valid_attachment_mime(&mime_type) {
        let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
            session_epoch,
            identity,
            local_id,
            reason: format!("invalid_mime_type: {mime_type}"),
            cancelled: false,
        });
        return;
    }

    let meta = match fs::symlink_metadata(&file_path) {
        Ok(m) if !m.file_type().is_file() => {
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: "staged_file_must_be_regular_file".to_owned(),
                cancelled: false,
            });
            return;
        }
        Ok(m) => m,
        Err(err) => {
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: format!("staged_file_stat_failed: {err}"),
                cancelled: false,
            });
            return;
        }
    };

    if meta.len() == 0 {
        let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
            session_epoch,
            identity,
            local_id,
            reason: "attachment_file_empty".to_owned(),
            cancelled: false,
        });
        return;
    }

    if meta.len() > MAX_ATTACHMENT_UPLOAD_BYTES {
        let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
            session_epoch,
            identity,
            local_id,
            reason: format!(
                "attachment_exceeds_max_size: {} > {} bytes",
                meta.len(),
                MAX_ATTACHMENT_UPLOAD_BYTES
            ),
            cancelled: false,
        });
        return;
    }

    // Pass 1 (B-03): Stream file in 64 KiB chunks to compute SHA-256 and exact length
    // without allocating a full-file buffer in RAM.
    let (byte_length, total_sha256) = match stream_file_sha256_and_len(
        Path::new(&file_path),
        MAX_ATTACHMENT_UPLOAD_BYTES,
        &cancel_flag,
    ) {
        Ok(res) => res,
        Err(reason) => {
            let cancelled = reason == "upload_cancelled" || cancel_flag.load(Ordering::SeqCst);
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason,
                cancelled,
            });
            return;
        }
    };

    // Step 1: Init 3-step upload session.
    let init = match prod.upload_attachment_init(&AttachmentUploadInitRequest {
        file_name,
        declared_media_type: mime_type.clone(),
        byte_length,
        sha256: total_sha256.clone(),
        idempotency_key: idempotency_key.clone(),
    }) {
        Ok(resp) => resp,
        Err(err) => {
            let cancelled = cancel_flag.load(Ordering::SeqCst);
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: if cancelled {
                    "upload_cancelled".to_owned()
                } else {
                    err.to_string()
                },
                cancelled,
            });
            return;
        }
    };

    // Step 2: Stream file in bounded chunks (<= 1 MiB) directly to PUT /chunks/{idx}.
    let chunk_cap = init
        .max_chunk_bytes
        .unwrap_or(MAX_ATTACHMENT_CHUNK_BYTES)
        .clamp(
            1,
            MAX_ATTACHMENT_CHUNK_BYTES.min(MAX_STREAMING_UPLOAD_CHUNK_BYTES),
        );
    let mut file = match File::open(&file_path) {
        Ok(f) => f,
        Err(err) => {
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: format!("staged_file_reopen_failed: {err}"),
                cancelled: false,
            });
            return;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(open_meta) = file.metadata()
            && (open_meta.dev() != meta.dev()
                || open_meta.ino() != meta.ino()
                || open_meta.len() != byte_length)
        {
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: "staged_file_toctou_mismatch".to_owned(),
                cancelled: false,
            });
            return;
        }
    }
    let mut chunk_buf = vec![0u8; chunk_cap];
    let mut chunk_idx: u32 = 0;
    let mut uploaded_bytes: u64 = 0;
    let mut pass2_hasher = StreamingSha256::new();

    loop {
        if cancel_flag.load(Ordering::SeqCst) {
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: "upload_cancelled".to_owned(),
                cancelled: true,
            });
            return;
        }

        // Fill up to `chunk_cap` bytes so each chunk matches the negotiated size except the tail.
        let mut filled = 0usize;
        while filled < chunk_cap {
            match file.read(&mut chunk_buf[filled..chunk_cap]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) => {
                    let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                        session_epoch,
                        identity,
                        local_id,
                        reason: format!("staged_file_chunk_read_failed: {err}"),
                        cancelled: false,
                    });
                    return;
                }
            }
        }
        if filled == 0 {
            break;
        }
        uploaded_bytes = uploaded_bytes.saturating_add(filled as u64);
        if uploaded_bytes > MAX_ATTACHMENT_UPLOAD_BYTES {
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: format!(
                    "attachment_exceeds_max_size: > {MAX_ATTACHMENT_UPLOAD_BYTES} bytes"
                ),
                cancelled: false,
            });
            return;
        }

        pass2_hasher.update(&chunk_buf[..filled]);
        if let Err(err) =
            prod.upload_attachment_chunk(&init.upload_id, chunk_idx, &chunk_buf[..filled])
        {
            let cancelled = cancel_flag.load(Ordering::SeqCst);
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: if cancelled {
                    "upload_cancelled".to_owned()
                } else {
                    err.to_string()
                },
                cancelled,
            });
            return;
        }
        chunk_idx = chunk_idx.saturating_add(1);
    }

    // TOCTOU verification: ensure staged file size and SHA-256 did not change between Pass 1 and Pass 2.
    let pass2_sha256 = pass2_hasher.finalize_hex();
    if uploaded_bytes != byte_length || pass2_sha256 != total_sha256 {
        let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
            session_epoch,
            identity,
            local_id,
            reason: "staged_file_toctou_mismatch".to_owned(),
            cancelled: false,
        });
        return;
    }

    // Step 3: Complete upload.
    match prod.upload_attachment_complete(&init.upload_id, Some(&idempotency_key)) {
        Ok(complete) => {
            if cancel_flag.load(Ordering::SeqCst) {
                let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                    session_epoch,
                    identity,
                    local_id,
                    reason: "upload_cancelled_during_transfer".to_owned(),
                    cancelled: true,
                });
                return;
            }
            let _ = evt_tx.send(WorkerEvent::AttachmentUploaded {
                session_epoch,
                identity,
                local_id,
                artifact_id: complete.artifact_id,
                sha256: complete.sha256,
                byte_length: complete.byte_length.unwrap_or(byte_length),
                media_type: complete.media_type.unwrap_or(mime_type),
            });
        }
        Err(err) => {
            let cancelled = cancel_flag.load(Ordering::SeqCst);
            let _ = evt_tx.send(WorkerEvent::AttachmentUploadFailed {
                session_epoch,
                identity,
                local_id,
                reason: if cancelled {
                    "upload_cancelled".to_owned()
                } else {
                    err.to_string()
                },
                cancelled,
            });
        }
    }
}

fn emit_auth_session_event(
    evt_tx: &Sender<WorkerEvent>,
    session_epoch: u64,
    identity: TransportIdentityEnvelope,
    dto: AuthSessionDto,
) {
    if !dto.authenticated {
        let _ = evt_tx.send(WorkerEvent::SessionVerificationFailed {
            session_epoch,
            identity,
            reason: "server_reported_unauthenticated".to_owned(),
        });
        return;
    }
    let auth_mode = match dto.auth_mode.as_deref() {
        Some(m) if m.eq_ignore_ascii_case("session_cookie") || m.eq_ignore_ascii_case("cookie") => {
            AuthMode::SessionCookie
        }
        Some(m) if m.eq_ignore_ascii_case("bearer") || m.eq_ignore_ascii_case("bearer_token") => {
            AuthMode::BearerToken
        }
        _ => AuthMode::BearerToken,
    };
    let account_id = dto
        .user_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "verified-user".to_owned());
    let workspace_id = dto
        .workspace_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "ws-default".to_owned());
    let capabilities = Capabilities::sanitized_from_server(Capabilities {
        can_send_messages: true,
        can_approve: true,
        ..Capabilities::default()
    });
    let _ = evt_tx.send(WorkerEvent::SessionVerified {
        session_epoch,
        identity,
        auth_mode,
        principal_label: dto.user_id,
        account_id,
        tenant_id: dto.tenant_id,
        workspace_id,
        revocation_epoch: 1,
        capabilities,
        csrf_token: dto.csrf_token,
    });
}

#[derive(Debug, Default)]
struct AndroidSseSignalState {
    cancelled: bool,
    network_seq: u64,
}

#[derive(Debug, Default)]
struct AndroidSseSignal {
    state: Mutex<AndroidSseSignalState>,
    condvar: Condvar,
}

impl AndroidSseSignal {
    fn new() -> Self {
        Self::default()
    }

    fn cancel(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.cancelled = true;
            self.condvar.notify_all();
        }
    }

    fn notify_network_changed(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.network_seq = guard.network_seq.wrapping_add(1);
            self.condvar.notify_all();
        }
    }

    fn current_network_seq(&self) -> u64 {
        self.state.lock().map(|g| g.network_seq).unwrap_or(0)
    }

    /// Waits up to `total_ms` on a Condvar (zero busy-polling).
    /// Returns `Ok(true)` if woken early by a network-change event, `Ok(false)` on normal timeout,
    /// or `Err(())` if cancelled.
    fn wait_backoff(
        &self,
        total_ms: u64,
        cancel_flag: &AtomicBool,
        seen_network_seq: &mut u64,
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
        if guard.network_seq != *seen_network_seq {
            *seen_network_seq = guard.network_seq;
            return Ok(true);
        }
        if total_ms == 0 {
            return Ok(false);
        }
        let target_seq = *seen_network_seq;
        let (guard, _) = self
            .condvar
            .wait_timeout_while(guard, std::time::Duration::from_millis(total_ms), |st| {
                !st.cancelled && !cancel_flag.load(Ordering::SeqCst) && st.network_seq == target_seq
            })
            .unwrap_or_else(|e| e.into_inner());
        if guard.cancelled || cancel_flag.load(Ordering::SeqCst) {
            return Err(());
        }
        if guard.network_seq != *seen_network_seq {
            *seen_network_seq = guard.network_seq;
            return Ok(true);
        }
        Ok(false)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_sse_stream_thread(
    prod: Arc<ProductClient>,
    evt_tx: Sender<WorkerEvent>,
    session_epoch: u64,
    identity: TransportIdentityEnvelope,
    channel_id: String,
    last_event_id: Option<String>,
    revocation_epoch: u64,
    cancel_flag: Arc<AtomicBool>,
    signal: Arc<AndroidSseSignal>,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
            session_epoch,
            identity,
            reason: "cancelled_before_connect".to_owned(),
        });
        return;
    }

    let mut sse_state = DurableSseState::new(revocation_epoch, SseReconnectPolicy::default());
    if let Some(id) = last_event_id {
        sse_state = sse_state.with_cursor(id);
    }

    let mut seen_network_seq = signal.current_network_seq();
    let mut jitter_seed = session_epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15);

    while !cancel_flag.load(Ordering::SeqCst) {
        let cur_seq = signal.current_network_seq();
        if cur_seq != seen_network_seq {
            seen_network_seq = cur_seq;
            sse_state.reset_attempts();
        }

        let state_snap = sse_state.clone();
        match prod.open_channel_sse(&channel_id, None, None, state_snap) {
            Ok(mut stream) => {
                if cancel_flag.load(Ordering::SeqCst) {
                    stream.cancel();
                    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                        session_epoch,
                        identity,
                        reason: "cancelled".to_owned(),
                    });
                    return;
                }
                let _ = evt_tx.send(WorkerEvent::SseConnected {
                    session_epoch,
                    identity: identity.clone(),
                    channel_id: channel_id.clone(),
                });

                let disconnect_reason: Option<SseDisconnectReason>;
                let mut saw_frame = false;
                loop {
                    if cancel_flag.load(Ordering::SeqCst) {
                        stream.cancel();
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: "cancelled".to_owned(),
                        });
                        return;
                    }
                    match stream.next_frame() {
                        Ok(Some(frame)) => {
                            saw_frame = true;
                            if cancel_flag.load(Ordering::SeqCst) {
                                stream.cancel();
                                let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                                    session_epoch,
                                    identity,
                                    reason: "cancelled".to_owned(),
                                });
                                return;
                            }
                            if let Ok(chat_evt) = ChatSseEvent::from_frame(&frame)
                                && let Some(incoming) = map_sse_event(frame.id, chat_evt)
                            {
                                let _ = evt_tx.send(WorkerEvent::SseEvent {
                                    session_epoch,
                                    identity: identity.clone(),
                                    event: incoming,
                                });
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

                // Preserve Last-Event-ID and attempt counters across reconnects.
                sse_state = stream.into_state();
                if cancel_flag.load(Ordering::SeqCst) {
                    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                        session_epoch,
                        identity,
                        reason: "cancelled".to_owned(),
                    });
                    return;
                }

                match disconnect_reason {
                    Some(SseDisconnectReason::CursorExpired410) => {
                        let _ = evt_tx.send(WorkerEvent::SseHttpStatus {
                            session_epoch,
                            identity: identity.clone(),
                            status_code: 410,
                        });
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: "cursor_expired_410".to_owned(),
                        });
                        return;
                    }
                    Some(SseDisconnectReason::Unauthorized) => {
                        let _ = evt_tx.send(WorkerEvent::SseHttpStatus {
                            session_epoch,
                            identity: identity.clone(),
                            status_code: 401,
                        });
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: "unauthorized".to_owned(),
                        });
                        return;
                    }
                    Some(SseDisconnectReason::RevocationEpochAdvanced { observed, .. }) => {
                        let _ = evt_tx.send(WorkerEvent::SseEvent {
                            session_epoch,
                            identity: identity.clone(),
                            event: SseIncomingEvent {
                                event_id: None,
                                received_at_ms: now_unix_ms(),
                                kind: SseEventKind::RevocationEpoch {
                                    revocation_epoch: observed,
                                },
                            },
                        });
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: format!("revocation_epoch_advanced:{observed}"),
                        });
                        return;
                    }
                    Some(SseDisconnectReason::Cancelled) => {
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: "cancelled".to_owned(),
                        });
                        return;
                    }
                    Some(SseDisconnectReason::EndOfStream) | None => {
                        if saw_frame {
                            sse_state.reset_attempts();
                        }
                        jitter_seed = jitter_seed.wrapping_add(1);
                        let Some(delay_ms) = sse_state.next_backoff_ms(jitter_seed) else {
                            let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                                session_epoch,
                                identity,
                                reason: "reconnect_exhausted".to_owned(),
                            });
                            return;
                        };
                        match signal.wait_backoff(delay_ms, &cancel_flag, &mut seen_network_seq) {
                            Ok(true) => sse_state.reset_attempts(),
                            Ok(false) => {}
                            Err(()) => {
                                let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                                    session_epoch,
                                    identity,
                                    reason: "cancelled".to_owned(),
                                });
                                return;
                            }
                        }
                    }
                    Some(reason) if reason.should_auto_reconnect() => {
                        jitter_seed = jitter_seed.wrapping_add(1);
                        let Some(delay_ms) = sse_state.next_backoff_ms(jitter_seed) else {
                            let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                                session_epoch,
                                identity,
                                reason: "reconnect_exhausted".to_owned(),
                            });
                            return;
                        };
                        match signal.wait_backoff(delay_ms, &cancel_flag, &mut seen_network_seq) {
                            Ok(true) => sse_state.reset_attempts(),
                            Ok(false) => {}
                            Err(()) => {
                                let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                                    session_epoch,
                                    identity,
                                    reason: "cancelled".to_owned(),
                                });
                                return;
                            }
                        }
                    }
                    Some(other) => {
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: format!("{other:?}"),
                        });
                        return;
                    }
                }
            }
            Err(TransportError::CursorExpired410 { .. }) => {
                let _ = evt_tx.send(WorkerEvent::SseHttpStatus {
                    session_epoch,
                    identity: identity.clone(),
                    status_code: 410,
                });
                let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                    session_epoch,
                    identity,
                    reason: "cursor_expired_410".to_owned(),
                });
                return;
            }
            Err(TransportError::HttpStatus { status, .. }) => {
                let _ = evt_tx.send(WorkerEvent::SseHttpStatus {
                    session_epoch,
                    identity: identity.clone(),
                    status_code: status,
                });
                if status == 401 || status == 403 || status == 404 || status == 410 {
                    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                        session_epoch,
                        identity,
                        reason: format!("http_status_{status}"),
                    });
                    return;
                }
                jitter_seed = jitter_seed.wrapping_add(1);
                let Some(delay_ms) = sse_state.next_backoff_ms(jitter_seed) else {
                    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                        session_epoch,
                        identity,
                        reason: format!("reconnect_exhausted:http_status_{status}"),
                    });
                    return;
                };
                match signal.wait_backoff(delay_ms, &cancel_flag, &mut seen_network_seq) {
                    Ok(true) => sse_state.reset_attempts(),
                    Ok(false) => {}
                    Err(()) => {
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: "cancelled".to_owned(),
                        });
                        return;
                    }
                }
            }
            Err(err) => {
                jitter_seed = jitter_seed.wrapping_add(1);
                let Some(delay_ms) = sse_state.next_backoff_ms(jitter_seed) else {
                    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                        session_epoch,
                        identity,
                        reason: format!("reconnect_exhausted:{err}"),
                    });
                    return;
                };
                match signal.wait_backoff(delay_ms, &cancel_flag, &mut seen_network_seq) {
                    Ok(true) => sse_state.reset_attempts(),
                    Ok(false) => {}
                    Err(()) => {
                        let _ = evt_tx.send(WorkerEvent::SseDisconnected {
                            session_epoch,
                            identity,
                            reason: "cancelled".to_owned(),
                        });
                        return;
                    }
                }
            }
        }
    }

    let _ = evt_tx.send(WorkerEvent::SseDisconnected {
        session_epoch,
        identity,
        reason: "cancelled".to_owned(),
    });
}

fn map_message_dto(dto: MessageDto) -> ChatMessage {
    let role = match dto.role.to_ascii_lowercase().as_str() {
        "user" => MessageRole::User,
        "assistant" => MessageRole::Assistant,
        _ => MessageRole::System,
    };
    ChatMessage {
        id: dto.id,
        channel_id: dto.channel_id,
        thread_id: dto.thread_id,
        role,
        content: dto.content,
        created_at: dto.created_at.unwrap_or_default(),
        updated_at: None,
        reply_to_message_id: None,
        run_id: dto.run_id,
        delivery_status: DeliveryStatus::Sent,
        artifact_ids: dto.artifact_ids,
        ui_surface: None,
        pinned: false,
    }
}

fn map_activity_kind(raw: &str) -> ActivityItemKind {
    match raw.to_ascii_lowercase().as_str() {
        "run" => ActivityItemKind::Run,
        "watch" => ActivityItemKind::Watch,
        "approval" => ActivityItemKind::Approval,
        "completed" => ActivityItemKind::Completed,
        _ => ActivityItemKind::System,
    }
}

fn map_sse_event(event_id: Option<String>, chat_evt: ChatSseEvent) -> Option<SseIncomingEvent> {
    let now = now_unix_ms();
    let kind = match chat_evt {
        ChatSseEvent::MessageDelta {
            run_id,
            task_id,
            reply_to_message_id,
            chunk_id,
            cursor,
            seq,
            delta,
        } => SseEventKind::MessageDelta {
            run_id,
            task_id,
            reply_to_message_id,
            chunk_id: chunk_id.unwrap_or_else(|| format!("chunk-{}", seq.unwrap_or(0))),
            cursor: cursor.unwrap_or_default(),
            seq: seq.unwrap_or(0),
            delta,
        },
        ChatSseEvent::RunState {
            run_id,
            task_id,
            state,
            cursor,
        } => SseEventKind::RunState {
            run_id,
            task_id,
            state,
            cursor,
        },
        ChatSseEvent::MessageFinal { message } => SseEventKind::MessageFinal {
            message: Box::new(map_message_dto(*message)),
        },
        ChatSseEvent::Unknown { event, .. } => {
            if event.as_deref() == Some("heartbeat") || event.as_deref() == Some("ping") {
                SseEventKind::Heartbeat
            } else {
                return None;
            }
        }
    };
    Some(SseIncomingEvent {
        event_id,
        received_at_ms: now,
        kind,
    })
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Executes a queued Customization Platform 2.0 HTTP request (`GET`/`POST`/`PUT`/`DELETE`)
/// against `/v1/ui/v2/*` via `CustomizationV2HttpClient` (C-P0-01 / C-P0-02).
pub fn execute_v2_transport_request(
    origin: ProductOrigin,
    credentials: AuthCredentials,
    req: &crate::AndroidV2TransportRequest,
) -> crate::AndroidV2TransportResponse {
    let client = match client_transport::customization_v2::CustomizationV2HttpClient::new(
        ProductClientConfig::new(origin, credentials.clone()),
        credentials,
    ) {
        Ok(c) => c,
        Err(err) => {
            return crate::AndroidV2TransportResponse {
                request_id: req.request_id.clone(),
                status: 0,
                body_json: serde_json::json!({ "error": err.to_string() }).to_string(),
            };
        }
    };
    match client.execute_raw_v2_request(
        &req.method,
        &req.path,
        req.body_json.as_deref(),
        req.idempotency_key.as_deref(),
    ) {
        Ok((status, body_json)) => crate::AndroidV2TransportResponse {
            request_id: req.request_id.clone(),
            status,
            body_json,
        },
        Err(err) => crate::AndroidV2TransportResponse {
            request_id: req.request_id.clone(),
            status: 0,
            body_json: serde_json::json!({ "error": err.to_string() }).to_string(),
        },
    }
}
