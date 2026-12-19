pub use client_ui_model;

pub mod ai_connections;
pub mod auth;
pub mod autonomy;
pub mod customization_v2;
pub mod dto;
pub mod error;
/// Legacy pure-Rust read-only TCP/HTTP/1.1 transport isolated for backward compatibility and tests.
/// New product code should use [`product_http::ProductClient`] on native targets.
pub mod http;
pub mod observe_ws;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
pub mod observe_ws_client;
pub mod privacy;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
pub mod product_http;
pub mod profiles;
pub mod remote_devices;
pub mod routes;
pub mod secret_store;
pub mod sha256;
pub mod sse;
pub mod sse_client;
pub mod telegram;

pub use auth::{
    AuthConfig, AuthCredentials, ClientConfig, OriginConfig, OriginPolicy, ProductClientConfig,
    ProductOrigin, RedactedToken, RedirectPolicy, SecretString, TlsTrustPolicy,
    is_strict_loopback_host, normalize_user_server_url,
};
pub use dto::{
    ActiveRunDto, ActivityBadgeCounts, ActivityItemDto, ActivityResponseDto,
    ApprovalDecisionRequest, ApprovalDecisionResponse, AttachmentChunkAckDto,
    AttachmentUploadCompleteResponse, AttachmentUploadInitRequest, AttachmentUploadInitResponse,
    AuthSessionDto, ChannelDto, ChannelEnvelope, CreateChannelRequest, CreateNoteRequest,
    CreatePersonalChatRequest, CreateSpaceRequest, CreateSpaceResponse, CreateThreadRequest,
    CreateWatchRequest, DownloadedArtifact, ItemsEnvelope, LoginRequestDto,
    MAX_ATTACHMENT_CHUNK_BYTES, MessageDto, MultimodalCapabilitiesDto, MultimodalUploadLimitsDto, MessagePageDto, MessagePageInfoDto, MessagePageQuery,
    NoteDto, NoteEnvelope, PersonalChatDto, PersonalChatEnvelope, SendMessageRequest,
    SendMessageResponse, SpaceDto, SpaceEnvelope, StudioGenerateRequest, StudioGenerateResponse,
    StudioLifecycleRequest, StudioPolicyDto, StudioPreviewRequest, StudioPreviewResponse,
    StudioQuarantineEventDto, StudioReleaseActionResponse, StudioReleaseDto, StudioRollbackRequest,
    StudioStateDto, TaskControlRequest, ThreadDto, ThreadEnvelope, UpdateChannelRequest,
    UpdateNoteRequest, UpdatePersonalChatRequest, UpdateSpaceRequest, WatchDto,
};
pub use error::{TransportError, redact_secret_text};
pub use http::{HttpResponse, ReadOnlyUiClient, SseStreamReader};
pub use observe_ws::{
    DEFAULT_MAX_OBSERVE_FRAME_BYTES, MAX_OBSERVE_META_BYTES, OBSERVE_TICKET_SUBPROTOCOL_PREFIX,
    OBSERVE_WS_SUBPROTOCOL, ObserveBinaryFrame, ObserveClientCommand, ObserveFrameDecoder,
    ObserveFrameMeta, ObserveStatusMessage, ObserveWsSubprotocolHeader,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
pub use product_http::{
    ConnectivityFailureKind, ConnectivityProbeReport, ProductClient, TlsProbeStatus,
    classify_probe_error, validate_product_endpoint_path,
};
pub use routes::{
    ROUTE_ARTIFACTS_GENERATED, ROUTE_AUTH_LOGIN, ROUTE_AUTH_PASSWORD_LOGIN, ROUTE_AUTH_SESSION,
    ROUTE_AUTH_SETUP, ROUTE_AUTH_SETUP_STATUS, ROUTE_CHANNELS_STANDALONE, ROUTE_MODELS,
    ROUTE_ASR_UPLOADS, ROUTE_MODELS_HEALTH, ROUTE_MULTIMODAL_CAPABILITIES,
    ROUTE_MULTIMODAL_UPLOADS, ROUTE_UI_ACTIVITY, ROUTE_UI_CHATS,
    ROUTE_UI_NOTES, ROUTE_UI_SPACES, ROUTE_UI_STUDIO_GENERATE, ROUTE_UI_STUDIO_ROLLBACK,
    ROUTE_UI_STUDIO_SPACE_PROPOSAL, ROUTE_UI_STUDIO_STATE, ROUTE_WATCHES,
    ROUTE_WELL_KNOWN_DISCOVERY, SessionInstanceId, TransportIdentityEnvelope,
    TransportIdentityMismatch, TransportInstanceId, route_approval_decision,
    route_artifact_download, route_asr_upload_chunk, route_asr_upload_complete,
    route_multimodal_upload_chunk, route_multimodal_upload_complete,
    route_studio_release_action, route_task_action, route_ui_activity, route_ui_channel,
    route_ui_channel_messages, route_ui_channel_stream, route_ui_channel_threads, route_ui_chat,
    route_ui_note, route_ui_notes_scoped, route_ui_space, route_ui_space_channels,
    route_ui_thread_messages, route_watch, route_watch_action,
};
pub use secret_store::{
    AndroidKeystoreAdapter, AndroidKeystorePolicy, IosKeychainAdapter, IosKeychainPolicy,
    MemorySecretStore, PlatformSecretBridge, SECRET_KEY_BEARER_TOKEN, SECRET_KEY_CSRF_TOKEN,
    SECRET_KEY_SESSION_COOKIE, SecretStore, SecretStoreBackend, WindowsCredentialStoreAdapter,
    WindowsCredentialStorePolicy, scoped_secret_key,
};
pub use sha256::{StreamingSha256, sha256_bytes, sha256_hex};
pub use sse::{
    MAX_SSE_EVENT_BYTES, MAX_SSE_LINE_BYTES, MAX_SSE_QUEUE_LEN, OverflowPolicy, QueuePushOutcome,
    QueuedSseItem, SseCoalescingQueue, SseFrame, SseParser, SseQueueMetrics,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
pub use sse_client::ProductSseStream;
pub use sse_client::{ChatSseEvent, DurableSseState, SseDisconnectReason, SseReconnectPolicy};

pub use customization_v2::{
    ActivateV2Request, CAPABILITY_RECEIPT_OPERATION_NAME, CapabilityConfirmChallenge,
    CapabilityConfirmHttpRequest, CapabilityConfirmRequest, CapabilityConfirmResponse,
    CapabilityExecuteOutcome, CapabilityExecuteRequest, CapabilityExecuteV2Request,
    CapabilityExecuteV2Response, ComposeV2Request, ComposeV2Response, CompositionDiagnosticDto,
    ConfigSnapshotDto, ConfirmationPreview, ConfirmationPreviewField, DeviceSyncV2Request,
    DeviceSyncV2Response, ExtensionInstallationDto, ExtensionStorageEntryDto,
    ExtensionStoragePutRequest, ImportExtensionV2Request, MarketplacePackageV2Dto,
    PlatformV2StateDto, PromoteLkgV2Request, ROUTE_IDEMPOTENCY_RECEIPT_PREFIX,
    ROUTE_UI_V2_ACTIVATE, ROUTE_UI_V2_CAPABILITIES_CONFIRM, ROUTE_UI_V2_CAPABILITIES_EXECUTE,
    ROUTE_UI_V2_COMPOSE, ROUTE_UI_V2_IMPORT, ROUTE_UI_V2_INSTALLATIONS,
    ROUTE_UI_V2_MARKETPLACE_PACKAGES, ROUTE_UI_V2_PROMOTE_LKG, ROUTE_UI_V2_ROLLBACK,
    ROUTE_UI_V2_STATE, ROUTE_UI_V2_STUDIO_GENERATE, ROUTE_UI_V2_STUDIO_PATCH,
    ReleaseApproveV2Request, ReleaseExportV2Response, ReleaseReasonV2Request, RollbackV2Request,
    StudioV2GenerateRequest, StudioV2GenerateResponse, StudioV2PatchRequest,
    V2Capability409Classification, VerifiedCapabilityReceiptOutcome, WorkspaceConfigHeadDto,
    build_capability_receipt_request, build_confirm_capability_request,
    classify_v2_capability_409_error, extract_v2_error_code,
    parse_confirmation_challenge_from_error, route_capability_idempotency_receipt,
    route_ui_v2_extension_storage_key, route_ui_v2_release_approve, route_ui_v2_release_disable,
    route_ui_v2_release_export, route_ui_v2_release_quarantine, route_ui_v2_release_revoke,
    route_ui_v2_sync_device, validate_v2_capability_2xx_response, verify_capability_receipt_json,
};

pub use remote_devices::{
    DeviceCapabilitiesDto, DeviceConsentDto, DeviceConsentEnvelopeDto,
    DeviceConsentUpdateRequestDto, DeviceDetailResponseDto, DeviceDispatchDto,
    DeviceDispatchesResponseDto, DeviceEnvelopeDto, DevicePairApproveRequestDto,
    DevicePairApproveResponseDto, DevicePairAttachRequestDto, DevicePairAttachResponseDto,
    DevicePairStartRequestDto, DevicePairStartResponseDto, DeviceSummaryDto,
    DevicesListResponseDto, RemoteDeviceTaskSubmitRequestDto, RemoteDeviceTaskSubmitResponseDto,
};
pub use routes::{
    ROUTE_DEVICES, ROUTE_DEVICES_CAPABILITIES, ROUTE_DEVICES_PAIR_APPROVE,
    ROUTE_DEVICES_PAIR_ATTACH, ROUTE_DEVICES_PAIR_START, route_device_consents,
    route_device_control, route_device_detail, route_device_dispatches,
};

pub use profiles::{
    ConnectivityDiagnostics, MAX_PAIRING_QR_BYTES, PairingQrPayload, ServerConnectionState,
    ServerDiscoveryDocument, ServerProfile, parse_pairing_qr_payload, validate_discovery_origin,
};

pub use privacy::{
    CreateLegalHoldRequest, DsarCancelResponse, DsarDownloadResponse, DsarExportRequest,
    DsarExportResponse, ErasureConfirmRequest, ErasureConfirmResponse, ErasurePreviewRequest,
    ErasurePreviewResponse, LegalHoldSummary, LegalHoldsListResponse, PRIVACY_MAX_RETENTION_DAYS,
    PRIVACY_MIN_RETENTION_DAYS, PrivacyDataCategory, PrivacyInventoryCategory,
    PrivacyInventoryResponse, PrivacyJobDetailResponse, PrivacyJobKind, PrivacyJobStatus,
    PrivacyJobSummary, PrivacyJobsListResponse, PrivacySubjectType, ReleaseLegalHoldResponse,
    RetentionPoliciesListResponse, RetentionPolicySummary, RunRetentionGcRequest,
    RunRetentionGcResponse, UpdateRetentionPolicyRequest,
};
pub use routes::{
    ROUTE_PRIVACY_DSAR_EXPORT, ROUTE_PRIVACY_ERASURE_PREVIEW, ROUTE_PRIVACY_INVENTORY,
    ROUTE_PRIVACY_JOBS, ROUTE_PRIVACY_LEGAL_HOLDS, ROUTE_PRIVACY_RETENTION_GC_RUN,
    ROUTE_PRIVACY_RETENTION_POLICIES, route_privacy_dsar_cancel, route_privacy_dsar_download,
    route_privacy_erasure_confirm, route_privacy_erasure_retry, route_privacy_job,
    route_privacy_legal_hold_release,
};

pub use autonomy::{
    CampaignControlRequestDto, CampaignControlResponseDto, CampaignDetailResponseDto,
    CampaignSummaryDto, CampaignsListResponseDto, CreateCampaignRequestDto, CreateGoalRequestDto,
    CreateScheduleRequestDto, GoalCancelResponseDto, GoalDto, GoalPauseResponseDto,
    GoalResumeResponseDto, GoalsListResponseDto, ReviseGoalRequestDto, ScheduleDto,
    SchedulesListResponseDto, SteerGoalRequestDto, UpdateScheduleRequestDto,
};
pub use routes::{
    ROUTE_CAMPAIGNS, ROUTE_GOALS, ROUTE_SCHEDULES, route_campaign, route_campaign_action,
    route_goal, route_goal_action, route_schedule, route_schedule_action,
};

pub use telegram::{
    ROUTE_TELEGRAM_BOT_CONFIGURE, ROUTE_TELEGRAM_PAIRING_CHALLENGE,
    ROUTE_TELEGRAM_PAIRING_COMPLETE, ROUTE_TELEGRAM_PAIRING_REVOKE, ROUTE_TELEGRAM_STATUS,
    TelegramBotStatusDto, TelegramChallengeDto, TelegramChannelStatusDto,
    TelegramPairCompleteRequest, TelegramPairCompleteResponse, TelegramPairingStatusDto,
    TelegramRevokeRequest, TelegramRevokeResponse,
};

pub use ai_connections::{
    AiConnectionDto, AiConnectionModelDto, AiFieldVisibilityRuleDto, AiProviderDefinitionDto,
    AiProviderFieldDto, AiProviderFieldOptionDto, AiProvidersResponseDto, CliConnectionDto,
    ProviderSchemaCheckResult, SUPPORTED_SCHEMA_VERSION, VALID_FIELD_TYPES,
    build_submission_payload, clear_unused_secrets, evaluate_visible_fields,
    validate_provider_schema,
};
pub use routes::{
    ROUTE_AI_CONNECTIONS, ROUTE_AI_LOCAL_ALLOWLIST, ROUTE_AI_PROVIDERS,
    ROUTE_CLI_CONNECTION_IMPORTS, ROUTE_CLI_CONNECTIONS, route_ai_connection,
    route_ai_connection_action, route_ai_connection_model_override, route_ai_connection_models,
    route_cli_connection, route_cli_connection_action, route_cli_connection_import_ticket,
};
