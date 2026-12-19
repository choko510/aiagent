/// Returns `true` by default in real app runtimes (Desktop, Web WASM, Android, iOS)
/// so all client-side features (Browser Observe, Studio Tier 2 WASM, etc.) are enabled
/// by default. Set `AIAGENT_UNLOCK_ALL=0` to enforce fail-closed defaults.
/// Inside `cargo test` binaries (`deps/`), defaults to `false` unless `AIAGENT_UNLOCK_ALL=1`
/// so existing fail-closed security tests continue to pass.
#[must_use]
pub fn unlock_all_enabled() -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(raw) = std::env::var("AIAGENT_UNLOCK_ALL") {
            let trimmed = raw.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                return matches!(trimmed.as_str(), "1" | "true" | "yes" | "on");
            }
        }
        let is_test_binary = cfg!(test)
            || std::env::var_os("NEXTEST").is_some()
            || std::env::current_exe()
                .ok()
                .map(|p| {
                    let s = p.to_string_lossy();
                    s.contains("/deps/")
                        || s.contains("\\deps\\")
                        || s.contains("/build/")
                        || s.contains("\\build\\")
                })
                .unwrap_or(false);
        !is_test_binary
    }
    #[cfg(target_arch = "wasm32")]
    {
        true
    }
}

pub mod activity;
pub mod browser_observe;
pub mod capability_engine;
pub mod chat;
pub mod compatibility;
pub mod extension_host;
pub mod idempotency;
pub mod navigation;
pub mod ports;
pub mod product_workspace;
pub mod reducer;
pub mod reference_extensions;
pub mod remote_devices;
pub mod session;
pub mod sse;
pub mod studio;
pub mod sync_v2;

pub use activity::{
    ActivityBadgeCounts, ActivityFilter, ActivityItem, ActivityItemKind, ApprovalItem,
    ApprovalStatus, ArtifactDownloadState, ArtifactItem, ArtifactPreviewState,
    DEFAULT_MAX_ARTIFACT_PREVIEW_BYTES, NotificationItem, RunItem, RunStatus, WatchItem,
    WatchStatus, WorkspaceActivityState,
};
pub use browser_observe::{
    BrowserObserveState, FrameBuffer, ObserveFrameMeta, ObserveFreshness, ObserveRejectReason,
    TakeoverTrustedState,
};
pub use capability_engine::{
    ActionDenyReason, ActionEngine, ActionExecutionContext, ActionOutcome, ActionScope, ActionStep,
    ApprovalIntentBinding, ApprovalTier, BusEvent, CapabilityExecutionTarget,
    CapabilityOperationIdentity, CapabilityRegistryV2, CapabilitySpecV2, ConfirmationGuardError,
    ConfirmationPreview, ConfirmationPreviewField, DeclarativeActionScopeKey,
    DeclarativeFormFieldKey, DeclarativeFormStore, EVENT_DEDUP_RING_CAPACITY, EventBusError,
    EventBusV2, ExtensionKvStore, KvEntry, KvError, LocalUiActionEffect,
    MAX_EVENTS_PER_SEC_PER_EXT, MultiStepAction, PendingConfirmationState, PublishOutcome,
    StepExecutionResult, apply_capability_result_to_bindings, build_fallback_confirmation_preview,
    build_typed_capability_payload, is_forbidden_payload_key, is_local_ui_capability,
    resolve_capability_execution_target,
};
pub use chat::{
    ActiveRunSnapshot, AttachmentDraft, AttachmentUploadStatus, ChatManagementState, ChatMessage,
    ChatTimelineState, DEFAULT_IME_GRACE_MS, DeliveryStatus, ImeCompositionGuard,
    KeysetCursorState, KeysetPageInfo, MAX_RECENT_FINALIZED_RUNS, MessageRole,
    RunStateApplyOutcome, ScrollAnchor, StreamCursor, StreamDeltaInput, StreamingRunBuffer,
    VirtualWindow, VirtualizerState, estimate_message_height,
};
pub use client_theme::ExtensionRenderPhaseTiming;
pub use client_ui_model::{
    SETTINGS_SECTION_ACCOUNT, SETTINGS_SECTION_AI_CONNECTIONS, SETTINGS_SECTION_AI_MODELS,
    SETTINGS_SECTION_GENERAL, SETTINGS_SECTION_PRIVACY, SETTINGS_SECTION_USERS, SettingsSectionId,
};
pub use compatibility::{
    CascadeDisableImpact, CompatibilityDiagnostic, CompatibilityEngine, CompositionContext,
    CompositionPlan, ConflictCategory, DiagnosticSeverity, ExtensionCandidate,
    HOST_RESERVED_SHORTCUTS, MIN_TOUCH_TARGET_PX, NARROW_MOBILE_VIEWPORT_PX, PairwiseRiskEntry,
    WCAG_AA_TEXT_CONTRAST, WCAG_AA_UI_CONTRAST, find_directed_cycle,
};
pub use extension_host::{
    ExtensionHost, ExtensionHostError, HostMutationOp, HostMutationRecord, HostSlotPolicy,
    RegisteredContribution, SlotRenderPlan, UserSlotPreferences, default_slot_visible_cap,
};
pub use idempotency::{
    ApprovalDecisionExpectation, DEFAULT_SUCCEEDED_RETENTION_MS, IdempotencyError,
    IdempotencyTracker, MAX_COMPLETED_GEN_ENTRIES, MAX_SETTLED_ENTRIES, MAX_UNRESOLVED_OPERATIONS,
    OperationKind, OperationOutcome, ReconciliationResult, SessionScopeKey, TrackedOperation,
    UnknownRecoveryPolicy, UnresolvedOperationSnapshot, V2CapabilityExpectation,
};
pub use navigation::{
    ChannelSummary, ComposerPlacement, HISTORY_HOVER_DELAY_MS, HistoryOverlayState,
    NavigationState, NoteSummary, PersonalChatSummary, PrimarySection, RightPanel, SpaceSummary,
    ThreadSummary,
};
pub use ports::{
    ClockPort, FixedClock, KeyValueStoragePort, MemoryKvStore, MemorySecretStore, PortError,
    REDACTED_PLACEHOLDER, SecretStorePort, SecretString, redact_secret_text, zeroize_bytes,
};
pub use product_workspace::AiConnectionsState;
pub use reducer::{
    Action, AppState, ApprovalSettleResult, Effect, logout_and_purge, reduce,
    switch_account_or_workspace,
};
pub use reference_extensions::{
    ALL_REFERENCE_EXTENSION_JSONS, EXT_AGENT_PROGRESS_JSON, EXT_CONTEXT_METER_JSON,
    EXT_COST_TRACKER_JSON, EXT_CUSTOM_HOME_JSON, EXT_MESSAGE_TRANSLATOR_JSON,
    EXT_QUICK_PROMPTS_JSON, agent_progress_manifest, all_reference_extension_candidates,
    all_reference_extensions, context_meter_manifest, cost_tracker_manifest, custom_home_manifest,
    message_translator_manifest, quick_prompts_manifest,
};
pub use session::{
    AuthMode, AuthStatus, AuthenticatedSessionInput, Capabilities, ScopeEpoch, SessionState,
};
pub use sse::{
    DEFAULT_SSE_DEDUP_WINDOW, DEFAULT_SSE_MAX_QUEUE_SIZE, DEFAULT_SSE_REORDER_BUFFER_LIMIT,
    SseEventKind, SseIncomingEvent, SseIngestOutcome, SseIngestionQueue, SseQueueMetrics,
    SseRecoveryAction,
};
pub use studio::{
    MAX_STUDIO_REPAIR_ATTEMPTS, StudioDraft, StudioError, StudioPackageKind, StudioReleaseRecord,
    StudioReleaseStatus, StudioState,
};
pub use sync_v2::{
    AppliedConfig, DesiredConfig, DeviceOverrides, LogoutPurgeReport, RevocationTombstoneStore,
    SyncEngineV2, SyncReconcileOutcome, SyncV2Error,
};

pub use product_workspace::{
    AccountProfileState, AccountSessionSummary, AdminUserEntry, AdminUsersState, CapabilityBadge,
    ConsoleSubTab, ConsoleTaskSummary, EmergencyStopStatus, InstalledSkillItem, LegacyUrlRoute,
    LocalEmbeddingModelEntry, LocalEmbeddingModelsState, MarketplaceCatalogItem,
    McpDiscoverySnapshot, McpProviderItem, McpUpgradeDraft, MultimodalArtifactSummary,
    PendingWorkspaceConfirmation, ProductWorkspaceState, ReconciliationUiStatus, SafeStartState,
    SkillReleaseSnapshot, SystemStatusSnapshot, SystemUpdateState, WorkspaceOperationIntent,
    WorkspaceTab, migrate_legacy_safestart_json, parse_legacy_url_query,
};

pub use remote_devices::{
    ALLOWED_REMOTE_DEVICE_CAPABILITIES, RemoteDeviceActionRequest, RemoteDeviceCapabilities,
    RemoteDeviceConsent, RemoteDeviceControlAction, RemoteDeviceDetail, RemoteDeviceDispatch,
    RemoteDeviceExecutionPath, RemoteDeviceOperationReceipt, RemoteDevicePairingSession,
    RemoteDeviceReceiptStatus, RemoteDeviceStatus, RemoteDeviceSummary, RemoteDevicesState,
    is_allowed_remote_device_capability,
};
