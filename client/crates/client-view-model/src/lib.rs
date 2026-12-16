//! Pure-Rust, renderer-agnostic ViewModel & projection layer shared across
//! Windows (`egui`), Web (Rust/WASM DOM), Android, and iOS targets.

pub mod autonomy;
pub mod host_projection;
pub mod html_surface;
pub mod markdown;
pub mod privacy;
pub mod remote_devices;
pub mod shell;
pub mod surface;
pub mod tokens;
pub mod trusted_shell;
pub mod workspace_hub;

pub use host_projection::{
    COMPACT_MOBILE_BREAKPOINT_PX, HostCompositionInput, HostSlotEntry, InteractionAdaptation,
    MAX_MOBILE_VISIBLE_EXTENSIONS, MIN_DESKTOP_TARGET_PX, MIN_MOBILE_TOUCH_TARGET_PX,
    MOBILE_BREAKPOINT_PX, ProjectedHostView, ProjectedSlot, ProjectedSlotItem,
    SafeModeBannerProjection, SlotPresentationMode, TABLET_BREAKPOINT_PX, TargetPlatform,
    ViewportClass, project_host_view,
};
pub use html_surface::{
    HtmlRenderContext, render_surface_v2_html, render_unsupported_component_badge,
};
pub use markdown::{
    MarkdownBlock, MarkdownInline, TableAlignment, escape_html, inlines_to_plain_text,
    parse_inlines, parse_markdown, sanitize_markdown_url,
};
pub use shell::{
    ActiveRunIndicator, ActivityBadgeCounts, ArtifactItemViewModel, ArtifactsPanelViewModel,
    AttachmentChipViewModel, AttachmentUploadState, BrowserObservationState,
    BrowserObservationViewModel, ChannelDrawerEdge, ChannelItemViewModel, ComposerPlacement,
    ComposerViewModel, DEFAULT_SAFARI_IME_GUARD_MS, DeliveryStatus, HISTORY_HOVER_DELAY_MS,
    HistoryActionIntent, HistoryChatItemViewModel, HistoryOverlayViewModel, IME_PROCESS_KEY_CODE,
    ImeCompositionGuard, KeysetPaginationViewModel, LayoutFormFactor, MessageRole,
    MobileNavigationLayout, ModelOptionViewModel, ModelSelectorViewModel, NavDestination,
    NavRailViewModel, NoteItemViewModel, NotesPanelViewModel, OverlayTriggerMode, RightPanelTab,
    RightPanelViewModel, RunSummaryViewModel, RunsAndApprovalsPanelViewModel, ShellActionIntent,
    SpaceRailItemViewModel, SpaceRailOrientation, StreamingIndicatorViewModel,
    ThreadPanelViewModel, TimelineLoadState, TimelineMessageViewModel, TimelineViewModel,
    V8ShellViewModel, VirtualScrollWindow, WatchSummaryViewModel, compute_virtual_window,
};
pub use surface::{
    ProjectedActionBinding, ProjectedChartPoint, ProjectedChartSeries, ProjectedNode,
    ProjectedProps, ProjectedSelectOption, ProjectedSurface, ProjectedTabItem,
    ProjectedTableColumn, SemanticRole, SurfaceProjectionError, project_surface, resolve_binding,
    value_to_display_string,
};
pub use tokens::{
    ColorScheme, DesignTokensProjection, NumericDesignTokens, NumericMotionTokens,
    NumericOpacityTokens, NumericPaletteTokens, NumericProtectedPaletteTokens,
    NumericProtectedShellTokens, NumericRadiiTokens, NumericSpacingTokens, NumericTypographyTokens,
    rgba_to_css_hex,
};
pub use trusted_shell::{
    BrowserTakeoverBanner, BrowserTakeoverState, EmergencyStopControl,
    GENERATED_SURFACE_MAX_Z_INDEX, ReservedEdge, ReservedRegionContract, SafeStartBannerViewModel,
    TRUSTED_SHELL_MIN_HEIGHT_PX, TRUSTED_SHELL_Z_INDEX, TrustedApprovalBanner, TrustedAuthStatus,
    TrustedShellViewModel, TrustedShellViolation,
};

pub use remote_devices::{
    RemoteDeviceBadgeTone, RemoteDeviceCapabilitiesInput, RemoteDeviceConsentInput,
    RemoteDeviceConsentViewModel, RemoteDeviceDispatchInput, RemoteDeviceDispatchViewModel,
    RemoteDeviceItemViewModel, RemoteDevicePairingInput, RemoteDevicePairingViewModel,
    RemoteDeviceProjectionInput, RemoteDeviceStatusView, RemoteDevicesProjectionInput,
    RemoteDevicesViewModel, RemoteManagementMode, project_remote_devices,
};

pub use privacy::{
    DsarExportViewState, ERASURE_CONFIRMATION_PHRASE, ErasurePreviewInput, ErasureWorkflowState,
    LegalHoldItemViewModel, MAX_RETENTION_DAYS, MIN_RETENTION_DAYS, PRIVACY_ADMIN_GATE_MESSAGE,
    PrivacyActionIntent, PrivacyBadgeTone, PrivacyControlViewModel, PrivacyJobItemViewModel,
    PrivacyViewModelState, PrivacyWorkflowError, RetentionPolicyItemViewModel,
    render_privacy_settings_section_html,
};

pub use workspace_hub::{
    ArtifactHandoffVm, AutonomyJourneyVm, ConnectorOAuthState, ConnectorQuotaVm,
    DevCycleEvidenceVm, DevelopmentExecutionJourneyVm, DeviceExecutionVm, ExecutionTargetKind,
    FeedbackCorrectionVm, IntegrationsJourneyVm, MemoryApprovalVm, MemoryPrivacyJourneyVm,
    NotificationDigestVm, TelegramLinkVm, WatchChangeDiffVm, WorkspaceActionError,
    WorkspaceActionState, WorkspaceHubAction, WorkspaceHubInput, WorkspaceHubSection,
    WorkspaceHubSectionTabVm, WorkspaceHubViewModel, WorkspaceLocale, WorkspacePlatform,
    WorkspaceRouteSpec, WorkspaceWatchVm, is_forbidden_internal_or_admin_route,
};
