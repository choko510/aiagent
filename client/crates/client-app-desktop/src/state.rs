use crate::activity_panel::{
    ActivityPanelAction, ActivityPanelState, ApprovalPanelItem, render_activity_panel,
};
use crate::artifact_panel::{
    ArtifactPanelAction, ArtifactPanelTelemetry, ArtifactWorkspacePanelState,
    render_artifact_workspace_panel,
};
use crate::chat_view::{ChatUiIntent, ChatViewUiState, render_chat_center_panel};
use crate::cli::CliConfig;
use crate::device_panel::{DevicePanelAction, DevicePanelState, render_device_panel};
use crate::fonts::LoadedFontInfo;
use crate::ime_clipboard::{
    DesktopImeController, DroppedAttachmentInput, KeyboardNavCommand, collect_dropped_attachments,
    extract_keyboard_nav,
};
use crate::navigation_view::{
    NavUiIntent, NavigationUiDrafts, render_history_overlay, render_left_navigation_sidebar,
    render_right_contextual_panel,
};
use crate::observe_panel::{ObservePanelAction, ObservePanelState, render_observe_panel};
use crate::product_bridge::{
    AutonomyBridgeOutcome, BridgeCommand, BridgeEvent, PersistedDesktopUiState,
    PrivacyBridgeOutcome, ProductBridge, core_to_dto_message, dto_to_core_activity,
    dto_to_core_channel, dto_to_core_chat, dto_to_core_message, dto_to_core_note,
    dto_to_core_page_info, dto_to_core_space, dto_to_core_thread, execute_autonomy_intent,
    is_stale_epoch, load_persisted_ui_state, make_login_action, privacy_data_category_str,
    privacy_job_kind_str, privacy_job_status_is_in_progress, privacy_subject_type_str,
    save_persisted_ui_state,
};
use crate::sample_data::{build_offline_dataset, sample_preview_surface};
use crate::shell::{
    DesktopPlatformV2ShellState, DesktopShellRenderTelemetry, render_desktop_platform_v2_shell,
    render_desktop_slot, render_trusted_desktop_shell_bar_with_device_stop,
};
use crate::studio_panel::{DesktopStudioV2Controller, StudioPanelState};
use crate::virtualizer::MessageVirtualizer;
use crate::workspace_links::{
    WorkspaceLinksAction, WorkspaceLinksState, render_workspace_links_panel,
};
use client_core::{
    Action, AppState, AttachmentDraft, AttachmentUploadStatus, Effect, KeysetPageInfo, RightPanel,
    reduce,
};
use client_render_egui::{
    AuthStatus, AutonomyPanel, AutonomyPanelDraft, AutonomyPanelEvents, PendingApprovalBanner,
    RenderOutput, SettingsPrivacyDraft, SettingsPrivacyEvents, SettingsPrivacyPanel,
    SurfaceRenderState, SurfaceRenderer, TrustedShellState, apply_theme_to_egui,
    render_settings_section_bar, to_color32,
};
use client_theme::{
    ProtectedShellInvariants, SafeStartController, SafeStartOutcome, SafeStartSource,
    ThemeSnapshot, builtin_snapshots,
};
use client_transport::autonomy::{
    CampaignControlResponseDto, CampaignSummaryDto, GoalDto, ScheduleDto,
};
use client_transport::{
    ActivityResponseDto, ChannelDto, MessageDto, OriginConfig, OverflowPolicy, PersonalChatDto,
    ProductClient, SpaceDto, SseCoalescingQueue, StudioStateDto,
};
use client_ui_model::{
    ActionIntentV1, CanonicalUiSurfaceV1, SettingsSectionId, ValidationResult,
    validate_surface_value,
};
use client_view_model::autonomy::{
    AutonomyActionIntent, AutonomyPanelState, CampaignCycleStatusVm, GoalKindVm,
    PersistentGoalControlVm, ScheduleControlVm,
};
use client_view_model::{
    ErasurePreviewInput, LegalHoldItemViewModel, PrivacyActionIntent, PrivacyBadgeTone,
    PrivacyJobItemViewModel, PrivacyViewModelState, RetentionPolicyItemViewModel,
};
use egui::{Frame, Margin, RichText, ScrollArea, Stroke};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CenterView {
    Messages,
    Activity,
    Autonomy,
    Observe,
    Artifacts,
    Studio,
    WorkspaceLinks,
    Device,
    Settings,
    SurfacePreview,
}

#[derive(Debug, Clone, Default)]
pub struct FrameTelemetry {
    pub shell: DesktopShellRenderTelemetry,
    pub visible_message_count: usize,
    pub rendered_surface_outputs: Vec<RenderOutput>,
    pub preview_surface_output: Option<RenderOutput>,
    pub scroll_viewport_h: f32,
    pub scroll_content_w: f32,
    pub artifact_panel: Option<ArtifactPanelTelemetry>,
}

pub struct DesktopAppState {
    pub safe_start: SafeStartController,
    pub safe_start_outcome: SafeStartOutcome,
    pub startup_marked: bool,
    pub theme: ThemeSnapshot,
    pub invariants: ProtectedShellInvariants,
    pub shell_state: TrustedShellState,
    pub font_info: LoadedFontInfo,
    pub trusted_web_url: Option<String>,
    pub center_view: CenterView,
    pub show_right_panel: bool,
    pub chats: Vec<PersonalChatDto>,
    pub spaces: Vec<SpaceDto>,
    pub channels: Vec<ChannelDto>,
    pub messages: Vec<MessageDto>,
    pub activity: ActivityResponseDto,
    pub studio: StudioStateDto,
    pub selected_space_id: Option<String>,
    pub selected_channel_id: Option<String>,
    pub preview_surface_validation: ValidationResult<CanonicalUiSurfaceV1>,
    pub surface_state: SurfaceRenderState,
    pub virtualizer: MessageVirtualizer,
    pub sse_queue: SseCoalescingQueue,
    pub program_scroll_y: Option<f32>,
    pub last_viewport_h: f32,
    pub last_content_w: f32,
    pub status_notice: String,
    pub recorded_read_only_intents: Vec<ActionIntentV1>,
    pub is_live_mode: bool,
    pub core: AppState,
    pub ime: DesktopImeController,
    pub nav_drafts: NavigationUiDrafts,
    pub chat_ui: ChatViewUiState,
    pub activity_panel: ActivityPanelState,
    pub observe_panel: ObservePanelState,
    pub artifact_workspace_panel: ArtifactWorkspacePanelState,
    pub last_artifact_telemetry: ArtifactPanelTelemetry,
    pub recorded_artifact_actions: Vec<ArtifactPanelAction>,
    pub workspace_links: WorkspaceLinksState,
    pub device_panel: DevicePanelState,
    pub studio_panel: StudioPanelState,
    pub platform_v2_shell: DesktopPlatformV2ShellState,
    pub studio_v2: DesktopStudioV2Controller,
    pub privacy_state: PrivacyViewModelState,
    pub privacy_draft: SettingsPrivacyDraft,
    pub last_privacy_events: SettingsPrivacyEvents,
    pub autonomy_panel: AutonomyPanelState,
    pub autonomy_draft: AutonomyPanelDraft,
    pub last_autonomy_events: AutonomyPanelEvents,
    pub workspace_hub_input: client_view_model::WorkspaceHubInput,
    pub workspace_hub_section: client_view_model::WorkspaceHubSection,
    pub workspace_hub_locale: client_view_model::WorkspaceLocale,
    pub workspace_hub_action_state: client_view_model::WorkspaceActionState,
    bridge: ProductBridge,
    live_sync_pending: bool,
    state_dir: PathBuf,
    next_op_seq: u64,
    start_instant: Instant,
    active_server_url: Option<String>,
    last_bearer_token: Option<String>,
}

impl DesktopAppState {
    pub fn new(cli: &CliConfig, ctx: &egui::Context, font_info: LoadedFontInfo) -> Self {
        let theme_dir = cli
            .theme_dir
            .clone()
            .unwrap_or_else(default_theme_state_dir);
        let safe_start = SafeStartController::new(theme_dir.clone());

        let requested_theme_raw = cli
            .theme_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok());
        let safe_start_outcome = safe_start.begin_startup(requested_theme_raw.as_deref());
        let theme = safe_start_outcome.snapshot.clone();
        apply_theme_to_egui(ctx, &theme);

        let invariants = ProtectedShellInvariants::builtin_default();
        let is_live_mode = cli.is_product_mode();
        let persisted = load_persisted_ui_state(&theme_dir);

        let effective_server_url = cli.server_url.clone().or_else(|| {
            if is_live_mode {
                persisted.server_url.clone()
            } else {
                None
            }
        });

        let trusted_web_url = effective_server_url
            .as_deref()
            .and_then(crate::workspace_links::TrustedServerOrigin::parse)
            .map(|origin| origin.url_for("/activity"));

        let mut virtualizer = MessageVirtualizer::new(8.0);
        let mut core = AppState {
            active_theme: theme.clone(),
            ..AppState::default()
        };
        core.chat.selected_model = persisted.selected_model.clone();

        let (
            auth_status,
            pending_approval,
            chats,
            spaces,
            channels,
            messages,
            activity,
            studio,
            selected_space_id,
            selected_channel_id,
            preview_surface_validation,
        ) = if is_live_mode {
            (
                AuthStatus::NeedsReauth {
                    reason: if effective_server_url.is_some() {
                        "セッションを確認中...".to_string()
                    } else {
                        "サーバーURLとトークンでログインしてください".to_string()
                    },
                },
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                ActivityResponseDto::default(),
                StudioStateDto::default(),
                persisted.selected_space_id.clone(),
                persisted.selected_channel_id.clone(),
                validate_surface_value(&sample_preview_surface()),
            )
        } else {
            // Strictly only when should_load_sample_data() is true (--offline-sample / --bench / --fixture / legacy default)
            let dataset = build_offline_dataset(cli.fixture_count);
            let sel_sp = dataset.spaces.first().map(|s| s.id.clone());
            let sel_ch = dataset.channels.first().map(|c| c.id.clone());
            let prev_val = validate_surface_value(&dataset.preview_surface);
            virtualizer.sync_messages(&dataset.messages, 780.0);
            let pending = derive_pending_approval(&dataset.activity);

            core.navigation.personal_chats = dataset.chats.iter().map(dto_to_core_chat).collect();
            core.navigation.spaces = dataset.spaces.iter().map(dto_to_core_space).collect();
            for ch in &dataset.channels {
                core.navigation
                    .channels_by_space
                    .entry(ch.space_id.clone())
                    .or_default()
                    .push(dto_to_core_channel(ch));
            }
            if let Some(sp) = &sel_sp {
                core.navigation.select_space(sp);
            }
            if let Some(ch) = &sel_ch {
                core.chat.channel_id = Some(ch.clone());
                let core_msgs: Vec<_> = dataset.messages.iter().map(dto_to_core_message).collect();
                core.chat
                    .merge_page(core_msgs, KeysetPageInfo::default(), false);
            }

            (
                AuthStatus::Authenticated {
                    principal_label: "Offline Sample (Read-Only)".to_string(),
                },
                pending,
                dataset.chats,
                dataset.spaces,
                dataset.channels,
                dataset.messages,
                dataset.activity,
                dataset.studio,
                sel_sp,
                sel_ch,
                prev_val,
            )
        };

        let shell_state = TrustedShellState {
            auth_status,
            pending_approval,
            emergency_stop_active: false,
        };

        let bridge = ProductBridge::spawn(ctx.clone());
        let mut live_sync_pending = false;

        if is_live_mode && let Some(url) = &effective_server_url {
            live_sync_pending = true;
            let has_explicit_cli_creds = cli
                .bearer_token
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
                || cli.cookie.as_deref().is_some_and(|v| !v.trim().is_empty());
            if has_explicit_cli_creds {
                bridge.send(BridgeCommand::ConnectAndSync {
                    session_epoch: core.session.scope.session_epoch,
                    server_url: url.clone(),
                    bearer_token: cli.bearer_token.clone(),
                    cookie: cli.cookie.clone(),
                    csrf_token: cli.csrf_token.clone(),
                });
            } else {
                bridge.send(BridgeCommand::RestoreSession {
                    session_epoch: core.session.scope.session_epoch,
                    server_url: url.clone(),
                    profile_id: persisted.active_profile_id.clone(),
                });
            }
        }

        let mut chat_ui = ChatViewUiState::default();
        if let Some(url) = &effective_server_url {
            chat_ui.login_server_url = url.clone();
        }

        Self {
            safe_start,
            safe_start_outcome,
            startup_marked: false,
            theme,
            invariants,
            shell_state,
            font_info,
            trusted_web_url,
            center_view: CenterView::Messages,
            show_right_panel: false,
            chats,
            spaces,
            channels,
            messages,
            activity,
            studio,
            selected_space_id,
            selected_channel_id,
            preview_surface_validation,
            surface_state: SurfaceRenderState::default(),
            virtualizer,
            sse_queue: SseCoalescingQueue::new(32, 1, OverflowPolicy::EvictOldest),
            program_scroll_y: None,
            last_viewport_h: 600.0,
            last_content_w: 780.0,
            status_notice: if is_live_mode {
                if effective_server_url.is_some() {
                    "Spaces V8 サーバーに接続中...".to_string()
                } else {
                    "サーバーURLとトークンを入力してログインしてください".to_string()
                }
            } else {
                "オフラインプレビューモード（閲覧専用）".to_string()
            },
            recorded_read_only_intents: Vec::new(),
            is_live_mode,
            core,
            ime: DesktopImeController::new(),
            nav_drafts: NavigationUiDrafts::default(),
            chat_ui,
            activity_panel: ActivityPanelState::default(),
            observe_panel: ObservePanelState::default(),
            artifact_workspace_panel: ArtifactWorkspacePanelState::default(),
            last_artifact_telemetry: ArtifactPanelTelemetry::default(),
            recorded_artifact_actions: Vec::new(),
            workspace_links: {
                let mut wl = WorkspaceLinksState::default();
                wl.set_trusted_server_url(effective_server_url.as_deref());
                wl
            },
            device_panel: {
                let mut dp = DevicePanelState::default();
                dp.sync_ui_identity(None, effective_server_url.clone());
                dp
            },
            studio_panel: StudioPanelState::default(),
            platform_v2_shell: {
                let mut shell = DesktopPlatformV2ShellState::default();
                for cand in &mut shell.candidates {
                    cand.enabled = false;
                }
                shell.recompose();
                shell
            },
            studio_v2: {
                let mut ctrl = DesktopStudioV2Controller::default();
                for cand in &mut ctrl.candidates {
                    cand.enabled = false;
                }
                ctrl.recompose();
                ctrl
            },
            privacy_state: PrivacyViewModelState::new(),
            privacy_draft: SettingsPrivacyDraft::default(),
            last_privacy_events: SettingsPrivacyEvents::default(),
            autonomy_panel: AutonomyPanelState::default(),
            autonomy_draft: AutonomyPanelDraft::default(),
            last_autonomy_events: AutonomyPanelEvents::default(),
            workspace_hub_input: client_view_model::WorkspaceHubInput::default(),
            workspace_hub_section: client_view_model::WorkspaceHubSection::default(),
            workspace_hub_locale: client_view_model::WorkspaceLocale::default(),
            workspace_hub_action_state: client_view_model::WorkspaceActionState::default(),
            bridge,
            live_sync_pending,
            state_dir: theme_dir,
            next_op_seq: 1,
            start_instant: Instant::now(),
            active_server_url: effective_server_url,
            last_bearer_token: cli.bearer_token.clone(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    fn next_logical_op_id(&mut self, prefix: &str) -> String {
        let seq = self.next_op_seq;
        self.next_op_seq += 1;
        format!("{prefix}-{seq}")
    }

    pub fn safe_start_source_label(&self) -> &'static str {
        match self.safe_start_outcome.source {
            SafeStartSource::Requested => "requested",
            SafeStartSource::LastKnownGood => "lkg",
            SafeStartSource::BuiltinSafeStart => "builtin_safe_start",
        }
    }

    pub fn mark_first_frame_succeeded(&mut self) {
        if !self.startup_marked {
            let _ = self.safe_start.mark_startup_succeeded(&self.theme);
            self.startup_marked = true;
        }
    }

    pub fn switch_builtin_theme(&mut self, ctx: &egui::Context, theme_id: &str) {
        if let Some(snap) = builtin_snapshots().into_iter().find(|s| s.id == theme_id) {
            self.theme = snap.clone();
            self.core.active_theme = snap;
            apply_theme_to_egui(ctx, &self.theme);
            let _ = self.safe_start.mark_startup_succeeded(&self.theme);
            self.status_notice = format!(
                "Switched theme to {} (Safe-Start LKG updated)",
                self.theme.id
            );
        }
    }

    pub fn reload_preview_surface(&mut self) {
        if self.is_live_mode {
            return;
        }
        let val = sample_preview_surface();
        self.preview_surface_validation = validate_surface_value(&val);
    }

    pub fn is_live_sync_pending(&self) -> bool {
        self.live_sync_pending
    }

    pub fn poll_live_sync(&mut self) {
        let events = self.bridge.try_recv_events();
        for ev in events {
            let current_epoch = self.core.session.scope.session_epoch;
            if is_stale_epoch(current_epoch, ev.session_epoch()) {
                // Strictly discard stale-epoch responses
                continue;
            }
            self.handle_bridge_event(ev);
        }
    }

    /// Drains Browser Live Observation & Takeover bridge events with strict `session_epoch` fencing
    /// and feeds real binary frames / status frames into `self.observe_panel`.
    pub fn poll_observe_events(&mut self, ctx: &egui::Context) {
        use crate::product_bridge::ObserveBridgeEvent;
        let obs_events = self.bridge.try_recv_observe_events();
        for ev in obs_events {
            let current_epoch = self.core.session.scope.session_epoch;
            if is_stale_epoch(current_epoch, ev.session_epoch()) {
                continue;
            }
            match ev {
                ObserveBridgeEvent::StatusLoaded { status, .. } => {
                    self.observe_panel.apply_server_capability(&status);
                    if status.observation_available
                        && self.observe_panel.active_subscription_id.is_none()
                    {
                        let task_id = status
                            .task_id
                            .clone()
                            .or_else(|| self.observe_panel.scoped_task_id.clone())
                            .unwrap_or_else(|| status.session_id.clone());
                        self.bridge.send(BridgeCommand::ObserveStart {
                            session_epoch: current_epoch,
                            session_id: status.session_id,
                            task_id,
                            tab_id: status.active_tab_id,
                            fps: None,
                            format: Some("jpeg".to_string()),
                            idempotency_key: None,
                        });
                    }
                }
                ObserveBridgeEvent::SubscriptionStarted {
                    session_id,
                    subscription_id,
                    tab_id,
                    ..
                } => {
                    self.observe_panel.active_session_id = Some(session_id);
                    self.observe_panel.active_subscription_id = Some(subscription_id);
                    self.observe_panel.active_tab_id = Some(tab_id);
                    self.observe_panel.freshness = crate::observe_panel::ObserveFreshness::Stale;
                }
                ObserveBridgeEvent::BinaryFrame { raw_frame, .. } => {
                    let task_id = self
                        .observe_panel
                        .scoped_task_id
                        .clone()
                        .unwrap_or_default();
                    let _ = self
                        .observe_panel
                        .ingest_ws_binary_frame(ctx, &task_id, &raw_frame);
                }
                ObserveBridgeEvent::StatusFrame { status_json, .. } => {
                    self.observe_panel.ingest_ws_status_text(&status_json);
                }
                ObserveBridgeEvent::TabSwitched { response, .. } => {
                    self.observe_panel.active_tab_id = Some(response.tab_id);
                }
                ObserveBridgeEvent::SubscriptionClosed { .. } => {
                    self.observe_panel.active_subscription_id = None;
                    self.observe_panel.wipe_texture_and_bytes();
                    self.observe_panel.freshness =
                        crate::observe_panel::ObserveFreshness::Disconnected;
                }
                ObserveBridgeEvent::TakeoverActive { response, .. } => {
                    self.observe_panel.takeover =
                        crate::observe_panel::TakeoverTrustedUiState::Active {
                            task_id: self
                                .observe_panel
                                .scoped_task_id
                                .clone()
                                .unwrap_or_default(),
                            ticket_id: String::new(),
                            lease_id: response.lease_id,
                            approval_id: String::new(),
                            expires_at_ms: None,
                        };
                    self.observe_panel.wipe_texture_and_bytes();
                    self.observe_panel.freshness = crate::observe_panel::ObserveFreshness::Paused;
                    self.status_notice = "Human Takeover lease active.".to_string();
                }
                ObserveBridgeEvent::TakeoverInputApplied { response, .. } => {
                    self.status_notice = format!(
                        "Takeover input {}: accepted={}",
                        response.status, response.accepted
                    );
                }
                ObserveBridgeEvent::TakeoverHandedBack { .. } => {
                    self.observe_panel.takeover =
                        crate::observe_panel::TakeoverTrustedUiState::Idle;
                    self.status_notice = "Human Takeover handed back to agent.".to_string();
                }
                ObserveBridgeEvent::WsDisconnected { reason, .. } => {
                    self.observe_panel.wipe_texture_and_bytes();
                    self.observe_panel.freshness =
                        crate::observe_panel::ObserveFreshness::Disconnected;
                    self.observe_panel.last_error = Some(reason);
                }
            }
        }
    }

    /// Switches active server or workspace profile through `BridgeCommand::SwitchServerOrWorkspace`,
    /// bumping `session_epoch`, wiping observe textures, and isolating credentials.
    /// Clears all decoded artifact image caches across both `artifact_workspace_panel`
    /// and `platform_v2_shell` (`SurfaceV2RenderState` + scoped states + studio preview).
    pub fn clear_artifact_image_caches(&mut self) {
        self.artifact_workspace_panel
            .base
            .image_cache
            .borrow_mut()
            .clear();
        self.platform_v2_shell.surface_state.image_cache.clear();
        for s in self.platform_v2_shell.scoped_surface_states.values_mut() {
            s.image_cache.clear();
        }
    }

    /// Unifies Desktop UI locale propagation across Workspace Hub and artifact/panel views.
    pub fn set_workspace_locale(&mut self, locale: client_view_model::WorkspaceLocale) {
        self.workspace_hub_locale = locale;
        self.artifact_workspace_panel.base.locale_ja = locale.is_ja();
        self.platform_v2_shell.surface_state.locale_ja = locale.is_ja();
    }

    /// Projects current Desktop state into the shared `WorkspaceHubViewModel`.
    #[must_use]
    pub fn project_workspace_hub(&self) -> client_view_model::WorkspaceHubViewModel {
        let mut input = self.workspace_hub_input.clone();
        input.active_section = self.workspace_hub_section;
        input.action_state = self.workspace_hub_action_state.clone();
        input.privacy = Some(self.privacy_state.project());
        crate::activity_panel::project_desktop_workspace_hub_from_activity(
            &self.activity_panel,
            input,
            self.workspace_hub_locale,
        )
    }

    /// Requests an authenticated artifact download through `ProductBridge`.
    pub fn request_artifact_download(&mut self, artifact_id: impl Into<String>) {
        if self.is_live_mode {
            self.bridge.send(BridgeCommand::DownloadArtifact {
                session_epoch: self.core.session.scope.session_epoch,
                artifact_id: artifact_id.into(),
            });
        }
    }

    /// Requests initial Workspace Hub domain GET loads through `ProductBridge`.
    pub fn refresh_workspace_hub_domains(&mut self) {
        if self.is_live_mode {
            self.bridge.send(BridgeCommand::RefreshWorkspaceHubDomains {
                session_epoch: self.core.session.scope.session_epoch,
            });
        }
    }

    /// Dispatches a `WorkspaceHubAction` through the fail-closed route guard and `ProductBridge`.
    pub fn dispatch_workspace_hub_action(&mut self, action: client_view_model::WorkspaceHubAction) {
        let mut vm = self.project_workspace_hub();
        match vm.prepare_action(&action) {
            Ok(route) => {
                if !self.is_live_mode {
                    let detail =
                        "Live server connection required to execute Workspace Hub actions."
                            .to_string();
                    self.workspace_hub_action_state =
                        client_view_model::WorkspaceActionState::Failed {
                            detail: detail.clone(),
                        };
                    self.status_notice = detail;
                    return;
                }
                let platform = vm.platform;
                self.workspace_hub_action_state = vm.action_state;
                let idem_key = if route.method != "GET" {
                    Some(self.next_logical_op_id("wshub"))
                } else {
                    None
                };
                self.bridge.send(BridgeCommand::ExecuteWorkspaceHubAction {
                    session_epoch: self.core.session.scope.session_epoch,
                    platform,
                    action,
                    idempotency_key: idem_key,
                });
            }
            Err(err) => {
                let detail = err.to_string();
                self.workspace_hub_action_state = client_view_model::WorkspaceActionState::Failed {
                    detail: detail.clone(),
                };
                self.status_notice = detail;
            }
        }
    }

    pub fn switch_server_or_workspace(
        &mut self,
        server_url: String,
        profile_id: Option<String>,
        purge_previous_credentials: bool,
    ) {
        self.core.session.scope.session_epoch =
            self.core.session.scope.session_epoch.saturating_add(1);
        let epoch = self.core.session.scope.session_epoch;
        self.active_server_url = Some(server_url.clone());
        self.observe_panel.reset_fail_closed();
        self.clear_artifact_image_caches();
        self.live_sync_pending = true;
        self.bridge.send(BridgeCommand::SwitchServerOrWorkspace {
            session_epoch: epoch,
            server_url,
            profile_id,
            purge_previous_credentials,
        });
    }

    /// Requests an authenticated logout, bumping `session_epoch`, wiping observe textures,
    /// and sending `BridgeCommand::Logout` to revoke server session and purge OS `SecretStore`.
    pub fn request_logout(&mut self) {
        self.core.session.scope.session_epoch =
            self.core.session.scope.session_epoch.saturating_add(1);
        let epoch = self.core.session.scope.session_epoch;
        self.last_bearer_token = None;
        self.chat_ui.login_token.clear();
        self.observe_panel.reset_fail_closed();
        self.clear_artifact_image_caches();
        self.bridge.send(BridgeCommand::Logout {
            session_epoch: epoch,
        });
    }

    fn handle_bridge_event(&mut self, ev: BridgeEvent) {
        match ev {
            BridgeEvent::LiveSyncCompleted {
                session_epoch: _,
                payload,
            } => {
                self.live_sync_pending = false;
                let login_action = make_login_action(&payload, self.last_bearer_token.clone());
                self.dispatch_core_action(login_action);

                self.shell_state.auth_status = AuthStatus::Authenticated {
                    principal_label: payload.auth_label.clone(),
                };
                self.device_panel.sync_ui_identity(
                    Some(payload.user_id.clone()),
                    self.active_server_url.clone(),
                );
                self.shell_state.pending_approval = derive_pending_approval(&payload.activity);

                self.chats = payload.chats.clone();
                self.spaces = payload.spaces.clone();
                self.channels = payload.channels.clone();
                self.messages = payload.messages.clone();
                self.activity = payload.activity.clone();
                self.studio = payload.studio.clone();
                self.studio_panel.studio_state = payload.studio.clone();
                self.activity_panel.badge_counts = payload.activity.badge_counts.clone();
                self.activity_panel.feed = payload.activity.items.clone();
                self.activity_panel.approvals = payload
                    .activity
                    .items
                    .iter()
                    .filter_map(ApprovalPanelItem::from_activity_dto)
                    .collect();

                self.core.navigation.personal_chats =
                    self.chats.iter().map(dto_to_core_chat).collect();
                self.core.navigation.spaces = self.spaces.iter().map(dto_to_core_space).collect();
                self.core.navigation.channels_by_space.clear();
                for ch in &self.channels {
                    self.core
                        .navigation
                        .channels_by_space
                        .entry(ch.space_id.clone())
                        .or_default()
                        .push(dto_to_core_channel(ch));
                }

                let (act_items, act_counts) = dto_to_core_activity(&self.activity);
                self.core.activity.feed = act_items;
                self.core.activity.badge_counts = act_counts;

                self.selected_space_id = self.spaces.first().map(|s| s.id.clone());
                self.selected_channel_id = self.channels.first().map(|c| c.id.clone());

                if let Some(ch_id) = self.selected_channel_id.clone() {
                    if let Some(sp_id) = self.selected_space_id.clone() {
                        self.core.navigation.select_channel(sp_id, ch_id.clone());
                    }
                    self.core.chat.channel_id = Some(ch_id.clone());
                    let core_msgs: Vec<_> = self.messages.iter().map(dto_to_core_message).collect();
                    let page_info = dto_to_core_page_info(&payload.page_info);
                    self.core.chat.merge_page(core_msgs, page_info, false);
                    self.bridge.send(BridgeCommand::OpenChannelSse {
                        session_epoch: self.core.session.scope.session_epoch,
                        channel_id: ch_id,
                        thread_id: None,
                        last_event_id: None,
                        revocation_epoch: self.studio.revocation_epoch,
                    });
                } else {
                    self.core.navigation.open_home();
                }

                // Hydrate authoritative Platform 2.0 state on connect/login (Reviewer B P1-4)
                self.bridge.send(BridgeCommand::ExecuteStudioV2 {
                    session_epoch: self.core.session.scope.session_epoch,
                    command: crate::studio_panel::StudioV2Command::FetchState,
                });

                self.sse_queue
                    .set_revocation_epoch(self.studio.revocation_epoch);
                if self.sse_queue.take_revocation_invalidation() {
                    self.status_notice = format!(
                        "Synced live projection (revocationEpoch={})",
                        self.studio.revocation_epoch
                    );
                } else {
                    self.status_notice = "Live Spaces V8 session synced".to_string();
                }
                self.virtualizer
                    .sync_messages(&self.messages, self.last_content_w);
                self.persist_ui_state();
            }
            BridgeEvent::Unauthenticated {
                session_epoch: _,
                reason,
            } => {
                self.live_sync_pending = false;
                self.clear_live_projection_on_failure();
                self.dispatch_core_action(Action::AuthFailed {
                    reason: reason.clone(),
                });
                self.shell_state.auth_status = AuthStatus::NeedsReauth {
                    reason: reason.clone(),
                };
                self.status_notice = format!("Re-authentication required: {reason}");
            }
            BridgeEvent::Error {
                session_epoch: _,
                context,
                message,
            } => {
                if context == "studio_v2" {
                    self.studio_v2.apply_server_error(&message);
                    self.platform_v2_shell.sync_from_controller(&self.studio_v2);
                }
                if matches!(
                    context.as_str(),
                    "sync" | "connect" | "login_sync" | "restore_session" | "restore_session_store"
                ) {
                    self.live_sync_pending = false;
                    self.clear_live_projection_on_failure();
                    self.shell_state.auth_status = AuthStatus::NeedsReauth {
                        reason: format!("Live sync error: {message}"),
                    };
                    self.status_notice = format!("Live sync failed: {message}");
                } else {
                    self.status_notice = format!("Error ({context}): {message}");
                }
            }
            BridgeEvent::SpacesLoaded {
                session_epoch: _,
                spaces,
            } => {
                self.spaces = spaces;
                self.core.navigation.spaces = self.spaces.iter().map(dto_to_core_space).collect();
            }
            BridgeEvent::SpaceCreated {
                session_epoch: _,
                space,
                default_channel,
            } => {
                self.spaces.push(space.clone());
                self.core.navigation.spaces.push(dto_to_core_space(&space));
                if let Some(ch) = default_channel {
                    self.channels.push(ch.clone());
                    self.core
                        .navigation
                        .channels_by_space
                        .entry(space.id.clone())
                        .or_default()
                        .push(dto_to_core_channel(&ch));
                }
                self.dispatch_core_action(Action::SelectSpace {
                    space_id: space.id.clone(),
                });
                self.selected_space_id = Some(space.id);
                self.persist_ui_state();
            }
            BridgeEvent::ChannelsLoaded {
                session_epoch: _,
                space_id,
                channels,
            } => {
                self.channels = channels.clone();
                let summaries: Vec<_> = channels.iter().map(dto_to_core_channel).collect();
                self.core
                    .navigation
                    .channels_by_space
                    .insert(space_id, summaries);
            }
            BridgeEvent::ChannelCreated {
                session_epoch: _,
                space_id,
                channel,
            } => {
                self.channels.push(channel.clone());
                self.core
                    .navigation
                    .channels_by_space
                    .entry(space_id.clone())
                    .or_default()
                    .push(dto_to_core_channel(&channel));
                self.dispatch_core_action(Action::SelectChannel {
                    space_id,
                    channel_id: channel.id,
                });
            }
            BridgeEvent::PersonalChatsLoaded {
                session_epoch: _,
                chats,
            } => {
                self.chats = chats;
                self.core.navigation.personal_chats =
                    self.chats.iter().map(dto_to_core_chat).collect();
            }
            BridgeEvent::PersonalChatCreated {
                session_epoch: _,
                chat,
            } => {
                let ch_id = chat
                    .default_channel_id
                    .clone()
                    .unwrap_or_else(|| chat.id.clone());
                self.chats.insert(0, chat.clone());
                self.core
                    .navigation
                    .personal_chats
                    .insert(0, dto_to_core_chat(&chat));
                self.core
                    .navigation
                    .transition_home_to_chat(chat.id, ch_id.clone());
                self.core.chat.channel_id = Some(ch_id.clone());
                self.selected_channel_id = Some(ch_id.clone());
                self.bridge.send(BridgeCommand::OpenChannelSse {
                    session_epoch: self.core.session.scope.session_epoch,
                    channel_id: ch_id,
                    thread_id: None,
                    last_event_id: None,
                    revocation_epoch: self.studio.revocation_epoch,
                });
                self.persist_ui_state();
            }
            BridgeEvent::MessagesPageLoaded {
                session_epoch,
                channel_id,
                thread_id: _,
                page,
                preserve_older,
            } => {
                let items: Vec<_> = page.items.iter().map(dto_to_core_message).collect();
                let page_info = dto_to_core_page_info(&page.page_info);
                self.dispatch_core_action(Action::MessagesPageLoaded {
                    session_epoch,
                    channel_id,
                    items,
                    page_info,
                    preserve_older,
                });
                self.sync_messages_from_core();
            }
            BridgeEvent::MessageSent {
                session_epoch: _,
                channel_id: _,
                response,
                logical_op_id,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::ReconcileOperation {
                    logical_op_id,
                    server_confirmed: true,
                    now_ms,
                });
                let core_msg = dto_to_core_message(&response.message);
                self.core.chat.upsert_message(core_msg);
                self.sync_messages_from_core();
                self.status_notice = "Message sent".to_string();
            }
            BridgeEvent::MessageSendFailed {
                session_epoch: _,
                logical_op_id,
                reason,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::ReconcileOperation {
                    logical_op_id,
                    server_confirmed: false,
                    now_ms,
                });
                self.status_notice = format!("Send failed: {reason}");
            }
            BridgeEvent::SseEvent {
                session_epoch,
                event,
            } => {
                self.dispatch_core_action(Action::SseEventReceived {
                    session_epoch,
                    event,
                });
                self.dispatch_core_action(Action::DrainSseQueue { max_items: 32 });
                self.sync_messages_from_core();
            }
            BridgeEvent::SseStatus {
                session_epoch,
                status_code,
            } => {
                self.dispatch_core_action(Action::SseHttpStatus {
                    session_epoch,
                    status_code,
                });
            }
            BridgeEvent::AttachmentUploaded {
                session_epoch: _,
                local_id,
                response,
            } => {
                if let Some(att) = self
                    .core
                    .chat
                    .attachments
                    .iter_mut()
                    .find(|a| a.local_id == local_id)
                {
                    att.artifact_id = Some(response.artifact_id);
                    att.status = AttachmentUploadStatus::Completed;
                    att.progress_bytes = att.byte_length;
                }
                self.status_notice = "Attachment uploaded".to_string();
            }
            BridgeEvent::AttachmentUploadFailed {
                session_epoch: _,
                local_id,
                reason,
            } => {
                if let Some(att) = self
                    .core
                    .chat
                    .attachments
                    .iter_mut()
                    .find(|a| a.local_id == local_id)
                {
                    att.status = AttachmentUploadStatus::Failed {
                        reason: reason.clone(),
                    };
                }
                self.status_notice = format!("Attachment upload failed: {reason}");
            }
            BridgeEvent::ThreadsLoaded {
                session_epoch: _,
                channel_id,
                threads,
            } => {
                let summaries = threads.iter().map(dto_to_core_thread).collect();
                self.core
                    .navigation
                    .threads_by_channel
                    .insert(channel_id, summaries);
            }
            BridgeEvent::ThreadCreated {
                session_epoch: _,
                channel_id,
                thread,
            } => {
                self.core
                    .navigation
                    .threads_by_channel
                    .entry(channel_id.clone())
                    .or_default()
                    .push(dto_to_core_thread(&thread));
                self.core.chat.thread_id = Some(thread.id.clone());
                self.dispatch_core_action(Action::OpenRightPanel {
                    panel: RightPanel::Thread {
                        thread_id: thread.id.clone(),
                    },
                });
                self.bridge.send(BridgeCommand::FetchChannelMessagesPage {
                    session_epoch: self.core.session.scope.session_epoch,
                    channel_id,
                    thread_id: Some(thread.id),
                    before: None,
                    after: None,
                    limit: Some(50),
                    preserve_older: false,
                });
            }
            BridgeEvent::NotesLoaded {
                session_epoch: _,
                scope_kind: _,
                scope_id: _,
                notes,
            } => {
                self.core.navigation.notes = notes.iter().map(dto_to_core_note).collect();
            }
            BridgeEvent::NoteCreated {
                session_epoch: _,
                note,
            } => {
                self.core
                    .navigation
                    .notes
                    .insert(0, dto_to_core_note(&note));
                self.status_notice = format!("Saved note '{}'", note.title);
            }
            BridgeEvent::ActivityRefreshed { activity, .. } => {
                self.activity = activity.clone();
                self.shell_state.pending_approval = derive_pending_approval(&activity);
                self.activity_panel.badge_counts = activity.badge_counts.clone();
                self.activity_panel.feed = activity.items.clone();
                self.activity_panel.approvals = activity
                    .items
                    .iter()
                    .filter_map(ApprovalPanelItem::from_activity_dto)
                    .collect();
                self.status_notice = "Activity refreshed.".to_string();
            }
            BridgeEvent::ApprovalOutcomeUnknown {
                approval_id,
                reason,
                ..
            } => {
                for item in &mut self.activity_panel.approvals {
                    if item.approval_id == approval_id {
                        item.status = crate::activity_panel::ApprovalLifecycleState::OutcomeUnknown;
                    }
                }
                self.status_notice = format!(
                    "Approval '{approval_id}' outcome unknown ({reason}); blind retry locked until reconcile."
                );
            }
            BridgeEvent::StudioOutcome { outcome, .. } => {
                self.studio_panel.apply_outcome(outcome);
                self.studio = self.studio_panel.studio_state.clone();
                let rev_epoch = self.studio.revocation_epoch;
                self.observe_panel.on_revocation_epoch(rev_epoch);
                self.clear_artifact_image_caches();
                self.sse_queue.set_revocation_epoch(rev_epoch);
                if let Some(banner) = &self.studio_panel.status_banner {
                    self.status_notice = banner.clone();
                }
            }
            BridgeEvent::StudioV2Outcome { outcome, .. } => {
                self.studio_v2.apply_server_outcome(&outcome);
                self.platform_v2_shell.sync_from_controller(&self.studio_v2);
                let rev_epoch = self.studio_v2.revocation_epoch;
                self.observe_panel.on_revocation_epoch(rev_epoch);
                self.clear_artifact_image_caches();
                self.sse_queue.set_revocation_epoch(rev_epoch);
                if let Some(msg) = &self.studio_v2.status_message {
                    self.status_notice = msg.clone();
                }
            }
            BridgeEvent::ModelsLoaded { catalog, .. } => {
                let selectable = catalog.selectable_models();
                if let Some(first) = selectable.first()
                    && self.core.chat.selected_model.is_none()
                {
                    self.core.chat.selected_model = Some(first.clone());
                }
            }
            BridgeEvent::NoteUpdated { note, .. } => {
                self.status_notice = format!("Note '{}' updated.", note.title);
            }
            BridgeEvent::NoteDeleted { note_id, .. } => {
                self.status_notice = format!("Note '{note_id}' deleted.");
            }
            BridgeEvent::WatchesLoaded { watches, .. } => {
                self.status_notice = format!("Loaded {} watches.", watches.len());
            }
            BridgeEvent::WatchCreated { watch, .. } => {
                self.status_notice = format!("Watch '{}' created.", watch.title);
            }
            BridgeEvent::ArtifactDownloaded {
                artifact_id,
                content_type,
                byte_length,
                bytes,
                sha256,
                ..
            } => {
                let actual_sha256 = client_transport::sha256_hex(&bytes);
                let expected_sha256 = self
                    .artifact_workspace_panel
                    .base
                    .artifacts
                    .iter()
                    .find(|a| a.artifact_id == artifact_id)
                    .and_then(|a| a.sha256.clone());
                let digest_mismatch = !sha256.eq_ignore_ascii_case(&actual_sha256)
                    || expected_sha256.as_deref().is_some_and(|exp| {
                        let trimmed = exp.trim();
                        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&actual_sha256)
                    });
                if digest_mismatch {
                    let msg = format!(
                        "Artifact '{artifact_id}' rejected: SHA-256 verification failed (actual={actual_sha256})."
                    );
                    self.artifact_workspace_panel.base.last_download_error = Some(msg.clone());
                    self.artifact_workspace_panel.error_detail =
                        Some(client_core::product_workspace::ArtifactErrorDetail {
                            code: "ARTIFACT_SHA256_MISMATCH".to_string(),
                            message: msg.clone(),
                            retryable: false,
                            fields: Vec::new(),
                        });
                    self.status_notice = msg;
                } else {
                    let mime = content_type
                        .clone()
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    let is_image = mime.to_ascii_lowercase().starts_with("image/")
                        || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
                        || bytes.starts_with(b"BM");
                    if is_image {
                        self.artifact_workspace_panel
                            .base
                            .register_image_bytes(artifact_id.clone(), bytes.clone());
                        self.platform_v2_shell
                            .surface_state
                            .register_bytes(artifact_id.clone(), bytes.clone());
                    }
                    let max_preview = self.artifact_workspace_panel.base.max_preview_bytes;
                    if let Some(item) = self
                        .artifact_workspace_panel
                        .base
                        .artifacts
                        .iter_mut()
                        .find(|a| a.artifact_id == artifact_id)
                    {
                        item.mime_type = mime.clone();
                        item.byte_length = byte_length as u64;
                        item.sha256 = Some(actual_sha256.clone());
                        item.projection = Some(crate::artifact_panel::project_artifact_safely(
                            &item.file_name,
                            &mime,
                            &bytes,
                            byte_length as u64,
                            max_preview,
                            Some(&actual_sha256),
                        ));
                    } else {
                        let file_name = format!("{artifact_id}.bin");
                        let projection = crate::artifact_panel::project_artifact_safely(
                            &file_name,
                            &mime,
                            &bytes,
                            byte_length as u64,
                            max_preview,
                            Some(&actual_sha256),
                        );
                        self.artifact_workspace_panel.base.artifacts.push(
                            crate::artifact_panel::ArtifactPanelItem {
                                artifact_id: artifact_id.clone(),
                                file_name,
                                mime_type: mime,
                                byte_length: byte_length as u64,
                                sha256: Some(actual_sha256),
                                projection: Some(projection),
                            },
                        );
                    }
                    self.artifact_workspace_panel.base.last_download_error = None;
                    self.status_notice = format!(
                        "Downloaded and verified artifact '{artifact_id}' ({byte_length} bytes)."
                    );
                }
            }
            BridgeEvent::WorkspaceHubActionOutcome {
                status_code,
                detail,
                ..
            } => {
                let mut vm = self.project_workspace_hub();
                vm.apply_server_outcome(status_code, detail.clone());
                self.workspace_hub_action_state = vm.action_state;
                self.status_notice = detail;
            }
            BridgeEvent::WorkspaceHubDomainsLoaded { input, .. } => {
                self.workspace_hub_input.autonomy = input.autonomy;
                if !input.dev_cycles.is_empty() {
                    self.workspace_hub_input.dev_cycles = input.dev_cycles;
                }
                self.status_notice = "Workspace Hub domains synchronized.".to_string();
            }
            BridgeEvent::ArtifactDetailLoaded {
                artifact_id,
                response_json,
                ..
            } => {
                self.artifact_workspace_panel.job_progress = None;
                match self
                    .artifact_workspace_panel
                    .apply_detail_response(&response_json)
                {
                    Ok(()) => {
                        self.artifact_workspace_panel.error_detail = None;
                        self.status_notice = format!(
                            "Loaded artifact detail & version lineage for '{artifact_id}'."
                        );
                    }
                    Err(err) => {
                        self.artifact_workspace_panel.error_detail =
                            Some(client_core::product_workspace::ArtifactErrorDetail {
                                code: "ARTIFACT_DETAIL_PARSE_ERROR".to_string(),
                                message: err.clone(),
                                retryable: false,
                                fields: Vec::new(),
                            });
                        self.status_notice =
                            format!("Failed to parse artifact detail for '{artifact_id}': {err}");
                    }
                }
            }
            BridgeEvent::ArtifactComparisonLoaded {
                base_artifact_id,
                other_artifact_id,
                response_json,
                ..
            } => {
                self.artifact_workspace_panel.job_progress = None;
                match self
                    .artifact_workspace_panel
                    .apply_compare_response(&response_json)
                {
                    Ok(()) => {
                        self.artifact_workspace_panel.error_detail = None;
                        self.status_notice = format!(
                            "Loaded version comparison: '{base_artifact_id}' vs '{other_artifact_id}'."
                        );
                    }
                    Err(err) => {
                        self.artifact_workspace_panel.error_detail =
                            Some(client_core::product_workspace::ArtifactErrorDetail {
                                code: "ARTIFACT_COMPARE_PARSE_ERROR".to_string(),
                                message: err.clone(),
                                retryable: false,
                                fields: Vec::new(),
                            });
                        self.status_notice = format!(
                            "Failed to parse version comparison ('{base_artifact_id}' vs '{other_artifact_id}'): {err}"
                        );
                    }
                }
            }
            BridgeEvent::ArtifactOperationFailed {
                artifact_id,
                operation,
                error,
                ..
            } => {
                self.artifact_workspace_panel.job_progress = None;
                self.artifact_workspace_panel.error_detail =
                    Some(client_core::product_workspace::ArtifactErrorDetail {
                        code: "ARTIFACT_REQUEST_FAILED".to_string(),
                        message: error.clone(),
                        retryable: true,
                        fields: Vec::new(),
                    });
                self.status_notice =
                    format!("Artifact {operation} failed for '{artifact_id}': {error}");
            }
            BridgeEvent::RemoteDevicesLoaded {
                session_epoch,
                capabilities,
                devices,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDevicesLoaded {
                    session_epoch,
                    capabilities,
                    devices,
                    now_ms,
                });
                self.status_notice = "Remote Windows PCs refreshed.".to_string();
            }
            BridgeEvent::RemoteDeviceDetailLoaded {
                session_epoch,
                detail,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDeviceDetailLoaded {
                    session_epoch,
                    detail,
                    now_ms,
                });
            }
            BridgeEvent::RemoteDevicePairingStarted {
                session_epoch,
                logical_op_id,
                pairing,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDevicePairingStarted {
                    session_epoch,
                    logical_op_id,
                    pairing,
                    now_ms,
                });
                self.status_notice = "Server-side remote device pairing started.".to_string();
            }
            BridgeEvent::RemoteDevicePairingApproved {
                session_epoch,
                logical_op_id,
                pairing_id,
                device,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDevicePairingApproved {
                    session_epoch,
                    logical_op_id,
                    pairing_id,
                    device,
                    now_ms,
                });
                self.status_notice = "Remote device pairing approved.".to_string();
            }
            BridgeEvent::RemoteDeviceControlSettled {
                session_epoch,
                logical_op_id,
                device,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDeviceControlSettled {
                    session_epoch,
                    logical_op_id,
                    device,
                    now_ms,
                });
                self.status_notice = "Remote device control command settled.".to_string();
            }
            BridgeEvent::RemoteDeviceConsentUpdated {
                session_epoch,
                logical_op_id,
                device_id,
                consent,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDeviceConsentUpdated {
                    session_epoch,
                    logical_op_id,
                    device_id,
                    consent,
                    now_ms,
                });
                self.status_notice = "Remote device consent updated.".to_string();
            }
            BridgeEvent::RemoteDeviceTaskAccepted {
                session_epoch,
                logical_op_id,
                device_id,
                task_id,
                run_id,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDeviceTaskAccepted {
                    session_epoch,
                    logical_op_id,
                    device_id,
                    task_id: task_id.clone(),
                    run_id,
                    now_ms,
                });
                self.status_notice =
                    format!("Remote device task '{task_id}' submitted via Sentinel/Approval.");
            }
            BridgeEvent::RemoteDeviceOperationOutcomeUnknown {
                session_epoch,
                logical_op_id,
                reason,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDeviceOperationOutcomeUnknown {
                    session_epoch,
                    logical_op_id,
                    reason: reason.clone(),
                    now_ms,
                });
                self.status_notice = format!("Remote device operation outcome unknown: {reason}");
            }
            BridgeEvent::RemoteDeviceRequestFailed {
                session_epoch,
                logical_op_id,
                error,
            } => {
                let now_ms = self.now_ms();
                self.dispatch_core_action(Action::RemoteDeviceRequestFailed {
                    session_epoch,
                    logical_op_id,
                    error: error.clone(),
                    now_ms,
                });
                self.status_notice = format!("Remote device request failed: {error}");
            }
            BridgeEvent::PrivacyOutcome { outcome, .. } => {
                self.apply_privacy_bridge_outcome(outcome);
            }
            BridgeEvent::AutonomyOutcome { outcome, .. } => {
                let _ = self.apply_autonomy_bridge_outcome(outcome);
            }
            BridgeEvent::LoggedOut { .. } => {
                self.privacy_state = PrivacyViewModelState::new();
                self.privacy_draft = SettingsPrivacyDraft::default();
                self.last_privacy_events = SettingsPrivacyEvents::default();
                self.autonomy_panel = AutonomyPanelState::default();
                self.autonomy_draft = AutonomyPanelDraft::default();
                self.last_autonomy_events = AutonomyPanelEvents::default();
                self.studio_v2.purge_on_logout();
                self.device_panel.purge_on_logout();
                self.platform_v2_shell.form_store.clear();
                self.platform_v2_shell.scoped_surface_states.clear();
                self.platform_v2_shell.message_scoped_bindings.clear();
                self.status_notice = "ログアウトしました".to_string();
            }
        }
    }

    /// Opens the Desktop Autonomy Controls view (`C-P1 #5`).
    pub fn open_autonomy_panel(&mut self) {
        self.center_view = CenterView::Autonomy;
    }

    /// Routes an emitted [`AutonomyActionIntent`] to the live [`ProductBridge`] when connected,
    /// or surfaces a clear offline notice when running without `--server`.
    pub fn handle_autonomy_intent(&mut self, intent: AutonomyActionIntent) {
        if self.is_live_mode {
            self.bridge.send(BridgeCommand::ExecuteAutonomy {
                session_epoch: self.core.session.scope.session_epoch,
                intent,
            });
            self.status_notice = "Dispatched autonomy request to backend...".to_string();
        } else {
            self.autonomy_panel.handle_error(
                "OFFLINE",
                "Autonomy commands require a live backend connection (--server).",
            );
            self.status_notice =
                "Autonomy commands require a live backend connection (--server).".to_string();
        }
    }

    /// Executes an [`AutonomyActionIntent`] synchronously against [`ProductClient`], applies the
    /// outcome to `self.autonomy_panel`, and automatically runs the follow-up refetch intent when
    /// HTTP 409 [`TransportError::RevisionConflict`] occurs.
    pub fn execute_autonomy_intent_sync(
        &mut self,
        client: &ProductClient,
        intent: AutonomyActionIntent,
    ) -> AutonomyBridgeOutcome {
        let outcome = execute_autonomy_intent(client, intent);
        if let Some(follow_up) = self.apply_autonomy_bridge_outcome(outcome.clone()) {
            let refetch_outcome = execute_autonomy_intent(client, follow_up);
            let _ = self.apply_autonomy_bridge_outcome(refetch_outcome);
        }
        outcome
    }

    /// Applies an [`AutonomyBridgeOutcome`] returned by the transport worker onto `self.autonomy_panel`.
    /// Returns `Some(follow_up_intent)` when a 409 `RevisionConflict` triggers an automatic refetch.
    pub fn apply_autonomy_bridge_outcome(
        &mut self,
        outcome: AutonomyBridgeOutcome,
    ) -> Option<AutonomyActionIntent> {
        match outcome {
            AutonomyBridgeOutcome::RefreshedAll {
                goals,
                schedules,
                campaigns,
            } => {
                self.autonomy_panel.goals = goals.into_iter().map(goal_dto_to_vm).collect();
                self.autonomy_panel.schedules =
                    schedules.into_iter().map(schedule_dto_to_vm).collect();
                self.autonomy_panel.campaigns = campaigns
                    .into_iter()
                    .map(campaign_summary_dto_to_vm)
                    .collect();
                self.autonomy_panel.complete_refetch();
                self.autonomy_panel.status_message = Some("Autonomy state refreshed.".to_string());
                self.status_notice = "Autonomy state refreshed.".to_string();
                None
            }
            AutonomyBridgeOutcome::GoalsRefreshed(goals) => {
                self.autonomy_panel.goals = goals.into_iter().map(goal_dto_to_vm).collect();
                self.autonomy_panel.complete_refetch();
                self.autonomy_panel.status_message =
                    Some("Persistent goals refreshed.".to_string());
                self.status_notice = "Persistent goals refreshed.".to_string();
                None
            }
            AutonomyBridgeOutcome::SchedulesRefreshed(schedules) => {
                self.autonomy_panel.schedules =
                    schedules.into_iter().map(schedule_dto_to_vm).collect();
                self.autonomy_panel.complete_refetch();
                self.autonomy_panel.status_message = Some("Schedules refreshed.".to_string());
                self.status_notice = "Schedules refreshed.".to_string();
                None
            }
            AutonomyBridgeOutcome::CampaignsRefreshed(campaigns) => {
                self.autonomy_panel.campaigns = campaigns
                    .into_iter()
                    .map(campaign_summary_dto_to_vm)
                    .collect();
                self.autonomy_panel.complete_refetch();
                self.autonomy_panel.status_message = Some("Campaigns refreshed.".to_string());
                self.status_notice = "Campaigns refreshed.".to_string();
                None
            }
            AutonomyBridgeOutcome::GoalUpserted {
                goal,
                status_message,
            } => {
                let vm = goal_dto_to_vm(goal);
                if let Some(existing) = self
                    .autonomy_panel
                    .goals
                    .iter_mut()
                    .find(|g| g.goal_id == vm.goal_id)
                {
                    *existing = vm;
                } else {
                    self.autonomy_panel.goals.push(vm);
                }
                self.autonomy_panel.clear_error();
                self.autonomy_panel.status_message = Some(status_message.clone());
                self.status_notice = status_message;
                None
            }
            AutonomyBridgeOutcome::GoalLifecycleUpdated {
                goal_id,
                new_state,
                status_message,
            } => {
                if let Some(existing) = self
                    .autonomy_panel
                    .goals
                    .iter_mut()
                    .find(|g| g.goal_id == goal_id)
                {
                    existing.state = new_state;
                }
                self.autonomy_panel.clear_error();
                self.autonomy_panel.status_message = Some(status_message.clone());
                self.status_notice = status_message;
                None
            }
            AutonomyBridgeOutcome::ScheduleUpserted {
                schedule,
                status_message,
            } => {
                let vm = schedule_dto_to_vm(schedule);
                if let Some(existing) = self
                    .autonomy_panel
                    .schedules
                    .iter_mut()
                    .find(|s| s.schedule_id == vm.schedule_id)
                {
                    *existing = vm;
                } else {
                    self.autonomy_panel.schedules.push(vm);
                }
                self.autonomy_panel.clear_error();
                self.autonomy_panel.status_message = Some(status_message.clone());
                self.status_notice = status_message;
                None
            }
            AutonomyBridgeOutcome::CampaignUpdated {
                campaign,
                status_message,
            } => {
                let vm = campaign_control_dto_to_vm(campaign);
                if let Some(existing) = self
                    .autonomy_panel
                    .campaigns
                    .iter_mut()
                    .find(|c| c.campaign_id == vm.campaign_id)
                {
                    existing.state = vm.state;
                    existing.control_version = vm.control_version;
                    existing.goal_revision = vm.goal_revision;
                } else {
                    self.autonomy_panel.campaigns.push(vm);
                }
                self.autonomy_panel.clear_error();
                self.autonomy_panel.status_message = Some(status_message.clone());
                self.status_notice = status_message;
                None
            }
            AutonomyBridgeOutcome::RevisionConflict {
                resource,
                resource_id,
                message,
            } => {
                let follow_up =
                    self.autonomy_panel
                        .handle_revision_conflict(&resource, &resource_id, &message);
                self.status_notice = format!(
                    "Revision conflict on {resource} '{resource_id}'; refreshing latest server state."
                );
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::ExecuteAutonomy {
                        session_epoch: self.core.session.scope.session_epoch,
                        intent: follow_up.clone(),
                    });
                }
                Some(follow_up)
            }
            AutonomyBridgeOutcome::Failed { code, message } => {
                self.autonomy_panel.handle_error(code, message.clone());
                self.status_notice = format!("Autonomy request failed: {message}");
                None
            }
        }
    }

    /// Opens the Desktop Settings view directly on the Privacy & Data Lifecycle section (`R16-08`).
    pub fn open_privacy_settings(&mut self) {
        self.center_view = CenterView::Settings;
        self.core.workspace.open_privacy_settings();
        self.privacy_state
            .set_privacy_admin(self.core.workspace.privacy_admin);
    }

    /// Routes an emitted [`PrivacyActionIntent`] to the live [`ProductBridge`] when connected,
    /// or surfaces a clear offline notice when running without `--server`.
    pub fn handle_privacy_intent(&mut self, intent: PrivacyActionIntent) {
        if self.is_live_mode {
            self.privacy_state.loading = true;
            self.privacy_state.error_banner = None;
            self.bridge.send(BridgeCommand::ExecutePrivacy {
                session_epoch: self.core.session.scope.session_epoch,
                intent,
            });
            self.status_notice = "Dispatched privacy lifecycle request to backend...".to_string();
        } else {
            self.status_notice =
                "Privacy lifecycle commands require a live backend connection (--server)."
                    .to_string();
        }
    }

    /// Applies a [`PrivacyBridgeOutcome`] returned by the transport worker onto `self.privacy_state`.
    pub fn apply_privacy_bridge_outcome(&mut self, outcome: PrivacyBridgeOutcome) {
        self.privacy_state.loading = false;
        match outcome {
            PrivacyBridgeOutcome::Refreshed {
                jobs,
                retention_policies,
                legal_holds,
            } => {
                self.privacy_state.set_jobs(
                    jobs.into_iter()
                        .map(|j| {
                            let status = j.status.as_str().to_string();
                            let badge_tone = PrivacyJobItemViewModel::tone_for_status(&status);
                            PrivacyJobItemViewModel {
                                id: j.id,
                                kind: privacy_job_kind_str(j.kind).to_string(),
                                subject_type: privacy_subject_type_str(j.subject_type).to_string(),
                                subject_id: j.subject_id,
                                status,
                                badge_tone,
                                error_code: j.error_code,
                                created_at: j.created_at,
                                completed_at: j.completed_at,
                            }
                        })
                        .collect(),
                );
                self.privacy_state.set_retention_policies(
                    retention_policies
                        .into_iter()
                        .map(|p| RetentionPolicyItemViewModel {
                            data_category: privacy_data_category_str(p.data_category).to_string(),
                            retention_days: p.retention_days,
                            enabled: p.enabled,
                            updated_at: p.updated_at,
                        })
                        .collect(),
                );
                self.privacy_state.set_legal_holds(
                    legal_holds
                        .into_iter()
                        .map(|h| {
                            let active = h.is_active();
                            LegalHoldItemViewModel {
                                id: h.id,
                                subject_type: privacy_subject_type_str(h.subject_type).to_string(),
                                subject_id: h.subject_id,
                                reason: h.reason,
                                placed_at: h.placed_at,
                                released_at: h.released_at,
                                active,
                                badge_tone: if active {
                                    PrivacyBadgeTone::Warning
                                } else {
                                    PrivacyBadgeTone::Neutral
                                },
                            }
                        })
                        .collect(),
                );
                self.privacy_state.error_banner = None;
                self.status_notice = "Privacy lifecycle status refreshed.".to_string();
            }
            PrivacyBridgeOutcome::DsarExportRequested(resp) => {
                let status = resp.status.as_str().to_string();
                if privacy_job_status_is_in_progress(resp.status) {
                    self.privacy_state.apply_dsar_export_progress(
                        resp.job_id.clone(),
                        status,
                        resp.progress_pct,
                        resp.cancelable,
                    );
                    self.status_notice = format!("DSAR export '{}' in progress.", resp.job_id);
                } else {
                    self.privacy_state.apply_dsar_export_ready(
                        resp.job_id.clone(),
                        status,
                        resp.bundle_sha256,
                        resp.download_url,
                    );
                    self.status_notice = format!("DSAR export '{}' ready.", resp.job_id);
                }
            }
            PrivacyBridgeOutcome::DsarExportCancelled(resp) => {
                self.privacy_state
                    .apply_dsar_export_cancelled(resp.job_id.clone());
                self.status_notice = format!("DSAR export '{}' cancelled.", resp.job_id);
            }
            PrivacyBridgeOutcome::DsarExportDownloaded(resp) => {
                self.status_notice = format!(
                    "Authorized DSAR export '{}' downloaded ({} bytes).",
                    resp.job_id,
                    resp.bytes_size.unwrap_or(0)
                );
            }
            PrivacyBridgeOutcome::ErasurePreviewed(resp) => {
                let job_id = resp.job_id.clone();
                let mut blocking_hold_ids = resp.blocking_hold_ids;
                if blocking_hold_ids.is_empty() {
                    blocking_hold_ids = resp
                        .active_legal_holds
                        .iter()
                        .filter(|h| h.is_active())
                        .map(|h| h.id.clone())
                        .collect();
                }
                self.privacy_state
                    .apply_erasure_preview(ErasurePreviewInput {
                        job_id: resp.job_id,
                        subject_type: privacy_subject_type_str(resp.subject_type).to_string(),
                        subject_id: resp.subject_id,
                        blocked_by_legal_hold: resp.blocked_by_legal_hold,
                        blocking_hold_ids,
                        confirm_token: resp.confirm_token,
                        estimated_counts: resp.estimated_counts,
                    });
                self.status_notice = format!("Erasure preview '{job_id}' loaded.");
            }
            PrivacyBridgeOutcome::ErasureConfirmed(resp)
            | PrivacyBridgeOutcome::ErasureRetried(resp) => {
                let status = resp.status.as_str();
                if status == "partial" || !resp.failed_stores.is_empty() {
                    self.privacy_state.apply_erasure_partial(
                        resp.job_id.clone(),
                        resp.receipt.to_string(),
                        resp.failed_stores,
                        resp.retryable,
                    );
                    self.status_notice = format!(
                        "Erasure '{}' partially completed; retry available.",
                        resp.job_id
                    );
                } else if status == "failed" || resp.blocked_by_legal_hold {
                    self.privacy_state.apply_erasure_failed(
                        Some(resp.job_id.clone()),
                        resp.error_code
                            .unwrap_or_else(|| "erasure_failed".to_string()),
                    );
                    self.status_notice = format!("Erasure '{}' failed or blocked.", resp.job_id);
                } else {
                    self.privacy_state
                        .apply_erasure_confirmed(resp.job_id.clone(), resp.receipt.to_string());
                    self.status_notice = format!("Erasure '{}' completed.", resp.job_id);
                }
            }
            PrivacyBridgeOutcome::RetentionPolicyUpdated(policy) => {
                let category = privacy_data_category_str(policy.data_category).to_string();
                self.privacy_state
                    .apply_retention_policy_updated(RetentionPolicyItemViewModel {
                        data_category: category.clone(),
                        retention_days: policy.retention_days,
                        enabled: policy.enabled,
                        updated_at: policy.updated_at,
                    });
                self.status_notice = format!(
                    "Retention policy '{}' updated ({} days).",
                    category, policy.retention_days
                );
            }
            PrivacyBridgeOutcome::LegalHoldPlaced(hold) => {
                let active = hold.is_active();
                let hold_id = hold.id.clone();
                let mut holds = self.privacy_state.legal_holds.clone();
                holds.push(LegalHoldItemViewModel {
                    id: hold.id,
                    subject_type: privacy_subject_type_str(hold.subject_type).to_string(),
                    subject_id: hold.subject_id,
                    reason: hold.reason,
                    placed_at: hold.placed_at,
                    released_at: hold.released_at,
                    active,
                    badge_tone: if active {
                        PrivacyBadgeTone::Warning
                    } else {
                        PrivacyBadgeTone::Neutral
                    },
                });
                self.privacy_state.set_legal_holds(holds);
                self.status_notice = format!("Legal hold '{hold_id}' placed.");
            }
            PrivacyBridgeOutcome::LegalHoldReleased(resp) => {
                let released = resp.legal_hold;
                let hold_id = released.id.clone();
                for existing in &mut self.privacy_state.legal_holds {
                    if existing.id == hold_id {
                        existing.active = false;
                        existing.released_at = released.released_at.clone();
                        existing.badge_tone = PrivacyBadgeTone::Neutral;
                    }
                }
                self.status_notice = format!("Legal hold '{hold_id}' released.");
            }
            PrivacyBridgeOutcome::RetentionGcTriggered(resp) => {
                let summary = format!(
                    "Retention GC deleted {} rows (deferred={}, skipped_legal_hold={})",
                    resp.total_deleted_rows, resp.deferred, resp.skipped_legal_hold
                );
                self.privacy_state
                    .apply_retention_gc_summary(summary.clone());
                self.status_notice = summary;
            }
            PrivacyBridgeOutcome::Failed { context, message } => {
                self.privacy_state.error_banner = Some(format!("{context}: {message}"));
                self.status_notice = format!("Privacy request failed ({context}): {message}");
            }
        }
    }

    fn next_idempotency_key(&mut self, prefix: &str, entity_id: &str) -> String {
        self.next_op_seq = self.next_op_seq.saturating_add(1);
        format!("{prefix}-{entity_id}-{}", self.next_op_seq)
    }

    fn sync_messages_from_core(&mut self) {
        let sp_id = self.selected_space_id.as_deref().unwrap_or("");
        self.messages = self
            .core
            .chat
            .messages
            .iter()
            .map(|m| core_to_dto_message(m, sp_id))
            .collect();
        self.virtualizer
            .sync_messages(&self.messages, self.last_content_w);
    }

    fn persist_ui_state(&self) {
        if !self.is_live_mode {
            return;
        }
        let prev = load_persisted_ui_state(&self.state_dir);
        let persisted = PersistedDesktopUiState {
            server_url: self.active_server_url.clone(),
            selected_space_id: self.selected_space_id.clone(),
            selected_channel_id: self.selected_channel_id.clone(),
            selected_model: self.core.chat.selected_model.clone(),
            profiles: prev.profiles,
            active_profile_id: prev.active_profile_id,
        };
        save_persisted_ui_state(&self.state_dir, &persisted);
    }

    fn dispatch_core_action(&mut self, action: Action) {
        let effects = reduce(&mut self.core, action);
        for eff in effects {
            self.execute_effect(eff);
        }
    }

    fn execute_effect(&mut self, eff: Effect) {
        match eff {
            Effect::CancelAllInFlightRequests { .. } | Effect::CloseSseStream => {
                self.bridge.send(BridgeCommand::CloseChannelSse);
            }
            Effect::FetchChannelMessages {
                session_epoch,
                channel_id,
                thread_id,
                before,
                after,
            } => {
                self.selected_channel_id = Some(channel_id.clone());
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::FetchChannelMessagesPage {
                        session_epoch,
                        channel_id,
                        thread_id,
                        before,
                        after,
                        limit: Some(50),
                        preserve_older: false,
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
                if self.is_live_mode {
                    self.bridge
                        .send(BridgeCommand::CreatePersonalChatAndPostMessage {
                            session_epoch,
                            chat_id,
                            channel_id,
                            content,
                            model,
                            artifact_ids,
                            idempotency_key,
                            logical_op_id,
                        });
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
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::SendChannelMessage {
                        session_epoch,
                        channel_id,
                        thread_id,
                        content,
                        model,
                        artifact_ids,
                        idempotency_key,
                        logical_op_id,
                    });
                }
            }
            Effect::ConnectSseStream {
                session_epoch,
                channel_id,
                last_event_id,
            } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::OpenChannelSse {
                        session_epoch,
                        channel_id,
                        thread_id: self.core.chat.thread_id.clone(),
                        last_event_id,
                        revocation_epoch: self.studio.revocation_epoch,
                    });
                }
            }
            Effect::ReloadFullSnapshot {
                session_epoch,
                reason: _,
            } => {
                if self.is_live_mode
                    && let Some(url) = &self.active_server_url
                {
                    self.bridge.send(BridgeCommand::ConnectAndSync {
                        session_epoch,
                        server_url: url.clone(),
                        bearer_token: self.last_bearer_token.clone(),
                        cookie: None,
                        csrf_token: None,
                    });
                }
            }
            Effect::EmitNotice { message } => {
                self.status_notice = message;
            }
            Effect::CloseBrowserObserveSocket => {
                if let (Some(sid), Some(sub_id)) = (
                    self.observe_panel.active_session_id.clone(),
                    self.observe_panel.active_subscription_id.clone(),
                ) {
                    self.bridge.send(BridgeCommand::ObserveClose {
                        session_epoch: self.core.session.scope.session_epoch,
                        session_id: sid,
                        subscription_id: sub_id,
                    });
                }
                self.observe_panel.wipe_texture_and_bytes();
            }
            Effect::PurgeSecretStore => {
                self.clear_artifact_image_caches();
                self.request_logout();
                self.privacy_state = PrivacyViewModelState::new();
                self.privacy_draft = SettingsPrivacyDraft::default();
                self.last_privacy_events = SettingsPrivacyEvents::default();
                self.studio_v2.purge_on_logout();
                self.device_panel.purge_on_logout();
                self.platform_v2_shell.form_store.clear();
                self.platform_v2_shell.scoped_surface_states.clear();
                self.platform_v2_shell.message_scoped_bindings.clear();
            }
            Effect::PurgeKvPrefix { .. } => {
                self.clear_artifact_image_caches();
                self.selected_space_id = None;
                self.selected_channel_id = None;
            }
            Effect::RevokeObjectUrls { .. } => {
                self.clear_artifact_image_caches();
                self.artifact_workspace_panel = ArtifactWorkspacePanelState::default();
                self.last_artifact_telemetry = ArtifactPanelTelemetry::default();
                self.recorded_artifact_actions.clear();
            }
            Effect::PostApprovalDecision {
                session_epoch,
                approval_id,
                decision,
                idempotency_key,
                ..
            } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::SubmitApprovalDecision {
                        session_epoch,
                        approval_id,
                        decision: format!("{decision:?}").to_ascii_lowercase(),
                        idempotency_key,
                    });
                }
            }
            Effect::PersistStudioRelease { .. } | Effect::RollbackStudioToLkg { .. } => {
                self.status_notice =
                    "Studio lifecycle effect routed via Studio panel gateway.".to_string();
            }
            Effect::FetchRemoteDevices { session_epoch } => {
                if self.is_live_mode {
                    self.bridge
                        .send(BridgeCommand::FetchRemoteDevices { session_epoch });
                } else {
                    self.status_notice =
                        "Remote Windows device refresh requires a live backend connection (--server)."
                            .to_string();
                }
            }
            Effect::FetchRemoteDeviceDetail {
                session_epoch,
                device_id,
            } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::FetchRemoteDeviceDetail {
                        session_epoch,
                        device_id,
                    });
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
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::StartRemoteDevicePairing {
                        session_epoch,
                        display_name,
                        origin,
                        device_id,
                        idempotency_key,
                        logical_op_id,
                    });
                }
            }
            Effect::ApproveRemoteDevicePairing {
                session_epoch,
                pairing_id,
                verification_code,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::ApproveRemoteDevicePairing {
                        session_epoch,
                        pairing_id,
                        verification_code,
                        idempotency_key,
                        logical_op_id,
                    });
                }
            }
            Effect::ControlRemoteDevice {
                session_epoch,
                device_id,
                control,
                idempotency_key,
                logical_op_id,
            } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::ControlRemoteDevice {
                        session_epoch,
                        device_id,
                        control,
                        idempotency_key,
                        logical_op_id,
                    });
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
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::UpdateRemoteDeviceConsent {
                        session_epoch,
                        device_id,
                        capability_kind,
                        granted,
                        target_scope_json,
                        ttl_seconds,
                        idempotency_key,
                        logical_op_id,
                    });
                }
            }
            Effect::SubmitRemoteDeviceTask {
                session_epoch,
                request,
                idempotency_key,
            } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::SubmitRemoteDeviceTask {
                        session_epoch,
                        request,
                        idempotency_key,
                    });
                }
            }
        }
    }

    fn clear_live_projection_on_failure(&mut self) {
        self.shell_state.pending_approval = None;
        self.last_bearer_token = None;
        self.chat_ui.login_token.clear();
        self.chats.clear();
        self.spaces.clear();
        self.channels.clear();
        self.messages.clear();
        self.selected_space_id = None;
        self.selected_channel_id = None;
        self.activity = ActivityResponseDto::default();
        self.studio = StudioStateDto::default();
        self.observe_panel.wipe_texture_and_bytes();
        self.clear_artifact_image_caches();
        self.activity_panel = ActivityPanelState::default();
        self.artifact_workspace_panel = ArtifactWorkspacePanelState::default();
        self.last_artifact_telemetry = ArtifactPanelTelemetry::default();
        self.recorded_artifact_actions.clear();
        self.studio_panel.last_generate = None;
        self.studio_panel.last_preview = None;
        self.studio_panel.proposal_approved = false;
        self.privacy_state = PrivacyViewModelState::new();
        self.privacy_draft = SettingsPrivacyDraft::default();
        self.last_privacy_events = SettingsPrivacyEvents::default();
        self.autonomy_panel = AutonomyPanelState::default();
        self.autonomy_draft = AutonomyPanelDraft::default();
        self.last_autonomy_events = AutonomyPanelEvents::default();
        self.studio_v2.purge_on_logout();
        self.device_panel.purge_on_logout();
        self.platform_v2_shell.form_store.clear();
        self.platform_v2_shell.scoped_surface_states.clear();
        self.platform_v2_shell.message_scoped_bindings.clear();
        self.virtualizer
            .sync_messages(&self.messages, self.last_content_w);
    }

    fn handle_dropped_or_picked_files(&mut self, files: Vec<DroppedAttachmentInput>) {
        let epoch = self.core.session.scope.session_epoch;
        for f in files {
            let local_id = self.next_logical_op_id("att");
            let idempotency_key = format!("upload-{local_id}");
            let draft = AttachmentDraft {
                local_id: local_id.clone(),
                file_name: f.file_name.clone(),
                media_type: f.media_type.clone(),
                byte_length: f.bytes.len() as u64,
                sha256: None,
                upload_id: None,
                artifact_id: None,
                progress_bytes: 0,
                status: AttachmentUploadStatus::Uploading,
                preview_object_url: f
                    .source_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
            };
            self.dispatch_core_action(Action::AddAttachmentDraft { draft });
            if self.is_live_mode {
                self.bridge.send(BridgeCommand::UploadAttachment {
                    session_epoch: epoch,
                    local_id,
                    file_name: f.file_name,
                    media_type: f.media_type,
                    bytes: f.bytes,
                    idempotency_key,
                });
            }
        }
    }

    /// Polls Windows system tray context-menu actions (no-op on non-Windows).
    pub fn poll_windows_tray_actions(&mut self, ctx: &egui::Context) {
        self.device_panel.set_egui_context(ctx);
        #[cfg(target_os = "windows")]
        {
            let actions = self.device_panel.drain_windows_tray_actions();
            for act in actions {
                match act {
                    crate::windows_tray::TrayMenuAction::ShowUi => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        ctx.request_repaint();
                    }
                    crate::windows_tray::TrayMenuAction::PauseAgent => {
                        let _ = self
                            .device_panel
                            .apply_local_action(DevicePanelAction::PauseLocal);
                        ctx.request_repaint();
                    }
                    crate::windows_tray::TrayMenuAction::EmergencyStop => {
                        let _ = self
                            .trigger_trusted_shell_emergency_stop("windows_tray_emergency_stop");
                        ctx.request_repaint();
                    }
                    crate::windows_tray::TrayMenuAction::ExitApp => {
                        self.device_panel.force_exit_requested = true;
                        self.device_panel.notify_ui_closing(
                            &format!("desktop-ui-{}", std::process::id()),
                            false,
                        );
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        ctx.request_repaint();
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = ctx;
    }

    /// Intercepts window close requests when `keep_in_tray_on_close && tray_enabled` on Windows.
    /// Returns `true` if close was cancelled and the window was hidden to the system tray.
    pub fn handle_window_close_requested(&mut self, ctx: &egui::Context) -> bool {
        if !self.device_panel.force_exit_requested
            && self.device_panel.should_hide_to_tray_on_close()
        {
            self.device_panel.ensure_windows_tray(Some(ctx));
            self.device_panel
                .notify_ui_closing(&format!("desktop-ui-{}", std::process::id()), true);
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            return true;
        }
        self.device_panel
            .notify_ui_closing(&format!("desktop-ui-{}", std::process::id()), false);
        false
    }

    /// Bounded clean shutdown invoked from `eframe::App::on_exit()`.
    pub fn shutdown_on_exit(&mut self) {
        self.device_panel.shutdown_on_exit();
    }

    /// Invokes the Trusted Shell Emergency Stop path (fail-closed if local IPC is unreachable).
    pub fn trigger_trusted_shell_emergency_stop(
        &mut self,
        reason: &str,
    ) -> crate::device_panel::LocalStopStatus {
        self.bridge.send(BridgeCommand::CloseChannelSse);
        let outcome = self.device_panel.trigger_trusted_shell_local_stop(reason);
        match &outcome {
            crate::device_panel::LocalStopStatus::Stopped { .. } => {
                self.shell_state.emergency_stop_active = true;
                self.status_notice =
                    "Local Emergency Stop confirmed by local device service.".to_string();
            }
            crate::device_panel::LocalStopStatus::Unreachable { reason } => {
                // Fail-closed: NEVER claim Stopped when IPC is unreachable.
                self.shell_state.emergency_stop_active = false;
                self.status_notice = format!(
                    "{}: {reason}",
                    self.device_panel.locale.text(
                        crate::device_panel::UNREACHABLE_STOP_WARNING_EN,
                        crate::device_panel::UNREACHABLE_STOP_WARNING_JA,
                    )
                );
            }
            crate::device_panel::LocalStopStatus::OfflineNotRunning => {
                self.shell_state.emergency_stop_active = !self.shell_state.emergency_stop_active;
                self.status_notice = if self.shell_state.emergency_stop_active {
                    "Local Emergency Stop active — live polling halted (Local Agent Off in UiOnly mode)"
                        .to_string()
                } else {
                    "Local Emergency Stop cleared (UiOnly mode)".to_string()
                };
            }
            crate::device_panel::LocalStopStatus::Idle => {}
        }
        outcome
    }

    pub fn render_ui(&mut self, ui: &mut egui::Ui) -> FrameTelemetry {
        self.poll_live_sync();
        let ctx = ui.ctx().clone();
        self.poll_observe_events(&ctx);
        let _ = self.device_panel.drain_ui_events(&ctx, 16);
        let now_ms = self.now_ms();
        let mut telemetry = FrameTelemetry::default();

        // Process IME events & keyboard navigation & file drops
        let (events, dropped_files) =
            ctx.input(|i| (i.events.clone(), i.raw.dropped_files.clone()));
        let ime_out = self.ime.process_egui_events(&events, now_ms);
        if ime_out.composition_started {
            self.dispatch_core_action(Action::ImeCompositionStart);
        }
        if ime_out.composition_ended {
            self.dispatch_core_action(Action::ImeCompositionEnd { now_ms });
        }
        for nav_cmd in extract_keyboard_nav(&events, self.chat_ui.composer_has_focus) {
            match nav_cmd {
                KeyboardNavCommand::ToggleHistory => {
                    self.dispatch_core_action(Action::HistoryTapToggle);
                }
                KeyboardNavCommand::CloseOverlayOrPanel => {
                    if self.core.navigation.history_overlay.is_open {
                        self.dispatch_core_action(Action::CloseHistoryOverlay);
                    } else if self.core.navigation.right_panel != RightPanel::Closed {
                        self.dispatch_core_action(Action::CloseRightPanel);
                    }
                }
                KeyboardNavCommand::NewChat => {
                    self.center_view = CenterView::Messages;
                    self.dispatch_core_action(Action::OpenHome);
                }
                KeyboardNavCommand::SelectPrevItem | KeyboardNavCommand::SelectNextItem => {}
            }
        }
        if !dropped_files.is_empty() {
            let collected = collect_dropped_attachments(&dropped_files);
            if !collected.is_empty() {
                self.handle_dropped_or_picked_files(collected);
            }
        }

        // 1. Non-overridable Trusted Shell Bar (Top)
        let mut requested_theme_switch: Option<String> = None;
        egui::Panel::top("trusted_desktop_shell_top")
            .frame(
                Frame::new()
                    .fill(to_color32(self.invariants.palette.shell_bg))
                    .stroke(Stroke::new(1.0, egui::Color32::from_rgba_unmultiplied(255, 255, 255, 18)))
                    .inner_margin(Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| {
                let shell_tel = render_trusted_desktop_shell_bar_with_device_stop(
                    ui,
                    &self.shell_state,
                    &self.invariants,
                    self.trusted_web_url.as_deref(),
                    Some(&self.device_panel.local_stop_status),
                    self.device_panel.locale,
                );
                if shell_tel.shell_events.stop_clicked {
                    let _ = self.trigger_trusted_shell_emergency_stop("trusted_shell_bar_click");
                }
                if shell_tel.shell_events.approve_clicked.is_some()
                    || shell_tel.shell_events.reject_clicked.is_some()
                {
                    self.status_notice =
                        "NON-BYPASS: Approval decisions are disabled in native preview. Use Trusted Web Approval."
                            .to_string();
                }
                if shell_tel.shell_events.reauth_clicked {
                    self.status_notice =
                        "Re-authentication must be completed via Trusted Web Session.".to_string();
                }
                telemetry.shell = shell_tel;
            });

        // 2. Left Sidebar: V8 Home / History / Spaces / Channels / Safe-Start Theme
        let pal = self.theme.palette.clone();
        let safe_start_label = self.safe_start_source_label().to_string();
        let is_surface_preview = self.center_view == CenterView::SurfacePreview;
        let mut show_right = self.show_right_panel;
        let mut pending_nav_intents = Vec::new();

        egui::Panel::left("desktop_nav_sidebar")
            .default_size(240.0)
            .frame(
                Frame::new()
                    .fill(to_color32(pal.surface))
                    .stroke(Stroke::new(1.0, to_color32(pal.border)))
                    .inner_margin(Margin::same(10)),
            )
            .show(ui, |ui| {
                let intents = render_left_navigation_sidebar(
                    ui,
                    &mut self.core,
                    &self.theme,
                    &safe_start_label,
                    is_surface_preview,
                    &mut show_right,
                    &mut self.nav_drafts,
                    now_ms,
                    self.is_live_mode,
                );
                pending_nav_intents.extend(intents);
            });
        self.show_right_panel = show_right;

        // 3. Optional Right Panel: Activity / Threads / Notes / Studio
        if self.show_right_panel {
            let quarantined_count = self.safe_start_outcome.quarantined_themes.len();
            egui::Panel::right("desktop_activity_panel")
                .default_size(280.0)
                .frame(
                    Frame::new()
                        .fill(to_color32(pal.surface))
                        .stroke(Stroke::new(1.0, to_color32(pal.border)))
                        .inner_margin(Margin::same(10)),
                )
                .show(ui, |ui| {
                    let intents = render_right_contextual_panel(
                        ui,
                        &mut self.core,
                        &self.theme,
                        &self.activity,
                        &self.studio,
                        quarantined_count,
                        &mut self.nav_drafts,
                        self.is_live_mode,
                    );
                    pending_nav_intents.extend(intents);
                });
        }

        // 4. Central Panel: V8 Home / Virtualized Chat / IR Surface Preview
        let mut pending_chat_intents = Vec::new();
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(to_color32(pal.background))
                    .inner_margin(Margin::same(12)),
            )
            .show(ui, |ui| {
                let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
                self.observe_panel.on_window_minimized(minimized);
                self.observe_panel
                    .set_window_visibility(self.center_view == CenterView::Observe && !minimized);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    for (label, target) in [
                        ("チャット", CenterView::Messages),
                        ("アクティビティ", CenterView::Activity),
                        ("自律実行", CenterView::Autonomy),
                        ("監視", CenterView::Observe),
                        ("成果物", CenterView::Artifacts),
                        ("スタジオ", CenterView::Studio),
                        ("ワークスペース", CenterView::WorkspaceLinks),
                        ("デバイス", CenterView::Device),
                        ("設定", CenterView::Settings),
                        ("プレビュー", CenterView::SurfacePreview),
                    ] {
                        let active = self.center_view == target;
                        let tab_btn = egui::Button::new(
                            RichText::new(label)
                                .size(13.0)
                                .color(if active {
                                    to_color32(pal.on_accent)
                                } else {
                                    to_color32(pal.muted)
                                }),
                        )
                        .fill(if active {
                            to_color32(pal.accent_solid)
                        } else {
                            egui::Color32::TRANSPARENT
                        })
                        .stroke(Stroke::NONE)
                        .corner_radius(egui::CornerRadius::same(8))
                        .min_size(egui::vec2(0.0, 32.0));
                        if ui.add(tab_btn).clicked() {
                            self.center_view = target;
                        }
                    }
                });
                if !self.status_notice.trim().is_empty() {
                    ui.label(
                        RichText::new(&self.status_notice)
                            .size(11.5)
                            .color(to_color32(pal.muted)),
                    );
                }
                ui.add_space(6.0);

                self.platform_v2_shell.sync_from_controller(&self.studio_v2);
                let avail_w = ui.available_width().max(320.0) as u32;
                self.platform_v2_shell.set_viewport_width_px(avail_w);
                let mut v2_triggered_actions: Vec<(String, String)> = Vec::new();
                let mut message_scoped_v2_actions: Vec<crate::shell::DesktopTriggeredSlotAction> =
                    Vec::new();
                v2_triggered_actions.extend(
                    render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::NotificationsItems)
                        .triggered_actions,
                );
                v2_triggered_actions.extend(
                    render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::CommandPalette)
                        .triggered_actions,
                );
                v2_triggered_actions.extend(
                    render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::NavigationItems)
                        .triggered_actions,
                );

                match self.center_view {
                    CenterView::Messages => {
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::HomeLayout).triggered_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::HomeWidgets).triggered_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::ChatHeaderWidgets).triggered_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::ChatHeaderActions).triggered_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::AppRoutes).triggered_actions);
                        let (chat_tel, intents) = render_chat_center_panel(
                            ui,
                            &mut self.core,
                            &self.messages,
                            &mut self.virtualizer,
                            &mut self.surface_state,
                            &self.theme,
                            &self.ime,
                            &mut self.chat_ui,
                            &mut self.program_scroll_y,
                            self.is_live_mode,
                            now_ms,
                            &mut self.status_notice,
                            &mut self.platform_v2_shell,
                        );
                        self.last_content_w = chat_tel.scroll_content_w;
                        self.last_viewport_h = chat_tel.scroll_viewport_h;
                        telemetry.scroll_content_w = chat_tel.scroll_content_w;
                        telemetry.scroll_viewport_h = chat_tel.scroll_viewport_h;
                        telemetry.visible_message_count = chat_tel.visible_message_count;
                        telemetry.rendered_surface_outputs = chat_tel.rendered_surface_outputs;
                        pending_chat_intents = intents;
                        message_scoped_v2_actions.extend(chat_tel.triggered_v2_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::ComposerActions).triggered_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::ComposerShortcuts).triggered_actions);
                        if self.platform_v2_shell.is_narrow_viewport() {
                            v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::MobileBottomNavigation).triggered_actions);
                        }
                    }
                    CenterView::Activity => {
                        let act_tel = render_activity_panel(ui, &self.activity_panel, &self.invariants);
                        for act in act_tel.actions {
                            match act {
                                ActivityPanelAction::SelectFilter(f) => {
                                    self.activity_panel.filter = f;
                                }
                                ActivityPanelAction::Approve { approval_id } => {
                                    let authed = self.is_live_mode
                                        && matches!(self.shell_state.auth_status, AuthStatus::Authenticated { .. });
                                    let actionable = self
                                        .activity_panel
                                        .approvals
                                        .iter()
                                        .find(|a| a.approval_id == approval_id)
                                        .is_some_and(|a| a.is_actionable(Some(now_ms)));
                                    if !authed || !actionable {
                                        self.status_notice = format!(
                                            "Approval '{approval_id}' blocked (unauthenticated or not actionable)."
                                        );
                                    } else {
                                        if let Some(item) = self
                                            .activity_panel
                                            .approvals
                                            .iter_mut()
                                            .find(|a| a.approval_id == approval_id)
                                        {
                                            item.status = crate::activity_panel::ApprovalLifecycleState::Submitting;
                                        }
                                        let key = self.next_idempotency_key("approve", &approval_id);
                                        self.bridge.send(BridgeCommand::SubmitApprovalDecision {
                                            session_epoch: self.core.session.scope.session_epoch,
                                            approval_id: approval_id.clone(),
                                            decision: "approve".to_string(),
                                            idempotency_key: key,
                                        });
                                        self.status_notice = format!("Approval '{approval_id}' submitted.");
                                    }
                                }
                                ActivityPanelAction::Reject { approval_id } => {
                                    let authed = self.is_live_mode
                                        && matches!(self.shell_state.auth_status, AuthStatus::Authenticated { .. });
                                    let actionable = self
                                        .activity_panel
                                        .approvals
                                        .iter()
                                        .find(|a| a.approval_id == approval_id)
                                        .is_some_and(|a| a.is_actionable(Some(now_ms)));
                                    if !authed || !actionable {
                                        self.status_notice = format!(
                                            "Approval '{approval_id}' blocked (unauthenticated or not actionable)."
                                        );
                                    } else {
                                        if let Some(item) = self
                                            .activity_panel
                                            .approvals
                                            .iter_mut()
                                            .find(|a| a.approval_id == approval_id)
                                        {
                                            item.status = crate::activity_panel::ApprovalLifecycleState::Submitting;
                                        }
                                        let key = self.next_idempotency_key("reject", &approval_id);
                                        self.bridge.send(BridgeCommand::SubmitApprovalDecision {
                                            session_epoch: self.core.session.scope.session_epoch,
                                            approval_id: approval_id.clone(),
                                            decision: "reject".to_string(),
                                            idempotency_key: key,
                                        });
                                        self.status_notice = format!("Approval '{approval_id}' rejection submitted.");
                                    }
                                }
                                ActivityPanelAction::ReconcileApproval { approval_id } => {
                                    self.bridge.send(BridgeCommand::RefreshActivity {
                                        session_epoch: self.core.session.scope.session_epoch,
                                        filter: Some("all".to_string()),
                                    });
                                    self.status_notice = format!("Reconciling approval '{approval_id}' from backend...");
                                }
                                ActivityPanelAction::CancelRun { run_id } => {
                                    let key = self.next_idempotency_key("cancel", &run_id);
                                    self.bridge.send(BridgeCommand::ControlTask {
                                        session_epoch: self.core.session.scope.session_epoch,
                                        task_id: run_id.clone(),
                                        action: "cancel".to_string(),
                                        idempotency_key: key,
                                    });
                                    self.status_notice = format!("Run '{run_id}' cancel requested.");
                                }
                                ActivityPanelAction::PauseWatch { watch_id } => {
                                    let key = self.next_idempotency_key("watch-pause", &watch_id);
                                    self.bridge.send(BridgeCommand::ControlWatch {
                                        session_epoch: self.core.session.scope.session_epoch,
                                        watch_id,
                                        action: "pause".to_string(),
                                        idempotency_key: key,
                                    });
                                }
                                ActivityPanelAction::ResumeWatch { watch_id } => {
                                    let key = self.next_idempotency_key("watch-resume", &watch_id);
                                    self.bridge.send(BridgeCommand::ControlWatch {
                                        session_epoch: self.core.session.scope.session_epoch,
                                        watch_id,
                                        action: "resume".to_string(),
                                        idempotency_key: key,
                                    });
                                }
                                ActivityPanelAction::DeleteWatch { watch_id } => {
                                    self.bridge.send(BridgeCommand::DeleteWatch {
                                        session_epoch: self.core.session.scope.session_epoch,
                                        watch_id,
                                    });
                                }
                                ActivityPanelAction::OpenObserve { task_id } => {
                                    let sid = self
                                        .observe_panel
                                        .active_session_id
                                        .clone()
                                        .unwrap_or_else(|| task_id.clone());
                                    self.observe_panel.bind_task_scope(task_id, self.studio.revocation_epoch);
                                    self.center_view = CenterView::Observe;
                                    self.bridge.send(BridgeCommand::ObserveCheckStatus {
                                        session_epoch: self.core.session.scope.session_epoch,
                                        session_id: sid,
                                    });
                                }
                                ActivityPanelAction::SelectRun { .. } => {}
                            }
                        }
                    }
                    CenterView::Autonomy => {
                        let ev = AutonomyPanel::render(
                            ui,
                            &mut self.autonomy_panel,
                            &mut self.autonomy_draft,
                            &self.invariants,
                        );
                        let emitted = ev.emitted_intents.clone();
                        self.last_autonomy_events = ev;
                        for intent in emitted {
                            self.handle_autonomy_intent(intent);
                        }
                    }
                    CenterView::Observe => {
                        let obs_tel = render_observe_panel(ui, &mut self.observe_panel, &self.invariants);
                        let epoch = self.core.session.scope.session_epoch;
                        for act in obs_tel.actions {
                            match act {
                                ObservePanelAction::ClientCommand(cmd) => {
                                    self.bridge.send(BridgeCommand::ObserveControl {
                                        session_epoch: epoch,
                                        command: cmd,
                                    });
                                    if cmd == client_transport::ObserveClientCommand::Close
                                        && let (Some(sid), Some(sub_id)) = (
                                            self.observe_panel.active_session_id.clone(),
                                            self.observe_panel.active_subscription_id.clone(),
                                        )
                                    {
                                        self.bridge.send(BridgeCommand::ObserveClose {
                                            session_epoch: epoch,
                                            session_id: sid,
                                            subscription_id: sub_id,
                                        });
                                    }
                                }
                                ObservePanelAction::SwitchTab {
                                    session_id,
                                    subscription_id,
                                    tab_id,
                                } => {
                                    self.bridge.send(BridgeCommand::ObserveSwitchTab {
                                        session_epoch: epoch,
                                        session_id,
                                        subscription_id,
                                        tab_id,
                                    });
                                }
                                ObservePanelAction::Reconnect { .. } => {
                                    self.bridge.send(BridgeCommand::ObserveReconnect {
                                        session_epoch: epoch,
                                    });
                                }
                                ObservePanelAction::RequestTakeover { .. } => {
                                    self.status_notice =
                                        "Browser Observe is read-only; confirm Human Takeover approval to acquire control.".to_string();
                                }
                                ObservePanelAction::ConfirmTakeoverApproval { task_id, .. } => {
                                    let sid = self
                                        .observe_panel
                                        .active_session_id
                                        .clone()
                                        .unwrap_or(task_id);
                                    self.bridge.send(BridgeCommand::ObserveTakeoverStart {
                                        session_epoch: epoch,
                                        session_id: sid,
                                        reason: "USER_CONFIRMED_TAKEOVER".to_string(),
                                        ticket_ttl_seconds: None,
                                        lease_ttl_seconds: None,
                                    });
                                }
                                ObservePanelAction::ReleaseTakeover { task_id, .. }
                                | ObservePanelAction::AbortTakeover { task_id } => {
                                    let sid = self
                                        .observe_panel
                                        .active_session_id
                                        .clone()
                                        .unwrap_or(task_id);
                                    self.bridge.send(BridgeCommand::ObserveTakeoverHandback {
                                        session_epoch: epoch,
                                        session_id: sid,
                                        storage_state_attached: false,
                                    });
                                }
                            }
                        }
                    }
                    CenterView::Artifacts => {
                        let mut art_tel = ArtifactPanelTelemetry::default();
                        ScrollArea::vertical()
                            .id_salt("desktop_artifacts_workspace_scroll")
                            .show(ui, |ui| {
                                art_tel = render_artifact_workspace_panel(
                                    ui,
                                    &mut self.artifact_workspace_panel,
                                    &self.invariants,
                                );
                            });
                        let actions = art_tel.actions.clone();
                        self.last_artifact_telemetry = art_tel.clone();
                        telemetry.artifact_panel = Some(art_tel);
                        for act in actions {
                            self.handle_artifact_panel_action(act);
                        }
                    }
                    CenterView::Studio => {
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::SettingsSections).triggered_actions);
                        let v2_shell_tel = render_desktop_platform_v2_shell(
                            &ctx,
                            ui,
                            &mut self.platform_v2_shell,
                        );
                        v2_triggered_actions.extend(v2_shell_tel.triggered_actions);
                        ui.separator();
                        let v2_studio_tel = self.studio_v2.render(ui);
                        self.platform_v2_shell.sync_from_controller(&self.studio_v2);
                        for v2_cmd in v2_studio_tel.dispatched_commands {
                            if self.is_live_mode {
                                self.bridge.send(BridgeCommand::ExecuteStudioV2 {
                                    session_epoch: self.core.session.scope.session_epoch,
                                    command: v2_cmd,
                                });
                            } else {
                                self.studio_v2.apply_server_error(
                                    "Platform 2.0 server commands require a live backend connection (--server).",
                                );
                            }
                        }
                        ui.separator();
                        let studio_tel = self.studio_panel.render(ui, &self.theme, &self.invariants);
                        for cmd in studio_tel.emitted_commands {
                            if self.is_live_mode {
                                self.bridge.send(BridgeCommand::ExecuteStudio {
                                    session_epoch: self.core.session.scope.session_epoch,
                                    command: cmd,
                                });
                            } else {
                                self.status_notice =
                                    "Studio commands require a live backend connection (--server).".to_string();
                            }
                        }
                    }
                    CenterView::WorkspaceLinks => {
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::WorkspaceDashboard).triggered_actions);
                        v2_triggered_actions.extend(render_desktop_slot(ui, &mut self.platform_v2_shell, client_ui_model::SlotId::WorkspacePanels).triggered_actions);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .selectable_label(
                                    self.workspace_hub_locale == client_view_model::WorkspaceLocale::Ja,
                                    "日本語",
                                )
                                .clicked()
                            {
                                self.set_workspace_locale(client_view_model::WorkspaceLocale::Ja);
                            }
                            if ui
                                .selectable_label(
                                    self.workspace_hub_locale == client_view_model::WorkspaceLocale::En,
                                    "English",
                                )
                                .clicked()
                            {
                                self.set_workspace_locale(client_view_model::WorkspaceLocale::En);
                            }
                            for sec in client_view_model::WorkspaceHubSection::all() {
                                if ui
                                    .selectable_label(
                                        self.workspace_hub_section == sec,
                                        sec.label(self.workspace_hub_locale),
                                    )
                                    .clicked()
                                {
                                    self.workspace_hub_section = sec;
                                }
                            }
                        });
                        let hub_vm = self.project_workspace_hub();
                        let mut hub_actions = crate::activity_panel::render_workspace_hub_activity_section(
                            ui,
                            &hub_vm,
                            &self.invariants,
                        );
                        hub_actions.extend(
                            crate::device_panel::render_workspace_hub_dev_and_device_section(
                                ui,
                                &hub_vm,
                                &self.invariants,
                            ),
                        );
                        hub_actions.extend(
                            crate::artifact_panel::render_workspace_hub_handoff_section(
                                ui,
                                &hub_vm,
                                &self.invariants,
                            ),
                        );
                        for hub_act in hub_actions {
                            self.dispatch_workspace_hub_action(hub_act);
                        }
                        let wl_tel = render_workspace_links_panel(ui, &self.workspace_links, &self.invariants);
                        for act in wl_tel.actions {
                            match act {
                                WorkspaceLinksAction::NavigateNative(dest) => {
                                    self.workspace_links.active_destination = Some(dest);
                                }
                                WorkspaceLinksAction::OpenRustWebSurface { url, .. } => {
                                    self.status_notice = format!("Trusted workspace link ready: {url}");
                                }
                            }
                        }
                    }
                    CenterView::Device => {
                        let dev_tel = render_device_panel(
                            ui,
                            &mut self.device_panel,
                            &self.core.remote_devices,
                            &self.theme,
                            &self.invariants,
                        );
                        for act in dev_tel.actions {
                            match act {
                                DevicePanelAction::RemoteRefreshDevices => {
                                    self.dispatch_core_action(Action::RemoteDevicesRefreshRequested);
                                }
                                DevicePanelAction::RemoteSelectDevice { device_id } => {
                                    self.dispatch_core_action(Action::RemoteDeviceDetailRequested {
                                        device_id,
                                    });
                                }
                                DevicePanelAction::RemoteStartPairing {
                                    display_name,
                                    origin,
                                } => {
                                    let op_id = self.next_logical_op_id("rdev-pair-start");
                                    self.dispatch_core_action(
                                        Action::RemoteDeviceStartPairingRequested {
                                            display_name,
                                            origin,
                                            device_id: None,
                                            logical_op_id: op_id,
                                            now_ms,
                                        },
                                    );
                                }
                                DevicePanelAction::RemoteApprovePairing {
                                    pairing_id,
                                    verification_code,
                                } => {
                                    let op_id = self.next_logical_op_id("rdev-pair-approve");
                                    self.dispatch_core_action(
                                        Action::RemoteDeviceApprovePairingRequested {
                                            pairing_id,
                                            verification_code,
                                            logical_op_id: op_id,
                                            now_ms,
                                        },
                                    );
                                }
                                DevicePanelAction::RemoteControlDevice { device_id, control } => {
                                    let op_id = self.next_logical_op_id("rdev-ctrl");
                                    self.dispatch_core_action(
                                        Action::RemoteDeviceControlRequested {
                                            device_id,
                                            control,
                                            logical_op_id: op_id,
                                            now_ms,
                                        },
                                    );
                                }
                                DevicePanelAction::RemoteUpdateConsent {
                                    device_id,
                                    capability_kind,
                                    granted,
                                    target_scope_json,
                                } => {
                                    let op_id = self.next_logical_op_id("rdev-consent");
                                    self.dispatch_core_action(
                                        Action::RemoteDeviceConsentUpdateRequested {
                                            device_id,
                                            capability_kind,
                                            granted,
                                            target_scope_json,
                                            ttl_seconds: None,
                                            logical_op_id: op_id,
                                            now_ms,
                                        },
                                    );
                                }
                                DevicePanelAction::RemoteSubmitTask { mut request } => {
                                    request.logical_op_id =
                                        self.next_logical_op_id("rdev-task");
                                    request.require_server_approval = true;
                                    self.dispatch_core_action(Action::RemoteDeviceTaskSubmitted {
                                        request,
                                        now_ms,
                                    });
                                }
                                local_act => {
                                    if let Err(err) = self.device_panel.apply_local_action(local_act)
                                    {
                                        self.status_notice = err;
                                    } else if let Some(msg) =
                                        &self.device_panel.inline_status_message
                                    {
                                        self.status_notice = msg.clone();
                                    }
                                }
                            }
                        }
                    }
                    CenterView::Settings => {
                        v2_triggered_actions.extend(
                            render_desktop_slot(
                                ui,
                                &mut self.platform_v2_shell,
                                client_ui_model::SlotId::SettingsSections,
                            )
                            .triggered_actions,
                        );
                        render_settings_section_bar(
                            ui,
                            &mut self.core.workspace.active_settings_section,
                        );
                        ui.separator();
                        match self.core.workspace.active_settings_section {
                            SettingsSectionId::General => {
                                ScrollArea::vertical()
                                    .id_salt("desktop_settings_general_scroll")
                                    .show(ui, |ui| {
                                        ui.heading("General & System Status");
                                        ui.add_space(6.0);
                                        ui.label(format!(
                                            "Connection Mode: {}",
                                            if self.is_live_mode {
                                                "Live Backend"
                                            } else {
                                                "Offline / Local Preview"
                                            }
                                        ));
                                        ui.label(format!(
                                            "Active Theme: {}",
                                            self.theme.name
                                        ));
                                        ui.label(format!(
                                            "Session / Revocation Epoch: {} / {}",
                                            self.core.session.scope.session_epoch,
                                            self.studio.revocation_epoch
                                        ));
                                        ui.add_space(8.0);
                                        if ui
                                            .button("Open Privacy & Data Lifecycle")
                                            .clicked()
                                        {
                                            self.open_privacy_settings();
                                        }
                                    });
                            }
                            SettingsSectionId::Privacy => {
                                self.privacy_state
                                    .set_privacy_admin(self.core.workspace.privacy_admin);
                                let mut emitted_intents = Vec::new();
                                let mut validation_err = None;
                                ScrollArea::vertical()
                                    .id_salt("desktop_settings_privacy_scroll")
                                    .show(ui, |ui| {
                                        let events = SettingsPrivacyPanel::render(
                                            ui,
                                            &mut self.privacy_state,
                                            &mut self.privacy_draft,
                                            &self.invariants,
                                        );
                                        emitted_intents = events.emitted_intents.clone();
                                        validation_err = events.validation_error.clone();
                                        self.last_privacy_events = events;
                                    });
                                if let Some(err) = validation_err {
                                    self.status_notice = format!("Privacy action blocked: {err:?}");
                                }
                                for intent in emitted_intents {
                                    self.handle_privacy_intent(intent);
                                }
                            }
                        }
                    }
                    CenterView::SurfacePreview => {
                        ScrollArea::vertical().show(ui, |ui| {
                            let out = SurfaceRenderer::render_or_fallback(
                                ui,
                                &self.preview_surface_validation,
                                Some("Read-only surface preview fallback"),
                                &self.theme,
                                &mut self.surface_state,
                            );
                            if !out.emitted_intents.is_empty() {
                                self.recorded_read_only_intents
                                    .extend(out.emitted_intents.clone());
                                if self.recorded_read_only_intents.len() > 64 {
                                    let excess = self.recorded_read_only_intents.len() - 64;
                                    self.recorded_read_only_intents.drain(..excess);
                                }
                                self.status_notice =
                                    "Read-only preview: action intent recorded locally (not dispatched)"
                                        .to_string();
                            }
                            telemetry.preview_surface_output = Some(out);
                        });
                    }
                }

                // Route all triggered Platform 2.0 extension slot actions via R11-01 + R11-02
                // (typed payload builder, local vs server separation, zero userConfirmed bypass)
                let mut all_v2_actions: Vec<crate::shell::DesktopTriggeredSlotAction> =
                    v2_triggered_actions
                        .into_iter()
                        .map(|(extension_id, capability_id)| {
                            crate::shell::DesktopTriggeredSlotAction {
                                extension_id,
                                capability_id,
                                message_context: None,
                                message_scope_key: None,
                            }
                        })
                        .collect();
                all_v2_actions.extend(message_scoped_v2_actions);

                for act in all_v2_actions {
                    let ext_id = act.extension_id;
                    let capability_id = act.capability_id;
                    let cand = self
                        .studio_v2
                        .candidates
                        .iter()
                        .find(|c| c.manifest.extension_id == ext_id);
                    let matched_surface_and_action = cand.and_then(|c| {
                        c.manifest.surfaces.iter().find_map(|s| {
                            s.actions
                                .iter()
                                .find(|a| {
                                    a.id == capability_id
                                        || a.capability.as_deref() == Some(capability_id.as_str())
                                        || a.target.as_deref() == Some(capability_id.as_str())
                                })
                                .map(|a| (s.surface_id.as_str(), a.clone()))
                        })
                    });
                    let matched_surface_id = matched_surface_and_action
                        .as_ref()
                        .map(|(sid, _)| *sid)
                        .unwrap_or_default();
                    let action_def = matched_surface_and_action.map(|(_, a)| a);
                    let matched_action_id = action_def.as_ref().map(|a| a.id.as_str());
                    let scoped_form_inputs = self.platform_v2_shell.collect_scoped_form_inputs(
                        matched_surface_id,
                        &ext_id,
                        matched_action_id,
                        act.message_scope_key
                            .as_ref()
                            .map(|k| k.message_id.as_str()),
                    );
                    let mut action_ctx = act.message_context.unwrap_or_else(|| {
                        client_ui_model::ActionExecutionContext {
                            chat_id: self.core.chat.channel_id.clone(),
                            channel_id: self.core.chat.channel_id.clone(),
                            message_id: None,
                            message_text: None,
                            message_role: None,
                            composer_text: Some(self.core.chat.draft_text.clone()),
                            form_inputs: scoped_form_inputs.clone(),
                            extension_local_state: self
                                .studio_v2
                                .extension_data_models
                                .get(&ext_id)
                                .cloned()
                                .unwrap_or_default(),
                        }
                    });
                    if action_ctx.form_inputs.is_empty() && !scoped_form_inputs.is_empty() {
                        action_ctx.form_inputs = scoped_form_inputs;
                    }
                    if action_ctx.composer_text.is_none() && !self.core.chat.draft_text.is_empty() {
                        action_ctx.composer_text = Some(self.core.chat.draft_text.clone());
                    }

                    let resolved_cap_id = action_def
                        .as_ref()
                        .and_then(|a| a.capability.as_deref().or(a.target.as_deref()))
                        .unwrap_or(capability_id.as_str());
                    match client_core::resolve_capability_execution_target(
                        resolved_cap_id,
                        action_def.as_ref(),
                        &action_ctx,
                    ) {
                        Ok(client_core::CapabilityExecutionTarget::LocalUiAction(
                            client_core::LocalUiActionEffect::InsertComposerText { text },
                        )) => {
                            if !self.core.chat.draft_text.is_empty()
                                && !self.core.chat.draft_text.ends_with(' ')
                            {
                                self.core.chat.draft_text.push(' ');
                            }
                            self.core.chat.draft_text.push_str(&text);
                            self.status_notice =
                                format!("Inserted text from extension '{ext_id}' into composer.");
                        }
                        Ok(client_core::CapabilityExecutionTarget::LocalUiAction(
                            client_core::LocalUiActionEffect::NavigateRoute { route },
                        )) => {
                            if route.starts_with("/activity") {
                                self.center_view = CenterView::Activity;
                            } else if route.starts_with("/studio") {
                                self.center_view = CenterView::Studio;
                            } else {
                                self.center_view = CenterView::Messages;
                            }
                            self.status_notice =
                                format!("Navigated to '{route}' via extension '{ext_id}'.");
                        }
                        Ok(client_core::CapabilityExecutionTarget::ServerCapability {
                            capability_id: resolved_cap,
                            payload,
                            ..
                        }) => {
                            let release_sha256 =
                                cand.map(|c| c.artifact_sha256.clone()).unwrap_or_default();
                            if release_sha256.is_empty() {
                                self.studio_v2.apply_server_error(&format!(
                                    "Blocked capability '{resolved_cap}' for '{ext_id}': missing verified release digest"
                                ));
                            } else if self.is_live_mode {
                                let idem = self.studio_v2.next_idempotency_key("capability");
                                self.bridge.send(BridgeCommand::ExecuteStudioV2 {
                                    session_epoch: self.core.session.scope.session_epoch,
                                    command: crate::studio_panel::StudioV2Command::ExecuteCapability {
                                        extension_id: ext_id,
                                        release_sha256,
                                        capability_id: resolved_cap,
                                        config_revision: Some(self.studio_v2.config_revision as i64),
                                        revocation_epoch: Some(
                                            self.studio_v2.revocation_epoch as i64,
                                        ),
                                        payload,
                                        confirmation_token: None,
                                        idempotency_key: idem,
                                        message_scope_key: act.message_scope_key,
                                    },
                                });
                            } else {
                                self.studio_v2.apply_server_error(
                                    "Extension capability execution requires a live backend connection (--server).",
                                );
                            }
                        }
                        Err(err) => {
                            self.studio_v2.apply_server_error(&format!(
                                "Blocked capability '{capability_id}' for '{ext_id}': {err}"
                            ));
                        }
                    }
                }
            });

        // 4b. Trusted Shell Capability Confirmation Modal (R11-01)
        match crate::shell::render_desktop_capability_confirm_modal(
            &ctx,
            &self.studio_v2.pending_capability_confirmation,
        ) {
            crate::shell::DesktopConfirmModalDecision::Confirmed(pending) => {
                if let Ok(confirmed) = self
                    .studio_v2
                    .begin_confirm_pending_capability(pending.confirmation_generation)
                {
                    let stable_op_id = confirmed.stable_operation_id().to_string();
                    let confirm_idem = self.studio_v2.next_idempotency_key("capability-confirm");
                    if self.is_live_mode {
                        self.bridge.send(BridgeCommand::ExecuteStudioV2 {
                            session_epoch: self.core.session.scope.session_epoch,
                            command: crate::studio_panel::StudioV2Command::ConfirmCapability {
                                challenge: confirmed.challenge,
                                original_payload: confirmed.original_payload,
                                original_idempotency_key: stable_op_id.clone(),
                                confirm_idempotency_key: confirm_idem,
                                message_scope_key: confirmed.message_scope_key,
                                confirmation_generation: Some(confirmed.confirmation_generation),
                                operation_id: Some(stable_op_id),
                            },
                        });
                    }
                }
            }
            crate::shell::DesktopConfirmModalDecision::Cancelled => {
                let _ = self.studio_v2.cancel_pending_confirmation();
                self.status_notice = "Extension capability action cancelled.".to_string();
            }
            crate::shell::DesktopConfirmModalDecision::None => {}
        }

        // 5. 200ms Hover / Tap History Overlay Window
        let overlay_intents = render_history_overlay(
            &ctx,
            &mut self.core,
            &self.theme,
            &mut self.nav_drafts,
            self.is_live_mode,
        );
        pending_nav_intents.extend(overlay_intents);

        // Apply Navigation & Chat Intents
        for intent in pending_nav_intents {
            match intent {
                NavUiIntent::CoreAction(action) => {
                    if let Action::SelectSpace { ref space_id } = action {
                        if self.selected_space_id.as_deref() != Some(space_id.as_str()) {
                            self.clear_artifact_image_caches();
                        }
                        self.selected_space_id = Some(space_id.clone());
                        if self.is_live_mode {
                            self.bridge.send(BridgeCommand::ListSpaceChannels {
                                session_epoch: self.core.session.scope.session_epoch,
                                space_id: space_id.clone(),
                            });
                        }
                    }
                    if let Action::SelectChannel {
                        ref space_id,
                        ref channel_id,
                    } = action
                    {
                        if self.selected_space_id.as_deref() != Some(space_id.as_str())
                            || self.selected_channel_id.as_deref() != Some(channel_id.as_str())
                        {
                            self.clear_artifact_image_caches();
                        }
                        self.selected_space_id = Some(space_id.clone());
                        self.selected_channel_id = Some(channel_id.clone());
                    }
                    self.dispatch_core_action(action);
                    self.sync_messages_from_core();
                }
                NavUiIntent::SwitchCenterToMessages => self.center_view = CenterView::Messages,
                NavUiIntent::SwitchCenterToDevice => self.center_view = CenterView::Device,
                NavUiIntent::SwitchCenterToSurfacePreview => {
                    self.center_view = CenterView::SurfacePreview;
                }
                NavUiIntent::ToggleRightPanelVisibility(vis) => self.show_right_panel = vis,
                NavUiIntent::RequestThemeSwitch(id) => requested_theme_switch = Some(id),
                NavUiIntent::CreateSpace { name } => {
                    self.bridge.send(BridgeCommand::CreateSpace {
                        session_epoch: self.core.session.scope.session_epoch,
                        name,
                        description: None,
                    });
                }
                NavUiIntent::CreateChannel { space_id, name } => {
                    self.bridge.send(BridgeCommand::CreateSpaceChannel {
                        session_epoch: self.core.session.scope.session_epoch,
                        space_id,
                        name,
                        description: None,
                    });
                }
                NavUiIntent::UpdateChat {
                    chat_id,
                    title,
                    pinned,
                    archived,
                } => {
                    self.bridge.send(BridgeCommand::UpdatePersonalChat {
                        session_epoch: self.core.session.scope.session_epoch,
                        chat_id,
                        title,
                        pinned,
                        archived,
                    });
                }
                NavUiIntent::DeleteChat { chat_id } => {
                    self.bridge.send(BridgeCommand::DeletePersonalChat {
                        session_epoch: self.core.session.scope.session_epoch,
                        chat_id,
                    });
                }
                NavUiIntent::UpdateSpace {
                    space_id,
                    name,
                    pinned,
                    archived,
                } => {
                    self.bridge.send(BridgeCommand::UpdateSpace {
                        session_epoch: self.core.session.scope.session_epoch,
                        space_id,
                        name,
                        pinned,
                        archived,
                    });
                }
                NavUiIntent::DeleteSpace { space_id } => {
                    self.bridge.send(BridgeCommand::DeleteSpace {
                        session_epoch: self.core.session.scope.session_epoch,
                        space_id,
                    });
                }
                NavUiIntent::UpdateChannel {
                    space_id,
                    channel_id,
                    pinned,
                    archived,
                } => {
                    self.bridge.send(BridgeCommand::UpdateChannel {
                        session_epoch: self.core.session.scope.session_epoch,
                        space_id,
                        channel_id,
                        name: None,
                        pinned,
                        archived,
                    });
                }
                NavUiIntent::DeleteChannel {
                    space_id,
                    channel_id,
                } => {
                    self.bridge.send(BridgeCommand::DeleteChannel {
                        session_epoch: self.core.session.scope.session_epoch,
                        space_id,
                        channel_id,
                    });
                }
                NavUiIntent::LoadThreads { channel_id } => {
                    if self.is_live_mode {
                        self.bridge.send(BridgeCommand::ListChannelThreads {
                            session_epoch: self.core.session.scope.session_epoch,
                            channel_id,
                        });
                    }
                }
                NavUiIntent::CreateThread {
                    channel_id,
                    title,
                    root_message_id,
                } => {
                    if self.is_live_mode {
                        self.bridge.send(BridgeCommand::CreateThread {
                            session_epoch: self.core.session.scope.session_epoch,
                            channel_id,
                            title,
                            root_message_id,
                        });
                    }
                }
                NavUiIntent::SelectThread { thread_id } => {
                    self.core.chat.thread_id = thread_id.clone();
                    if self.is_live_mode
                        && let Some(ch_id) = self.core.chat.channel_id.clone()
                    {
                        self.bridge.send(BridgeCommand::FetchChannelMessagesPage {
                            session_epoch: self.core.session.scope.session_epoch,
                            channel_id: ch_id,
                            thread_id,
                            before: None,
                            after: None,
                            limit: Some(50),
                            preserve_older: false,
                        });
                    }
                }
                NavUiIntent::LoadNotes {
                    scope_kind,
                    scope_id,
                } => {
                    if self.is_live_mode {
                        self.bridge.send(BridgeCommand::ListNotes {
                            session_epoch: self.core.session.scope.session_epoch,
                            scope_kind,
                            scope_id,
                        });
                    }
                }
                NavUiIntent::CreateNote {
                    scope_kind,
                    scope_id,
                    title,
                    body,
                } => {
                    if self.is_live_mode {
                        self.bridge.send(BridgeCommand::CreateNote {
                            session_epoch: self.core.session.scope.session_epoch,
                            scope_kind,
                            scope_id,
                            title,
                            body,
                        });
                    }
                }
            }
        }

        for intent in pending_chat_intents {
            match intent {
                ChatUiIntent::CoreAction(action) => {
                    let should_persist = matches!(action, Action::SelectModel { .. });
                    self.dispatch_core_action(action);
                    self.sync_messages_from_core();
                    if should_persist {
                        self.persist_ui_state();
                    }
                }
                ChatUiIntent::SubmitDraft => {
                    let op_id = self.next_logical_op_id("msg");
                    self.dispatch_core_action(Action::SubmitDraft {
                        logical_op_id: op_id,
                        now_ms,
                    });
                }
                ChatUiIntent::LoadOlderMessages => {
                    if self.is_live_mode
                        && let Some(ch_id) = self.core.chat.channel_id.clone()
                    {
                        self.core.chat.cursor.loading_before = true;
                        self.bridge.send(BridgeCommand::FetchChannelMessagesPage {
                            session_epoch: self.core.session.scope.session_epoch,
                            channel_id: ch_id,
                            thread_id: self.core.chat.thread_id.clone(),
                            before: self.core.chat.cursor.before.clone(),
                            after: None,
                            limit: Some(50),
                            preserve_older: true,
                        });
                    }
                }
                ChatUiIntent::UploadDroppedFiles(files) => {
                    self.handle_dropped_or_picked_files(files);
                }
                ChatUiIntent::BranchThread {
                    channel_id,
                    root_message_id,
                    title,
                } => {
                    self.show_right_panel = true;
                    if self.is_live_mode {
                        self.bridge.send(BridgeCommand::CreateThread {
                            session_epoch: self.core.session.scope.session_epoch,
                            channel_id,
                            title: if title.is_empty() {
                                "Thread".to_string()
                            } else {
                                title
                            },
                            root_message_id: Some(root_message_id),
                        });
                    }
                }
                ChatUiIntent::LoginWithServerAndToken { server_url, token } => {
                    let switching_server = self
                        .active_server_url
                        .as_deref()
                        .is_some_and(|prev| prev != server_url.as_str());
                    if switching_server {
                        self.switch_server_or_workspace(server_url.clone(), None, false);
                    }
                    self.active_server_url = Some(server_url.clone());
                    self.device_panel
                        .sync_ui_identity(None, Some(server_url.clone()));
                    self.last_bearer_token = Some(token.clone());
                    self.trusted_web_url = OriginConfig::parse(&server_url)
                        .ok()
                        .map(|o| format!("{}{}", o.origin(), o.full_path("/activity")));
                    self.live_sync_pending = true;
                    self.bridge.send(BridgeCommand::Login {
                        session_epoch: self.core.session.scope.session_epoch,
                        server_url,
                        token,
                        ttl_seconds: None,
                    });
                    self.chat_ui.login_token.clear();
                    self.status_notice = "Signing in...".to_string();
                }
                ChatUiIntent::SurfaceIntentsCaptured(captured) => {
                    self.recorded_read_only_intents.extend(captured);
                }
            }
        }

        if let Some(id) = requested_theme_switch {
            self.switch_builtin_theme(&ctx, &id);
        }

        telemetry
    }

    pub fn handle_artifact_panel_action(&mut self, action: ArtifactPanelAction) {
        self.recorded_artifact_actions.push(action.clone());
        match action {
            ArtifactPanelAction::SelectArtifact { artifact_id } => {
                self.artifact_workspace_panel.base.selected_artifact_id = Some(artifact_id.clone());
                self.status_notice = format!("Selected artifact '{artifact_id}'.");
            }
            ArtifactPanelAction::RequestPreview { artifact_id } => {
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::DownloadArtifact {
                        session_epoch: self.core.session.scope.session_epoch,
                        artifact_id: artifact_id.clone(),
                    });
                    self.status_notice =
                        format!("Requested safe preview for artifact '{artifact_id}'.");
                } else {
                    self.status_notice = format!(
                        "Artifact preview fetch for '{artifact_id}' requires a live backend connection (--server)."
                    );
                }
            }
            ArtifactPanelAction::RequestDownloadSaveDialog {
                artifact_id,
                file_name,
                byte_length,
            } => {
                self.status_notice = format!(
                    "Choose a save destination for '{file_name}' ({byte_length} bytes, id={artifact_id})."
                );
            }
            ArtifactPanelAction::ConfirmedDownload(intent) => {
                self.artifact_workspace_panel.base.last_download_error = None;
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::DownloadArtifact {
                        session_epoch: self.core.session.scope.session_epoch,
                        artifact_id: intent.artifact_id.clone(),
                    });
                    self.status_notice = format!(
                        "Downloading '{}' ({} bytes)...",
                        intent.file_name, intent.byte_length
                    );
                } else {
                    self.status_notice = format!(
                        "Confirmed download for '{}' ({} bytes) requires a live backend connection (--server).",
                        intent.file_name, intent.byte_length
                    );
                }
            }
            ArtifactPanelAction::OpenIsolatedViewer { artifact_id } => {
                self.status_notice = format!(
                    "Isolated viewer requested for artifact '{artifact_id}' (raw HTML/JS remains disabled in native UI)."
                );
            }
            ArtifactPanelAction::FetchArtifactDetail { artifact_id } => {
                self.artifact_workspace_panel.base.selected_artifact_id = Some(artifact_id.clone());
                self.artifact_workspace_panel.error_detail = None;
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::FetchArtifactDetail {
                        session_epoch: self.core.session.scope.session_epoch,
                        artifact_id: artifact_id.clone(),
                    });
                    self.status_notice = format!(
                        "Fetching artifact detail & version lineage for '{artifact_id}'..."
                    );
                } else {
                    self.status_notice = format!(
                        "Artifact detail refresh for '{artifact_id}' requires a live backend connection (--server)."
                    );
                }
            }
            ArtifactPanelAction::SubmitRevision {
                artifact_id,
                request_json,
            } => {
                let summary = request_json
                    .get("instruction")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if let Some(ref s) = summary {
                    self.artifact_workspace_panel.last_revision_plan_summary = Some(s.clone());
                }
                if self.is_live_mode {
                    // Never leave job_progress stuck in "running" without a live POST transport hook.
                    self.artifact_workspace_panel.job_progress = None;
                    let msg = format!(
                        "Live artifact revision for '{artifact_id}' is not yet wired in the desktop transport client; use the Web Console to submit /revise."
                    );
                    self.artifact_workspace_panel.error_detail =
                        Some(client_core::product_workspace::ArtifactErrorDetail {
                            code: "DESKTOP_REVISION_UNAVAILABLE".to_string(),
                            message: msg.clone(),
                            retryable: false,
                            fields: Vec::new(),
                        });
                    self.status_notice = msg;
                } else {
                    let job_id = self.next_logical_op_id("art-rev");
                    self.artifact_workspace_panel.error_detail = None;
                    self.artifact_workspace_panel.job_progress =
                        Some(client_core::product_workspace::ArtifactJobProgress {
                            job_id: Some(job_id.clone()),
                            operation: "revise".to_string(),
                            status: "queued".to_string(),
                            progress_label: format!(
                                "Queued offline targeted revision for {artifact_id}"
                            ),
                            cancellable: true,
                        });
                    self.status_notice = format!(
                        "Queued offline targeted revision for artifact '{artifact_id}' (job={job_id})."
                    );
                }
            }
            ArtifactPanelAction::CompareVersions {
                base_artifact_id,
                other_artifact_id,
            } => {
                self.artifact_workspace_panel.error_detail = None;
                if self.is_live_mode {
                    self.bridge.send(BridgeCommand::CompareArtifactVersions {
                        session_epoch: self.core.session.scope.session_epoch,
                        base_artifact_id: base_artifact_id.clone(),
                        other_artifact_id: other_artifact_id.clone(),
                    });
                    self.status_notice = format!(
                        "Comparing artifact versions: '{base_artifact_id}' vs '{other_artifact_id}'..."
                    );
                } else {
                    self.status_notice = format!(
                        "Version comparison ('{base_artifact_id}' vs '{other_artifact_id}') requires a live backend connection (--server)."
                    );
                }
            }
            ArtifactPanelAction::RollbackVersion {
                artifact_id,
                target_artifact_id,
            } => {
                if self.is_live_mode {
                    // Never leave job_progress stuck in "running" without a live POST transport hook.
                    self.artifact_workspace_panel.job_progress = None;
                    let msg = format!(
                        "Live rollback for '{artifact_id}' to '{target_artifact_id}' is not yet wired in the desktop transport client; use the Web Console to submit /rollback."
                    );
                    self.artifact_workspace_panel.error_detail =
                        Some(client_core::product_workspace::ArtifactErrorDetail {
                            code: "DESKTOP_ROLLBACK_UNAVAILABLE".to_string(),
                            message: msg.clone(),
                            retryable: false,
                            fields: Vec::new(),
                        });
                    self.status_notice = msg;
                } else {
                    let job_id = self.next_logical_op_id("art-rb");
                    self.artifact_workspace_panel.error_detail = None;
                    self.artifact_workspace_panel.job_progress =
                        Some(client_core::product_workspace::ArtifactJobProgress {
                            job_id: Some(job_id.clone()),
                            operation: "rollback".to_string(),
                            status: "queued".to_string(),
                            progress_label: format!(
                                "Queued offline rollback of {artifact_id} to {target_artifact_id}"
                            ),
                            cancellable: true,
                        });
                    self.status_notice = format!(
                        "Queued offline rollback for artifact '{artifact_id}' to '{target_artifact_id}' (job={job_id})."
                    );
                }
            }
            ArtifactPanelAction::CancelActiveJob { job_id } => {
                self.artifact_workspace_panel.job_progress = None;
                self.status_notice = format!(
                    "Cleared local artifact job state ({}).",
                    job_id.as_deref().unwrap_or("active")
                );
            }
            ArtifactPanelAction::ClearErrorDetail => {
                self.artifact_workspace_panel.error_detail = None;
                self.status_notice = "Cleared artifact error detail.".to_string();
            }
        }
    }
}

fn default_theme_state_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local)
            .join("aiagent-spaces-v8-desktop")
            .join("theme-state");
    }
    std::env::temp_dir()
        .join("aiagent-spaces-v8-desktop")
        .join("theme-state")
}

fn derive_pending_approval(activity: &ActivityResponseDto) -> Option<PendingApprovalBanner> {
    activity
        .items
        .iter()
        .find(|it| it.kind == "approval" && it.status == "PENDING")
        .map(|it| PendingApprovalBanner {
            approval_id: it.id.clone(),
            tool_key: it
                .tool_key
                .clone()
                .unwrap_or_else(|| "approval".to_string()),
            summary: format!("{} [Open Trusted Web UI to decide]", it.title),
        })
}

#[cfg(test)]
mod r15_artifact_workspace_tests {
    use super::*;
    use crate::artifact_panel::{
        ArtifactDownloadPolicy, ArtifactPanelItem, ArtifactProjection, DesktopRevisionScopeKind,
    };
    use client_core::product_workspace::ArtifactJobProgress;
    use serde_json::json;

    #[test]
    fn center_view_artifacts_renders_r12_workspace_panel_and_dispatches_actions() {
        let ctx = egui::Context::default();
        let cli = CliConfig::default();
        let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
        app.center_view = CenterView::Artifacts;

        app.artifact_workspace_panel
            .base
            .artifacts
            .push(ArtifactPanelItem {
                artifact_id: "art-v2".into(),
                file_name: "deck.pptx".into(),
                mime_type:
                    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                        .into(),
                byte_length: 4096,
                sha256: Some("abcdef1234567890".into()),
                projection: Some(ArtifactProjection::PlainText {
                    text: "Slide 1: Overview".into(),
                    truncated: false,
                }),
            });
        app.artifact_workspace_panel.base.download_policy = ArtifactDownloadPolicy {
            max_download_bytes: 1024 * 1024,
            authorized: true,
            auth_denial_reason: None,
        };
        app.artifact_workspace_panel
            .apply_detail_response(
                &json!({
                    "artifact": {
                        "artifactId": "art-v2",
                        "version": 2,
                        "format": "pptx",
                        "fileName": "deck.pptx",
                        "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        "byteSize": 4096,
                        "sha256": "abcdef1234567890",
                        "status": "ready",
                        "createdAt": "2026-12-12T01:00:00Z"
                    },
                    "manifest": {
                        "repairState": {
                            "originalArtifact": { "defectCount": 1, "passed": false },
                            "verifiedRevision": { "source": "repaired", "roundNumber": 1, "defectCount": 0, "passed": true },
                            "rejectedRevisions": [],
                            "roundsAttempted": 1,
                            "repaired": true,
                            "rolledBack": false
                        }
                    },
                    "inspection": { "passed": true, "defects": [] },
                    "versions": [
                        { "artifactId": "art-v1", "version": 1, "fileName": "deck.pptx", "sha256": "111122223333", "byteSize": 3900, "status": "ready", "createdAt": "2026-12-12T00:00:00Z" },
                        { "artifactId": "art-v2", "version": 2, "fileName": "deck.pptx", "sha256": "abcdef123456", "byteSize": 4096, "status": "ready", "createdAt": "2026-12-12T01:00:00Z" }
                    ]
                })
                .to_string(),
            )
            .expect("detail response applied");
        app.artifact_workspace_panel
            .apply_compare_response(
                &json!({
                    "baseArtifact": { "artifactId": "art-v2", "version": 2 },
                    "otherArtifact": { "artifactId": "art-v1", "version": 1 },
                    "sameVersionGroup": true,
                    "sha256Changed": true,
                    "byteSizeDelta": -196,
                    "planDiff": {
                        "titleChanged": false,
                        "baseTitle": "Deck",
                        "otherTitle": "Deck",
                        "changedElements": ["slide:2"],
                        "addedElements": [],
                        "removedElements": []
                    },
                    "inspectionDiff": {
                        "basePassed": true,
                        "otherPassed": true,
                        "defectCountDelta": 0
                    }
                })
                .to_string(),
            )
            .expect("compare response applied");
        app.artifact_workspace_panel.apply_error_response(
            422,
            r#"{"detail":{"error":"REVISION_NO_EFFECTIVE_CHANGE","message":"no change applied"}}"#,
        );
        app.artifact_workspace_panel.job_progress = Some(ArtifactJobProgress {
            job_id: Some("job-99".into()),
            operation: "revise".into(),
            status: "running".into(),
            progress_label: "Updating slide 2".into(),
            cancellable: true,
        });

        let mut frame_tel = FrameTelemetry::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            frame_tel = app.render_ui(ui);
        });
        out.textures_delta.clear();

        let art_tel = frame_tel
            .artifact_panel
            .expect("CenterView::Artifacts must populate artifact_panel telemetry");
        assert!(art_tel.revision_composer_shown);
        assert_eq!(art_tel.version_history_count, 2);
        assert!(art_tel.comparison_shown);
        assert!(art_tel.repair_state_shown);
        assert!(art_tel.job_progress_shown);
        assert!(art_tel.error_detail_shown);
        assert!(art_tel.download_button_enabled);

        // Verify dispatching all R12 ArtifactPanelAction variants through DesktopAppState
        app.artifact_workspace_panel.revision_scope_kind = DesktopRevisionScopeKind::Slide;
        app.artifact_workspace_panel.revision_target_index = 2;
        app.artifact_workspace_panel.revision_instruction = "Update slide 2 revenue".into();
        app.artifact_workspace_panel.revision_target_title = "Q4 Revenue".into();
        let rev_req = app
            .artifact_workspace_panel
            .build_current_revision_request()
            .expect("revision request built");

        app.handle_artifact_panel_action(ArtifactPanelAction::ClearErrorDetail);
        assert!(app.artifact_workspace_panel.error_detail.is_none());

        app.handle_artifact_panel_action(ArtifactPanelAction::CancelActiveJob {
            job_id: Some("job-99".into()),
        });
        assert!(app.artifact_workspace_panel.job_progress.is_none());

        app.handle_artifact_panel_action(ArtifactPanelAction::SubmitRevision {
            artifact_id: "art-v2".into(),
            request_json: rev_req,
        });
        assert_eq!(
            app.artifact_workspace_panel
                .job_progress
                .as_ref()
                .map(|j| j.operation.as_str()),
            Some("revise")
        );

        app.handle_artifact_panel_action(ArtifactPanelAction::CompareVersions {
            base_artifact_id: "art-v2".into(),
            other_artifact_id: "art-v1".into(),
        });
        assert!(app.status_notice.contains("art-v2"));
        assert!(app.status_notice.contains("art-v1"));

        app.handle_artifact_panel_action(ArtifactPanelAction::RollbackVersion {
            artifact_id: "art-v2".into(),
            target_artifact_id: "art-v1".into(),
        });
        assert_eq!(
            app.artifact_workspace_panel
                .job_progress
                .as_ref()
                .map(|j| j.operation.as_str()),
            Some("rollback")
        );

        app.handle_artifact_panel_action(ArtifactPanelAction::FetchArtifactDetail {
            artifact_id: "art-v1".into(),
        });
        assert_eq!(
            app.artifact_workspace_panel
                .base
                .selected_artifact_id
                .as_deref(),
            Some("art-v1")
        );
        assert_eq!(app.recorded_artifact_actions.len(), 6);
    }

    #[test]
    fn rev_a_003_live_mode_artifact_actions_never_leave_stuck_running_jobs() {
        let ctx = egui::Context::default();
        let cli = CliConfig::default();
        let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
        app.is_live_mode = true;

        app.handle_artifact_panel_action(ArtifactPanelAction::SubmitRevision {
            artifact_id: "art-v2".into(),
            request_json: json!({ "instruction": "Update slide 2" }),
        });
        assert!(app.artifact_workspace_panel.job_progress.is_none());
        assert_eq!(
            app.artifact_workspace_panel
                .error_detail
                .as_ref()
                .map(|e| e.code.as_str()),
            Some("DESKTOP_REVISION_UNAVAILABLE")
        );

        app.handle_artifact_panel_action(ArtifactPanelAction::RollbackVersion {
            artifact_id: "art-v2".into(),
            target_artifact_id: "art-v1".into(),
        });
        assert!(app.artifact_workspace_panel.job_progress.is_none());
        assert_eq!(
            app.artifact_workspace_panel
                .error_detail
                .as_ref()
                .map(|e| e.code.as_str()),
            Some("DESKTOP_ROLLBACK_UNAVAILABLE")
        );

        app.handle_artifact_panel_action(ArtifactPanelAction::FetchArtifactDetail {
            artifact_id: "art-v2".into(),
        });
        assert!(app.artifact_workspace_panel.job_progress.is_none());
        assert!(app.status_notice.contains("Fetching artifact detail"));

        app.handle_artifact_panel_action(ArtifactPanelAction::CompareVersions {
            base_artifact_id: "art-v2".into(),
            other_artifact_id: "art-v1".into(),
        });
        assert!(app.artifact_workspace_panel.job_progress.is_none());
        assert!(app.status_notice.contains("Comparing artifact versions"));

        app.handle_artifact_panel_action(ArtifactPanelAction::CancelActiveJob {
            job_id: Some("job-1".into()),
        });
        assert!(app.artifact_workspace_panel.job_progress.is_none());
    }
}

fn goal_dto_to_vm(dto: GoalDto) -> PersistentGoalControlVm {
    let goal_kind = GoalKindVm::from_api_str(&dto.goal_kind);
    PersistentGoalControlVm {
        goal_id: dto.id,
        objective: dto.objective,
        goal_kind,
        infinite_run_enabled: goal_kind == GoalKindVm::UntilStopped,
        read_only_default: true,
        timezone_id: dto.timezone_id,
        state: dto.state,
        pause_reason: dto.pause_reason,
        last_wake_reason: dto.last_wake_reason,
        next_eval_at: dto.next_eval_at,
        budget_micro_usd: dto.budget_micro_usd,
        spent_micro_usd: dto.spent_micro_usd,
        reserved_micro_usd: dto.reserved_micro_usd,
        daily_budget_micro_usd: dto.daily_budget_micro_usd,
        daily_spent_micro_usd: dto.daily_spent_micro_usd,
        cycle_budget_micro_usd: dto.cycle_budget_micro_usd,
        completed_cycles: dto.completed_cycles,
        max_cycles: dto.max_cycles,
        consecutive_failures: dto.consecutive_failures,
        idle_tick_count: dto.idle_tick_count,
        revision: dto.revision,
    }
}

fn schedule_dto_to_vm(dto: ScheduleDto) -> ScheduleControlVm {
    ScheduleControlVm {
        schedule_id: dto.schedule_id,
        goal: dto.goal,
        kind: dto.kind,
        cron_expr: dto.cron_expr,
        timezone_id: dto.timezone_id,
        catchup_policy: dto.catchup_policy,
        next_fire_at: dto.next_fire_at,
        enabled: dto.enabled,
        record_version: dto.record_version,
        definition_revision: dto.definition_revision,
    }
}

fn campaign_summary_dto_to_vm(dto: CampaignSummaryDto) -> CampaignCycleStatusVm {
    CampaignCycleStatusVm {
        campaign_id: dto.id,
        state: dto.state,
        quota_wait_reason: None,
        retry_after_utc: None,
        completed_cycles: 0,
        max_cycles: 0,
        verified_successes: 0,
        total_cost_micro_usd: 0,
        max_cost_micro_usd: 0,
        control_version: dto.control_version,
        goal_revision: dto.goal_revision,
    }
}

fn campaign_control_dto_to_vm(dto: CampaignControlResponseDto) -> CampaignCycleStatusVm {
    CampaignCycleStatusVm {
        campaign_id: dto.campaign_id,
        state: dto.state,
        quota_wait_reason: None,
        retry_after_utc: None,
        completed_cycles: dto.dispatched,
        max_cycles: 0,
        verified_successes: 0,
        total_cost_micro_usd: 0,
        max_cost_micro_usd: 0,
        control_version: dto.control_version,
        goal_revision: dto.goal_revision,
    }
}

#[cfg(test)]
mod autonomy_wiring_tests {
    use super::*;

    #[test]
    fn desktop_shell_renders_autonomy_center_view_with_endless_run_default_off() {
        let ctx = egui::Context::default();
        let cli = CliConfig::default();
        let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
        app.open_autonomy_panel();
        assert_eq!(app.center_view, CenterView::Autonomy);
        assert!(!app.autonomy_panel.endless_run_enabled);
        assert!(!app.autonomy_panel.can_start_endless_run());

        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let _ = app.render_ui(ui);
        });
        out.textures_delta.clear();
        assert!(!app.last_autonomy_events.rendered_error_banner);
    }

    #[cfg(feature = "allow-loopback-http")]
    #[test]
    fn desktop_autonomy_intent_executor_wires_create_pause_and_409_conflict_auto_refetch() {
        use client_transport::{AuthCredentials, ProductClientConfig, ProductOrigin};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let requests_seen = Arc::new(AtomicUsize::new(0));
        let requests_seen_bg = Arc::clone(&requests_seen);

        let server = std::thread::spawn(move || {
            // Serve 4 sequential requests:
            // 1) POST /v1/goals (CreateGoal) -> 200 GoalDto rev 1
            // 2) POST /v1/goals/goal-1/pause (PauseGoal) -> 200 paused=true
            // 3) PATCH /v1/goals/goal-1 (EditGoal rev 1) -> 409 REVISION_CONFLICT
            // 4) GET /v1/goals (automatic follow-up RefreshGoals) -> 200 GoalDto rev 2
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                requests_seen_bg.fetch_add(1, Ordering::SeqCst);

                let (status, body) = if first_line.starts_with("POST /v1/goals ") {
                    (
                        "200 OK",
                        r#"{"id":"goal-1","objective":"Track RTX 5090","goal_kind":"one_shot","state":"active","revision":1,"timezone_id":"UTC","budget_micro_usd":1000000,"spent_micro_usd":0}"#,
                    )
                } else if first_line.starts_with("POST /v1/goals/goal-1/pause ") {
                    ("200 OK", r#"{"paused":true,"goalId":"goal-1"}"#)
                } else if first_line.starts_with("PATCH /v1/goals/goal-1 ") {
                    (
                        "409 Conflict",
                        r#"{"detail":"revision conflict: expected 1, current 2"}"#,
                    )
                } else if first_line.starts_with("GET /v1/goals ") {
                    (
                        "200 OK",
                        r#"{"goals":[{"id":"goal-1","objective":"Track RTX 5090 (Server Rev 2)","goal_kind":"one_shot","state":"paused","revision":2,"timezone_id":"UTC","budget_micro_usd":1000000,"spent_micro_usd":0}]}"#,
                    )
                } else {
                    ("404 Not Found", r#"{"detail":"unexpected route"}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {status}
Content-Type: application/json
Content-Length: {}
Connection: close

{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let origin =
            ProductOrigin::parse_allowing_loopback_http(&format!("http://127.0.0.1:{port}"))
                .expect("origin");
        let client = ProductClient::new(ProductClientConfig::new(
            origin,
            AuthCredentials::bearer("test-token").expect("creds"),
        ))
        .expect("client");

        let ctx = egui::Context::default();
        let cli = CliConfig::default();
        let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());

        // 1. CreateGoal
        let create_out = app.execute_autonomy_intent_sync(
            &client,
            AutonomyActionIntent::CreateGoal {
                objective: "Track RTX 5090".to_string(),
                goal_kind: GoalKindVm::OneShot,
                endless_run_enabled: false,
                timezone_id: "UTC".to_string(),
                budget_micro_usd: 1_000_000,
                daily_budget_micro_usd: None,
                cycle_budget_micro_usd: None,
                max_cycles: Some(5),
            },
        );
        assert!(matches!(
            create_out,
            AutonomyBridgeOutcome::GoalUpserted { .. }
        ));
        assert_eq!(app.autonomy_panel.goals.len(), 1);
        assert_eq!(app.autonomy_panel.goals[0].goal_id, "goal-1");
        assert_eq!(app.autonomy_panel.goals[0].revision, 1);

        // 2. PauseGoal
        let pause_out = app.execute_autonomy_intent_sync(
            &client,
            AutonomyActionIntent::PauseGoal {
                goal_id: "goal-1".to_string(),
            },
        );
        assert!(matches!(
            pause_out,
            AutonomyBridgeOutcome::GoalLifecycleUpdated { .. }
        ));
        assert_eq!(app.autonomy_panel.goals[0].state, "paused");

        // 3. EditGoal with stale revision 1 -> 409 RevisionConflict -> automatic RefreshGoals refetch -> rev 2!
        // Switch active_tab to Schedules first to also prove C-P2 #8 tracks conflicted tab (Goals) not active_tab!
        app.autonomy_panel.active_tab = client_view_model::autonomy::AutonomyTab::Schedules;
        let conflict_out = app.execute_autonomy_intent_sync(
            &client,
            AutonomyActionIntent::EditGoal {
                goal_id: "goal-1".to_string(),
                expected_revision: 1,
                objective: Some("Stale edit".to_string()),
                budget_micro_usd: None,
                daily_budget_micro_usd: None,
                cycle_budget_micro_usd: None,
                max_cycles: None,
            },
        );
        assert!(matches!(
            conflict_out,
            AutonomyBridgeOutcome::RevisionConflict { .. }
        ));
        let banner = app
            .autonomy_panel
            .error_banner
            .as_ref()
            .expect("revision conflict banner must be set");
        assert!(banner.is_revision_conflict);
        assert!(banner.refetch_triggered);
        assert_eq!(app.autonomy_panel.refetch_count, 1);
        assert_eq!(app.autonomy_panel.pending_refetch, None);
        assert_eq!(app.autonomy_panel.goals[0].revision, 2);
        assert_eq!(
            app.autonomy_panel.goals[0].objective,
            "Track RTX 5090 (Server Rev 2)"
        );

        // 4. Endless Run default-off guard blocks CreateCampaign when endless_run_enabled=false without network call
        let blocked = app.execute_autonomy_intent_sync(
            &client,
            AutonomyActionIntent::CreateCampaign {
                goal_text: "Endless search".to_string(),
                endless_run_enabled: false,
                max_cycles: 5,
                max_cost_micro_usd: 1_000_000,
            },
        );
        assert!(matches!(
            blocked,
            AutonomyBridgeOutcome::Failed { ref code, .. } if code == "ENDLESS_RUN_OPT_IN_REQUIRED"
        ));

        server.join().expect("server thread");
        assert_eq!(requests_seen.load(Ordering::SeqCst), 4);
    }
}
