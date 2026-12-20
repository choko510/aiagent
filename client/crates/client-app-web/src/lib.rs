//! Zero-React Rust/WASM DOM Application for Spaces V8 (`client-app-web`).
//!
//! Directly shares `client-core`, `client-view-model`, `client-theme`, `client-ui-model`,
//! and `client-transport` across host tests and `wasm32-unknown-unknown` browser execution.
//!
//! Production guarantees:
//! - Zero sample/seed data in default startup (`WebAppController::new()` / `mount_spaces_v8_web()`).
//! - Explicit login screen (`#v8-login-view`) verified against `GET /v1/auth/session`.
//! - Live browser `fetch` / `ReadableStream` SSE / `WebSocket` Observe Effect Executor.
//! - Incremental DOM patching (zero full-root `innerHTML` teardown, zero `Closure::forget()` leaks).
//! - Strict CSP compliance (`script-src 'self' 'wasm-unsafe-eval'; style-src 'self'`).

pub mod browser_adapter;
pub mod browser_executor;
pub mod cui_t18_guard;
pub mod customization_v2_ui;
pub mod dom_patch;
pub mod icons;
pub mod workspace;
pub mod workspace_contracts;
pub mod workspace_hub;

use crate::browser_adapter::{
    AttachmentPickPolicy, BrowserAdapterError, BrowserImeAdapter, BrowserObserveAdapter,
    BrowserSseAdapter, DeepLinkTarget, ObjectUrlRegistry, parse_deep_link,
};
use crate::cui_t18_guard::{CuiT18Policy, CuiT18Status};
use crate::dom_patch::{
    DelegatedEventRegistry, DomAttributesSnapshot, DomPatchPlan, DomPatchRegion, DomPatchTracker,
    DomShellSnapshot, render_skeleton_html,
};
use crate::icons::icon;
use client_core::{
    Action, AppState, ApprovalStatus, AuthMode, AuthStatus, Capabilities, ChatMessage,
    ComposerPlacement, DeliveryStatus, Effect, MessageRole, ObserveFreshness, PrimarySection,
    RightPanel, TakeoverTrustedState, VirtualWindow, reduce,
};
use client_theme::{ThemeSnapshot, builtin_dark, builtin_light, parse_and_validate_theme};
use client_transport::WatchDto;
use client_view_model::{
    BrowserTakeoverBanner, BrowserTakeoverState, ChannelDrawerEdge, DesignTokensProjection,
    EmergencyStopControl, LayoutFormFactor, MarkdownBlock, MarkdownInline, MobileNavigationLayout,
    SpaceRailOrientation, TRUSTED_SHELL_MIN_HEIGHT_PX, TRUSTED_SHELL_Z_INDEX,
    TrustedApprovalBanner, TrustedAuthStatus, TrustedShellViewModel, escape_html, parse_markdown,
    sanitize_markdown_url,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Validated Warm Light theme manifest (WCAG >= 4.5 contrast, protected shell invariants preserved).
pub const BUILTIN_WARM_LIGHT_JSON: &str = r##"{
  "schemaVersion": 1,
  "id": "builtin.warm-light",
  "name": "aiagent ウォームライト",
  "base": "light",
  "colors": {
    "background": "#fbf8f3",
    "surface": "#f3eee6",
    "elevated": "#fffdf9",
    "rail": "#ece5da",
    "hover": "#2c27220a",
    "selected": "#e5dccf",
    "border": "#2c272214",
    "text": "#2c2722",
    "muted": "#6e655c",
    "accent": "#9a5b32",
    "accentSolid": "#8c4f27",
    "onAccent": "#ffffff",
    "success": "#2f7d5f",
    "warning": "#9c5c12",
    "danger": "#b33434",
    "info": "#2f5f94",
    "focus": "#9a5b32",
    "selection": "#9a5b3233"
  },
  "radii": {
    "none": 0,
    "badge": 3,
    "indicator": 4,
    "control": 6,
    "chip": 7,
    "card": 8,
    "composer": 9,
    "glyph": 10,
    "spaceActive": 12,
    "dialog": 13,
    "avatar": 13,
    "threadAvatar": 9,
    "composerWelcome": 16,
    "spaceIdle": 18
  },
  "spacing": {
    "xxs": 2,
    "xs": 4,
    "sm": 8,
    "md": 12,
    "lg": 16,
    "xl": 24,
    "xxl": 28
  },
  "typography": {
    "fontFamily": "system-ui, -apple-system, 'Segoe UI', sans-serif",
    "baseFontSizePx": 14,
    "baseLineHeight": 1.65
  },
  "density": "comfortable",
  "motion": {
    "reducedMotion": false,
    "transitionMs": 150,
    "toastDurationMs": 2400
  },
  "opacity": {
    "surface": 1.0,
    "elevated": 1.0,
    "backdrop": 0.53,
    "disabled": 0.5
  },
  "assetRefs": {},
  "protectedShell": {
    "minTextContrastRatio": 4.5,
    "minFocusOutlineWidthPx": 2,
    "minProtectedButtonFontSizePx": 13,
    "minProtectedButtonOpacity": 1.0,
    "allowHideApprovalOrStop": false,
    "allowMutateLayoutShell": false
  }
}"##;

/// Returns the validated built-in Warm Light [`ThemeSnapshot`].
#[must_use]
pub fn builtin_warm_light() -> ThemeSnapshot {
    parse_and_validate_theme(BUILTIN_WARM_LIGHT_JSON)
        .expect("builtin warm-light theme manifest must always validate")
}

/// Supported built-in Web theme presets (`dark`, `light`, `warm-light`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebThemePreset {
    #[default]
    Dark,
    Light,
    WarmLight,
}

impl WebThemePreset {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::WarmLight => "warm-light",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dark => "ダーク",
            Self::Light => "ライト",
            Self::WarmLight => "ウォームライト",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::WarmLight,
            Self::WarmLight => Self::Dark,
        }
    }

    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dark" | "builtin.dark" => Some(Self::Dark),
            "light" | "builtin.light" => Some(Self::Light),
            "warm-light" | "warm_light" | "builtin.warm-light" => Some(Self::WarmLight),
            _ => None,
        }
    }

    #[must_use]
    pub fn to_snapshot(self) -> ThemeSnapshot {
        match self {
            Self::Dark => builtin_dark(),
            Self::Light => builtin_light(),
            Self::WarmLight => builtin_warm_light(),
        }
    }
}

/// Viewport dimensions in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponsiveViewport {
    pub width_px: u32,
    pub height_px: u32,
}

impl Default for ResponsiveViewport {
    fn default() -> Self {
        Self {
            width_px: 1440,
            height_px: 900,
        }
    }
}

/// Responsive layout projection across Mobile (`360`/`390`), Tablet (`768`/`844`), and Desktop (`1440`).
///
/// The Discord-style Space rail is ALWAYS [`SpaceRailOrientation::LeftVertical`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponsiveLayout {
    pub viewport: ResponsiveViewport,
    pub form_factor: LayoutFormFactor,
    pub space_rail_orientation: SpaceRailOrientation,
    pub show_inline_channel_sidebar: bool,
    pub channel_drawer_mode: bool,
    pub right_panel_sheet_mode: bool,
    pub mobile_nav: MobileNavigationLayout,
}

/// Classifies a viewport width into Desktop / Tablet / Mobile responsive layout.
#[must_use]
pub fn classify_responsive_layout(
    viewport: ResponsiveViewport,
    channel_drawer_open: bool,
    right_panel_open: bool,
) -> ResponsiveLayout {
    let form_factor = if viewport.width_px < 768 {
        LayoutFormFactor::Mobile
    } else if viewport.width_px < 1024 {
        LayoutFormFactor::Tablet
    } else {
        LayoutFormFactor::Desktop
    };

    let show_inline_channel_sidebar = matches!(form_factor, LayoutFormFactor::Desktop);
    let channel_drawer_mode = !show_inline_channel_sidebar;
    let right_panel_sheet_mode = !show_inline_channel_sidebar;

    ResponsiveLayout {
        viewport,
        form_factor,
        space_rail_orientation: SpaceRailOrientation::LeftVertical,
        show_inline_channel_sidebar,
        channel_drawer_mode,
        right_panel_sheet_mode,
        mobile_nav: MobileNavigationLayout {
            space_rail_orientation: SpaceRailOrientation::LeftVertical,
            space_rail_visible: true,
            channel_drawer_open: channel_drawer_mode && channel_drawer_open,
            channel_drawer_edge: ChannelDrawerEdge::Left,
            right_panel_sheet_open: right_panel_sheet_mode && right_panel_open,
        },
    }
}

/// Serializable diagnostic status snapshot for tests and WASM interop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAppStatusSnapshot {
    pub authenticated: bool,
    pub theme_id: String,
    pub theme_preset: WebThemePreset,
    pub section: PrimarySection,
    pub form_factor: LayoutFormFactor,
    pub viewport_width_px: u32,
    pub space_rail_orientation: SpaceRailOrientation,
    pub space_count: usize,
    pub personal_chat_count: usize,
    pub message_count: usize,
    pub observe_hard_off: bool,
    pub observe_freshness: ObserveFreshness,
    pub observe_has_frame: bool,
    pub studio_wasm_enabled: bool,
    pub cui_t18: CuiT18Status,
    pub listener_bind_invocations: usize,
    pub closure_forget_count: usize,
    pub dom_patches_applied: usize,
    pub dom_root_rebuilds: usize,
    pub active_object_url_count: usize,
    pub sse_reconnect_count: u64,
    pub sse_resync_count: u64,
    pub sse_last_event_id: Option<String>,
    pub studio_release_count: usize,
    pub selected_artifact_id: Option<String>,
    pub last_notice: Option<String>,
}

/// Host & WASM shared controller for the Spaces V8 Rust/WASM DOM Web App.
/// Active authentication screen mode shown inside `#v8-login-view`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoginViewMode {
    #[default]
    Token,
    Setup,
    Password,
}

impl LoginViewMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Setup => "setup",
            Self::Password => "password",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StudioSubTab {
    #[default]
    Studio,
    Themes,
    Marketplace,
    Mcp,
}

impl StudioSubTab {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "studio" | "extensions" => Some(Self::Studio),
            "themes" | "theme" => Some(Self::Themes),
            "marketplace" | "skills" => Some(Self::Marketplace),
            "mcp" => Some(Self::Mcp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WebAppController {
    pub state: AppState,
    pub theme_preset: WebThemePreset,
    pub viewport: ResponsiveViewport,
    pub channel_drawer_open: bool,
    pub ime: BrowserImeAdapter,
    pub sse: BrowserSseAdapter,
    pub object_urls: ObjectUrlRegistry,
    pub cui_t18: CuiT18Policy,
    pub pick_policy: AttachmentPickPolicy,
    pub scroll_y: f32,
    pub active_workspace_label: String,
    pub login_busy: bool,
    pub login_error: Option<String>,
    pub login_status_message: String,
    pub login_mode: LoginViewMode,
    pub needs_initial_setup: bool,
    pub password_auth_enabled: bool,
    pub login_mode_user_selected: bool,
    pub dom_patches: DomPatchTracker,
    pub event_registry: DelegatedEventRegistry,
    pub available_models: Vec<String>,
    pub new_space_form_open: bool,
    pub new_channel_form_open: bool,
    pub last_notice: Option<String>,
    pub selected_artifact_id: Option<String>,
    pub studio_releases: Vec<client_core::StudioReleaseRecord>,
    pub studio_last_proposal: Option<String>,
    pub studio_subtab: StudioSubTab,
    pub sse_reconnect_count: u64,
    pub sse_resync_count: u64,
    pub sse_last_status: Option<u16>,
    // F2-02: Thread Management state
    pub active_thread_id: Option<String>,
    pub thread_messages: Vec<ChatMessage>,
    pub thread_unread_counts: BTreeMap<String, u32>,
    pub thread_error: Option<String>,
    pub thread_loading: bool,
    // F2-03: Note Management state (Python Backend = sole Source of Truth)
    pub note_scope_kind: String,
    pub note_scope_id: String,
    pub selected_note_id: Option<String>,
    pub note_revisions: BTreeMap<String, i64>,
    pub confirm_delete_note_id: Option<String>,
    pub note_conflict_message: Option<String>,
    pub note_error: Option<String>,
    // F2-04: Watch Management state (distinct from Task / Run)
    pub watches: Vec<WatchDto>,
    pub watch_error: Option<String>,
    pub watch_busy_ids: BTreeSet<String>,
    // R11-Final legacy parity state
    pub activity_filter: String,
    pub flyout_search_query: String,
    pub flyout_show_archived: bool,
    pub renaming_chat_id: Option<String>,
    pub confirm_delete_chat_id: Option<String>,
    pub pending_space_proposals: Vec<(String, String)>,
    pub note_share_scopes: BTreeMap<String, String>,
    pub approval_disclosures: BTreeMap<String, (bool, String)>,
    pub last_synced_draft_key: Option<String>,
    pub target_drafts: BTreeMap<String, String>,
    pub customization_v2: customization_v2_ui::WebCustomizationV2Runtime,
    pub privacy_state: client_view_model::PrivacyViewModelState,
    pub autonomy_panel: client_view_model::autonomy::AutonomyPanelState,
    pub pending_autonomy_intents: Vec<client_view_model::autonomy::AutonomyActionIntent>,
    pub workspace_hub_section: client_view_model::WorkspaceHubSection,
    pub workspace_hub_locale: client_view_model::WorkspaceLocale,
    pub workspace_hub_domains: workspace_hub::WebWorkspaceHubDomains,
    pub workspace_hub_expanded: bool,
    pub schedule_status_message: Option<String>,
}

impl Default for WebAppController {
    fn default() -> Self {
        Self::new()
    }
}

impl WebAppController {
    /// Creates a production [`WebAppController`] with ZERO sample data and `AuthStatus::Unauthenticated`.
    ///
    /// - Spaces, channels, personal chats, messages, activity feed, and artifacts start completely empty.
    /// - Studio `wasm_enabled = false` and Browser Observe `production_hard_off = true` (fail-closed).
    #[must_use]
    pub fn new() -> Self {
        let mut state = AppState::default();
        state.session.status = AuthStatus::Unauthenticated;
        let unlock_all = client_core::unlock_all_enabled();
        state.studio.wasm_enabled = unlock_all;
        state.browser_observe.production_hard_off = !unlock_all;

        Self {
            state,
            theme_preset: WebThemePreset::Dark,
            viewport: ResponsiveViewport::default(),
            channel_drawer_open: false,
            ime: BrowserImeAdapter::default(),
            sse: BrowserSseAdapter::default(),
            object_urls: ObjectUrlRegistry::default(),
            cui_t18: CuiT18Policy::default(),
            pick_policy: AttachmentPickPolicy::default(),
            scroll_y: 0.0,
            active_workspace_label: String::new(),
            login_busy: false,
            login_error: None,
            login_status_message: "セッションを確認しています...".to_owned(),
            login_mode: LoginViewMode::Token,
            needs_initial_setup: false,
            password_auth_enabled: false,
            login_mode_user_selected: false,
            dom_patches: DomPatchTracker::default(),
            event_registry: DelegatedEventRegistry::default(),
            available_models: Vec::new(),
            new_space_form_open: false,
            new_channel_form_open: false,
            last_notice: None,
            selected_artifact_id: None,
            studio_releases: Vec::new(),
            studio_last_proposal: None,
            studio_subtab: StudioSubTab::Studio,
            sse_reconnect_count: 0,
            sse_resync_count: 0,
            sse_last_status: None,
            active_thread_id: None,
            thread_messages: Vec::new(),
            thread_unread_counts: BTreeMap::new(),
            thread_error: None,
            thread_loading: false,
            note_scope_kind: "channel".to_owned(),
            note_scope_id: String::new(),
            selected_note_id: None,
            note_revisions: BTreeMap::new(),
            confirm_delete_note_id: None,
            note_conflict_message: None,
            note_error: None,
            watches: Vec::new(),
            watch_error: None,
            watch_busy_ids: BTreeSet::new(),
            activity_filter: "all".to_owned(),
            flyout_search_query: String::new(),
            flyout_show_archived: false,
            renaming_chat_id: None,
            confirm_delete_chat_id: None,
            pending_space_proposals: Vec::new(),
            note_share_scopes: BTreeMap::new(),
            approval_disclosures: BTreeMap::new(),
            last_synced_draft_key: None,
            target_drafts: BTreeMap::new(),
            customization_v2: customization_v2_ui::WebCustomizationV2Runtime::new_empty(),
            privacy_state: client_view_model::PrivacyViewModelState::new(),
            autonomy_panel: client_view_model::autonomy::AutonomyPanelState::default(),
            pending_autonomy_intents: Vec::new(),
            workspace_hub_section: client_view_model::WorkspaceHubSection::Autonomy,
            workspace_hub_locale: client_view_model::WorkspaceLocale::Ja,
            workspace_hub_domains: workspace_hub::WebWorkspaceHubDomains::default(),
            workspace_hub_expanded: false,
            schedule_status_message: None,
        }
    }

    /// Returns the active session's `X-CSRF-Token` if authenticated and present.
    #[must_use]
    pub fn csrf_token_str(&self) -> Option<&str> {
        self.state.session.csrf_token.as_ref().map(|s| s.expose())
    }

    /// Resolves the active `(scope_kind, scope_id)` for Note operations based on requested scope.
    #[must_use]
    pub fn resolve_note_scope(&self, requested_kind: &str) -> Option<(String, String)> {
        match requested_kind {
            "space" => match &self.state.navigation.section {
                PrimarySection::Space { space_id, .. } => {
                    Some(("space".to_owned(), space_id.clone()))
                }
                _ => self
                    .state
                    .navigation
                    .spaces
                    .first()
                    .map(|s| ("space".to_owned(), s.space_id.clone())),
            },
            "thread" => self
                .active_thread_id
                .clone()
                .or_else(|| self.state.chat.thread_id.clone())
                .map(|tid| ("thread".to_owned(), tid)),
            _ => self
                .state
                .chat
                .channel_id
                .clone()
                .map(|cid| ("channel".to_owned(), cid)),
        }
    }

    /// Purges all principal-scoped controller caches and returns Object URLs that must be revoked.
    pub fn purge_ephemeral_ui_state(&mut self) -> Vec<String> {
        let urls = self.object_urls.drain_for_revoke();
        self.active_workspace_label.clear();
        self.available_models.clear();
        self.new_space_form_open = false;
        self.new_channel_form_open = false;
        self.selected_artifact_id = None;
        self.studio_releases.clear();
        self.studio_last_proposal = None;
        self.sse = BrowserSseAdapter::default();
        self.sse_last_status = None;
        self.last_notice = None;
        self.login_busy = false;
        self.login_error = None;
        self.active_thread_id = None;
        self.thread_messages.clear();
        self.thread_unread_counts.clear();
        self.thread_error = None;
        self.thread_loading = false;
        self.note_scope_kind = "channel".to_owned();
        self.note_scope_id.clear();
        self.selected_note_id = None;
        self.note_revisions.clear();
        self.confirm_delete_note_id = None;
        self.note_conflict_message = None;
        self.note_error = None;
        self.watches.clear();
        self.watch_error = None;
        self.watch_busy_ids.clear();
        self.activity_filter = "all".to_owned();
        self.flyout_search_query.clear();
        self.flyout_show_archived = false;
        self.renaming_chat_id = None;
        self.confirm_delete_chat_id = None;
        self.pending_space_proposals.clear();
        self.note_share_scopes.clear();
        self.approval_disclosures.clear();
        self.last_synced_draft_key = None;
        self.target_drafts.clear();
        self.state.workspace.purge_for_session_change();
        self.privacy_state = client_view_model::PrivacyViewModelState::new();
        self.autonomy_panel = client_view_model::autonomy::AutonomyPanelState::default();
        self.pending_autonomy_intents.clear();
        self.workspace_hub_domains.clear();
        self.customization_v2.purge_on_logout();
        urls
    }

    /// Dispatches a `client_core::Action` through the shared pure reducer.
    pub fn dispatch(&mut self, action: Action) -> Vec<Effect> {
        let is_logout_or_switch = matches!(
            action,
            Action::LogoutAndPurge { .. }
                | Action::AuthFailed { .. }
                | Action::SwitchAccountOrWorkspace { .. }
        );
        let is_login_succeeded = matches!(action, Action::LoginSucceeded { .. });
        let prev_session_epoch = self.state.session.scope.session_epoch;
        let prev_account = self.state.session.scope.account_id.clone();
        let prev_workspace = self.state.session.scope.workspace_id.clone();
        if matches!(
            action,
            Action::SelectChannel { .. }
                | Action::SelectSpace { .. }
                | Action::SelectPersonalChat { .. }
        ) {
            self.active_thread_id = None;
            self.thread_messages.clear();
            self.thread_loading = false;
            self.thread_error = None;
            self.selected_note_id = None;
            self.confirm_delete_note_id = None;
            self.note_conflict_message = None;
            self.note_error = None;
        }
        let effects = reduce(&mut self.state, action);
        let session_identity_changed = is_login_succeeded
            && ((prev_account.is_some() && prev_account != self.state.session.scope.account_id)
                || (prev_workspace.is_some()
                    && prev_workspace != self.state.session.scope.workspace_id));
        if session_identity_changed {
            self.state.session.scope.bump_session_epoch();
        }
        if is_logout_or_switch || self.state.session.scope.session_epoch != prev_session_epoch {
            self.privacy_state = client_view_model::PrivacyViewModelState::new();
            self.autonomy_panel = client_view_model::autonomy::AutonomyPanelState::default();
            self.pending_autonomy_intents.clear();
            self.workspace_hub_domains.clear();
            self.customization_v2.purge_on_logout();
        }
        // Enforce CUI-T18 invariant when not unlocked.
        if !client_core::unlock_all_enabled() {
            self.state.studio.wasm_enabled = false;
            self.state.session.capabilities.wasm_guest_enabled = false;
        }
        effects
    }

    /// Authenticates a session via same-origin cookie and CSRF token.
    pub fn set_authenticated_session(
        &mut self,
        principal: &str,
        account_id: &str,
        workspace_id: &str,
        capabilities: Capabilities,
        csrf_token: Option<&str>,
    ) {
        self.active_workspace_label = workspace_id.to_owned();
        let sanitized_caps = Capabilities::sanitized_from_server(capabilities);
        let _ = self.dispatch(Action::LoginSucceeded {
            auth_mode: AuthMode::SessionCookie,
            principal_label: Some(principal.to_owned()),
            account_id: account_id.to_owned(),
            tenant_id: Some("tenant-primary".to_owned()),
            workspace_id: workspace_id.to_owned(),
            revocation_epoch: self.state.session.scope.revocation_epoch,
            capabilities: sanitized_caps,
            csrf_token: csrf_token.map(|t| client_core::SecretString::new(t.to_owned())),
            expires_at_ms: None,
        });
    }

    /// Switches active theme (`dark`, `light`, or `warm-light`) and updates `AppState.active_theme`.
    pub fn set_theme(&mut self, preset: WebThemePreset) {
        self.theme_preset = preset;
        self.state.active_theme = preset.to_snapshot();
    }

    /// Cycles through `dark` -> `light` -> `warm-light` -> `dark`.
    pub fn cycle_theme(&mut self) -> WebThemePreset {
        let next = self.theme_preset.next();
        self.set_theme(next);
        next
    }

    /// Projects the active theme into `client-view-model`'s [`DesignTokensProjection`].
    #[must_use]
    pub fn design_tokens(&self) -> DesignTokensProjection {
        DesignTokensProjection::from_theme(&self.state.active_theme)
    }

    /// Renders CSS custom properties (`:root { ... }`) for the active theme.
    #[must_use]
    pub fn theme_css_root_block(&self) -> String {
        self.design_tokens().to_css_root_block()
    }

    /// Updates viewport dimensions and returns the new [`ResponsiveLayout`].
    pub fn set_viewport(&mut self, width_px: u32, height_px: u32) -> ResponsiveLayout {
        self.viewport = ResponsiveViewport {
            width_px,
            height_px,
        };
        self.customization_v2.set_viewport_width_px(width_px);
        self.responsive_layout()
    }

    #[must_use]
    pub fn responsive_layout(&self) -> ResponsiveLayout {
        let right_panel_open = !matches!(self.state.navigation.right_panel, RightPanel::Closed);
        classify_responsive_layout(self.viewport, self.channel_drawer_open, right_panel_open)
    }

    pub fn toggle_channel_drawer(&mut self) {
        self.channel_drawer_open = !self.channel_drawer_open;
    }

    /// Navigates according to a validated deep link (`#space/...`, `#chat/...`, `#activity`, `#studio`, `#observe/...`).
    pub fn apply_deep_link(
        &mut self,
        raw_hash: &str,
    ) -> Result<(DeepLinkTarget, Vec<Effect>), BrowserAdapterError> {
        let target = parse_deep_link(raw_hash)?;
        let effects = match &target {
            DeepLinkTarget::Home => self.dispatch(Action::OpenHome),
            DeepLinkTarget::Space {
                space_id,
                channel_id,
            } => {
                if let Some(ch) = channel_id {
                    self.dispatch(Action::SelectChannel {
                        space_id: space_id.clone(),
                        channel_id: ch.clone(),
                    })
                } else {
                    self.dispatch(Action::SelectSpace {
                        space_id: space_id.clone(),
                    })
                }
            }
            DeepLinkTarget::Chat { chat_id } => {
                let channel_id = self
                    .state
                    .navigation
                    .personal_chats
                    .iter()
                    .find(|c| c.chat_id == *chat_id)
                    .map(|c| c.channel_id.clone())
                    .unwrap_or_else(|| format!("ch-{chat_id}"));
                self.dispatch(Action::SelectPersonalChat {
                    chat_id: chat_id.clone(),
                    channel_id,
                })
            }
            DeepLinkTarget::Activity => self.dispatch(Action::OpenSection {
                section: PrimarySection::Activity,
            }),
            DeepLinkTarget::Studio => self.dispatch(Action::OpenSection {
                section: PrimarySection::Studio,
            }),
            DeepLinkTarget::Observe {
                session_id,
                task_id,
            } => self.dispatch(Action::OpenRightPanel {
                panel: RightPanel::BrowserObserve {
                    session_id: session_id.clone(),
                    task_id: task_id.clone(),
                },
            }),
        };
        Ok((target, effects))
    }

    /// Handles browser `visibilitychange` — immediately wipes any Browser Live Observation frame when hidden
    /// and notifies the Platform 2.0 watchdog so background tabs never falsely blame extensions (R11-04).
    pub fn handle_visibility_change(&mut self, visible: bool) {
        BrowserObserveAdapter::on_visibility_change(&mut self.state.browser_observe, visible);
        self.customization_v2.watchdog.set_app_visibility(visible);
        let _ = self.dispatch(Action::AppVisibilityChanged { visible });
    }

    /// Builds a least-privilege `ActionExecutionContext` for `extension_id` from active chat/channel,
    /// optional message lookup, current composer draft, scoped form inputs, and ONLY that extension's
    /// own local state (never tokens, credentials, or other extensions' state) (R11-02 / R11-03).
    #[must_use]
    pub fn build_action_execution_context(
        &self,
        extension_id: &str,
        message_id: Option<&str>,
        form_inputs: BTreeMap<String, serde_json::Value>,
    ) -> client_transport::client_ui_model::ActionExecutionContext {
        let chat_id =
            self.state
                .chat
                .channel_id
                .clone()
                .or_else(|| match &self.state.navigation.section {
                    PrimarySection::PersonalChat { chat_id, .. } => Some(chat_id.clone()),
                    _ => None,
                });
        let channel_id = self.state.chat.channel_id.clone();
        let (msg_text, msg_role) = message_id
            .and_then(|mid| self.state.chat.messages.iter().find(|m| m.id == mid))
            .map(|m| {
                let role = match m.role {
                    MessageRole::User => "user",
                    MessageRole::Assistant => "assistant",
                    MessageRole::System => "system",
                };
                (Some(m.content.clone()), Some(role.to_owned()))
            })
            .unwrap_or((None, None));
        let composer_text = if self.state.chat.draft_text.is_empty() {
            None
        } else {
            Some(self.state.chat.draft_text.clone())
        };
        let extension_local_state = self
            .customization_v2
            .extension_data_models
            .get(extension_id)
            .cloned()
            .unwrap_or_default();
        client_transport::client_ui_model::ActionExecutionContext {
            chat_id,
            channel_id,
            message_id: message_id.map(str::to_owned),
            message_text: msg_text,
            message_role: msg_role,
            composer_text,
            form_inputs,
            extension_local_state,
        }
    }

    /// Executes a local UI extension effect directly in the host without a server round-trip (R11-02).
    pub fn execute_local_ui_effect(&mut self, effect: client_core::LocalUiActionEffect) -> String {
        self.customization_v2.last_local_ui_effect = Some(effect.clone());
        match effect {
            client_core::LocalUiActionEffect::InsertComposerText { text } => {
                let next_draft = if self.state.chat.draft_text.trim().is_empty() {
                    text
                } else {
                    format!("{}\n{}", self.state.chat.draft_text, text)
                };
                let _ = self.dispatch(Action::UpdateDraft {
                    text: next_draft.clone(),
                });
                next_draft
            }
            client_core::LocalUiActionEffect::NavigateRoute { route } => {
                let lower = route.to_ascii_lowercase();
                if lower.starts_with("/activity") {
                    let _ = self.dispatch(Action::OpenSection {
                        section: PrimarySection::Activity,
                    });
                } else if lower.starts_with("/studio") {
                    let _ = self.dispatch(Action::OpenSection {
                        section: PrimarySection::Studio,
                    });
                } else if lower.starts_with("/workspace") {
                    let _ = self.dispatch(Action::OpenSection {
                        section: PrimarySection::Console,
                    });
                } else {
                    let _ = self.dispatch(Action::OpenSection {
                        section: PrimarySection::Home,
                    });
                }
                route
            }
        }
    }

    /// Dispatches a Platform 2.0 Studio action (`data-v2-studio-action`: `generate`, `patch`, `approve`).
    pub fn handle_v2_studio_action(
        &mut self,
        action: &str,
        prompt: Option<&str>,
        approve_sha: Option<&str>,
    ) -> Result<String, String> {
        self.customization_v2
            .handle_studio_action(action, prompt, approve_sha)
    }

    /// Dispatches a Platform 2.0 Extension Manager action (`data-v2-mgr-action`).
    pub fn handle_v2_manager_action(
        &mut self,
        action: &str,
        ext_id: Option<&str>,
    ) -> Result<String, String> {
        self.customization_v2.handle_manager_action(action, ext_id)
    }

    /// Dispatches a Platform 2.0 Safe Mode action (`data-v2-safe-action`).
    pub fn handle_v2_safe_mode_action(&mut self, action: &str) -> Result<String, String> {
        self.customization_v2.handle_safe_mode_action(action)
    }

    /// Dispatches a Platform 2.0 Extension Bisect action (`data-v2-bisect-action`).
    pub fn handle_v2_bisect_action(&mut self, action: &str) -> Result<String, String> {
        self.customization_v2.handle_bisect_action(action)
    }

    /// Applies an Observe freshness status string (`STALE`, `PRIVACY_BLOCKED`, `REVOKED`, etc.)
    /// and immediately zeroizes/wipes frame bytes when required.
    pub fn handle_observe_status(&mut self, state_str: &str) -> ObserveFreshness {
        BrowserObserveAdapter::on_status_state(&mut self.state.browser_observe, state_str)
    }

    /// Processes a composer `Enter` keydown event with Japanese IME & Safari grace window protection.
    /// Returns `(submitted, effects)` so the caller can execute real network POST effects.
    pub fn handle_composer_enter_with_effects(
        &mut self,
        draft_text: &str,
        event_is_composing: bool,
        key_code: u32,
        shift_key: bool,
        now_ms: u64,
    ) -> (bool, Vec<Effect>) {
        if !self
            .ime
            .should_submit_on_enter(event_is_composing, key_code, shift_key, now_ms)
        {
            let _ = self.dispatch(Action::UpdateDraft {
                text: draft_text.to_owned(),
            });
            return (false, Vec::new());
        }
        if draft_text.trim().is_empty() {
            let _ = self.dispatch(Action::UpdateDraft {
                text: draft_text.to_owned(),
            });
            return (false, Vec::new());
        }
        if let Some(reason) = self.state.idempotency.storage_fault() {
            let message = format!(
                "idempotency storage fault: {reason}; reload or re-authenticate before retrying"
            );
            self.last_notice = Some(message.clone());
            return (false, vec![Effect::EmitNotice { message }]);
        }
        let target = self
            .state
            .chat
            .channel_id
            .as_deref()
            .or_else(|| self.state.navigation.active_channel_id())
            .unwrap_or("home");
        let thread_part = self.state.chat.thread_id.as_deref().unwrap_or("");
        let model_part = self.state.chat.selected_model.as_deref().unwrap_or("");
        let attachment_ids: Vec<&str> = self
            .state
            .chat
            .attachments
            .iter()
            .filter_map(|a| a.artifact_id.as_deref())
            .collect();
        let fingerprint = format!(
            "{target}|{thread_part}|{}|{model_part}|{}",
            draft_text.trim(),
            attachment_ids.join(",")
        );
        let content_sha = client_transport::sha256_hex(fingerprint.as_bytes());
        let base_op_id = format!("web-msg-{target}-{content_sha}");
        if let Some(existing) = self.state.idempotency.find_unresolved_for_base(&base_op_id) {
            let message = match existing.outcome {
                client_core::OperationOutcome::Pending => format!(
                    "operation '{}' is already in flight (key {})",
                    existing.logical_op_id, existing.idempotency_key
                ),
                client_core::OperationOutcome::ProtocolErrorAfterPossibleCommit {
                    http_status,
                    ..
                } => format!(
                    "operation '{}' encountered HTTP {} after possible commit; reconciliation required (key {})",
                    existing.logical_op_id, http_status, existing.idempotency_key
                ),
                _ => "message delivery status is UNKNOWN; reconciliation required before retry"
                    .to_owned(),
            };
            self.last_notice = Some(message.clone());
            return (false, vec![Effect::EmitNotice { message }]);
        }
        let _ = self.dispatch(Action::UpdateDraft {
            text: draft_text.to_owned(),
        });
        let attempt_gen = self.state.idempotency.current_generation(&base_op_id);
        let op_id = format!("{base_op_id}:attempt={attempt_gen}");
        let effects = self.dispatch(Action::SubmitDraft {
            logical_op_id: op_id,
            now_ms,
        });
        let mut submitted = false;
        for effect in &effects {
            match effect {
                Effect::PostMessage {
                    channel_id,
                    content,
                    logical_op_id,
                    ..
                }
                | Effect::CreatePersonalChatAndPostMessage {
                    channel_id,
                    content,
                    logical_op_id,
                    ..
                } => {
                    self.state.chat.messages.push(ChatMessage {
                        id: logical_op_id.clone(),
                        channel_id: channel_id.clone(),
                        thread_id: self.state.chat.thread_id.clone(),
                        role: MessageRole::User,
                        content: content.clone(),
                        created_at: format!("{now_ms}"),
                        updated_at: None,
                        reply_to_message_id: None,
                        run_id: None,
                        delivery_status: DeliveryStatus::Sending,
                        artifact_ids: Vec::new(),
                        ui_surface: None,
                        pinned: false,
                    });
                    submitted = true;
                }
                Effect::EmitNotice { message } => {
                    self.last_notice = Some(message.clone());
                }
                _ => {}
            }
        }
        (submitted, effects)
    }

    /// Compatibility helper returning only whether the composer submitted.
    pub fn handle_composer_enter(
        &mut self,
        draft_text: &str,
        event_is_composing: bool,
        key_code: u32,
        shift_key: bool,
        now_ms: u64,
    ) -> bool {
        self.handle_composer_enter_with_effects(
            draft_text,
            event_is_composing,
            key_code,
            shift_key,
            now_ms,
        )
        .0
    }

    /// Seeds 10,000 synthetic messages into `client_core::ChatTimelineState` strictly for
    /// explicit virtualization benchmarks & host tests (never invoked on production startup).
    pub fn seed_synthetic_10k_messages(&mut self, channel_id: &str) {
        self.state.chat.channel_id = Some(channel_id.to_owned());
        self.state.chat.clear_messages();
        self.state.chat.messages.reserve(10_000);
        for i in 0..10_000usize {
            let role = if i % 2 == 0 {
                MessageRole::User
            } else {
                MessageRole::Assistant
            };
            let content = if i % 5 == 0 {
                format!(
                    "Message #{i}: **Rust/WASM DOM** virtualization check with `client-core`.\n```rust\nlet idx = {i};\n```"
                )
            } else {
                format!("Message #{i}: aiagent virtualized timeline entry.")
            };
            self.state.chat.messages.push(ChatMessage {
                id: format!("msg-{i:05}"),
                channel_id: channel_id.to_owned(),
                thread_id: None,
                role,
                content,
                created_at: format!("2026-12-08T12:{:02}:{:02}Z", (i / 60) % 60, i % 60),
                updated_at: None,
                reply_to_message_id: None,
                run_id: None,
                delivery_status: DeliveryStatus::Sent,
                artifact_ids: Vec::new(),
                ui_surface: None,
                pinned: i == 0,
            });
        }
        self.state
            .chat
            .virtualizer
            .sync_messages(&self.state.chat.messages, 760.0);
        self.scroll_y = 0.0;
    }

    /// Computes the visible virtual slice window for the current timeline.
    pub fn compute_feed_window(
        &mut self,
        scroll_y: f32,
        viewport_height: f32,
        content_width: f32,
        overscan: usize,
    ) -> VirtualWindow {
        self.scroll_y = scroll_y.max(0.0);
        self.state
            .chat
            .virtualizer
            .sync_messages(&self.state.chat.messages, content_width);
        self.state
            .chat
            .virtualizer
            .compute_window(self.scroll_y, viewport_height, overscan)
    }

    /// Builds the non-overridable [`TrustedShellViewModel`] from current `AppState`.
    #[must_use]
    pub fn trusted_shell_view_model(&self) -> TrustedShellViewModel {
        let auth_status = match &self.state.session.status {
            AuthStatus::Authenticated => TrustedAuthStatus::Authenticated {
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
                workspace_id: if self.active_workspace_label.is_empty() {
                    self.state
                        .session
                        .scope
                        .workspace_id
                        .clone()
                        .unwrap_or_default()
                } else {
                    self.active_workspace_label.clone()
                },
            },
            AuthStatus::NeedsReauth { reason } => TrustedAuthStatus::NeedsReauth {
                reason: reason.clone(),
            },
            AuthStatus::Unauthenticated | AuthStatus::Authenticating => {
                TrustedAuthStatus::SignedOut
            }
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

    /// Returns a JSON diagnostics snapshot of the controller.
    #[must_use]
    pub fn status_snapshot(&self) -> WebAppStatusSnapshot {
        let layout = self.responsive_layout();
        WebAppStatusSnapshot {
            authenticated: self.state.session.is_authenticated(),
            theme_id: self.state.active_theme.id.clone(),
            theme_preset: self.theme_preset,
            section: self.state.navigation.section.clone(),
            form_factor: layout.form_factor,
            viewport_width_px: self.viewport.width_px,
            space_rail_orientation: layout.space_rail_orientation,
            space_count: self.state.navigation.spaces.len(),
            personal_chat_count: self.state.navigation.personal_chats.len(),
            message_count: self.state.chat.messages.len(),
            observe_hard_off: self.state.browser_observe.production_hard_off,
            observe_freshness: self.state.browser_observe.freshness,
            observe_has_frame: self.state.browser_observe.has_frame(),
            studio_wasm_enabled: self.state.studio.wasm_enabled,
            cui_t18: self.cui_t18.status(),
            listener_bind_invocations: self.event_registry.bind_invocations(),
            closure_forget_count: self.event_registry.closure_forget_count(),
            dom_patches_applied: self.dom_patches.total_patches_applied(),
            dom_root_rebuilds: self.dom_patches.total_root_rebuilds(),
            active_object_url_count: self.object_urls.len(),
            sse_reconnect_count: self.sse_reconnect_count,
            sse_resync_count: self.sse_resync_count,
            sse_last_event_id: self.sse.state.last_event_id().map(str::to_owned),
            studio_release_count: self.studio_releases.len(),
            selected_artifact_id: self.selected_artifact_id.clone(),
            last_notice: self.last_notice.clone(),
        }
    }

    #[must_use]
    pub fn status_json(&self) -> String {
        serde_json::to_string(&self.status_snapshot()).unwrap_or_else(|_| "{}".to_owned())
    }

    // ========================================================================
    // Region-level Strict-CSP HTML Renderers (Zero Inline Style / Script)
    // ========================================================================

    #[must_use]
    pub fn render_login_view_html(&self) -> String {
        let hidden_attr = if self.state.session.is_authenticated() {
            " hidden"
        } else {
            ""
        };
        let err_text = self.login_error.as_deref().unwrap_or("");
        let title_text = if self.login_mode == LoginViewMode::Setup {
            "初回セットアップ"
        } else {
            "aiagent"
        };
        let setup_hidden = if self.login_mode == LoginViewMode::Setup {
            ""
        } else {
            " hidden"
        };
        let pw_hidden = if self.login_mode == LoginViewMode::Password {
            ""
        } else {
            " hidden"
        };
        let token_hidden = if self.login_mode == LoginViewMode::Token {
            ""
        } else {
            " hidden"
        };
        let switch_label = match self.login_mode {
            LoginViewMode::Setup | LoginViewMode::Password => "アクセストークンでログイン",
            LoginViewMode::Token if self.needs_initial_setup => "初回セットアップに戻る",
            LoginViewMode::Token => "ユーザー名・パスワードでログイン",
        };
        let ico_spark = icon("spark");
        format!(
            "<section id=\"v8-login-view\" class=\"v8-login-view\" aria-label=\"ログイン\"{hidden_attr}>\
              <div class=\"v8-login-card\">\
                <div class=\"v8-welcome-logo\">{ico_spark}</div>\
                <h1 id=\"v8-login-title\" class=\"v8-login-title\">{title_text}</h1>\
                <p id=\"v8-login-status\" class=\"v8-login-status\" role=\"status\" aria-live=\"polite\">{}</p>\
                <form id=\"v8-setup-form\" class=\"v8-login-form\"{setup_hidden}>\
                  <label class=\"v8-login-label\" for=\"v8-setup-username\">ユーザー名</label>\
                  <input id=\"v8-setup-username\" name=\"username\" type=\"text\" class=\"v8-login-input\" autocomplete=\"username\" placeholder=\"admin (英数字・._- 2〜64文字)\" minlength=\"2\" maxlength=\"64\" pattern=\"[A-Za-z0-9._-]+\" required />\
                  <label class=\"v8-login-label\" for=\"v8-setup-password\">パスワード</label>\
                  <input id=\"v8-setup-password\" name=\"password\" type=\"password\" class=\"v8-login-input\" autocomplete=\"new-password\" placeholder=\"8文字以上のパスワード\" minlength=\"8\" maxlength=\"128\" required />\
                  <label class=\"v8-login-label\" for=\"v8-setup-password-confirm\">パスワード（確認）</label>\
                  <input id=\"v8-setup-password-confirm\" name=\"passwordConfirm\" type=\"password\" class=\"v8-login-input\" autocomplete=\"new-password\" placeholder=\"もう一度パスワードを入力\" minlength=\"8\" maxlength=\"128\" required />\
                  <button id=\"btn-setup-submit\" type=\"submit\" class=\"v8-btn-primary v8-login-submit\">管理者アカウントを作成して開始</button>\
                </form>\
                <form id=\"v8-password-login-form\" class=\"v8-login-form\"{pw_hidden}>\
                  <label class=\"v8-login-label\" for=\"v8-login-username\">ユーザー名</label>\
                  <input id=\"v8-login-username\" name=\"username\" type=\"text\" class=\"v8-login-input\" autocomplete=\"username\" placeholder=\"ユーザー名を入力\" required />\
                  <label class=\"v8-login-label\" for=\"v8-login-password\">パスワード</label>\
                  <input id=\"v8-login-password\" name=\"password\" type=\"password\" class=\"v8-login-input\" autocomplete=\"current-password\" placeholder=\"パスワードを入力\" required />\
                  <button id=\"btn-password-login-submit\" type=\"submit\" class=\"v8-btn-primary v8-login-submit\">ログイン</button>\
                </form>\
                <form id=\"v8-login-form\" class=\"v8-login-form\" autocomplete=\"off\"{token_hidden}>\
                  <label class=\"v8-login-label\" for=\"v8-login-token\">アクセストークン</label>\
                  <input id=\"v8-login-token\" name=\"token\" type=\"password\" class=\"v8-login-input\" placeholder=\"認証トークンを入力\" required />\
                  <button id=\"btn-login-submit\" type=\"submit\" class=\"v8-btn-primary v8-login-submit\">ログイン</button>\
                </form>\
                <p id=\"v8-login-error\" class=\"v8-login-error\" role=\"alert\" aria-live=\"assertive\">{}</p>\
                <div class=\"v8-login-mode-switch\">\
                  <button id=\"btn-switch-auth-mode\" type=\"button\" class=\"v8-btn-link\">{switch_label}</button>\
                </div>\
              </div>\
            </section>",
            escape_html(&self.login_status_message),
            escape_html(err_text),
        )
    }

    #[must_use]
    pub fn render_space_list_items_html(&self) -> String {
        let mut buf = String::new();
        for space in &self.state.navigation.spaces {
            if space.archived {
                continue;
            }
            let selected = matches!(
                &self.state.navigation.section,
                PrimarySection::Space { space_id, .. } if space_id == &space.space_id
            );
            let monogram: String = space.name.chars().take(2).collect();
            let safe_name = escape_html(&space.name);
            buf.push_str(&format!(
                "<button type=\"button\" class=\"v8-rail-btn v8-space-btn\" data-space-id=\"{}\" title=\"{safe_name}\" aria-label=\"スペース: {safe_name}\" aria-current=\"{}\"><span>{}</span></button>",
                escape_html(&space.space_id),
                if selected { "page" } else { "false" },
                escape_html(&monogram),
            ));
        }
        buf
    }

    #[must_use]
    pub fn render_history_list_items_html(&self) -> String {
        let q = self.flyout_search_query.trim().to_ascii_lowercase();
        let active_chat_id = match &self.state.navigation.section {
            PrimarySection::PersonalChat { chat_id, .. } => Some(chat_id.as_str()),
            _ => None,
        };
        let mut chats: Vec<&client_core::PersonalChatSummary> = self
            .state
            .navigation
            .personal_chats
            .iter()
            .filter(|c| c.archived == self.flyout_show_archived)
            .filter(|c| q.is_empty() || c.title.to_ascii_lowercase().contains(&q))
            .collect();
        chats.sort_by_key(|a| std::cmp::Reverse(a.pinned));
        let ico_chat = icon("chat");
        let ico_pin = icon("pin");
        let mut buf = String::new();
        for chat in chats {
            let cid = escape_html(&chat.chat_id);
            let title = escape_html(&chat.title);
            let is_selected = active_chat_id == Some(chat.chat_id.as_str());
            let pin_label = if chat.pinned {
                "ピン解除"
            } else {
                "ピン留め"
            };
            let arch_label = if chat.archived {
                "元に戻す"
            } else {
                "アーカイブ"
            };
            let row_ico = if chat.pinned { &ico_pin } else { &ico_chat };
            let editing_this = self.renaming_chat_id.as_deref() == Some(chat.chat_id.as_str());
            let deleting_this =
                self.confirm_delete_chat_id.as_deref() == Some(chat.chat_id.as_str());
            let rename_ctrl = if editing_this {
                format!(
                    "<form class=\"v8-inline-form v8-history-rename-form\" data-chat-rename-form=\"{cid}\">\
                      <input type=\"text\" class=\"v8-chat-rename-input v8-inline-input\" id=\"v8-chat-rename-input-{cid}\" value=\"{title}\" aria-label=\"チャット名を変更\" />\
                      <button type=\"submit\" class=\"v8-smallbtn primary\">保存</button>\
                    </form>"
                )
            } else {
                format!(
                    "<button type=\"button\" class=\"v8-mini-btn\" data-chat-action=\"rename_open\" data-target-chat-id=\"{cid}\">名前変更</button>"
                )
            };
            let del_ctrl = if deleting_this {
                format!(
                    "<button type=\"button\" class=\"v8-mini-btn danger\" data-chat-action=\"delete_confirm\" data-target-chat-id=\"{cid}\">削除を実行</button>\
                     <button type=\"button\" class=\"v8-mini-btn\" data-chat-action=\"delete_cancel\" data-target-chat-id=\"{cid}\">キャンセル</button>"
                )
            } else {
                format!(
                    "<button type=\"button\" class=\"v8-mini-btn danger\" data-chat-action=\"delete_open\" data-target-chat-id=\"{cid}\">削除</button>"
                )
            };
            let open_cls = if editing_this || deleting_this {
                " v8-history-row-open"
            } else {
                ""
            };
            buf.push_str(&format!(
                "<li class=\"v8-history-row{open_cls}\" data-history-chat-id=\"{cid}\" data-pinned=\"{}\" data-archived=\"{}\">\
                  <button type=\"button\" class=\"v8-history-item\" data-chat-id=\"{cid}\" aria-current=\"{}\">{row_ico}<span>{title}</span></button>\
                  <div class=\"v8-history-actions\">\
                    <button type=\"button\" class=\"v8-mini-btn\" data-chat-action=\"toggle_pin\" data-target-chat-id=\"{cid}\">{pin_label}</button>\
                    {rename_ctrl}\
                    <button type=\"button\" class=\"v8-mini-btn\" data-chat-action=\"toggle_archive\" data-target-chat-id=\"{cid}\">{arch_label}</button>\
                    {del_ctrl}\
                  </div>\
                 </li>",
                chat.pinned,
                chat.archived,
                if is_selected { "page" } else { "false" },
            ));
        }
        if buf.is_empty() {
            buf.push_str("<li class=\"v8-empty-state\">まだ会話はありません。</li>");
        }
        buf
    }

    #[must_use]
    pub fn active_space_id_opt(&self) -> Option<&str> {
        match &self.state.navigation.section {
            PrimarySection::Space { space_id, .. } => Some(space_id.as_str()),
            _ => self
                .state
                .navigation
                .spaces
                .first()
                .map(|s| s.space_id.as_str()),
        }
    }

    #[must_use]
    pub fn active_space_name(&self) -> String {
        self.active_space_id_opt()
            .and_then(|sid| {
                self.state
                    .navigation
                    .spaces
                    .iter()
                    .find(|s| s.space_id == sid)
                    .map(|s| s.name.clone())
            })
            .unwrap_or_else(|| "スペース".to_owned())
    }

    #[must_use]
    pub fn render_channel_list_items_html(&self) -> String {
        let active_channel = match &self.state.navigation.section {
            PrimarySection::Space { channel_id, .. } => channel_id.as_deref(),
            _ => None,
        };
        let ico_hash = icon("hash");
        let mut buf = String::new();
        if let Some(space_id) = self.active_space_id_opt()
            && let Some(channels) = self.state.navigation.channels_by_space.get(space_id)
        {
            for ch in channels {
                if ch.archived {
                    continue;
                }
                let selected = active_channel == Some(ch.channel_id.as_str());
                buf.push_str(&format!(
                    "<li><button type=\"button\" class=\"v8-channel-btn\" data-space-id=\"{}\" data-channel-id=\"{}\" aria-current=\"{}\">{ico_hash}<span>{}</span></button></li>",
                    escape_html(&ch.space_id),
                    escape_html(&ch.channel_id),
                    if selected { "page" } else { "false" },
                    escape_html(&ch.name),
                ));
            }
        }
        if buf.is_empty() {
            buf.push_str("<li class=\"v8-empty-state\">チャンネルはありません。</li>");
        }
        buf
    }

    #[must_use]
    pub fn render_activity_list_items_html(&self) -> String {
        let filt = self.activity_filter.as_str();
        let mut buf = String::new();
        for it in &self.state.activity.feed {
            let st_upper = it.status.to_ascii_uppercase();
            let is_unknown = st_upper.contains("UNKNOWN")
                || st_upper.contains("RECONCILIATION")
                || st_upper.contains("STALE")
                || st_upper.contains("TIMED_OUT");
            let kind_str = match it.kind {
                client_core::ActivityItemKind::Approval => "approval",
                client_core::ActivityItemKind::Watch => "watch",
                client_core::ActivityItemKind::Completed => "completed",
                client_core::ActivityItemKind::Run => "run",
                client_core::ActivityItemKind::System => "system",
            };
            let include = match filt {
                "approval" => it.kind == client_core::ActivityItemKind::Approval,
                "running" => {
                    it.kind == client_core::ActivityItemKind::Run
                        || st_upper == "RUNNING"
                        || is_unknown
                }
                "watch" => it.kind == client_core::ActivityItemKind::Watch,
                "completed" => {
                    !is_unknown
                        && (it.kind == client_core::ActivityItemKind::Completed
                            || st_upper == "COMPLETED"
                            || st_upper == "SUCCEEDED"
                            || st_upper == "DONE")
                }
                _ => true,
            };
            if !include {
                continue;
            }
            let tone = if is_unknown {
                "warning"
            } else if st_upper == "COMPLETED" || st_upper == "SUCCEEDED" || st_upper == "ACTIVE" {
                "success"
            } else {
                "neutral"
            };
            let status_ja = match st_upper.as_str() {
                "RUNNING" => "実行中",
                "PENDING" | "WAITING_APPROVAL" | "APPROVAL" => "承認待ち",
                "ACTIVE" => "監視中",
                "PAUSED" => "一時停止",
                "COMPLETED" | "SUCCEEDED" | "DONE" => "完了",
                "FAILED" => "失敗",
                "CANCELLED" | "STOPPED" => "停止済み",
                _ if is_unknown => "状態を確認中",
                _ => it.status.as_str(),
            };
            let status_cls = if it.kind == client_core::ActivityItemKind::Approval || is_unknown {
                " wait"
            } else if st_upper == "COMPLETED" || st_upper == "SUCCEEDED" || st_upper == "DONE" {
                " done"
            } else {
                ""
            };
            let cancel_btn = it
                .task_id
                .as_ref()
                .filter(|_| st_upper == "RUNNING")
                .map(|tid| {
                    format!(
                        "<button type=\"button\" class=\"v8-smallbtn\" data-cancel-task=\"{}\">停止</button>",
                        escape_html(tid)
                    )
                })
                .unwrap_or_default();
            let watch_btn = if it.kind == client_core::ActivityItemKind::Watch {
                let paused = st_upper == "PAUSED";
                let act = if paused { "resume" } else { "pause" };
                let lbl = if paused { "再開" } else { "一時停止" };
                format!(
                    "<button type=\"button\" class=\"v8-smallbtn\" data-watch-action=\"{act}\" data-watch-id=\"{}\">{lbl}</button>",
                    escape_html(&it.id)
                )
            } else {
                String::new()
            };
            let actions_html = if cancel_btn.is_empty() && watch_btn.is_empty() {
                String::new()
            } else {
                format!("<div class=\"v8-runactions\">{cancel_btn}{watch_btn}</div>")
            };
            buf.push_str(&format!(
                "<li class=\"v8-activity-item v8-runrow\" data-activity-id=\"{}\" data-activity-kind=\"{kind_str}\" data-status-tone=\"{tone}\">\
                  <b>{}</b>\
                  <div class=\"v8-status{status_cls}\"><i></i>{}</div>\
                  {actions_html}\
                 </li>",
                escape_html(&it.id),
                escape_html(&it.title),
                escape_html(status_ja),
            ));
        }
        if filt == "watch" || filt == "all" {
            for w in &self.watches {
                if self.state.activity.feed.iter().any(|it| it.id == w.id) {
                    continue;
                }
                let paused = w.status.eq_ignore_ascii_case("paused");
                let act = if paused { "resume" } else { "pause" };
                let lbl = if paused { "再開" } else { "一時停止" };
                let st_ja = if paused {
                    "一時停止"
                } else {
                    "定期監視中"
                };
                buf.push_str(&format!(
                    "<li class=\"v8-activity-item v8-runrow\" data-activity-id=\"{}\" data-activity-kind=\"watch\" data-status-tone=\"neutral\">\
                      <b>{}</b>\
                      <div class=\"v8-status\"><i></i>{st_ja}</div>\
                      <div class=\"v8-runactions\"><button type=\"button\" class=\"v8-smallbtn\" data-watch-action=\"{act}\" data-watch-id=\"{}\">{lbl}</button></div>\
                     </li>",
                    escape_html(&w.id),
                    escape_html(&w.title),
                    escape_html(&w.id),
                ));
            }
        }
        if buf.is_empty() {
            buf.push_str("<li class=\"v8-empty-state\">実行中の作業はありません。</li>");
        }
        buf
    }

    #[must_use]
    pub fn render_studio_body_html(&self) -> String {
        let studio_sel = matches!(self.studio_subtab, StudioSubTab::Studio);
        let themes_sel = matches!(self.studio_subtab, StudioSubTab::Themes);
        let mkt_sel = matches!(self.studio_subtab, StudioSubTab::Marketplace);
        let mcp_sel = matches!(self.studio_subtab, StudioSubTab::Mcp);
        let ws_label = escape_html(&self.active_workspace_label);
        let theme_label = escape_html(self.theme_preset.label());
        let light_active = if matches!(self.theme_preset, WebThemePreset::Light) {
            " is-active"
        } else {
            ""
        };
        let dark_active = if matches!(self.theme_preset, WebThemePreset::Dark) {
            " is-active"
        } else {
            ""
        };
        let warm_active = if matches!(self.theme_preset, WebThemePreset::WarmLight) {
            " is-active"
        } else {
            ""
        };

        let studio_ti = if studio_sel { "0" } else { "-1" };
        let themes_ti = if themes_sel { "0" } else { "-1" };
        let mkt_ti = if mkt_sel { "0" } else { "-1" };
        let mcp_ti = if mcp_sel { "0" } else { "-1" };

        let tab_header_html = format!(
            "<div class=\"v8-studio-topbar\">\
               <div class=\"v8-studio-title-group\">\
                 <h2 class=\"v8-ws-title\">カスタマイズ</h2>\
                 <span class=\"v8-studio-ws-badge\">{ws_label}</span>\
               </div>\
               <div id=\"v8-studio-tablist\" class=\"v8-tab-bar\" role=\"tablist\" aria-label=\"カスタマイズ切替\">\
                 <button type=\"button\" role=\"tab\" tabindex=\"{studio_ti}\" class=\"v8-tab-btn\" data-studio-subtab=\"studio\" aria-selected=\"{studio_sel}\">UI 拡張</button>\
                 <button type=\"button\" role=\"tab\" tabindex=\"{themes_ti}\" class=\"v8-tab-btn\" data-studio-subtab=\"themes\" aria-selected=\"{themes_sel}\">テーマ</button>\
                 <button type=\"button\" role=\"tab\" tabindex=\"{mkt_ti}\" class=\"v8-tab-btn\" data-studio-subtab=\"marketplace\" aria-selected=\"{mkt_sel}\">マーケットプレイス</button>\
                 <button type=\"button\" role=\"tab\" tabindex=\"{mcp_ti}\" class=\"v8-tab-btn\" data-studio-subtab=\"mcp\" aria-selected=\"{mcp_sel}\">MCP</button>\
               </div>\
             </div>"
        );

        let safe_mode_urgent_html = if !studio_sel
            && (self.customization_v2.safe_mode.safe_mode_active
                || self.customization_v2.safe_mode.bisect_active
                || self.customization_v2.safe_mode.bisect_culprit.is_some())
        {
            customization_v2_ui::render_safe_mode_bisect_html(&self.customization_v2.safe_mode)
        } else {
            String::new()
        };

        let body_html = match self.studio_subtab {
            StudioSubTab::Studio => self.customization_v2.render_full_panel_html(),
            StudioSubTab::Themes => format!(
                "<div class=\"v8-settings-stack\">\
                   <section class=\"v8-settings-card\" aria-label=\"外観とテーマ\">\
                     <div class=\"v8-settings-card-head\">\
                       <div>\
                         <h3 class=\"v8-settings-card-title\">外観・テーマ</h3>\
                         <p class=\"v8-settings-card-desc\">現在のテーマ: <strong>{theme_label}</strong>（内蔵プリセットを即座に切り替えできます）</p>\
                       </div>\
                     </div>\
                     <div class=\"v8-theme-grid\" role=\"group\" aria-label=\"テーマ切替\">\
                       <button type=\"button\" class=\"v8-theme-card{light_active}\" data-set-theme=\"light\">\
                         <span class=\"v8-theme-swatch v8-theme-swatch-light\" aria-hidden=\"true\"></span>\
                         <span class=\"v8-theme-card-name\">ライト</span>\
                         <span class=\"v8-theme-card-sub\">明るいスカイブルー基調</span>\
                       </button>\
                       <button type=\"button\" class=\"v8-theme-card{dark_active}\" data-set-theme=\"dark\">\
                         <span class=\"v8-theme-swatch v8-theme-swatch-dark\" aria-hidden=\"true\"></span>\
                         <span class=\"v8-theme-card-name\">ダーク</span>\
                         <span class=\"v8-theme-card-sub\">目に優しいディープスレート</span>\
                       </button>\
                       <button type=\"button\" class=\"v8-theme-card{warm_active}\" data-set-theme=\"warm-light\">\
                         <span class=\"v8-theme-swatch v8-theme-swatch-warm\" aria-hidden=\"true\"></span>\
                         <span class=\"v8-theme-card-name\">ウォームライト</span>\
                         <span class=\"v8-theme-card-sub\">落ち着いたアイボリー</span>\
                       </button>\
                     </div>\
                     <p class=\"v2-card-desc v2-theme-tip\">AI でオリジナルテーマを生成したい場合は「UI 拡張」タブのカスタマイズスタジオ 2.0 から作成できます。</p>\
                   </section>\
                 </div>"
            ),
            StudioSubTab::Marketplace => {
                workspace::marketplace::render_skills_marketplace_html(&self.state.workspace)
            }
            StudioSubTab::Mcp => {
                workspace::marketplace::render_mcp_providers_tab_html(&self.state.workspace)
            }
        };

        format!("{tab_header_html}{safe_mode_urgent_html}{body_html}")
    }

    #[must_use]
    pub fn render_workspace_body_html(&self) -> String {
        let mut privacy_vm = self.privacy_state.project();
        if self.state.workspace.privacy_admin != privacy_vm.is_privacy_admin {
            let mut synced = self.privacy_state.clone();
            synced.set_privacy_admin(self.state.workspace.privacy_admin);
            privacy_vm = synced.project();
        }
        let mut html = workspace_hub::render_workspace_hub_html_with_privacy_and_locale(
            &self.active_workspace_label,
            self.state.session.scope.session_epoch,
            self.state.session.scope.revocation_epoch,
            self.theme_preset.label(),
            &self.state.workspace,
            &privacy_vm,
            self.workspace_hub_locale,
        );
        if self.state.workspace.active_tab == client_core::WorkspaceTab::Console {
            let shared_parity = workspace_hub::render_shared_workspace_hub_parity_html_with_domains(
                &self.state.workspace,
                &self.workspace_hub_domains,
                self.workspace_hub_section,
                self.workspace_hub_locale,
            );
            let open_attr = if self.workspace_hub_expanded {
                " open"
            } else {
                ""
            };
            html.push_str(&format!(
                "<details class=\"v8-hub-collapse\"{open_attr}><summary class=\"v8-hub-collapse-summary\" data-hub-collapse-toggle=\"1\">詳細ハブを開く（ゴール・監視・Telegram・開発サイクル）</summary>"
            ));
            html.push_str(&shared_parity);
            html.push_str("</details>");
        }
        html
    }

    /// Selects the active shared Workspace Hub section by enum.
    pub fn set_workspace_hub_section(&mut self, section: client_view_model::WorkspaceHubSection) {
        self.workspace_hub_section = section;
    }

    /// Selects the active shared Workspace Hub section by `data-workspace-hub-section` slug.
    pub fn select_workspace_hub_section_str(&mut self, raw: &str) -> bool {
        if let Some(sec) = client_view_model::WorkspaceHubSection::parse(raw) {
            self.workspace_hub_section = sec;
            true
        } else {
            false
        }
    }

    /// Sets the active Workspace Hub locale (`ja` or `en`).
    pub fn set_workspace_hub_locale(&mut self, locale: client_view_model::WorkspaceLocale) {
        self.workspace_hub_locale = locale;
    }

    /// Sets the active Workspace Hub locale by `data-workspace-hub-locale` value (`ja` | `en`).
    pub fn set_workspace_hub_locale_str(&mut self, raw: &str) -> bool {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ja" => {
                self.workspace_hub_locale = client_view_model::WorkspaceLocale::Ja;
                true
            }
            "en" => {
                self.workspace_hub_locale = client_view_model::WorkspaceLocale::En;
                true
            }
            _ => false,
        }
    }

    /// Projects the shared [`client_view_model::WorkspaceHubViewModel`] using stored section,
    /// locale, and live API-backed domain data.
    #[must_use]
    pub fn project_workspace_hub(&self) -> client_view_model::WorkspaceHubViewModel {
        workspace_hub::project_web_workspace_hub_with_domains(
            &self.state.workspace,
            &self.workspace_hub_domains,
            self.workspace_hub_section,
            self.workspace_hub_locale,
        )
    }

    /// Switches to the Settings tab and selects the specified Settings section.
    pub fn select_settings_section(&mut self, section: client_core::SettingsSectionId) {
        self.state.workspace.open_settings_section(section);
        self.privacy_state
            .set_privacy_admin(self.state.workspace.privacy_admin);
    }

    /// Navigates directly to Settings -> Privacy & Data Lifecycle (`R16-08`).
    pub fn open_privacy_settings(&mut self) {
        self.select_settings_section(client_core::SettingsSectionId::Privacy);
    }

    /// Applies legacy React URL query parameters (`?ui=classic|v8|v8-sandbox`, `?tab=...`,
    /// `?sub=...`, `?space=...`, `?channel=...`, `?chat=...`, `?task=...`, `?safe_mode=1`)
    /// directly onto the Rust-only controller state.
    pub fn apply_legacy_url_query(&mut self, query: &str) -> Vec<Effect> {
        let route = client_core::parse_legacy_url_query(query);
        if route.safe_mode {
            self.state.workspace.safe_start.begin_startup(true);
            self.theme_preset = WebThemePreset::Dark;
            self.state.active_theme = builtin_dark();
        }
        if let Some(tab) = route.workspace_tab {
            self.state.workspace.active_tab = tab;
        }
        if let Some(settings_section) = route.settings_section {
            self.select_settings_section(settings_section);
        }
        if let Some(sub) = route.console_sub_tab {
            self.state.workspace.active_console_sub_tab = sub;
        }
        if let Some(tid) = route.task_id {
            self.state.workspace.selected_task_id = Some(tid);
        }
        let mut effects = Vec::new();
        if let (Some(sp), Some(ch)) = (route.space_id.clone(), route.channel_id.clone()) {
            effects.extend(self.dispatch(Action::SelectChannel {
                space_id: sp,
                channel_id: ch,
            }));
        } else if let Some(sp) = route.space_id {
            effects.extend(self.dispatch(Action::SelectSpace { space_id: sp }));
        } else if let Some(chat_id) = route.chat_id {
            let ch_id = format!("ch-{chat_id}");
            effects.extend(self.dispatch(Action::SelectPersonalChat {
                chat_id,
                channel_id: ch_id,
            }));
        } else if let Some(section) = route.section {
            effects.extend(self.dispatch(Action::OpenSection { section }));
        }
        effects
    }

    #[must_use]
    pub fn render_attachment_drafts_html(&self) -> String {
        let mut buf = String::new();
        for att in &self.state.chat.attachments {
            let (kind_slug, kind_label) = attachment_kind_badge_ja(&att.media_type, &att.file_name);
            let size_label = format_byte_size(att.byte_length);
            let thumb_html = att
                .preview_object_url
                .as_deref()
                .filter(|u| u.starts_with("blob:"))
                .map(|u| {
                    format!(
                        "<img class=\"v8-attachment-thumb\" src=\"{}\" alt=\"{}\" />",
                        escape_html(u),
                        escape_html(&att.file_name),
                    )
                })
                .unwrap_or_default();
            let (state_attr, state_html) = match &att.status {
                client_core::AttachmentUploadStatus::Pending
                | client_core::AttachmentUploadStatus::Uploading => (
                    "uploading",
                    "<span class=\"v8-attachment-state\" data-state=\"uploading\">送信中…</span>"
                        .to_owned(),
                ),
                client_core::AttachmentUploadStatus::Completed => ("completed", String::new()),
                client_core::AttachmentUploadStatus::Failed { reason } => (
                    "failed",
                    format!(
                        "<span class=\"v8-attachment-state\" data-state=\"failed\" title=\"{}\">失敗</span>",
                        escape_html(reason),
                    ),
                ),
            };
            let escaped_id = escape_html(&att.local_id);
            let escaped_name = escape_html(&att.file_name);
            buf.push_str(&format!(
                "<span class=\"v8-attachment-chip\" data-local-id=\"{escaped_id}\" data-upload-state=\"{state_attr}\">                   {thumb_html}                   <span class=\"v8-attachment-kind\" data-kind=\"{kind_slug}\">{kind_label}</span>                   <span class=\"v8-attachment-meta\">                     <span class=\"v8-attachment-name\" title=\"{escaped_name}\">{escaped_name}</span>                     <span class=\"v8-attachment-size\">{size_label}</span>                   </span>                   {state_html}                   <button type=\"button\" class=\"v8-attachment-remove\" data-remove-attachment=\"{escaped_id}\" aria-label=\"{escaped_name} を削除\" title=\"添付を削除\">×</button>                 </span>"
            ));
        }
        buf
    }

    #[must_use]
    pub fn render_model_options_html(&self) -> String {
        let selected = self.state.chat.selected_model.as_deref();
        let mut buf = String::new();
        let mut seen = std::collections::BTreeSet::new();

        if self.available_models.is_empty() && self.state.workspace.ai_connections.models.is_empty()
        {
            buf.push_str("<option value=\"\">自動（デフォルト）</option>");
        } else {
            buf.push_str("<optgroup label=\"チャットモデル\">");
            for model in &self.available_models {
                seen.insert(model.as_str());
                let sel_attr = if selected == Some(model.as_str()) {
                    " selected"
                } else {
                    ""
                };
                buf.push_str(&format!(
                    "<option value=\"{}\"{sel_attr}>{}</option>",
                    escape_html(model),
                    escape_html(model),
                ));
            }
            for conn_model in &self.state.workspace.ai_connections.models {
                if !seen.insert(conn_model.model_id.as_str()) {
                    continue;
                }
                let sel_attr = if selected == Some(conn_model.model_id.as_str()) {
                    " selected"
                } else {
                    ""
                };
                let label = if conn_model.display_name.is_empty() {
                    conn_model.model_id.as_str()
                } else {
                    conn_model.display_name.as_str()
                };
                buf.push_str(&format!(
                    "<option value=\"{}\" data-model-provider=\"{}\"{sel_attr}>{}</option>",
                    escape_html(&conn_model.model_id),
                    escape_html(&conn_model.provider_id),
                    escape_html(label),
                ));
            }
            buf.push_str("</optgroup>");
        }

        // Dedicated CLI agent option clearly separated from normal chat models
        let codex_sel = if selected == Some("cli:codex") {
            " selected"
        } else {
            ""
        };
        buf.push_str(&format!(
            "<optgroup label=\"CLI エージェント\"><option value=\"cli:codex\" data-model-kind=\"cli-codex\"{codex_sel}>Codexに依頼</option></optgroup>"
        ));
        buf
    }

    /// Renders only the visible virtual slice of messages with strict-CSP-compliant spacers
    /// (zero inline `style="..."` attributes).
    pub fn render_feed_slice_html(
        &mut self,
        scroll_y: f32,
        viewport_height: f32,
        content_width: f32,
        overscan: usize,
    ) -> String {
        let window = self.compute_feed_window(scroll_y, viewport_height, content_width, overscan);
        let mut buf = String::with_capacity(4096);
        buf.push_str(&format!(
            "<div class=\"v8-spacer-top\" data-spacer-height=\"{}\" data-start=\"{}\" data-end=\"{}\" data-total=\"{}\"></div>",
            window.top_spacer.round() as u64,
            window.start_index,
            window.end_index,
            self.state.chat.messages.len(),
        ));

        let session_epoch = self.state.session.scope.session_epoch;
        let active_chat_id = self
            .state
            .chat
            .channel_id
            .clone()
            .or_else(|| match &self.state.navigation.section {
                PrimarySection::PersonalChat { chat_id, .. } => Some(chat_id.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "default-chat".to_owned());

        let ico_spark = icon("spark");
        let ico_fork = icon("fork");
        let ico_plus = icon("plus");

        if self.state.chat.messages.is_empty() {
            if matches!(self.state.navigation.section, PrimarySection::Home) {
                buf.push_str(&format!(
                    "<section class=\"v8-welcome\">\
                      <div class=\"v8-welcome-logo\">{ico_spark}</div>\
                      <h1>今日は何をしましょう？</h1>\
                      <p>質問も、調査も、長く続くプロジェクトも。</p>\
                    </section>"
                ));
            } else {
                let eyebrow = match &self.state.navigation.section {
                    PrimarySection::PersonalChat { .. } => "個人チャット",
                    PrimarySection::Space { .. } => "スペース / チャンネル",
                    _ => "チャット",
                };
                buf.push_str(&format!(
                    "<section class=\"v8-intro\">\
                      <div class=\"v8-eyebrow\">{eyebrow}</div>\
                      <h1>{}</h1>\
                      <p>ここから話し始めましょう。</p>\
                    </section>",
                    escape_html(&self.current_header_title()),
                ));
            }
        }

        for msg in &self.state.chat.messages[window.start_index..window.end_index] {
            let (role_lower, display_author, is_ai) = match msg.role {
                MessageRole::User => ("user", "あなた", false),
                MessageRole::Assistant => ("assistant", "aiagent", true),
                MessageRole::System => ("system", "システム", true),
            };
            let safe_mid = escape_html(&msg.id);
            let avatar_cls = if is_ai { "v8-avatar ai" } else { "v8-avatar" };
            let avatar_inner = if is_ai { ico_spark.as_str() } else { "あ" };
            let bot_badge = if is_ai {
                "<span class=\"v8-bot-badge\">AGENT</span>"
            } else {
                ""
            };
            buf.push_str(&format!(
                "<article class=\"v8-msg\" role=\"article\" data-msg-id=\"{safe_mid}\" data-message-id=\"{safe_mid}\" data-role=\"{role_lower}\">\
                  <div class=\"{avatar_cls}\" aria-hidden=\"true\">{avatar_inner}</div>\
                  <div class=\"v8-msg-body\">\
                    <div class=\"v8-msg-meta\"><span class=\"v8-author\">{display_author}</span>{bot_badge}<time>{}</time></div>",
                escape_html(&msg.created_at)
            ));
            buf.push_str("<div class=\"v8-md\">");
            buf.push_str(&render_markdown_to_safe_html(&msg.content));
            buf.push_str("</div>");
            if !msg.artifact_ids.is_empty() {
                buf.push_str(&format!(
                    "<div class=\"v8-msg-attachments\" data-artifact-count=\"{}\">添付ファイル: {}件</div>",
                    msg.artifact_ids.len(),
                    msg.artifact_ids.len(),
                ));
            }
            let msg_actions_ext = self.customization_v2.render_message_slot_html(
                client_transport::client_ui_model::SlotId::ChatMessageActions,
                session_epoch,
                &active_chat_id,
                &msg.id,
                role_lower,
            );
            buf.push_str(&format!(
                "<div class=\"v8-msg-actions\">\
                  <button type=\"button\" class=\"v8-tool-btn\" data-branch-msg-id=\"{safe_mid}\">{ico_fork}<span>分岐</span></button>\
                  <button type=\"button\" class=\"v8-tool-btn\" data-propose-space-msg-id=\"{safe_mid}\">{ico_plus}<span>スペース化</span></button>\
                  {msg_actions_ext}\
                 </div>",
            ));
            let msg_footer_ext = self.customization_v2.render_message_slot_html(
                client_transport::client_ui_model::SlotId::ChatMessageFooter,
                session_epoch,
                &active_chat_id,
                &msg.id,
                role_lower,
            );
            if !msg_footer_ext.is_empty() {
                buf.push_str(&msg_footer_ext);
            }
            buf.push_str("</div></article>");
        }
        if !self.pending_space_proposals.is_empty() {
            buf.push_str("<div id=\"v8-space-proposals\" class=\"v8-space-proposals\">");
            for (pid, name) in &self.pending_space_proposals {
                buf.push_str(&format!(
                    "<div class=\"v8-proposal-card\" data-proposal-id=\"{}\">\
                      <b>この話題をスペースにまとめませんか？</b>\
                      <p>{} · 会話を整理して専用チャンネルで進められます。</p>\
                      <button type=\"button\" class=\"v8-smallbtn primary\" data-accept-proposal=\"{}\">スペースを作成</button>\
                     </div>",
                    escape_html(pid),
                    escape_html(name),
                    escape_html(pid),
                ));
            }
            buf.push_str("</div>");
        }

        buf.push_str(&format!(
            "<div class=\"v8-spacer-bottom\" data-spacer-height=\"{}\"></div>",
            window.bottom_spacer.round() as u64,
        ));
        buf
    }

    #[must_use]
    pub fn render_right_panel_tabs_html(&self) -> String {
        let active_tab = match &self.state.navigation.right_panel {
            RightPanel::Thread { .. } => "thread",
            RightPanel::Notes { .. } => "notes",
            RightPanel::Artifacts { .. } => "artifacts",
            RightPanel::RunsApprovals => "runs",
            RightPanel::BrowserObserve { .. } => "observe",
            RightPanel::Closed => "none",
        };
        let tabs = [
            ("thread", "スレッド"),
            ("notes", "メモ"),
            ("artifacts", "成果物"),
            ("runs", "実行・承認"),
            ("observe", "閲覧"),
        ];
        let mut tabs_html = String::new();
        for (id, label) in tabs {
            let selected = active_tab == id;
            tabs_html.push_str(&format!(
                "<button type=\"button\" role=\"tab\" aria-selected=\"{selected}\" data-panel-tab=\"{id}\">{label}</button>"
            ));
        }
        tabs_html
    }

    #[must_use]
    pub fn render_right_panel_body_html(&self) -> String {
        let ico_file = icon("file");
        let ico_fork = icon("fork");
        let ico_chevron = icon("chevron");
        let ico_pin = icon("pin");
        match &self.state.navigation.right_panel {
            RightPanel::Artifacts { .. } => {
                let selected_id = self.selected_artifact_id.as_deref();
                let items: String = self
                    .state
                    .activity
                    .artifacts
                    .values()
                    .map(|a| {
                        let is_selected = selected_id == Some(a.artifact_id.as_str());
                        let (dl_status, dl_note) = match &a.download_state {
                            client_core::ArtifactDownloadState::Idle => ("idle", String::new()),
                            client_core::ArtifactDownloadState::Downloading { .. } => ("downloading", "ダウンロード中…".to_owned()),
                            client_core::ArtifactDownloadState::Completed => ("completed", "保存できます".to_owned()),
                            client_core::ArtifactDownloadState::Failed { reason } => ("rejected", reason.clone()),
                        };
                        let status_html = if dl_note.is_empty() {
                            String::new()
                        } else {
                            format!("<span class=\"v8-artifact-status\">{}</span>", escape_html(&dl_note))
                        };
                        format!(
                            "<li class=\"v8-artifact-item\" data-artifact-id=\"{}\" data-selected=\"{is_selected}\" data-download-status=\"{dl_status}\">\
                              <button type=\"button\" class=\"v8-artifact-card\" data-select-artifact=\"{}\">{ico_file}<div><b>{}</b><small>{} · {} B</small>{status_html}</div></button>\
                              <button type=\"button\" class=\"v8-smallbtn\" data-download-artifact=\"{}\" data-artifact-name=\"{}\" data-artifact-mime=\"{}\">保存</button>\
                             </li>",
                            escape_html(&a.artifact_id),
                            escape_html(&a.artifact_id),
                            escape_html(&a.file_name),
                            escape_html(&a.mime_type),
                            a.byte_length,
                            escape_html(&a.artifact_id),
                            escape_html(&a.file_name),
                            escape_html(&a.mime_type),
                        )
                    })
                    .collect();
                let detail_html = selected_id
                    .and_then(|sid| self.state.activity.artifacts.get(sid))
                    .map(|a| {
                        format!(
                            "<div id=\"v8-artifact-detail\" class=\"v8-note\" data-artifact-id=\"{}\"><b>{}</b><small>{} · {} B</small></div>",
                            escape_html(&a.artifact_id),
                            escape_html(&a.file_name),
                            escape_html(&a.mime_type),
                            a.byte_length,
                        )
                    })
                    .unwrap_or_default();
                if items.is_empty() {
                    "<section aria-label=\"成果物\"><div class=\"v8-sidelabel\">この会話の成果物</div><p class=\"v8-empty-state\">成果物はまだありません。</p></section>".to_owned()
                } else {
                    format!(
                        "<section aria-label=\"成果物\"><div class=\"v8-sidelabel\">この会話の成果物</div>{detail_html}<ul class=\"v8-plain-list\" role=\"list\">{items}</ul></section>"
                    )
                }
            }
            RightPanel::BrowserObserve {
                session_id,
                task_id,
            } => {
                let obs = &self.state.browser_observe;
                let (status_label, status_ja) = if obs.production_hard_off {
                    ("HARD_OFF", "本番保護により無効")
                } else {
                    match obs.freshness {
                        ObserveFreshness::Live => ("LIVE", "ライブ配信中"),
                        ObserveFreshness::Stale => ("STALE", "更新待機中"),
                        ObserveFreshness::PrivacyBlocked => {
                            ("PRIVACY_BLOCKED", "プライバシー保護中")
                        }
                        ObserveFreshness::Revoked => ("REVOKED", "失効済み"),
                        ObserveFreshness::Paused => ("PAUSED", "一時停止中"),
                        ObserveFreshness::Disconnected => ("DISCONNECTED", "未接続"),
                    }
                };
                format!(
                    "<section id=\"v8-observe-panel\" aria-label=\"ブラウザライブ閲覧\" data-status=\"{status_label}\" data-has-frame=\"{}\">\
                     <div class=\"v8-sidelabel\">ブラウザライブ閲覧（閲覧専用）</div>\
                     <div class=\"v8-runrow\">\
                       <b>{status_ja}（{status_label}）</b>\
                       <small>セッション: {} · タスク: {}</small>\
                     </div>\
                     </section>",
                    obs.has_frame(),
                    escape_html(session_id),
                    escape_html(task_id),
                )
            }
            RightPanel::RunsApprovals => {
                let mut approvals_html = String::new();
                for ap in self.state.activity.approvals.values() {
                    let locked = matches!(
                        ap.status,
                        ApprovalStatus::Submitting
                            | ApprovalStatus::UnknownRequiresReconcile
                            | ApprovalStatus::Approved
                            | ApprovalStatus::Rejected
                            | ApprovalStatus::Expired
                    );
                    let disc_entry = self.approval_disclosures.get(&ap.approval_id);
                    let action_avail = disc_entry.map(|(avail, _)| *avail).unwrap_or(true);
                    let disclosure_html = disc_entry
                        .filter(|(_, txt)| !txt.is_empty() || !action_avail)
                        .map(|(_, txt)| {
                            format!(
                                "<div class=\"v8-ntlint-disclosure\" data-testid=\"trusted-approval-ntlint\" data-action-available=\"{action_avail}\">{}</div>",
                                escape_html(txt)
                            )
                        })
                        .unwrap_or_default();
                    let approve_disabled = if locked || !action_avail {
                        " disabled"
                    } else {
                        ""
                    };
                    let reject_disabled = if locked { " disabled" } else { "" };
                    approvals_html.push_str(&format!(
                        "<li class=\"v8-approval-item\" data-approval-id=\"{}\" data-approval-status=\"{:?}\" data-action-available=\"{action_avail}\">\
                          <p>{}</p>{disclosure_html}\
                          <button type=\"button\" class=\"v8-btn-primary\" data-approval-decision=\"approve\" data-approval-id=\"{}\"{approve_disabled}>承認</button>\
                          <button type=\"button\" class=\"v8-btn\" data-approval-decision=\"reject\" data-approval-id=\"{}\"{reject_disabled}>却下</button>\
                         </li>",
                        escape_html(&ap.approval_id),
                        ap.status,
                        escape_html(&ap.summary),
                        escape_html(&ap.approval_id),
                        escape_html(&ap.approval_id),
                    ));
                }
                let mut watches_html = String::new();
                for w in &self.watches {
                    let busy = self.watch_busy_ids.contains(&w.id);
                    let busy_attr = if busy { " disabled" } else { "" };
                    let is_paused = w.status.eq_ignore_ascii_case("paused");
                    let toggle_btn = if is_paused {
                        format!(
                            "<button type=\"button\" class=\"v8-smallbtn primary\" data-watch-action=\"resume\" data-watch-id=\"{}\"{busy_attr}>再開</button>",
                            escape_html(&w.id)
                        )
                    } else {
                        format!(
                            "<button type=\"button\" class=\"v8-smallbtn\" data-watch-action=\"pause\" data-watch-id=\"{}\"{busy_attr}>一時停止</button>",
                            escape_html(&w.id)
                        )
                    };
                    let st_ja = if is_paused {
                        "一時停止"
                    } else {
                        "監視中"
                    };
                    watches_html.push_str(&format!(
                        "<li class=\"v8-watch-item v8-runrow\" data-watch-id=\"{}\" data-watch-status=\"{}\">\
                          <div class=\"v8-watch-meta\"><b>{}</b><div class=\"v8-status\"><i></i>{st_ja}</div></div>\
                          <div class=\"v8-runactions\">{toggle_btn}\
                            <button type=\"button\" class=\"v8-smallbtn danger\" data-delete-watch=\"{}\"{busy_attr}>削除</button>\
                          </div>\
                         </li>",
                        escape_html(&w.id),
                        escape_html(&w.status),
                        escape_html(&w.title),
                        escape_html(&w.id),
                    ));
                }
                let watch_err_html = self
                    .watch_error
                    .as_deref()
                    .map(|e| {
                        format!(
                            "<p class=\"v8-error-banner\" role=\"alert\" data-watch-error=\"1\">{}</p>",
                            escape_html(e)
                        )
                    })
                    .unwrap_or_default();
                let approvals_empty = if approvals_html.is_empty() {
                    "<li class=\"v8-empty-state\">承認待ちの操作はありません。</li>"
                } else {
                    ""
                };
                format!(
                    "<section aria-label=\"実行と承認\">\
                     <div class=\"v8-sidelabel\">実行・承認状況<button id=\"btn-reconcile-approvals\" type=\"button\" class=\"v8-mini-btn\" data-reconcile-approvals=\"1\">再同期</button></div>\
                     <p class=\"v8-hint\">実行中: {} · 承認待ち: {} · 定期監視: {}</p>\
                     <ul class=\"v8-approval-list\" role=\"list\">{approvals_html}{approvals_empty}</ul>\
                     </section>\
                     <section aria-label=\"定期監視\" class=\"v8-watches-section\" data-watches-section=\"1\">\
                     <div class=\"v8-sidelabel\">定期監視（連携: {}件）</div>\
                     {watch_err_html}\
                     <form id=\"v8-create-watch-form\" class=\"v8-inline-form\">\
                       <input id=\"v8-watch-title\" type=\"text\" placeholder=\"監視のタイトル\" aria-label=\"監視のタイトル\" />\
                       <input id=\"v8-watch-prompt\" type=\"text\" placeholder=\"監視する内容・条件\" aria-label=\"監視する内容\" />\
                       <button id=\"btn-create-watch\" type=\"submit\" class=\"v8-smallbtn primary\">監視を追加</button>\
                     </form>\
                     <ul class=\"v8-watch-list\" role=\"list\">{watches_html}</ul>\
                     </section>",
                    self.state.activity.badge_counts.running_runs,
                    self.state.activity.badge_counts.pending_approvals,
                    self.state.activity.badge_counts.active_watches,
                    self.state.activity.feed.len(),
                )
            }
            RightPanel::Notes {
                scope_kind,
                scope_id,
            } => {
                let effective_kind = if self.note_scope_kind.is_empty() {
                    scope_kind.as_str()
                } else {
                    self.note_scope_kind.as_str()
                };
                let effective_id = if self.note_scope_id.is_empty() {
                    scope_id.as_str()
                } else {
                    self.note_scope_id.as_str()
                };
                let err_html = self
                    .note_error
                    .as_deref()
                    .map(|e| {
                        format!(
                            "<p class=\"v8-error-banner\" role=\"alert\" data-note-error=\"1\">{}</p>",
                            escape_html(e)
                        )
                    })
                    .unwrap_or_default();
                let conflict_html = self
                    .note_conflict_message
                    .as_deref()
                    .map(|e| {
                        format!(
                            "<div class=\"v8-conflict-banner\" role=\"alert\" data-note-conflict=\"1\"><p>{}</p><button type=\"button\" class=\"v8-smallbtn\" data-reload-notes=\"1\">メモを再読み込み</button></div>",
                            escape_html(e)
                        )
                    })
                    .unwrap_or_default();
                let mut list_html = String::new();
                for note in &self.state.navigation.notes {
                    let rev = self.note_revisions.get(&note.note_id).copied().unwrap_or(1);
                    let selected = self.selected_note_id.as_deref() == Some(note.note_id.as_str());
                    let active_cls = if selected { " active" } else { "" };
                    let delete_ctrl = if self.confirm_delete_note_id.as_deref()
                        == Some(note.note_id.as_str())
                    {
                        format!(
                            "<button type=\"button\" class=\"v8-mini-btn danger\" data-confirm-delete-note=\"{}\">削除を実行</button>\
                             <button type=\"button\" class=\"v8-mini-btn\" data-cancel-delete-note=\"1\">キャンセル</button>",
                            escape_html(&note.note_id)
                        )
                    } else {
                        format!(
                            "<button type=\"button\" class=\"v8-mini-btn danger\" data-request-delete-note=\"{}\">削除</button>",
                            escape_html(&note.note_id)
                        )
                    };
                    let share_scope = self
                        .note_share_scopes
                        .get(&note.note_id)
                        .map(String::as_str)
                        .unwrap_or("private");
                    let share_ja = match share_scope {
                        "space" => "スペース共有",
                        "channel" => "チャンネル共有",
                        _ => "非公開",
                    };
                    list_html.push_str(&format!(
                        "<li class=\"v8-note-item v8-note{active_cls}\" data-note-id=\"{}\" data-note-rev=\"{rev}\" data-share-scope=\"{}\">\
                          <div class=\"v8-note-head\">\
                            <button type=\"button\" class=\"v8-note-title-btn\" data-select-note=\"{}\">{ico_pin}<span>{}</span></button>\
                            <div class=\"v8-note-actions\">{delete_ctrl}</div>\
                          </div>\
                          <p>{}</p>\
                          <small>rev {rev} · <span data-note-share-badge=\"{}\">{share_ja}</span></small>\
                         </li>",
                        escape_html(&note.note_id),
                        escape_html(share_scope),
                        escape_html(&note.note_id),
                        escape_html(&note.title),
                        escape_html(&note.content),
                        escape_html(&note.note_id),
                    ));
                }
                if list_html.is_empty() {
                    list_html.push_str("<li class=\"v8-empty-state\">まだメモはありません。</li>");
                }
                let editor_html = self
                    .selected_note_id
                    .as_deref()
                    .and_then(|nid| {
                        self.state
                            .navigation
                            .notes
                            .iter()
                            .find(|n| n.note_id == nid)
                    })
                    .map(|note| {
                        let rev = self.note_revisions.get(&note.note_id).copied().unwrap_or(1);
                        format!(
                            "<form id=\"v8-update-note-form\" class=\"v8-inline-form\" data-edit-note-id=\"{}\" data-expected-revision=\"{rev}\">\
                              <input id=\"v8-edit-note-title\" type=\"text\" value=\"{}\" aria-label=\"メモのタイトルを編集\" />\
                              <textarea id=\"v8-edit-note-body\" rows=\"3\" aria-label=\"メモの本文を編集\">{}</textarea>\
                              <button id=\"btn-save-note\" type=\"submit\" class=\"v8-smallbtn primary\">メモを保存</button>\
                             </form>",
                            escape_html(&note.note_id),
                            escape_html(&note.title),
                            escape_html(&note.content),
                        )
                    })
                    .unwrap_or_default();
                format!(
                    "<section aria-label=\"共有メモ\" data-note-scope-kind=\"{}\" data-note-scope-id=\"{}\">\
                     <div class=\"v8-sidelabel\">共有メモ</div>\
                     <div class=\"v8-scope-bar\" role=\"group\" aria-label=\"メモの範囲\">\
                       <button type=\"button\" class=\"v8-smallbtn\" data-note-scope=\"space\">スペース</button>\
                       <button type=\"button\" class=\"v8-smallbtn\" data-note-scope=\"channel\">チャンネル</button>\
                       <button type=\"button\" class=\"v8-smallbtn\" data-note-scope=\"thread\">スレッド</button>\
                       <button type=\"button\" class=\"v8-smallbtn\" data-reload-notes=\"1\">更新</button>\
                     </div>\
                     {err_html}{conflict_html}\
                     <form id=\"v8-create-note-form\" class=\"v8-inline-form\">\
                       <input id=\"v8-note-title\" type=\"text\" placeholder=\"メモのタイトル\" aria-label=\"メモのタイトル\" />\
                       <select id=\"v8-note-share-scope\" aria-label=\"共有範囲\">\
                         <option value=\"private\">非公開</option>\
                         <option value=\"space\">スペース共有</option>\
                         <option value=\"channel\">チャンネル共有</option>\
                       </select>\
                       <textarea id=\"v8-note-body\" rows=\"2\" placeholder=\"メモの内容\" aria-label=\"メモの内容\"></textarea>\
                       <button id=\"btn-create-note\" type=\"submit\" class=\"v8-smallbtn primary\">＋ メモを追加</button>\
                     </form>\
                     <ul class=\"v8-note-list\" role=\"list\">{list_html}</ul>\
                     {editor_html}\
                     </section>",
                    escape_html(effective_kind),
                    escape_html(effective_id),
                )
            }
            RightPanel::Thread { thread_id } => {
                let active_tid = self
                    .active_thread_id
                    .as_deref()
                    .or_else(|| (thread_id != "current").then_some(thread_id.as_str()));
                let err_html = self
                    .thread_error
                    .as_deref()
                    .map(|e| {
                        format!(
                            "<p class=\"v8-error-banner\" role=\"alert\" data-thread-error=\"1\">{}</p>",
                            escape_html(e)
                        )
                    })
                    .unwrap_or_default();
                let mut threads_html = String::new();
                let empty_threads = Vec::new();
                let ch_threads = self
                    .state
                    .chat
                    .channel_id
                    .as_deref()
                    .and_then(|cid| self.state.navigation.threads_by_channel.get(cid))
                    .unwrap_or(&empty_threads);
                for th in ch_threads {
                    let is_active = active_tid == Some(th.thread_id.as_str());
                    let active_cls = if is_active { " active" } else { "" };
                    let unread = self
                        .thread_unread_counts
                        .get(&th.thread_id)
                        .copied()
                        .unwrap_or(0);
                    let status = if th.archived { "archived" } else { "open" };
                    let unread_str = if unread > 0 {
                        format!(" · 未読 {unread}件")
                    } else {
                        String::new()
                    };
                    threads_html.push_str(&format!(
                        "<li class=\"v8-thread-item{active_cls}\" data-thread-id=\"{}\" data-thread-status=\"{status}\">\
                          <button type=\"button\" class=\"v8-branchrow\" data-select-thread=\"{}\">{ico_fork}<div><b>{}</b><small>{}件の返信{unread_str}</small></div><span class=\"v8-arr\">{ico_chevron}</span></button>\
                         </li>",
                        escape_html(&th.thread_id),
                        escape_html(&th.thread_id),
                        escape_html(&th.title),
                        th.reply_count,
                    ));
                }
                if threads_html.is_empty() {
                    threads_html
                        .push_str("<li class=\"v8-empty-state\">まだスレッドはありません。</li>");
                }
                let mut msgs_html = String::new();
                for msg in &self.thread_messages {
                    let who = match msg.role {
                        MessageRole::User => "あなた",
                        MessageRole::Assistant => "aiagent",
                        MessageRole::System => "システム",
                    };
                    msgs_html.push_str(&format!(
                        "<li class=\"v8-thread-msg\" data-message-id=\"{}\"><strong>{who}</strong><p>{}</p></li>",
                        escape_html(&msg.id),
                        escape_html(&msg.content),
                    ));
                }
                let active_section = if let Some(tid) = active_tid {
                    format!(
                        "<div class=\"v8-thread-active\" data-active-thread-id=\"{}\">\
                           <div class=\"v8-runactions\">\
                             <button type=\"button\" class=\"v8-smallbtn\" data-return-parent-channel=\"1\">チャンネルに戻る</button>\
                             <button type=\"button\" class=\"v8-smallbtn\" data-reload-thread-history=\"{}\">履歴を更新</button>\
                           </div>\
                           <ul class=\"v8-thread-messages\" role=\"list\">{msgs_html}</ul>\
                           <form id=\"v8-thread-reply-form\" class=\"v8-inline-form\" data-reply-thread-id=\"{}\">\
                             <input id=\"v8-thread-reply-input\" type=\"text\" placeholder=\"スレッドに返信…\" aria-label=\"スレッドに返信\" />\
                             <button id=\"btn-send-thread-reply\" type=\"submit\" class=\"v8-smallbtn primary\">返信</button>\
                           </form>\
                         </div>",
                        escape_html(tid),
                        escape_html(tid),
                        escape_html(tid),
                    )
                } else {
                    "<p class=\"v8-hint\">会話の途中で話題を分岐すると、今のチャンネルを離れずに別の話を進められます。</p>".to_owned()
                };
                format!(
                    "<section aria-label=\"Thread\" data-thread-loading=\"{}\">\
                     <div class=\"v8-sidelabel\">関連する話題</div>\
                     {err_html}\
                     <form id=\"v8-create-thread-form\" class=\"v8-inline-form\">\
                       <input id=\"v8-thread-title\" type=\"text\" placeholder=\"新しいスレッド名\" aria-label=\"新しいスレッド名\" />\
                       <button id=\"btn-create-thread\" type=\"submit\" class=\"v8-smallbtn primary\">＋ 分岐を作成</button>\
                     </form>\
                     <ul class=\"v8-thread-list\" role=\"list\">{threads_html}</ul>\
                     {active_section}\
                     </section>",
                    self.thread_loading,
                )
            }
            RightPanel::Closed => String::new(),
        }
    }

    #[must_use]
    pub fn render_trusted_shell_html(&self) -> String {
        let ts = self.trusted_shell_view_model();
        let ico_moon = icon("moon");
        let ico_logout = icon("logout");
        let auth_label = match &ts.auth_status {
            TrustedAuthStatus::Authenticated {
                principal_label,
                workspace_id,
                ..
            } => format!(
                "{} · {}",
                escape_html(principal_label),
                escape_html(workspace_id)
            ),
            TrustedAuthStatus::NeedsReauth { reason } => {
                format!("再認証が必要です: {}", escape_html(reason))
            }
            TrustedAuthStatus::SignedOut => "未ログイン".to_owned(),
        };

        let approval_badge = if ts.pending_approvals.is_empty() {
            String::new()
        } else {
            format!(
                "<span id=\"v8-approval-badge\" class=\"v8-trusted-badge\" role=\"status\" aria-live=\"assertive\">承認待ち {}件</span>",
                ts.pending_approvals.len()
            )
        };

        let takeover_badge = match &ts.browser_takeover.state {
            BrowserTakeoverState::Active { session_id, .. } => format!(
                "<span id=\"v8-takeover-badge\" class=\"v8-trusted-takeover\" role=\"status\">操作引き継ぎ中（{}）</span>",
                escape_html(session_id)
            ),
            BrowserTakeoverState::Requested { session_id, .. } => format!(
                "<span id=\"v8-takeover-badge\" class=\"v8-trusted-takeover\" role=\"status\">操作引き継ぎ要求（{}）</span>",
                escape_html(session_id)
            ),
            BrowserTakeoverState::Inactive => String::new(),
        };

        format!(
            "<header id=\"v8-trusted-shell\" class=\"v8-trusted-shell\" role=\"banner\" aria-label=\"保護操作バー\" data-z-index=\"{}\" data-min-height=\"{}\" data-cui-t18-locked=\"{}\">\
             <div class=\"v8-trusted-left\">\
               <span id=\"v8-status-bar\" class=\"v8-trusted-auth\" data-testid=\"trusted-auth\" role=\"status\" aria-live=\"polite\">{}</span>\
               {approval_badge}\
               {takeover_badge}\
             </div>\
             <div class=\"v8-trusted-right\">\
               <span id=\"v8-theme-label\" class=\"v8-trusted-theme\" data-theme=\"{}\">{}</span>\
               <button id=\"btn-theme-cycle\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"テーマ切替\" title=\"テーマ切替\">{ico_moon}</button>\
               <button id=\"btn-logout\" type=\"button\" class=\"v8-ghost-btn\" aria-label=\"ログアウト\" title=\"ログアウト\">{ico_logout}<span>ログアウト</span></button>\
             </div>\
             </header>",
            TRUSTED_SHELL_Z_INDEX,
            TRUSTED_SHELL_MIN_HEIGHT_PX as u32,
            !self.state.studio.wasm_enabled && !self.state.session.capabilities.wasm_guest_enabled,
            auth_label,
            escape_html(self.theme_preset.id()),
            escape_html(self.theme_preset.label()),
        )
    }

    #[must_use]
    pub fn render_space_rail_html(&self) -> String {
        let is_home = matches!(
            self.state.navigation.section,
            PrimarySection::Home | PrimarySection::PersonalChat { .. }
        );
        let history_open = self.state.navigation.history_overlay.is_open;
        let spaces_html = self.render_space_list_items_html();
        let ico_home = icon("home");
        let ico_activity = icon("activity");
        let ico_plus = icon("plus");
        let ico_studio = icon("studio");
        let ico_settings = icon("settings");
        let act_active = matches!(self.state.navigation.section, PrimarySection::Activity);
        let studio_active = matches!(self.state.navigation.section, PrimarySection::Studio);
        let ws_active = matches!(
            self.state.navigation.section,
            PrimarySection::Console
                | PrimarySection::Device
                | PrimarySection::Ntlint
                | PrimarySection::Marketplace
        );
        let pending = self.state.activity.badge_counts.pending_approvals;
        let badge_html = if pending > 0 {
            format!("<span id=\"v8-rail-activity-badge\" class=\"v8-rail-badge\">{pending}</span>")
        } else {
            "<span id=\"v8-rail-activity-badge\" class=\"v8-rail-badge\" hidden></span>".to_owned()
        };
        format!(
            "<nav id=\"v8-rail\" class=\"v8-rail\" aria-label=\"スペースナビゲーション\" data-orientation=\"left-vertical\">\
             <button id=\"btn-home\" type=\"button\" class=\"v8-rail-btn v8-rail-home\" aria-label=\"ホームとチャット履歴\" title=\"ホーム\" aria-expanded=\"{history_open}\" aria-current=\"{}\">{ico_home}<span class=\"v8-rail-label\">ホーム</span></button>\
             <button id=\"btn-nav-activity\" type=\"button\" class=\"v8-rail-btn v8-rail-activity\" data-section=\"activity\" aria-label=\"アクティビティ\" title=\"アクティビティ\" aria-current=\"{}\">{ico_activity}<span class=\"v8-rail-label\">状況</span>{badge_html}</button>\
             <hr class=\"v8-rail-sep\" />\
             <div id=\"v8-space-list\" class=\"v8-space-list\" role=\"group\" aria-label=\"スペース一覧\">{spaces_html}</div>\
             <button id=\"btn-create-space\" type=\"button\" class=\"v8-rail-btn v8-rail-add\" aria-label=\"新しいスペースを作成\" title=\"スペースを作成\">{ico_plus}</button>\
             <div class=\"v8-rail-spacer\"></div>\
             <button id=\"btn-nav-studio\" type=\"button\" class=\"v8-rail-btn v8-rail-util\" data-section=\"studio\" aria-label=\"カスタマイズ\" title=\"カスタマイズ\" aria-current=\"{}\">{ico_studio}<span class=\"v8-rail-label\">カスタマイズ</span></button>\
             <button id=\"btn-nav-workspace\" type=\"button\" class=\"v8-rail-btn v8-rail-util\" data-section=\"workspace\" aria-label=\"ワークスペースと設定\" title=\"ワークスペース・設定\" aria-current=\"{}\">{ico_settings}<span class=\"v8-rail-label\">設定</span></button>\
             </nav>",
            if is_home { "page" } else { "false" },
            if act_active { "page" } else { "false" },
            if studio_active { "page" } else { "false" },
            if ws_active { "page" } else { "false" },
        )
    }

    #[must_use]
    pub fn render_history_overlay_html(&self) -> String {
        let open = self.state.navigation.history_overlay.is_open;
        let hidden_attr = if open { "" } else { " hidden" };
        let ico_chevron_left = icon("chevron_left");
        let ico_plus = icon("plus");
        format!(
            "<aside id=\"v8-history-overlay\" class=\"v8-history-overlay\" aria-label=\"最近のチャット履歴\" aria-hidden=\"{}\"{hidden_attr}>\
             <div class=\"v8-history-top\"><b class=\"v8-history-header\">チャット</b><button id=\"btn-history-close\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"履歴を閉じる\">{ico_chevron_left}</button></div>\
             <div class=\"v8-chanbody\">\
               <button id=\"btn-new-chat\" type=\"button\" class=\"v8-home-new\" aria-label=\"新しいチャット\">{ico_plus}<span>新しいチャット</span></button>\
               <ul id=\"v8-history-list\" class=\"v8-history-list\" role=\"list\">{}</ul>\
             </div>\
             </aside>",
            !open,
            self.render_history_list_items_html(),
        )
    }

    #[must_use]
    pub fn render_channel_panel_html(&self) -> String {
        let layout = self.responsive_layout();
        let mode = if layout.channel_drawer_mode {
            "drawer"
        } else {
            "inline"
        };
        let visible = layout.show_inline_channel_sidebar || layout.mobile_nav.channel_drawer_open;
        let hidden_attr = if visible { "" } else { " hidden" };
        let header = escape_html(&self.active_space_name());
        let ico_down = icon("down");

        format!(
            "<aside id=\"v8-channels\" class=\"v8-channels\" aria-label=\"チャンネル一覧\" data-mode=\"{mode}\" aria-hidden=\"{}\"{hidden_attr}>\
             <div class=\"v8-channels-top\"><b id=\"v8-channels-header\" class=\"v8-channels-header\">{header}</b><span class=\"v8-desktop-down\">{ico_down}</span></div>\
             <div class=\"v8-chanbody\"><ul id=\"v8-channel-list\" class=\"v8-channel-list\" role=\"list\">{}</ul></div>\
             </aside>",
            !visible,
            self.render_channel_list_items_html(),
        )
    }

    #[must_use]
    pub fn render_right_panel_html(&self) -> String {
        let open = !matches!(self.state.navigation.right_panel, RightPanel::Closed);
        let hidden_attr = if open { "" } else { " hidden" };
        let layout = self.responsive_layout();
        let mode = if layout.right_panel_sheet_mode {
            "sheet"
        } else {
            "docked"
        };
        let ico_panel = icon("panel");
        let ico_close = icon("close");
        format!(
            "<aside id=\"v8-side\" class=\"v8-side\" aria-label=\"ワークスペースパネル\" data-mode=\"{mode}\" aria-hidden=\"{}\"{hidden_attr}>\
             <div class=\"v8-sidetop\">{ico_panel}<strong>ワークスペース</strong><button id=\"btn-close-panel\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"パネルを閉じる\">{ico_close}</button></div>\
             <div id=\"v8-tabs\" class=\"v8-tabs\" role=\"tablist\" aria-label=\"詳細タブ\">{}</div>\
             <div id=\"v8-tab-body\" class=\"v8-sidecontent\" role=\"tabpanel\">{}</div>\
             </aside>",
            !open,
            self.render_right_panel_tabs_html(),
            self.render_right_panel_body_html(),
        )
    }

    #[must_use]
    pub fn current_header_title(&self) -> String {
        match &self.state.navigation.section {
            PrimarySection::Home => "新しいチャット".to_owned(),
            PrimarySection::PersonalChat { chat_id, .. } => self
                .state
                .navigation
                .personal_chats
                .iter()
                .find(|c| c.chat_id == *chat_id)
                .map(|c| c.title.clone())
                .unwrap_or_else(|| "個人チャット".to_owned()),
            PrimarySection::Space {
                space_id,
                channel_id,
            } => {
                if let Some(cid) = channel_id.as_deref()
                    && let Some(ch) = self
                        .state
                        .navigation
                        .channels_by_space
                        .get(space_id)
                        .and_then(|list| list.iter().find(|c| c.channel_id == cid))
                {
                    ch.name.clone()
                } else {
                    self.state
                        .navigation
                        .spaces
                        .iter()
                        .find(|s| s.space_id == *space_id)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "メインチャット".to_owned())
                }
            }
            PrimarySection::Activity => "アクティビティ".to_owned(),
            PrimarySection::Studio => "カスタマイズ".to_owned(),
            PrimarySection::Console => "ワークスペース · コンソール".to_owned(),
            PrimarySection::Ntlint => "ワークスペース · Ntlint".to_owned(),
            PrimarySection::Marketplace => "ワークスペース · マーケットプレイス".to_owned(),
            PrimarySection::Device => "ワークスペース · デバイス".to_owned(),
        }
    }

    #[must_use]
    pub fn current_header_subtitle(&self) -> String {
        match &self.state.navigation.section {
            PrimarySection::Home => "個人チャット · 何でも聞いてください".to_owned(),
            PrimarySection::PersonalChat { .. } => "個別チャット".to_owned(),
            PrimarySection::Space { space_id, .. } => self
                .state
                .navigation
                .spaces
                .iter()
                .find(|s| s.space_id == *space_id)
                .map(|s| format!("{} · スペースチャンネル", s.name))
                .unwrap_or_else(|| "スペースチャンネル".to_owned()),
            PrimarySection::Activity => "すべてのスペースの実行状況と承認待ち".to_owned(),
            PrimarySection::Studio => "テーマ・UI拡張・マーケットプレイス・MCP".to_owned(),
            PrimarySection::Console
            | PrimarySection::Ntlint
            | PrimarySection::Marketplace
            | PrimarySection::Device => "設定・拡張機能・システム管理".to_owned(),
        }
    }

    /// Builds a full [`DomShellSnapshot`] for incremental DOM diffing.
    pub fn build_dom_snapshot(&mut self) -> DomShellSnapshot {
        let layout = self.responsive_layout();
        let ts = self.trusted_shell_view_model();
        let form_factor = match layout.form_factor {
            LayoutFormFactor::Desktop => "desktop",
            LayoutFormFactor::Tablet => "tablet",
            LayoutFormFactor::Mobile => "mobile",
        };
        let composer_placement = match self.state.navigation.composer_placement {
            ComposerPlacement::Centered => "centered",
            ComposerPlacement::Bottom => "bottom",
        };
        let active_section_kind = match &self.state.navigation.section {
            PrimarySection::Activity => "activity",
            PrimarySection::Studio => "studio",
            PrimarySection::Console
            | PrimarySection::Ntlint
            | PrimarySection::Marketplace
            | PrimarySection::Device => "workspace",
            PrimarySection::Home
            | PrimarySection::PersonalChat { .. }
            | PrimarySection::Space { .. } => "chat",
        };
        let auth_text = match &ts.auth_status {
            TrustedAuthStatus::Authenticated {
                principal_label,
                workspace_id,
                ..
            } => format!("{principal_label} · {workspace_id}"),
            TrustedAuthStatus::NeedsReauth { reason } => format!("再認証が必要です: {reason}"),
            TrustedAuthStatus::SignedOut => "未ログイン".to_owned(),
        };
        let approval_badge_text = if ts.pending_approvals.is_empty() {
            String::new()
        } else {
            format!("承認待ち {}件", ts.pending_approvals.len())
        };
        let takeover_badge_text = match &ts.browser_takeover.state {
            BrowserTakeoverState::Active { session_id, .. } => {
                format!("操作引き継ぎ中（{session_id}）")
            }
            BrowserTakeoverState::Requested { session_id, .. } => {
                format!("操作引き継ぎ要求（{session_id}）")
            }
            BrowserTakeoverState::Inactive => String::new(),
        };
        let channels_header = self.active_space_name();

        let feed_html = self.render_feed_slice_html(
            self.scroll_y,
            self.viewport.height_px.max(360) as f32,
            self.viewport.width_px.max(320) as f32,
            4,
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            DomPatchRegion::SpaceList,
            self.render_space_list_items_html(),
        );
        regions.insert(
            DomPatchRegion::ChannelList,
            self.render_channel_list_items_html(),
        );
        regions.insert(DomPatchRegion::ChannelsHeader, channels_header);
        regions.insert(
            DomPatchRegion::HistoryList,
            self.render_history_list_items_html(),
        );
        regions.insert(DomPatchRegion::MessageList, feed_html);
        regions.insert(DomPatchRegion::StatusBar, auth_text);
        regions.insert(
            DomPatchRegion::ActivityList,
            self.render_activity_list_items_html(),
        );
        regions.insert(
            DomPatchRegion::StudioBody,
            if matches!(self.state.navigation.section, PrimarySection::Studio) {
                self.render_studio_body_html()
            } else {
                String::new()
            },
        );
        regions.insert(
            DomPatchRegion::WorkspaceBody,
            self.render_workspace_body_html(),
        );
        regions.insert(
            DomPatchRegion::RightTabs,
            self.render_right_panel_tabs_html(),
        );
        regions.insert(
            DomPatchRegion::RightTabBody,
            self.render_right_panel_body_html(),
        );
        regions.insert(DomPatchRegion::MainTitle, self.current_header_title());
        regions.insert(DomPatchRegion::MainSubtitle, self.current_header_subtitle());
        regions.insert(
            DomPatchRegion::RailActivityBadge,
            if self.state.activity.badge_counts.pending_approvals > 0 {
                self.state
                    .activity
                    .badge_counts
                    .pending_approvals
                    .to_string()
            } else {
                String::new()
            },
        );
        regions.insert(
            DomPatchRegion::LoginError,
            self.login_error.clone().unwrap_or_default(),
        );
        regions.insert(
            DomPatchRegion::LoginStatus,
            self.login_status_message.clone(),
        );
        regions.insert(
            DomPatchRegion::ThemeLabel,
            self.theme_preset.label().to_owned(),
        );
        regions.insert(DomPatchRegion::ApprovalBadge, approval_badge_text.clone());
        regions.insert(DomPatchRegion::TakeoverBadge, takeover_badge_text.clone());
        regions.insert(
            DomPatchRegion::AttachmentDrafts,
            self.render_attachment_drafts_html(),
        );
        {
            use client_theme::TelemetryContextFlags;
            use client_transport::client_ui_model::SlotId;
            let now_ms = crate::customization_v2_ui::monotonic_now_ms().max(0.0) as u64;
            #[cfg(target_arch = "wasm32")]
            let doc_hidden = web_sys::window()
                .and_then(|w| w.document())
                .map(|d| d.visibility_state() != web_sys::VisibilityState::Visible)
                .unwrap_or(false);
            #[cfg(not(target_arch = "wasm32"))]
            let doc_hidden = false;
            let flags = TelemetryContextFlags {
                is_background: !self.customization_v2.watchdog.app_visible || doc_hidden,
                is_low_power: false,
                is_os_stall: false,
            };
            regions.insert(
                DomPatchRegion::SlotNavigationItems,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::NavigationItems,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotChatHeaderActions,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::ChatHeaderActions,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotChatHeaderWidgets,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::ChatHeaderWidgets,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotChatMessageActions,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::ChatMessageActions,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotChatMessageFooter,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::ChatMessageFooter,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotComposerActions,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::ComposerActions,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotComposerShortcuts,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::ComposerShortcuts,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotWorkspacePanels,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::WorkspacePanels,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotWorkspaceDashboard,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::WorkspaceDashboard,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotHomeWidgets,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::HomeWidgets,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotHomeLayout,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::HomeLayout,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotSettingsSections,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::SettingsSections,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotMobileBottomNavigation,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::MobileBottomNavigation,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotAppRoutes,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::AppRoutes,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotCommandPalette,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::CommandPalette,
                    now_ms,
                    flags,
                ),
            );
            regions.insert(
                DomPatchRegion::SlotNotificationsItems,
                self.customization_v2.render_slot_for_anchor_instrumented(
                    SlotId::NotificationsItems,
                    now_ms,
                    flags,
                ),
            );
            let unresolved_v2 = self.state.idempotency.unresolved_snapshots();
            let v2_recovery_html =
                customization_v2_ui::render_v2_unresolved_capability_recovery_html(&unresolved_v2);
            let v2_modal_html = self.customization_v2.render_confirm_modal_html();
            regions.insert(
                DomPatchRegion::V2ConfirmModal,
                if v2_recovery_html.is_empty() {
                    v2_modal_html
                } else {
                    format!("{v2_recovery_html}{v2_modal_html}")
                },
            );
        }
        regions.insert(
            DomPatchRegion::ModelSelect,
            self.render_model_options_html(),
        );

        let is_home_section = matches!(
            self.state.navigation.section,
            PrimarySection::Home | PrimarySection::PersonalChat { .. }
        );
        let is_new_chat = matches!(self.state.navigation.section, PrimarySection::Home)
            && self.state.chat.messages.is_empty();
        let attrs = DomAttributesSnapshot {
            authenticated: self.state.session.is_authenticated(),
            theme_id: self.theme_preset.id().to_owned(),
            form_factor: form_factor.to_owned(),
            composer_placement: composer_placement.to_owned(),
            active_section_kind: active_section_kind.to_owned(),
            is_new_chat,
            is_home_section,
            active_activity_filter: self.activity_filter.clone(),
            channel_panel_mode: if layout.channel_drawer_mode {
                "drawer".to_owned()
            } else {
                "inline".to_owned()
            },
            channel_panel_visible: layout.show_inline_channel_sidebar
                || layout.mobile_nav.channel_drawer_open,
            history_open: self.state.navigation.history_overlay.is_open,
            right_panel_mode: if layout.right_panel_sheet_mode {
                "sheet".to_owned()
            } else {
                "docked".to_owned()
            },
            right_panel_open: !matches!(self.state.navigation.right_panel, RightPanel::Closed),
            emergency_stop_active: ts.emergency_stop.active,
            studio_wasm_enabled: self.state.studio.wasm_enabled,
            cui_t18_locked: !self.state.studio.wasm_enabled
                && !self.state.session.capabilities.wasm_guest_enabled,
            has_approval_badge: !approval_badge_text.is_empty(),
            has_takeover_badge: !takeover_badge_text.is_empty(),
            login_busy: self.login_busy,
            login_mode: self.login_mode.as_str().to_owned(),
            needs_initial_setup: self.needs_initial_setup,
            password_auth_enabled: self.password_auth_enabled,
            new_space_form_open: self.new_space_form_open,
            new_channel_form_open: self.new_channel_form_open,
            v2_confirm_modal_open: self.customization_v2.has_pending_confirmation(),
        };

        DomShellSnapshot { regions, attrs }
    }

    /// Computes minimal incremental DOM diffs without rebuilding the root or composer.
    pub fn compute_incremental_patch(&mut self) -> DomPatchPlan {
        let snapshot = self.build_dom_snapshot();
        self.dom_patches.diff_and_commit(snapshot)
    }

    /// Renders the complete Spaces V8 application HTML snapshot (for host SSR/verification tests).
    /// Unauthenticated state renders `#v8-login-view` visible and `#v8-shell-view` hidden.
    pub fn render_app_shell_html(&mut self) -> String {
        let layout = self.responsive_layout();
        let form_factor_attr = match layout.form_factor {
            LayoutFormFactor::Desktop => "desktop",
            LayoutFormFactor::Tablet => "tablet",
            LayoutFormFactor::Mobile => "mobile",
        };
        let composer_mode = match self.state.navigation.composer_placement {
            ComposerPlacement::Centered => "centered",
            ComposerPlacement::Bottom => "bottom",
        };
        let authenticated = self.state.session.is_authenticated();
        let auth_attr = if authenticated {
            "authenticated"
        } else {
            "unauthenticated"
        };
        let shell_hidden = if authenticated { "" } else { " hidden" };
        let header_title = self.current_header_title();

        use client_transport::client_ui_model::SlotId;
        let slot_nav = self
            .customization_v2
            .render_slot_for_anchor(SlotId::NavigationItems);
        let slot_hdr_widgets = self
            .customization_v2
            .render_slot_for_anchor(SlotId::ChatHeaderWidgets);
        let slot_hdr_actions = self
            .customization_v2
            .render_slot_for_anchor(SlotId::ChatHeaderActions);
        let slot_cmd = self
            .customization_v2
            .render_slot_for_anchor(SlotId::CommandPalette);
        let slot_routes = self
            .customization_v2
            .render_slot_for_anchor(SlotId::AppRoutes);
        let slot_home_layout = self
            .customization_v2
            .render_slot_for_anchor(SlotId::HomeLayout);
        let slot_home_widgets = self
            .customization_v2
            .render_slot_for_anchor(SlotId::HomeWidgets);
        let slot_msg_actions = self
            .customization_v2
            .render_slot_for_anchor(SlotId::ChatMessageActions);
        let slot_msg_footer = self
            .customization_v2
            .render_slot_for_anchor(SlotId::ChatMessageFooter);
        let slot_notif = self
            .customization_v2
            .render_slot_for_anchor(SlotId::NotificationsItems);
        let slot_settings = self
            .customization_v2
            .render_slot_for_anchor(SlotId::SettingsSections);
        let slot_ws_dash = self
            .customization_v2
            .render_slot_for_anchor(SlotId::WorkspaceDashboard);
        let slot_ws_panels = self
            .customization_v2
            .render_slot_for_anchor(SlotId::WorkspacePanels);
        let slot_comp_actions = self
            .customization_v2
            .render_slot_for_anchor(SlotId::ComposerActions);
        let slot_comp_shortcuts = self
            .customization_v2
            .render_slot_for_anchor(SlotId::ComposerShortcuts);
        let slot_mobile_nav = self
            .customization_v2
            .render_slot_for_anchor(SlotId::MobileBottomNavigation);

        let main_body = match &self.state.navigation.section {
            PrimarySection::Activity => format!(
                "<section id=\"v8-activity\" aria-label=\"Activity\"><div id=\"v8-slot-notifications-items\" class=\"v2-slot-anchor\" data-product-anchor=\"notifications.items\">{slot_notif}</div><ul id=\"v8-activity-list\" role=\"list\">{}</ul><section id=\"v8-activity-schedules-section\" class=\"v8-settings-card v8-activity-schedules\" aria-label=\"定期スケジュール\"><div id=\"v8-schedule-status\" class=\"v8-status-banner\" role=\"status\" aria-live=\"polite\" hidden></div><ul id=\"v8-schedule-list\" class=\"v8-schedule-list\" role=\"list\">{}</ul></section>{}</section>",
                self.render_activity_list_items_html(),
                self.render_schedule_list_items_html(),
                self.render_autonomy_panel_html(),
            ),
            PrimarySection::Studio => format!(
                "<section id=\"v8-studio\" aria-label=\"AI Customization Studio\" data-wasm-enabled=\"{}\"><div id=\"v8-studio-body\">{}</div><div id=\"v8-slot-settings-sections\" class=\"v2-slot-anchor\" data-product-anchor=\"settings.sections\">{slot_settings}</div></section>",
                self.state.studio.wasm_enabled,
                self.render_studio_body_html(),
            ),
            PrimarySection::Console
            | PrimarySection::Ntlint
            | PrimarySection::Marketplace
            | PrimarySection::Device => format!(
                "<section id=\"v8-workspace\" aria-label=\"Workspace\"><div id=\"v8-slot-workspace-dashboard\" class=\"v2-slot-anchor\" data-product-anchor=\"workspace.dashboard\">{slot_ws_dash}</div><div id=\"v8-workspace-body\">{}</div></section>",
                self.render_workspace_body_html(),
            ),
            PrimarySection::Home
            | PrimarySection::PersonalChat { .. }
            | PrimarySection::Space { .. } => {
                let feed_html = self.render_feed_slice_html(
                    self.scroll_y,
                    self.viewport.height_px.max(360) as f32,
                    self.viewport.width_px.max(320) as f32,
                    4,
                );
                format!(
                    "<div id=\"v8-slot-home-layout\" class=\"v2-slot-anchor\" data-product-anchor=\"home.layout\">{slot_home_layout}</div>                     <div id=\"v8-slot-home-widgets\" class=\"v2-slot-anchor\" data-product-anchor=\"home.widgets\">{slot_home_widgets}</div>                     <div id=\"v8-feed\" class=\"v8-feed\" role=\"log\" aria-live=\"polite\" tabindex=\"0\"><div id=\"v8-message-list\" class=\"v8-message-list\">{feed_html}</div></div>                     <div id=\"v8-slot-chat-message-actions\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.message.actions\">{slot_msg_actions}</div>                     <div id=\"v8-slot-chat-message-footer\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.message.footer\">{slot_msg_footer}</div>                     <div id=\"v8-slot-notifications-items\" class=\"v2-slot-anchor\" data-product-anchor=\"notifications.items\">{slot_notif}</div>                     <div id=\"v8-slot-settings-sections\" class=\"v2-slot-anchor\" data-product-anchor=\"settings.sections\">{slot_settings}</div>                     <div id=\"v8-slot-workspace-dashboard\" class=\"v2-slot-anchor\" data-product-anchor=\"workspace.dashboard\">{slot_ws_dash}</div>"
                )
            }
        };

        let is_home_section = matches!(
            self.state.navigation.section,
            PrimarySection::Home | PrimarySection::PersonalChat { .. }
        );
        let is_new_chat = matches!(self.state.navigation.section, PrimarySection::Home)
            && self.state.chat.messages.is_empty();
        let safe_mode_attr = if self.state.workspace.safe_start.safe_mode
            || self.state.workspace.safe_start.emergency_stopped
        {
            "true"
        } else {
            "false"
        };
        let active_section_kind = match self.state.navigation.section {
            PrimarySection::Activity => "activity",
            PrimarySection::Studio => "studio",
            PrimarySection::Console
            | PrimarySection::Ntlint
            | PrimarySection::Marketplace
            | PrimarySection::Device => "workspace",
            PrimarySection::Home
            | PrimarySection::PersonalChat { .. }
            | PrimarySection::Space { .. } => "chat",
        };
        let header_subtitle = self.current_header_subtitle();
        format!(
            "<div id=\"v8-root\" class=\"v8-root\" data-form-factor=\"{form_factor_attr}\" data-theme=\"{}\" data-theme-id=\"builtin.{}\" data-safe-mode=\"{safe_mode_attr}\" data-auth-state=\"{auth_attr}\" data-active-section=\"{active_section_kind}\" data-home-section=\"{is_home_section}\" data-new-chat=\"{is_new_chat}\">\
             {}\
             <div id=\"v8-shell-view\" class=\"v8-shell-view\"{shell_hidden}>\
               {}\
               <div class=\"v8-body\">\
                 {}\
                 <div id=\"v8-slot-navigation-items\" class=\"v2-slot-anchor\" data-product-anchor=\"navigation.items\">{slot_nav}</div>\
                 {}\
                 {}\
                 <main id=\"v8-main\" class=\"v8-main\" aria-label=\"メインコンテンツ\">\
                   <div class=\"v8-main-header\">\
                     <button id=\"btn-drawer\" type=\"button\" class=\"v8-iconbtn v8-drawer-toggle\" aria-label=\"チャンネルドロワー開閉\" aria-expanded=\"{}\">☰</button>\
                     <div class=\"v8-headtitle\"><h1 id=\"v8-title\" class=\"v8-title\">{}</h1><small id=\"v8-subtitle\" class=\"v8-subtitle\">{}</small></div>\
                     <div id=\"v8-slot-chat-header-widgets\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.header.widgets\">{slot_hdr_widgets}</div>\
                     <div class=\"v8-main-actions\">\
                       <button id=\"btn-load-older\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"過去ログを読み込む\">過去ログ</button>\
                       <button id=\"btn-open-notes\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"共有メモ\">メモ</button>\
                       <button id=\"btn-open-artifacts\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"成果物\">成果物</button>\
                       <button id=\"btn-open-runs\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"実行・承認\">実行・承認</button>\
                       <button id=\"btn-open-observe\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"ライブ閲覧\">ライブ閲覧</button>\
                       <button id=\"btn-panel-toggle\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"ワークスペースパネルを開閉\">パネル</button>\
                       <div id=\"v8-slot-chat-header-actions\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.header.actions\">{slot_hdr_actions}</div>\
                     </div>\
                   </div>\
                   <div id=\"v8-slot-command-palette\" class=\"v2-slot-anchor\" data-product-anchor=\"command.palette\">{slot_cmd}</div>\
                   <div id=\"v8-slot-app-routes\" class=\"v2-slot-anchor\" data-product-anchor=\"app.routes\">{slot_routes}</div>\
                   {main_body}\
                   <div class=\"v8-composer-wrap\">\
                     <div id=\"v8-attachment-drafts\" class=\"v8-attachment-drafts\" aria-label=\"添付ファイル一覧\">{}</div>\
                     <div id=\"v8-slot-composer-actions\" class=\"v2-slot-anchor\" data-product-anchor=\"composer.actions\">{slot_comp_actions}</div>\
                     <form id=\"v8-composer\" class=\"v8-composer\" data-placement=\"{composer_mode}\">\
                       <input id=\"v8-file-input\" type=\"file\" class=\"v8-file-input\" multiple hidden />\
                       <button id=\"btn-attach\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"ファイルを添付\">添付</button>\
                       <select id=\"v8-model-select\" class=\"v8-model-select\" aria-label=\"モデル選択\"></select>\
                       <textarea id=\"v8-input\" rows=\"1\" aria-label=\"メッセージ入力\" placeholder=\"何でも聞いてください…\"></textarea>\
                       <button id=\"btn-send\" type=\"submit\" class=\"v8-send-btn\" aria-label=\"送信\">送信</button>\
                     </form>\
                     <div id=\"v8-slot-composer-shortcuts\" class=\"v2-slot-anchor\" data-product-anchor=\"composer.shortcuts\">{slot_comp_shortcuts}</div>\
                   </div>\
                 </main>\
                 {}\
                 <div id=\"v8-slot-workspace-panels\" class=\"v2-slot-anchor\" data-product-anchor=\"workspace.panels\">{slot_ws_panels}</div>\
               </div>\
               <nav id=\"v8-slot-mobile-bottom-navigation\" class=\"v2-slot-anchor v2-mobile-bottom-nav\" data-product-anchor=\"mobile.bottom_navigation\" aria-label=\"Mobile Bottom Navigation\">{slot_mobile_nav}</nav>\
             </div>\
             </div>",
            escape_html(self.theme_preset.id()),
            escape_html(self.theme_preset.id()),
            self.render_login_view_html(),
            self.render_trusted_shell_html(),
            self.render_space_rail_html(),
            self.render_channel_panel_html(),
            self.render_history_overlay_html(),
            self.channel_drawer_open,
            escape_html(&header_title),
            escape_html(&header_subtitle),
            self.render_attachment_drafts_html(),
            self.render_right_panel_html(),
        )
    }

    /// Generates the one-time strict-CSP skeleton HTML for initial DOM mount.
    #[must_use]
    pub fn render_initial_skeleton_html(&self) -> String {
        let layout = self.responsive_layout();
        let ff = match layout.form_factor {
            LayoutFormFactor::Desktop => "desktop",
            LayoutFormFactor::Tablet => "tablet",
            LayoutFormFactor::Mobile => "mobile",
        };
        render_skeleton_html(
            self.theme_preset.id(),
            ff,
            TRUSTED_SHELL_Z_INDEX,
            TRUSTED_SHELL_MIN_HEIGHT_PX as u32,
        )
    }
}

/// Converts [`client_view_model::parse_markdown`] blocks into XSS-safe HTML (zero raw HTML passthrough).
#[must_use]
pub fn render_markdown_to_safe_html(markdown: &str) -> String {
    let blocks = parse_markdown(markdown);
    let mut out = String::with_capacity(markdown.len() + 64);
    render_blocks(&blocks, &mut out);
    out
}

fn render_blocks(blocks: &[MarkdownBlock], out: &mut String) {
    for block in blocks {
        match block {
            MarkdownBlock::Heading { level, inlines } => {
                let tag_lvl = (*level).clamp(1, 6);
                out.push_str(&format!("<h{tag_lvl}>"));
                render_inlines(inlines, out);
                out.push_str(&format!("</h{tag_lvl}>"));
            }
            MarkdownBlock::Paragraph { inlines } => {
                out.push_str("<p>");
                render_inlines(inlines, out);
                out.push_str("</p>");
            }
            MarkdownBlock::CodeBlock { language, code } => {
                let lang = language
                    .as_deref()
                    .map(escape_html)
                    .unwrap_or_else(|| "text".to_owned());
                out.push_str(&format!(
                    "<pre class=\"v8-code\"><code data-lang=\"{lang}\">{}</code></pre>",
                    escape_html(code)
                ));
            }
            MarkdownBlock::Blockquote { blocks: inner } => {
                out.push_str("<blockquote>");
                render_blocks(inner, out);
                out.push_str("</blockquote>");
            }
            MarkdownBlock::BulletList { items } => {
                out.push_str("<ul>");
                for item in items {
                    out.push_str("<li>");
                    render_inlines(item, out);
                    out.push_str("</li>");
                }
                out.push_str("</ul>");
            }
            MarkdownBlock::OrderedList { start, items } => {
                out.push_str(&format!("<ol start=\"{start}\">"));
                for item in items {
                    out.push_str("<li>");
                    render_inlines(item, out);
                    out.push_str("</li>");
                }
                out.push_str("</ol>");
            }
            MarkdownBlock::Table { headers, rows, .. } => {
                out.push_str("<table><thead><tr>");
                for h in headers {
                    out.push_str("<th>");
                    render_inlines(h, out);
                    out.push_str("</th>");
                }
                out.push_str("</tr></thead><tbody>");
                for row in rows {
                    out.push_str("<tr>");
                    for cell in row {
                        out.push_str("<td>");
                        render_inlines(cell, out);
                        out.push_str("</td>");
                    }
                    out.push_str("</tr>");
                }
                out.push_str("</tbody></table>");
            }
            MarkdownBlock::ThematicBreak => out.push_str("<hr />"),
        }
    }
}

fn render_inlines(inlines: &[MarkdownInline], out: &mut String) {
    for inline in inlines {
        match inline {
            MarkdownInline::Text { text } => out.push_str(&escape_html(text)),
            MarkdownInline::Code { code } => {
                out.push_str("<code>");
                out.push_str(&escape_html(code));
                out.push_str("</code>");
            }
            MarkdownInline::Bold { children } => {
                out.push_str("<strong>");
                render_inlines(children, out);
                out.push_str("</strong>");
            }
            MarkdownInline::Italic { children } => {
                out.push_str("<em>");
                render_inlines(children, out);
                out.push_str("</em>");
            }
            MarkdownInline::Link { label, url } => {
                if let Some(safe_url) = sanitize_markdown_url(url) {
                    out.push_str(&format!(
                        "<a href=\"{}\" rel=\"noopener noreferrer nofollow\" target=\"_blank\">{}</a>",
                        escape_html(&safe_url),
                        escape_html(label)
                    ));
                } else {
                    out.push_str(&escape_html(label));
                }
            }
        }
    }
}

// ============================================================================
// WASM Browser Entrypoints (`#[cfg(target_arch = "wasm32")]`)
// Zero full-root re-renders, zero `Closure::forget()` leaks, strict CSP.
// ============================================================================

#[cfg(target_arch = "wasm32")]
mod wasm_entry {
    use super::*;
    use crate::browser_adapter::{PickedFileCandidate, validate_picked_files};
    use crate::browser_executor::wasm_net;
    use std::cell::RefCell;
    use wasm_bindgen::JsCast;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::{JsFuture, spawn_local};
    use web_sys::{
        CompositionEvent, Document, Element, Event, EventTarget, HtmlElement, HtmlInputElement,
        HtmlTextAreaElement, KeyboardEvent, SubmitEvent, VisibilityState, Window,
    };

    enum OwnedClosure {
        Event(Closure<dyn FnMut(Event)>),
        Submit(Closure<dyn FnMut(SubmitEvent)>),
        Keyboard(Closure<dyn FnMut(KeyboardEvent)>),
        Composition(Closure<dyn FnMut(CompositionEvent)>),
    }

    impl OwnedClosure {
        fn as_js_function(&self) -> &js_sys::Function {
            match self {
                Self::Event(c) => c.as_ref().unchecked_ref(),
                Self::Submit(c) => c.as_ref().unchecked_ref(),
                Self::Keyboard(c) => c.as_ref().unchecked_ref(),
                Self::Composition(c) => c.as_ref().unchecked_ref(),
            }
        }
    }

    struct EventBinding {
        target: EventTarget,
        event_name: &'static str,
        closure: OwnedClosure,
    }

    impl Drop for EventBinding {
        fn drop(&mut self) {
            let _ = self.target.remove_event_listener_with_callback(
                self.event_name,
                self.closure.as_js_function(),
            );
        }
    }

    /// Owns all delegated event listeners bound once at mount time (zero `Closure::forget()`).
    struct MountedDomHandles {
        _bindings: Vec<EventBinding>,
    }

    thread_local! {
        static CONTROLLER: RefCell<WebAppController> = RefCell::new(WebAppController::new());
        static MOUNTED_HANDLES: RefCell<Option<MountedDomHandles>> = const { RefCell::new(None) };
        static PENDING_SKILL_ZIP: RefCell<Option<(u64, web_sys::File)>> = const { RefCell::new(None) };
    }

    fn with_controller(f: &mut dyn FnMut(&mut WebAppController)) {
        CONTROLLER.with(|c| f(&mut c.borrow_mut()));
    }

    fn now_ms() -> u64 {
        web_sys::window()
            .and_then(|w| w.performance())
            .map(|p| p.now() as u64)
            .unwrap_or(0)
    }

    fn sync_viewport(window: &Window) {
        let w = window
            .inner_width()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(1440.0)
            .max(320.0) as u32;
        let h = window
            .inner_height()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(900.0)
            .max(320.0) as u32;
        CONTROLLER.with(|c| {
            c.borrow_mut().set_viewport(w, h);
        });
    }

    fn set_hidden_by_id(doc: &Document, id: &str, hidden: bool) {
        if let Some(el) = doc.get_element_by_id(id) {
            if hidden {
                let _ = el.set_attribute("hidden", "");
                let _ = el.set_attribute("aria-hidden", "true");
            } else {
                let _ = el.remove_attribute("hidden");
                let _ = el.set_attribute("aria-hidden", "false");
            }
        }
    }

    /// Incrementally patches ONLY changed DOM regions and attributes.
    /// NEVER replaces `#rust-v8-root`, `#v8-composer`, or `#v8-input` (focus & IME safe).
    fn patch_dom() {
        let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
            return;
        };
        let doc_visible = doc.visibility_state() == VisibilityState::Visible;
        let plan = CONTROLLER.with(|c| {
            let mut ctrl = c.borrow_mut();
            ctrl.customization_v2
                .watchdog
                .set_app_visibility(doc_visible);
            ctrl.compute_incremental_patch()
        });
        if !plan.is_empty() {
            // Apply strict-CSP theme attribute on <html> (zero inline style="...")
            if let Some(html_el) = doc.document_element() {
                let _ = html_el.set_attribute("data-theme", &plan.attrs.theme_id);
            }

            if plan.attrs_changed {
                if let Some(root) = doc.get_element_by_id("v8-root") {
                    let _ = root.set_attribute("data-theme", &plan.attrs.theme_id);
                    let _ = root.set_attribute("data-form-factor", &plan.attrs.form_factor);
                    let _ = root.set_attribute(
                        "data-auth-state",
                        if plan.attrs.authenticated {
                            "authenticated"
                        } else {
                            "unauthenticated"
                        },
                    );
                    let _ = root.set_attribute(
                        "data-new-chat",
                        if plan.attrs.is_new_chat {
                            "true"
                        } else {
                            "false"
                        },
                    );
                    let _ =
                        root.set_attribute("data-active-section", &plan.attrs.active_section_kind);
                    let _ = root.set_attribute(
                        "data-home-section",
                        if plan.attrs.is_home_section {
                            "true"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(el) = doc.get_element_by_id("btn-home") {
                    let _ = el.set_attribute(
                        "aria-current",
                        if plan.attrs.is_home_section && plan.attrs.active_section_kind == "chat" {
                            "page"
                        } else {
                            "false"
                        },
                    );
                    let _ = el.set_attribute(
                        "aria-expanded",
                        if plan.attrs.history_open {
                            "true"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(el) = doc.get_element_by_id("btn-history-toggle") {
                    let _ = el.set_attribute(
                        "aria-expanded",
                        if plan.attrs.history_open {
                            "true"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(el) = doc.get_element_by_id("btn-nav-activity") {
                    let _ = el.set_attribute(
                        "aria-current",
                        if plan.attrs.active_section_kind == "activity" {
                            "page"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(el) = doc.get_element_by_id("btn-nav-studio") {
                    let _ = el.set_attribute(
                        "aria-current",
                        if plan.attrs.active_section_kind == "studio" {
                            "page"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(el) = doc.get_element_by_id("btn-nav-workspace") {
                    let _ = el.set_attribute(
                        "aria-current",
                        if plan.attrs.active_section_kind == "workspace" {
                            "page"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(el) = doc.get_element_by_id("btn-panel-toggle") {
                    let _ = el.set_attribute(
                        "aria-expanded",
                        if plan.attrs.right_panel_open {
                            "true"
                        } else {
                            "false"
                        },
                    );
                }
                set_hidden_by_id(
                    &doc,
                    "v8-rail-activity-badge",
                    !plan.attrs.has_approval_badge,
                );
                for (fid, testid) in [
                    ("all", "activity-filter-all"),
                    ("approval", "activity-filter-approval"),
                    ("running", "activity-filter-running"),
                    ("watch", "activity-filter-watch"),
                    ("completed", "activity-filter-completed"),
                ] {
                    if let Ok(Some(el)) = doc.query_selector(&format!("[data-testid=\"{testid}\"]"))
                    {
                        let _ = el.set_attribute(
                            "aria-selected",
                            if plan.attrs.active_activity_filter == fid {
                                "true"
                            } else {
                                "false"
                            },
                        );
                    }
                }
                set_hidden_by_id(&doc, "v8-login-view", plan.attrs.authenticated);
                set_hidden_by_id(&doc, "v8-shell-view", !plan.attrs.authenticated);
                set_hidden_by_id(&doc, "v8-setup-form", plan.attrs.login_mode != "setup");
                set_hidden_by_id(
                    &doc,
                    "v8-password-login-form",
                    plan.attrs.login_mode != "password",
                );
                set_hidden_by_id(&doc, "v8-login-form", plan.attrs.login_mode != "token");
                if let Some(title_el) = doc.get_element_by_id("v8-login-title") {
                    title_el.set_text_content(Some(if plan.attrs.login_mode == "setup" {
                        "初回セットアップ"
                    } else {
                        "aiagent"
                    }));
                }
                if let Some(sw_el) = doc.get_element_by_id("btn-switch-auth-mode") {
                    let label = match plan.attrs.login_mode.as_str() {
                        "setup" | "password" => "アクセストークンでログイン",
                        _ if plan.attrs.needs_initial_setup => "初回セットアップに戻る",
                        _ => "ユーザー名・パスワードでログイン",
                    };
                    sw_el.set_text_content(Some(label));
                }

                set_hidden_by_id(
                    &doc,
                    "v8-chat-section",
                    plan.attrs.active_section_kind != "chat",
                );
                set_hidden_by_id(
                    &doc,
                    "v8-activity",
                    plan.attrs.active_section_kind != "activity",
                );
                set_hidden_by_id(
                    &doc,
                    "v8-studio",
                    plan.attrs.active_section_kind != "studio",
                );
                set_hidden_by_id(
                    &doc,
                    "v8-workspace",
                    plan.attrs.active_section_kind != "workspace",
                );
                if plan.attrs.active_section_kind == "activity" {
                    if let Some(sched_el) = doc.get_element_by_id("v8-schedule-list") {
                        let sched_html =
                            CONTROLLER.with(|c| c.borrow().render_schedule_list_items_html());
                        if sched_el.inner_html() != sched_html {
                            sched_el.set_inner_html(&sched_html);
                        }
                    }
                    if let Some(status_el) = doc.get_element_by_id("v8-schedule-status") {
                        let status_msg =
                            CONTROLLER.with(|c| c.borrow().schedule_status_message.clone());
                        match status_msg {
                            Some(msg) if !msg.is_empty() => {
                                status_el.set_text_content(Some(&msg));
                                let _ = status_el.remove_attribute("hidden");
                            }
                            _ => {
                                status_el.set_text_content(Some(""));
                                let _ = status_el.set_attribute("hidden", "");
                            }
                        }
                    }
                }

                if let Some(ch_panel) = doc.get_element_by_id("v8-channels") {
                    let _ = ch_panel.set_attribute("data-mode", &plan.attrs.channel_panel_mode);
                }
                set_hidden_by_id(&doc, "v8-channels", !plan.attrs.channel_panel_visible);
                set_hidden_by_id(&doc, "v8-history-overlay", !plan.attrs.history_open);

                if let Some(side) = doc.get_element_by_id("v8-side") {
                    let _ = side.set_attribute("data-mode", &plan.attrs.right_panel_mode);
                }
                set_hidden_by_id(&doc, "v8-side", !plan.attrs.right_panel_open);

                set_hidden_by_id(&doc, "v8-approval-badge", !plan.attrs.has_approval_badge);
                set_hidden_by_id(&doc, "v8-takeover-badge", !plan.attrs.has_takeover_badge);

                if let Some(composer) = doc.get_element_by_id("v8-composer") {
                    let _ =
                        composer.set_attribute("data-placement", &plan.attrs.composer_placement);
                }
                if let Some(studio) = doc.get_element_by_id("v8-studio") {
                    let _ = studio.set_attribute(
                        "data-wasm-enabled",
                        if plan.attrs.studio_wasm_enabled {
                            "true"
                        } else {
                            "false"
                        },
                    );
                }
                if let Some(ts_el) = doc.get_element_by_id("v8-trusted-shell") {
                    let _ = ts_el.set_attribute(
                        "data-cui-t18-locked",
                        if plan.attrs.cui_t18_locked {
                            "true"
                        } else {
                            "false"
                        },
                    );
                }
                set_hidden_by_id(&doc, "v8-new-space-form", !plan.attrs.new_space_form_open);
                set_hidden_by_id(
                    &doc,
                    "v8-new-channel-form",
                    !plan.attrs.new_channel_form_open,
                );
                set_hidden_by_id(
                    &doc,
                    "v8-v2-confirm-modal",
                    !plan.attrs.v2_confirm_modal_open,
                );
                for btn_id in [
                    "btn-login-submit",
                    "btn-setup-submit",
                    "btn-password-login-submit",
                    "btn-switch-auth-mode",
                ] {
                    if let Some(btn) = doc.get_element_by_id(btn_id) {
                        if plan.attrs.login_busy {
                            let _ = btn.set_attribute("disabled", "");
                        } else {
                            let _ = btn.remove_attribute("disabled");
                        }
                    }
                }
            }

            let focused_aria_tab: Option<(&'static str, String)> = doc
                .active_element()
                .filter(|ae| ae.get_attribute("role").as_deref() == Some("tab"))
                .and_then(|ae| {
                    if let Some(v) = ae.get_attribute("data-workspace-tab") {
                        Some(("data-workspace-tab", v))
                    } else if let Some(v) = ae.get_attribute("data-console-subtab") {
                        Some(("data-console-subtab", v))
                    } else if let Some(v) = ae.get_attribute("data-studio-subtab") {
                        Some(("data-studio-subtab", v))
                    } else if let Some(v) = ae.get_attribute("data-activity-filter") {
                        Some(("data-activity-filter", v))
                    } else {
                        None
                    }
                });
            let focused_ws_input: Option<(String, String, Option<u32>, Option<u32>)> =
                doc.active_element().and_then(|ae| {
                    let id = ae.id();
                    if id.is_empty() || id == "v8-input" {
                        return None;
                    }
                    if let Ok(inp) = ae.clone().dyn_into::<HtmlInputElement>() {
                        let kind = inp.type_();
                        if matches!(
                            kind.as_str(),
                            "password"
                                | "file"
                                | "checkbox"
                                | "radio"
                                | "button"
                                | "submit"
                                | "reset"
                                | "hidden"
                        ) {
                            return None;
                        }
                        let val = inp.value();
                        let sel_start = inp.selection_start().ok().flatten();
                        let sel_end = inp.selection_end().ok().flatten();
                        return Some((id, val, sel_start, sel_end));
                    } else if let Ok(ta) = ae.dyn_into::<HtmlTextAreaElement>() {
                        let val = ta.value();
                        let sel_start = ta.selection_start().ok().flatten();
                        let sel_end = ta.selection_end().ok().flatten();
                        return Some((id, val, sel_start, sel_end));
                    }
                    None
                });
            let patch_frame_t0 = crate::customization_v2_ui::monotonic_now_ms();
            let mut slot_dom_apply_samples: Vec<(client_transport::client_ui_model::SlotId, f64)> =
                Vec::new();
            for (region, content) in plan.changed_regions {
                if let Some(el) = doc.get_element_by_id(region.element_id()) {
                    if region.is_text_only() {
                        el.set_text_content(Some(&content));
                    } else if let Some(slot_id) = region.v2_slot_id() {
                        let dom_t0 = crate::customization_v2_ui::monotonic_now_ms();
                        el.set_inner_html(&content);
                        let dom_apply_ms =
                            (crate::customization_v2_ui::monotonic_now_ms() - dom_t0).max(0.0);
                        slot_dom_apply_samples.push((slot_id, dom_apply_ms));
                    } else {
                        el.set_inner_html(&content);
                    }
                }
            }
            if !slot_dom_apply_samples.is_empty() {
                let frame_ms =
                    (crate::customization_v2_ui::monotonic_now_ms() - patch_frame_t0).max(0.0);
                let now_ms = crate::customization_v2_ui::monotonic_now_ms().max(0.0) as u64;
                let doc_hidden = doc.visibility_state() != VisibilityState::Visible;
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    let flags = client_theme::TelemetryContextFlags {
                        is_background: !ctrl.customization_v2.watchdog.app_visible || doc_hidden,
                        is_low_power: false,
                        is_os_stall: false,
                    };
                    for (slot_id, dom_apply_ms) in slot_dom_apply_samples {
                        let visible_exts: Vec<String> = ctrl
                            .customization_v2
                            .composition_plan
                            .slot_plans
                            .get(&slot_id)
                            .map(|sp| {
                                sp.visible
                                    .iter()
                                    .filter(|contrib| {
                                        !ctrl
                                            .customization_v2
                                            .watchdog
                                            .is_extension_quarantined(&contrib.extension_id)
                                    })
                                    .map(|contrib| contrib.extension_id.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        // R12-05: Never equal-split DOM apply time across multiple extensions.
                        // Attribute dom_apply_ms directly only when a single extension owns the slot.
                        if visible_exts.len() == 1 {
                            let ext_id = &visible_exts[0];
                            let timing = client_theme::ExtensionRenderPhaseTiming::new(
                                0.0,
                                dom_apply_ms,
                                frame_ms,
                            );
                            let _ = ctrl
                                .customization_v2
                                .record_extension_phase_sample(ext_id, now_ms, timing, 1, 0, flags);
                        }
                    }
                });
            }
            if let Some((ref inp_id, ref inp_val, sel_start, sel_end)) = focused_ws_input
                && let Some(el) = doc.get_element_by_id(inp_id)
            {
                if let Ok(inp) = el.clone().dyn_into::<HtmlInputElement>() {
                    if inp.value() != *inp_val {
                        inp.set_value(inp_val);
                    }
                    let _ = inp.focus();
                    if let (Some(s), Some(e)) = (sel_start, sel_end) {
                        let _ = inp.set_selection_range(s, e);
                    }
                } else if let Ok(ta) = el.dyn_into::<HtmlTextAreaElement>() {
                    if ta.value() != *inp_val {
                        ta.set_value(inp_val);
                    }
                    let _ = ta.focus();
                    if let (Some(s), Some(e)) = (sel_start, sel_end) {
                        let _ = ta.set_selection_range(s, e);
                    }
                }
            }
            if let Some((tab_attr, tab_key)) = focused_aria_tab
                && doc
                    .active_element()
                    .and_then(|ae| ae.get_attribute("role"))
                    .as_deref()
                    != Some("tab")
                && !tab_key.contains('"')
                && !tab_key.contains('\\')
                && let Ok(Some(tab_el)) =
                    doc.query_selector(&format!("[role=\"tab\"][{tab_attr}=\"{tab_key}\"]"))
                && let Ok(html_tab) = tab_el.dyn_into::<HtmlElement>()
            {
                let _ = html_tab.focus();
            }
        }

        // Sync safe-mode, theme-id, confirm-dialog inert/focus, and per-target draft value
        let (safe_mode, safe_reason, theme_id, has_confirm, draft_to_apply) =
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                let sm = ctrl.state.workspace.safe_start.safe_mode
                    || ctrl.state.workspace.safe_start.emergency_stopped;
                let sr = ctrl
                    .state
                    .workspace
                    .safe_start
                    .last_recovery_reason
                    .clone()
                    .unwrap_or_else(|| "safe_mode".to_owned());
                let tid = format!("builtin.{}", ctrl.theme_preset.id());
                let hc = ctrl.state.workspace.pending_confirmation.is_some();
                let cur_key = format!(
                    "{:?}:{:?}",
                    ctrl.state.chat.channel_id, ctrl.state.chat.thread_id
                );
                let draft_sync = if ctrl.last_synced_draft_key.as_deref() != Some(cur_key.as_str())
                {
                    if let Some(prev_key) = ctrl.last_synced_draft_key.take() {
                        let prev_draft = ctrl.state.chat.draft_text.clone();
                        ctrl.target_drafts.insert(prev_key, prev_draft);
                    }
                    let restored = ctrl
                        .target_drafts
                        .get(&cur_key)
                        .cloned()
                        .unwrap_or_default();
                    ctrl.state.chat.draft_text = restored.clone();
                    ctrl.last_synced_draft_key = Some(cur_key);
                    Some(restored)
                } else {
                    None
                };
                (sm, sr, tid, hc, draft_sync)
            });
        if let Some(root) = doc.get_element_by_id("v8-root") {
            let _ = root.set_attribute("data-safe-mode", if safe_mode { "true" } else { "false" });
            let _ = root.set_attribute("data-theme-id", &theme_id);
        }
        if safe_mode {
            let _ = crate::customization_v2_ui::clear_theme_v2_cssom(&doc);
        }
        if let Some(banner) = doc.get_element_by_id("v8-safestart-banner") {
            if safe_mode {
                let _ = banner.remove_attribute("hidden");
                banner.set_text_content(Some(&format!(
                    "セーフモード有効（{safe_reason}）— 拡張テーマを分離し内蔵ダークテーマで起動中"
                )));
            } else {
                let _ = banner.set_attribute("hidden", "");
            }
        }
        for bg_id in ["v8-rail", "v8-channels", "v8-side"] {
            if let Some(el) = doc.get_element_by_id(bg_id) {
                if has_confirm {
                    let _ = el.set_attribute("inert", "");
                } else {
                    let _ = el.remove_attribute("inert");
                }
            }
        }
        if has_confirm && let Some(dlg) = doc.get_element_by_id("v8-workspace-confirm-dialog") {
            let active_in_dlg = doc
                .active_element()
                .map(|ae| dlg.contains(Some(&ae)))
                .unwrap_or(false);
            if !active_in_dlg
                && let Ok(Some(first_btn)) = dlg.query_selector("button")
                && let Ok(html_btn) = first_btn.dyn_into::<HtmlElement>()
            {
                let _ = html_btn.focus();
            }
        }
        if let Some(draft_val) = draft_to_apply
            && let Some(ta_el) = doc.get_element_by_id("v8-input")
            && let Ok(ta) = ta_el.dyn_into::<HtmlTextAreaElement>()
        {
            ta.set_value(&draft_val);
        }
    }

    fn bind_event(
        bindings: &mut Vec<EventBinding>,
        target: &EventTarget,
        event_name: &'static str,
        closure: OwnedClosure,
    ) -> Result<(), JsValue> {
        target.add_event_listener_with_callback(event_name, closure.as_js_function())?;
        bindings.push(EventBinding {
            target: target.clone(),
            event_name,
            closure,
        });
        Ok(())
    }

    fn handle_delegated_click(ev: Event) {
        let Some(target) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
            return;
        };
        let Some(btn) = target
            .closest("button, [data-space-id], [data-channel-id], [data-chat-id], [data-panel-tab], [data-approval-decision], [data-reconcile-approvals], [data-select-artifact], [data-download-artifact], [data-cancel-task], [data-studio-rollback], [data-studio-action], [data-v2-studio-action], [data-v2-mgr-action], [data-v2-safe-action], [data-v2-bisect-action], [data-v2-confirm-approve], [data-v2-confirm-cancel], [data-v2-reconcile-capability-receipt], [data-v2-watchdog-recover], [data-v2-action], [data-v2-action-id], [data-v2-capability], [data-v2-ext-action], [data-v2-slot-action], [data-action][data-ext-id], [data-studio-subtab], [data-workspace-tab], [data-settings-section-tab], [data-ai-category], [data-ai-action], [data-ai-codex-action], [data-ai-cli-action], [data-ai-models-action], [data-ai-model-action], [data-console-subtab], [data-workspace-refresh], [data-workspace-emergency-reset], [data-console-task-action], [data-console-device-estop], [data-workspace-hub-section], [data-workspace-hub-locale], [data-workspace-hub-action], [data-ai-allowlist-delete], [data-schedule-action], [data-hub-collapse-toggle], [data-remove-attachment], [data-system-update-action], [data-embedding-model-action], [data-account-action], [data-account-session-revoke], [data-admin-user-action], [data-admin-user-role], [data-admin-user-toggle-disabled], [data-admin-user-reset-pw]")
            .ok()
            .flatten()
        else {
            return;
        };

        let id = btn.id();
        if id == "btn-switch-auth-mode" {
            let mut switched = false;
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                if ctrl.login_busy {
                    return;
                }
                switched = true;
                ctrl.login_mode_user_selected = true;
                ctrl.login_error = None;
                ctrl.login_mode = match ctrl.login_mode {
                    LoginViewMode::Setup | LoginViewMode::Password => {
                        ctrl.login_status_message =
                            "アクセストークンを入力してログインしてください。".to_owned();
                        LoginViewMode::Token
                    }
                    LoginViewMode::Token if ctrl.needs_initial_setup => {
                        ctrl.login_status_message =
                            "初回セットアップ: 管理者ユーザー名とパスワードを作成してください。"
                                .to_owned();
                        LoginViewMode::Setup
                    }
                    LoginViewMode::Token => {
                        ctrl.login_status_message =
                            "ユーザー名とパスワードを入力してログインしてください。".to_owned();
                        LoginViewMode::Password
                    }
                };
            });
            if switched {
                patch_dom();
            }
            return;
        }
        if id == "btn-logout" {
            PENDING_SKILL_ZIP.with(|slot| {
                *slot.borrow_mut() = None;
            });
            wasm_net::spawn_logout_and_purge(with_controller, patch_dom);
            return;
        }
        if id == "btn-theme-cycle" {
            CONTROLLER.with(|c| {
                c.borrow_mut().cycle_theme();
            });
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let _ = crate::customization_v2_ui::clear_theme_v2_cssom(&doc);
            }
            patch_dom();
            return;
        }
        if id == "btn-home" || id == "btn-history-toggle" {
            CONTROLLER.with(|c| {
                let _ = c.borrow_mut().dispatch(Action::HistoryTapToggle);
            });
            patch_dom();
            return;
        }
        if id == "btn-history-close" {
            CONTROLLER.with(|c| {
                c.borrow_mut().state.navigation.history_overlay.is_open = false;
            });
            patch_dom();
            return;
        }
        if id == "btn-close-panel" {
            CONTROLLER.with(|c| {
                c.borrow_mut().state.navigation.right_panel = RightPanel::Closed;
            });
            patch_dom();
            return;
        }
        if id == "btn-panel-toggle" {
            let mut opened_channel: Option<String> = None;
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                if matches!(ctrl.state.navigation.right_panel, RightPanel::Closed) {
                    opened_channel = ctrl.state.chat.channel_id.clone();
                    let _ = ctrl.dispatch(Action::OpenRightPanel {
                        panel: RightPanel::Thread {
                            thread_id: "current".to_owned(),
                        },
                    });
                } else {
                    let _ = ctrl.dispatch(Action::OpenRightPanel {
                        panel: RightPanel::Closed,
                    });
                }
            });
            patch_dom();
            if let Some(cid) = opened_channel {
                wasm_net::spawn_list_threads(cid, with_controller, patch_dom);
            }
            return;
        }
        if id == "btn-open-notes" || id == "btn-channel-notes" {
            let mut resolved_note_scope: Option<(String, String)> = None;
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.channel_drawer_open = false;
                let kind = ctrl.note_scope_kind.clone();
                resolved_note_scope = ctrl.resolve_note_scope(&kind);
                if let Some((ref sk, ref sid)) = resolved_note_scope {
                    ctrl.note_scope_kind = sk.clone();
                    ctrl.note_scope_id = sid.clone();
                    let _ = ctrl.dispatch(Action::OpenRightPanel {
                        panel: RightPanel::Notes {
                            scope_kind: sk.clone(),
                            scope_id: sid.clone(),
                        },
                    });
                } else {
                    let fallback_id = ctrl
                        .state
                        .chat
                        .channel_id
                        .clone()
                        .unwrap_or_else(|| "default".to_owned());
                    let _ = ctrl.dispatch(Action::OpenRightPanel {
                        panel: RightPanel::Notes {
                            scope_kind: "channel".to_owned(),
                            scope_id: fallback_id,
                        },
                    });
                }
            });
            patch_dom();
            if let Some((sk, sid)) = resolved_note_scope {
                wasm_net::spawn_list_notes(sk, sid, with_controller, patch_dom);
            }
            return;
        }
        if id == "btn-new-thread" {
            let active_channel = CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                let cid = ctrl.state.chat.channel_id.clone();
                let _ = ctrl.dispatch(Action::OpenRightPanel {
                    panel: RightPanel::Thread {
                        thread_id: "current".to_owned(),
                    },
                });
                cid
            });
            patch_dom();
            if let Some(cid) = active_channel {
                wasm_net::spawn_list_threads(cid, with_controller, patch_dom);
            }
            return;
        }
        if id == "btn-flyout-archived" {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.flyout_show_archived = !ctrl.flyout_show_archived;
            });
            patch_dom();
            return;
        }
        if let Some(filt) = btn.get_attribute("data-activity-filter") {
            CONTROLLER.with(|c| {
                c.borrow_mut().activity_filter = filt;
            });
            patch_dom();
            return;
        }
        if let Some(theme_val) = btn.get_attribute("data-set-theme") {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                match theme_val.as_str() {
                    "light" => {
                        ctrl.theme_preset = WebThemePreset::Light;
                        ctrl.state.active_theme = builtin_light();
                    }
                    "warm-light" => {
                        ctrl.theme_preset = WebThemePreset::WarmLight;
                        ctrl.state.active_theme = builtin_warm_light();
                    }
                    _ => {
                        ctrl.theme_preset = WebThemePreset::Dark;
                        ctrl.state.active_theme = builtin_dark();
                    }
                }
            });
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let _ = crate::customization_v2_ui::clear_theme_v2_cssom(&doc);
            }
            patch_dom();
            return;
        }
        if let Some(chat_act) = btn.get_attribute("data-chat-action")
            && let Some(cid) = btn.get_attribute("data-target-chat-id")
        {
            match chat_act.as_str() {
                "toggle_pin" => {
                    let next_pinned = CONTROLLER.with(|c| {
                        c.borrow()
                            .state
                            .navigation
                            .personal_chats
                            .iter()
                            .find(|ch| ch.chat_id == cid)
                            .map(|ch| !ch.pinned)
                            .unwrap_or(true)
                    });
                    wasm_net::spawn_patch_chat(
                        cid,
                        serde_json::json!({"pinned": next_pinned}).to_string(),
                        with_controller,
                        patch_dom,
                    );
                }
                "toggle_archive" => {
                    let next_arch = CONTROLLER.with(|c| {
                        c.borrow()
                            .state
                            .navigation
                            .personal_chats
                            .iter()
                            .find(|ch| ch.chat_id == cid)
                            .map(|ch| !ch.archived)
                            .unwrap_or(true)
                    });
                    wasm_net::spawn_patch_chat(
                        cid,
                        serde_json::json!({"archived": next_arch}).to_string(),
                        with_controller,
                        patch_dom,
                    );
                }
                "rename_open" => {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().renaming_chat_id = Some(cid);
                    });
                    patch_dom();
                }
                "delete_open" => {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().confirm_delete_chat_id = Some(cid);
                    });
                    patch_dom();
                }
                "delete_cancel" => {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().confirm_delete_chat_id = None;
                    });
                    patch_dom();
                }
                "delete_confirm" => {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().confirm_delete_chat_id = None;
                    });
                    wasm_net::spawn_delete_chat(cid, with_controller, patch_dom);
                }
                _ => {}
            }
            return;
        }
        if let Some(msg_id) = btn.get_attribute("data-branch-msg-id") {
            let ch_id = CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.state.navigation.right_panel = RightPanel::Thread {
                    thread_id: "current".to_owned(),
                };
                ctrl.state.chat.channel_id.clone()
            });
            patch_dom();
            if let Some(channel_id) = ch_id {
                let title = format!("Branch from {}", &msg_id[..msg_id.len().min(12)]);
                wasm_net::spawn_create_thread(
                    channel_id,
                    title,
                    Some(msg_id),
                    with_controller,
                    patch_dom,
                );
            }
            return;
        }
        if let Some(msg_id) = btn.get_attribute("data-propose-space-msg-id") {
            let ch_id = CONTROLLER.with(|c| c.borrow().state.chat.channel_id.clone());
            if let Some(channel_id) = ch_id {
                let name = format!("Space from {}", &msg_id[..msg_id.len().min(8)]);
                wasm_net::spawn_create_space_proposal(
                    channel_id,
                    msg_id,
                    name,
                    with_controller,
                    patch_dom,
                );
            }
            return;
        }
        if let Some(prop_id) = btn.get_attribute("data-accept-proposal") {
            wasm_net::spawn_accept_space_proposal(prop_id, with_controller, patch_dom);
            return;
        }
        if id == "btn-drawer" {
            CONTROLLER.with(|c| {
                c.borrow_mut().toggle_channel_drawer();
            });
            patch_dom();
            return;
        }
        if id == "btn-attach" {
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(input_el) = doc.get_element_by_id("v8-file-input")
                && let Ok(html_el) = input_el.dyn_into::<HtmlElement>()
            {
                html_el.click();
            }
            return;
        }
        if id == "btn-create-space" {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.new_space_form_open = !ctrl.new_space_form_open;
                if ctrl.new_space_form_open {
                    ctrl.new_channel_form_open = false;
                }
            });
            patch_dom();
            return;
        }
        if id == "btn-create-channel" {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.new_channel_form_open = !ctrl.new_channel_form_open;
                if ctrl.new_channel_form_open {
                    ctrl.new_space_form_open = false;
                }
            });
            patch_dom();
            return;
        }
        if id == "btn-new-chat" {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                let _ = ctrl.dispatch(Action::OpenHome);
                ctrl.state.navigation.history_overlay.is_open = false;
            });
            if let Some(win) = web_sys::window() {
                wasm_net::set_programmatic_hash(&win, "");
            }
            patch_dom();
            return;
        }
        if id == "btn-load-older" {
            let effects = CONTROLLER.with(|c| {
                let ctrl = c.borrow();
                if let Some(ch_id) = ctrl.state.chat.channel_id.clone() {
                    vec![Effect::FetchChannelMessages {
                        session_epoch: ctrl.state.session.scope.session_epoch,
                        channel_id: ch_id,
                        thread_id: ctrl.state.chat.thread_id.clone(),
                        before: ctrl.state.chat.cursor.before.clone(),
                        after: None,
                    }]
                } else {
                    Vec::new()
                }
            });
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            return;
        }
        if id == "btn-open-artifacts" {
            let scope_id = CONTROLLER.with(|c| {
                c.borrow()
                    .state
                    .chat
                    .channel_id
                    .clone()
                    .unwrap_or_else(|| "default".to_owned())
            });
            CONTROLLER.with(|c| {
                let _ = c.borrow_mut().dispatch(Action::OpenRightPanel {
                    panel: RightPanel::Artifacts {
                        scope_kind: "channel".to_owned(),
                        scope_id,
                    },
                });
            });
            patch_dom();
            wasm_net::spawn_refresh_artifacts(with_controller, patch_dom);
            return;
        }
        if id == "btn-open-runs" {
            CONTROLLER.with(|c| {
                let _ = c.borrow_mut().dispatch(Action::OpenRightPanel {
                    panel: RightPanel::RunsApprovals,
                });
            });
            patch_dom();
            wasm_net::spawn_refresh_activity(with_controller, patch_dom);
            return;
        }
        if id == "btn-open-observe" {
            CONTROLLER.with(|c| {
                let _ = c.borrow_mut().dispatch(Action::OpenRightPanel {
                    panel: RightPanel::BrowserObserve {
                        session_id: "observe".to_owned(),
                        task_id: "active".to_owned(),
                    },
                });
            });
            patch_dom();
            return;
        }
        if id == "btn-nav-activity" {
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut().dispatch(Action::OpenSection {
                    section: PrimarySection::Activity,
                })
            });
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            wasm_net::spawn_refresh_activity(with_controller, patch_dom);
            wasm_net::spawn_refresh_schedules(with_controller, patch_dom);
            return;
        }
        if id == "btn-nav-studio" {
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut().dispatch(Action::OpenSection {
                    section: PrimarySection::Studio,
                })
            });
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            wasm_net::spawn_refresh_studio(with_controller, patch_dom);
            return;
        }
        if id == "btn-nav-workspace" {
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut().dispatch(Action::OpenSection {
                    section: PrimarySection::Console,
                })
            });
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            return;
        }

        if let Some(ch_id) = btn.get_attribute("data-channel-id")
            && let Some(sp_id) = btn.get_attribute("data-space-id")
        {
            if let Some(win) = web_sys::window() {
                wasm_net::set_programmatic_hash(&win, &format!("#/space/{sp_id}/{ch_id}"));
            }
            let (effects, revoked_urls) = CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.selected_artifact_id = None;
                let urls = ctrl.object_urls.drain_for_revoke();
                let eff = ctrl.dispatch(Action::SelectChannel {
                    space_id: sp_id,
                    channel_id: ch_id,
                });
                (eff, urls)
            });
            wasm_net::revoke_object_urls(&revoked_urls);
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            return;
        }
        if let Some(sp_id) = btn.get_attribute("data-space-id") {
            if let Some(win) = web_sys::window() {
                wasm_net::set_programmatic_hash(&win, &format!("#/space/{sp_id}"));
            }
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut()
                    .dispatch(Action::SelectSpace { space_id: sp_id })
            });
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            return;
        }
        if let Some(chat_id) = btn.get_attribute("data-chat-id") {
            if let Some(win) = web_sys::window() {
                wasm_net::set_programmatic_hash(&win, &format!("#/chat/{chat_id}"));
            }
            let (effects, revoked_urls) = CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.state.navigation.history_overlay.is_open = false;
                ctrl.selected_artifact_id = None;
                let urls = ctrl.object_urls.drain_for_revoke();
                let ch_id = ctrl
                    .state
                    .navigation
                    .personal_chats
                    .iter()
                    .find(|x| x.chat_id == chat_id)
                    .map(|x| x.channel_id.clone())
                    .unwrap_or_else(|| format!("ch-{chat_id}"));
                let eff = ctrl.dispatch(Action::SelectPersonalChat {
                    chat_id,
                    channel_id: ch_id,
                });
                (eff, urls)
            });
            wasm_net::revoke_object_urls(&revoked_urls);
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            return;
        }
        if let Some(tab) = btn.get_attribute("data-panel-tab") {
            let panel = match tab.as_str() {
                "artifacts" => RightPanel::Artifacts {
                    scope_kind: "channel".to_owned(),
                    scope_id: "current".to_owned(),
                },
                "runs" => RightPanel::RunsApprovals,
                "observe" => RightPanel::BrowserObserve {
                    session_id: "observe".to_owned(),
                    task_id: "active".to_owned(),
                },
                "notes" => RightPanel::Notes {
                    scope_kind: "channel".to_owned(),
                    scope_id: "current".to_owned(),
                },
                "thread" => RightPanel::Thread {
                    thread_id: "current".to_owned(),
                },
                _ => RightPanel::Closed,
            };
            let is_artifacts = matches!(panel, RightPanel::Artifacts { .. });
            let is_runs = matches!(panel, RightPanel::RunsApprovals);
            let is_notes = matches!(panel, RightPanel::Notes { .. });
            let is_thread = matches!(panel, RightPanel::Thread { .. });
            let mut active_channel: Option<String> = None;
            let mut resolved_note_scope: Option<(String, String)> = None;
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                active_channel = ctrl.state.chat.channel_id.clone();
                if is_notes {
                    let kind = ctrl.note_scope_kind.clone();
                    resolved_note_scope = ctrl.resolve_note_scope(&kind);
                    if let Some((ref sk, ref sid)) = resolved_note_scope {
                        ctrl.note_scope_kind = sk.clone();
                        ctrl.note_scope_id = sid.clone();
                        let _ = ctrl.dispatch(Action::OpenRightPanel {
                            panel: RightPanel::Notes {
                                scope_kind: sk.clone(),
                                scope_id: sid.clone(),
                            },
                        });
                        return;
                    }
                }
                let _ = ctrl.dispatch(Action::OpenRightPanel { panel });
            });
            patch_dom();
            if is_artifacts {
                wasm_net::spawn_refresh_artifacts(with_controller, patch_dom);
            }
            if is_runs {
                wasm_net::spawn_refresh_activity(with_controller, patch_dom);
                wasm_net::spawn_list_watches(with_controller, patch_dom);
            }
            if is_thread && let Some(cid) = active_channel {
                wasm_net::spawn_list_threads(cid, with_controller, patch_dom);
            }
            if is_notes && let Some((sk, sid)) = resolved_note_scope {
                wasm_net::spawn_list_notes(sk, sid, with_controller, patch_dom);
            }
            return;
        }
        if let Some(decision) = btn.get_attribute("data-approval-decision")
            && let Some(approval_id) = btn.get_attribute("data-approval-id")
        {
            let t = now_ms();
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut().dispatch(Action::SubmitApprovalDecision {
                    approval_id: approval_id.clone(),
                    logical_op_id: format!("appr-{approval_id}"),
                    approved: decision == "approve",
                    now_ms: t,
                })
            });
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            return;
        }
        if btn.get_attribute("data-reconcile-approvals").is_some() {
            wasm_net::spawn_refresh_activity(with_controller, patch_dom);
            return;
        }
        if let Some(art_id) = btn.get_attribute("data-select-artifact") {
            CONTROLLER.with(|c| {
                c.borrow_mut().selected_artifact_id = Some(art_id);
            });
            patch_dom();
            return;
        }
        if let Some(art_id) = btn.get_attribute("data-download-artifact") {
            let name = btn
                .get_attribute("data-artifact-name")
                .unwrap_or_else(|| "artifact.bin".to_owned());
            let mime = btn
                .get_attribute("data-artifact-mime")
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            wasm_net::spawn_download_artifact_safe(art_id, name, mime, with_controller, patch_dom);
            return;
        }
        if id == "btn-studio-proposal" {
            wasm_net::spawn_studio_space_proposal(
                "Create a structured workspace proposal".to_owned(),
                with_controller,
                patch_dom,
            );
            return;
        }
        // R10-02: Platform 2.0 real DOM click delegation -> real async fetch calls
        if let Some(v2_action) = btn.get_attribute("data-v2-studio-action") {
            let prompt_from_dom = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.get_element_by_id("v2-studio-prompt-input"))
                .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
                .map(|inp| inp.value());
            let (prompt, base_rel, base_sha, cand_rel, cand_sha, cfg_rev) = CONTROLLER.with(|c| {
                let ctrl = c.borrow();
                let p = prompt_from_dom
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| ctrl.customization_v2.studio.prompt.clone());
                let rev = ctrl
                    .customization_v2
                    .manager
                    .head
                    .as_ref()
                    .map_or(1, |h| h.config_revision);
                (
                    p,
                    ctrl.customization_v2.studio.base_release_id.clone(),
                    ctrl.customization_v2
                        .studio
                        .expected_base_artifact_sha256
                        .clone(),
                    ctrl.customization_v2.studio.candidate_release_id.clone(),
                    ctrl.customization_v2
                        .studio
                        .candidate_artifact_sha256
                        .clone(),
                    rev,
                )
            });
            match v2_action.as_str() {
                "generate" => {
                    let final_prompt = if prompt.trim().is_empty() {
                        "Create a compact context meter widget".to_owned()
                    } else {
                        prompt
                    };
                    wasm_net::spawn_v2_studio_generate(
                        final_prompt,
                        "client-ui".to_owned(),
                        with_controller,
                        patch_dom,
                    );
                }
                "patch" => {
                    let b_rel = btn
                        .get_attribute("data-base-release")
                        .filter(|s| !s.is_empty())
                        .or(base_rel)
                        .unwrap_or_default();
                    let b_sha = btn
                        .get_attribute("data-base-sha")
                        .filter(|s| !s.is_empty())
                        .or(base_sha)
                        .unwrap_or_default();
                    if !b_rel.is_empty() && !b_sha.is_empty() {
                        wasm_net::spawn_v2_studio_patch(
                            b_rel,
                            b_sha,
                            prompt,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "approve" => {
                    let rid = btn
                        .get_attribute("data-release-id")
                        .filter(|s| !s.is_empty())
                        .or(cand_rel)
                        .unwrap_or_default();
                    let sha = btn
                        .get_attribute("data-v2-approve-sha")
                        .filter(|s| !s.is_empty() && s != "unverified")
                        .or(cand_sha)
                        .unwrap_or_default();
                    let caps = CONTROLLER.with(|c| {
                        c.borrow()
                            .customization_v2
                            .studio
                            .candidate_requested_capabilities
                            .clone()
                    });
                    if !rid.is_empty() && !sha.is_empty() {
                        wasm_net::spawn_v2_release_approve(
                            rid,
                            sha,
                            caps,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "activate" => {
                    let rid = btn
                        .get_attribute("data-release-id")
                        .filter(|s| !s.is_empty())
                        .or(cand_rel)
                        .unwrap_or_default();
                    let sha = btn
                        .get_attribute("data-v2-approve-sha")
                        .filter(|s| !s.is_empty() && s != "unverified")
                        .or(cand_sha)
                        .unwrap_or_default();
                    if !rid.is_empty() && !sha.is_empty() {
                        wasm_net::spawn_v2_release_activate(
                            rid,
                            sha,
                            cfg_rev,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(mgr_action) = btn.get_attribute("data-v2-mgr-action") {
            let ext_id = btn.get_attribute("data-v2-ext").filter(|s| !s.is_empty());
            let rel_id_attr = btn
                .get_attribute("data-release-id")
                .filter(|s| !s.is_empty());
            let (cfg_rev, rev_epoch, device_id, safe_active, inst_info) = CONTROLLER.with(|c| {
                let ctrl = c.borrow();
                let rev = ctrl
                    .customization_v2
                    .manager
                    .head
                    .as_ref()
                    .map_or(1, |h| h.config_revision);
                let epoch = ctrl
                    .customization_v2
                    .manager
                    .head
                    .as_ref()
                    .map_or(1, |h| h.revocation_epoch);
                let info = ext_id.as_deref().and_then(|eid| {
                    ctrl.customization_v2
                        .manager
                        .installations
                        .iter()
                        .find(|i| i.extension_id == eid)
                        .map(|i| (i.enabled, i.active_release_id.clone()))
                });
                (
                    rev,
                    epoch,
                    ctrl.customization_v2.device_id.clone(),
                    ctrl.customization_v2.safe_mode.safe_mode_active,
                    info,
                )
            });
            match mgr_action.as_str() {
                "sync" => {
                    wasm_net::spawn_v2_sync_device(
                        device_id,
                        cfg_rev,
                        rev_epoch,
                        safe_active,
                        with_controller,
                        patch_dom,
                    );
                }
                "promote-lkg" | "promote_lkg" => {
                    wasm_net::spawn_v2_promote_lkg(cfg_rev, with_controller, patch_dom);
                }
                "rollback" => {
                    wasm_net::spawn_v2_rollback(true, cfg_rev, with_controller, patch_dom);
                }
                "toggle" | "disable" => {
                    if let Some(eid) = ext_id {
                        let currently_enabled = inst_info.as_ref().is_none_or(|(en, _)| *en);
                        if currently_enabled || mgr_action == "disable" {
                            wasm_net::spawn_v2_extension_disable(
                                eid,
                                cfg_rev,
                                with_controller,
                                patch_dom,
                            );
                        } else if let Some(rid) =
                            rel_id_attr.or_else(|| inst_info.and_then(|(_, r)| r))
                        {
                            let sha = CONTROLLER.with(|c| {
                                c.borrow()
                                    .customization_v2
                                    .resolve_extension_artifact_sha256(&eid, Some(&rid))
                            });
                            if let Some(sha) = sha {
                                wasm_net::spawn_v2_release_activate(
                                    rid,
                                    sha,
                                    cfg_rev,
                                    with_controller,
                                    patch_dom,
                                );
                            } else {
                                CONTROLLER.with(|c| {
                                    c.borrow_mut().customization_v2.fail_pending(&format!(
                                        "Cannot re-enable '{eid}': missing verified artifactSha256 for release '{rid}'"
                                    ));
                                });
                                patch_dom();
                            }
                        }
                    }
                }
                "quarantine" => {
                    if let Some(eid) = ext_id {
                        wasm_net::spawn_v2_extension_quarantine(
                            eid,
                            "Operator quarantine from Extension Manager".to_owned(),
                            cfg_rev,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "revoke" => {
                    let rid = rel_id_attr.or_else(|| inst_info.and_then(|(_, r)| r));
                    if let Some(rid) = rid {
                        wasm_net::spawn_v2_release_revoke(
                            rid,
                            "Operator revoke from Extension Manager".to_owned(),
                            cfg_rev,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "install-pkg" | "install_pkg" => {
                    if let Some(pkg_id) = btn.get_attribute("data-pkg-id").filter(|s| !s.is_empty())
                    {
                        wasm_net::spawn_v2_marketplace_install(pkg_id, with_controller, patch_dom);
                    }
                }
                "uninstall" => {
                    if let Some(eid) = ext_id {
                        let force = btn.get_attribute("data-v2-force").as_deref() == Some("true");
                        wasm_net::spawn_v2_extension_uninstall(
                            eid,
                            true,
                            force,
                            cfg_rev,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "marketplace-list" | "marketplace_list" => {
                    let vis = btn
                        .get_attribute("data-v2-visibility")
                        .filter(|s| !s.is_empty());
                    wasm_net::spawn_v2_marketplace_list(vis, with_controller, patch_dom);
                }
                "marketplace-publish" | "marketplace_publish" => {
                    if let Some(rid) = rel_id_attr.or_else(|| inst_info.and_then(|(_, r)| r)) {
                        let vis = btn
                            .get_attribute("data-v2-visibility")
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "workspace".to_owned());
                        let lic = btn
                            .get_attribute("data-v2-license")
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "MIT".to_owned());
                        wasm_net::spawn_v2_marketplace_publish(
                            rid,
                            vis,
                            lic,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "kv-list" | "kv_list" => {
                    if let Some(eid) = ext_id {
                        wasm_net::spawn_v2_kv_list(eid, with_controller, patch_dom);
                    }
                }
                "kv-get" | "kv_get" => {
                    if let (Some(eid), Some(k)) = (
                        ext_id,
                        btn.get_attribute("data-v2-kv-key")
                            .filter(|s| !s.is_empty()),
                    ) {
                        wasm_net::spawn_v2_kv_get(eid, k, with_controller, patch_dom);
                    }
                }
                "kv-put" | "kv_put" => {
                    if let (Some(eid), Some(k)) = (
                        ext_id,
                        btn.get_attribute("data-v2-kv-key")
                            .filter(|s| !s.is_empty()),
                    ) {
                        let raw_val = btn.get_attribute("data-v2-kv-value").unwrap_or_default();
                        let val = serde_json::from_str::<serde_json::Value>(&raw_val)
                            .unwrap_or(serde_json::Value::String(raw_val));
                        wasm_net::spawn_v2_kv_put(eid, k, val, with_controller, patch_dom);
                    }
                }
                "kv-delete" | "kv_delete" => {
                    if let (Some(eid), Some(k)) = (
                        ext_id,
                        btn.get_attribute("data-v2-kv-key")
                            .filter(|s| !s.is_empty()),
                    ) {
                        wasm_net::spawn_v2_kv_delete(eid, k, with_controller, patch_dom);
                    }
                }
                "release-export" | "release_export" => {
                    if let Some(rid) = rel_id_attr.or_else(|| inst_info.and_then(|(_, r)| r)) {
                        wasm_net::spawn_v2_release_export(rid, with_controller, patch_dom);
                    }
                }
                "release-import" | "release_import" => {
                    let raw = btn
                        .get_attribute("data-v2-bundle-json")
                        .unwrap_or_else(|| "{}".to_owned());
                    if let Ok(bundle) = serde_json::from_str::<serde_json::Value>(&raw) {
                        wasm_net::spawn_v2_release_import(bundle, with_controller, patch_dom);
                    }
                }
                "compose-preview" | "compose_preview" => {
                    let rids = rel_id_attr
                        .or_else(|| inst_info.and_then(|(_, r)| r))
                        .into_iter()
                        .collect();
                    wasm_net::spawn_v2_compose_preview(rids, with_controller, patch_dom);
                }
                "capabilities-reconcile" | "capabilities_reconcile" => {
                    if let Some(eid) = ext_id {
                        let op_id = btn.get_attribute("data-v2-op-id").filter(|s| !s.is_empty());
                        wasm_net::spawn_v2_capabilities_reconcile(
                            eid,
                            op_id,
                            with_controller,
                            patch_dom,
                        );
                    }
                }
                "reference-extensions" | "reference_extensions" => {
                    wasm_net::spawn_v2_reference_extensions(with_controller, patch_dom);
                }
                "releases-list" | "releases_list" => {
                    wasm_net::spawn_v2_releases_list(ext_id, with_controller, patch_dom);
                }
                "releases-create" | "releases_create" => {
                    let raw = btn
                        .get_attribute("data-v2-release-json")
                        .unwrap_or_else(|| "{}".to_owned());
                    if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&raw) {
                        wasm_net::spawn_v2_releases_create(payload, with_controller, patch_dom);
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(safe_action) = btn.get_attribute("data-v2-safe-action") {
            match safe_action.as_str() {
                "rollback-lkg" | "rollback_lkg" => {
                    let cfg_rev = CONTROLLER.with(|c| {
                        c.borrow()
                            .customization_v2
                            .manager
                            .head
                            .as_ref()
                            .map_or(1, |h| h.config_revision)
                    });
                    wasm_net::spawn_v2_rollback(true, cfg_rev, with_controller, patch_dom);
                }
                other => {
                    CONTROLLER.with(|c| {
                        let _ = c
                            .borrow_mut()
                            .customization_v2
                            .handle_safe_mode_action(other);
                    });
                    patch_dom();
                }
            }
            return;
        }
        if let Some(bisect_action) = btn.get_attribute("data-v2-bisect-action") {
            CONTROLLER.with(|c| {
                let _ = c
                    .borrow_mut()
                    .customization_v2
                    .handle_bisect_action(&bisect_action);
            });
            patch_dom();
            return;
        }
        if btn.get_attribute("data-v2-confirm-approve").is_some() {
            let expected_gen = btn
                .get_attribute("data-confirmation-generation")
                .and_then(|s| s.parse::<u64>().ok());
            wasm_net::spawn_v2_capability_confirm_and_execute(
                expected_gen,
                with_controller,
                patch_dom,
            );
            return;
        }
        if btn.get_attribute("data-v2-confirm-cancel").is_some() {
            CONTROLLER.with(|c| {
                c.borrow_mut()
                    .customization_v2
                    .cancel_pending_confirmation();
            });
            patch_dom();
            return;
        }
        if btn
            .get_attribute("data-v2-reconcile-capability-receipt")
            .is_some()
        {
            let logical_op_id = btn.get_attribute("data-logical-op-id").unwrap_or_default();
            let operation_key = btn.get_attribute("data-operation-key").unwrap_or_default();
            let extension_id = btn.get_attribute("data-extension-id").unwrap_or_default();
            wasm_net::spawn_v2_capability_receipt_lookup(
                logical_op_id,
                operation_key,
                extension_id,
                with_controller,
                patch_dom,
            );
            return;
        }
        if let Some(recover_ext_id) = btn.get_attribute("data-v2-watchdog-recover") {
            CONTROLLER.with(|c| {
                let _ = c
                    .borrow_mut()
                    .customization_v2
                    .recover_quarantined_extension(&recover_ext_id);
            });
            patch_dom();
            return;
        }
        if let Some(cap_action) = btn
            .get_attribute("data-v2-action-id")
            .or_else(|| btn.get_attribute("data-v2-ext-action"))
            .or_else(|| btn.get_attribute("data-v2-slot-action"))
            .or_else(|| btn.get_attribute("data-v2-action"))
            .or_else(|| btn.get_attribute("data-v2-capability"))
            .or_else(|| {
                if btn.get_attribute("data-ext-id").is_some()
                    || btn.get_attribute("data-v2-ext").is_some()
                    || btn.get_attribute("data-v2-extension-id").is_some()
                {
                    btn.get_attribute("data-action")
                } else {
                    None
                }
            })
        {
            // Ignore clicks on declarative input/select/textarea controls (handled by input/change)
            // and let `<button type="submit">` inside a declarative `<form>` route once via submit.
            let tag = btn.tag_name().to_ascii_lowercase();
            if matches!(tag.as_str(), "input" | "select" | "textarea" | "form") {
                return;
            }
            if tag == "button"
                && btn.get_attribute("type").as_deref() == Some("submit")
                && btn
                    .closest("form.cui-form, form[data-v2-surface-id]")
                    .ok()
                    .flatten()
                    .is_some()
            {
                return;
            }
            dispatch_v2_declarative_action(&btn, &cap_action);
            return;
        }
        if let Some(action) = btn.get_attribute("data-studio-action")
            && let Some(release_id) = btn.get_attribute("data-release-id")
        {
            let sha = btn
                .get_attribute("data-artifact-sha")
                .filter(|s| !s.is_empty());
            wasm_net::spawn_studio_release_action(
                release_id,
                action,
                sha,
                with_controller,
                patch_dom,
            );
            return;
        }
        if let Some(task_id) = btn.get_attribute("data-cancel-task") {
            wasm_net::spawn_cancel_task(task_id, with_controller, patch_dom);
            return;
        }
        if let Some(tid) = btn.get_attribute("data-select-thread") {
            CONTROLLER.with(|c| {
                browser_executor::select_thread(&mut c.borrow_mut(), &tid);
            });
            patch_dom();
            wasm_net::spawn_list_thread_messages(tid, with_controller, patch_dom);
            return;
        }
        if btn.get_attribute("data-return-parent-channel").is_some() {
            CONTROLLER.with(|c| {
                browser_executor::return_to_parent_channel(&mut c.borrow_mut());
            });
            patch_dom();
            return;
        }
        if let Some(tid) = btn.get_attribute("data-reload-thread-history") {
            wasm_net::spawn_list_thread_messages(tid, with_controller, patch_dom);
            return;
        }
        if let Some(scope_kind) = btn.get_attribute("data-note-scope") {
            let mut target_scope: Option<(String, String)> = None;
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                if let Some((sk, sid)) = ctrl.resolve_note_scope(&scope_kind) {
                    ctrl.note_scope_kind = sk.clone();
                    ctrl.note_scope_id = sid.clone();
                    ctrl.selected_note_id = None;
                    ctrl.confirm_delete_note_id = None;
                    target_scope = Some((sk, sid));
                } else {
                    ctrl.note_error = Some(format!("No active {scope_kind} scope selected."));
                }
            });
            patch_dom();
            if let Some((sk, sid)) = target_scope {
                wasm_net::spawn_list_notes(sk, sid, with_controller, patch_dom);
            }
            return;
        }
        if btn.get_attribute("data-reload-notes").is_some() {
            let mut target_scope: Option<(String, String)> = None;
            CONTROLLER.with(|c| {
                let ctrl = c.borrow();
                if !ctrl.note_scope_id.is_empty() {
                    target_scope = Some((ctrl.note_scope_kind.clone(), ctrl.note_scope_id.clone()));
                }
            });
            if let Some((sk, sid)) = target_scope {
                wasm_net::spawn_list_notes(sk, sid, with_controller, patch_dom);
            }
            return;
        }
        if let Some(note_id) = btn.get_attribute("data-select-note") {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.selected_note_id = Some(note_id);
                ctrl.confirm_delete_note_id = None;
                ctrl.note_conflict_message = None;
            });
            patch_dom();
            return;
        }
        if let Some(note_id) = btn.get_attribute("data-request-delete-note") {
            CONTROLLER.with(|c| {
                c.borrow_mut().confirm_delete_note_id = Some(note_id);
            });
            patch_dom();
            return;
        }
        if btn.get_attribute("data-cancel-delete-note").is_some() {
            CONTROLLER.with(|c| {
                c.borrow_mut().confirm_delete_note_id = None;
            });
            patch_dom();
            return;
        }
        if let Some(note_id) = btn.get_attribute("data-confirm-delete-note") {
            wasm_net::spawn_delete_note(note_id, with_controller, patch_dom);
            return;
        }
        if let Some(action) = btn.get_attribute("data-watch-action")
            && let Some(watch_id) = btn.get_attribute("data-watch-id")
        {
            wasm_net::spawn_control_watch(
                watch_id.clone(),
                action.clone(),
                with_controller,
                patch_dom,
            );
            return;
        }
        if let Some(watch_id) = btn.get_attribute("data-delete-watch") {
            wasm_net::spawn_delete_watch(watch_id, with_controller, patch_dom);
            return;
        }
        if let Some(sec_str) = btn.get_attribute("data-workspace-hub-section") {
            let changed =
                CONTROLLER.with(|c| c.borrow_mut().select_workspace_hub_section_str(&sec_str));
            if changed {
                patch_dom();
                wasm_net::spawn_refresh_workspace_hub_domains(with_controller, patch_dom);
            }
            return;
        }
        if let Some(loc_str) = btn.get_attribute("data-workspace-hub-locale") {
            let changed =
                CONTROLLER.with(|c| c.borrow_mut().set_workspace_hub_locale_str(&loc_str));
            if changed {
                patch_dom();
            }
            return;
        }
        if let Some(action_kind) = btn.get_attribute("data-workspace-hub-action") {
            if btn.tag_name().eq_ignore_ascii_case("form") {
                return;
            }
            let payload = btn.get_attribute("data-workspace-hub-payload");
            match workspace_hub::parse_workspace_hub_action_from_dom(
                &action_kind,
                payload.as_deref(),
                &BTreeMap::new(),
            ) {
                Ok(action) => {
                    wasm_net::spawn_workspace_hub_action(action, with_controller, patch_dom);
                }
                Err(err) => {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().workspace_hub_domains.action_state =
                            client_view_model::WorkspaceActionState::Failed { detail: err };
                    });
                    patch_dom();
                }
            }
            return;
        }
        if let Some(subtab_str) = btn.get_attribute("data-studio-subtab") {
            if let Some(subtab) = StudioSubTab::parse(&subtab_str) {
                CONTROLLER.with(|c| {
                    c.borrow_mut().studio_subtab = subtab;
                });
                patch_dom();
                if matches!(subtab, StudioSubTab::Marketplace | StudioSubTab::Mcp) {
                    wasm_net::spawn_refresh_marketplace(with_controller, patch_dom);
                }
            }
            return;
        }
        if let Some(tab_str) = btn.get_attribute("data-workspace-tab") {
            if let Some(tab) = client_core::WorkspaceTab::parse(&tab_str) {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    ctrl.state.workspace.active_tab = tab;
                    ctrl.state.workspace.bump_request_generation();
                    ctrl.state.workspace.pending_confirmation = None;
                });
                patch_dom();
                match tab {
                    client_core::WorkspaceTab::Settings => {
                        wasm_net::spawn_refresh_workspace_settings(with_controller, patch_dom);
                    }
                    client_core::WorkspaceTab::Console => {
                        wasm_net::spawn_refresh_console_subtab(with_controller, patch_dom);
                    }
                    client_core::WorkspaceTab::Marketplace
                    | client_core::WorkspaceTab::Installed => {
                        wasm_net::spawn_refresh_marketplace(with_controller, patch_dom);
                    }
                    client_core::WorkspaceTab::Multimodal => {
                        wasm_net::spawn_refresh_console_subtab(with_controller, patch_dom);
                    }
                }
            }
            return;
        }
        if let Some(sec_str) = btn.get_attribute("data-settings-section-tab") {
            if let Some(sec) = client_core::SettingsSectionId::parse(&sec_str) {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    ctrl.state.workspace.admin_users.last_temp_username = None;
                    ctrl.state.workspace.admin_users.last_temp_password = None;
                    ctrl.select_settings_section(sec);
                });
                patch_dom();
                if matches!(
                    sec,
                    client_core::SettingsSectionId::General
                        | client_core::SettingsSectionId::Account
                        | client_core::SettingsSectionId::Users
                ) {
                    wasm_net::spawn_refresh_workspace_settings(with_controller, patch_dom);
                } else if matches!(
                    sec,
                    client_core::SettingsSectionId::AiConnections
                        | client_core::SettingsSectionId::AiModels
                ) {
                    wasm_net::spawn_refresh_ai_connections(with_controller, patch_dom);
                    if sec == client_core::SettingsSectionId::AiConnections {
                        wasm_net::spawn_probe_codex_bridge(with_controller, patch_dom);
                    } else if sec == client_core::SettingsSectionId::AiModels {
                        wasm_net::spawn_local_embedding_model_action(
                            "refresh".to_owned(),
                            String::new(),
                            with_controller,
                            patch_dom,
                        );
                    }
                }
            }
            return;
        }
        if let Some(cat_str) = btn.get_attribute("data-ai-category") {
            CONTROLLER.with(|c| {
                c.borrow_mut()
                    .state
                    .workspace
                    .ai_connections
                    .select_category(&cat_str);
            });
            patch_dom();
            return;
        }
        if let Some(ai_action) = btn.get_attribute("data-ai-action") {
            let conn_id = btn.get_attribute("data-ai-conn-id");
            let field_id = btn.get_attribute("data-ai-field-id");
            match ai_action.as_str() {
                "cancel-form" => {
                    CONTROLLER.with(|c| {
                        let _ = c.borrow_mut().dispatch(Action::AiClearForm);
                    });
                    patch_dom();
                }
                "verify" => {
                    if let Some(cid) = conn_id {
                        wasm_net::spawn_verify_ai_connection(cid, with_controller, patch_dom);
                    }
                }
                "edit" => {
                    if let Some(cid) = conn_id.as_deref() {
                        CONTROLLER.with(|c| {
                            c.borrow_mut()
                                .state
                                .workspace
                                .ai_connections
                                .begin_edit_connection(cid);
                        });
                        patch_dom();
                    }
                }
                "rotate" => {
                    if let Some(cid) = conn_id {
                        CONTROLLER.with(|c| {
                            let ai = &mut c.borrow_mut().state.workspace.ai_connections;
                            ai.begin_edit_connection(&cid);
                            ai.rotating_connection_id = Some(cid);
                            ai.status_message = Some(
                                "新しい秘密キーを入力し、「キーを交換」を押してください。"
                                    .to_owned(),
                            );
                        });
                        patch_dom();
                    }
                }
                "rotate-secret" => {
                    if let Some(cid) = conn_id {
                        let fid = field_id.unwrap_or_else(|| "apiKey".to_owned());
                        let mut dom_secret = String::new();
                        if let Some(doc) = web_sys::window().and_then(|w| w.document())
                            && let Some(el) = doc.get_element_by_id(&format!("v8-ai-field-{fid}"))
                            && let Ok(inp) = el.dyn_into::<HtmlInputElement>()
                        {
                            dom_secret = inp.value();
                            inp.set_value("");
                        }
                        let (secret, expected_gen) = CONTROLLER.with(|c| {
                            let ai = &mut c.borrow_mut().state.workspace.ai_connections;
                            let state_secret =
                                ai.form_values.get(&fid).cloned().unwrap_or_default();
                            ai.clear_transient_secrets();
                            let effective = if !dom_secret.trim().is_empty() {
                                dom_secret.trim().to_owned()
                            } else {
                                state_secret.trim().to_owned()
                            };
                            let generation = ai
                                .connections
                                .iter()
                                .find(|conn| conn.id == cid)
                                .map(|conn| conn.secret_generation)
                                .unwrap_or(1);
                            (effective, generation)
                        });
                        if secret.is_empty() {
                            CONTROLLER.with(|c| {
                                c.borrow_mut().state.workspace.ai_connections.status_message =
                                    Some("交換する新しい秘密キーを入力してください。".to_owned());
                            });
                            patch_dom();
                        } else {
                            wasm_net::spawn_rotate_ai_connection_secret(
                                cid,
                                expected_gen,
                                secret,
                                with_controller,
                                patch_dom,
                            );
                        }
                    }
                }
                "delete" | "delete-secret" => {
                    if let Some(cid) = conn_id {
                        wasm_net::spawn_delete_ai_connection(cid, with_controller, patch_dom);
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(codex_action) = btn.get_attribute("data-ai-codex-action") {
            match codex_action.as_str() {
                "start-import" => {
                    CONTROLLER.with(|c| {
                        let ai = &mut c.borrow_mut().state.workspace.ai_connections;
                        ai.codex_reconnect_connection_id = None;
                        ai.codex_reconnect_generation = None;
                    });
                    wasm_net::spawn_inspect_codex_for_import(false, with_controller, patch_dom);
                }
                "confirm-import" => {
                    wasm_net::spawn_confirm_codex_import(with_controller, patch_dom);
                }
                "cancel-import" => {
                    CONTROLLER.with(|c| {
                        let _ = c.borrow_mut().dispatch(Action::AiSetCodexConsentPending {
                            pending: false,
                            target_server: None,
                            target_user: None,
                            will_replace: false,
                        });
                    });
                    patch_dom();
                }
                _ => {}
            }
            return;
        }
        if let Some(cli_action) = btn.get_attribute("data-ai-cli-action") {
            let cli_id = btn.get_attribute("data-cli-conn-id");
            match cli_action.as_str() {
                "reconnect" => {
                    CONTROLLER.with(|c| {
                        let ai = &mut c.borrow_mut().state.workspace.ai_connections;
                        let selected_id =
                            cli_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
                        let matched_gen = selected_id.and_then(|id| {
                            ai.cli_connections
                                .iter()
                                .find(|cli| cli.id == id)
                                .map(|cli| cli.secret_generation)
                        });
                        ai.codex_reconnect_connection_id = selected_id.map(str::to_owned);
                        ai.codex_reconnect_generation = matched_gen;
                    });
                    wasm_net::spawn_inspect_codex_for_import(true, with_controller, patch_dom);
                }
                "disconnect" => {
                    if let Some(cid) = cli_id {
                        wasm_net::spawn_disconnect_cli_connection(cid, with_controller, patch_dom);
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(models_action) = btn.get_attribute("data-ai-models-action") {
            if models_action == "sync" {
                let conn_id = btn
                    .get_attribute("data-ai-conn-id")
                    .filter(|s| !s.trim().is_empty());
                wasm_net::spawn_sync_ai_models(conn_id, with_controller, patch_dom);
            }
            return;
        }
        if let Some(model_action) = btn.get_attribute("data-ai-model-action") {
            if model_action == "reset-override" {
                let conn_id = btn.get_attribute("data-ai-conn-id").unwrap_or_default();
                let model_id = btn.get_attribute("data-ai-model-id").unwrap_or_default();
                if !conn_id.trim().is_empty() && !model_id.trim().is_empty() {
                    wasm_net::spawn_reset_ai_model_override(
                        conn_id,
                        model_id,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if let Some(sub_str) = btn.get_attribute("data-console-subtab") {
            if let Some(sub) = client_core::ConsoleSubTab::parse(&sub_str) {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    ctrl.state.workspace.active_console_sub_tab = sub;
                    ctrl.state.workspace.bump_request_generation();
                    ctrl.state.workspace.pending_confirmation = None;
                });
                patch_dom();
                wasm_net::spawn_refresh_console_subtab(with_controller, patch_dom);
            }
            return;
        }
        if let Some(local_id) = btn.get_attribute("data-remove-attachment") {
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut().dispatch(Action::RemoveAttachmentDraft {
                    local_id: local_id.clone(),
                })
            });
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
            patch_dom();
            return;
        }
        if btn.get_attribute("data-hub-collapse-toggle").is_some() {
            ev.prevent_default();
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.workspace_hub_expanded = !ctrl.workspace_hub_expanded;
            });
            patch_dom();
            return;
        }
        if let Some(rule_id) = btn.get_attribute("data-ai-allowlist-delete") {
            wasm_net::spawn_delete_ai_local_allowlist_rule(rule_id, with_controller, patch_dom);
            return;
        }
        if let Some(sched_action) = btn.get_attribute("data-schedule-action") {
            if sched_action == "refresh" {
                wasm_net::spawn_refresh_schedules(with_controller, patch_dom);
            } else if let Some(sched_id) = btn.get_attribute("data-schedule-id") {
                wasm_net::spawn_schedule_action(sched_id, sched_action, with_controller, patch_dom);
            }
            return;
        }
        if let Some(emb_action) = btn.get_attribute("data-embedding-model-action") {
            let model_id = btn
                .get_attribute("data-embedding-model-id")
                .unwrap_or_default();
            if emb_action != "refresh" && model_id.trim().is_empty() {
                return;
            }
            if emb_action == "delete" {
                let confirmed = web_sys::window()
                    .and_then(|w| {
                        w.confirm_with_message(&format!(
                            "ローカル Embedding モデル「{model_id}」をサーバーのキャッシュから削除します。よろしいですか？"
                        ))
                        .ok()
                    })
                    .unwrap_or(false);
                if !confirmed {
                    return;
                }
            }
            wasm_net::spawn_local_embedding_model_action(
                emb_action,
                model_id,
                with_controller,
                patch_dom,
            );
            return;
        }
        if let Some(upd_action) = btn.get_attribute("data-system-update-action") {
            if upd_action == "apply" {
                let confirmed = web_sys::window()
                    .and_then(|w| {
                        w.confirm_with_message(
                            "バックエンドのアップデートを開始します（事前バックアップ後にサーバーが一時再起動します）。続行しますか？",
                        )
                        .ok()
                    })
                    .unwrap_or(false);
                if !confirmed {
                    return;
                }
            }
            wasm_net::spawn_system_update_action(upd_action, with_controller, patch_dom);
            return;
        }
        if let Some(acc_action) = btn.get_attribute("data-account-action") {
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                match acc_action.as_str() {
                    "save-profile" => {
                        let val = doc
                            .get_element_by_id("v8-account-display-name")
                            .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                            .map(|i| i.value())
                            .unwrap_or_default();
                        wasm_net::spawn_account_save_profile(val, with_controller, patch_dom);
                    }
                    "change-password" => {
                        let cur_pw = doc
                            .get_element_by_id("v8-account-current-pw")
                            .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                            .map(|i| i.value())
                            .unwrap_or_default();
                        let new_pw = doc
                            .get_element_by_id("v8-account-new-pw")
                            .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                            .map(|i| i.value())
                            .unwrap_or_default();
                        let confirm_pw = doc
                            .get_element_by_id("v8-account-confirm-pw")
                            .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                            .map(|i| i.value())
                            .unwrap_or_default();
                        if cur_pw.is_empty() || new_pw.len() < 8 {
                            CONTROLLER.with(|c| {
                                let mut ctrl = c.borrow_mut();
                                ctrl.state.workspace.account.feedback = Some(
                                    "現在のパスワードと 8 文字以上の新しいパスワードを入力してください。"
                                        .to_owned(),
                                );
                                ctrl.state.workspace.account.feedback_is_error = true;
                            });
                            patch_dom();
                            return;
                        }
                        if new_pw != confirm_pw {
                            CONTROLLER.with(|c| {
                                let mut ctrl = c.borrow_mut();
                                ctrl.state.workspace.account.feedback = Some(
                                    "新しいパスワードと確認用パスワードが一致しません。".to_owned(),
                                );
                                ctrl.state.workspace.account.feedback_is_error = true;
                            });
                            patch_dom();
                            return;
                        }
                        wasm_net::spawn_account_change_password(
                            cur_pw,
                            new_pw,
                            with_controller,
                            patch_dom,
                        );
                    }
                    _ => {}
                }
            }
            return;
        }
        if let Some(sid) = btn.get_attribute("data-account-session-revoke") {
            wasm_net::spawn_account_revoke_session(sid, with_controller, patch_dom);
            return;
        }
        if let Some(adm_action) = btn.get_attribute("data-admin-user-action") {
            if adm_action == "dismiss-temp-pw" {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    ctrl.state.workspace.admin_users.last_temp_username = None;
                    ctrl.state.workspace.admin_users.last_temp_password = None;
                });
                patch_dom();
                return;
            }
            if adm_action == "create"
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
            {
                let uname = doc
                    .get_element_by_id("v8-admin-new-username")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value().trim().to_owned())
                    .unwrap_or_default();
                if uname.len() < 2 {
                    CONTROLLER.with(|c| {
                        let mut ctrl = c.borrow_mut();
                        ctrl.state.workspace.admin_users.feedback =
                            Some("ユーザー名は 2 文字以上で入力してください。".to_owned());
                        ctrl.state.workspace.admin_users.feedback_is_error = true;
                    });
                    patch_dom();
                    return;
                }
                let dname = doc
                    .get_element_by_id("v8-admin-new-display")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value())
                    .unwrap_or_default();
                let role = doc
                    .get_element_by_id("v8-admin-new-role")
                    .and_then(|e| js_sys::Reflect::get(&e, &"value".into()).ok())
                    .and_then(|v| v.as_string())
                    .unwrap_or_else(|| "member".to_owned());
                wasm_net::spawn_admin_create_user(uname, dname, role, with_controller, patch_dom);
            }
            return;
        }
        if let Some(next_role) = btn.get_attribute("data-admin-user-role")
            && let Some(uid) = btn.get_attribute("data-target-user-id")
        {
            let uname = btn
                .get_attribute("data-target-username")
                .unwrap_or_default();
            let confirmed = web_sys::window()
                .and_then(|w| {
                    w.confirm_with_message(&format!(
                        "ユーザー {uname} のロールを {next_role} に変更しますか？"
                    ))
                    .ok()
                })
                .unwrap_or(false);
            if !confirmed {
                return;
            }
            wasm_net::spawn_admin_update_user(
                uid,
                Some(next_role),
                None,
                with_controller,
                patch_dom,
            );
            return;
        }
        if let Some(toggle_val) = btn.get_attribute("data-admin-user-toggle-disabled")
            && let Some(uid) = btn.get_attribute("data-target-user-id")
        {
            let disabled = toggle_val == "true";
            let uname = btn
                .get_attribute("data-target-username")
                .unwrap_or_default();
            let verb = if disabled {
                "無効化（全セッション・トークン失効）"
            } else {
                "再有効化"
            };
            let confirmed = web_sys::window()
                .and_then(|w| {
                    w.confirm_with_message(&format!("ユーザー {uname} を{verb}しますか？"))
                        .ok()
                })
                .unwrap_or(false);
            if !confirmed {
                return;
            }
            wasm_net::spawn_admin_update_user(
                uid,
                None,
                Some(disabled),
                with_controller,
                patch_dom,
            );
            return;
        }
        if btn.get_attribute("data-admin-user-reset-pw").is_some()
            && let Some(uid) = btn.get_attribute("data-target-user-id")
        {
            let uname = btn
                .get_attribute("data-target-username")
                .unwrap_or_default();
            let confirmed = web_sys::window()
                .and_then(|w| {
                    w.confirm_with_message(&format!(
                        "ユーザー {uname} のパスワードを強制リセットし、既存のセッションとAPIトークンを失効しますか？"
                    ))
                    .ok()
                })
                .unwrap_or(false);
            if !confirmed {
                return;
            }
            wasm_net::spawn_admin_reset_password(uid, uname, with_controller, patch_dom);
            return;
        }
        if let Some(refresh_kind) = btn.get_attribute("data-workspace-refresh") {
            match refresh_kind.as_str() {
                "settings" => {
                    wasm_net::spawn_refresh_workspace_settings(with_controller, patch_dom)
                }
                "ai-connections" => {
                    wasm_net::spawn_refresh_ai_connections(with_controller, patch_dom)
                }
                "console" => wasm_net::spawn_refresh_console_subtab(with_controller, patch_dom),
                "marketplace" => wasm_net::spawn_refresh_marketplace(with_controller, patch_dom),
                _ => {}
            }
            return;
        }
        if btn
            .get_attribute("data-workspace-emergency-reset")
            .is_some()
        {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.state
                    .workspace
                    .safe_start
                    .trigger_emergency_reset("user_reset_button");
                ctrl.theme_preset = WebThemePreset::Dark;
                ctrl.state.active_theme = builtin_dark();
            });
            patch_dom();
            return;
        }
        if let Some(action) = btn.get_attribute("data-console-task-action")
            && let Some(task_id) = btn.get_attribute("data-task-id")
        {
            wasm_net::spawn_console_task_action(
                task_id,
                action,
                String::new(),
                with_controller,
                patch_dom,
            );
            return;
        }
        if btn.get_attribute("data-console-device-estop").is_some() {
            wasm_net::spawn_device_emergency_stop(with_controller, patch_dom);
            return;
        }
        if btn
            .get_attribute("data-console-reconcile-unresolved")
            .is_some()
            || btn.id() == "v8-reconcile-unresolved-btn"
        {
            wasm_net::spawn_reconcile_unresolved_operations(with_controller, patch_dom);
            return;
        }
        if btn.get_attribute("data-ws-confirm-cancel").is_some() {
            CONTROLLER.with(|c| {
                c.borrow_mut().state.workspace.pending_confirmation = None;
            });
            patch_dom();
            return;
        }
        if btn.get_attribute("data-ws-confirm-execute").is_some() {
            let verified_conf = CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                let conf = ctrl.state.workspace.pending_confirmation.take()?;
                let cur_epoch = ctrl.state.session.scope.session_epoch;
                let cur_gen = ctrl.state.workspace.active_request_generation;
                let Some(ref intent) = conf.intent else {
                    ctrl.state.workspace.error_banner =
                        Some("confirmation integrity failed: missing typed intent".to_owned());
                    return None;
                };
                let Ok(serialized) = serde_json::to_string(intent) else {
                    ctrl.state.workspace.error_banner = Some(
                        "confirmation integrity failed: unable to serialize intent".to_owned(),
                    );
                    return None;
                };
                let computed_sha = client_transport::sha256_hex(serialized.as_bytes());
                if let Err(err) = conf.verify_integrity(cur_epoch, cur_gen, &computed_sha) {
                    ctrl.state.workspace.error_banner = Some(err.to_owned());
                    return None;
                }
                ctrl.state.workspace.error_banner = None;
                Some(conf)
            });
            patch_dom();
            if let Some(conf) = verified_conf {
                wasm_net::spawn_confirmed_workspace_intent(conf, with_controller, patch_dom);
            }
            return;
        }
        if let Some(kind) = btn.get_attribute("data-ws-confirm-kind")
            && let Some(target_id) = btn.get_attribute("data-target-id")
        {
            let title = btn
                .get_attribute("data-confirm-title")
                .unwrap_or_else(|| "操作の確認".to_owned());
            let detail = btn
                .get_attribute("data-confirm-detail")
                .unwrap_or_else(|| format!("{kind} ({target_id}) を実行しますか？"));
            let extra = btn.get_attribute("data-extra");
            CONTROLLER.with(|c| {
                use client_core::product_workspace::WorkspaceOperationIntent;
                let mut ctrl = c.borrow_mut();
                let session_epoch = ctrl.state.session.scope.session_epoch;
                let req_gen = ctrl.state.workspace.active_request_generation;
                let ws = &mut ctrl.state.workspace;
                ws.error_banner = None;

                let built: Result<(WorkspaceOperationIntent, Vec<(String, String)>), String> =
                    match kind.as_str() {
                        "skill_approve" => {
                            let release_meta = ws
                                .staged_releases_by_id
                                .get(&target_id)
                                .map(|r| {
                                    (
                                        r.content_digest.clone(),
                                        r.policy_revision.clone(),
                                        r.skill_name.clone(),
                                        r.version.clone(),
                                        r.scan_blocking,
                                        r.requested_capabilities.clone(),
                                    )
                                })
                                .or_else(|| {
                                    ws.active_ingest_job
                                        .as_ref()
                                        .filter(|j| j.stage_id.as_deref() == Some(target_id.as_str()))
                                        .map(|j| {
                                            (
                                                j.content_digest.clone().unwrap_or_default(),
                                                j.policy_revision.clone().unwrap_or_default(),
                                                j.skill_name.clone().unwrap_or_default(),
                                                j.version.clone().unwrap_or_default(),
                                                j.scan_blocking,
                                                j.requested_capabilities.clone(),
                                            )
                                        })
                                });
                            match release_meta {
                                Some((digest, policy_rev, sname, ver, scan_blocking, caps)) => {
                                    if scan_blocking {
                                        Err(format!(
                                            "Blocked (skill_approve): release '{target_id}' failed security scan"
                                        ))
                                    } else if digest.trim().is_empty() {
                                        Err(format!(
                                            "Protocol error (skill_approve): missing contentDigest for release '{target_id}'"
                                        ))
                                    } else {
                                        let rows = vec![
                                            ("Release ID".to_owned(), target_id.clone()),
                                            ("Skill".to_owned(), if sname.is_empty() { target_id.clone() } else { format!("{sname} {ver}").trim().to_owned() }),
                                            ("Content Digest".to_owned(), digest.clone()),
                                            (
                                                "Capabilities".to_owned(),
                                                if caps.is_empty() { "none".to_owned() } else { caps.join(", ") },
                                            ),
                                        ];
                                        Ok((
                                            WorkspaceOperationIntent::SkillApproveRelease {
                                                approval_id: String::new(),
                                                stage_id: target_id.clone(),
                                                content_digest: digest,
                                                policy_revision: policy_rev,
                                            },
                                            rows,
                                        ))
                                    }
                                }
                                None => Err(format!(
                                    "Protocol error (skill_approve): staged release '{target_id}' not loaded"
                                )),
                            }
                        }
                        "skill_enable" => {
                            if let Some(sk) = ws.installed_skills.iter().find(|s| s.id == target_id) {
                                let rows = vec![
                                    ("Installation ID".to_owned(), sk.id.clone()),
                                    ("Skill".to_owned(), format!("{} ({})", sk.name, sk.version)),
                                    ("Release ID".to_owned(), sk.release_id.clone()),
                                    ("Record Version".to_owned(), sk.record_version.to_string()),
                                    ("Content Digest".to_owned(), sk.content_digest.clone()),
                                ];
                                Ok((
                                    WorkspaceOperationIntent::SkillEnable {
                                        installation_id: sk.id.clone(),
                                        release_id: sk.release_id.clone(),
                                        record_version: sk.record_version,
                                        content_digest: sk.content_digest.clone(),
                                        policy_revision: sk.policy_revision.clone(),
                                    },
                                    rows,
                                ))
                            } else {
                                Err(format!(
                                    "Protocol error (skill_enable): installed skill '{target_id}' not loaded"
                                ))
                            }
                        }
                        "skill_update" | "skill_rollback" => {
                            let is_update = kind == "skill_update";
                            let target_rel = extra
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            match (
                                ws.installed_skills.iter().find(|s| s.id == target_id),
                                target_rel,
                            ) {
                                (Some(sk), Some(rel_id)) => {
                                    let inst_history = ws
                                        .skill_history_by_installation
                                        .get(&target_id);
                                    let candidate = inst_history
                                        .and_then(|hist| hist.iter().find(|v| v.release_id == rel_id))
                                        .map(|v| {
                                            (
                                                v.skill_name.clone(),
                                                v.version.clone(),
                                                v.content_digest.clone(),
                                                v.policy_revision.clone(),
                                                v.requested_capabilities.clone(),
                                                v.scan_blocking,
                                            )
                                        })
                                        .or_else(|| {
                                            ws.staged_releases_by_id.get(rel_id).map(|s| {
                                                (
                                                    s.skill_name.clone(),
                                                    s.version.clone(),
                                                    s.content_digest.clone(),
                                                    s.policy_revision.clone(),
                                                    s.requested_capabilities.clone(),
                                                    s.scan_blocking,
                                                )
                                            })
                                        });
                                    match candidate {
                                        Some((
                                            cand_name,
                                            cand_ver,
                                            cand_digest,
                                            cand_policy_rev,
                                            cand_caps,
                                            scan_blocking,
                                        )) => {
                                            if scan_blocking {
                                                Err(format!(
                                                    "Blocked ({kind}): target release '{rel_id}' failed security scan"
                                                ))
                                            } else if cand_name.trim().is_empty() {
                                                Err(format!(
                                                    "Protocol error ({kind}): target release '{rel_id}' is missing required skill name"
                                                ))
                                            } else if let Err(err) = crate::workspace_contracts::verify_skill_target_belongs_to_installation(
                                                sk,
                                                &cand_name,
                                                rel_id,
                                                &cand_digest,
                                            ) {
                                                Err(err.to_string())
                                            } else {
                                                let current_caps: Vec<String> = inst_history
                                                    .and_then(|hist| {
                                                        hist.iter().find(|v| v.release_id == sk.release_id)
                                                    })
                                                    .map(|v| v.requested_capabilities.clone())
                                                    .or_else(|| {
                                                        ws.staged_releases_by_id
                                                            .get(&sk.release_id)
                                                            .map(|s| s.requested_capabilities.clone())
                                                    })
                                                    .unwrap_or_default();
                                                let (added_caps, removed_caps) =
                                                    crate::workspace_contracts::compute_capability_diff(
                                                        &current_caps,
                                                        &cand_caps,
                                                    );
                                                let rows = vec![
                                                    ("Installation ID".to_owned(), sk.id.clone()),
                                                    ("Skill".to_owned(), sk.name.clone()),
                                                    (
                                                        "Release".to_owned(),
                                                        format!("{} -> {} ({})", sk.release_id, rel_id, cand_ver),
                                                    ),
                                                    ("Record Version".to_owned(), sk.record_version.to_string()),
                                                    ("Target Digest".to_owned(), cand_digest.clone()),
                                                    (
                                                        "Capabilities Added".to_owned(),
                                                        if added_caps.is_empty() {
                                                            "none".to_owned()
                                                        } else {
                                                            added_caps.join(", ")
                                                        },
                                                    ),
                                                    (
                                                        "Capabilities Removed".to_owned(),
                                                        if removed_caps.is_empty() {
                                                            "none".to_owned()
                                                        } else {
                                                            removed_caps.join(", ")
                                                        },
                                                    ),
                                                ];
                                                let intent = if is_update {
                                                    WorkspaceOperationIntent::SkillUpdate {
                                                        installation_id: sk.id.clone(),
                                                        target_release_id: rel_id.to_owned(),
                                                        record_version: sk.record_version,
                                                        content_digest: cand_digest,
                                                        policy_revision: cand_policy_rev,
                                                    }
                                                } else {
                                                    WorkspaceOperationIntent::SkillRollback {
                                                        installation_id: sk.id.clone(),
                                                        target_release_id: rel_id.to_owned(),
                                                        record_version: sk.record_version,
                                                        content_digest: cand_digest,
                                                        policy_revision: cand_policy_rev,
                                                    }
                                                };
                                                Ok((intent, rows))
                                            }
                                        }
                                        None => Err(format!(
                                            "Protocol error ({kind}): target release '{rel_id}' not found in installation history or staged releases"
                                        )),
                                    }
                                }
                                (None, _) => Err(format!(
                                    "Protocol error ({kind}): installed skill '{target_id}' not loaded"
                                )),
                                (_, None) => Err(format!(
                                    "Protocol error ({kind}): explicit targetReleaseId is required"
                                )),
                            }
                        }
                        "skill_remove" => {
                            if let Some(sk) = ws.installed_skills.iter().find(|s| s.id == target_id) {
                                let rows = vec![
                                    ("Installation ID".to_owned(), sk.id.clone()),
                                    ("Skill".to_owned(), sk.name.clone()),
                                    ("Record Version".to_owned(), sk.record_version.to_string()),
                                ];
                                Ok((
                                    WorkspaceOperationIntent::SkillRemove {
                                        installation_id: sk.id.clone(),
                                        record_version: sk.record_version,
                                    },
                                    rows,
                                ))
                            } else {
                                Err(format!(
                                    "Protocol error (skill_remove): installed skill '{target_id}' not loaded"
                                ))
                            }
                        }
                        "skill_revoke" => {
                            if let Some(sk) = ws.installed_skills.iter().find(|s| s.id == target_id) {
                                let rows = vec![
                                    ("Installation ID".to_owned(), sk.id.clone()),
                                    ("Skill".to_owned(), sk.name.clone()),
                                    ("Record Version".to_owned(), sk.record_version.to_string()),
                                ];
                                Ok((
                                    WorkspaceOperationIntent::SkillRevoke {
                                        installation_id: sk.id.clone(),
                                        record_version: sk.record_version,
                                        reason: None,
                                    },
                                    rows,
                                ))
                            } else {
                                Err(format!(
                                    "Protocol error (skill_revoke): installed skill '{target_id}' not loaded"
                                ))
                            }
                        }
                        "mcp_approve" => {
                            if let Some(p) = ws
                                .mcp_providers
                                .iter()
                                .find(|p| p.provider_id == target_id || p.id == target_id)
                            {
                                let slug = if p.provider_id.is_empty() {
                                    p.id.clone()
                                } else {
                                    p.provider_id.clone()
                                };
                                let rows = vec![
                                    ("Provider".to_owned(), format!("{} ({slug})", p.name)),
                                    ("Record Version".to_owned(), p.record_version.to_string()),
                                    ("Manifest Digest".to_owned(), p.manifest_digest.clone()),
                                    ("Schema Digest".to_owned(), p.schema_digest.clone()),
                                ];
                                Ok((
                                    WorkspaceOperationIntent::McpApprove {
                                        provider_id: slug,
                                        record_version: p.record_version,
                                        manifest_digest: p.manifest_digest.clone(),
                                        schema_digest: p.schema_digest.clone(),
                                    },
                                    rows,
                                ))
                            } else {
                                Err(format!(
                                    "Protocol error (mcp_approve): MCP provider '{target_id}' not loaded"
                                ))
                            }
                        }
                        "mcp_pin" => {
                            if let Some(p) = ws
                                .mcp_providers
                                .iter()
                                .find(|p| p.provider_id == target_id || p.id == target_id)
                            {
                                let slug = if p.provider_id.is_empty() {
                                    p.id.clone()
                                } else {
                                    p.provider_id.clone()
                                };
                                // HF-05: Per-provider discovery first, then provider's pinned_tools_json (NEVER another provider's discovery)
                                let (tools_json, schema_digest, tool_count) =
                                    if let Some(disc) = ws.mcp_discovery_by_provider.get(&slug)
                                        && !disc.tools_json.is_empty()
                                        && disc.tools_json != "[]"
                                    {
                                        let digest = if !disc.schema_digest.is_empty() {
                                            disc.schema_digest.clone()
                                        } else {
                                            p.schema_digest.clone()
                                        };
                                        (disc.tools_json.clone(), digest, disc.tool_names.len())
                                    } else {
                                        let count = serde_json::from_str::<serde_json::Value>(
                                            &p.pinned_tools_json,
                                        )
                                        .ok()
                                        .and_then(|v| v.as_array().map(Vec::len))
                                        .unwrap_or(0);
                                        (p.pinned_tools_json.clone(), p.schema_digest.clone(), count)
                                    };
                                if let Err(err) = crate::workspace_contracts::build_mcp_pin_request(
                                    p.record_version,
                                    &schema_digest,
                                    &tools_json,
                                ) {
                                    Err(err.to_string())
                                } else {
                                    let rows = vec![
                                        ("Provider".to_owned(), format!("{} ({slug})", p.name)),
                                        ("Record Version".to_owned(), p.record_version.to_string()),
                                        ("Pinned Version".to_owned(), p.pinned_version.clone()),
                                        ("Schema Digest".to_owned(), schema_digest.clone()),
                                        ("Tools Count".to_owned(), tool_count.to_string()),
                                    ];
                                    Ok((
                                        WorkspaceOperationIntent::McpPin {
                                            provider_id: slug,
                                            record_version: p.record_version,
                                            pinned_version: p.pinned_version.clone(),
                                            schema_digest,
                                            tools_json,
                                        },
                                        rows,
                                    ))
                                }
                            } else {
                                Err(format!(
                                    "Protocol error (mcp_pin): MCP provider '{target_id}' not loaded"
                                ))
                            }
                        }
                        "mcp_enable" => {
                            if let Some(p) = ws
                                .mcp_providers
                                .iter()
                                .find(|p| p.provider_id == target_id || p.id == target_id)
                            {
                                let slug = if p.provider_id.is_empty() {
                                    p.id.clone()
                                } else {
                                    p.provider_id.clone()
                                };
                                let rows = vec![
                                    ("Provider".to_owned(), format!("{} ({slug})", p.name)),
                                    ("Record Version".to_owned(), p.record_version.to_string()),
                                    ("Manifest Digest".to_owned(), p.manifest_digest.clone()),
                                    ("Schema Digest".to_owned(), p.schema_digest.clone()),
                                ];
                                Ok((
                                    WorkspaceOperationIntent::McpEnable {
                                        provider_id: slug,
                                        record_version: p.record_version,
                                        manifest_digest: p.manifest_digest.clone(),
                                        schema_digest: p.schema_digest.clone(),
                                    },
                                    rows,
                                ))
                            } else {
                                Err(format!(
                                    "Protocol error (mcp_enable): MCP provider '{target_id}' not loaded"
                                ))
                            }
                        }
                        "mcp_revoke" => {
                            if let Some(p) = ws
                                .mcp_providers
                                .iter()
                                .find(|p| p.provider_id == target_id || p.id == target_id)
                            {
                                let slug = if p.provider_id.is_empty() {
                                    p.id.clone()
                                } else {
                                    p.provider_id.clone()
                                };
                                let rows = vec![
                                    ("Provider".to_owned(), format!("{} ({slug})", p.name)),
                                    ("Record Version".to_owned(), p.record_version.to_string()),
                                ];
                                Ok((
                                    WorkspaceOperationIntent::McpRevoke {
                                        provider_id: slug,
                                        record_version: p.record_version,
                                        reason: None,
                                    },
                                    rows,
                                ))
                            } else {
                                Err(format!(
                                    "Protocol error (mcp_revoke): MCP provider '{target_id}' not loaded"
                                ))
                            }
                        }
                        "memory_delete" => {
                            let version = ws
                                .memory_items
                                .iter()
                                .find(|m| m.id == target_id)
                                .map(|m| m.version)
                                .unwrap_or(1);
                            Ok((
                                WorkspaceOperationIntent::MemoryDelete {
                                    memory_id: target_id.clone(),
                                    version,
                                },
                                vec![("Memory ID".to_owned(), target_id.clone())],
                            ))
                        }
                        "memory_consent_revoke" => Ok((
                            WorkspaceOperationIntent::MemoryConsentRevoke {
                                consent_id: target_id.clone(),
                                scope: target_id.clone(),
                            },
                            vec![("Scope".to_owned(), target_id.clone())],
                        )),
                        "notify_delete_binding" => Ok((
                            WorkspaceOperationIntent::NotifyDeleteBinding {
                                binding_id: target_id.clone(),
                            },
                            vec![("Binding ID".to_owned(), target_id.clone())],
                        )),
                        "device_revoke" => Ok((
                            WorkspaceOperationIntent::DeviceRevoke {
                                session_id: target_id.clone(),
                            },
                            vec![("Device ID".to_owned(), target_id.clone())],
                        )),
                        "extraction_revoke" => Ok((
                            WorkspaceOperationIntent::ExtractionRevoke {
                                extraction_id: target_id.clone(),
                            },
                            vec![("Extraction ID".to_owned(), target_id.clone())],
                        )),
                        "artifact_delete" => {
                            let version = ws
                                .generated_artifacts
                                .iter()
                                .find(|a| a.id == target_id)
                                .map(|a| a.version)
                                .unwrap_or(1);
                            Ok((
                                WorkspaceOperationIntent::ArtifactDelete {
                                    artifact_id: target_id.clone(),
                                    version,
                                },
                                vec![("Artifact ID".to_owned(), target_id.clone())],
                            ))
                        }
                        "connector_revoke" => Ok((
                            WorkspaceOperationIntent::ConnectorRevoke {
                                connector_id: target_id.clone(),
                            },
                            vec![("Connector ID".to_owned(), target_id.clone())],
                        )),
                        "event_rotate_secret" => Ok((
                            WorkspaceOperationIntent::EventRotateSecret {
                                subscription_id: target_id.clone(),
                            },
                            vec![("Subscription ID".to_owned(), target_id.clone())],
                        )),
                        "event_delete" => Ok((
                            WorkspaceOperationIntent::EventDelete {
                                subscription_id: target_id.clone(),
                            },
                            vec![("Subscription ID".to_owned(), target_id.clone())],
                        )),
                        "mm_revoke_artifact" => Ok((
                            WorkspaceOperationIntent::MultimodalRevokeArtifact {
                                artifact_id: target_id.clone(),
                            },
                            vec![("Artifact ID".to_owned(), target_id.clone())],
                        )),
                        _ => {
                            let payload_json = extra
                                .as_ref()
                                .map(|v| serde_json::json!({ "version": v }).to_string());
                            Ok((
                                WorkspaceOperationIntent::LegacyRaw {
                                    action_kind: kind.clone(),
                                    target_id: target_id.clone(),
                                    payload_json,
                                },
                                vec![
                                    ("Action".to_owned(), kind.clone()),
                                    ("Target".to_owned(), target_id.clone()),
                                ],
                            ))
                        }
                    };

                match built {
                    Ok((intent, summary_rows)) => {
                        match crate::workspace_contracts::build_pending_confirmation(
                            intent,
                            session_epoch,
                            req_gen,
                            title,
                            detail,
                            summary_rows,
                        ) {
                            Ok(conf) => ws.pending_confirmation = Some(conf),
                            Err(err) => {
                                ws.pending_confirmation = None;
                                ws.error_banner = Some(err.to_string());
                            }
                        }
                    }
                    Err(err_msg) => {
                        ws.pending_confirmation = None;
                        ws.error_banner = Some(err_msg);
                    }
                }
            });
            patch_dom();
            return;
        }
        if let Some(action) = btn.get_attribute("data-ws-action")
            && let Some(target_id) = btn.get_attribute("data-target-id")
        {
            if action == "mkt_close_detail" {
                CONTROLLER.with(|c| {
                    c.borrow_mut().state.workspace.selected_marketplace_detail = None;
                });
                patch_dom();
                return;
            }
            if action == "artifact_clear_error" {
                CONTROLLER.with(|c| {
                    let ws = &mut c.borrow_mut().state.workspace;
                    ws.artifact_error_detail = None;
                    ws.error_banner = None;
                });
                patch_dom();
                return;
            }
            if action == "artifact_cancel_job" {
                CONTROLLER.with(|c| {
                    let ws = &mut c.borrow_mut().state.workspace;
                    ws.bump_request_generation();
                    if let Some(ref mut job) = ws.artifact_job_progress {
                        job.status = "cancelled".to_owned();
                        job.cancellable = false;
                        job.progress_label = "キャンセルされました (Cancelled)".to_owned();
                    }
                    ws.feedback_banner =
                        Some("アーティファクト処理をキャンセルしました。".to_owned());
                });
                patch_dom();
                return;
            }
            if action == "artifact_preview" {
                CONTROLLER.with(|c| {
                    let ws = &mut c.borrow_mut().state.workspace;
                    ws.selected_artifact_id = Some(target_id.clone());
                    ws.artifact_error_detail = None;
                    ws.selected_artifact_comparison = None;
                });
                patch_dom();
                wasm_net::spawn_workspace_action(
                    "artifact_preview".to_owned(),
                    target_id.clone(),
                    None,
                    None,
                    with_controller,
                    patch_dom,
                );
                wasm_net::spawn_workspace_action(
                    "artifact_detail".to_owned(),
                    target_id,
                    None,
                    None,
                    with_controller,
                    patch_dom,
                );
                return;
            }
            if action == "artifact_rollback" {
                let extra = btn.get_attribute("data-extra");
                CONTROLLER.with(|c| {
                    let ws = &mut c.borrow_mut().state.workspace;
                    ws.artifact_error_detail = None;
                    ws.artifact_job_progress =
                        Some(client_core::product_workspace::ArtifactJobProgress {
                            job_id: Some(target_id.clone()),
                            operation: "rollback".to_owned(),
                            status: "running".to_owned(),
                            progress_label: "バージョンをロールバック中...".to_owned(),
                            cancellable: true,
                        });
                });
                patch_dom();
                wasm_net::spawn_workspace_action(
                    "artifact_rollback".to_owned(),
                    target_id,
                    extra,
                    None,
                    with_controller,
                    patch_dom,
                );
                return;
            }
            if action == "mcp_select_cred" {
                CONTROLLER.with(|c| {
                    c.borrow_mut().state.workspace.selected_mcp_id = Some(target_id);
                });
                patch_dom();
                return;
            }
            if action == "skill_open_update_picker" {
                CONTROLLER.with(|c| {
                    let ws = &mut c.borrow_mut().state.workspace;
                    ws.skill_update_picker_installation_id = Some(target_id.clone());
                    ws.error_banner = None;
                });
                patch_dom();
                wasm_net::spawn_workspace_action(
                    "skill_history".to_owned(),
                    target_id,
                    None,
                    None,
                    with_controller,
                    patch_dom,
                );
                return;
            }
            if action == "skill_close_update_picker" {
                CONTROLLER.with(|c| {
                    c.borrow_mut()
                        .state
                        .workspace
                        .skill_update_picker_installation_id = None;
                });
                patch_dom();
                return;
            }
            if action == "mcp_open_upgrade" {
                CONTROLLER.with(|c| {
                    let ws = &mut c.borrow_mut().state.workspace;
                    if let Some(p) = ws
                        .mcp_providers
                        .iter()
                        .find(|p| p.provider_id == target_id || p.id == target_id)
                        .cloned()
                    {
                        let slug = if p.provider_id.is_empty() {
                            p.id.clone()
                        } else {
                            p.provider_id.clone()
                        };
                        let existing_disc = ws.mcp_discovery_by_provider.get(&slug).cloned();
                        ws.mcp_upgrade_draft = Some(client_core::product_workspace::McpUpgradeDraft {
                            provider_id: slug,
                            endpoint_url: p.endpoint,
                            pinned_version: p.pinned_version,
                            discovered: existing_disc,
                        });
                        ws.error_banner = None;
                    } else {
                        ws.error_banner = Some(format!(
                            "Protocol error (mcp_open_upgrade): MCP provider '{target_id}' not loaded"
                        ));
                    }
                });
                patch_dom();
                return;
            }
            if action == "mcp_close_upgrade" {
                CONTROLLER.with(|c| {
                    c.borrow_mut().state.workspace.mcp_upgrade_draft = None;
                });
                patch_dom();
                return;
            }
            if action == "mcp_upgrade_discover" {
                if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                    let read_input = |el_id: &str| -> String {
                        doc.get_element_by_id(el_id)
                            .and_then(|el| {
                                js_sys::Reflect::get(&el, &JsValue::from_str("value")).ok()
                            })
                            .and_then(|v| v.as_string())
                            .unwrap_or_default()
                            .trim()
                            .to_owned()
                    };
                    let endpoint = read_input("v8-mcp-upgrade-endpoint");
                    let version = read_input("v8-mcp-upgrade-version");
                    CONTROLLER.with(|c| {
                        let ws = &mut c.borrow_mut().state.workspace;
                        if let Some(ref mut draft) = ws.mcp_upgrade_draft {
                            if !endpoint.is_empty() {
                                draft.endpoint_url = endpoint.clone();
                            }
                            if !version.is_empty() {
                                draft.pinned_version = version.clone();
                            }
                        } else {
                            ws.mcp_upgrade_draft =
                                Some(client_core::product_workspace::McpUpgradeDraft {
                                    provider_id: target_id.clone(),
                                    endpoint_url: endpoint.clone(),
                                    pinned_version: version.clone(),
                                    discovered: None,
                                });
                        }
                    });
                    match crate::workspace_contracts::build_mcp_discover_request(&endpoint) {
                        Ok(body_val) => {
                            wasm_net::spawn_workspace_json_post(
                                "mcp_upgrade_discover".to_owned(),
                                "/v1/mcp/providers/discover".to_owned(),
                                body_val.to_string(),
                                "mcp_upgrade_discover",
                                with_controller,
                                patch_dom,
                            );
                        }
                        Err(err) => {
                            CONTROLLER.with(|c| {
                                c.borrow_mut().state.workspace.error_banner = Some(err.to_string());
                            });
                            patch_dom();
                        }
                    }
                }
                return;
            }
            if action == "task_retry_create" || action == "task_retry_same_key" {
                let (goal, profile, deadline) = CONTROLLER.with(|c| {
                    let ws = &c.borrow().state.workspace;
                    (
                        ws.console_task_goal_draft.clone(),
                        ws.console_task_profile_draft.clone(),
                        ws.console_task_deadline_draft.clone(),
                    )
                });
                if !goal.trim().is_empty() {
                    wasm_net::spawn_create_console_task_resilient(
                        goal,
                        profile,
                        deadline,
                        with_controller,
                        patch_dom,
                    );
                }
                return;
            }
            if action == "browser_observe" {
                wasm_net::spawn_browser_observe(target_id, with_controller, patch_dom);
                return;
            }
            if action == "campaign_stream" || action == "campaign_select" {
                wasm_net::spawn_campaign_sse_stream(target_id, with_controller, patch_dom);
                return;
            }
            if action == "notify_manual_dryrun" {
                let (binding_id, title, summary) = CONTROLLER.with(|c| {
                    let ws = &c.borrow().state.workspace;
                    (
                        ws.notify_selected_binding_id.clone(),
                        ws.notify_draft_title.clone(),
                        ws.notify_draft_body.clone(),
                    )
                });
                if !binding_id.is_empty() {
                    let t = if title.is_empty() {
                        "Manual Notification".to_owned()
                    } else {
                        title
                    };
                    let s = if summary.is_empty() {
                        "Dry-run preview".to_owned()
                    } else {
                        summary
                    };
                    wasm_net::spawn_notify_manual_dryrun(
                        binding_id,
                        t,
                        s,
                        with_controller,
                        patch_dom,
                    );
                }
                return;
            }
            if action == "notify_manual_send_open" || action == "notify_manual_live" {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    let epoch = ctrl.state.session.scope.session_epoch;
                    let req_gen = ctrl.state.workspace.active_request_generation;
                    let bid = ctrl.state.workspace.notify_selected_binding_id.clone();
                    if bid.is_empty() {
                        ctrl.state.workspace.error_banner =
                            Some("Select a notification binding before sending.".to_owned());
                        return;
                    }
                    let title = if ctrl.state.workspace.notify_draft_title.is_empty() {
                        "Manual Notification".to_owned()
                    } else {
                        ctrl.state.workspace.notify_draft_title.clone()
                    };
                    let summary = if ctrl.state.workspace.notify_draft_body.is_empty() {
                        "Live notification dispatch".to_owned()
                    } else {
                        ctrl.state.workspace.notify_draft_body.clone()
                    };
                    let intent = client_core::WorkspaceOperationIntent::NotifySendLive {
                        binding_id: bid,
                        title,
                        summary_text: summary,
                    };
                    if let Ok(conf) = crate::workspace_contracts::build_pending_confirmation(
                        intent,
                        epoch,
                        req_gen,
                        "ライブ通知送信確認".to_owned(),
                        "選択したバインディングへライブ通知を送信します。".to_owned(),
                        vec![],
                    ) {
                        ctrl.state.workspace.pending_confirmation = Some(conf);
                        ctrl.state.workspace.error_banner = None;
                    }
                });
                patch_dom();
                return;
            }
            if action == "notify_dispatch_preview" {
                wasm_net::spawn_notify_dispatch_preview(with_controller, patch_dom);
                return;
            }
            if action == "notify_mark_read" {
                wasm_net::spawn_notify_mark_read(target_id, with_controller, patch_dom);
                return;
            }
            if action == "dev_select_project" {
                CONTROLLER.with(|c| {
                    c.borrow_mut().state.workspace.selected_dev_project_id = Some(target_id);
                });
                patch_dom();
                wasm_net::spawn_refresh_console_subtab(with_controller, patch_dom);
                return;
            }
            if action == "dev_load_cycle" || action == "dev_select_cycle" {
                wasm_net::spawn_dev_load_cycle(target_id, with_controller, patch_dom);
                return;
            }
            if action == "dev_select_design" {
                let rev = btn
                    .get_attribute("data-extra")
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(1);
                let cycle_id = CONTROLLER.with(|c| {
                    c.borrow()
                        .state
                        .workspace
                        .selected_dev_cycle_id
                        .clone()
                        .unwrap_or_default()
                });
                if !cycle_id.is_empty() {
                    wasm_net::spawn_dev_select_design(
                        cycle_id,
                        rev,
                        target_id,
                        with_controller,
                        patch_dom,
                    );
                }
                return;
            }
            if action == "dev_demo_approve_open" {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    let epoch = ctrl.state.session.scope.session_epoch;
                    let req_gen = ctrl.state.workspace.active_request_generation;
                    let rev = ctrl.state.workspace.dev_design_revision.unwrap_or(1);
                    let digest = ctrl
                        .state
                        .workspace
                        .dev_demo_snapshot_digest
                        .clone()
                        .unwrap_or_else(|| "0".repeat(64));
                    let intent = client_core::WorkspaceOperationIntent::DevDemoApprove {
                        cycle_id: target_id.clone(),
                        design_revision: rev,
                        demo_snapshot_digest: digest,
                    };
                    if let Ok(conf) = crate::workspace_contracts::build_pending_confirmation(
                        intent,
                        epoch,
                        req_gen,
                        "Demo 承認確認".to_owned(),
                        format!("Cycle {target_id} (rev {rev}) の Demo を承認します。"),
                        vec![],
                    ) {
                        ctrl.state.workspace.pending_confirmation = Some(conf);
                        ctrl.state.workspace.error_banner = None;
                    }
                });
                patch_dom();
                return;
            }
            let extra = btn
                .get_attribute("data-extra")
                .or_else(|| btn.get_attribute("data-approval-id"));
            let payload_json = if action == "task_approval_decide" {
                let decision = extra.as_deref().unwrap_or("REJECTED");
                let sha = btn.get_attribute("data-sha").unwrap_or_default();
                let rec_ver = btn
                    .get_attribute("data-rec-ver")
                    .and_then(|v| v.parse::<i64>().ok())
                    .unwrap_or(1);
                match crate::workspace_contracts::build_approval_decision_request(
                    decision,
                    rec_ver,
                    if sha.trim().is_empty() {
                        None
                    } else {
                        Some(sha.as_str())
                    },
                ) {
                    Ok(v) => Some(v.to_string()),
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            c.borrow_mut().state.workspace.error_banner = Some(err.to_string());
                        });
                        patch_dom();
                        return;
                    }
                }
            } else {
                None
            };
            wasm_net::spawn_workspace_action(
                action,
                target_id,
                extra,
                payload_json,
                with_controller,
                patch_dom,
            );
            return;
        }
        if btn.get_attribute("data-studio-rollback").is_some() {
            let effects = CONTROLLER.with(|c| {
                c.borrow_mut().dispatch(Action::StudioRollbackToLkg {
                    confirm_reauth: true,
                })
            });
            patch_dom();
            wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
        }
    }

    /// Extracts a typed JSON value (`String`, `bool`, or `Number`) from a live declarative form control (R12-02).
    fn extract_v2_control_typed_value(el: &Element) -> Option<serde_json::Value> {
        if let Some(inp) = el.dyn_ref::<HtmlInputElement>() {
            let kind = inp.type_().to_ascii_lowercase();
            return match kind.as_str() {
                "checkbox" => Some(serde_json::Value::Bool(inp.checked())),
                "radio" => {
                    if inp.checked() {
                        Some(serde_json::Value::String(inp.value()))
                    } else {
                        None
                    }
                }
                "range" | "number" => {
                    let raw = inp.value();
                    if let Ok(i) = raw.trim().parse::<i64>() {
                        Some(serde_json::Value::from(i))
                    } else if let Ok(f) = raw.trim().parse::<f64>()
                        && f.is_finite()
                    {
                        serde_json::Number::from_f64(f).map(serde_json::Value::Number)
                    } else {
                        Some(serde_json::Value::String(raw))
                    }
                }
                _ => Some(serde_json::Value::String(inp.value())),
            };
        }
        if let Some(ta) = el.dyn_ref::<HtmlTextAreaElement>() {
            return Some(serde_json::Value::String(ta.value()));
        }
        if el.tag_name().eq_ignore_ascii_case("select")
            && let Ok(val) = js_sys::Reflect::get(el, &JsValue::from_str("value"))
            && let Some(s) = val.as_string()
        {
            return Some(serde_json::Value::String(s));
        }
        None
    }

    fn resolve_v2_attr_with_ancestor(
        el: &Element,
        primary: &str,
        fallbacks: &[&str],
    ) -> Option<String> {
        // Check `primary` on `el` and all ancestors first before falling back to `fallbacks`.
        if let Some(v) = el.get_attribute(primary).filter(|s| !s.trim().is_empty()) {
            return Some(v);
        }
        let primary_sel = format!("[{primary}]");
        if let Some(v) = el
            .closest(&primary_sel)
            .ok()
            .flatten()
            .and_then(|anc| anc.get_attribute(primary).filter(|s| !s.trim().is_empty()))
        {
            return Some(v);
        }
        for fb in fallbacks {
            if let Some(v) = el.get_attribute(fb).filter(|s| !s.trim().is_empty()) {
                return Some(v);
            }
        }
        if fallbacks.is_empty() {
            return None;
        }
        let sel = fallbacks
            .iter()
            .map(|fb| format!("[{fb}]"))
            .collect::<Vec<_>>()
            .join(", ");
        el.closest(&sel).ok().flatten().and_then(|anc| {
            fallbacks
                .iter()
                .find_map(|fb| anc.get_attribute(fb).filter(|s| !s.trim().is_empty()))
        })
    }

    /// Captures a real DOM `input` or `change` event from a declarative extension control into
    /// `DeclarativeFormStore` keyed by `(surface_id, extension_id, node_id, message_scope)` / `action_id` (R12-02).
    fn capture_v2_declarative_control(el: &Element) -> bool {
        let Some(field_name) = el
            .get_attribute("data-v2-field-name")
            .filter(|s| !s.trim().is_empty())
        else {
            return false;
        };
        let Some(value) = extract_v2_control_typed_value(el) else {
            return true;
        };
        let surface_id = resolve_v2_attr_with_ancestor(
            el,
            "data-v2-surface-id",
            &["data-v2-surface", "data-surface-id"],
        )
        .unwrap_or_else(|| "default-surface".to_owned());
        let ext_id = resolve_v2_attr_with_ancestor(
            el,
            "data-v2-extension-id",
            &["data-v2-ext", "data-ext-id"],
        )
        .unwrap_or_else(|| "extension.unknown".to_owned());
        let node_id = el
            .get_attribute("data-v2-node-id")
            .or_else(|| el.get_attribute("data-node-id"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| field_name.clone());
        let action_id = resolve_v2_attr_with_ancestor(
            el,
            "data-v2-action-id",
            &["data-v2-ext-action", "data-action"],
        );
        let msg_scope = resolve_v2_attr_with_ancestor(
            el,
            "data-v2-scope-key",
            &["data-v2-message-id", "data-message-id", "data-msg-id"],
        );
        CONTROLLER.with(|c| {
            let _ = c.borrow_mut().customization_v2.set_declarative_form_input(
                &surface_id,
                &ext_id,
                &node_id,
                &field_name,
                msg_scope.as_deref(),
                action_id.as_deref(),
                value,
            );
        });
        true
    }

    /// Synchronizes live DOM form controls within the enclosing declarative `<form>` or surface
    /// into `DeclarativeFormStore`, strictly excluding controls bound to a DIFFERENT `action_id` (R12-02).
    fn sync_v2_dom_controls_in_scope(
        trigger_el: &Element,
        surface_id: &str,
        ext_id: &str,
        action_id: &str,
        msg_scope: Option<&str>,
    ) {
        let container_opt = if trigger_el.tag_name().eq_ignore_ascii_case("form") {
            Some(trigger_el.clone())
        } else {
            trigger_el
                .closest("form.cui-form, form[data-v2-surface-id]")
                .ok()
                .flatten()
                .or_else(|| {
                    trigger_el
                        .closest("[data-v2-surface-id], [data-v2-surface]")
                        .ok()
                        .flatten()
                })
        };
        let Some(container) = container_opt else {
            return;
        };
        let Ok(qsa_val) = js_sys::Reflect::get(&container, &JsValue::from_str("querySelectorAll"))
        else {
            return;
        };
        let Ok(qsa_fn) = qsa_val.dyn_into::<js_sys::Function>() else {
            return;
        };
        let Ok(list_val) = qsa_fn.call1(&container, &JsValue::from_str("[data-v2-field-name]"))
        else {
            return;
        };
        let len = js_sys::Reflect::get(&list_val, &JsValue::from_str("length"))
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as u32;
        for idx in 0..len {
            let Ok(item) = js_sys::Reflect::get(&list_val, &JsValue::from_f64(f64::from(idx)))
            else {
                continue;
            };
            let Ok(ctrl_el) = item.dyn_into::<Element>() else {
                continue;
            };
            let ctrl_action = ctrl_el
                .get_attribute("data-v2-action-id")
                .or_else(|| ctrl_el.get_attribute("data-v2-ext-action"))
                .filter(|s| !s.trim().is_empty());
            if let Some(ref ca) = ctrl_action
                && ca != action_id
            {
                continue;
            }
            let Some(field_name) = ctrl_el
                .get_attribute("data-v2-field-name")
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let Some(val) = extract_v2_control_typed_value(&ctrl_el) else {
                continue;
            };
            let node_id = ctrl_el
                .get_attribute("data-v2-node-id")
                .or_else(|| ctrl_el.get_attribute("data-node-id"))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| field_name.clone());
            CONTROLLER.with(|c| {
                let _ = c.borrow_mut().customization_v2.set_declarative_form_input(
                    surface_id,
                    ext_id,
                    &node_id,
                    &field_name,
                    msg_scope,
                    ctrl_action.as_deref(),
                    val,
                );
            });
        }
    }

    /// Executes a declarative Platform 2.0 extension action (from button click or `<form>` submit)
    /// using scoped `DeclarativeFormStore` inputs and a stable `CapabilityOperationIdentity` (R12-02 / R12-03).
    fn dispatch_v2_declarative_action(trigger_el: &Element, cap_action: &str) {
        let ext_id = resolve_v2_attr_with_ancestor(
            trigger_el,
            "data-v2-extension-id",
            &["data-v2-ext", "data-ext-id"],
        )
        .unwrap_or_else(|| "extension.unknown".to_owned());
        let rel_id_opt = trigger_el
            .get_attribute("data-release-id")
            .filter(|s| !s.is_empty());
        let msg_id_opt = resolve_v2_attr_with_ancestor(
            trigger_el,
            "data-v2-message-id",
            &["data-message-id", "data-msg-id"],
        );
        let msg_scope_attr = resolve_v2_attr_with_ancestor(
            trigger_el,
            "data-v2-scope-key",
            &["data-v2-message-id", "data-message-id", "data-msg-id"],
        );
        let surface_id = resolve_v2_attr_with_ancestor(
            trigger_el,
            "data-v2-surface-id",
            &["data-v2-surface", "data-surface-id"],
        )
        .or_else(|| {
            CONTROLLER.with(|c| {
                c.borrow()
                    .customization_v2
                    .find_action_surface_id(&ext_id, cap_action)
            })
        })
        .unwrap_or_else(|| "default-surface".to_owned());

        // Sync live composer input value so ActionExecutionContext has fresh composer_text
        if let Some(input_el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id("v8-input"))
            .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
        {
            let live_val = input_el.value();
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                if ctrl.state.chat.draft_text != live_val {
                    let _ = ctrl.dispatch(Action::UpdateDraft { text: live_val });
                }
            });
        }

        // Sync live DOM controls inside this action's form/surface scope into DeclarativeFormStore (R12-02)
        sync_v2_dom_controls_in_scope(
            trigger_el,
            &surface_id,
            &ext_id,
            cap_action,
            msg_scope_attr.as_deref(),
        );

        let resolved = CONTROLLER.with(|c| {
            let ctrl = c.borrow();
            let scoped_inputs = ctrl.customization_v2.collect_declarative_form_inputs(
                &surface_id,
                &ext_id,
                Some(cap_action),
                msg_scope_attr.as_deref(),
            );
            let ctx =
                ctrl.build_action_execution_context(&ext_id, msg_id_opt.as_deref(), scoped_inputs);
            let target_res = ctrl
                .customization_v2
                .resolve_action_for_extension(&ext_id, cap_action, &ctx);
            let sha = ctrl
                .customization_v2
                .resolve_extension_artifact_sha256(&ext_id, rel_id_opt.as_deref());
            let cfg_rev = ctrl
                .customization_v2
                .manager
                .head
                .as_ref()
                .map(|h| h.config_revision as i64);
            let rev_epoch = ctrl
                .customization_v2
                .manager
                .head
                .as_ref()
                .map_or(1, |h| h.revocation_epoch);
            let scope_key = msg_id_opt.as_deref().map(|mid| {
                let chat_id = ctrl
                    .state
                    .chat
                    .channel_id
                    .clone()
                    .or_else(|| match &ctrl.state.navigation.section {
                        PrimarySection::PersonalChat { chat_id, .. } => Some(chat_id.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "default-chat".to_owned());
                client_transport::client_ui_model::MessageExtensionScopeKey::new(
                    ctrl.state.session.scope.session_epoch,
                    chat_id,
                    mid,
                )
            });
            (target_res, sha, cfg_rev, rev_epoch, scope_key)
        });

        match resolved.0 {
            Ok(client_core::CapabilityExecutionTarget::LocalUiAction(effect)) => {
                let is_insert = matches!(
                    effect,
                    client_core::LocalUiActionEffect::InsertComposerText { .. }
                );
                let updated_val =
                    CONTROLLER.with(|c| c.borrow_mut().execute_local_ui_effect(effect));
                if is_insert
                    && let Some(input_el) = web_sys::window()
                        .and_then(|w| w.document())
                        .and_then(|d| d.get_element_by_id("v8-input"))
                        .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
                {
                    input_el.set_value(&updated_val);
                }
                patch_dom();
            }
            Ok(client_core::CapabilityExecutionTarget::ServerCapability {
                capability_id,
                payload,
                ..
            }) => {
                if let Some(sha) = resolved.1 {
                    let op_identity = wasm_net::create_v2_operation_identity(
                        &ext_id,
                        &capability_id,
                        &sha,
                        &payload,
                    );
                    wasm_net::spawn_v2_capability_execute(
                        ext_id,
                        sha,
                        capability_id,
                        resolved.2,
                        resolved.3,
                        payload,
                        op_identity,
                        resolved.4,
                        with_controller,
                        patch_dom,
                    );
                } else {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().customization_v2.fail_pending(&format!(
                            "Blocked capability '{capability_id}' for '{ext_id}': no verified installed release digest"
                        ));
                    });
                    patch_dom();
                }
            }
            Err(err) => {
                CONTROLLER.with(|c| {
                    c.borrow_mut().customization_v2.fail_pending(&err);
                });
                patch_dom();
            }
        }
    }

    fn handle_delegated_submit(ev: SubmitEvent) {
        let Some(target) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
            return;
        };
        if let Some(cap_action) = target
            .get_attribute("data-v2-action-id")
            .or_else(|| target.get_attribute("data-v2-ext-action"))
            .or_else(|| {
                if target.get_attribute("data-v2-extension-id").is_some()
                    || target.get_attribute("data-v2-ext").is_some()
                    || target.get_attribute("data-ext-id").is_some()
                {
                    target.get_attribute("data-action")
                } else {
                    None
                }
            })
        {
            ev.prevent_default();
            dispatch_v2_declarative_action(&target, &cap_action);
            return;
        }
        if let Some(action_kind) = target.get_attribute("data-workspace-hub-action") {
            ev.prevent_default();
            let mut fields = BTreeMap::new();
            if let Ok(elements) = js_sys::Reflect::get(&target, &JsValue::from_str("elements"))
                && let Ok(len_val) = js_sys::Reflect::get(&elements, &JsValue::from_str("length"))
                && let Some(len) = len_val.as_f64()
            {
                for i in 0..(len as u32) {
                    if let Ok(item) =
                        js_sys::Reflect::get(&elements, &JsValue::from_f64(f64::from(i)))
                        && let Ok(el) = item.dyn_into::<Element>()
                        && let Some(name) = el.get_attribute("name")
                        && let Ok(val) = js_sys::Reflect::get(&el, &JsValue::from_str("value"))
                        && let Some(s) = val.as_string()
                    {
                        fields.insert(name, s);
                    }
                }
            }
            let payload = target.get_attribute("data-workspace-hub-payload");
            match workspace_hub::parse_workspace_hub_action_from_dom(
                &action_kind,
                payload.as_deref(),
                &fields,
            ) {
                Ok(action) => {
                    wasm_net::spawn_workspace_hub_action(action, with_controller, patch_dom);
                }
                Err(err) => {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().workspace_hub_domains.action_state =
                            client_view_model::WorkspaceActionState::Failed { detail: err };
                    });
                    patch_dom();
                }
            }
            return;
        }
        let id = target.id();
        if id == "v8-setup-form" {
            ev.prevent_default();
            if CONTROLLER.with(|c| c.borrow().login_busy) {
                return;
            }
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(u_el) = doc.get_element_by_id("v8-setup-username")
                && let Ok(u_in) = u_el.dyn_into::<HtmlInputElement>()
                && let Some(p_el) = doc.get_element_by_id("v8-setup-password")
                && let Ok(p_in) = p_el.dyn_into::<HtmlInputElement>()
                && let Some(c_el) = doc.get_element_by_id("v8-setup-password-confirm")
                && let Ok(c_in) = c_el.dyn_into::<HtmlInputElement>()
            {
                let username = u_in.value().trim().to_owned();
                let password = p_in.value();
                let confirm = c_in.value();
                if password != confirm {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().login_error =
                            Some("確認用パスワードが一致しません。".to_owned());
                    });
                    patch_dom();
                    return;
                }
                let pw_chars = password.chars().count();
                if !(8..=128).contains(&pw_chars) || password.trim().is_empty() {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().login_error = Some(
                            "パスワードは8〜128文字（空白のみ不可）で入力してください。".to_owned(),
                        );
                    });
                    patch_dom();
                    return;
                }
                p_in.set_value("");
                c_in.set_value("");
                wasm_net::spawn_initial_setup(username, password, with_controller, patch_dom);
            }
            return;
        }
        if id == "v8-password-login-form" {
            ev.prevent_default();
            if CONTROLLER.with(|c| c.borrow().login_busy) {
                return;
            }
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(u_el) = doc.get_element_by_id("v8-login-username")
                && let Ok(u_in) = u_el.dyn_into::<HtmlInputElement>()
                && let Some(p_el) = doc.get_element_by_id("v8-login-password")
                && let Ok(p_in) = p_el.dyn_into::<HtmlInputElement>()
            {
                let username = u_in.value().trim().to_owned();
                let password = p_in.value();
                p_in.set_value("");
                wasm_net::spawn_login_with_password(username, password, with_controller, patch_dom);
            }
            return;
        }
        if id == "v8-login-form" {
            ev.prevent_default();
            if CONTROLLER.with(|c| c.borrow().login_busy) {
                return;
            }
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(input_el) = doc.get_element_by_id("v8-login-token")
                && let Ok(input) = input_el.dyn_into::<HtmlInputElement>()
            {
                let token = input.value();
                input.set_value("");
                wasm_net::spawn_login_with_token(token, with_controller, patch_dom);
            }
            return;
        }
        if id == "v8-create-thread-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(input_el) = doc.get_element_by_id("v8-thread-title")
                && let Ok(input) = input_el.dyn_into::<HtmlInputElement>()
            {
                let title = input.value().trim().to_owned();
                input.set_value("");
                let channel_id = CONTROLLER.with(|c| c.borrow().state.chat.channel_id.clone());
                if !title.is_empty()
                    && let Some(cid) = channel_id
                {
                    wasm_net::spawn_create_thread(cid, title, None, with_controller, patch_dom);
                }
            }
            return;
        }
        if id == "v8-thread-reply-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(input_el) = doc.get_element_by_id("v8-thread-reply-input")
                && let Ok(input) = input_el.dyn_into::<HtmlInputElement>()
            {
                let content = input.value().trim().to_owned();
                input.set_value("");
                let _ = input.blur();
                let thread_id = target
                    .get_attribute("data-reply-thread-id")
                    .or_else(|| CONTROLLER.with(|c| c.borrow().active_thread_id.clone()));
                if !content.is_empty()
                    && let Some(tid) = thread_id
                {
                    wasm_net::spawn_post_thread_reply(
                        tid.clone(),
                        content,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-create-note-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(title_el) = doc.get_element_by_id("v8-note-title")
                && let Ok(title_in) = title_el.dyn_into::<HtmlInputElement>()
                && let Some(body_el) = doc.get_element_by_id("v8-note-body")
                && let Ok(body_in) = body_el.dyn_into::<HtmlTextAreaElement>()
            {
                let title = title_in.value().trim().to_owned();
                let body = body_in.value();
                title_in.set_value("");
                body_in.set_value("");
                let scope = CONTROLLER.with(|c| {
                    let ctrl = c.borrow();
                    if !ctrl.note_scope_id.is_empty() {
                        Some((ctrl.note_scope_kind.clone(), ctrl.note_scope_id.clone()))
                    } else {
                        ctrl.resolve_note_scope(&ctrl.note_scope_kind)
                            .or_else(|| ctrl.resolve_note_scope("channel"))
                            .or_else(|| ctrl.resolve_note_scope("space"))
                    }
                });
                let share_scope = doc
                    .get_element_by_id("v8-note-share-scope")
                    .and_then(|el| js_sys::Reflect::get(&el, &JsValue::from_str("value")).ok())
                    .and_then(|v| v.as_string())
                    .unwrap_or_else(|| "private".to_owned());
                if !title.is_empty()
                    && let Some((sk, sid)) = scope
                {
                    wasm_net::spawn_create_note_with_scope(
                        sk,
                        sid,
                        title,
                        body,
                        share_scope,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-update-note-form" {
            ev.prevent_default();
            if let Some(note_id) = target.get_attribute("data-edit-note-id")
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(title_el) = doc.get_element_by_id("v8-edit-note-title")
                && let Ok(title_in) = title_el.dyn_into::<HtmlInputElement>()
                && let Some(body_el) = doc.get_element_by_id("v8-edit-note-body")
                && let Ok(body_in) = body_el.dyn_into::<HtmlTextAreaElement>()
            {
                let title = title_in.value().trim().to_owned();
                let body = body_in.value();
                let expected_rev = target
                    .get_attribute("data-expected-revision")
                    .and_then(|r| r.parse::<i64>().ok());
                wasm_net::spawn_update_note(
                    note_id,
                    (!title.is_empty()).then_some(title),
                    Some(body),
                    expected_rev,
                    with_controller,
                    patch_dom,
                );
            }
            return;
        }
        if id == "v8-create-watch-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(title_el) = doc.get_element_by_id("v8-watch-title")
                && let Ok(title_in) = title_el.dyn_into::<HtmlInputElement>()
                && let Some(prompt_el) = doc.get_element_by_id("v8-watch-prompt")
                && let Ok(prompt_in) = prompt_el.dyn_into::<HtmlInputElement>()
            {
                let title = title_in.value().trim().to_owned();
                let prompt = prompt_in.value().trim().to_owned();
                title_in.set_value("");
                prompt_in.set_value("");
                let channel_id = CONTROLLER.with(|c| c.borrow().state.chat.channel_id.clone());
                if !title.is_empty() && !prompt.is_empty() {
                    wasm_net::spawn_create_watch(
                        title,
                        prompt,
                        Some(3600),
                        channel_id,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-ai-allowlist-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let scheme = doc
                    .get_element_by_id("v8-allowlist-scheme")
                    .and_then(|e| js_sys::Reflect::get(&e, &JsValue::from_str("value")).ok())
                    .and_then(|v| v.as_string())
                    .unwrap_or_else(|| "http".to_owned());
                let host = doc
                    .get_element_by_id("v8-allowlist-host")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value().trim().to_owned())
                    .unwrap_or_default();
                let parsed_port = doc
                    .get_element_by_id("v8-allowlist-port")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .and_then(|i| i.value().trim().parse::<u16>().ok())
                    .filter(|&p| p >= 1);
                let path_prefix = doc
                    .get_element_by_id("v8-allowlist-path")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value().trim().to_owned())
                    .unwrap_or_else(|| "/".to_owned());
                let allow_http = doc
                    .get_element_by_id("v8-allowlist-http")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.checked())
                    .unwrap_or(false);
                if host.is_empty() {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().state.workspace.ai_connections.status_message =
                            Some("ホスト名を入力してください。".to_owned());
                    });
                    patch_dom();
                    return;
                }
                let Some(port) = parsed_port else {
                    CONTROLLER.with(|c| {
                        c.borrow_mut().state.workspace.ai_connections.status_message =
                            Some("ポート番号は 1〜65535 の整数で入力してください。".to_owned());
                    });
                    patch_dom();
                    return;
                };
                wasm_net::spawn_create_ai_local_allowlist_rule(
                    scheme,
                    host,
                    port,
                    path_prefix,
                    allow_http,
                    with_controller,
                    patch_dom,
                );
            }
            return;
        }
        if id == "v8-schedule-create-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let goal = doc
                    .get_element_by_id("v8-schedule-goal")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value().trim().to_owned())
                    .unwrap_or_default();
                let custom_cron = doc
                    .get_element_by_id("v8-schedule-cron")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value().trim().to_owned())
                    .unwrap_or_default();
                let cadence = doc
                    .get_element_by_id("v8-schedule-cadence")
                    .and_then(|e| js_sys::Reflect::get(&e, &JsValue::from_str("value")).ok())
                    .and_then(|v| v.as_string())
                    .unwrap_or_else(|| "weekdays".to_owned());
                let time_str = doc
                    .get_element_by_id("v8-schedule-time")
                    .and_then(|e| e.dyn_into::<HtmlInputElement>().ok())
                    .map(|i| i.value().trim().to_owned())
                    .unwrap_or_else(|| "09:00".to_owned());
                let cron_expr = if !custom_cron.is_empty() {
                    custom_cron
                } else {
                    build_cron_from_picker(&cadence, &time_str)
                };
                let tz = doc
                    .get_element_by_id("v8-schedule-tz")
                    .and_then(|e| js_sys::Reflect::get(&e, &JsValue::from_str("value")).ok())
                    .and_then(|v| v.as_string())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Asia/Tokyo".to_owned());
                if !goal.is_empty() && !cron_expr.is_empty() {
                    wasm_net::spawn_create_schedule(
                        goal,
                        cron_expr,
                        tz,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-new-space-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(input_el) = doc.get_element_by_id("v8-new-space-name")
                && let Ok(input) = input_el.dyn_into::<HtmlInputElement>()
            {
                let name = input.value().trim().to_owned();
                input.set_value("");
                CONTROLLER.with(|c| {
                    c.borrow_mut().new_space_form_open = false;
                });
                patch_dom();
                if !name.is_empty() {
                    wasm_net::spawn_create_space(name, with_controller, patch_dom);
                }
            }
            return;
        }
        if id == "v8-new-channel-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(input_el) = doc.get_element_by_id("v8-new-channel-name")
                && let Ok(input) = input_el.dyn_into::<HtmlInputElement>()
            {
                let name = input.value().trim().to_owned();
                input.set_value("");
                let space_id = CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    ctrl.new_channel_form_open = false;
                    ctrl.active_space_id_opt().map(str::to_owned)
                });
                patch_dom();
                if let Some(sid) = space_id
                    && !name.is_empty()
                {
                    wasm_net::spawn_create_channel(sid, name, with_controller, patch_dom);
                }
            }
            return;
        }
        if id == "v8-studio-generate-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(prompt_el) = doc.get_element_by_id("v8-studio-prompt")
                && let Ok(prompt_input) = prompt_el.dyn_into::<HtmlInputElement>()
            {
                let prompt = prompt_input.value().trim().to_owned();
                let kind = doc
                    .get_element_by_id("v8-studio-kind")
                    .and_then(|el| js_sys::Reflect::get(&el, &JsValue::from_str("value")).ok())
                    .and_then(|v| v.as_string())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "client-theme".to_owned());
                prompt_input.set_value("");
                if !prompt.is_empty() {
                    wasm_net::spawn_studio_generate(kind, prompt, with_controller, patch_dom);
                }
            }
            return;
        }
        let read_input = |doc: &web_sys::Document, el_id: &str| -> String {
            doc.get_element_by_id(el_id)
                .and_then(|el| js_sys::Reflect::get(&el, &JsValue::from_str("value")).ok())
                .and_then(|v| v.as_string())
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        let clear_input = |doc: &web_sys::Document, el_id: &str| {
            if let Some(el) = doc.get_element_by_id(el_id) {
                if let Some(inp) = el.dyn_ref::<HtmlInputElement>() {
                    inp.set_value("");
                    let _ = inp.blur();
                } else if let Some(ta) = el.dyn_ref::<HtmlTextAreaElement>() {
                    ta.set_value("");
                    let _ = ta.blur();
                }
            }
        };
        if id == "v8-mkt-search-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let q = read_input(&doc, "v8-mkt-query");
                let source = read_input(&doc, "v8-mkt-source");
                let kind = read_input(&doc, "v8-mkt-kind");
                wasm_net::spawn_marketplace_search(q, source, kind, with_controller, patch_dom);
            }
            return;
        }
        if id == "v8-skill-stage-github-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let url = read_input(&doc, "v8-skill-github-url");
                let git_ref = read_input(&doc, "v8-skill-github-ref");
                clear_input(&doc, "v8-skill-github-url");
                clear_input(&doc, "v8-skill-github-ref");
                let locator = if git_ref.is_empty() {
                    url
                } else {
                    format!("{url}@{git_ref}")
                };
                match crate::workspace_contracts::build_skill_ingest_source_request(
                    "github", &locator, None, None,
                ) {
                    Ok(body_val) => {
                        wasm_net::spawn_workspace_json_post(
                            "github".to_owned(),
                            "/v1/extensions/skills/ingest-source".to_owned(),
                            body_val.to_string(),
                            "skill_job",
                            with_controller,
                            patch_dom,
                        );
                    }
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            c.borrow_mut().state.workspace.error_banner = Some(err.to_string());
                        });
                        patch_dom();
                    }
                }
            }
            return;
        }
        if id == "v8-skill-stage-clawhub-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let owner = read_input(&doc, "v8-skill-clawhub-owner");
                let slug = read_input(&doc, "v8-skill-clawhub-slug");
                let ver = read_input(&doc, "v8-skill-clawhub-ver");
                match crate::workspace_contracts::build_skill_ingest_source_request(
                    "clawhub",
                    &slug,
                    Some(&owner),
                    Some(&slug),
                ) {
                    Ok(mut body_val) => {
                        if !ver.trim().is_empty()
                            && let Some(obj) = body_val.as_object_mut()
                        {
                            obj.insert(
                                "version".to_owned(),
                                serde_json::Value::String(ver.trim().to_owned()),
                            );
                        }
                        clear_input(&doc, "v8-skill-clawhub-owner");
                        clear_input(&doc, "v8-skill-clawhub-slug");
                        clear_input(&doc, "v8-skill-clawhub-ver");
                        wasm_net::spawn_workspace_json_post(
                            "clawhub".to_owned(),
                            "/v1/extensions/skills/ingest-source".to_owned(),
                            body_val.to_string(),
                            "skill_job",
                            with_controller,
                            patch_dom,
                        );
                    }
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            c.borrow_mut().state.workspace.error_banner = Some(err.to_string());
                        });
                        patch_dom();
                    }
                }
            }
            return;
        }
        if id == "v8-skill-stage-zip-form" {
            ev.prevent_default();
            let (current_epoch, current_gen) = CONTROLLER.with(|c| {
                let ctrl = c.borrow();
                (
                    ctrl.state.session.scope.session_epoch,
                    ctrl.state.workspace.active_request_generation,
                )
            });
            let live_file = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|doc| doc.get_element_by_id("v8-skill-zip-file"))
                .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
                .and_then(|input| input.files())
                .and_then(|files| files.get(0));
            let file_opt = live_file.or_else(|| {
                PENDING_SKILL_ZIP.with(|slot| {
                    slot.borrow()
                        .as_ref()
                        .filter(|(epoch, _)| *epoch == current_epoch)
                        .map(|(_, f)| f.clone())
                })
            });
            if let Some(file) = file_opt {
                PENDING_SKILL_ZIP.with(|slot| {
                    *slot.borrow_mut() = None;
                });
                let fname = file.name();
                let ab_promise = file.array_buffer();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Ok(ab) = wasm_bindgen_futures::JsFuture::from(ab_promise).await {
                        let fence_ok = CONTROLLER.with(|c| {
                            let ctrl = c.borrow();
                            ctrl.state.session.scope.session_epoch == current_epoch
                                && ctrl.state.workspace.active_request_generation == current_gen
                        });
                        if !fence_ok {
                            PENDING_SKILL_ZIP.with(|slot| {
                                *slot.borrow_mut() = None;
                            });
                            return;
                        }
                        let bytes = js_sys::Uint8Array::new(&ab).to_vec();
                        wasm_net::spawn_skill_zip_upload(fname, bytes, with_controller, patch_dom);
                    }
                });
            }
            return;
        }
        if id == "v8-mcp-discover-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let url = read_input(&doc, "v8-mcp-discover-url");
                match crate::workspace_contracts::build_mcp_discover_request(&url) {
                    Ok(body_val) => {
                        wasm_net::spawn_workspace_json_post(
                            "mcp_discover".to_owned(),
                            "/v1/mcp/providers/discover".to_owned(),
                            body_val.to_string(),
                            "mcp_discover",
                            with_controller,
                            patch_dom,
                        );
                    }
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            c.borrow_mut().state.workspace.error_banner = Some(err.to_string());
                        });
                        patch_dom();
                    }
                }
            }
            return;
        }
        if id == "v8-mcp-register-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let name = read_input(&doc, "v8-mcp-reg-name");
                let url = read_input(&doc, "v8-mcp-reg-url");
                let pinned_ver = read_input(&doc, "v8-mcp-reg-version");
                let _transport = read_input(&doc, "v8-mcp-reg-transport");
                let auth_mode = read_input(&doc, "v8-mcp-auth-mode");
                let provider_id: String = name
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_alphanumeric() {
                            ch.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let provider_id = provider_id.trim_matches('-').to_owned();
                let provider_id = if provider_id.len() < 3 {
                    format!("mcp-{provider_id}")
                } else {
                    provider_id
                };
                let discovered_tools_json = CONTROLLER.with(|c| {
                    let ws = &c.borrow().state.workspace;
                    if !ws.mcp_discovered_tools_json.is_empty() {
                        Some(ws.mcp_discovered_tools_json.clone())
                    } else {
                        None
                    }
                });
                let auth_mode_opt = if auth_mode.is_empty() {
                    Some("none")
                } else {
                    Some(auth_mode.as_str())
                };
                match crate::workspace_contracts::build_mcp_register_request(
                    &provider_id,
                    &name,
                    &url,
                    if pinned_ver.is_empty() {
                        "1.0.0"
                    } else {
                        &pinned_ver
                    },
                    auth_mode_opt,
                    discovered_tools_json.as_deref(),
                ) {
                    Ok(body_val) => {
                        clear_input(&doc, "v8-mcp-reg-name");
                        clear_input(&doc, "v8-mcp-reg-url");
                        wasm_net::spawn_workspace_json_post(
                            "mcp_register".to_owned(),
                            client_transport::routes::ROUTE_MCP_PROVIDERS.to_owned(),
                            body_val.to_string(),
                            "marketplace",
                            with_controller,
                            patch_dom,
                        );
                    }
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            c.borrow_mut().state.workspace.error_banner = Some(err.to_string());
                        });
                        patch_dom();
                    }
                }
            }
            return;
        }
        if id == "v8-mcp-cred-form" {
            ev.prevent_default();
            if let Some(pid) = target.get_attribute("data-mcp-id")
                && client_transport::routes::validate_segment(&pid).is_ok()
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
            {
                let key = read_input(&doc, "v8-mcp-cred-key");
                let secret = read_input(&doc, "v8-mcp-cred-secret");
                // Immediately clear secret input from DOM
                clear_input(&doc, "v8-mcp-cred-secret");
                match crate::workspace_contracts::build_mcp_credential_bind_request(&key, &secret) {
                    Ok(body_val) => {
                        wasm_net::spawn_workspace_json_post(
                            "mcp_credentials".to_owned(),
                            client_transport::routes::route_mcp_provider_action(
                                &pid,
                                "credentials",
                            ),
                            body_val.to_string(),
                            "marketplace",
                            with_controller,
                            patch_dom,
                        );
                    }
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            c.borrow_mut().state.workspace.error_banner = Some(err);
                        });
                        patch_dom();
                    }
                }
            }
            return;
        }
        if id == "v8-mcp-upgrade-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let endpoint = read_input(&doc, "v8-mcp-upgrade-endpoint");
                let target_version = read_input(&doc, "v8-mcp-upgrade-version");
                let attr_pid = target.get_attribute("data-mcp-id").unwrap_or_default();
                CONTROLLER.with(|c| {
                    use client_core::product_workspace::WorkspaceOperationIntent;
                    let mut ctrl = c.borrow_mut();
                    let session_epoch = ctrl.state.session.scope.session_epoch;
                    let req_gen = ctrl.state.workspace.active_request_generation;
                    let ws = &mut ctrl.state.workspace;
                    ws.error_banner = None;

                    let pid = if !attr_pid.trim().is_empty() {
                        attr_pid.trim().to_owned()
                    } else {
                        ws.mcp_upgrade_draft
                            .as_ref()
                            .map(|d| d.provider_id.clone())
                            .unwrap_or_default()
                    };
                    if endpoint.trim().is_empty() {
                        ws.error_banner = Some(
                            "Protocol error (mcp_upgrade): endpointUrl is required".to_owned(),
                        );
                        return;
                    }
                    if target_version.trim().is_empty()
                        || target_version.trim().eq_ignore_ascii_case("latest")
                    {
                        ws.error_banner = Some(
                            "Protocol error (mcp_upgrade): pinnedVersion must be non-empty and cannot be 'latest'"
                                .to_owned(),
                        );
                        return;
                    }
                    let Some(p) = ws
                        .mcp_providers
                        .iter()
                        .find(|p| p.provider_id == pid || p.id == pid)
                        .cloned()
                    else {
                        ws.error_banner = Some(format!(
                            "Protocol error (mcp_upgrade): MCP provider '{pid}' not loaded"
                        ));
                        return;
                    };
                    let slug = if p.provider_id.is_empty() {
                        p.id.clone()
                    } else {
                        p.provider_id.clone()
                    };
                    let current_tools: Vec<String> = serde_json::from_str::<serde_json::Value>(
                        &p.pinned_tools_json,
                    )
                    .ok()
                    .and_then(|v| {
                        v.as_array().map(|arr| {
                            arr.iter()
                                .filter_map(|t| {
                                    t.get("name")
                                        .or_else(|| t.get("sourceName"))
                                        .and_then(|x| x.as_str())
                                        .or_else(|| t.as_str())
                                        .map(str::to_owned)
                                })
                                .collect()
                        })
                    })
                    .unwrap_or_else(|| {
                        ws.mcp_discovery_by_provider
                            .get(&slug)
                            .map(|d| d.tool_names.clone())
                            .unwrap_or_default()
                    });

                    let draft_disc = ws
                        .mcp_upgrade_draft
                        .as_ref()
                        .and_then(|d| d.discovered.as_ref());
                    let (next_tools, next_tools_json, next_schema_digest) =
                        if let Some(disc) = draft_disc {
                            let digest = if !disc.schema_digest.is_empty() {
                                disc.schema_digest.clone()
                            } else {
                                p.schema_digest.clone()
                            };
                            (disc.tool_names.clone(), disc.tools_json.clone(), digest)
                        } else {
                            (
                                current_tools.clone(),
                                p.pinned_tools_json.clone(),
                                p.schema_digest.clone(),
                            )
                        };

                    if let Err(err) = crate::workspace_contracts::build_mcp_upgrade_request(
                        p.record_version,
                        endpoint.trim(),
                        target_version.trim(),
                        if next_tools_json.trim().is_empty() {
                            None
                        } else {
                            Some(next_tools_json.as_str())
                        },
                    ) {
                        ws.error_banner = Some(err.to_string());
                        return;
                    }

                    let (added_tools, removed_tools) =
                        crate::workspace_contracts::compute_mcp_schema_diff(
                            &current_tools,
                            &next_tools,
                        );
                    let summary_rows = vec![
                        ("Provider".to_owned(), format!("{} ({slug})", p.name)),
                        ("Record Version".to_owned(), p.record_version.to_string()),
                        (
                            "Endpoint".to_owned(),
                            format!("{} -> {}", p.endpoint, endpoint.trim()),
                        ),
                        (
                            "Version".to_owned(),
                            format!("{} -> {}", p.pinned_version, target_version.trim()),
                        ),
                        ("Schema Digest".to_owned(), next_schema_digest.clone()),
                        (
                            "Tools Added".to_owned(),
                            if added_tools.is_empty() {
                                "none".to_owned()
                            } else {
                                added_tools.join(", ")
                            },
                        ),
                        (
                            "Tools Removed".to_owned(),
                            if removed_tools.is_empty() {
                                "none".to_owned()
                            } else {
                                removed_tools.join(", ")
                            },
                        ),
                    ];
                    let intent = WorkspaceOperationIntent::McpUpgrade {
                        provider_id: slug.clone(),
                        record_version: p.record_version,
                        target_version: target_version.trim().to_owned(),
                        endpoint_url: endpoint.trim().to_owned(),
                        schema_digest: next_schema_digest,
                        tools_json: next_tools_json,
                    };
                    match crate::workspace_contracts::build_pending_confirmation(
                        intent,
                        session_epoch,
                        req_gen,
                        "MCPアップグレード確認".to_owned(),
                        format!(
                            "プロバイダ {} ({slug}) を {} へアップグレードしますか？",
                            p.name,
                            target_version.trim()
                        ),
                        summary_rows,
                    ) {
                        Ok(conf) => ws.pending_confirmation = Some(conf),
                        Err(err) => {
                            ws.pending_confirmation = None;
                            ws.error_banner = Some(err.to_string());
                        }
                    }
                });
                patch_dom();
            }
            return;
        }
        if id == "v8-console-task-filter-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let q = read_input(&doc, "v8-console-task-search");
                let st = read_input(&doc, "v8-console-task-status");
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    ctrl.state.workspace.console_tasks_query = q;
                    ctrl.state.workspace.console_tasks_status_filter = st;
                    ctrl.state.workspace.bump_request_generation();
                });
                wasm_net::spawn_refresh_console_subtab(with_controller, patch_dom);
            }
            return;
        }
        if id == "v8-console-steer-task-form" {
            ev.prevent_default();
            if let Some(tid) = target.get_attribute("data-task-id")
                && client_transport::routes::validate_segment(&tid).is_ok()
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
            {
                let msg = read_input(&doc, "v8-console-steer-input");
                clear_input(&doc, "v8-console-steer-input");
                if !msg.is_empty() {
                    let expected_rev = CONTROLLER.with(|c| {
                        c.borrow()
                            .state
                            .workspace
                            .selected_task_detail
                            .as_ref()
                            .map(|t| t.goal_revision.max(1))
                            .unwrap_or(1)
                    });
                    let Ok(body_val) =
                        crate::workspace_contracts::build_task_steer_request(&msg, expected_rev)
                    else {
                        return;
                    };
                    let body = body_val.to_string();
                    wasm_net::spawn_workspace_json_post(
                        "task_steer".to_owned(),
                        client_transport::routes::route_task_steer(&tid),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-memory-consent-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let recipient = read_input(&doc, "v8-memory-consent-recipient");
                clear_input(&doc, "v8-memory-consent-recipient");
                if client_transport::routes::validate_segment(&recipient).is_ok() {
                    let body =
                        serde_json::json!({ "granted": true, "scope": recipient }).to_string();
                    wasm_net::spawn_workspace_json_post(
                        "memory_consent".to_owned(),
                        format!(
                            "{}/{recipient}",
                            client_transport::routes::ROUTE_MEMORY_CONSENTS
                        ),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-memory-create-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let tid = read_input(&doc, "v8-memory-task-id");
                let key = read_input(&doc, "v8-memory-key");
                let val = read_input(&doc, "v8-memory-value");
                clear_input(&doc, "v8-memory-key");
                clear_input(&doc, "v8-memory-value");
                if client_transport::routes::validate_segment(&tid).is_ok()
                    && !key.is_empty()
                    && !val.is_empty()
                {
                    let body =
                        serde_json::json!({ "key": key, "value": val, "content": val }).to_string();
                    wasm_net::spawn_workspace_json_post(
                        "memory_create".to_owned(),
                        client_transport::routes::route_task_memory(&tid),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-campaign-create-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let name = read_input(&doc, "v8-campaign-name");
                let goal = read_input(&doc, "v8-campaign-goal");
                clear_input(&doc, "v8-campaign-name");
                clear_input(&doc, "v8-campaign-goal");
                if !name.is_empty() && !goal.is_empty() {
                    let body = serde_json::json!({ "title": name, "goalText": goal }).to_string();
                    wasm_net::spawn_workspace_json_post(
                        "campaign_create".to_owned(),
                        client_transport::routes::ROUTE_CAMPAIGNS.to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if let Some(cid) = target.get_attribute("data-chat-rename-form") {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let new_title = read_input(&doc, &format!("v8-chat-rename-input-{cid}"));
                CONTROLLER.with(|c| {
                    c.borrow_mut().renaming_chat_id = None;
                });
                if !new_title.is_empty() {
                    wasm_net::spawn_patch_chat(
                        cid,
                        serde_json::json!({"title": new_title}).to_string(),
                        with_controller,
                        patch_dom,
                    );
                } else {
                    patch_dom();
                }
            }
            return;
        }
        if id == "v8-context-policy-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let task_id = read_input(&doc, "v8-context-policy-task-id");
                let recipient = read_input(&doc, "v8-context-policy-recipient");
                let model = read_input(&doc, "v8-context-policy-model");
                let enabled_str = read_input(&doc, "v8-context-policy-enabled");
                let verifier_mode = read_input(&doc, "v8-context-policy-mode");
                let verifier = if verifier_mode.is_empty() {
                    read_input(&doc, "v8-context-policy-verifier")
                } else {
                    verifier_mode
                };
                if !task_id.is_empty() {
                    let _ = (model, enabled_str);
                    let vmode = if verifier.is_empty() {
                        "off".to_owned()
                    } else {
                        verifier
                    };
                    wasm_net::spawn_update_context_policy(
                        task_id,
                        if recipient.is_empty() {
                            "default".to_owned()
                        } else {
                            recipient
                        },
                        vmode,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-console-watch-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let title = read_input(&doc, "v8-console-watch-title");
                let prompt = read_input(&doc, "v8-console-watch-url");
                clear_input(&doc, "v8-console-watch-title");
                clear_input(&doc, "v8-console-watch-url");
                if !title.is_empty() {
                    wasm_net::spawn_create_watch(
                        title,
                        if prompt.is_empty() {
                            "Monitor updates".to_owned()
                        } else {
                            prompt
                        },
                        None,
                        None,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-notify-binding-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let channel = read_input(&doc, "v8-notify-channel");
                let label = read_input(&doc, "v8-notify-label");
                let target_val = read_input(&doc, "v8-notify-target");
                clear_input(&doc, "v8-notify-target");
                clear_input(&doc, "v8-notify-label");
                if !target_val.is_empty() {
                    let ch = if channel.is_empty() {
                        "webhook"
                    } else {
                        &channel
                    };
                    let lbl = if label.is_empty() {
                        target_val.clone()
                    } else {
                        label
                    };
                    let dest = if ch == "webhook" {
                        serde_json::json!({ "url": target_val })
                    } else {
                        serde_json::json!({ "target": target_val })
                    };
                    let body = serde_json::json!({
                        "channel": ch,
                        "label": lbl,
                        "destination": dest,
                        "consentGranted": true
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "notify_binding".to_owned(),
                        client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS.to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-device-pair-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let name = read_input(&doc, "v8-device-name");
                clear_input(&doc, "v8-device-name");
                if !name.is_empty() {
                    let body = serde_json::json!({ "displayName": name }).to_string();
                    wasm_net::spawn_workspace_json_post(
                        "device_pair".to_owned(),
                        "/v1/devices/pair/start".to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-extraction-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let url = read_input(&doc, "v8-extraction-url");
                clear_input(&doc, "v8-extraction-url");
                if !url.is_empty() {
                    let body = serde_json::json!({
                        "baseUrl": url,
                        "statusCode": 200,
                        "html": "<html><body></body></html>"
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "extraction_create".to_owned(),
                        client_transport::routes::ROUTE_WEB_EXTRACTION_ARTIFACTS.to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-artifact-generate-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let title = read_input(&doc, "v8-artifact-title");
                let kind = read_input(&doc, "v8-artifact-kind");
                let prompt = read_input(&doc, "v8-artifact-prompt");
                clear_input(&doc, "v8-artifact-title");
                clear_input(&doc, "v8-artifact-prompt");
                if !title.is_empty() && !prompt.is_empty() {
                    match crate::workspace_contracts::build_artifact_generate_request(
                        &kind, &title, &prompt,
                    ) {
                        Ok(body_val) => {
                            CONTROLLER.with(|c| {
                                let ws = &mut c.borrow_mut().state.workspace;
                                ws.artifact_error_detail = None;
                                ws.artifact_job_progress =
                                    Some(client_core::product_workspace::ArtifactJobProgress {
                                        job_id: None,
                                        operation: "generate".to_owned(),
                                        status: "running".to_owned(),
                                        progress_label: format!("Generating {kind}: {title}..."),
                                        cancellable: true,
                                    });
                            });
                            patch_dom();
                            let body = body_val.to_string();
                            wasm_net::spawn_workspace_json_post(
                                "artifact_generate".to_owned(),
                                client_transport::routes::ROUTE_ARTIFACTS_GENERATED.to_owned(),
                                body,
                                "artifact_mutation",
                                with_controller,
                                patch_dom,
                            );
                        }
                        Err(err) => {
                            CONTROLLER.with(|c| {
                                let ws = &mut c.borrow_mut().state.workspace;
                                ws.error_banner = Some(err.to_string());
                                ws.artifact_error_detail =
                                    Some(client_core::product_workspace::ArtifactErrorDetail {
                                        code: "INVALID_REQUEST".to_owned(),
                                        message: err.to_string(),
                                        retryable: false,
                                        fields: Vec::new(),
                                    });
                            });
                            patch_dom();
                        }
                    }
                }
            }
            return;
        }
        if id == "v8-artifact-revise-form" {
            ev.prevent_default();
            if let Some(aid) = target.get_attribute("data-artifact-id")
                && client_transport::routes::validate_segment(&aid).is_ok()
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
            {
                let prompt = read_input(&doc, "v8-artifact-revise-prompt");
                let scope_raw = read_input(&doc, "v8-artifact-revise-scope");
                let index_raw = read_input(&doc, "v8-artifact-revise-index");
                let sheet_raw = read_input(&doc, "v8-artifact-revise-sheet");
                let cell_raw = read_input(&doc, "v8-artifact-revise-cell");
                let rev_title_raw = read_input(&doc, "v8-artifact-revise-title");
                let rev_content_raw = read_input(&doc, "v8-artifact-revise-content");
                let parsed_idx = index_raw.trim().parse::<u32>().unwrap_or(1).max(1);
                let rev_target = match scope_raw.trim().to_ascii_lowercase().as_str() {
                    "slide" => crate::workspace_contracts::ArtifactRevisionTarget::Slide {
                        slide_number: parsed_idx,
                    },
                    "page" => crate::workspace_contracts::ArtifactRevisionTarget::Page {
                        page_index: parsed_idx,
                    },
                    "section" => crate::workspace_contracts::ArtifactRevisionTarget::Section {
                        section_index: parsed_idx,
                    },
                    "sheet" => crate::workspace_contracts::ArtifactRevisionTarget::Sheet {
                        sheet_name: sheet_raw.trim().to_owned(),
                        cell_ref: {
                            let c = cell_raw.trim();
                            if c.is_empty() {
                                None
                            } else {
                                Some(c.to_owned())
                            }
                        },
                    },
                    _ => crate::workspace_contracts::ArtifactRevisionTarget::Full,
                };
                let artifact_fmt = target
                    .get_attribute("data-artifact-format")
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        CONTROLLER.with(|c| {
                            c.borrow()
                                .state
                                .workspace
                                .generated_artifacts
                                .iter()
                                .find(|a| a.id == aid)
                                .map(|a| a.kind.clone())
                        })
                    });
                let opt_title = {
                    let t = rev_title_raw.trim();
                    if t.is_empty() { None } else { Some(t) }
                };
                let opt_content = {
                    let c = rev_content_raw.trim();
                    if c.is_empty() { None } else { Some(c) }
                };
                match crate::workspace_contracts::build_artifact_revise_request(
                    artifact_fmt.as_deref(),
                    opt_title,
                    &prompt,
                    Some(&rev_target),
                    opt_content,
                ) {
                    Ok(val) => {
                        clear_input(&doc, "v8-artifact-revise-prompt");
                        clear_input(&doc, "v8-artifact-revise-title");
                        clear_input(&doc, "v8-artifact-revise-content");
                        CONTROLLER.with(|c| {
                            let ws = &mut c.borrow_mut().state.workspace;
                            ws.artifact_error_detail = None;
                            ws.artifact_job_progress =
                                Some(client_core::product_workspace::ArtifactJobProgress {
                                    job_id: Some(aid.clone()),
                                    operation: "revise".to_owned(),
                                    status: "running".to_owned(),
                                    progress_label: format!("Revising artifact {aid}..."),
                                    cancellable: true,
                                });
                        });
                        patch_dom();
                        wasm_net::spawn_workspace_json_post(
                            "artifact_revise".to_owned(),
                            format!(
                                "{}/{aid}/revise",
                                client_transport::routes::ROUTE_ARTIFACTS_GENERATED
                            ),
                            val.to_string(),
                            "artifact_mutation",
                            with_controller,
                            patch_dom,
                        );
                    }
                    Err(err) => {
                        CONTROLLER.with(|c| {
                            let ws = &mut c.borrow_mut().state.workspace;
                            ws.error_banner = Some(err.to_string());
                            ws.artifact_error_detail =
                                Some(client_core::product_workspace::ArtifactErrorDetail {
                                    code: "INVALID_REQUEST".to_owned(),
                                    message: err.to_string(),
                                    retryable: false,
                                    fields: Vec::new(),
                                });
                        });
                        patch_dom();
                    }
                }
            }
            return;
        }
        if id == "v8-connector-create-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let name = read_input(&doc, "v8-connector-name");
                let url = read_input(&doc, "v8-connector-url");
                let auth = read_input(&doc, "v8-connector-auth");
                clear_input(&doc, "v8-connector-name");
                clear_input(&doc, "v8-connector-url");
                if !name.is_empty() && !url.is_empty() {
                    let body = serde_json::json!({
                        "manifest": {
                            "providerId": name,
                            "baseUrl": url,
                            "authMode": if auth.is_empty() { "api_key" } else { &auth }
                        }
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "connector_stage".to_owned(),
                        "/v1/connectors/manifests/stage".to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-connector-apikey-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let pid = read_input(&doc, "v8-connector-cred-id");
                let secret = read_input(&doc, "v8-connector-cred-secret");
                clear_input(&doc, "v8-connector-cred-secret");
                if client_transport::routes::validate_segment(&pid).is_ok() && !secret.is_empty() {
                    let body = serde_json::json!({ "credentialType": "api_key", "apiKey": secret })
                        .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "connector_credentials".to_owned(),
                        format!(
                            "{}/{pid}/credentials",
                            client_transport::routes::ROUTE_CONNECTORS
                        ),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-x-monitor-create-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let transport = read_input(&doc, "v8-x-monitor-transport");
                let monitor_kind = read_input(&doc, "v8-x-monitor-kind");
                let query = read_input(&doc, "v8-x-monitor-query");
                let interval_raw = read_input(&doc, "v8-x-monitor-interval");
                clear_input(&doc, "v8-x-monitor-query");
                let interval_s: f64 = interval_raw.parse().unwrap_or(60.0);
                if let Ok(body_val) = crate::workspace_contracts::build_x_monitor_create_request(
                    if transport.is_empty() {
                        "x_twifork_poll"
                    } else {
                        &transport
                    },
                    if monitor_kind.is_empty() {
                        "keyword_watch"
                    } else {
                        &monitor_kind
                    },
                    &query,
                    interval_s,
                    true,
                ) {
                    wasm_net::spawn_workspace_json_post(
                        "x_monitor_create".to_owned(),
                        client_transport::routes::ROUTE_X_CONNECTOR_MONITORS.to_owned(),
                        body_val.to_string(),
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-intelligence-analyze-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let query = read_input(&doc, "v8-intelligence-query");
                clear_input(&doc, "v8-intelligence-query");
                if !query.is_empty() {
                    let body = serde_json::json!({
                        "records": [{
                            "sourceKind": "user_provided",
                            "title": query,
                            "priceMinor": 1000,
                            "currency": "JPY"
                        }],
                        "targetCurrency": "JPY"
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "intelligence_analyze".to_owned(),
                        "/v1/intelligence/analyze".to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-intelligence-radar-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let topic = read_input(&doc, "v8-intelligence-radar-topic");
                clear_input(&doc, "v8-intelligence-radar-topic");
                if !topic.is_empty() {
                    let body = serde_json::json!({
                        "planId": "radar-ui-plan",
                        "slots": [{
                            "providerId": "search_router",
                            "strategy": "search_expansion",
                            "query": topic,
                            "isExploration": true
                        }]
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "intelligence_radar".to_owned(),
                        "/v1/intelligence/radar/plan".to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-event-sub-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let url = read_input(&doc, "v8-event-target-url");
                let types_raw = read_input(&doc, "v8-event-types");
                clear_input(&doc, "v8-event-target-url");
                clear_input(&doc, "v8-event-types");
                let event_types: Vec<String> = types_raw
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !url.is_empty() && !event_types.is_empty() {
                    let body = serde_json::json!({
                        "provider": "webhook",
                        "transport": "signed_webhook",
                        "providerStableIdentity": url,
                        "displayHint": url,
                        "goalTemplate": "Handle incoming webhook event",
                        "eventTypes": event_types,
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "event_sub_create".to_owned(),
                        client_transport::routes::ROUTE_EVENTS_SUBSCRIPTIONS.to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-dev-project-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let name = read_input(&doc, "v8-dev-project-name");
                let repo = read_input(&doc, "v8-dev-project-repo");
                clear_input(&doc, "v8-dev-project-name");
                clear_input(&doc, "v8-dev-project-repo");
                if !name.is_empty() && !repo.is_empty() {
                    let body = serde_json::json!({
                        "name": name,
                        "repository": repo,
                        "defaultBranch": "main",
                        "framework": "web",
                    })
                    .to_string();
                    wasm_net::spawn_workspace_json_post(
                        "dev_project_create".to_owned(),
                        client_transport::routes::ROUTE_DEVELOPMENT_PROJECTS.to_owned(),
                        body,
                        "console",
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-console-create-task-form" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                let goal = read_input(&doc, "v8-console-task-goal");
                let profile = read_input(&doc, "v8-console-task-profile");
                let deadline = read_input(&doc, "v8-console-task-deadline");
                if !goal.is_empty() {
                    CONTROLLER.with(|c| {
                        let mut ctrl = c.borrow_mut();
                        let ws = &mut ctrl.state.workspace;
                        ws.console_task_goal_draft = goal.clone();
                        ws.console_task_profile_draft = profile.clone();
                        ws.console_task_deadline_draft = deadline.clone();
                    });
                    wasm_net::spawn_create_console_task_resilient(
                        goal,
                        profile,
                        deadline,
                        with_controller,
                        patch_dom,
                    );
                }
            }
            return;
        }
        if id == "v8-ai-connection-form" {
            ev.prevent_default();
            let submit_plan = CONTROLLER.with(|c| {
                let ai = &mut c.borrow_mut().state.workspace.ai_connections;
                let Some(defn) = ai.active_provider_definition().cloned() else {
                    ai.status_message = Some("プロバイダ定義が選択されていません。".to_owned());
                    return None;
                };
                let is_edit = ai.editing_connection_id.is_some();
                if is_edit {
                    let has_secret_input = defn.fields.iter().any(|f| {
                        f.is_secret()
                            && ai
                                .form_values
                                .get(&f.id)
                                .is_some_and(|v| !v.trim().is_empty())
                    });
                    if has_secret_input {
                        ai.clear_transient_secrets();
                        ai.status_message = Some(
                            "APIキーの変更は「キーを交換」操作から実行してください。".to_owned(),
                        );
                        return None;
                    }
                }
                match client_transport::ai_connections::build_submission_payload(
                    &defn,
                    &ai.form_values,
                    is_edit,
                ) {
                    Ok(mut payload) => {
                        if is_edit {
                            for field in &defn.fields {
                                if field.is_secret() {
                                    payload.remove(&field.id);
                                }
                            }
                        }
                        let provider_id = defn.provider_id.clone();
                        let storage_target = ai.storage_target.clone();
                        let schema_revision = ai
                            .providers_schema
                            .as_ref()
                            .map(|s| s.revision)
                            .unwrap_or(1);
                        let editing_id = ai.editing_connection_id.clone();
                        ai.clear_transient_secrets();
                        Some((
                            provider_id,
                            storage_target,
                            schema_revision,
                            editing_id,
                            payload,
                        ))
                    }
                    Err(field_errors) => {
                        ai.field_errors = field_errors;
                        ai.status_message = Some("入力内容を確認してください。".to_owned());
                        None
                    }
                }
            });
            patch_dom();
            if let Some((provider_id, storage_target, schema_revision, editing_id, payload)) =
                submit_plan
            {
                wasm_net::spawn_submit_ai_connection(
                    provider_id,
                    storage_target,
                    schema_revision,
                    editing_id,
                    payload,
                    with_controller,
                    patch_dom,
                );
            }
            return;
        }
        if id == "v8-composer" {
            ev.prevent_default();
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Some(ta_el) = doc.get_element_by_id("v8-input")
                && let Ok(textarea) = ta_el.dyn_into::<HtmlTextAreaElement>()
            {
                let draft = textarea.value();
                if try_dispatch_codex_cli_task(&draft) {
                    textarea.set_value("");
                    patch_dom();
                    return;
                }
                let t = now_ms();
                let _ = wasm_net::restore_unresolved_idempotency_from_storage(with_controller);
                let (submitted, effects) = CONTROLLER.with(|c| {
                    c.borrow_mut()
                        .handle_composer_enter_with_effects(&draft, false, 13, false, t)
                });
                if submitted {
                    textarea.set_value("");
                    patch_dom();
                    wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
                } else if !effects.is_empty() {
                    patch_dom();
                    wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
                }
            }
        }
    }

    fn try_dispatch_codex_cli_task(draft: &str) -> bool {
        let is_codex = CONTROLLER
            .with(|c| c.borrow().state.chat.selected_model.as_deref() == Some("cli:codex"));
        if !is_codex {
            return false;
        }
        let prompt = draft.trim().to_owned();
        if prompt.is_empty() {
            return true;
        }
        let codex_conn_id = CONTROLLER.with(|c| {
            let ctrl = c.borrow();
            ctrl.state
                .workspace
                .ai_connections
                .cli_connections
                .iter()
                .find(|cli| {
                    let kind = cli.cli_kind.to_ascii_lowercase();
                    let status = cli.status.to_ascii_lowercase();
                    (kind == "codex_cli" || kind == "codex")
                        && matches!(status.as_str(), "connected" | "active" | "healthy")
                })
                .map(|cli| cli.id.clone())
        });
        if let Some(conn_id) = codex_conn_id {
            wasm_net::spawn_delegate_codex_task(conn_id, prompt, with_controller, patch_dom);
        } else {
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                ctrl.state.workspace.error_banner = Some(
                    "Codex CLI が未接続です。「設定 → AI接続 → サブスクリプション」から Codex を接続してください。"
                        .to_owned(),
                );
            });
        }
        true
    }

    fn handle_delegated_change(ev: Event) {
        let Some(target) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
            return;
        };
        if capture_v2_declarative_control(&target) {
            return;
        }
        if target.id() == "v8-notify-binding-select" || target.id() == "v8-notify-send-binding" {
            if let Ok(val) = js_sys::Reflect::get(&target, &JsValue::from_str("value"))
                && let Some(bid) = val.as_string()
            {
                CONTROLLER.with(|c| {
                    c.borrow_mut().state.workspace.notify_selected_binding_id = bid;
                });
                patch_dom();
            }
            return;
        }
        if target.id() == "v8-ai-provider-select" {
            if let Ok(val) = js_sys::Reflect::get(&target, &JsValue::from_str("value"))
                && let Some(pid) = val.as_string()
            {
                let selected = if pid.trim().is_empty() {
                    None
                } else {
                    Some(pid)
                };
                CONTROLLER.with(|c| {
                    let _ = c.borrow_mut().dispatch(Action::AiSelectProvider {
                        provider_id: selected,
                    });
                });
                patch_dom();
            }
            return;
        }
        if let Some(storage_target) = target.get_attribute("data-ai-storage-target") {
            CONTROLLER.with(|c| {
                let _ = c
                    .borrow_mut()
                    .dispatch(Action::AiSetStorageTarget { storage_target });
            });
            patch_dom();
            return;
        }
        if let Some(field_id) = target.get_attribute("data-ai-form-field") {
            let value = if target
                .get_attribute("type")
                .is_some_and(|t| t.eq_ignore_ascii_case("checkbox"))
            {
                let checked = js_sys::Reflect::get(&target, &JsValue::from_str("checked"))
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if checked { "true" } else { "false" }.to_owned()
            } else {
                js_sys::Reflect::get(&target, &JsValue::from_str("value"))
                    .ok()
                    .and_then(|v| v.as_string())
                    .unwrap_or_default()
            };
            CONTROLLER.with(|c| {
                let _ = c
                    .borrow_mut()
                    .dispatch(Action::AiSetFormField { field_id, value });
            });
            patch_dom();
            return;
        }
        if let Some(filter_kind) = target.get_attribute("data-ai-model-filter") {
            if let Ok(val) = js_sys::Reflect::get(&target, &JsValue::from_str("value"))
                && let Some(s) = val.as_string()
            {
                CONTROLLER.with(|c| {
                    let mut ctrl = c.borrow_mut();
                    let mut query = ctrl
                        .state
                        .workspace
                        .ai_connections
                        .model_filter_query
                        .clone();
                    let mut provider = ctrl
                        .state
                        .workspace
                        .ai_connections
                        .model_filter_provider
                        .clone();
                    let mut capability = ctrl
                        .state
                        .workspace
                        .ai_connections
                        .model_filter_capability
                        .clone();
                    match filter_kind.as_str() {
                        "query" => query = s,
                        "provider" => provider = s,
                        "capability" => capability = s,
                        _ => {}
                    }
                    let _ = ctrl.dispatch(Action::AiSetModelFilters {
                        query,
                        provider,
                        capability,
                    });
                });
                patch_dom();
            }
            return;
        }
        if target.id() == "v8-model-select" {
            if let Ok(val) = js_sys::Reflect::get(&target, &JsValue::from_str("value"))
                && let Some(model) = val.as_string()
                && !model.trim().is_empty()
            {
                CONTROLLER.with(|c| {
                    let _ = c.borrow_mut().dispatch(Action::SelectModel { model });
                });
                patch_dom();
            }
            return;
        }
        if target.id() == "v8-skill-zip-file" {
            let current_epoch = CONTROLLER.with(|c| c.borrow().state.session.scope.session_epoch);
            let picked = target
                .dyn_into::<HtmlInputElement>()
                .ok()
                .and_then(|input| input.files())
                .and_then(|files| files.get(0))
                .map(|file| (current_epoch, file));
            PENDING_SKILL_ZIP.with(|slot| {
                *slot.borrow_mut() = picked;
            });
            return;
        }
        if target.id() != "v8-file-input" {
            return;
        }
        let Ok(input) = target.dyn_into::<HtmlInputElement>() else {
            return;
        };
        if let Some(files) = input.files() {
            let picked = files_from_file_list(&files);
            enqueue_picked_files(&picked);
        }
        input.set_value("");
    }

    thread_local! {
        static NEXT_ATTACHMENT_SEQ: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
    }

    fn next_attachment_seq() -> u64 {
        NEXT_ATTACHMENT_SEQ.with(|seq| {
            let cur = seq.get();
            seq.set(cur.saturating_add(1));
            cur
        })
    }

    fn files_from_file_list(list: &web_sys::FileList) -> Vec<web_sys::File> {
        let mut out = Vec::with_capacity(list.length() as usize);
        for i in 0..list.length() {
            if let Some(file) = list.get(i) {
                out.push(file);
            }
        }
        out
    }

    fn extension_for_mime(mime: &str) -> &'static str {
        let base = mime.split(';').next().unwrap_or(mime).trim();
        match base {
            "image/png" => "png",
            "image/jpeg" | "image/jpg" => "jpg",
            "image/gif" => "gif",
            "image/webp" => "webp",
            "image/avif" => "avif",
            "application/pdf" => "pdf",
            "text/plain" => "txt",
            "text/markdown" => "md",
            "text/csv" => "csv",
            "application/json" => "json",
            "audio/mpeg" => "mp3",
            "audio/wav" | "audio/x-wav" => "wav",
            "video/mp4" => "mp4",
            "video/webm" => "webm",
            _ => "bin",
        }
    }

    fn enqueue_picked_files(files: &[web_sys::File]) {
        if files.is_empty() {
            return;
        }
        let mut candidates = Vec::with_capacity(files.len());
        let mut new_bytes: u64 = 0;
        for file in files {
            let byte_len = file.size() as u64;
            new_bytes = new_bytes.saturating_add(byte_len);
            candidates.push(PickedFileCandidate {
                file_name: file.name(),
                mime_type: file.type_(),
                byte_len,
            });
        }
        let (policy, existing_count, existing_bytes) = CONTROLLER.with(|c| {
            let ctrl = c.borrow();
            let count = ctrl.state.chat.attachments.len();
            let total: u64 = ctrl
                .state
                .chat
                .attachments
                .iter()
                .map(|a| a.byte_length)
                .sum();
            (ctrl.pick_policy, count, total)
        });
        if existing_count.saturating_add(candidates.len()) > policy.max_batch_files {
            CONTROLLER.with(|c| {
                c.borrow_mut().last_notice = Some(format!(
                    "添付できるファイルは合計 {} 件までです。",
                    policy.max_batch_files
                ));
            });
            patch_dom();
            return;
        }
        if existing_bytes.saturating_add(new_bytes) > policy.max_batch_bytes {
            CONTROLLER.with(|c| {
                c.borrow_mut().last_notice = Some(format!(
                    "添付ファイルの合計サイズ上限（{}）を超えています。",
                    format_byte_size(policy.max_batch_bytes)
                ));
            });
            patch_dom();
            return;
        }
        if let Err(err) = validate_picked_files(&candidates, &policy) {
            let notice = match err {
                BrowserAdapterError::BatchTooManyFiles { max_files, .. } => {
                    format!("一度に添付できるファイルは最大 {max_files} 件までです。")
                }
                BrowserAdapterError::BatchTooLarge { max_bytes, .. } => format!(
                    "添付ファイルの合計サイズ上限（{}）を超えています。",
                    format_byte_size(max_bytes)
                ),
                BrowserAdapterError::FileEmpty { file_name } => {
                    format!("空のファイル「{file_name}」は添付できません。")
                }
                BrowserAdapterError::FileTooLarge {
                    file_name,
                    max_bytes,
                    ..
                } => format!(
                    "「{file_name}」はサイズ上限（{}）を超えています。",
                    format_byte_size(max_bytes)
                ),
                other => format!("ファイルを添付できませんでした: {other:?}"),
            };
            CONTROLLER.with(|c| {
                c.borrow_mut().last_notice = Some(notice);
            });
            patch_dom();
            return;
        }
        let (captured_epoch, captured_channel_id) = CONTROLLER.with(|c| {
            let ctrl = c.borrow();
            (
                ctrl.state.session.scope.session_epoch,
                ctrl.state.chat.channel_id.clone(),
            )
        });
        let now_ms = js_sys::Date::now() as u64;
        for file in files {
            let seq = next_attachment_seq();
            let mtype = if file.type_().is_empty() {
                "application/octet-stream".to_owned()
            } else {
                file.type_()
            };
            let fname = if file.name().trim().is_empty() {
                let ext = extension_for_mime(&mtype);
                format!("pasted-{now_ms}-{seq}.{ext}")
            } else {
                file.name()
            };
            let byte_len = file.size() as u64;
            let pending_local_id = format!("pending-{seq}");
            let preview_object_url = if mtype.starts_with("image/") {
                web_sys::Url::create_object_url_with_blob(file).ok()
            } else {
                None
            };
            CONTROLLER.with(|c| {
                let mut ctrl = c.borrow_mut();
                let _ = ctrl.dispatch(Action::AddAttachmentDraft {
                    draft: client_core::AttachmentDraft {
                        local_id: pending_local_id.clone(),
                        file_name: fname.clone(),
                        media_type: mtype.clone(),
                        byte_length: byte_len,
                        sha256: None,
                        upload_id: None,
                        artifact_id: None,
                        progress_bytes: 0,
                        status: client_core::AttachmentUploadStatus::Uploading,
                        preview_object_url: preview_object_url.clone(),
                    },
                });
            });
            patch_dom();
            let idem = String::new();
            let expected_channel_id = captured_channel_id.clone();
            let file_cloned = file.clone();
            wasm_net::spawn_upload_attachment_file(
                captured_epoch,
                pending_local_id,
                expected_channel_id,
                fname,
                mtype,
                file_cloned,
                preview_object_url,
                idem,
                with_controller,
                patch_dom,
            );
        }
    }

    /// Mounts the Spaces V8 Rust/WASM Web App ONCE with incremental DOM patching,
    /// single-bind delegated listeners (zero `Closure::forget()`), and live session probe.
    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_namespace = console, js_name = error)]
        fn console_error(msg: &str);
    }

    #[wasm_bindgen]
    pub fn mount_spaces_v8_web() -> Result<(), JsValue> {
        std::panic::set_hook(Box::new(|info| {
            console_error(&format!("[client-app-web panic] {info}"));
        }));
        let already_mounted = MOUNTED_HANDLES.with(|m| m.borrow().is_some());
        if already_mounted {
            patch_dom();
            return Ok(());
        }

        let Some(window) = web_sys::window() else {
            return Ok(());
        };
        let Some(doc) = window.document() else {
            return Ok(());
        };
        let Some(root_mount) = doc.get_element_by_id("rust-v8-root") else {
            return Ok(());
        };

        sync_viewport(&window);

        // 1. Mount skeleton DOM exactly ONCE (never destroyed on state updates).
        let skeleton = CONTROLLER.with(|c| {
            let mut ctrl = c.borrow_mut();
            ctrl.dom_patches.mark_skeleton_mounted();
            ctrl.event_registry.bind_once();
            ctrl.render_initial_skeleton_html()
        });
        root_mount.set_inner_html(&skeleton);

        // 2. Bind delegated listeners ONCE and retain owned Closure handles (zero `forget()`).
        let mut bindings = Vec::with_capacity(12);
        let root_target: EventTarget = root_mount.clone().into();

        bind_event(
            &mut bindings,
            &root_target,
            "click",
            OwnedClosure::Event(Closure::new(handle_delegated_click)),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "submit",
            OwnedClosure::Submit(Closure::new(handle_delegated_submit)),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "change",
            OwnedClosure::Event(Closure::new(handle_delegated_change)),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "dragover",
            OwnedClosure::Event(Closure::new(|ev: Event| {
                let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
                    return;
                };
                if let Ok(Some(wrap)) = el.closest(".v8-composer-wrap")
                    && let Ok(drag_ev) = ev.dyn_into::<web_sys::DragEvent>()
                    && let Some(dt) = drag_ev.data_transfer()
                {
                    let types = dt.types();
                    let has_files = (0..types.length())
                        .any(|i| types.get(i).as_string().as_deref() == Some("Files"));
                    if has_files {
                        drag_ev.prevent_default();
                        let _ = wrap.set_attribute("data-drop-active", "true");
                    }
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "dragleave",
            OwnedClosure::Event(Closure::new(|ev: Event| {
                let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
                    return;
                };
                if let Ok(Some(wrap)) = el.closest(".v8-composer-wrap") {
                    let leaving_to_child = ev
                        .dyn_ref::<web_sys::MouseEvent>()
                        .and_then(|me| me.related_target())
                        .and_then(|rt| rt.dyn_into::<web_sys::Node>().ok())
                        .is_some_and(|node| wrap.contains(Some(&node)));
                    if !leaving_to_child {
                        let _ = wrap.remove_attribute("data-drop-active");
                    }
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "drop",
            OwnedClosure::Event(Closure::new(|ev: Event| {
                let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
                    return;
                };
                if let Ok(Some(wrap)) = el.closest(".v8-composer-wrap") {
                    ev.prevent_default();
                    let _ = wrap.remove_attribute("data-drop-active");
                    if let Ok(drag_ev) = ev.dyn_into::<web_sys::DragEvent>()
                        && let Some(dt) = drag_ev.data_transfer()
                        && let Some(files) = dt.files()
                    {
                        let picked = files_from_file_list(&files);
                        enqueue_picked_files(&picked);
                    }
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "paste",
            OwnedClosure::Event(Closure::new(|ev: Event| {
                let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
                    return;
                };
                if el.id() != "v8-input" {
                    return;
                }
                if let Ok(clip_ev) = ev.dyn_into::<web_sys::ClipboardEvent>()
                    && let Some(dt) = clip_ev.clipboard_data()
                {
                    let mut pasted_files = dt
                        .files()
                        .map(|fl| files_from_file_list(&fl))
                        .unwrap_or_default();
                    if pasted_files.is_empty() {
                        let items = dt.items();
                        for i in 0..items.length() {
                            if let Some(item) = items.get(i)
                                && item.kind() == "file"
                                && let Ok(Some(file)) = item.get_as_file()
                            {
                                pasted_files.push(file);
                            }
                        }
                    }
                    if !pasted_files.is_empty() {
                        clip_ev.prevent_default();
                        enqueue_picked_files(&pasted_files);
                    }
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "input",
            OwnedClosure::Event(Closure::new(|ev: Event| {
                let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
                    return;
                };
                if capture_v2_declarative_control(&el) {
                    return;
                }
                if let Some(field_id) = el.get_attribute("data-ai-form-field") {
                    if let Ok(val) = js_sys::Reflect::get(&el, &JsValue::from_str("value"))
                        && let Some(s) = val.as_string()
                    {
                        CONTROLLER.with(|c| {
                            let _ = c
                                .borrow_mut()
                                .dispatch(Action::AiSetFormField { field_id, value: s });
                        });
                    }
                    return;
                }
                if let Some(filter_kind) = el.get_attribute("data-ai-model-filter") {
                    if let Ok(val) = js_sys::Reflect::get(&el, &JsValue::from_str("value"))
                        && let Some(s) = val.as_string()
                    {
                        CONTROLLER.with(|c| {
                            let mut ctrl = c.borrow_mut();
                            let mut query = ctrl
                                .state
                                .workspace
                                .ai_connections
                                .model_filter_query
                                .clone();
                            let mut provider = ctrl
                                .state
                                .workspace
                                .ai_connections
                                .model_filter_provider
                                .clone();
                            let mut capability = ctrl
                                .state
                                .workspace
                                .ai_connections
                                .model_filter_capability
                                .clone();
                            match filter_kind.as_str() {
                                "query" => query = s,
                                "provider" => provider = s,
                                "capability" => capability = s,
                                _ => {}
                            }
                            let _ = ctrl.dispatch(Action::AiSetModelFilters {
                                query,
                                provider,
                                capability,
                            });
                        });
                        patch_dom();
                    }
                    return;
                }
                let eid = el.id();
                if eid == "v8-input"
                    && let Some(ta) = el.dyn_ref::<HtmlTextAreaElement>()
                {
                    let val = ta.value();
                    CONTROLLER.with(|c| {
                        let _ = c.borrow_mut().dispatch(Action::UpdateDraft { text: val });
                    });
                    return;
                }
                if eid == "v8-flyout-search"
                    && let Some(inp) = el.dyn_ref::<HtmlInputElement>()
                {
                    let val = inp.value();
                    CONTROLLER.with(|c| {
                        c.borrow_mut().flyout_search_query = val;
                    });
                    patch_dom();
                    return;
                }
                if let Ok(val) = js_sys::Reflect::get(&el, &JsValue::from_str("value"))
                    && let Some(s) = val.as_string()
                {
                    match eid.as_str() {
                        "v2-studio-prompt-input" => CONTROLLER.with(|c| {
                            c.borrow_mut().customization_v2.studio.prompt = s;
                        }),
                        "v8-console-task-goal" => CONTROLLER.with(|c| {
                            let ws = &mut c.borrow_mut().state.workspace;
                            ws.console_task_goal_draft = s;
                            ws.last_failed_task_idempotency_key = None;
                        }),
                        "v8-console-task-profile" => CONTROLLER.with(|c| {
                            let ws = &mut c.borrow_mut().state.workspace;
                            ws.console_task_profile_draft = s;
                            ws.last_failed_task_idempotency_key = None;
                        }),
                        "v8-console-task-deadline" => CONTROLLER.with(|c| {
                            let ws = &mut c.borrow_mut().state.workspace;
                            ws.console_task_deadline_draft = s;
                            ws.last_failed_task_idempotency_key = None;
                        }),
                        "v8-notify-send-title" => CONTROLLER
                            .with(|c| c.borrow_mut().state.workspace.notify_draft_title = s),
                        "v8-notify-send-body" => CONTROLLER
                            .with(|c| c.borrow_mut().state.workspace.notify_draft_body = s),
                        _ => {}
                    }
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "compositionstart",
            OwnedClosure::Composition(Closure::new(|ev: CompositionEvent| {
                if let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok())
                    && el.id() == "v8-input"
                {
                    CONTROLLER.with(|c| c.borrow_mut().ime.on_composition_start());
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "compositionupdate",
            OwnedClosure::Composition(Closure::new(|ev: CompositionEvent| {
                if let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok())
                    && el.id() == "v8-input"
                {
                    let data = ev.data().unwrap_or_default();
                    CONTROLLER.with(|c| c.borrow_mut().ime.on_composition_update(data));
                }
            })),
        )?;
        bind_event(
            &mut bindings,
            &root_target,
            "compositionend",
            OwnedClosure::Composition(Closure::new(|ev: CompositionEvent| {
                if let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok())
                    && el.id() == "v8-input"
                {
                    let data = ev.data().unwrap_or_default();
                    let t = now_ms();
                    CONTROLLER.with(|c| c.borrow_mut().ime.on_composition_end(data, t));
                }
            })),
        )?;
        let doc_key_target: EventTarget = doc.clone().into();
        bind_event(
            &mut bindings,
            &doc_key_target,
            "keydown",
            OwnedClosure::Keyboard(Closure::new(|ev: KeyboardEvent| {
                if ev.ctrl_key()
                    && ev.alt_key()
                    && ev.shift_key()
                    && ev.key().eq_ignore_ascii_case("r")
                {
                    ev.prevent_default();
                    CONTROLLER.with(|c| {
                        let mut ctrl = c.borrow_mut();
                        ctrl.state
                            .workspace
                            .safe_start
                            .trigger_emergency_reset("hotkey_ctrl_alt_shift_r");
                        ctrl.theme_preset = WebThemePreset::Dark;
                        ctrl.state.active_theme = builtin_dark();
                    });
                    patch_dom();
                    return;
                }
                let key = ev.key();
                if matches!(key.as_str(), "ArrowLeft" | "ArrowRight" | "Home" | "End")
                    && let Some(doc) = web_sys::window().and_then(|w| w.document())
                    && let Some(active_el) = doc.active_element()
                    && let Some(cur_sec) = active_el.get_attribute("data-workspace-hub-section")
                {
                    let all = client_view_model::WorkspaceHubSection::all();
                    if let Some(idx) = all.iter().position(|s| s.as_str() == cur_sec) {
                        let next_idx = match key.as_str() {
                            "ArrowRight" => (idx + 1) % all.len(),
                            "ArrowLeft" => (idx + all.len() - 1) % all.len(),
                            "Home" => 0,
                            "End" => all.len() - 1,
                            _ => idx,
                        };
                        let next_sec = all[next_idx];
                        ev.prevent_default();
                        CONTROLLER.with(|c| {
                            c.borrow_mut().set_workspace_hub_section(next_sec);
                        });
                        patch_dom();
                        let next_id = format!("v8-hub-tab-{}", next_sec.as_str());
                        if let Some(next_el) = doc.get_element_by_id(&next_id)
                            && let Ok(html_el) = next_el.dyn_into::<web_sys::HtmlElement>()
                        {
                            let _ = html_el.focus();
                        }
                        return;
                    }
                }
                if key == "Escape" {
                    let closed_confirm = CONTROLLER.with(|c| {
                        let mut ctrl = c.borrow_mut();
                        if ctrl.state.workspace.pending_confirmation.is_some() {
                            ctrl.state.workspace.pending_confirmation = None;
                            return true;
                        }
                        if ctrl.channel_drawer_open {
                            ctrl.channel_drawer_open = false;
                            return true;
                        }
                        false
                    });
                    if closed_confirm {
                        ev.prevent_default();
                        patch_dom();
                    }
                    return;
                }
                if key == "Tab" {
                    let has_confirm = CONTROLLER
                        .with(|c| c.borrow().state.workspace.pending_confirmation.is_some());
                    if has_confirm
                        && let Some(doc) = web_sys::window().and_then(|w| w.document())
                        && let Some(dlg) = doc.get_element_by_id("v8-workspace-confirm-dialog")
                        && let Ok(qsa_fn) = js_sys::Reflect::get(
                            dlg.as_ref(),
                            &JsValue::from_str("querySelectorAll"),
                        )
                        && let Ok(func) = qsa_fn.dyn_into::<js_sys::Function>()
                        && let Ok(list_val) = func.call1(
                            dlg.as_ref(),
                            &JsValue::from_str(
                                "button:not([disabled]), [tabindex]:not([tabindex=\"-1\"])",
                            ),
                        )
                    {
                        let nodes = js_sys::Array::from(&list_val);
                        let len = nodes.length();
                        if len > 0 {
                            let active = doc.active_element();
                            let mut cur_idx: Option<u32> = None;
                            for i in 0..len {
                                let n = nodes.get(i);
                                if active
                                    .as_ref()
                                    .is_some_and(|a| AsRef::<JsValue>::as_ref(a) == &n)
                                {
                                    cur_idx = Some(i);
                                    break;
                                }
                            }
                            let next_idx = match cur_idx {
                                Some(i) if ev.shift_key() => {
                                    if i == 0 {
                                        len - 1
                                    } else {
                                        i - 1
                                    }
                                }
                                Some(i) => (i + 1) % len,
                                None => 0,
                            };
                            if let Ok(html_el) = nodes.get(next_idx).dyn_into::<HtmlElement>() {
                                ev.prevent_default();
                                let _ = html_el.focus();
                            }
                            return;
                        }
                    }
                }
                if matches!(key.as_str(), "ArrowRight" | "ArrowLeft" | "Home" | "End")
                    && let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok())
                    && el.get_attribute("role").as_deref() == Some("tab")
                    && let Ok(Some(tablist)) = el.closest("[role=\"tablist\"]")
                    && let Ok(qsa_fn) = js_sys::Reflect::get(
                        tablist.as_ref(),
                        &JsValue::from_str("querySelectorAll"),
                    )
                    && let Ok(func) = qsa_fn.dyn_into::<js_sys::Function>()
                    && let Ok(list_val) =
                        func.call1(tablist.as_ref(), &JsValue::from_str("[role=\"tab\"]"))
                {
                    let tabs = js_sys::Array::from(&list_val);
                    let len = tabs.length();
                    if len > 1 {
                        let mut cur_idx = 0u32;
                        for i in 0..len {
                            if tabs.get(i) == *AsRef::<JsValue>::as_ref(&el) {
                                cur_idx = i;
                                break;
                            }
                        }
                        let next_idx = match key.as_str() {
                            "ArrowRight" => (cur_idx + 1) % len,
                            "ArrowLeft" => {
                                if cur_idx == 0 {
                                    len - 1
                                } else {
                                    cur_idx - 1
                                }
                            }
                            "Home" => 0,
                            "End" => len - 1,
                            _ => cur_idx,
                        };
                        if let Ok(html_el) = tabs.get(next_idx).dyn_into::<HtmlElement>() {
                            let tablist_id = tablist.id();
                            ev.prevent_default();
                            let _ = html_el.focus();
                            html_el.click();
                            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                                let active_opt = if !tablist_id.is_empty() {
                                    doc.get_element_by_id(&tablist_id).and_then(|tl| {
                                        tl.query_selector("[role=\"tab\"][aria-selected=\"true\"]")
                                            .ok()
                                            .flatten()
                                    })
                                } else {
                                    doc.query_selector(
                                        "[role=\"tablist\"] [role=\"tab\"][aria-selected=\"true\"]",
                                    )
                                    .ok()
                                    .flatten()
                                };
                                if let Some(active_tab) = active_opt
                                    && let Ok(active_html) = active_tab.dyn_into::<HtmlElement>()
                                {
                                    let _ = active_html.focus();
                                }
                            }
                        }
                        return;
                    }
                }
                if key != "Enter" {
                    return;
                }
                if let Some(el) = ev.target().and_then(|t| t.dyn_into::<Element>().ok())
                    && el.id() == "v8-input"
                    && let Some(ta) = el.dyn_ref::<HtmlTextAreaElement>()
                {
                    if !ev.is_composing()
                        && !ev.shift_key()
                        && try_dispatch_codex_cli_task(&ta.value())
                    {
                        ev.prevent_default();
                        ta.set_value("");
                        patch_dom();
                        return;
                    }
                    let t = now_ms();
                    let _ = wasm_net::restore_unresolved_idempotency_from_storage(with_controller);
                    let (submitted, effects) = CONTROLLER.with(|c| {
                        c.borrow_mut().handle_composer_enter_with_effects(
                            &ta.value(),
                            ev.is_composing(),
                            ev.key_code(),
                            ev.shift_key(),
                            t,
                        )
                    });
                    if submitted {
                        ev.prevent_default();
                        ta.set_value("");
                        patch_dom();
                        wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
                    } else if !effects.is_empty() {
                        ev.prevent_default();
                        patch_dom();
                        wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
                    }
                }
            })),
        )?;

        // HomeFlyout 200ms hover (zero layout shift: overlay is position:fixed)
        if let Some(home_btn) = doc.get_element_by_id("btn-home") {
            let home_target: EventTarget = home_btn.into();
            let hover_gen = std::rc::Rc::new(std::cell::Cell::new(0u64));
            let hover_gen_enter = hover_gen.clone();
            bind_event(
                &mut bindings,
                &home_target,
                "mouseenter",
                OwnedClosure::Event(Closure::new(move |_ev: Event| {
                    let g = hover_gen_enter.get().wrapping_add(1);
                    hover_gen_enter.set(g);
                    let gen_check = hover_gen_enter.clone();
                    spawn_local(async move {
                        let promise = js_sys::Promise::new(&mut |resolve, _| {
                            if let Some(w) = web_sys::window() {
                                let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(
                                    &resolve, 200,
                                );
                            }
                        });
                        let _ = JsFuture::from(promise).await;
                        if gen_check.get() == g {
                            CONTROLLER.with(|c| {
                                let mut ctrl = c.borrow_mut();
                                let _ = ctrl.dispatch(Action::HistoryHoverStart { now_ms: 0 });
                                let _ = ctrl.dispatch(Action::HistoryHoverTick { now_ms: 250 });
                            });
                            patch_dom();
                        }
                    });
                })),
            )?;
            let hover_gen_leave = hover_gen;
            bind_event(
                &mut bindings,
                &home_target,
                "mouseleave",
                OwnedClosure::Event(Closure::new(move |_ev: Event| {
                    hover_gen_leave.set(hover_gen_leave.get().wrapping_add(1));
                })),
            )?;
        }

        if let Some(feed_el) = doc.get_element_by_id("v8-feed") {
            let feed_clone = feed_el.clone();
            let feed_target: EventTarget = feed_el.into();
            bind_event(
                &mut bindings,
                &feed_target,
                "scroll",
                OwnedClosure::Event(Closure::new(move |_ev: Event| {
                    let top = feed_clone.scroll_top().max(0) as f32;
                    let vh = feed_clone.client_height().max(320) as f32;
                    let vw = feed_clone.client_width().max(320) as f32;
                    let html =
                        CONTROLLER.with(|c| c.borrow_mut().render_feed_slice_html(top, vh, vw, 4));
                    if let Some(doc) = web_sys::window().and_then(|w| w.document())
                        && let Some(msg_list) = doc.get_element_by_id("v8-message-list")
                    {
                        msg_list.set_inner_html(&html);
                    }
                })),
            )?;
        }

        let doc_target: EventTarget = doc.clone().into();
        let doc_for_vis = doc.clone();
        bind_event(
            &mut bindings,
            &doc_target,
            "visibilitychange",
            OwnedClosure::Event(Closure::new(move |_ev: Event| {
                let visible = doc_for_vis.visibility_state() == VisibilityState::Visible;
                CONTROLLER.with(|c| c.borrow_mut().handle_visibility_change(visible));
                if !visible {
                    wasm_net::close_observe_ws();
                }
                patch_dom();
            })),
        )?;

        let win_target: EventTarget = window.clone().into();
        let win_for_resize = window.clone();
        bind_event(
            &mut bindings,
            &win_target,
            "resize",
            OwnedClosure::Event(Closure::new(move |_ev: Event| {
                sync_viewport(&win_for_resize);
                patch_dom();
            })),
        )?;

        let win_for_hash = window.clone();
        bind_event(
            &mut bindings,
            &win_target,
            "hashchange",
            OwnedClosure::Event(Closure::new(move |_ev: Event| {
                if let Ok(hash) = win_for_hash.location().hash() {
                    if wasm_net::consume_programmatic_hash(&hash) {
                        return;
                    }
                    let effects = CONTROLLER.with(|c| {
                        c.borrow_mut()
                            .apply_deep_link(&hash)
                            .map(|(_, eff)| eff)
                            .unwrap_or_default()
                    });
                    patch_dom();
                    wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
                }
            })),
        )?;

        bind_event(
            &mut bindings,
            &win_target,
            "storage",
            OwnedClosure::Event(Closure::new(move |_ev: Event| {
                if wasm_net::restore_unresolved_idempotency_from_storage(with_controller) > 0 {
                    patch_dom();
                }
            })),
        )?;

        MOUNTED_HANDLES.with(|m| {
            *m.borrow_mut() = Some(MountedDomHandles {
                _bindings: bindings,
            });
        });

        // 2.5. Apply legacy URL query parameters (?ui=classic|v8, ?tab=..., ?sub=..., ?safe_mode=1)
        // and one-time non-secret Safe-Start localStorage migration.
        if let Ok(search) = window.location().search()
            && !search.is_empty()
        {
            let _ = CONTROLLER.with(|c| c.borrow_mut().apply_legacy_url_query(&search));
        }
        if let Ok(Some(storage)) = window.local_storage() {
            for legacy_key in [
                "aiagent.v8.safestart.state.v1",
                "aiagent.v8.studio.lkg.v1.record",
            ] {
                if let Ok(Some(raw)) = storage.get_item(legacy_key) {
                    if let Some(migrated) = client_core::migrate_legacy_safestart_json(&raw) {
                        CONTROLLER.with(|c| {
                            let mut ctrl = c.borrow_mut();
                            if ctrl.state.workspace.safe_start.lkg_theme_id.is_none() {
                                ctrl.state.workspace.safe_start.lkg_theme_id =
                                    migrated.lkg_theme_id;
                            }
                            for qid in migrated.quarantined_ids {
                                if !ctrl
                                    .state
                                    .workspace
                                    .safe_start
                                    .quarantined_ids
                                    .contains(&qid)
                                {
                                    ctrl.state.workspace.safe_start.quarantined_ids.push(qid);
                                }
                            }
                        });
                    }
                    let _ = storage.remove_item(legacy_key);
                }
            }
        }

        // 3. Initial incremental patch (shows #v8-login-view while probing session).
        patch_dom();

        // 3.5. Restore secret-free unresolved idempotency snapshots across reload/multi-tab.
        let _ = wasm_net::restore_unresolved_idempotency_from_storage(with_controller);

        // 4. Probe GET /v1/auth/session via real same-origin fetch.
        wasm_net::spawn_bootstrap_session(with_controller, patch_dom);
        Ok(())
    }

    #[wasm_bindgen(start)]
    pub fn start() -> Result<(), JsValue> {
        mount_spaces_v8_web()
    }

    #[wasm_bindgen]
    pub fn web_app_status_json() -> String {
        CONTROLLER.with(|c| c.borrow().status_json())
    }

    #[wasm_bindgen]
    pub fn web_app_cycle_theme() -> Result<String, JsValue> {
        CONTROLLER.with(|c| {
            c.borrow_mut().cycle_theme();
        });
        patch_dom();
        Ok(web_app_status_json())
    }

    #[wasm_bindgen]
    pub fn web_app_apply_hash(hash: &str) -> Result<String, JsValue> {
        let effects = CONTROLLER.with(|c| {
            c.borrow_mut()
                .apply_deep_link(hash)
                .map(|(_, eff)| eff)
                .unwrap_or_default()
        });
        patch_dom();
        wasm_net::spawn_execute_effects(effects, with_controller, patch_dom);
        Ok(web_app_status_json())
    }

    #[wasm_bindgen]
    pub fn web_app_cui_t18_status_json() -> String {
        CONTROLLER.with(|c| {
            serde_json::to_string(&c.borrow().cui_t18.status()).unwrap_or_else(|_| "{}".to_owned())
        })
    }

    #[wasm_bindgen]
    pub fn web_app_render_v2_slots_html() -> String {
        CONTROLLER.with(|c| c.borrow().customization_v2.render_slots_html())
    }

    #[wasm_bindgen]
    pub fn web_app_apply_theme_v2_cssom() -> Result<usize, JsValue> {
        let win = web_sys::window().ok_or_else(|| JsValue::from_str("window unavailable"))?;
        let doc = win
            .document()
            .ok_or_else(|| JsValue::from_str("document unavailable"))?;
        CONTROLLER.with(|c| {
            let resolved = c.borrow().customization_v2.resolved_theme_v2.clone();
            crate::customization_v2_ui::apply_theme_v2_cssom(&doc, &resolved)
                .map_err(|e| JsValue::from_str(&e))
        })
    }

    /// Dispatches Platform 2.0 DOM actions (`studio`, `manager`, `safe`, `bisect`) from WASM event handlers.
    #[wasm_bindgen]
    pub fn web_app_dispatch_v2_action(
        category: &str,
        action: &str,
        arg1: Option<String>,
        arg2: Option<String>,
    ) -> Result<String, JsValue> {
        CONTROLLER
            .with(|c| {
                let mut ctrl = c.borrow_mut();
                match category {
                    "studio" => {
                        ctrl.handle_v2_studio_action(action, arg1.as_deref(), arg2.as_deref())
                    }
                    "manager" => ctrl.handle_v2_manager_action(action, arg1.as_deref()),
                    "safe" => ctrl.handle_v2_safe_mode_action(action),
                    "bisect" => ctrl.handle_v2_bisect_action(action),
                    other => Err(format!("unknown v2 action category: {other}")),
                }
            })
            .map_err(|e| JsValue::from_str(&e))
    }
}

impl WebAppController {
    /// Dispatches a typed [`client_view_model::autonomy::AutonomyActionIntent`] in the Web shell,
    /// enforcing Endless Run default-off opt-in guards and queueing the intent for transport execution.
    pub fn dispatch_autonomy_intent(
        &mut self,
        intent: client_view_model::autonomy::AutonomyActionIntent,
    ) -> Result<(), String> {
        use client_view_model::autonomy::{AutonomyActionIntent, GoalKindVm};
        match &intent {
            AutonomyActionIntent::CreateGoal {
                goal_kind: GoalKindVm::UntilStopped,
                endless_run_enabled: false,
                ..
            }
            | AutonomyActionIntent::CreateCampaign {
                endless_run_enabled: false,
                ..
            } => {
                let msg = "Endless Run is OFF by default; explicit opt-in is required.".to_owned();
                self.autonomy_panel
                    .handle_error("ENDLESS_RUN_OPT_IN_REQUIRED", msg.clone());
                return Err(msg);
            }
            _ => {}
        }
        self.pending_autonomy_intents.push(intent);
        Ok(())
    }

    /// Handles HTTP 409 `RevisionConflict` in the Web shell by surfacing an error banner
    /// and queueing the automatic refetch intent for the conflicted resource tab.
    pub fn handle_autonomy_revision_conflict(
        &mut self,
        resource: &str,
        resource_id: &str,
        message: &str,
    ) -> client_view_model::autonomy::AutonomyActionIntent {
        let follow_up =
            self.autonomy_panel
                .handle_revision_conflict(resource, resource_id, message);
        self.pending_autonomy_intents.push(follow_up.clone());
        follow_up
    }

    /// Drains queued [`client_view_model::autonomy::AutonomyActionIntent`] operations for the browser executor.
    pub fn take_pending_autonomy_intents(
        &mut self,
    ) -> Vec<client_view_model::autonomy::AutonomyActionIntent> {
        std::mem::take(&mut self.pending_autonomy_intents)
    }

    /// Renders the zero-React Rust Autonomy Controls panel HTML (`C-P1 #5`).
    #[must_use]
    pub fn render_schedule_list_items_html(&self) -> String {
        if self.autonomy_panel.schedules.is_empty() {
            return "<li class=\"v8-cap-empty v8-muted\">登録済みの定期スケジュールはありません。上のフォームから追加できます。</li>".to_owned();
        }
        let mut out = String::new();
        for s in &self.autonomy_panel.schedules {
            let (badge, tone, toggle_action, toggle_label) = if s.enabled {
                ("有効", "ok", "pause", "一時停止")
            } else {
                ("停止中", "warn", "resume", "再開")
            };
            let raw_cron = s.cron_expr.as_deref().unwrap_or("");
            let human_sched = if raw_cron.trim().is_empty() {
                "1回限り".to_owned()
            } else {
                format_cron_human_ja(raw_cron)
            };
            let tz_label = format_timezone_human_ja(&s.timezone_id);
            let goal_str = if s.goal.trim().is_empty() {
                s.schedule_id.as_str()
            } else {
                s.goal.as_str()
            };
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "<li class=\"v8-schedule-row\" data-schedule-id=\"{}\">\
                       <div class=\"v8-schedule-meta\">\
                         <strong>{}</strong>\
                         <span class=\"v8-status-pill\" data-tone=\"{tone}\">{badge}</span>\
                         <span class=\"v8-schedule-when\" title=\"Cron: {}\">{} · {}</span>\
                       </div>\
                       <div class=\"v8-schedule-actions\">\
                         <button type=\"button\" class=\"v8-btn\" data-schedule-action=\"{toggle_action}\" data-schedule-id=\"{}\">{toggle_label}</button>\
                         <button type=\"button\" class=\"v8-btn v8-btn-subtle-danger\" data-schedule-action=\"disable\" data-schedule-id=\"{}\">無効化</button>\
                       </div>\
                     </li>",
                    escape_html(&s.schedule_id),
                    escape_html(goal_str),
                    escape_html(raw_cron),
                    escape_html(&human_sched),
                    escape_html(&tz_label),
                    escape_html(&s.schedule_id),
                    escape_html(&s.schedule_id),
                ),
            );
        }
        out
    }

    pub fn render_autonomy_panel_html(&self) -> String {
        use client_view_model::autonomy::{AutonomyTab, ScheduleControlVm};
        let mut tabs_html = String::new();
        for &tab in AutonomyTab::all() {
            let active = self.autonomy_panel.active_tab == tab;
            tabs_html.push_str(&format!(
                "<button type=\"button\" class=\"v8-tab-btn\" data-autonomy-tab=\"{}\" aria-selected=\"{active}\">{}</button>",
                escape_html(tab.label()),
                escape_html(tab.label()),
            ));
        }
        let banner_html = self
            .autonomy_panel
            .error_banner
            .as_ref()
            .map(|b| {
                format!(
                    "<div class=\"v8-error-banner\" role=\"alert\" data-autonomy-conflict=\"{}\">[{}] {}</div>",
                    b.is_revision_conflict,
                    escape_html(&b.code),
                    escape_html(&b.message),
                )
            })
            .unwrap_or_default();
        let endless_checked = if self.autonomy_panel.endless_run_enabled {
            " checked"
        } else {
            ""
        };
        let body_html = match self.autonomy_panel.active_tab {
            AutonomyTab::Goals => {
                let mut items = String::new();
                for g in &self.autonomy_panel.goals {
                    items.push_str(&format!(
                        "<li data-goal-id=\"{}\"><strong>{}</strong> [rev {}] — {} ({})</li>",
                        escape_html(&g.goal_id),
                        escape_html(&g.objective),
                        g.revision,
                        escape_html(&g.status_explanation()),
                        escape_html(&g.budget_summary()),
                    ));
                }
                format!("<ul id=\"v8-autonomy-goals\" role=\"list\">{items}</ul>")
            }
            AutonomyTab::Schedules => {
                let mut items = String::new();
                for s in &self.autonomy_panel.schedules {
                    items.push_str(&format!(
                        "<li data-schedule-id=\"{}\"><strong>{}</strong> [ver {}]</li>",
                        escape_html(&s.schedule_id),
                        escape_html(&s.goal),
                        s.record_version,
                    ));
                }
                format!(
                    "<p class=\"v8-notice\">{}</p><ul id=\"v8-autonomy-schedules\" role=\"list\">{items}</ul>",
                    escape_html(ScheduleControlVm::disable_vs_cancel_notice()),
                )
            }
            AutonomyTab::Campaigns => {
                let mut items = String::new();
                for c in &self.autonomy_panel.campaigns {
                    items.push_str(&format!(
                        "<li data-campaign-id=\"{}\"><strong>{}</strong> [cv {}] — {} ({})</li>",
                        escape_html(&c.campaign_id),
                        escape_html(&c.campaign_id),
                        c.control_version,
                        escape_html(&c.wait_summary()),
                        escape_html(&c.budget_summary()),
                    ));
                }
                format!("<ul id=\"v8-autonomy-campaigns\" role=\"list\">{items}</ul>")
            }
        };
        format!(
            "<section id=\"v8-autonomy-panel\" aria-label=\"Autonomy Controls\" data-endless-run-enabled=\"{}\">\
             <header class=\"v8-autonomy-header\"><h3>Autonomy Controls</h3>\
             <div role=\"tablist\">{tabs_html}</div>\
             <label><input type=\"checkbox\" data-autonomy-endless-opt-in=\"1\"{endless_checked} /> Enable Endless Run (explicit opt-in)</label>\
             </header>{banner_html}{body_html}</section>",
            self.autonomy_panel.endless_run_enabled,
        )
    }
}

/// Converts the human-friendly schedule picker inputs into a standard 5-field Cron expression.
#[must_use]
pub fn build_cron_from_picker(cadence: &str, time_hhmm: &str) -> String {
    let mut parts = time_hhmm.trim().split(':');
    let hour: u32 = parts
        .next()
        .and_then(|h| h.parse().ok())
        .filter(|&h| h < 24)
        .unwrap_or(9);
    let min: u32 = parts
        .next()
        .and_then(|m| m.parse().ok())
        .filter(|&m| m < 60)
        .unwrap_or(0);
    match cadence {
        "daily" => format!("{min} {hour} * * *"),
        "weekly_mon" => format!("{min} {hour} * * 1"),
        "weekly_fri" => format!("{min} {hour} * * 5"),
        "monthly_1" => format!("{min} {hour} 1 * *"),
        "hourly" => format!("{min} * * * *"),
        _ => format!("{min} {hour} * * 1-5"),
    }
}

/// Converts a 5-field Cron expression into readable Japanese (falling back to the raw string).
#[must_use]
pub fn format_cron_human_ja(cron_expr: &str) -> String {
    let fields: Vec<&str> = cron_expr.split_whitespace().collect();
    if fields.len() != 5 {
        return cron_expr.to_owned();
    }
    let (min_f, hour_f, dom_f, mon_f, dow_f) =
        (fields[0], fields[1], fields[2], fields[3], fields[4]);
    if mon_f != "*" {
        return cron_expr.to_owned();
    }
    if let Some(step) = min_f.strip_prefix("*/")
        && hour_f == "*"
        && dom_f == "*"
        && dow_f == "*"
        && let Ok(n) = step.parse::<u32>()
    {
        return format!("{n}分ごと");
    }
    let Ok(min) = min_f.parse::<u32>() else {
        return cron_expr.to_owned();
    };
    if min >= 60 {
        return cron_expr.to_owned();
    }
    if hour_f == "*" && dom_f == "*" && dow_f == "*" {
        return format!("毎時 {min:02}分");
    }
    let Ok(hour) = hour_f.parse::<u32>() else {
        return cron_expr.to_owned();
    };
    if hour >= 24 {
        return cron_expr.to_owned();
    }
    let hhmm = format!("{hour:02}:{min:02}");
    if dom_f == "*" {
        return match dow_f {
            "*" => format!("毎日 {hhmm}"),
            "1-5" | "MON-FRI" => format!("平日（月〜金） {hhmm}"),
            "0,6" | "6,0" | "SAT,SUN" => format!("週末（土日） {hhmm}"),
            "0" | "7" | "SUN" => format!("毎週 日曜 {hhmm}"),
            "1" | "MON" => format!("毎週 月曜 {hhmm}"),
            "2" | "TUE" => format!("毎週 火曜 {hhmm}"),
            "3" | "WED" => format!("毎週 水曜 {hhmm}"),
            "4" | "THU" => format!("毎週 木曜 {hhmm}"),
            "5" | "FRI" => format!("毎週 金曜 {hhmm}"),
            "6" | "SAT" => format!("毎週 土曜 {hhmm}"),
            _ => cron_expr.to_owned(),
        };
    }
    if dow_f == "*"
        && let Ok(day) = dom_f.parse::<u32>()
        && (1..=31).contains(&day)
    {
        return format!("毎月{day}日 {hhmm}");
    }
    cron_expr.to_owned()
}

#[must_use]
pub fn format_byte_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[must_use]
pub fn attachment_kind_badge_ja(media_type: &str, file_name: &str) -> (&'static str, &'static str) {
    let mime = media_type.trim().to_ascii_lowercase();
    let lower_name = file_name.trim().to_ascii_lowercase();
    if mime.starts_with("image/")
        || lower_name.ends_with(".png")
        || lower_name.ends_with(".jpg")
        || lower_name.ends_with(".jpeg")
        || lower_name.ends_with(".webp")
        || lower_name.ends_with(".gif")
    {
        ("image", "画像")
    } else if mime == "application/pdf" || lower_name.ends_with(".pdf") {
        ("pdf", "PDF")
    } else if mime.starts_with("audio/")
        || lower_name.ends_with(".mp3")
        || lower_name.ends_with(".wav")
        || lower_name.ends_with(".m4a")
    {
        ("audio", "音声")
    } else if mime.starts_with("video/") || lower_name.ends_with(".mp4") {
        ("video", "動画")
    } else if mime == "text/csv" || lower_name.ends_with(".csv") || lower_name.ends_with(".xlsx") {
        ("data", "表データ")
    } else if mime.starts_with("text/")
        || lower_name.ends_with(".md")
        || lower_name.ends_with(".json")
        || lower_name.ends_with(".txt")
    {
        ("text", "テキスト")
    } else {
        ("file", "ファイル")
    }
}

fn format_timezone_human_ja(tz: &str) -> String {
    match tz.trim() {
        "Asia/Tokyo" => "日本時間".to_owned(),
        "UTC" => "UTC".to_owned(),
        "America/Los_Angeles" => "米国太平洋".to_owned(),
        "America/New_York" => "米国東部".to_owned(),
        "Europe/London" => "英国時間".to_owned(),
        other => other.to_owned(),
    }
}

#[cfg(test)]
mod autonomy_web_wiring_tests {
    use super::*;
    use client_view_model::autonomy::{AutonomyActionIntent, AutonomyTab};

    #[test]
    fn web_controller_wires_autonomy_panel_default_off_and_conflict_refetch() {
        let mut ctrl = WebAppController::new();
        assert!(!ctrl.autonomy_panel.endless_run_enabled);
        assert!(
            ctrl.dispatch_autonomy_intent(AutonomyActionIntent::CreateCampaign {
                goal_text: "Endless".to_owned(),
                endless_run_enabled: false,
                max_cycles: 5,
                max_cost_micro_usd: 1_000_000,
            })
            .is_err()
        );

        ctrl.autonomy_panel.active_tab = AutonomyTab::Goals;
        let follow_up = ctrl.handle_autonomy_revision_conflict(
            "schedule",
            "sched-9",
            "expected version 2, current 3",
        );
        assert_eq!(follow_up, AutonomyActionIntent::RefreshSchedules);
        assert_eq!(
            ctrl.autonomy_panel.pending_refetch,
            Some(AutonomyTab::Schedules)
        );
        assert_eq!(
            ctrl.take_pending_autonomy_intents(),
            vec![AutonomyActionIntent::RefreshSchedules]
        );

        let html = ctrl.render_autonomy_panel_html();
        assert!(html.contains("id=\"v8-autonomy-panel\""));
        assert!(html.contains("data-endless-run-enabled=\"false\""));
        assert!(html.contains("REVISION_CONFLICT"));
    }

    #[test]
    fn cron_picker_and_human_ja_formatting_cover_common_and_edge_cases() {
        assert_eq!(build_cron_from_picker("weekdays", "09:00"), "0 9 * * 1-5");
        assert_eq!(build_cron_from_picker("daily", "07:30"), "30 7 * * *");
        assert_eq!(build_cron_from_picker("weekly_mon", "10:15"), "15 10 * * 1");
        assert_eq!(build_cron_from_picker("weekly_fri", "18:45"), "45 18 * * 5");
        assert_eq!(build_cron_from_picker("monthly_1", "00:05"), "5 0 1 * *");
        assert_eq!(build_cron_from_picker("hourly", "23:40"), "40 * * * *");

        assert_eq!(format_cron_human_ja("0 9 * * 1-5"), "平日（月〜金） 09:00");
        assert_eq!(format_cron_human_ja("30 7 * * *"), "毎日 07:30");
        assert_eq!(format_cron_human_ja("15 * * * *"), "毎時 15分");
        assert_eq!(format_cron_human_ja("*/10 * * * *"), "10分ごと");
        assert_eq!(format_cron_human_ja("0 8 1 * *"), "毎月1日 08:00");
        assert_eq!(format_cron_human_ja("0 9 * * 0,6"), "週末（土日） 09:00");
        assert_eq!(format_cron_human_ja("invalid cron"), "invalid cron");

        assert_eq!(format_timezone_human_ja("Asia/Tokyo"), "日本時間");
        assert_eq!(format_timezone_human_ja("UTC"), "UTC");
        assert_eq!(format_timezone_human_ja("Asia/Singapore"), "Asia/Singapore");
    }

    #[test]
    fn render_schedule_list_items_html_uses_disable_action_and_escapes_fields() {
        let mut ctrl = WebAppController::new();
        assert!(
            ctrl.render_schedule_list_items_html()
                .contains("登録済みの定期スケジュールはありません")
        );

        ctrl.autonomy_panel
            .schedules
            .push(client_view_model::autonomy::ScheduleControlVm {
                schedule_id: "sched-1".to_owned(),
                goal: "毎朝<要約>".to_owned(),
                kind: "cron".to_owned(),
                cron_expr: Some("0 9 * * 1-5".to_owned()),
                timezone_id: "Asia/Tokyo".to_owned(),
                catchup_policy: "skip".to_owned(),
                next_fire_at: None,
                enabled: true,
                record_version: 2,
                definition_revision: 1,
            });
        let html = ctrl.render_schedule_list_items_html();
        assert!(html.contains("毎朝&lt;要約&gt;"));
        assert!(html.contains("平日（月〜金） 09:00"));
        assert!(html.contains("日本時間"));
        assert!(html.contains("data-schedule-action=\"pause\""));
        assert!(html.contains("data-schedule-action=\"disable\""));
        assert!(!html.contains("data-schedule-action=\"delete\""));
    }

    #[test]
    fn chat_attachment_chips_render_kind_size_thumb_status_and_remove_button() {
        assert_eq!(format_byte_size(512), "512 B");
        assert_eq!(format_byte_size(2048), "2.0 KB");
        assert_eq!(format_byte_size(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(
            attachment_kind_badge_ja("image/png", "pic.png"),
            ("image", "画像")
        );
        assert_eq!(
            attachment_kind_badge_ja("application/pdf", "spec.pdf"),
            ("pdf", "PDF")
        );
        assert_eq!(
            attachment_kind_badge_ja("audio/wav", "memo.wav"),
            ("audio", "音声")
        );
        assert_eq!(
            attachment_kind_badge_ja("text/csv", "data.csv"),
            ("data", "表データ")
        );

        let mut ctrl = WebAppController::new();
        let _ = ctrl.dispatch(Action::AddAttachmentDraft {
            draft: client_core::AttachmentDraft {
                local_id: "att-1".to_owned(),
                file_name: "screen<shot>.png".to_owned(),
                media_type: "image/png".to_owned(),
                byte_length: 1536,
                sha256: None,
                upload_id: Some("att-1".to_owned()),
                artifact_id: Some("art-1".to_owned()),
                progress_bytes: 1536,
                status: client_core::AttachmentUploadStatus::Completed,
                preview_object_url: Some("blob:https://example.local/abc".to_owned()),
            },
        });
        let _ = ctrl.dispatch(Action::AddAttachmentDraft {
            draft: client_core::AttachmentDraft {
                local_id: "att-2".to_owned(),
                file_name: "report.pdf".to_owned(),
                media_type: "application/pdf".to_owned(),
                byte_length: 420,
                sha256: None,
                upload_id: None,
                artifact_id: None,
                progress_bytes: 0,
                status: client_core::AttachmentUploadStatus::Uploading,
                preview_object_url: None,
            },
        });
        let html = ctrl.render_attachment_drafts_html();
        assert!(html.contains("screen&lt;shot&gt;.png"));
        assert!(html.contains("1.5 KB"));
        assert!(html.contains("v8-attachment-thumb"));
        assert!(html.contains("data-kind=\"image\""));
        assert!(html.contains("data-kind=\"pdf\""));
        assert!(html.contains("送信中…"));
        assert!(html.contains("data-remove-attachment=\"att-1\""));
        assert!(html.contains("data-remove-attachment=\"att-2\""));
    }
}
