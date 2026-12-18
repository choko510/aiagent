//! Incremental DOM Patch Engine & Delegated Event Registry (`dom_patch`).
//!
//! Eliminates full-root `innerHTML` destruction and per-render `Closure::forget()` leaks:
//! - Initial mount renders the static skeleton DOM ONCE (`render_skeleton_html`).
//! - Delegated listeners (`click`, `submit`, `input`, `change`, `keydown`, `compositionstart`,
//!   `compositionupdate`, `compositionend`, `scroll`, `visibilitychange`, `resize`, `hashchange`)
//!   are bound ONCE and stored in owned handles dropped on unmount (`closure_forget_count == 0`).
//! - Subsequent state updates diff only targeted regions (`#v8-space-list`, `#v8-channel-list`,
//!   `#v8-message-list`, `#v8-status-bar`, `#v8-activity-list`, etc.), NEVER touching
//!   `#v8-composer` or `#v8-input` so focus, caret position, and Japanese IME composition state
//!   are preserved unconditionally.
//! - Zero inline `style="..."`, zero inline `<script>`, zero `on*=` attributes (strict CSP).

use crate::icons::icon;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Delegated DOM events bound exactly once at initial mount.
pub const DELEGATED_ROOT_EVENTS: &[&str] = &[
    "click",
    "submit",
    "input",
    "change",
    "keydown",
    "compositionstart",
    "compositionupdate",
    "compositionend",
];

/// Document / window / feed lifecycle events bound exactly once at initial mount.
pub const DELEGATED_GLOBAL_EVENTS: &[&str] =
    &["visibilitychange", "resize", "hashchange", "scroll"];

/// Tracks delegated listener lifecycle for both WASM runtime and host tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelegatedEventRegistry {
    mounted: bool,
    bind_invocations: usize,
    bound_events: Vec<String>,
    closure_forget_count: usize,
}

impl DelegatedEventRegistry {
    /// Records the single initial mount binding. Subsequent calls are no-ops.
    pub fn bind_once(&mut self) -> bool {
        if self.mounted {
            return false;
        }
        self.mounted = true;
        self.bind_invocations = 1;
        self.bound_events = DELEGATED_ROOT_EVENTS
            .iter()
            .chain(DELEGATED_GLOBAL_EVENTS.iter())
            .map(|s| (*s).to_owned())
            .collect();
        self.closure_forget_count = 0;
        true
    }

    /// Marks the registry unmounted (e.g., when owned `Closure` handles are dropped).
    pub fn unmount(&mut self) {
        self.mounted = false;
        self.bound_events.clear();
    }

    #[must_use]
    pub const fn is_mounted(&self) -> bool {
        self.mounted
    }

    #[must_use]
    pub const fn bind_invocations(&self) -> usize {
        self.bind_invocations
    }

    #[must_use]
    pub const fn closure_forget_count(&self) -> usize {
        self.closure_forget_count
    }

    #[must_use]
    pub fn bound_events(&self) -> &[String] {
        &self.bound_events
    }
}

/// Identifies a patchable DOM region by its stable element ID.
///
/// NOTE: `#v8-composer` and `#v8-input` are intentionally ABSENT from this enum
/// so incremental patching can NEVER destroy composer focus or IME preedit state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DomPatchRegion {
    SpaceList,
    ChannelList,
    ChannelsHeader,
    HistoryList,
    MessageList,
    StatusBar,
    ActivityList,
    StudioBody,
    WorkspaceBody,
    RightTabs,
    RightTabBody,
    MainTitle,
    MainSubtitle,
    LoginError,
    LoginStatus,
    ThemeLabel,
    ApprovalBadge,
    TakeoverBadge,
    AttachmentDrafts,
    ModelSelect,
    RailActivityBadge,
    SlotNavigationItems,
    SlotChatHeaderActions,
    SlotChatHeaderWidgets,
    SlotChatMessageActions,
    SlotChatMessageFooter,
    SlotComposerActions,
    SlotComposerShortcuts,
    SlotWorkspacePanels,
    SlotWorkspaceDashboard,
    SlotHomeWidgets,
    SlotHomeLayout,
    SlotSettingsSections,
    SlotMobileBottomNavigation,
    SlotAppRoutes,
    SlotCommandPalette,
    SlotNotificationsItems,
    V2ConfirmModal,
}

impl DomPatchRegion {
    #[must_use]
    pub const fn element_id(self) -> &'static str {
        match self {
            Self::SpaceList => "v8-space-list",
            Self::ChannelList => "v8-channel-list",
            Self::ChannelsHeader => "v8-channels-header",
            Self::HistoryList => "v8-history-list",
            Self::MessageList => "v8-message-list",
            Self::StatusBar => "v8-status-bar",
            Self::ActivityList => "v8-activity-list",
            Self::StudioBody => "v8-studio-body",
            Self::WorkspaceBody => "v8-workspace-body",
            Self::RightTabs => "v8-tabs",
            Self::RightTabBody => "v8-tab-body",
            Self::MainTitle => "v8-title",
            Self::MainSubtitle => "v8-subtitle",
            Self::LoginError => "v8-login-error",
            Self::LoginStatus => "v8-login-status",
            Self::ThemeLabel => "v8-theme-label",
            Self::ApprovalBadge => "v8-approval-badge",
            Self::TakeoverBadge => "v8-takeover-badge",
            Self::AttachmentDrafts => "v8-attachment-drafts",
            Self::ModelSelect => "v8-model-select",
            Self::RailActivityBadge => "v8-rail-activity-badge",
            Self::SlotNavigationItems => "v8-slot-navigation-items",
            Self::SlotChatHeaderActions => "v8-slot-chat-header-actions",
            Self::SlotChatHeaderWidgets => "v8-slot-chat-header-widgets",
            Self::SlotChatMessageActions => "v8-slot-chat-message-actions",
            Self::SlotChatMessageFooter => "v8-slot-chat-message-footer",
            Self::SlotComposerActions => "v8-slot-composer-actions",
            Self::SlotComposerShortcuts => "v8-slot-composer-shortcuts",
            Self::SlotWorkspacePanels => "v8-slot-workspace-panels",
            Self::SlotWorkspaceDashboard => "v8-slot-workspace-dashboard",
            Self::SlotHomeWidgets => "v8-slot-home-widgets",
            Self::SlotHomeLayout => "v8-slot-home-layout",
            Self::SlotSettingsSections => "v8-slot-settings-sections",
            Self::SlotMobileBottomNavigation => "v8-slot-mobile-bottom-navigation",
            Self::SlotAppRoutes => "v8-slot-app-routes",
            Self::SlotCommandPalette => "v8-slot-command-palette",
            Self::SlotNotificationsItems => "v8-slot-notifications-items",
            Self::V2ConfirmModal => "v8-v2-confirm-modal",
        }
    }

    #[must_use]
    pub const fn is_text_only(self) -> bool {
        matches!(
            self,
            Self::ChannelsHeader
                | Self::StatusBar
                | Self::MainTitle
                | Self::MainSubtitle
                | Self::LoginError
                | Self::LoginStatus
                | Self::ThemeLabel
                | Self::ApprovalBadge
                | Self::TakeoverBadge
                | Self::RailActivityBadge
        )
    }

    /// Maps Platform 2.0 slot regions to their canonical [`client_transport::client_ui_model::SlotId`].
    #[must_use]
    pub const fn v2_slot_id(self) -> Option<client_transport::client_ui_model::SlotId> {
        use client_transport::client_ui_model::SlotId;
        match self {
            Self::SlotNavigationItems => Some(SlotId::NavigationItems),
            Self::SlotChatHeaderActions => Some(SlotId::ChatHeaderActions),
            Self::SlotChatHeaderWidgets => Some(SlotId::ChatHeaderWidgets),
            Self::SlotChatMessageActions => Some(SlotId::ChatMessageActions),
            Self::SlotChatMessageFooter => Some(SlotId::ChatMessageFooter),
            Self::SlotComposerActions => Some(SlotId::ComposerActions),
            Self::SlotComposerShortcuts => Some(SlotId::ComposerShortcuts),
            Self::SlotWorkspacePanels => Some(SlotId::WorkspacePanels),
            Self::SlotWorkspaceDashboard => Some(SlotId::WorkspaceDashboard),
            Self::SlotHomeWidgets => Some(SlotId::HomeWidgets),
            Self::SlotHomeLayout => Some(SlotId::HomeLayout),
            Self::SlotSettingsSections => Some(SlotId::SettingsSections),
            Self::SlotMobileBottomNavigation => Some(SlotId::MobileBottomNavigation),
            Self::SlotAppRoutes => Some(SlotId::AppRoutes),
            Self::SlotCommandPalette => Some(SlotId::CommandPalette),
            Self::SlotNotificationsItems => Some(SlotId::NotificationsItems),
            _ => None,
        }
    }
}

/// Element visibility (`hidden` attribute) and data-attribute patch state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomAttributesSnapshot {
    pub authenticated: bool,
    pub theme_id: String,
    pub form_factor: String,
    pub composer_placement: String,
    pub active_section_kind: String, // "chat" | "activity" | "studio" | "workspace"
    pub is_new_chat: bool,
    pub is_home_section: bool,
    pub active_activity_filter: String,
    pub channel_panel_mode: String, // "inline" | "drawer"
    pub channel_panel_visible: bool,
    pub history_open: bool,
    pub right_panel_mode: String, // "docked" | "sheet"
    pub right_panel_open: bool,
    pub emergency_stop_active: bool,
    pub studio_wasm_enabled: bool,
    pub cui_t18_locked: bool,
    pub has_approval_badge: bool,
    pub has_takeover_badge: bool,
    pub login_busy: bool,
    pub login_mode: String, // "token" | "setup" | "password"
    pub needs_initial_setup: bool,
    pub password_auth_enabled: bool,
    pub new_space_form_open: bool,
    pub new_channel_form_open: bool,
    pub v2_confirm_modal_open: bool,
}

/// Complete snapshot of all patchable DOM regions & attributes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomShellSnapshot {
    pub regions: BTreeMap<DomPatchRegion, String>,
    pub attrs: DomAttributesSnapshot,
}

/// Computed minimal incremental patch between two [`DomShellSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomPatchPlan {
    pub changed_regions: Vec<(DomPatchRegion, String)>,
    pub attrs_changed: bool,
    pub attrs: DomAttributesSnapshot,
}

impl DomPatchPlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changed_regions.is_empty() && !self.attrs_changed
    }

    #[must_use]
    pub fn touches_region(&self, region: DomPatchRegion) -> bool {
        self.changed_regions.iter().any(|(r, _)| *r == region)
    }
}

/// Maintains the previously applied DOM snapshot so each update emits only real diffs.
#[derive(Debug, Clone, Default)]
pub struct DomPatchTracker {
    last_snapshot: Option<DomShellSnapshot>,
    total_patches_applied: usize,
    total_root_rebuilds: usize,
}

impl DomPatchTracker {
    /// Marks the initial skeleton mount (happens exactly once per lifecycle).
    pub fn mark_skeleton_mounted(&mut self) {
        self.total_root_rebuilds = self.total_root_rebuilds.saturating_add(1);
    }

    /// Computes minimal diffs against the last applied snapshot and records the new snapshot.
    pub fn diff_and_commit(&mut self, next: DomShellSnapshot) -> DomPatchPlan {
        let mut changed_regions = Vec::new();
        let attrs_changed = match &self.last_snapshot {
            None => {
                for (region, content) in &next.regions {
                    changed_regions.push((*region, content.clone()));
                }
                true
            }
            Some(prev) => {
                for (region, content) in &next.regions {
                    if prev.regions.get(region) != Some(content) {
                        changed_regions.push((*region, content.clone()));
                    }
                }
                prev.attrs != next.attrs
            }
        };

        let plan = DomPatchPlan {
            changed_regions,
            attrs_changed,
            attrs: next.attrs.clone(),
        };

        if !plan.is_empty() {
            self.total_patches_applied = self.total_patches_applied.saturating_add(1);
        }
        self.last_snapshot = Some(next);
        plan
    }

    #[must_use]
    pub const fn total_patches_applied(&self) -> usize {
        self.total_patches_applied
    }

    #[must_use]
    pub const fn total_root_rebuilds(&self) -> usize {
        self.total_root_rebuilds
    }
}

/// Renders the static, strict-CSP-compliant skeleton DOM mounted ONCE into `#rust-v8-root`.
///
/// Contains both `#v8-login-view` (visible when unauthenticated) and `#v8-shell-view`
/// (hidden when unauthenticated) plus stable mount points for incremental patching.
/// `#v8-composer` and `#v8-input` live inside this skeleton and are NEVER rebuilt.
#[must_use]
pub fn render_skeleton_html(
    initial_theme_id: &str,
    initial_form_factor: &str,
    trusted_z_index: u32,
    trusted_min_height: u32,
) -> String {
    let ico_spark = icon("spark");
    let ico_studio = icon("studio");
    let ico_moon = icon("moon");
    let ico_logout = icon("logout");
    let ico_home = icon("home");
    let ico_activity = icon("activity");
    let ico_plus = icon("plus");
    let ico_settings = icon("settings");
    let ico_menu = icon("menu");
    let ico_chat = icon("chat");
    let ico_close = icon("close");
    let ico_chevron_left = icon("chevron_left");
    let ico_note = icon("note");
    let ico_file = icon("file");
    let ico_shield = icon("shield");
    let ico_eye = icon("eye");
    let ico_panel = icon("panel");
    let ico_history = icon("history");
    let ico_clip = icon("clip");
    let ico_fork = icon("fork");
    let ico_send = icon("send");
    let ico_down = icon("down");

    format!(
        "<div id=\"v8-root\" class=\"v8-root\" data-form-factor=\"{initial_form_factor}\" data-theme=\"{initial_theme_id}\" data-theme-id=\"builtin.{initial_theme_id}\" data-safe-mode=\"false\" data-auth-state=\"unauthenticated\" data-active-section=\"chat\" data-home-section=\"true\" data-new-chat=\"true\">\
          <div id=\"v8-safestart-banner\" data-testid=\"v8-safestart-banner\" class=\"v8-warning-banner\" role=\"status\" hidden>セーフモード有効 — 拡張テーマを分離し内蔵ダークテーマで起動中（Ctrl+Alt+Shift+R でリセット）</div>\
          <section id=\"v8-login-view\" class=\"v8-login-view\" aria-label=\"ログイン\">\
            <div class=\"v8-login-card\">\
              <div class=\"v8-welcome-logo\">{ico_spark}</div>\
              <h1 id=\"v8-login-title\" class=\"v8-login-title\">aiagent</h1>\
              <p id=\"v8-login-status\" class=\"v8-login-status\" role=\"status\" aria-live=\"polite\">セッションを確認しています…</p>\
              <form id=\"v8-setup-form\" class=\"v8-login-form\" hidden>\
                <label class=\"v8-login-label\" for=\"v8-setup-username\">ユーザー名</label>\
                <input id=\"v8-setup-username\" name=\"username\" type=\"text\" class=\"v8-login-input\" autocomplete=\"username\" placeholder=\"admin (英数字・._- 2〜64文字)\" minlength=\"2\" maxlength=\"64\" pattern=\"[A-Za-z0-9._-]+\" required />\
                <label class=\"v8-login-label\" for=\"v8-setup-password\">パスワード</label>\
                <input id=\"v8-setup-password\" name=\"password\" type=\"password\" class=\"v8-login-input\" autocomplete=\"new-password\" placeholder=\"8文字以上のパスワード\" minlength=\"8\" maxlength=\"128\" required />\
                <label class=\"v8-login-label\" for=\"v8-setup-password-confirm\">パスワード（確認）</label>\
                <input id=\"v8-setup-password-confirm\" name=\"passwordConfirm\" type=\"password\" class=\"v8-login-input\" autocomplete=\"new-password\" placeholder=\"もう一度パスワードを入力\" minlength=\"8\" maxlength=\"128\" required />\
                <button id=\"btn-setup-submit\" type=\"submit\" class=\"v8-btn-primary v8-login-submit\">管理者アカウントを作成して開始</button>\
              </form>\
              <form id=\"v8-password-login-form\" class=\"v8-login-form\" hidden>\
                <label class=\"v8-login-label\" for=\"v8-login-username\">ユーザー名</label>\
                <input id=\"v8-login-username\" name=\"username\" type=\"text\" class=\"v8-login-input\" autocomplete=\"username\" placeholder=\"ユーザー名を入力\" required />\
                <label class=\"v8-login-label\" for=\"v8-login-password\">パスワード</label>\
                <input id=\"v8-login-password\" name=\"password\" type=\"password\" class=\"v8-login-input\" autocomplete=\"current-password\" placeholder=\"パスワードを入力\" required />\
                <button id=\"btn-password-login-submit\" type=\"submit\" class=\"v8-btn-primary v8-login-submit\">ログイン</button>\
              </form>\
              <form id=\"v8-login-form\" class=\"v8-login-form\" autocomplete=\"off\">\
                <label class=\"v8-login-label\" for=\"v8-login-token\">アクセストークン</label>\
                <input id=\"v8-login-token\" name=\"token\" type=\"password\" class=\"v8-login-input\" placeholder=\"認証トークンを入力\" required />\
                <button id=\"btn-login-submit\" type=\"submit\" class=\"v8-btn-primary v8-login-submit\">ログイン</button>\
              </form>\
              <p id=\"v8-login-error\" class=\"v8-login-error\" role=\"alert\" aria-live=\"assertive\"></p>\
              <div class=\"v8-login-mode-switch\">\
                <button id=\"btn-switch-auth-mode\" type=\"button\" class=\"v8-btn-link\">ユーザー名・パスワードでログイン</button>\
              </div>\
            </div>\
          </section>\
          <div id=\"v8-shell-view\" class=\"v8-shell-view\" hidden>\
            <header id=\"v8-trusted-shell\" class=\"v8-trusted-shell\" role=\"banner\" aria-label=\"保護操作バー\" data-z-index=\"{trusted_z_index}\" data-min-height=\"{trusted_min_height}\" data-cui-t18-locked=\"true\">\
              <div class=\"v8-trusted-left\">\
                <span id=\"v8-status-bar\" class=\"v8-trusted-auth\" data-testid=\"trusted-auth\" role=\"status\" aria-live=\"polite\">未ログイン</span>\
                <span id=\"v8-approval-badge\" class=\"v8-trusted-badge\" role=\"status\" aria-live=\"assertive\" hidden></span>\
                <span id=\"v8-takeover-badge\" class=\"v8-trusted-takeover\" role=\"status\" hidden></span>\
              </div>\
              <div class=\"v8-trusted-right\">\
                <span id=\"v8-theme-label\" class=\"v8-trusted-theme\" data-theme=\"{initial_theme_id}\">ダーク</span>\
                <button id=\"btn-theme-cycle\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"テーマ切替\" title=\"テーマ切替\">{ico_moon}</button>\
                <button id=\"btn-logout\" type=\"button\" class=\"v8-ghost-btn\" aria-label=\"ログアウト\" title=\"ログアウト\">{ico_logout}<span>ログアウト</span></button>\
              </div>\
              <div id=\"v8-v2-confirm-modal\" class=\"v8-v2-confirm-modal\" data-testid=\"v2-trusted-confirm-modal\" data-protected-shell=\"true\" hidden></div>\
            </header>\
            <div class=\"v8-body\">\
              <nav id=\"v8-rail\" class=\"v8-rail\" aria-label=\"スペースナビゲーション\" data-orientation=\"left-vertical\">\
                <button id=\"btn-home\" type=\"button\" class=\"v8-rail-btn v8-rail-home\" aria-label=\"ホームとチャット履歴\" title=\"ホーム\" aria-expanded=\"false\" aria-current=\"page\">{ico_home}<span class=\"v8-rail-label\">ホーム</span></button>\
                <button id=\"btn-nav-activity\" type=\"button\" class=\"v8-rail-btn v8-rail-activity\" data-section=\"activity\" aria-label=\"アクティビティ\" title=\"アクティビティ\" aria-current=\"false\">{ico_activity}<span class=\"v8-rail-label\">状況</span><span id=\"v8-rail-activity-badge\" class=\"v8-rail-badge\" hidden></span></button>\
                <hr class=\"v8-rail-sep\" />\
                <div id=\"v8-space-list\" class=\"v8-space-list\" role=\"group\" aria-label=\"スペース一覧\"></div>\
                <button id=\"btn-create-space\" type=\"button\" class=\"v8-rail-btn v8-rail-add\" aria-label=\"新しいスペースを作成\" title=\"スペースを作成\">{ico_plus}</button>\
                <div class=\"v8-rail-spacer\"></div>\
                <button id=\"btn-nav-studio\" type=\"button\" class=\"v8-rail-btn v8-rail-util\" data-section=\"studio\" aria-label=\"カスタマイズスタジオ\" title=\"カスタマイズスタジオ\" aria-current=\"false\">{ico_studio}<span class=\"v8-rail-label\">スタジオ</span></button>\
                <button id=\"btn-nav-workspace\" type=\"button\" class=\"v8-rail-btn v8-rail-util\" data-section=\"workspace\" aria-label=\"ワークスペースと設定\" title=\"ワークスペース・設定\" aria-current=\"false\">{ico_settings}<span class=\"v8-rail-label\">設定</span></button>\
                <div id=\"v8-slot-navigation-items\" class=\"v2-slot-anchor\" data-product-anchor=\"navigation.items\"></div>\
              </nav>\
              <aside id=\"v8-channels\" class=\"v8-channels\" aria-label=\"チャンネル一覧\" data-mode=\"inline\" aria-hidden=\"false\">\
                <div class=\"v8-channels-top\">\
                  <b id=\"v8-channels-header\" class=\"v8-channels-header\">スペース</b>\
                  <span class=\"v8-desktop-down\">{ico_down}</span>\
                </div>\
                <div class=\"v8-chanbody\">\
                  <form id=\"v8-new-space-form\" class=\"v8-inline-form\" aria-label=\"スペース作成フォーム\" hidden>\
                    <input id=\"v8-new-space-name\" name=\"name\" type=\"text\" class=\"v8-inline-input\" placeholder=\"新しいスペース名\" required />\
                    <button id=\"btn-new-space-submit\" type=\"submit\" class=\"v8-btn-primary\">スペースを作成</button>\
                  </form>\
                  <div class=\"v8-changroup\">\
                    <span>テキストチャンネル</span>\
                    <button id=\"btn-create-channel\" type=\"button\" class=\"v8-mini-iconbtn\" aria-label=\"チャンネルを追加\" title=\"チャンネルを追加\">{ico_plus}</button>\
                  </div>\
                  <form id=\"v8-new-channel-form\" class=\"v8-inline-form\" aria-label=\"チャンネル作成フォーム\" hidden>\
                    <input id=\"v8-new-channel-name\" name=\"name\" type=\"text\" class=\"v8-inline-input\" placeholder=\"新しいチャンネル名\" required />\
                    <button id=\"btn-new-channel-submit\" type=\"submit\" class=\"v8-btn-primary\">チャンネルを作成</button>\
                  </form>\
                  <ul id=\"v8-channel-list\" class=\"v8-channel-list\" role=\"list\"></ul>\
                  <div class=\"v8-changroup\"><span>スペース資料</span></div>\
                  <button id=\"btn-channel-notes\" type=\"button\" class=\"v8-channel-btn\">{ico_note}<span>共有メモ</span></button>\
                </div>\
                <div class=\"v8-chanfooter\">\
                  <b><i class=\"v8-dot\"></i>aiagent</b>スペース内で話題を整理\
                </div>\
              </aside>\
              <aside id=\"v8-history-overlay\" class=\"v8-history-overlay\" aria-label=\"最近のチャット履歴\" aria-hidden=\"true\" hidden>\
                <div class=\"v8-history-top\">\
                  <b class=\"v8-history-header\">チャット</b>\
                  <button id=\"btn-history-close\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"履歴を閉じる\" title=\"閉じる\">{ico_chevron_left}</button>\
                </div>\
                <div class=\"v8-chanbody\">\
                  <button id=\"btn-new-chat\" type=\"button\" class=\"v8-home-new\" aria-label=\"新しいチャット\">{ico_plus}<span>新しいチャット</span></button>\
                  <div class=\"v8-history-search-row\">\
                    <input id=\"v8-flyout-search\" data-testid=\"v8-flyout-search\" type=\"search\" class=\"v8-home-search\" placeholder=\"チャットを検索\" aria-label=\"チャットを検索\" />\
                    <button id=\"btn-flyout-archived\" data-testid=\"v8-flyout-archived-toggle\" type=\"button\" class=\"v8-smallbtn\" title=\"アーカイブ表示を切替\">アーカイブ</button>\
                  </div>\
                  <div class=\"v8-changroup\"><span>最近のチャット</span></div>\
                  <ul id=\"v8-history-list\" class=\"v8-history-list\" role=\"list\"></ul>\
                  <p class=\"v8-hint\">話題ごとに独立したチャット。長く続く話題はスペースにまとめられます。</p>\
                </div>\
                <div class=\"v8-chanfooter\">\
                  <b>個人チャット</b>ホームを押すと一覧を開閉\
                </div>\
              </aside>\
              <main id=\"v8-main\" class=\"v8-main\" aria-label=\"メインコンテンツ\">\
                <div class=\"v8-main-header\">\
                  <button id=\"btn-drawer\" type=\"button\" class=\"v8-iconbtn v8-drawer-toggle\" aria-label=\"チャンネルドロワー開閉\" title=\"スペース・チャンネル一覧\" aria-expanded=\"false\">{ico_menu}</button>\
                  <button id=\"btn-history-toggle\" type=\"button\" class=\"v8-iconbtn v8-fly-history\" aria-label=\"チャット履歴を開く\" title=\"チャット履歴\" aria-expanded=\"false\">{ico_menu}</button>\
                  <div class=\"v8-headglyph\">{ico_chat}</div>\
                  <div class=\"v8-headtitle\">\
                    <h1 id=\"v8-title\" class=\"v8-title\">新しいチャット</h1>\
                    <small id=\"v8-subtitle\" class=\"v8-subtitle\">個人チャット</small>\
                  </div>\
                  <div id=\"v8-slot-chat-header-widgets\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.header.widgets\"></div>\
                  <div class=\"v8-main-actions\">\
                    <button id=\"btn-load-older\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"過去ログを読み込む\" title=\"過去ログを読み込む\">{ico_history}</button>\
                    <button id=\"btn-open-notes\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"共有メモ\" title=\"共有メモ\">{ico_note}</button>\
                    <button id=\"btn-open-artifacts\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"成果物\" title=\"成果物\">{ico_file}</button>\
                    <button id=\"btn-open-runs\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"実行・承認\" title=\"実行・承認\">{ico_shield}</button>\
                    <button id=\"btn-open-observe\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"ライブ閲覧\" title=\"ライブ閲覧\">{ico_eye}</button>\
                    <span class=\"v8-header-sep\"></span>\
                    <button id=\"btn-panel-toggle\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"ワークスペースパネルを開閉\" title=\"ワークスペース\" aria-expanded=\"false\">{ico_panel}</button>\
                    <div id=\"v8-slot-chat-header-actions\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.header.actions\"></div>\
                  </div>\
                </div>\
                <div id=\"v8-slot-command-palette\" class=\"v2-slot-anchor\" data-product-anchor=\"command.palette\"></div>\
                <div id=\"v8-slot-app-routes\" class=\"v2-slot-anchor\" data-product-anchor=\"app.routes\"></div>\
                <section id=\"v8-chat-section\" class=\"v8-section-panel\">\
                  <div id=\"v8-slot-home-layout\" class=\"v2-slot-anchor\" data-product-anchor=\"home.layout\"></div>\
                  <div id=\"v8-slot-home-widgets\" class=\"v2-slot-anchor\" data-product-anchor=\"home.widgets\"></div>\
                  <div id=\"v8-feed\" class=\"v8-feed\" role=\"log\" aria-live=\"polite\" tabindex=\"0\">\
                    <div class=\"v8-feed-inner\">\
                      <div id=\"v8-message-list\" class=\"v8-message-list\"></div>\
                    </div>\
                  </div>\
                  <div id=\"v8-slot-chat-message-actions\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.message.actions\"></div>\
                  <div id=\"v8-slot-chat-message-footer\" class=\"v2-slot-anchor\" data-product-anchor=\"chat.message.footer\"></div>\
                </section>\
                <section id=\"v8-activity\" class=\"v8-section-panel\" aria-label=\"アクティビティ\" hidden>\
                  <div class=\"v8-activity-body\">\
                    <h2 class=\"v8-activity-heading\">AIの作業状況</h2>\
                    <p class=\"v8-activity-lead\">離れている間の作業や承認待ちを、ここから確認できます。</p>\
                    <div class=\"v8-activity-filters\" role=\"tablist\" aria-label=\"アクティビティフィルター\">\
                      <button type=\"button\" class=\"v8-filter-btn\" data-activity-filter=\"all\" data-testid=\"activity-filter-all\">すべて</button>\
                      <button type=\"button\" class=\"v8-filter-btn\" data-activity-filter=\"approval\" data-testid=\"activity-filter-approval\">承認待ち</button>\
                      <button type=\"button\" class=\"v8-filter-btn\" data-activity-filter=\"running\" data-testid=\"activity-filter-running\">実行中</button>\
                      <button type=\"button\" class=\"v8-filter-btn\" data-activity-filter=\"watch\" data-testid=\"activity-filter-watch\">定期監視</button>\
                      <button type=\"button\" class=\"v8-filter-btn\" data-activity-filter=\"completed\" data-testid=\"activity-filter-completed\">完了</button>\
                    </div>\
                    <div id=\"v8-slot-notifications-items\" class=\"v2-slot-anchor\" data-product-anchor=\"notifications.items\"></div>\
                    <ul id=\"v8-activity-list\" class=\"v8-activity-list\" role=\"list\"></ul>\
                    <section id=\"v8-activity-schedules-section\" class=\"v8-settings-card v8-activity-schedules\" aria-label=\"定期スケジュール\">\
                      <div class=\"v8-settings-card-head\">\
                        <div>\
                          <h3 class=\"v8-settings-card-title\">定期スケジュール</h3>\
                          <p class=\"v8-settings-card-desc\">頻度と時刻を選ぶだけで、AIに定期タスクを自動実行させられます。</p>\
                        </div>\
                        <button type=\"button\" class=\"v8-btn\" data-schedule-action=\"refresh\">再読込</button>\
                      </div>\
                      <form id=\"v8-schedule-create-form\" class=\"v8-schedule-form\" data-schedule-create-form=\"1\">\
                        <div class=\"v8-schedule-grid\">\
                          <label class=\"v8-field-stack\">\
                            <span class=\"v8-field-caption\">実行する内容</span>\
                            <input id=\"v8-schedule-goal\" name=\"goal\" type=\"text\" placeholder=\"例: 毎朝ニュースと未処理タスクを要約\" required />\
                          </label>\
                          <label class=\"v8-field-stack\">\
                            <span class=\"v8-field-caption\">繰り返し</span>\
                            <select id=\"v8-schedule-cadence\" name=\"cadence\" aria-label=\"繰り返し頻度\">\
                              <option value=\"weekdays\" selected>平日（月〜金）</option>\
                              <option value=\"daily\">毎日</option>\
                              <option value=\"weekly_mon\">毎週 月曜</option>\
                              <option value=\"weekly_fri\">毎週 金曜</option>\
                              <option value=\"monthly_1\">毎月 1日</option>\
                              <option value=\"hourly\">毎時（毎時間・分のみ使用）</option>\
                            </select>\
                          </label>\
                          <label class=\"v8-field-stack\">\
                            <span class=\"v8-field-caption\">時刻</span>\
                            <input id=\"v8-schedule-time\" name=\"time\" type=\"time\" value=\"09:00\" aria-label=\"実行時刻\" required />\
                          </label>\
                          <label class=\"v8-field-stack\">\
                            <span class=\"v8-field-caption\">タイムゾーン</span>\
                            <select id=\"v8-schedule-tz\" name=\"timezone_id\" aria-label=\"タイムゾーン\">\
                              <option value=\"Asia/Tokyo\" selected>日本時間 (Asia/Tokyo)</option>\
                              <option value=\"UTC\">協定世界時 (UTC)</option>\
                              <option value=\"America/Los_Angeles\">米国太平洋 (Los Angeles)</option>\
                              <option value=\"America/New_York\">米国東部 (New York)</option>\
                              <option value=\"Europe/London\">英国 (London)</option>\
                            </select>\
                          </label>\
                        </div>\
                        <div class=\"v8-schedule-form-footer\">\
                          <details class=\"v8-cron-advanced\">\
                            <summary>上級者向け: Cron式を直接指定</summary>\
                            <input id=\"v8-schedule-cron\" name=\"cron_expr\" type=\"text\" placeholder=\"空欄なら上の設定から自動生成（例: 0 9 * * 1-5）\" aria-label=\"カスタムCron式\" />\
                          </details>\
                          <button type=\"submit\" class=\"v8-btn v8-primary\">スケジュールを追加</button>\
                        </div>\
                      </form>\
                      <div id=\"v8-schedule-status\" class=\"v8-status-banner\" role=\"status\" aria-live=\"polite\" hidden></div>\
                      <ul id=\"v8-schedule-list\" class=\"v8-schedule-list\" role=\"list\"></ul>\
                    </section>\
                  </div>\
                </section>\
                <section id=\"v8-studio\" class=\"v8-section-panel\" aria-label=\"AIカスタマイズスタジオ\" data-wasm-enabled=\"false\" hidden>\
                  <div class=\"v8-page-inner\">\
                    <div id=\"v8-studio-body\"></div>\
                    <div id=\"v8-slot-settings-sections\" class=\"v2-slot-anchor\" data-product-anchor=\"settings.sections\"></div>\
                  </div>\
                </section>\
                <section id=\"v8-workspace\" class=\"v8-section-panel\" aria-label=\"ワークスペース\" hidden>\
                  <div class=\"v8-page-inner\">\
                    <div id=\"v8-slot-workspace-dashboard\" class=\"v2-slot-anchor\" data-product-anchor=\"workspace.dashboard\"></div>\
                    <div id=\"v8-workspace-body\"></div>\
                  </div>\
                </section>\
                <div class=\"v8-composer-wrap\">\
                  <div id=\"v8-attachment-drafts\" class=\"v8-attachment-drafts\" aria-label=\"添付ファイル一覧\"></div>\
                  <div id=\"v8-slot-composer-actions\" class=\"v2-slot-anchor\" data-product-anchor=\"composer.actions\"></div>\
                  <form id=\"v8-composer\" class=\"v8-composer\" data-placement=\"centered\">\
                    <input id=\"v8-file-input\" type=\"file\" class=\"v8-file-input\" multiple hidden />\
                    <button id=\"btn-attach\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"ファイルを添付\" title=\"ファイルを添付\">{ico_clip}</button>\
                    <select id=\"v8-model-select\" class=\"v8-model-select\" aria-label=\"モデル選択\"></select>\
                    <button id=\"btn-new-thread\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"話題を分岐\" title=\"話題を分岐\">{ico_fork}</button>\
                    <textarea id=\"v8-input\" rows=\"1\" aria-label=\"メッセージ入力\" placeholder=\"何でも聞いてください…\"></textarea>\
                    <button id=\"btn-send\" type=\"submit\" class=\"v8-send-btn\" aria-label=\"送信\" title=\"送信\">{ico_send}</button>\
                  </form>\
                  <div class=\"v8-compose-meta\">\
                    <span><i class=\"v8-dot\"></i>aiagent</span>\
                    <span>Enter 送信 · Shift + Enter 改行 · ドロップ / 貼付で添付</span>\
                  </div>\
                  <div id=\"v8-slot-composer-shortcuts\" class=\"v2-slot-anchor\" data-product-anchor=\"composer.shortcuts\"></div>\
                </div>\
              </main>\
              <aside id=\"v8-side\" class=\"v8-side\" aria-label=\"ワークスペースパネル\" data-mode=\"docked\" aria-hidden=\"true\" hidden>\
                <div class=\"v8-sidetop\">\
                  {ico_panel}\
                  <strong>ワークスペース</strong>\
                  <button id=\"btn-close-panel\" type=\"button\" class=\"v8-iconbtn\" aria-label=\"パネルを閉じる\" title=\"閉じる\">{ico_close}</button>\
                </div>\
                <div id=\"v8-tabs\" class=\"v8-tabs\" role=\"tablist\" aria-label=\"詳細タブ\"></div>\
                <div id=\"v8-tab-body\" class=\"v8-sidecontent\" role=\"tabpanel\"></div>\
                <div id=\"v8-slot-workspace-panels\" class=\"v2-slot-anchor\" data-product-anchor=\"workspace.panels\"></div>\
              </aside>\
            </div>\
            <nav id=\"v8-slot-mobile-bottom-navigation\" class=\"v2-slot-anchor v2-mobile-bottom-nav\" data-product-anchor=\"mobile.bottom_navigation\" aria-label=\"モバイルナビゲーション\"></nav>\
          </div>\
        </div>"
    )
}
