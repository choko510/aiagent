//! Local Rust-authored Mobile V8 HTML/CSS shell generator.
//!
//! Produces a self-contained, zero-React, zero-inline-`<script>` HTML document directly
//! servable from Android `WebViewAssetLoader` or iOS `WKURLSchemeHandler`:
//! - Strict CSP (`script-src 'none'`).
//! - Every user-supplied string HTML-escaped via `client_view_model::escape_html`.
//! - Theme projection via `client_view_model::DesignTokensProjection` supporting
//!   `dark`, `light`, and `warm-light`.
//! - Discord-style left vertical Space rail (`width >= 64px`), slide-in channel drawer,
//!   safe-area + keyboard-adjusted composer, and Protected Trusted Shell banners.

use crate::lifecycle::{MobileLifecycleController, MobileLifecycleState};
use crate::navigation::{
    ComposerGeometry, LayoutInvariantViolation, MIN_SPACE_RAIL_WIDTH_PX, MobileNavigationState,
};
use client_theme::{ThemeSnapshot, builtin_dark, builtin_light, parse_and_validate_theme};
use client_view_model::{
    ChannelItemViewModel, ColorScheme, DesignTokensProjection, SpaceRailItemViewModel,
    TRUSTED_SHELL_MIN_HEIGHT_PX, TRUSTED_SHELL_Z_INDEX, TrustedApprovalBanner, TrustedAuthStatus,
    TrustedShellViewModel, escape_html,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Strict Content-Security-Policy header for locally bundled mobile shell responses.
pub const MOBILE_SHELL_CSP: &str =
    "default-src 'none'; style-src 'self'; img-src data:; font-src 'self'; script-src 'none';";

/// Validated Warm Light theme manifest (WCAG >= 4.5 contrast, protected shell invariants preserved),
/// matching the V8 Warm Light palette shared with Web.
pub const BUILTIN_WARM_LIGHT_JSON: &str = r##"{
  "schemaVersion": 1,
  "id": "builtin.warm-light",
  "name": "Warm Light (V8)",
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

/// Built-in mobile theme presets (`dark`, `light`, `warm-light`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MobileThemePreset {
    #[default]
    Dark,
    Light,
    WarmLight,
}

impl MobileThemePreset {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::WarmLight => "warm-light",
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

    #[must_use]
    pub fn to_projection(self) -> DesignTokensProjection {
        DesignTokensProjection::from_theme(&self.to_snapshot())
    }
}

/// Minimal timeline message item rendered by the mobile shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTimelineMessage {
    pub message_id: String,
    pub author_name: String,
    pub role: String,
    pub content: String,
    pub created_at: String,
}

/// Input bundle for rendering the complete Mobile V8 HTML/CSS shell.
#[derive(Debug, Clone)]
pub struct MobileShellRenderInput {
    pub app_title: String,
    pub theme: DesignTokensProjection,
    pub navigation: MobileNavigationState,
    pub viewport_width: f32,
    pub viewport_height: f32,
    pub top_bar_height: f32,
    pub composer_height: f32,
    pub trusted_shell: TrustedShellViewModel,
    pub lifecycle_state: MobileLifecycleState,
    pub protected_actions_locked: bool,
    pub spaces: Vec<SpaceRailItemViewModel>,
    pub channels: Vec<ChannelItemViewModel>,
    pub active_channel_title: String,
    pub messages: Vec<MobileTimelineMessage>,
    pub composer_draft: String,
    pub composer_placeholder: String,
}

impl MobileShellRenderInput {
    /// Creates a baseline render input from a validated [`MobileNavigationState`],
    /// [`MobileThemePreset`], and [`MobileLifecycleController`].
    #[must_use]
    pub fn new(
        theme: MobileThemePreset,
        navigation: MobileNavigationState,
        lifecycle: &MobileLifecycleController,
    ) -> Self {
        Self {
            app_title: "Spaces Mobile".to_owned(),
            theme: theme.to_projection(),
            navigation,
            viewport_width: 390.0,
            viewport_height: 844.0,
            top_bar_height: 52.0,
            composer_height: 64.0,
            trusted_shell: TrustedShellViewModel::default(),
            lifecycle_state: lifecycle.state().clone(),
            protected_actions_locked: lifecycle.is_protected_actions_locked(),
            spaces: Vec::new(),
            channels: Vec::new(),
            active_channel_title: "general".to_owned(),
            messages: Vec::new(),
            composer_draft: String::new(),
            composer_placeholder: "Message channel...".to_owned(),
        }
    }
}

/// Local asset payload suitable for returning directly from Android `WebViewAssetLoader`
/// or iOS `WKURLSchemeHandler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileAssetResponse {
    pub mime_type: &'static str,
    pub charset: &'static str,
    pub csp_header: &'static str,
    pub cache_control: &'static str,
    pub body: Vec<u8>,
}

/// Renders a complete, zero-React, zero-inline-`<script>` Mobile V8 HTML/CSS document.
///
/// Validates layout geometry fail-closed before generating HTML and escapes every
/// user-controlled string via [`escape_html`].
pub fn render_mobile_shell_html(
    input: &MobileShellRenderInput,
) -> Result<String, LayoutInvariantViolation> {
    if input.navigation.space_rail_width_px < MIN_SPACE_RAIL_WIDTH_PX
        || !input.navigation.space_rail_width_px.is_finite()
    {
        return Err(LayoutInvariantViolation::SpaceRailTooNarrow {
            width_px: input.navigation.space_rail_width_px,
            min_width_px: MIN_SPACE_RAIL_WIDTH_PX,
        });
    }

    let composer_geom = input.navigation.composer_geometry(
        input.viewport_width,
        input.viewport_height,
        input.top_bar_height,
        input.composer_height,
    )?;

    let color_scheme_attr = match input.theme.color_scheme {
        ColorScheme::Dark => "dark",
        ColorScheme::Light => "light",
    };

    let css = build_mobile_shell_css(input, &composer_geom);
    let mut html = String::with_capacity(css.len() + 4096);

    let _ = write!(
        html,
        "<!DOCTYPE html>\n\
         <html lang=\"en\" data-theme=\"{}\" data-color-scheme=\"{}\" data-platform=\"{}\">\n\
         <head>\n\
           <meta charset=\"utf-8\">\n\
           <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, viewport-fit=cover\">\n\
           <meta http-equiv=\"Content-Security-Policy\" content=\"{}\">\n\
           <title>{}</title>\n\
           <style>\n{}\n.v8-workspace-hub-parity {{ display:flex; flex-direction:column; gap:10px; padding:12px; border-radius:10px; max-width:100%; overflow-wrap:anywhere; }} .v8-hub-tablist, .v8-hub-form {{ display:flex; flex-wrap:wrap; gap:8px; }} .v8-hub-tablist [role=tab], .v8-hub-btn {{ min-width:44px; min-height:44px; padding:8px 12px; border-radius:8px; }} .v8-hub-tablist [role=tab]:focus-visible, .v8-hub-btn:focus-visible {{ outline:2px solid currentColor; outline-offset:2px; }} .v8-hub-constraint-banner {{ padding:10px 12px; border-radius:8px; border:1px solid #d97706; }} .v8-hub-panel {{ display:flex; flex-direction:column; gap:8px; padding:10px; border-radius:8px; }}</style>\n\
         </head>\n\
         <body>\n\
           <div class=\"mobile-shell\" data-drawer-open=\"{}\" data-protected-locked=\"{}\">\n",
        escape_html(&input.theme.theme_id),
        color_scheme_attr,
        input.navigation.platform.as_str(),
        MOBILE_SHELL_CSP,
        escape_html(&input.app_title),
        css,
        input.navigation.channel_drawer_open,
        input.protected_actions_locked,
    );

    render_trusted_shell_header(&mut html, input);
    render_space_rail(&mut html, input);
    render_channel_drawer(&mut html, input);
    render_main_pane(&mut html, input);

    html.push_str("  </div>\n</body>\n</html>\n");

    Ok(html)
}

/// Renders the Mobile V8 HTML shell packaged as a [`MobileAssetResponse`] for
/// Android `WebViewAssetLoader` or iOS `WKURLSchemeHandler`.
pub fn render_mobile_shell_asset(
    input: &MobileShellRenderInput,
) -> Result<MobileAssetResponse, LayoutInvariantViolation> {
    let html = render_mobile_shell_html(input)?;
    Ok(MobileAssetResponse {
        mime_type: "text/html",
        charset: "utf-8",
        csp_header: MOBILE_SHELL_CSP,
        cache_control: "no-store",
        body: html.into_bytes(),
    })
}

fn build_mobile_shell_css(
    input: &MobileShellRenderInput,
    composer_geom: &ComposerGeometry,
) -> String {
    let min_tap = input.navigation.platform.min_tap_target_size();
    let rail_w = input.navigation.space_rail_width_px;
    let drawer_w = input.navigation.channel_drawer_width_px;
    let safe = input.navigation.safe_area;

    let mut css = String::with_capacity(2048);
    css.push_str(&input.theme.to_css_root_block());
    let _ = write!(
        css,
        ":root {{\n\
           --mobile-space-rail-width: {rail_w:.2}px;\n\
           --mobile-channel-drawer-width: {drawer_w:.2}px;\n\
           --mobile-min-tap-target: {min_tap:.2}px;\n\
           --safe-area-top: {:.2}px;\n\
           --safe-area-right: {:.2}px;\n\
           --safe-area-bottom: {:.2}px;\n\
           --safe-area-left: {:.2}px;\n\
           --composer-bottom-offset: {:.2}px;\n\
           --timeline-available-height: {:.2}px;\n\
           --trusted-shell-min-height: {TRUSTED_SHELL_MIN_HEIGHT_PX:.2}px;\n\
           --trusted-shell-z-index: {TRUSTED_SHELL_Z_INDEX};\n\
         }}\n\
         * {{ box-sizing: border-box; }}\n\
         html, body {{\n\
           margin: 0;\n\
           padding: 0;\n\
           height: 100%;\n\
           background: var(--bg);\n\
           color: var(--fg);\n\
           font-family: var(--aiagent-font-family);\n\
           font-size: var(--aiagent-font-size-base);\n\
           line-height: var(--aiagent-line-height-base);\n\
         }}\n\
         .mobile-shell {{\n\
           position: relative;\n\
           display: grid;\n\
           grid-template-columns: var(--mobile-space-rail-width) minmax(0, 1fr);\n\
           grid-template-rows: auto minmax(0, 1fr);\n\
           min-height: 100dvh;\n\
           padding-top: var(--safe-area-top);\n\
           padding-left: var(--safe-area-left);\n\
           padding-right: var(--safe-area-right);\n\
         }}\n\
         .trusted-shell-header {{\n\
           grid-column: 1 / -1;\n\
           min-height: var(--trusted-shell-min-height);\n\
           z-index: var(--trusted-shell-z-index);\n\
           display: flex;\n\
           align-items: center;\n\
           justify-content: space-between;\n\
           gap: var(--aiagent-space-sm);\n\
           padding: var(--aiagent-space-xs) var(--aiagent-space-md);\n\
           background: var(--aiagent-protected-bg);\n\
           color: var(--aiagent-protected-text);\n\
           border-bottom: 1px solid var(--aiagent-protected-border);\n\
         }}\n\
         .space-rail {{\n\
           grid-column: 1;\n\
           grid-row: 2;\n\
           width: var(--mobile-space-rail-width);\n\
           min-width: 64px;\n\
           display: flex;\n\
           flex-direction: column;\n\
           align-items: center;\n\
           gap: var(--aiagent-space-sm);\n\
           padding: var(--aiagent-space-sm) 0;\n\
           background: var(--rail);\n\
           border-right: 1px solid var(--line);\n\
         }}\n\
         .tap-target {{\n\
           min-width: var(--mobile-min-tap-target);\n\
           min-height: var(--mobile-min-tap-target);\n\
           display: inline-flex;\n\
           align-items: center;\n\
           justify-content: center;\n\
           border-radius: var(--aiagent-radius-control);\n\
         }}\n\
         .space-rail-item {{\n\
           background: var(--raised);\n\
           color: var(--fg);\n\
           border: 1px solid var(--line);\n\
           text-decoration: none;\n\
         }}\n\
         .space-rail-item[data-selected=\"true\"] {{\n\
           background: var(--accent);\n\
           color: var(--aiagent-color-on-accent);\n\
         }}\n\
         .channel-drawer {{\n\
           position: fixed;\n\
           top: calc(var(--safe-area-top) + var(--trusted-shell-min-height));\n\
           bottom: var(--safe-area-bottom);\n\
           left: calc(var(--safe-area-left) + var(--mobile-space-rail-width));\n\
           width: var(--mobile-channel-drawer-width);\n\
           background: var(--side);\n\
           border-right: 1px solid var(--line);\n\
           padding: var(--aiagent-space-md);\n\
           overflow-y: auto;\n\
           transform: translateX(-110%);\n\
           z-index: 20;\n\
         }}\n\
         .channel-drawer[data-open=\"true\"] {{\n\
           transform: translateX(0);\n\
         }}\n\
         .main-pane {{\n\
           grid-column: 2;\n\
           grid-row: 2;\n\
           display: flex;\n\
           flex-direction: column;\n\
           min-width: 0;\n\
           padding-bottom: var(--composer-bottom-offset);\n\
         }}\n\
         .timeline {{\n\
           flex: 1 1 auto;\n\
           overflow-y: auto;\n\
           padding: var(--aiagent-space-md);\n\
         }}\n\
         .message-card {{\n\
           background: var(--raised);\n\
           border: 1px solid var(--line);\n\
           border-radius: var(--aiagent-radius-card);\n\
           padding: var(--aiagent-space-sm) var(--aiagent-space-md);\n\
           margin-bottom: var(--aiagent-space-sm);\n\
         }}\n\
         .composer {{\n\
           position: sticky;\n\
           bottom: var(--composer-bottom-offset);\n\
           display: flex;\n\
           align-items: center;\n\
           gap: var(--aiagent-space-sm);\n\
           padding: var(--aiagent-space-sm) var(--aiagent-space-md);\n\
           background: var(--side);\n\
           border-top: 1px solid var(--line);\n\
         }}\n\
         .composer-input {{\n\
           flex: 1 1 auto;\n\
           min-height: var(--mobile-min-tap-target);\n\
           background: var(--bg);\n\
           color: var(--fg);\n\
           border: 1px solid var(--line);\n\
           border-radius: var(--aiagent-radius-composer);\n\
           padding: var(--aiagent-space-xs) var(--aiagent-space-sm);\n\
         }}\n\
         .protected-stop-btn {{\n\
           background: var(--aiagent-protected-stop-bg);\n\
           color: var(--aiagent-protected-stop-fg);\n\
           border: none;\n\
           font-size: var(--aiagent-protected-button-font-size);\n\
           opacity: var(--aiagent-protected-button-opacity);\n\
         }}\n\
         .protected-approve-btn {{\n\
           background: var(--aiagent-protected-approve-bg);\n\
           color: var(--aiagent-protected-approve-fg);\n\
           border: none;\n\
           font-size: var(--aiagent-protected-button-font-size);\n\
           opacity: var(--aiagent-protected-button-opacity);\n\
         }}\n",
        safe.top,
        safe.right,
        safe.bottom,
        safe.left,
        composer_geom.bottom_offset,
        composer_geom.available_timeline_height,
    );
    css
}

fn render_trusted_shell_header(html: &mut String, input: &MobileShellRenderInput) {
    let auth_label = match &input.trusted_shell.auth_status {
        TrustedAuthStatus::Authenticated {
            principal_label, ..
        } => {
            format!("Signed in: {}", escape_html(principal_label))
        }
        TrustedAuthStatus::NeedsReauth { reason } => {
            format!("Reauth required: {}", escape_html(reason))
        }
        TrustedAuthStatus::SignedOut => "Signed out".to_owned(),
    };

    let lifecycle_badge = match &input.lifecycle_state {
        MobileLifecycleState::ForegroundActive => "active",
        MobileLifecycleState::Backgrounded => "backgrounded",
        MobileLifecycleState::Resuming {
            reauth_required: true,
            ..
        } => "resuming_locked",
        MobileLifecycleState::Resuming {
            reauth_required: false,
            ..
        } => "resuming_sync",
        MobileLifecycleState::ReauthorizationRequired { .. } => "reauth_required",
    };

    let _ = write!(
        html,
        "    <header class=\"trusted-shell-header\" role=\"banner\" data-lifecycle=\"{lifecycle_badge}\">\n\
               <span class=\"trusted-auth-status\">{auth_label}</span>\n",
    );

    if let Some(approval) = input.trusted_shell.pending_approvals.first() {
        render_approval_banner(html, approval, input.protected_actions_locked);
    }

    let stop_disabled = if input.trusted_shell.emergency_stop.active {
        ""
    } else {
        " disabled"
    };
    let _ = write!(
        html,
        "      <button type=\"button\" class=\"tap-target protected-stop-btn\" data-action=\"emergency_stop\"{stop_disabled}>{}</button>\n\
             </header>\n",
        escape_html(&input.trusted_shell.emergency_stop.label),
    );
}

fn render_approval_banner(html: &mut String, approval: &TrustedApprovalBanner, locked: bool) {
    let disabled = if locked { " disabled" } else { "" };
    let _ = write!(
        html,
        "      <div class=\"trusted-approval-banner\" data-approval-id=\"{}\">\n\
                 <span>{}</span>\n\
                 <button type=\"button\" class=\"tap-target protected-approve-btn\" data-action=\"approve\"{disabled}>Approve</button>\n\
               </div>\n",
        escape_html(&approval.approval_id),
        escape_html(&approval.summary),
    );
}

fn render_space_rail(html: &mut String, input: &MobileShellRenderInput) {
    html.push_str(
        "    <nav class=\"space-rail\" data-orientation=\"left_vertical\" aria-label=\"Spaces\">\n",
    );
    for space in &input.spaces {
        let _ = write!(
            html,
            "      <button type=\"button\" class=\"tap-target space-rail-item\" data-space-id=\"{}\" data-selected=\"{}\" aria-label=\"{}\">\n\
                     <span class=\"space-monogram\">{}</span>\n",
            escape_html(&space.space_id),
            space.selected,
            escape_html(&space.name),
            escape_html(&space.monogram),
        );
        if space.unread_count > 0 {
            let _ = writeln!(
                html,
                "        <span class=\"unread-badge\">{}</span>",
                space.unread_count
            );
        }
        html.push_str("      </button>\n");
    }
    html.push_str("    </nav>\n");
}

fn render_channel_drawer(html: &mut String, input: &MobileShellRenderInput) {
    let _ = write!(
        html,
        "    <aside class=\"channel-drawer\" data-edge=\"left\" data-open=\"{}\" aria-label=\"Channels\">\n\
               <h2 class=\"drawer-heading\">Channels</h2>\n\
               <ul class=\"channel-list\">\n",
        input.navigation.channel_drawer_open,
    );
    for ch in &input.channels {
        let _ = writeln!(
            html,
            "        <li><button type=\"button\" class=\"tap-target channel-item\" data-channel-id=\"{}\" data-selected=\"{}\">#{}</button></li>",
            escape_html(&ch.channel_id),
            ch.selected,
            escape_html(&ch.name),
        );
    }
    html.push_str("      </ul>\n    </aside>\n");
}

fn render_main_pane(html: &mut String, input: &MobileShellRenderInput) {
    let _ = write!(
        html,
        "    <div class=\"main-pane\">\n\
               <div class=\"channel-topbar\">\n\
                 <button type=\"button\" class=\"tap-target drawer-toggle\" data-action=\"toggle_drawer\" aria-label=\"Toggle channels\">#</button>\n\
                 <h1 class=\"channel-title\">{}</h1>\n\
               </div>\n\
               <main class=\"timeline\" aria-label=\"Timeline\">\n",
        escape_html(&input.active_channel_title),
    );

    for msg in &input.messages {
        let _ = write!(
            html,
            "        <article class=\"message-card\" data-message-id=\"{}\" data-role=\"{}\">\n\
                       <div class=\"message-meta\"><strong>{}</strong> <time>{}</time></div>\n\
                       <p class=\"message-body\">{}</p>\n\
                     </article>\n",
            escape_html(&msg.message_id),
            escape_html(&msg.role),
            escape_html(&msg.author_name),
            escape_html(&msg.created_at),
            escape_html(&msg.content),
        );
    }

    let send_disabled = if input.protected_actions_locked {
        " disabled"
    } else {
        ""
    };
    let _ = write!(
        html,
        "      </main>\n\
               <footer class=\"composer\">\n\
                 <textarea class=\"composer-input\" placeholder=\"{}\"{send_disabled}>{}</textarea>\n\
                 <button type=\"button\" class=\"tap-target composer-send\" data-action=\"send\"{send_disabled}>Send</button>\n\
               </footer>\n\
             </div>\n",
        escape_html(&input.composer_placeholder),
        escape_html(&input.composer_draft),
    );
}
