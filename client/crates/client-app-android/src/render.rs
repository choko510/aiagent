//! Local Rust-authored DOM HTML, CSS, and Incremental DOM Patch renderer for Android WebView.
//!
//! Zero React, zero external script/CDN URLs. All dynamic text is escaped through
//! `client_view_model::escape_html` and markdown links through `sanitize_markdown_url`.
//!
//! Incremental DOM Patching (B-03):
//! - Initial mount renders the static skeleton ONCE (`render_skeleton_html`).
//! - Subsequent updates compute minimal region diffs (`MobileDomPatch` via `MobileDomPatchTracker`).
//! - `#v8-composer` and `#v8-input` are NEVER included in any patch region, preserving
//!   Japanese IME composition state, caret, selection, and draft text under 50Hz+ streaming.

use crate::{AndroidAppSession, MIN_TOUCH_TARGET_DP};
use client_core::{
    AttachmentUploadStatus, AuthStatus, MessageRole, ObserveFreshness, PrimarySection, RightPanel,
};
use client_theme::ThemeSnapshot;
use client_view_model::{
    ChannelDrawerEdge, DesignTokensProjection, MarkdownBlock, MarkdownInline, SpaceRailOrientation,
    escape_html, parse_markdown, sanitize_markdown_url,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Generates `:root { ... }` CSS custom properties from the active [`ThemeSnapshot`].
#[must_use]
pub fn render_theme_css(theme: &ThemeSnapshot) -> String {
    let tokens = DesignTokensProjection::from_theme(theme);
    tokens.to_css_root_block()
}

use client_mobile_shell::MobilePlatform;
pub use client_mobile_shell::customization_v2::{
    ALL_16_STABLE_SLOTS, MobileCustomizationV2State, MobileV2ApplySummary,
    render_mobile_customization_v2_html, render_mobile_slot_anchor_html,
    render_mobile_slot_anchor_html_timed, theme_v2_cssom_json, theme_v2_cssom_properties,
    theme_v2_root_css_vars,
};
pub use client_mobile_shell::dom_patch::{
    MobileDomAttributes, MobileDomPatch, MobileDomPatchItem, MobileDomPatchRegion,
    MobileDomPatchTracker, MobileDomShellSnapshot,
};

/// Renders the static mobile skeleton DOM ONCE at initial mount.
///
/// `#v8-composer` and `#v8-input` are created once here and NEVER rebuilt by patches.
#[must_use]
pub fn render_skeleton_html(session: &AndroidAppSession) -> String {
    let layout = session.mobile_layout();
    debug_assert_eq!(
        layout.space_rail_orientation,
        SpaceRailOrientation::LeftVertical
    );
    debug_assert_eq!(layout.channel_drawer_edge, ChannelDrawerEdge::Left);
    debug_assert!(layout.min_touch_target_dp >= MIN_TOUCH_TARGET_DP);

    let theme_css = render_theme_css(&session.state.active_theme);
    let drawer_attr = if layout.channel_drawer_open {
        "open"
    } else {
        "closed"
    };
    let drawer_class = if layout.channel_drawer_open {
        "channel-drawer is-open"
    } else {
        "channel-drawer"
    };
    let reauth_attr = if session.requires_reauth {
        "true"
    } else {
        "false"
    };
    let observe_hard_off = if session.state.browser_observe.production_hard_off {
        "true"
    } else {
        "false"
    };

    let mut html = String::with_capacity(4096);
    let _ = writeln!(html, "<style id=\"rust-theme-tokens\">{theme_css}</style>");
    let _ = writeln!(
        html,
        "<div id=\"v8-mobile-shell\" class=\"v8-mobile-shell\" data-platform=\"android\" data-rail-orientation=\"left-vertical\" data-drawer-edge=\"left\" data-drawer-state=\"{drawer_attr}\" data-min-touch-dp=\"{MIN_TOUCH_TARGET_DP}\" data-requires-reauth=\"{reauth_attr}\" data-observe-hard-off=\"{observe_hard_off}\">"
    );
    let _ = writeln!(
        html,
        "  <header class=\"trusted-shell-bar\" role=\"banner\" aria-label=\"Trusted Session Status\">"
    );
    let _ = writeln!(
        html,
        "    <button id=\"v8-drawer-toggle\" type=\"button\" class=\"touch-target drawer-toggle\" data-action=\"toggle_channel_drawer\" aria-label=\"Toggle channels\" aria-expanded=\"{}\">&#9776;</button>",
        layout.channel_drawer_open
    );
    let _ = writeln!(
        html,
        "    <div id=\"v8-status-bar\" class=\"trusted-status\" role=\"status\" aria-live=\"polite\"></div>"
    );
    let _ = writeln!(
        html,
        "    <button id=\"v8-theme-label\" type=\"button\" class=\"touch-target theme-toggle\" data-action=\"cycle_theme\" aria-label=\"Switch theme\">{}</button>",
        escape_html(session.theme_preset.label())
    );
    let _ = writeln!(html, "  </header>");
    let _ = writeln!(
        html,
        "  <div id=\"v8-error-banner\" class=\"error-banner\" role=\"alert\" aria-live=\"assertive\" hidden></div>"
    );
    let _ = writeln!(html, "  <div class=\"v8-workspace-body\">");
    let _ = writeln!(
        html,
        "    <nav id=\"v8-space-list\" class=\"space-rail-left\" data-rail-orientation=\"left-vertical\" aria-label=\"Spaces\"></nav>"
    );
    let _ = writeln!(
        html,
        "    <aside id=\"v8-channel-drawer\" class=\"{drawer_class}\" data-drawer-edge=\"left\" aria-label=\"Channel List\">"
    );
    let _ = writeln!(
        html,
        "      <div class=\"drawer-header\"><span>Channels</span><button type=\"button\" class=\"touch-target drawer-close\" data-action=\"close_channel_drawer\" aria-label=\"Close channels\">&times;</button></div>"
    );
    let _ = writeln!(
        html,
        "      <ul id=\"v8-channel-list\" class=\"channel-list\" role=\"list\"></ul>"
    );
    let _ = writeln!(html, "    </aside>");
    let _ = writeln!(html, "    <main class=\"v8-main-pane\" role=\"main\">");
    let _ = writeln!(
        html,
        "      <section id=\"v8-activity-panel\" class=\"activity-panel\" aria-live=\"polite\"></section>"
    );
    let _ = writeln!(
        html,
        "      <div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\"></div>"
    );
    let _ = writeln!(
        html,
        "      <section id=\"v8-feed\" class=\"timeline\" aria-label=\"Messages\" role=\"log\"><div id=\"v8-message-list\" class=\"v8-message-list\"></div></section>"
    );
    let _ = writeln!(
        html,
        "      <div id=\"v8-attachment-drafts\" class=\"attachment-drafts\" aria-label=\"Attachments\"></div>"
    );
    let _ = writeln!(
        html,
        "      <form id=\"v8-composer\" class=\"composer-bar\" data-composer=\"true\" autocomplete=\"off\">"
    );
    let _ = writeln!(
        html,
        "        <button type=\"button\" class=\"touch-target attach-btn\" data-action=\"pick_attachment\" aria-label=\"Attach file\">+</button>"
    );
    let _ = writeln!(
        html,
        "        <textarea id=\"v8-input\" class=\"composer-input\" rows=\"1\" placeholder=\"Message...\" aria-label=\"Message input\"></textarea>"
    );
    let _ = writeln!(
        html,
        "        <button type=\"submit\" class=\"touch-target send-btn\" data-action=\"submit_draft\" aria-label=\"Send message\">Send</button>"
    );
    let _ = writeln!(html, "      </form>");
    let _ = writeln!(html, "    </main>");
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "</div>");
    html
}

/// Captures the current patchable DOM snapshot from [`AndroidAppSession`].
#[must_use]
pub fn snapshot_from_session(session: &AndroidAppSession) -> MobileDomShellSnapshot {
    let layout = session.mobile_layout();
    let trusted_vm = session.trusted_shell_view_model();

    let mut regions = BTreeMap::new();
    regions.insert(
        MobileDomPatchRegion::ThemeTokens,
        render_theme_css(&session.state.active_theme),
    );
    regions.insert(
        MobileDomPatchRegion::ThemeLabel,
        session.theme_preset.label().to_owned(),
    );
    regions.insert(
        MobileDomPatchRegion::StatusBar,
        render_status_bar_inner(session),
    );
    regions.insert(
        MobileDomPatchRegion::SpaceList,
        render_space_list_inner(session),
    );
    regions.insert(
        MobileDomPatchRegion::ChannelList,
        render_channel_list_inner(session),
    );
    regions.insert(
        MobileDomPatchRegion::ActivityPanel,
        render_activity_panel_inner(session),
    );
    regions.insert(
        MobileDomPatchRegion::MessageList,
        render_message_list_inner(session),
    );
    regions.insert(
        MobileDomPatchRegion::AttachmentDrafts,
        render_attachment_drafts_inner(session),
    );

    let attrs = MobileDomAttributes {
        drawer_open: layout.channel_drawer_open,
        requires_reauth: session.requires_reauth,
        observe_hard_off: session.state.browser_observe.production_hard_off,
        right_panel_open: layout.right_panel_sheet_open,
        theme_id: session.state.active_theme.id.clone(),
        emergency_stop_active: trusted_vm.emergency_stop.active,
        active_channel_id: session
            .state
            .navigation
            .active_channel_id()
            .map(str::to_owned)
            .or_else(|| session.state.chat.channel_id.clone()),
    };

    MobileDomShellSnapshot { regions, attrs }
}

fn render_status_bar_inner(session: &AndroidAppSession) -> String {
    match &session.state.session.status {
        AuthStatus::Authenticated if !session.requires_reauth => {
            let principal = session
                .state
                .session
                .principal_label
                .as_deref()
                .unwrap_or("operator");
            format!(
                "<span class=\"badge badge-ok\">Authenticated: {}</span>",
                escape_html(principal)
            )
        }
        AuthStatus::NeedsReauth { reason } => format!(
            "<span class=\"badge badge-warn\" data-reauth-banner=\"true\">Re-authorization required: {}</span>",
            escape_html(reason)
        ),
        _ if session.requires_reauth => {
            "<span class=\"badge badge-warn\" data-reauth-banner=\"true\">Session re-authorization required</span>".to_owned()
        }
        AuthStatus::Authenticating => {
            "<span class=\"badge badge-muted\">Verifying session...</span>".to_owned()
        }
        _ => "<span class=\"badge badge-muted\">Signed out</span>".to_owned(),
    }
}

fn render_space_list_inner(session: &AndroidAppSession) -> String {
    let active_space = session.active_space_id();
    let home_selected = matches!(session.state.navigation.section, PrimarySection::Home);
    let mut html = String::new();
    let _ = writeln!(
        html,
        "<button type=\"button\" class=\"touch-target space-pill{}\" data-action=\"open_home\" aria-label=\"Home\" aria-current=\"{}\">H</button>",
        if home_selected { " is-active" } else { "" },
        if home_selected { "page" } else { "false" }
    );
    for space in &session.state.navigation.spaces {
        let active = active_space.as_deref() == Some(space.space_id.as_str());
        let initial = space
            .name
            .chars()
            .next()
            .unwrap_or('S')
            .to_uppercase()
            .to_string();
        let _ = writeln!(
            html,
            "<button type=\"button\" class=\"touch-target space-pill{}\" data-action=\"select_space\" data-space-id=\"{}\" aria-label=\"{}\" aria-current=\"{}\">{}</button>",
            if active { " is-active" } else { "" },
            escape_html(&space.space_id),
            escape_html(&space.name),
            if active { "page" } else { "false" },
            escape_html(&initial)
        );
    }
    html
}

fn render_channel_list_inner(session: &AndroidAppSession) -> String {
    let active_space = session.active_space_id();
    let active_space_id = active_space
        .as_deref()
        .or_else(|| {
            session
                .state
                .navigation
                .spaces
                .first()
                .map(|s| s.space_id.as_str())
        })
        .unwrap_or("dev");

    let mut html = String::new();
    if let Some(channels) = session
        .state
        .navigation
        .channels_by_space
        .get(active_space_id)
    {
        for ch in channels {
            let is_active =
                session.state.navigation.active_channel_id() == Some(ch.channel_id.as_str());
            let _ = writeln!(
                html,
                "<li><button type=\"button\" class=\"touch-target channel-item{}\" data-action=\"select_channel\" data-space-id=\"{}\" data-channel-id=\"{}\"># {}</button></li>",
                if is_active { " is-active" } else { "" },
                escape_html(&ch.space_id),
                escape_html(&ch.channel_id),
                escape_html(&ch.name)
            );
        }
    }
    html
}

fn render_activity_panel_inner(session: &AndroidAppSession) -> String {
    let mut html = String::new();
    if matches!(
        session.state.navigation.right_panel,
        RightPanel::BrowserObserve { .. }
    ) {
        let observe_msg = if session.state.browser_observe.production_hard_off {
            "Browser Observe is disabled (production hard-off)."
        } else if !session.state.browser_observe.has_frame() {
            match session.state.browser_observe.freshness {
                ObserveFreshness::Disconnected => "Observe disconnected (frame buffer wiped).",
                ObserveFreshness::PrivacyBlocked => "Observe privacy-blocked (frame wiped).",
                ObserveFreshness::Revoked => "Observe session revoked (frame wiped).",
                ObserveFreshness::Stale => "Observe stale (frame wiped).",
                ObserveFreshness::Paused => "Observe paused.",
                ObserveFreshness::Live => "Waiting for live frame...",
            }
        } else {
            "Observe live frame active (read-only)."
        };
        let _ = writeln!(
            html,
            "<div class=\"observe-banner\" data-observe-panel=\"true\"><span>{}</span><button type=\"button\" class=\"touch-target panel-close\" data-action=\"close_right_panel\" aria-label=\"Close panel\">&times;</button></div>",
            escape_html(observe_msg)
        );
    }

    if session.requires_reauth {
        let _ = writeln!(
            html,
            "<div class=\"reauth-notice\" role=\"alert\" data-reauth-required=\"true\">App resumed from background. Re-authorize session before reconnecting SSE/Observe streams.</div>"
        );
    }

    let badges = &session.state.activity.badge_counts;
    if badges.running_runs > 0 || badges.pending_approvals > 0 || badges.active_watches > 0 {
        let _ = writeln!(
            html,
            "<div class=\"activity-strip\">Runs: {} | Approvals: {} | Watches: {}</div>",
            badges.running_runs, badges.pending_approvals, badges.active_watches
        );
    }
    html.push_str(
        &session
            .parity
            .render_workspace_hub_panel_html(client_view_model::WorkspacePlatform::Android),
    );
    html
}

fn render_message_list_inner(session: &AndroidAppSession) -> String {
    let mut html = String::new();
    if session.state.chat.messages.is_empty() && session.state.chat.active_streams.is_empty() {
        let _ = writeln!(
            html,
            "<div class=\"timeline-empty\">Select a channel or send a message to begin.</div>"
        );
        return html;
    }

    for msg in &session.state.chat.messages {
        let role_class = match msg.role {
            MessageRole::User => "msg-user",
            MessageRole::Assistant => "msg-assistant",
            MessageRole::System => "msg-system",
        };
        let rendered_body = render_safe_markdown(&msg.content);
        let attach_badge = if msg.artifact_ids.is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"message-attachments\">Attachments: {}</div>",
                msg.artifact_ids.len()
            )
        };
        let active_chat_id = session
            .state
            .chat
            .channel_id
            .as_deref()
            .unwrap_or("default-chat");
        let role_str = match msg.role {
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::System => "system",
        };
        let msg_slots = client_mobile_shell::render_mobile_message_slots_html(
            &session.customization_v2,
            &client_mobile_shell::MobileMessageSlotContext {
                session_epoch: session.state.session.scope.session_epoch,
                chat_id: active_chat_id,
                message_id: &msg.id,
                message_role: role_str,
                message_text: &msg.content,
            },
        );
        let _ = writeln!(
            html,
            "<article class=\"message {role_class}\" data-message-id=\"{}\"><div class=\"message-body\">{rendered_body}</div>{attach_badge}{msg_slots}</article>",
            escape_html(&msg.id)
        );
    }

    for run in session.state.chat.active_streams.values() {
        let rendered = render_safe_markdown(&run.accumulated_text);
        let _ = writeln!(
            html,
            "<article class=\"message msg-assistant msg-streaming\" data-run-id=\"{}\"><div class=\"message-body\">{rendered}</div></article>",
            escape_html(&run.run_id)
        );
    }

    html
}

fn render_attachment_drafts_inner(session: &AndroidAppSession) -> String {
    if session.state.chat.attachments.is_empty() {
        return String::new();
    }
    let mut html = String::new();
    for att in &session.state.chat.attachments {
        let (status_label, action_attr) = match &att.status {
            AttachmentUploadStatus::Pending | AttachmentUploadStatus::Uploading => {
                ("Uploading...", "cancel_attachment_upload")
            }
            AttachmentUploadStatus::Completed => ("Ready", "remove_attachment_draft"),
            AttachmentUploadStatus::Failed { reason } => {
                let _ = writeln!(
                    html,
                    "<div class=\"attachment-chip is-failed\" data-local-id=\"{}\"><span>{} (Failed: {})</span><button type=\"button\" class=\"touch-target chip-remove\" data-action=\"remove_attachment_draft\" data-local-id=\"{}\" aria-label=\"Remove attachment\">&times;</button></div>",
                    escape_html(&att.local_id),
                    escape_html(&att.file_name),
                    escape_html(reason),
                    escape_html(&att.local_id)
                );
                continue;
            }
        };
        let _ = writeln!(
            html,
            "<div class=\"attachment-chip\" data-local-id=\"{}\"><span>{} ({})</span><button type=\"button\" class=\"touch-target chip-remove\" data-action=\"{action_attr}\" data-local-id=\"{}\" aria-label=\"Remove attachment\">&times;</button></div>",
            escape_html(&att.local_id),
            escape_html(&att.file_name),
            status_label,
            escape_html(&att.local_id)
        );
    }
    html
}

/// Renders untrusted Markdown into safe HTML using `client-view-model`'s pure-Rust parser.
#[must_use]
pub fn render_safe_markdown(input: &str) -> String {
    let blocks = parse_markdown(input);
    let mut out = String::new();
    render_blocks(&blocks, &mut out);
    out
}

fn render_blocks(blocks: &[MarkdownBlock], out: &mut String) {
    for block in blocks {
        match block {
            MarkdownBlock::Paragraph { inlines } => {
                out.push_str("<p>");
                render_inlines(inlines, out);
                out.push_str("</p>");
            }
            MarkdownBlock::Heading { level, inlines } => {
                let tag = (*level).clamp(1, 6);
                let _ = write!(out, "<h{tag}>");
                render_inlines(inlines, out);
                let _ = write!(out, "</h{tag}>");
            }
            MarkdownBlock::CodeBlock { language, code } => {
                if let Some(lang) = language {
                    let _ = write!(
                        out,
                        "<pre><code class=\"lang-{}\">{}</code></pre>",
                        escape_html(lang),
                        escape_html(code)
                    );
                } else {
                    let _ = write!(out, "<pre><code>{}</code></pre>", escape_html(code));
                }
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
            MarkdownBlock::OrderedList { items, .. } => {
                out.push_str("<ol>");
                for item in items {
                    out.push_str("<li>");
                    render_inlines(item, out);
                    out.push_str("</li>");
                }
                out.push_str("</ol>");
            }
            MarkdownBlock::Blockquote { blocks: inner } => {
                out.push_str("<blockquote>");
                render_blocks(inner, out);
                out.push_str("</blockquote>");
            }
            MarkdownBlock::ThematicBreak => {
                out.push_str("<hr />");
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
        }
    }
}

fn render_inlines(inlines: &[MarkdownInline], out: &mut String) {
    for inline in inlines {
        match inline {
            MarkdownInline::Text { text } => out.push_str(&escape_html(text)),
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
            MarkdownInline::Code { code } => {
                let _ = write!(out, "<code>{}</code>", escape_html(code));
            }
            MarkdownInline::Link { label, url } => {
                if let Some(safe) = sanitize_markdown_url(url) {
                    let _ = write!(
                        out,
                        "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                        escape_html(&safe),
                        escape_html(label)
                    );
                } else {
                    out.push_str(&escape_html(label));
                }
            }
        }
    }
}

/// Builds an Android Platform 2.0 state pre-loaded with all 6 reference extensions.
#[must_use]
pub fn android_reference_extensions_state() -> MobileCustomizationV2State {
    MobileCustomizationV2State::with_reference_extensions(MobilePlatform::Android)
}

/// Emits CSP-safe Theme v2 CSSOM properties JSON for Android WebView `style.setProperty`.
#[must_use]
pub fn render_android_theme_v2_cssom_json(v2_state: &MobileCustomizationV2State) -> String {
    theme_v2_cssom_json(&v2_state.theme, &v2_state.env)
}

/// Emits `:root { --aiagent-*: ...; }` Theme v2 custom properties for Android WebView.
#[must_use]
pub fn render_android_theme_v2_css(v2_state: &MobileCustomizationV2State) -> String {
    theme_v2_root_css_vars(&v2_state.theme, &v2_state.env)
}

/// Renders the Android Customization Platform 2.0 adaptive HTML (16 slots, 6 reference extensions,
/// Studio 2.0 mobile sheet, Extension Manager, and always-reachable Safe Mode / Recovery bar).
#[must_use]
pub fn render_android_customization_v2_html(v2_state: &MobileCustomizationV2State) -> String {
    render_mobile_customization_v2_html(v2_state)
}

/// Renders the full Android skeleton DOM with Platform 2.0 Theme v2 CSSOM properties
/// (carried via `data-theme-v2-cssom` for strict-CSP `style.setProperty` — zero inline `<style>` tag)
/// and active extensions, Studio 2.0, and Safe Mode bar mounted inside `#v8-customization-v2-host`.
#[must_use]
pub fn render_skeleton_with_customization_v2(
    session: &AndroidAppSession,
    v2_state: &MobileCustomizationV2State,
) -> String {
    let html = render_skeleton_html(session);
    let cssom_json_escaped = escape_html(&render_android_theme_v2_cssom_json(v2_state));
    let v2_html = render_android_customization_v2_html(v2_state);

    // Mount all 16 stable mobile slots at their real product UI anchors
    // (Protected `.trusted-shell-bar` and `#v8-composer`/`#v8-input` remain untouched).
    let header_strip_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"chat-header\">{}{}{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "chat.header.widgets"),
        render_mobile_slot_anchor_html(v2_state, "chat.header.actions"),
        render_mobile_slot_anchor_html(v2_state, "notifications.items"),
        render_mobile_slot_anchor_html(v2_state, "command.palette"),
    );
    let drawer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"navigation-drawer\">{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "navigation.items"),
        render_mobile_slot_anchor_html(v2_state, "settings.sections"),
    );
    let workspace_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"workspace-main\">{}{}{}{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "workspace.panels"),
        render_mobile_slot_anchor_html(v2_state, "workspace.dashboard"),
        render_mobile_slot_anchor_html(v2_state, "home.layout"),
        render_mobile_slot_anchor_html(v2_state, "home.widgets"),
        render_mobile_slot_anchor_html(v2_state, "app.routes"),
    );
    let feed_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"message-feed\">{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "chat.message.actions"),
        render_mobile_slot_anchor_html(v2_state, "chat.message.footer"),
    );
    let composer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"composer-bar\">{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "composer.actions"),
        render_mobile_slot_anchor_html(v2_state, "composer.shortcuts"),
    );
    let bottom_nav_slot = format!(
        "<nav class=\"v8-slot-anchor-group v8-mobile-bottom-nav\" data-anchor=\"bottom-navigation\" aria-label=\"Mobile Bottom Navigation\">{}</nav>",
        render_mobile_slot_anchor_html(v2_state, "mobile.bottom_navigation"),
    );

    html.replace(
        "  </header>\n",
        &format!("  </header>\n  {header_strip_slots}\n"),
    )
    .replace(
        "      <ul id=\"v8-channel-list\" class=\"channel-list\" role=\"list\"></ul>\n",
        &format!(
            "      <ul id=\"v8-channel-list\" class=\"channel-list\" role=\"list\"></ul>\n      {drawer_slots}\n"
        ),
    )
    .replace(
        "<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\"></div>",
        &format!(
            "{workspace_slots}<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\" data-theme-v2-cssom=\"{cssom_json_escaped}\">{v2_html}</div>"
        ),
    )
    .replace(
        "      <section id=\"v8-feed\" class=\"timeline\" aria-label=\"Messages\" role=\"log\"><div id=\"v8-message-list\" class=\"v8-message-list\"></div></section>\n",
        &format!(
            "      <section id=\"v8-feed\" class=\"timeline\" aria-label=\"Messages\" role=\"log\"><div id=\"v8-message-list\" class=\"v8-message-list\"></div></section>\n      {feed_slots}\n"
        ),
    )
    .replace(
        "      <form id=\"v8-composer\" class=\"composer-bar\" data-composer=\"true\" autocomplete=\"off\">\n",
        &format!(
            "      {composer_slots}\n      <form id=\"v8-composer\" class=\"composer-bar\" data-composer=\"true\" autocomplete=\"off\">\n"
        ),
    )
    .replace(
        "  </div>\n</div>\n",
        &format!("  </div>\n  {bottom_nav_slot}\n</div>\n"),
    )
}

/// Renders the full Android skeleton DOM with Platform 2.0 slots while measuring real
/// per-extension HTML render time (`ir_or_html_ms`) individually into `ExtensionWatchdog` (R12-05).
#[must_use]
pub fn render_skeleton_with_customization_v2_timed(
    session: &AndroidAppSession,
    v2_state: &mut MobileCustomizationV2State,
    now_ms: u64,
    flags: client_theme::TelemetryContextFlags,
) -> String {
    let html = render_skeleton_html(session);
    let cssom_json_escaped = escape_html(&render_android_theme_v2_cssom_json(v2_state));
    let v2_html = render_android_customization_v2_html(v2_state);

    let header_strip_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"chat-header\">{}{}{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "chat.header.widgets", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "chat.header.actions", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "notifications.items", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "command.palette", now_ms, flags),
    );
    let drawer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"navigation-drawer\">{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "navigation.items", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "settings.sections", now_ms, flags),
    );
    let workspace_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"workspace-main\">{}{}{}{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "workspace.panels", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "workspace.dashboard", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "home.layout", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "home.widgets", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "app.routes", now_ms, flags),
    );
    let feed_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"message-feed\">{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "chat.message.actions", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "chat.message.footer", now_ms, flags),
    );
    let composer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"composer-bar\">{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "composer.actions", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "composer.shortcuts", now_ms, flags),
    );
    let bottom_nav_slot = format!(
        "<nav class=\"v8-slot-anchor-group v8-mobile-bottom-nav\" data-anchor=\"bottom-navigation\" aria-label=\"Mobile Bottom Navigation\">{}</nav>",
        render_mobile_slot_anchor_html_timed(v2_state, "mobile.bottom_navigation", now_ms, flags),
    );

    html.replace(
        "  </header>\n",
        &format!("  </header>\n  {header_strip_slots}\n"),
    )
    .replace(
        "      <ul id=\"v8-channel-list\" class=\"channel-list\" role=\"list\"></ul>\n",
        &format!(
            "      <ul id=\"v8-channel-list\" class=\"channel-list\" role=\"list\"></ul>\n      {drawer_slots}\n"
        ),
    )
    .replace(
        "<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\"></div>",
        &format!(
            "{workspace_slots}<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\" data-theme-v2-cssom=\"{cssom_json_escaped}\">{v2_html}</div>"
        ),
    )
    .replace(
        "      <section id=\"v8-feed\" class=\"timeline\" aria-label=\"Messages\" role=\"log\"><div id=\"v8-message-list\" class=\"v8-message-list\"></div></section>\n",
        &format!(
            "      <section id=\"v8-feed\" class=\"timeline\" aria-label=\"Messages\" role=\"log\"><div id=\"v8-message-list\" class=\"v8-message-list\"></div></section>\n      {feed_slots}\n"
        ),
    )
    .replace(
        "      <form id=\"v8-composer\" class=\"composer-bar\" data-composer=\"true\" autocomplete=\"off\">\n",
        &format!(
            "      {composer_slots}\n      <form id=\"v8-composer\" class=\"composer-bar\" data-composer=\"true\" autocomplete=\"off\">\n"
        ),
    )
    .replace(
        "  </div>\n</div>\n",
        &format!("  </div>\n  {bottom_nav_slot}\n</div>\n"),
    )
}
