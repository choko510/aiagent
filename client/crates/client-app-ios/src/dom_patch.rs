//! Incremental Mobile DOM Patch contract for iOS WKWebView (`aiagent-app://`).
//!
//! Wire-identical to `client_mobile_shell::dom_patch` so iOS WKWebView applies minimal region
//! diffs via `window.aiagentApplyDomPatch(...)` without full WebView reloads.
//!
//! INVARIANT:
//! - `#v8-composer` and `#v8-input` are intentionally ABSENT from [`MobileDomPatchRegion`] so
//!   incremental patching can NEVER destroy composer focus, caret position, text selection,
//!   or Japanese IME composition state during streaming or background updates.

use crate::session::IosSession;
use client_core::{AttachmentUploadStatus, ObserveFreshness};
use client_view_model::{DesignTokensProjection, escape_html};
use std::collections::BTreeMap;

pub use client_mobile_shell::dom_patch::{
    MobileDomAttributes, MobileDomPatch, MobileDomPatchItem, MobileDomPatchRegion,
    MobileDomPatchTracker, MobileDomShellSnapshot,
};

/// Renders the CSS custom-property block for `<style id="rust-theme-tokens">`.
#[must_use]
pub fn render_theme_tokens_css(session: &IosSession) -> String {
    let tokens = DesignTokensProjection::from_theme(&session.app.active_theme);
    let insets = &session.safe_area_insets;
    let mut css = String::from(":root {\n");
    for (k, v) in &tokens.css_custom_properties {
        css.push_str(&format!("  {k}: {v};\n"));
    }
    css.push_str(&format!(
        "  --ios-safe-top: max(env(safe-area-inset-top, 0px), {}px);\n",
        insets.top_pt
    ));
    css.push_str(&format!(
        "  --ios-safe-bottom: max(env(safe-area-inset-bottom, 0px), {}px);\n",
        insets.bottom_pt
    ));
    css.push_str(&format!(
        "  --ios-safe-left: max(env(safe-area-inset-left, 0px), {}px);\n",
        insets.left_pt
    ));
    css.push_str(&format!(
        "  --ios-safe-right: max(env(safe-area-inset-right, 0px), {}px);\n",
        insets.right_pt
    ));
    css.push_str(&format!(
        "  --min-touch-target: {}px;\n",
        crate::session::MIN_TOUCH_TARGET_PT
    ));
    css.push('}');
    css
}

/// Renders the inner HTML of `#v8-space-list`.
#[must_use]
pub fn render_space_list_html(session: &IosSession) -> String {
    let active_space = session.active_space_id();
    let mut html = String::from(
        "<button type=\"button\" class=\"space-item\" aria-label=\"Home\" data-action=\"open_home\">H</button>",
    );
    for space in &session.app.navigation.spaces {
        let is_selected = active_space.as_deref() == Some(space.space_id.as_str());
        let selected_class = if is_selected {
            "space-item active"
        } else {
            "space-item"
        };
        let aria_current = if is_selected {
            " aria-current=\"page\""
        } else {
            ""
        };
        let monogram: String = space
            .name
            .chars()
            .next()
            .map(|c| c.to_uppercase().to_string())
            .unwrap_or_else(|| "S".to_string());
        let id_esc = escape_html(&space.space_id);
        let name_esc = escape_html(&space.name);
        let mono_esc = escape_html(&monogram);
        html.push_str(&format!(
            "<button type=\"button\" class=\"{selected_class}\" data-space-id=\"{id_esc}\" aria-label=\"Space: {name_esc}\"{aria_current} data-action=\"select_space\">{mono_esc}</button>"
        ));
    }
    html
}

/// Renders the inner HTML of `#v8-channel-list`.
#[must_use]
pub fn render_channel_list_html(session: &IosSession) -> String {
    let active_space = session.active_space_id();
    let active_channel = session.app.navigation.active_channel_id().or(session
        .app
        .chat
        .channel_id
        .as_deref());
    let mut html = String::new();
    let channels_for_space = active_space
        .as_deref()
        .and_then(|sid| session.app.navigation.channels_by_space.get(sid));
    if let Some(channels) = channels_for_space {
        for ch in channels {
            let selected_class = if active_channel == Some(ch.channel_id.as_str()) {
                "channel-item active"
            } else {
                "channel-item"
            };
            let sp_esc = escape_html(&ch.space_id);
            let ch_esc = escape_html(&ch.channel_id);
            let name_esc = escape_html(&ch.name);
            html.push_str(&format!(
                "<button type=\"button\" class=\"{selected_class}\" data-channel-id=\"{ch_esc}\" aria-label=\"Channel: {name_esc}\" data-action=\"select_channel\" data-space-id=\"{sp_esc}\"># {name_esc}</button>"
            ));
        }
    }
    html
}

/// Renders the inner HTML of `#v8-message-list`, embedding per-message
/// `chat.message.actions` and `chat.message.footer` slots scoped by `(session_epoch, chat_id, message_id)` (R11-03).
#[must_use]
pub fn render_message_list_html(session: &IosSession) -> String {
    let mut html = String::new();
    let chat_id = session.app.chat.channel_id.as_deref().unwrap_or("default");
    let session_epoch = session.app.session.scope.session_epoch;
    for msg in &session.app.chat.messages {
        let (role_label, role_wire) = match msg.role {
            client_core::MessageRole::User => ("User", "user"),
            client_core::MessageRole::Assistant => ("Assistant", "assistant"),
            client_core::MessageRole::System => ("System", "system"),
        };
        let id_esc = escape_html(&msg.id);
        let content_esc = escape_html(&msg.content);
        let msg_slots = client_mobile_shell::customization_v2::render_mobile_message_slots_html(
            &session.customization_v2,
            &client_mobile_shell::customization_v2::MobileMessageSlotContext {
                session_epoch,
                chat_id,
                message_id: msg.id.as_str(),
                message_role: role_wire,
                message_text: msg.content.as_str(),
            },
        );
        html.push_str(&format!(
            "<article class=\"message-card\" data-message-id=\"{id_esc}\" aria-label=\"{role_label} message\"><div class=\"message-role\">{role_label}</div><div class=\"message-body\">{content_esc}</div>{msg_slots}</article>"
        ));
    }
    if html.is_empty() {
        html.push_str(
            "<div class=\"empty-timeline\" role=\"status\">Select a channel or start a conversation.</div>",
        );
    }
    html
}

/// Renders the inner HTML of `#v8-status-bar`.
#[must_use]
pub fn render_status_bar_html(session: &IosSession) -> String {
    let observe_status = if session.app.browser_observe.production_hard_off {
        "HARD_OFF"
    } else {
        match session.app.browser_observe.freshness {
            ObserveFreshness::Live => "LIVE",
            ObserveFreshness::Stale => "STALE",
            ObserveFreshness::PrivacyBlocked => "PRIVACY_BLOCKED",
            ObserveFreshness::Revoked => "REVOKED",
            ObserveFreshness::Paused => "PAUSED",
            ObserveFreshness::Disconnected => "DISCONNECTED",
        }
    };
    let mut html = format!(
        "<span class=\"observe-badge\" data-observe-status=\"{observe_status}\" aria-label=\"Browser observation status\">Observe: {observe_status}</span>"
    );
    if session.reauth_required {
        html.push_str(
            "<div class=\"reauth-banner\" role=\"alert\" data-reauth-required=\"true\"><span>Session paused in background. Re-authorization required before reconnecting streams.</span><button type=\"button\" class=\"touch-btn\" aria-label=\"Re-authorize session\" data-action=\"request_native_reauth\">Re-authorize</button></div>",
        );
    }
    html
}

/// Renders the inner HTML of `#v8-activity-panel`.
#[must_use]
pub fn render_activity_panel_html(session: &IosSession) -> String {
    let mut html = String::new();
    for item in &session.app.activity.feed {
        let title_esc = escape_html(&item.title);
        let status_esc = escape_html(&item.status);
        html.push_str(&format!(
            "<div class=\"activity-item\"><span class=\"activity-title\">{title_esc}</span><span class=\"activity-status\">{status_esc}</span></div>"
        ));
    }

    // F2-02: Threads section
    let active_ch = session
        .app
        .navigation
        .active_channel_id()
        .map(str::to_owned)
        .or_else(|| session.app.chat.channel_id.clone())
        .unwrap_or_default();
    let threads = session
        .parity
        .threads_by_channel
        .get(&active_ch)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    html.push_str(
        "<section id=\"ios-threads-parity\" class=\"parity-section\" aria-label=\"Threads\">",
    );
    html.push_str("<h3>Threads</h3>");
    html.push_str("<button type=\"button\" class=\"touch-btn\" data-action=\"list_threads\">Refresh Threads</button>");
    if session.parity.active_thread_id.is_some() {
        html.push_str("<button type=\"button\" class=\"touch-btn\" data-action=\"return_to_parent_channel\">Back to Channel</button>");
    }
    for t in threads {
        let tid_esc = escape_html(&t.thread_id);
        let title_esc = escape_html(&t.title);
        html.push_str(&format!(
            "<button type=\"button\" class=\"touch-btn\" data-action=\"select_thread\" data-thread-id=\"{tid_esc}\">{title_esc}</button>"
        ));
    }
    html.push_str("</section>");

    // F2-03: Notes section
    html.push_str(
        "<section id=\"ios-notes-parity\" class=\"parity-section\" aria-label=\"Notes\">",
    );
    html.push_str("<h3>Notes</h3>");
    html.push_str("<button type=\"button\" class=\"touch-btn\" data-action=\"list_notes\">Refresh Notes</button>");
    for n in &session.parity.notes {
        let nid_esc = escape_html(&n.note_id);
        let title_esc = escape_html(&n.title);
        html.push_str(&format!(
            "<button type=\"button\" class=\"touch-btn\" data-action=\"select_note\" data-note-id=\"{nid_esc}\">{title_esc}</button>"
        ));
    }
    html.push_str("</section>");

    // F2-04: Watches section
    html.push_str(
        "<section id=\"ios-watches-parity\" class=\"parity-section\" aria-label=\"Watches\">",
    );
    html.push_str("<h3>Watches</h3>");
    html.push_str("<button type=\"button\" class=\"touch-btn\" data-action=\"list_watches\">Refresh Watches</button>");
    for w in &session.parity.watches {
        let wid_esc = escape_html(&w.id);
        let title_esc = escape_html(&w.title);
        let status_esc = escape_html(&w.status);
        html.push_str(&format!(
            "<div class=\"watch-item\"><span>{title_esc} ({status_esc})</span><button type=\"button\" class=\"touch-btn\" data-action=\"pause_watch\" data-watch-id=\"{wid_esc}\">Pause</button><button type=\"button\" class=\"touch-btn\" data-action=\"resume_watch\" data-watch-id=\"{wid_esc}\">Resume</button><button type=\"button\" class=\"touch-btn\" data-action=\"delete_watch\" data-watch-id=\"{wid_esc}\">Delete</button></div>"
        ));
    }
    html.push_str("</section>");

    // F2-05: Declarative Studio section (CUI-T18 WASM banned)
    html.push_str(&session.parity.render_studio_summary_html());
    html.push_str("<div class=\"studio-controls\">");
    html.push_str("<button type=\"button\" class=\"touch-btn\" data-action=\"studio_refresh_state\">Refresh Studio</button>");
    html.push_str("<button type=\"button\" class=\"touch-btn\" data-action=\"studio_recover_lkg\">Recover LKG</button>");
    html.push_str("</div>");

    // SPEC-GAP-0085 / SPEC-GAP-0086: Shared cross-platform Workspace Hub parity panel
    html.push_str(&session.parity.render_workspace_hub_panel_html());

    html
}

/// Renders the inner HTML of `#v8-attachment-drafts`.
#[must_use]
pub fn render_attachment_drafts_html(session: &IosSession) -> String {
    let mut html = String::new();
    for att in &session.app.chat.attachments {
        let name_esc = escape_html(&att.file_name);
        let status_label = match &att.status {
            AttachmentUploadStatus::Pending => "pending",
            AttachmentUploadStatus::Uploading => "uploading",
            AttachmentUploadStatus::Completed => "ready",
            AttachmentUploadStatus::Failed { .. } => "failed",
        };
        let pct = att
            .progress_bytes
            .saturating_mul(100)
            .checked_div(att.byte_length)
            .unwrap_or(0)
            .min(100);
        html.push_str(&format!(
            "<span class=\"attachment-chip\" data-status=\"{status_label}\">{name_esc} ({pct}%)</span>"
        ));
    }
    html
}

/// Builds a complete [`MobileDomShellSnapshot`] from the current [`IosSession`].
#[must_use]
pub fn build_ios_dom_snapshot(session: &IosSession) -> MobileDomShellSnapshot {
    let mut regions = BTreeMap::new();
    regions.insert(
        MobileDomPatchRegion::SpaceList,
        render_space_list_html(session),
    );
    regions.insert(
        MobileDomPatchRegion::ChannelList,
        render_channel_list_html(session),
    );
    regions.insert(
        MobileDomPatchRegion::MessageList,
        render_message_list_html(session),
    );
    regions.insert(
        MobileDomPatchRegion::StatusBar,
        render_status_bar_html(session),
    );
    regions.insert(
        MobileDomPatchRegion::ActivityPanel,
        render_activity_panel_html(session),
    );
    regions.insert(
        MobileDomPatchRegion::AttachmentDrafts,
        render_attachment_drafts_html(session),
    );
    regions.insert(
        MobileDomPatchRegion::ThemeLabel,
        session.app.active_theme.id.clone(),
    );
    regions.insert(
        MobileDomPatchRegion::ThemeTokens,
        render_theme_tokens_css(session),
    );

    let attrs = MobileDomAttributes {
        drawer_open: session.mobile_layout.channel_drawer_open,
        requires_reauth: session.reauth_required,
        observe_hard_off: session.app.browser_observe.production_hard_off,
        right_panel_open: session.mobile_layout.right_panel_sheet_open,
        theme_id: session.app.active_theme.id.clone(),
        emergency_stop_active: false,
        active_channel_id: session
            .app
            .navigation
            .active_channel_id()
            .map(str::to_owned)
            .or_else(|| session.app.chat.channel_id.clone()),
    };

    MobileDomShellSnapshot { regions, attrs }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composer_and_input_are_never_patchable_regions() {
        for region in MobileDomPatchRegion::ALL {
            let id = region.element_id();
            assert_ne!(id, "v8-composer");
            assert_ne!(id, "v8-input");
        }
    }

    #[test]
    fn tracker_emits_only_changed_regions() {
        let mut tracker = MobileDomPatchTracker::default();
        let mut snap1 = MobileDomShellSnapshot::default();
        snap1
            .regions
            .insert(MobileDomPatchRegion::MessageList, "<p>a</p>".into());
        snap1
            .regions
            .insert(MobileDomPatchRegion::StatusBar, "<span>ok</span>".into());

        let p1 = tracker.diff_and_commit(snap1.clone());
        assert_eq!(p1.patch_seq, 1);
        assert_eq!(p1.changed_regions.len(), 2);

        let p2 = tracker.diff_and_commit(snap1.clone());
        assert!(p2.is_empty());
        assert_eq!(p2.patch_seq, 1);

        let mut snap2 = snap1;
        snap2
            .regions
            .insert(MobileDomPatchRegion::MessageList, "<p>b</p>".into());
        let p3 = tracker.diff_and_commit(snap2);
        assert_eq!(p3.patch_seq, 2);
        assert_eq!(p3.changed_regions.len(), 1);
        assert!(p3.touches_region(MobileDomPatchRegion::MessageList));
        assert!(!p3.touches_region(MobileDomPatchRegion::StatusBar));
    }
}
