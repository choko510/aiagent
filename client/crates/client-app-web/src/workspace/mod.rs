//! Modular Rust-only Product Workspace Hub (`Settings`, `Console` 11 sub-tabs,
//! `Marketplace`/Skills/MCP, `Multimodal`, `Artifacts`).
//!
//! Strictly CSP-compliant: zero inline `style="..."`, zero inline `<script>`, all dynamic text
//! escaped via [`client_view_model::escape_html`].

use client_view_model::markdown::HtmlEscaped;
use std::fmt::Write as _;
pub mod ai_connections;
pub mod console;
pub mod marketplace;
pub mod multimodal;
pub mod settings;

use client_core::{ProductWorkspaceState, WorkspaceTab};
use client_view_model::{PrivacyControlViewModel, PrivacyViewModelState};

pub use ai_connections::{
    CODEX_CONSENT_WARNING_TEXT, parse_ai_connections_json, parse_ai_local_allowlist_json,
    parse_ai_models_json, parse_ai_providers_json, parse_cli_connections_json,
    render_ai_connections_section_html, render_ai_models_section_html,
};
pub use console::{
    ALL_CONSOLE_SUBTABS, apply_console_subtab_payload, console_subtab_route,
    parse_console_tasks_json, parse_task_detail_json,
};
pub use marketplace::{
    parse_installed_skills_json, parse_marketplace_catalog_json, parse_marketplace_detail_json,
    parse_mcp_providers_json, parse_skill_ingest_job_json, parse_skill_versions_json,
    parse_staged_files_json,
};
pub use settings::parse_capabilities_json;

#[must_use]
pub const fn workspace_tab_label(tab: WorkspaceTab) -> &'static str {
    match tab {
        WorkspaceTab::Settings => "設定",
        WorkspaceTab::Console => "コンソール",
        WorkspaceTab::Marketplace => "マーケットプレイス",
        WorkspaceTab::Installed => "導入済み",
        WorkspaceTab::Multimodal => "マルチモーダル",
    }
}

/// Renders the complete `#v8-workspace-body` HTML for Settings, 11-subtab Console,
/// Marketplace/Installed Extensions, and Multimodal Ingestion & Grounded Q&A.
#[must_use]
pub fn render_workspace_hub_html(
    workspace_label: &str,
    session_epoch: u64,
    revocation_epoch: u64,
    theme_label: &str,
    ws: &ProductWorkspaceState,
) -> String {
    let mut default_privacy = PrivacyViewModelState::new();
    default_privacy.set_privacy_admin(ws.privacy_admin);
    let privacy_vm = default_privacy.project();
    render_workspace_hub_html_with_privacy(
        workspace_label,
        session_epoch,
        revocation_epoch,
        theme_label,
        ws,
        &privacy_vm,
    )
}

#[must_use]
pub fn render_workspace_hub_html_with_privacy(
    workspace_label: &str,
    session_epoch: u64,
    revocation_epoch: u64,
    theme_label: &str,
    ws: &ProductWorkspaceState,
    privacy_vm: &PrivacyControlViewModel,
) -> String {
    render_workspace_hub_html_with_privacy_and_locale(
        workspace_label,
        session_epoch,
        revocation_epoch,
        theme_label,
        ws,
        privacy_vm,
        client_view_model::WorkspaceLocale::Ja,
    )
}

#[must_use]
pub fn render_workspace_hub_html_with_privacy_and_locale(
    workspace_label: &str,
    session_epoch: u64,
    revocation_epoch: u64,
    theme_label: &str,
    ws: &ProductWorkspaceState,
    privacy_vm: &PrivacyControlViewModel,
    locale: client_view_model::WorkspaceLocale,
) -> String {
    let ws_name = if workspace_label.is_empty() {
        "(default)"
    } else {
        workspace_label
    };
    let safe_mode_banner = if ws.safe_start.safe_mode {
        format!(
            "<div class=\"v8-warning-banner\" role=\"status\">Safe-Start 有効 ({}) — 拡張テーマを分離し内蔵ダークテーマで起動中</div>",
            HtmlEscaped(
                ws.safe_start
                    .last_recovery_reason
                    .as_deref()
                    .unwrap_or("safe_mode")
            )
        )
    } else {
        String::new()
    };

    let feedback_banner = ws
        .feedback_banner
        .as_deref()
        .map(|msg| {
            format!(
                "<div class=\"v8-status-banner\" role=\"status\" data-testid=\"workspace-feedback\">{}</div>",
                HtmlEscaped(msg)
            )
        })
        .unwrap_or_default();

    let error_banner = ws
        .error_banner
        .as_deref()
        .map(|msg| {
            format!(
                "<div class=\"v8-error-banner\" role=\"alert\" data-testid=\"workspace-error\">{}</div>",
                HtmlEscaped(msg)
            )
        })
        .unwrap_or_default();

    let confirm_dialog = if let Some(ref c) = ws.pending_confirmation {
        let summary_html = if c.summary_rows.is_empty() {
            String::new()
        } else {
            let mut items = String::new();
            for (k, v) in &c.summary_rows {
                let _ = write!(
                    items,
                    "<dt>{}</dt><dd>{}</dd>",
                    HtmlEscaped(k),
                    HtmlEscaped(v),
                );
            }
            format!("<dl class=\"v8-confirm-summary\">{items}</dl>")
        };
        let sha_html = if c.payload_sha256.is_empty() {
            String::new()
        } else {
            format!(
                "<p class=\"v8-muted\" data-testid=\"confirm-payload-sha256\">Intent SHA-256: <code>{}</code></p>",
                HtmlEscaped(&c.payload_sha256),
            )
        };
        format!(
            "<div id=\"v8-workspace-confirm-dialog\" class=\"v8-confirm-dialog\" role=\"alertdialog\" aria-modal=\"true\" data-testid=\"confirm-dialog\" aria-label=\"{title}\">\
               <h4>{title}</h4>\
               <p>{detail}</p>\
               {summary_html}\
               {sha_html}\
               <div class=\"v8-toolbar\">\
                 <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-execute=\"1\" data-testid=\"confirm-dialog-confirm\">実行を確認</button>\
                 <button type=\"button\" class=\"v8-btn\" data-ws-confirm-cancel=\"1\" data-testid=\"confirm-dialog-cancel\">キャンセル</button>\
               </div>\
             </div>",
            title = HtmlEscaped(&c.title),
            detail = HtmlEscaped(&c.detail),
        )
    } else {
        String::new()
    };

    let mut tabs_html = String::new();
    for tab in [
        WorkspaceTab::Settings,
        WorkspaceTab::Console,
        WorkspaceTab::Marketplace,
        WorkspaceTab::Multimodal,
    ] {
        let active = ws.active_tab == tab
            || (tab == WorkspaceTab::Marketplace && ws.active_tab == WorkspaceTab::Installed);
        let _ = write!(
            tabs_html,
            "<button type=\"button\" role=\"tab\" tabindex=\"{}\" class=\"v8-tab-btn\" data-workspace-tab=\"{}\" aria-selected=\"{}\">{}</button>",
            if active { "0" } else { "-1" },
            tab.as_str(),
            if active { "true" } else { "false" },
            HtmlEscaped(workspace_tab_label(tab)),
        );
    }

    let body_html = match ws.active_tab {
        WorkspaceTab::Settings => settings::render_settings_tab_html_with_privacy(
            ws_name,
            session_epoch,
            revocation_epoch,
            theme_label,
            ws,
            privacy_vm,
        ),
        WorkspaceTab::Console => console::render_console_tab_html_with_locale(ws, locale),
        WorkspaceTab::Marketplace | WorkspaceTab::Installed => {
            marketplace::render_marketplace_tab_html(ws)
        }
        WorkspaceTab::Multimodal => multimodal::render_multimodal_tab_html(ws),
    };

    format!(
        "<div class=\"v8-workspace-hub\" data-active-tab=\"{}\">\
           <header class=\"v8-workspace-header\">\
             <div class=\"v8-workspace-heading\">\
               <h2 class=\"v8-workspace-title\">ワークスペース</h2>\
               <span class=\"v8-workspace-pill\">{}</span>\
             </div>\
             <nav class=\"v8-workspace-tabs\" role=\"tablist\" aria-label=\"ワークスペースタブ\">{tabs_html}</nav>\
           </header>\
           {safe_mode_banner}\
           {feedback_banner}\
           {error_banner}\
           {confirm_dialog}\
           <div class=\"v8-workspace-content\">{body_html}</div>\
         </div>",
        ws.active_tab.as_str(),
        HtmlEscaped(ws_name),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WebAppController;
    use client_core::product_workspace::{
        ConsoleSubTab, PendingWorkspaceConfirmation, WorkspaceOperationIntent,
    };

    #[test]
    fn workspace_hub_renders_all_tabs_and_11_interactive_console_subtabs_without_raw_json_only() {
        for sub in ALL_CONSOLE_SUBTABS {
            let ws = ProductWorkspaceState {
                active_tab: WorkspaceTab::Console,
                active_console_sub_tab: sub,
                ..Default::default()
            };
            let html = render_workspace_hub_html("ws-prod", 2, 1, "Dark", &ws);
            assert!(
                !html.contains("v8-json-preview"),
                "subtab {} must not regress to raw JSON preview",
                sub.as_str()
            );
            assert!(!html.contains("style="), "strict CSP forbids inline style");
            assert!(!html.contains("<script"), "strict CSP forbids script tags");
        }
    }

    #[test]
    fn marketplace_and_multimodal_render_real_interactive_forms_and_confirm_dialog() {
        let mut ws = ProductWorkspaceState {
            active_tab: WorkspaceTab::Marketplace,
            pending_confirmation: Some(PendingWorkspaceConfirmation {
                action_kind: "skill_revoke".into(),
                target_id: "sk1".into(),
                title: "Revoke".into(),
                detail: "Confirm revoke".into(),
                payload_json: r#"{"installationId":"sk1","recordVersion":3}"#.into(),
                intent_id: "intent-revoke-1".into(),
                captured_session_epoch: 1,
                captured_request_generation: 2,
                summary_rows: vec![
                    ("Installation".into(), "sk1".into()),
                    ("Record Version".into(), "3".into()),
                    ("Reason".into(), "compromised <key>".into()),
                ],
                intent: Some(WorkspaceOperationIntent::SkillRevoke {
                    installation_id: "sk1".into(),
                    record_version: 3,
                    reason: Some("compromised <key>".into()),
                }),
                payload_sha256: "e3b0c44298fc1c149afbf4c8996fb924".into(),
            }),
            ..Default::default()
        };
        let mkt_html = render_workspace_hub_html("ws-prod", 1, 1, "Dark", &ws);
        assert!(mkt_html.contains("v8-mkt-search-form"));
        assert!(mkt_html.contains("v8-skill-stage-github-form"));
        assert!(mkt_html.contains("v8-skill-stage-clawhub-form"));
        assert!(mkt_html.contains("v8-skill-stage-zip-form"));
        assert!(mkt_html.contains("v8-mcp-discover-form"));
        assert!(mkt_html.contains("v8-mcp-register-form"));
        assert!(mkt_html.contains("v8-workspace-confirm-dialog"));
        assert!(mkt_html.contains("class=\"v8-confirm-summary\""));
        assert!(mkt_html.contains("<dt>Installation</dt><dd>sk1</dd>"));
        assert!(mkt_html.contains("<dt>Record Version</dt><dd>3</dd>"));
        assert!(mkt_html.contains("<dt>Reason</dt><dd>compromised &lt;key&gt;</dd>"));
        assert!(mkt_html.contains("data-testid=\"confirm-payload-sha256\""));
        assert!(mkt_html.contains("e3b0c44298fc1c149afbf4c8996fb924"));
        assert!(mkt_html.contains("data-ws-confirm-execute=\"1\""));
        assert!(mkt_html.contains("data-ws-confirm-cancel=\"1\""));
        assert!(!mkt_html.contains("style="));
        assert!(!mkt_html.contains("<script"));

        ws.active_tab = WorkspaceTab::Multimodal;
        let mm_html = render_workspace_hub_html("ws-prod", 1, 1, "Dark", &ws);
        assert!(mm_html.contains("v8-multimodal-upload-form"));
        assert!(!mm_html.contains("style="));
        assert!(!mm_html.contains("<script"));
    }

    #[test]
    fn legacy_url_query_routes_classic_console_and_safe_mode() {
        let mut ctrl = WebAppController::new();
        let _ = ctrl.apply_legacy_url_query("?ui=classic&tab=console&sub=device&safe_mode=1");
        assert!(ctrl.state.workspace.safe_start.safe_mode);
        assert_eq!(ctrl.state.workspace.active_tab, WorkspaceTab::Console);
        assert_eq!(
            ctrl.state.workspace.active_console_sub_tab,
            ConsoleSubTab::Device
        );
        let html = ctrl.render_workspace_body_html();
        assert!(html.contains("data-console-device-estop"));
        assert!(html.contains("v8-device-pair-form"));
        assert!(html.contains("Safe-Start"));
    }

    #[test]
    fn parsers_handle_real_backend_shapes() {
        let tasks =
            parse_console_tasks_json(r#"{"tasks":[{"id":"t1","goal":"Build","state":"RUNNING"}]}"#);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].id, "t1");
        assert_eq!(tasks[0].state, "RUNNING");

        let caps = parse_capabilities_json(
            r#"{"capabilities":{"browser":{"enabled":true,"detail":"ready"}}}"#,
        );
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].status, "ON");

        let cat = parse_marketplace_catalog_json(
            r#"{"items":[{"id":"ext1","name":"Ext 1","kind":"skill","version":"1.2.0"}]}"#,
        );
        assert_eq!(cat.len(), 1);
        assert_eq!(cat[0].name, "Ext 1");
    }

    #[test]
    fn web_settings_mounts_privacy_section_and_honors_deep_links() {
        let mut ctrl = WebAppController::new();
        ctrl.state.workspace.active_tab = WorkspaceTab::Settings;

        // Default Settings view renders section switcher with General + Privacy buttons
        let general_html = ctrl.render_workspace_body_html();
        assert!(general_html.contains("data-testid=\"settings-section-tabs\""));
        assert!(general_html.contains("data-settings-section-tab=\"general\""));
        assert!(general_html.contains("data-settings-section-tab=\"privacy\""));
        assert!(general_html.contains("data-active-settings-section=\"general\""));
        assert!(!general_html.contains("id=\"v8-settings-privacy\""));

        // Direct controller navigation opens Settings -> Privacy
        ctrl.open_privacy_settings();
        let privacy_html = ctrl.render_workspace_body_html();
        assert!(privacy_html.contains("data-active-settings-section=\"privacy\""));
        assert!(privacy_html.contains("id=\"v8-settings-privacy\""));
        assert!(privacy_html.contains("data-privacy-panel=\"dsar\""));
        assert!(privacy_html.contains("data-privacy-panel=\"erasure\""));
        assert!(!privacy_html.contains("style="));
        assert!(!privacy_html.contains("<script"));

        // Deep links (?tab=settings&section=privacy, ?tab=privacy, ?section=dsar)
        for query in [
            "?tab=settings&section=privacy",
            "?tab=privacy",
            "?section=dsar",
        ] {
            let mut deep = WebAppController::new();
            let _ = deep.apply_legacy_url_query(query);
            assert_eq!(deep.state.workspace.active_tab, WorkspaceTab::Settings);
            assert_eq!(
                deep.state.workspace.active_settings_section,
                client_core::SettingsSectionId::Privacy
            );
            let html = deep.render_workspace_body_html();
            assert!(
                html.contains("id=\"v8-settings-privacy\""),
                "query {query} must render #v8-settings-privacy"
            );
        }

        // Role-aware admin controls respect workspace.privacy_admin
        let mut admin_ctrl = WebAppController::new();
        admin_ctrl.state.workspace.set_privacy_admin(true);
        admin_ctrl.open_privacy_settings();
        let admin_html = admin_ctrl.render_workspace_body_html();
        assert!(!privacy_html.contains("data-privacy-action=\"retention-gc-run\""));
        assert!(admin_html.contains("data-privacy-action=\"retention-gc-run\""));
    }
}
