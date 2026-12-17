//! Settings & System Status view renderer + parsers (`GET /v1/system/status`,
//! `GET /v1/step4/capabilities`), plus Settings -> Privacy & Data Lifecycle (`R16-08`).

use client_core::{CapabilityBadge, ProductWorkspaceState, SettingsSectionId};
use client_view_model::markdown::HtmlEscaped;
use client_view_model::{
    PrivacyControlViewModel, PrivacyViewModelState, render_privacy_settings_section_html,
};
use std::fmt::Write as _;

#[must_use]
pub fn render_settings_tab_html(
    ws_name: &str,
    session_epoch: u64,
    revocation_epoch: u64,
    theme_label: &str,
    ws: &ProductWorkspaceState,
) -> String {
    let mut default_privacy = PrivacyViewModelState::new();
    default_privacy.set_privacy_admin(ws.privacy_admin);
    let privacy_vm = default_privacy.project();
    render_settings_tab_html_with_privacy(
        ws_name,
        session_epoch,
        revocation_epoch,
        theme_label,
        ws,
        &privacy_vm,
    )
}

#[must_use]
pub fn render_settings_tab_html_with_privacy(
    ws_name: &str,
    session_epoch: u64,
    revocation_epoch: u64,
    theme_label: &str,
    ws: &ProductWorkspaceState,
    privacy_vm: &PrivacyControlViewModel,
) -> String {
    let mut section_tabs_html = String::new();
    for &sec in SettingsSectionId::all() {
        let active = ws.active_settings_section == sec;
        let _ = write!(
            section_tabs_html,
            "<button type=\"button\" role=\"tab\" tabindex=\"{}\" class=\"v8-tab-btn\" data-settings-section-tab=\"{}\" data-testid=\"settings-section-{}\" aria-selected=\"{}\">{}</button>",
            if active { "0" } else { "-1" },
            sec.as_str(),
            sec.as_str(),
            if active { "true" } else { "false" },
            HtmlEscaped(sec.label()),
        );
    }

    let section_body_html = match ws.active_settings_section {
        SettingsSectionId::AiConnections => {
            crate::workspace::ai_connections::render_ai_connections_section_html(ws)
        }
        SettingsSectionId::AiModels => {
            crate::workspace::ai_connections::render_ai_models_section_html(ws)
        }
        SettingsSectionId::Privacy => render_privacy_settings_section_html(privacy_vm),
        SettingsSectionId::General => {
            let schema = ws
                .system_status
                .schema_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            let db_badge = if ws.system_status.db_connected {
                "Connected"
            } else {
                "Unknown / Offline"
            };
            let gw_badge = if ws.system_status.gateway_connected {
                "Connected"
            } else {
                "Standby"
            };
            let dispatch_badge = if ws.system_status.dispatch_paused {
                "PAUSED"
            } else {
                "ACTIVE"
            };
            let pressure = if ws.system_status.memory_pressure.is_empty() {
                "normal"
            } else {
                ws.system_status.memory_pressure.as_str()
            };

            let mut hints_html = String::new();
            for hint in &ws.system_status.recovery_hints {
                let _ = write!(hints_html, "<li>{}</li>", HtmlEscaped(hint));
            }
            let hints_section = if hints_html.is_empty() {
                String::new()
            } else {
                format!("<h3>Recovery Hints</h3><ul class=\"v8-hint-list\">{hints_html}</ul>")
            };

            let mut caps_html = String::new();
            if ws.capabilities.is_empty() {
                caps_html.push_str(
                    "<li class=\"v8-muted\">能力情報を未取得です。「システム状態を再読込」を押してください。</li>",
                );
            } else {
                for cap in &ws.capabilities {
                    let _ = write!(
                        caps_html,
                        "<li data-capability=\"{}\"><strong>{}</strong>: <span>{}</span> ({})</li>",
                        HtmlEscaped(&cap.name),
                        HtmlEscaped(&cap.name),
                        HtmlEscaped(&cap.status),
                        HtmlEscaped(&cap.detail),
                    );
                }
            }

            format!(
                "<div id=\"v8-settings-general\" data-settings-section=\"general\">                   <div class=\"v8-toolbar\">                     <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"settings\">システム状態を再読込</button>                     <button type=\"button\" class=\"v8-btn\" data-workspace-emergency-reset=\"1\">Safe-Start リセット (Ctrl+Alt+Shift+R)</button>                   </div>                   <div class=\"v8-toolbar\" role=\"group\" aria-label=\"Theme Switcher\" data-testid=\"settings-theme-switcher\">                     <button type=\"button\" class=\"v8-btn\" data-set-theme=\"dark\" data-testid=\"settings-theme-dark\">Dark</button>                     <button type=\"button\" class=\"v8-btn\" data-set-theme=\"light\" data-testid=\"settings-theme-light\">Light</button>                     <button type=\"button\" class=\"v8-btn\" data-set-theme=\"warm-light\" data-testid=\"settings-theme-warm-light\">Warm Light</button>                   </div>                   <dl class=\"v8-kv-list\">                     <dt>Workspace</dt><dd>{}</dd>                     <dt>Schema Version</dt><dd>{}</dd>                     <dt>Database / Gateway</dt><dd>{db_badge} / {gw_badge}</dd>                     <dt>Dispatch / Memory Pressure</dt><dd>{dispatch_badge} / {}</dd>                     <dt>Session / Revocation Epoch</dt><dd>{session_epoch} / {revocation_epoch}</dd>                     <dt>Active Theme</dt><dd>{}</dd>                     <dt>Safe Mode</dt><dd>{}</dd>                     <dt>Quarantined Releases</dt><dd>{}</dd>                   </dl>                   {hints_section}                   <h3>Capabilities</h3>                   <ul class=\"v8-cap-list\">{caps_html}</ul>                   <p class=\"v8-muted\">秘密情報（APIキー・トークン・パスワード）はブラウザへ表示・永続化しません。</p>                 </div>",
                HtmlEscaped(ws_name),
                HtmlEscaped(&schema),
                HtmlEscaped(pressure),
                HtmlEscaped(theme_label),
                if ws.safe_start.safe_mode { "ON" } else { "OFF" },
                ws.safe_start.quarantined_ids.len(),
            )
        }
    };

    format!(
        "<section id=\"v8-settings-view\" data-active-settings-section=\"{}\" aria-label=\"Settings and System Status\">           <nav class=\"v8-subtabs\" role=\"tablist\" aria-label=\"Settings Sections\" data-testid=\"settings-section-tabs\">{section_tabs_html}</nav>           {section_body_html}         </section>",
        ws.active_settings_section.as_str(),
    )
}

#[must_use]
pub fn parse_capabilities_json(raw: &str) -> Vec<CapabilityBadge> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(obj) = val
        .get("capabilities")
        .and_then(|v| v.as_object())
        .or_else(|| val.as_object())
    else {
        return Vec::new();
    };
    obj.iter()
        .take(64)
        .map(|(k, v)| {
            let enabled = v
                .as_bool()
                .or_else(|| v.get("enabled").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            let status = if enabled { "ON" } else { "OFF" }.to_owned();
            let detail = v
                .get("detail")
                .or_else(|| v.get("mode"))
                .and_then(|s| s.as_str())
                .unwrap_or(if enabled { "available" } else { "disabled" })
                .to_owned();
            CapabilityBadge {
                name: k.clone(),
                status,
                detail,
            }
        })
        .collect()
}
