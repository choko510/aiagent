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
            "<button type=\"button\" role=\"tab\" tabindex=\"{}\" class=\"v8-tab-btn v8-settings-nav-btn\" data-settings-section-tab=\"{}\" data-testid=\"settings-section-{}\" aria-selected=\"{}\">{}</button>",
            if active { "0" } else { "-1" },
            sec.as_str(),
            sec.as_str(),
            if active { "true" } else { "false" },
            HtmlEscaped(sec.label()),
        );
    }

    let section_body_html = match ws.active_settings_section {
        SettingsSectionId::AiConnections => format!(
            "<div class=\"v8-settings-card\">{}</div>",
            crate::workspace::ai_connections::render_ai_connections_section_html(ws)
        ),
        SettingsSectionId::AiModels => format!(
            "<div class=\"v8-settings-card\">{}</div>",
            crate::workspace::ai_connections::render_ai_models_section_html(ws)
        ),
        SettingsSectionId::Privacy => format!(
            "<div class=\"v8-settings-card\">{}</div>",
            render_privacy_settings_section_html(privacy_vm)
        ),
        SettingsSectionId::General => {
            let schema = ws
                .system_status
                .schema_version
                .map(|v| format!("v{v}"))
                .unwrap_or_else(|| "未取得".to_owned());
            let (db_badge, db_tone) = if ws.system_status.db_connected {
                ("接続中", "ok")
            } else {
                ("未接続 / オフライン", "warn")
            };
            let (gw_badge, gw_tone) = if ws.system_status.gateway_connected {
                ("接続中", "ok")
            } else {
                ("待機中", "muted")
            };
            let (dispatch_badge, dispatch_tone) = if ws.system_status.dispatch_paused {
                ("一時停止中", "warn")
            } else {
                ("稼働中", "ok")
            };
            let pressure = if ws.system_status.memory_pressure.is_empty() {
                "正常"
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
                format!(
                    "<div class=\"v8-settings-hints\"><h4>リカバリーヒント</h4><ul class=\"v8-hint-list\">{hints_html}</ul></div>"
                )
            };

            let mut caps_html = String::new();
            if ws.capabilities.is_empty() {
                caps_html.push_str(
                    "<li class=\"v8-cap-empty v8-muted\">機能情報を未取得です。「システム状態を再読込」を押して最新状態を取得してください。</li>",
                );
            } else {
                for cap in &ws.capabilities {
                    let tone = if cap.status == "ON" { "ok" } else { "muted" };
                    let _ = write!(
                        caps_html,
                        "<li class=\"v8-cap-item\" data-capability=\"{}\"><span class=\"v8-cap-name\">{}</span><span class=\"v8-status-pill\" data-tone=\"{tone}\">{}</span><span class=\"v8-cap-detail\">{}</span></li>",
                        HtmlEscaped(&cap.name),
                        HtmlEscaped(&cap.name),
                        HtmlEscaped(&cap.status),
                        HtmlEscaped(&cap.detail),
                    );
                }
            }

            let safe_mode_label = if ws.safe_start.safe_mode {
                "有効"
            } else {
                "無効"
            };
            let safe_mode_tone = if ws.safe_start.safe_mode {
                "warn"
            } else {
                "ok"
            };

            format!(
                "<div id=\"v8-settings-general\" class=\"v8-settings-stack\" data-settings-section=\"general\">\
                  <section class=\"v8-settings-card\" aria-label=\"外観とテーマ\">\
                    <div class=\"v8-settings-card-head\">\
                      <div>\
                        <h3 class=\"v8-settings-card-title\">外観・テーマ</h3>\
                        <p class=\"v8-settings-card-desc\">現在のテーマ: <strong>{}</strong></p>\
                      </div>\
                    </div>\
                    <div class=\"v8-theme-grid\" role=\"group\" aria-label=\"テーマ切替\" data-testid=\"settings-theme-switcher\">\
                      <button type=\"button\" class=\"v8-theme-card\" data-set-theme=\"light\" data-testid=\"settings-theme-light\">\
                        <span class=\"v8-theme-swatch v8-theme-swatch-light\" aria-hidden=\"true\"></span>\
                        <span class=\"v8-theme-card-name\">ライト</span>\
                        <span class=\"v8-theme-card-sub\">明るいスカイブルー基調</span>\
                      </button>\
                      <button type=\"button\" class=\"v8-theme-card\" data-set-theme=\"dark\" data-testid=\"settings-theme-dark\">\
                        <span class=\"v8-theme-swatch v8-theme-swatch-dark\" aria-hidden=\"true\"></span>\
                        <span class=\"v8-theme-card-name\">ダーク</span>\
                        <span class=\"v8-theme-card-sub\">目に優しいディープスレート</span>\
                      </button>\
                      <button type=\"button\" class=\"v8-theme-card\" data-set-theme=\"warm-light\" data-testid=\"settings-theme-warm-light\">\
                        <span class=\"v8-theme-swatch v8-theme-swatch-warm\" aria-hidden=\"true\"></span>\
                        <span class=\"v8-theme-card-name\">ウォームライト</span>\
                        <span class=\"v8-theme-card-sub\">落ち着いたアイボリー</span>\
                      </button>\
                    </div>\
                  </section>\
                  <section class=\"v8-settings-card\" aria-label=\"システム状態\">\
                    <div class=\"v8-settings-card-head\">\
                      <div>\
                        <h3 class=\"v8-settings-card-title\">システム状態</h3>\
                        <p class=\"v8-settings-card-desc\">接続状況・セッション世代・保護モードの状態</p>\
                      </div>\
                      <div class=\"v8-toolbar\">\
                        <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"settings\">システム状態を再読込</button>\
                        <button type=\"button\" class=\"v8-btn v8-btn-subtle-danger\" data-workspace-emergency-reset=\"1\">Safe-Start リセット (Ctrl+Alt+Shift+R)</button>\
                      </div>\
                    </div>\
                    <dl class=\"v8-kv-grid\">\
                      <div class=\"v8-kv-cell\"><dt>ワークスペース</dt><dd>{}</dd></div>\
                      <div class=\"v8-kv-cell\"><dt>スキーマバージョン (Schema Version)</dt><dd>{}</dd></div>\
                      <div class=\"v8-kv-cell\"><dt>データベース</dt><dd><span class=\"v8-status-pill\" data-tone=\"{db_tone}\">{db_badge}</span></dd></div>\
                      <div class=\"v8-kv-cell\"><dt>ゲートウェイ</dt><dd><span class=\"v8-status-pill\" data-tone=\"{gw_tone}\">{gw_badge}</span></dd></div>\
                      <div class=\"v8-kv-cell\"><dt>ディスパッチ</dt><dd><span class=\"v8-status-pill\" data-tone=\"{dispatch_tone}\">{dispatch_badge}</span></dd></div>\
                      <div class=\"v8-kv-cell\"><dt>メモリ負荷</dt><dd>{}</dd></div>\
                      <div class=\"v8-kv-cell\"><dt>セッション / 失効世代</dt><dd>{session_epoch} / {revocation_epoch}</dd></div>\
                      <div class=\"v8-kv-cell\"><dt>セーフモード / 隔離済み</dt><dd><span class=\"v8-status-pill\" data-tone=\"{safe_mode_tone}\">{safe_mode_label}</span> · {} 件</dd></div>\
                    </dl>\
                    {hints_section}\
                  </section>\
                  <section class=\"v8-settings-card\" aria-label=\"有効な機能\">\
                    <div class=\"v8-settings-card-head\">\
                      <div>\
                        <h3 class=\"v8-settings-card-title\">有効な機能（Capabilities）</h3>\
                        <p class=\"v8-settings-card-desc\">サーバー側で利用可能なランタイム機能一覧</p>\
                      </div>\
                    </div>\
                    <ul class=\"v8-cap-list\">{caps_html}</ul>\
                    <p class=\"v8-settings-footnote\">秘密情報（APIキー・トークン・パスワード）はブラウザへ表示・永続化しません。</p>\
                  </section>\
                </div>",
                HtmlEscaped(theme_label),
                HtmlEscaped(ws_name),
                HtmlEscaped(&schema),
                HtmlEscaped(pressure),
                ws.safe_start.quarantined_ids.len(),
            )
        }
    };

    format!(
        "<section id=\"v8-settings-view\" class=\"v8-settings-layout\" data-active-settings-section=\"{}\" aria-label=\"設定とシステム状態\">\
          <aside class=\"v8-settings-sidebar\">\
            <div class=\"v8-settings-sidebar-label\">設定メニュー</div>\
            <nav class=\"v8-subtabs v8-settings-nav\" role=\"tablist\" aria-label=\"設定セクション\" data-testid=\"settings-section-tabs\">{section_tabs_html}</nav>\
          </aside>\
          <div class=\"v8-settings-main\">{section_body_html}</div>\
        </section>",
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
