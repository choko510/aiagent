//! Settings & System Status view renderer + parsers (`GET /v1/system/status`,
//! `GET /v1/step4/capabilities`), self-service Account (`SettingsSectionId::Account`),
//! Admin User Management (`SettingsSectionId::Users`), Host-Triggered Server Updater,
//! plus Settings -> Privacy & Data Lifecycle (`R16-08`).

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

fn render_server_updater_card_html(ws: &ProductWorkspaceState) -> String {
    if !ws.account.is_admin {
        return String::new();
    }
    let su = &ws.system_update;
    let (badge_label, badge_tone) = match su.state.as_str() {
        "updating" => ("アップデート中", "warn"),
        "checking" => ("確認中", "muted"),
        "succeeded" => ("更新完了", "ok"),
        "failed" => ("エラー", "warn"),
        "unconfigured" => ("ホスト未設定", "muted"),
        _ => match su.update_available {
            Some(true) => ("更新あり", "warn"),
            Some(false) => ("最新", "ok"),
            None if !su.loaded => ("未取得", "muted"),
            None => ("待機中", "ok"),
        },
    };
    let tag_label = if su.target_tag.is_empty() {
        "latest"
    } else {
        su.target_tag.as_str()
    };
    let msg_html = if su.message.is_empty() {
        "「更新を確認」で GHCR の最新イメージを確認できます。".to_owned()
    } else {
        format!("{}", HtmlEscaped(&su.message))
    };
    let check_disabled = if su.busy || !su.host_ready || su.state == "updating" {
        " disabled"
    } else {
        ""
    };
    let apply_disabled = if su.busy || !su.host_ready || su.state == "updating" {
        " disabled"
    } else {
        ""
    };
    let setup_html = if !su.host_ready && !su.setup_command.is_empty() {
        format!(
            "<div class=\"v8-settings-hints\"><h4>初回ホスト登録（コンテナ追加なし・1コマンド）</h4><p class=\"v8-muted\">サーバーの <code>compose.quickstart.yaml</code> があるディレクトリで一度だけ実行してください:</p><pre class=\"v8-code-block\"><code>{}</code></pre></div>",
            HtmlEscaped(&su.setup_command),
        )
    } else {
        String::new()
    };
    let backup_html = if !su.backup_file.is_empty() {
        format!(
            "<div class=\"v8-kv-cell\"><dt>直近の事前バックアップ</dt><dd><code>{}</code></dd></div>",
            HtmlEscaped(&su.backup_file),
        )
    } else {
        String::new()
    };

    format!(
        "<section class=\"v8-settings-card\" aria-label=\"サーバーアップデート\" data-testid=\"settings-server-updater\">\
          <div class=\"v8-settings-card-head\">\
            <div>\
              <h3 class=\"v8-settings-card-title\">サーバーアップデート</h3>\
              <p class=\"v8-settings-card-desc\">ホスト側トリガー経由で安全に更新（事前DBバックアップ・自動マイグレーション付き）</p>\
            </div>\
            <div class=\"v8-toolbar\">\
              <button type=\"button\" class=\"v8-btn\" data-system-update-action=\"check\" data-testid=\"system-update-check-btn\"{check_disabled}>更新を確認</button>\
              <button type=\"button\" class=\"v8-btn v8-btn-primary\" data-system-update-action=\"apply\" data-testid=\"system-update-apply-btn\"{apply_disabled}>今すぐアップデート</button>\
            </div>\
          </div>\
          <dl class=\"v8-kv-grid\">\
            <div class=\"v8-kv-cell\"><dt>状態</dt><dd><span class=\"v8-status-pill\" data-tone=\"{badge_tone}\">{badge_label}</span></dd></div>\
            <div class=\"v8-kv-cell\"><dt>対象タグ</dt><dd><code>{}</code></dd></div>\
            {backup_html}\
          </dl>\
          <p class=\"v8-settings-footnote\">{msg_html}</p>\
          {setup_html}\
        </section>",
        HtmlEscaped(tag_label),
    )
}

fn render_account_section_html(ws: &ProductWorkspaceState) -> String {
    let acc = &ws.account;
    let role_label = if acc.is_admin {
        "管理者 (admin)"
    } else {
        "メンバー (member)"
    };
    let role_tone = if acc.is_admin { "ok" } else { "muted" };
    let username = if acc.username.is_empty() {
        "未設定"
    } else {
        acc.username.as_str()
    };

    let must_change_banner = if acc.must_change_password {
        "<div class=\"v8-settings-hints\" role=\"alert\"><h4>仮パスワードの変更が必要です</h4><p>管理者から発行された仮パスワードでログインしています。下のフォームから新しいパスワードへ変更してください。</p></div>"
    } else {
        ""
    };

    let feedback_html = match &acc.feedback {
        Some(msg) if !msg.is_empty() => {
            let tone = if acc.feedback_is_error { "warn" } else { "ok" };
            let role_attr = if acc.feedback_is_error {
                "alert"
            } else {
                "status"
            };
            format!(
                "<p class=\"v8-status-pill\" role=\"{role_attr}\" aria-live=\"polite\" data-tone=\"{tone}\" data-testid=\"account-feedback\">{}</p>",
                HtmlEscaped(msg),
            )
        }
        _ => String::new(),
    };

    let mut sessions_html = String::new();
    if acc.sessions.is_empty() {
        sessions_html.push_str(
            "<li class=\"v8-cap-empty v8-muted\">アクティブな Web セッション情報はありません。</li>",
        );
    } else {
        for sess in &acc.sessions {
            let badge = if sess.current {
                "<span class=\"v8-status-pill\" data-tone=\"ok\">現在の端末</span>".to_owned()
            } else {
                format!(
                    "<button type=\"button\" class=\"v8-btn v8-btn-subtle-danger\" data-account-session-revoke=\"{}\">ログアウト</button>",
                    HtmlEscaped(&sess.session_id),
                )
            };
            let _ = write!(
                sessions_html,
                "<li class=\"v8-cap-item\"><span class=\"v8-cap-name\"><code>{}</code></span><span class=\"v8-cap-detail\">作成: {} / 期限: {}</span>{badge}</li>",
                HtmlEscaped(&sess.session_id.chars().take(8).collect::<String>()),
                HtmlEscaped(&sess.created_at),
                HtmlEscaped(&sess.expires_at),
            );
        }
    }

    let disabled_attr = if acc.busy { " disabled" } else { "" };
    let password_card_html = if acc.loaded && !acc.has_password {
        "<section class=\"v8-settings-card\" aria-label=\"パスワード変更\"><div class=\"v8-settings-card-head\"><div><h3 class=\"v8-settings-card-title\">パスワード変更</h3><p class=\"v8-settings-card-desc\">このアカウントではパスワード認証が設定されていません（トークン認証）。</p></div></div></section>".to_owned()
    } else {
        format!(
            "<section class=\"v8-settings-card\" aria-label=\"パスワード変更\">              <div class=\"v8-settings-card-head\">                <div>                  <h3 class=\"v8-settings-card-title\">パスワード変更</h3>                  <p class=\"v8-settings-card-desc\">変更すると他の端末のセッションは自動的にログアウトされます</p>                </div>              </div>              <div class=\"v8-form-row\">                <label for=\"v8-account-current-pw\">現在のパスワード</label>                <input id=\"v8-account-current-pw\" class=\"v8-input\" type=\"password\" autocomplete=\"current-password\" />              </div>              <div class=\"v8-form-row\">                <label for=\"v8-account-new-pw\">新しいパスワード（8文字以上）</label>                <input id=\"v8-account-new-pw\" class=\"v8-input\" type=\"password\" autocomplete=\"new-password\" />              </div>              <div class=\"v8-form-row\">                <label for=\"v8-account-confirm-pw\">新しいパスワード（確認）</label>                <input id=\"v8-account-confirm-pw\" class=\"v8-input\" type=\"password\" autocomplete=\"new-password\" />                <button type=\"button\" class=\"v8-btn v8-btn-primary\" data-account-action=\"change-password\" data-testid=\"account-change-pw-btn\"{disabled_attr}>パスワードを変更</button>              </div>            </section>"
        )
    };

    format!(
        "<div id=\"v8-settings-account\" class=\"v8-settings-stack\" data-settings-section=\"account\">\
          {must_change_banner}\
          {feedback_html}\
          <section class=\"v8-settings-card\" aria-label=\"プロフィール\">\
            <div class=\"v8-settings-card-head\">\
              <div>\
                <h3 class=\"v8-settings-card-title\">アカウント・プロフィール</h3>\
                <p class=\"v8-settings-card-desc\">ログイン中のユーザー情報と表示名の設定</p>\
              </div>\
              <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"settings\">再読込</button>\
            </div>\
            <dl class=\"v8-kv-grid\">\
              <div class=\"v8-kv-cell\"><dt>ユーザー名</dt><dd><code>{}</code></dd></div>\
              <div class=\"v8-kv-cell\"><dt>権限ロール</dt><dd><span class=\"v8-status-pill\" data-tone=\"{role_tone}\">{role_label}</span></dd></div>\
            </dl>\
            <div class=\"v8-form-row\">\
              <label for=\"v8-account-display-name\">表示名（80文字以内）</label>\
              <input id=\"v8-account-display-name\" type=\"text\" maxlength=\"80\" value=\"{}\" placeholder=\"表示名を入力\" />\
              <button type=\"button\" class=\"v8-btn v8-btn-primary\" data-account-action=\"save-profile\" data-testid=\"account-save-profile-btn\"{disabled_attr}>表示名を保存</button>\
            </div>\
          </section>\
          {password_card_html}\
          <section class=\"v8-settings-card\" aria-label=\"アクティブセッション\">\
            <div class=\"v8-settings-card-head\">\
              <div>\
                <h3 class=\"v8-settings-card-title\">ログイン中のセッション</h3>\
                <p class=\"v8-settings-card-desc\">不要な端末のセッションを個別に失効できます</p>\
              </div>\
            </div>\
            <ul class=\"v8-cap-list\">{sessions_html}</ul>\
          </section>\
        </div>",
        HtmlEscaped(username),
        HtmlEscaped(&acc.display_name),
    )
}

fn render_admin_users_section_html(ws: &ProductWorkspaceState) -> String {
    if !ws.account.loaded {
        return "<div id=\"v8-settings-users\" class=\"v8-settings-card\" data-settings-section=\"users\"><h3 class=\"v8-settings-card-title\">ユーザー管理</h3><p class=\"v8-muted\">権限を確認しています…</p></div>".to_owned();
    }
    if !ws.account.is_admin {
        return "<div id=\"v8-settings-users\" class=\"v8-settings-card\" data-settings-section=\"users\"><h3 class=\"v8-settings-card-title\">ユーザー管理</h3><p class=\"v8-muted\">このセクションは管理者（admin）のみ利用できます。</p></div>".to_owned();
    }

    let au = &ws.admin_users;
    let feedback_html = match &au.feedback {
        Some(msg) if !msg.is_empty() => {
            let tone = if au.feedback_is_error { "warn" } else { "ok" };
            let role_attr = if au.feedback_is_error {
                "alert"
            } else {
                "status"
            };
            format!(
                "<p class=\"v8-status-pill\" role=\"{role_attr}\" aria-live=\"polite\" data-tone=\"{tone}\" data-testid=\"admin-users-feedback\">{}</p>",
                HtmlEscaped(msg),
            )
        }
        _ => String::new(),
    };

    let temp_pw_banner = match (&au.last_temp_username, &au.last_temp_password) {
        (Some(uname), Some(pw)) if !pw.is_empty() => format!(
            "<div class=\"v8-settings-hints\" role=\"status\" data-testid=\"admin-temp-password-banner\"><div class=\"v8-settings-card-head\"><h4>仮パスワードを発行しました（1回のみ表示）</h4><button type=\"button\" class=\"v8-btn\" data-admin-user-action=\"dismiss-temp-pw\" data-testid=\"admin-dismiss-temp-pw-btn\">閉じる</button></div><p>ユーザー <code>{}</code> の仮パスワード: <code>{}</code>（初回ログイン時に変更が必要です）</p></div>",
            HtmlEscaped(uname),
            HtmlEscaped(pw),
        ),
        _ => String::new(),
    };

    let disabled_attr = if au.busy { " disabled" } else { "" };
    let mut rows_html = String::new();
    if au.users.is_empty() {
        rows_html.push_str(
            "<li class=\"v8-cap-empty v8-muted\">ユーザー一覧を読み込んでいます。「再読込」を押してください。</li>",
        );
    } else {
        for u in &au.users {
            let role_tone = if u.role_code == "admin" {
                "ok"
            } else {
                "muted"
            };
            let status_pill = if u.disabled {
                "<span class=\"v8-status-pill\" data-tone=\"warn\">無効</span>"
            } else {
                "<span class=\"v8-status-pill\" data-tone=\"ok\">有効</span>"
            };
            let next_role = if u.role_code == "admin" {
                "member"
            } else {
                "admin"
            };
            let next_role_label = if u.role_code == "admin" {
                "member へ変更"
            } else {
                "admin へ昇格"
            };
            let toggle_disabled_label = if u.disabled { "有効化" } else { "無効化" };
            let toggle_disabled_val = if u.disabled { "false" } else { "true" };
            let self_tag = if u.is_self { " (自分)" } else { "" };
            let disable_toggle_attr = if au.busy || (u.is_self && !u.disabled) {
                " disabled"
            } else {
                ""
            };
            let display_part = if u.display_name.is_empty() {
                String::new()
            } else {
                format!(" · {}", HtmlEscaped(&u.display_name))
            };
            let _ = write!(
                rows_html,
                "<li class=\"v8-cap-item\" data-admin-user-row=\"{uid}\">\
                  <span class=\"v8-cap-name\"><strong>{uname}</strong>{self_tag}{display_part}</span>\
                  <span class=\"v8-status-pill\" data-tone=\"{role_tone}\">{role}</span>\
                  {status_pill}\
                  <div class=\"v8-toolbar\">\
                    <button type=\"button\" class=\"v8-btn\" aria-label=\"{uname} のロールを {next_role} へ変更\" data-admin-user-role=\"{next_role}\" data-target-user-id=\"{uid}\" data-target-username=\"{uname}\"{disabled_attr}>{next_role_label}</button>\
                    <button type=\"button\" class=\"v8-btn\" aria-label=\"{uname} のパスワードをリセット\" data-admin-user-reset-pw=\"1\" data-target-user-id=\"{uid}\" data-target-username=\"{uname}\"{disabled_attr}>PWリセット</button>\
                    <button type=\"button\" class=\"v8-btn v8-btn-subtle-danger\" aria-label=\"{uname} を{toggle_disabled_label}\" data-admin-user-toggle-disabled=\"{toggle_disabled_val}\" data-target-user-id=\"{uid}\" data-target-username=\"{uname}\"{disable_toggle_attr}>{toggle_disabled_label}</button>\
                  </div>\
                </li>",
                uid = HtmlEscaped(&u.user_id),
                uname = HtmlEscaped(&u.username),
                role = HtmlEscaped(&u.role_code),
            );
        }
    }

    format!(
        "<div id=\"v8-settings-users\" class=\"v8-settings-stack\" data-settings-section=\"users\">\
          {feedback_html}\
          {temp_pw_banner}\
          <section class=\"v8-settings-card\" aria-label=\"新規ユーザー作成\">\
            <div class=\"v8-settings-card-head\">\
              <div>\
                <h3 class=\"v8-settings-card-title\">新規ユーザーを追加</h3>\
                <p class=\"v8-settings-card-desc\">ユーザー専用ワークスペースと一時パスワードを自動発行します</p>\
              </div>\
              <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"settings\">一覧を再読込</button>\
            </div>\
            <div class=\"v8-form-row\">\
              <label for=\"v8-admin-new-username\">ユーザー名（英数字・._- 2〜64文字）</label>\
              <input id=\"v8-admin-new-username\" type=\"text\" maxlength=\"64\" placeholder=\"alice\" />\
            </div>\
            <div class=\"v8-form-row\">\
              <label for=\"v8-admin-new-display\">表示名（任意）</label>\
              <input id=\"v8-admin-new-display\" type=\"text\" maxlength=\"80\" placeholder=\"Alice\" />\
            </div>\
            <div class=\"v8-form-row\">\
              <label for=\"v8-admin-new-role\">ロール</label>\
              <select id=\"v8-admin-new-role\">\
                <option value=\"member\" selected>メンバー (member)</option>\
                <option value=\"admin\">管理者 (admin)</option>\
              </select>\
              <button type=\"button\" class=\"v8-btn v8-btn-primary\" data-admin-user-action=\"create\" data-testid=\"admin-create-user-btn\"{disabled_attr}>ユーザーを作成</button>\
            </div>\
          </section>\
          <section class=\"v8-settings-card\" aria-label=\"登録ユーザー一覧\">\
            <div class=\"v8-settings-card-head\">\
              <div>\
                <h3 class=\"v8-settings-card-title\">ユーザー一覧</h3>\
                <p class=\"v8-settings-card-desc\">最後のアクティブな管理者は降格・無効化できません</p>\
              </div>\
            </div>\
            <ul class=\"v8-admin-user-list\">{rows_html}</ul>\
          </section>\
        </div>"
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
        if sec == SettingsSectionId::Users && !ws.account.is_admin {
            continue;
        }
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
        SettingsSectionId::Account => render_account_section_html(ws),
        SettingsSectionId::Users => render_admin_users_section_html(ws),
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

            let updater_card_html = render_server_updater_card_html(ws);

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
                  {updater_card_html}\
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

#[cfg(test)]
mod tests {
    use super::*;
    use client_core::AdminUserEntry;

    #[test]
    fn member_cannot_see_users_tab_or_server_updater_card() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.is_admin = false;
        ws.active_settings_section = SettingsSectionId::General;

        let html = render_settings_tab_html("default", 1, 0, "ダーク", &ws);
        assert!(html.contains("data-testid=\"settings-section-account\""));
        assert!(!html.contains("data-testid=\"settings-section-users\""));
        assert!(!html.contains("data-testid=\"settings-server-updater\""));
    }

    #[test]
    fn admin_sees_users_tab_and_server_updater_card() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.loaded = true;
        ws.account.is_admin = true;
        ws.system_update.host_ready = true;
        ws.system_update.state = "idle".to_owned();
        ws.system_update.target_tag = "main".to_owned();
        ws.system_update.update_available = Some(true);
        ws.active_settings_section = SettingsSectionId::General;

        let html = render_settings_tab_html("default", 1, 0, "ダーク", &ws);
        assert!(html.contains("data-testid=\"settings-section-users\""));
        assert!(html.contains("data-testid=\"settings-server-updater\""));
        assert!(html.contains("更新あり"));

        ws.active_settings_section = SettingsSectionId::Users;
        ws.admin_users.users.push(AdminUserEntry {
            user_id: "u-1".to_owned(),
            username: "alice".to_owned(),
            role_code: "member".to_owned(),
            ..Default::default()
        });
        let users_html = render_settings_tab_html("default", 1, 0, "ダーク", &ws);
        assert!(users_html.contains("alice"));
        assert!(users_html.contains("admin へ昇格"));
    }

    #[test]
    fn settings_escapes_xss_and_handles_utf8_session_id_safely() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.loaded = true;
        ws.account.is_admin = true;
        ws.account.username = "<script>alert(1)</script>".to_owned();
        ws.account.display_name = "\" onmouseover=\"alert(2)".to_owned();
        ws.account
            .sessions
            .push(client_core::AccountSessionSummary {
                session_id: "あいうえおかきくけこ".to_owned(),
                created_at: "2026-12-19".to_owned(),
                expires_at: "2026-12-20".to_owned(),
                current: false,
            });
        ws.admin_users.last_temp_username = Some("<b>u</b>".to_owned());
        ws.admin_users.last_temp_password = Some("pw<img src=x>".to_owned());
        ws.active_settings_section = SettingsSectionId::Account;
        let acc_html = render_settings_tab_html("ws", 1, 0, "Dark", &ws);
        assert!(!acc_html.contains("<script>"));
        assert!(acc_html.contains("&lt;script&gt;"));
        assert!(acc_html.contains("あいうえおかきく"));

        ws.active_settings_section = SettingsSectionId::Users;
        let users_html = render_settings_tab_html("ws", 1, 0, "Dark", &ws);
        assert!(!users_html.contains("<img src=x>"));
        assert!(users_html.contains("admin-dismiss-temp-pw-btn"));
    }
}
