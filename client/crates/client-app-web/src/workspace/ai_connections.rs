//! Settings -> AI接続 (`SettingsSectionId::AiConnections`) & モデル (`SettingsSectionId::AiModels`)
//! schema-driven Rust/WASM renderer and JSON parsers (v0.4).
//!
//! Strictly CSP-compliant: zero inline `style="..."`, zero inline `<script>`, all dynamic text
//! escaped via [`HtmlEscaped`]. Zero provider-specific hardcoded branches.

use client_core::ProductWorkspaceState;
use client_core::product_workspace::AiLocalAllowlistRule;
use client_transport::ai_connections::{
    AiConnectionDto, AiConnectionModelDto, AiProviderDefinitionDto, AiProviderFieldDto,
    AiProvidersResponseDto, CliConnectionDto, ProviderSchemaCheckResult, evaluate_visible_fields,
    normalize_ui_category, validate_provider_schema,
};
use client_view_model::markdown::HtmlEscaped;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Exact mandatory consent warning text required before importing a PC's Codex credentials (Section 3.3).
pub const CODEX_CONSENT_WARNING_TEXT: &str = "このサーバーはPCの電源が切れていても、あなたの利用枠でCodexを実行できます。管理者が認証情報にアクセスできる環境です";

const CATEGORY_TABS: &[(&str, &str)] = &[
    ("api_key", "APIキー"),
    ("local_ai", "ローカルAI"),
    ("custom", "カスタム接続"),
    ("subscription", "サブスクリプション"),
];

fn connection_status_label(status: &str) -> (&'static str, &'static str) {
    match status.trim().to_ascii_lowercase().as_str() {
        "connected" | "active" | "healthy" => ("接続済み", "v8-badge-ok"),
        "offline" | "unreachable" => ("オフライン", "v8-badge-warn"),
        "permission_denied" | "forbidden" => ("権限不足", "v8-badge-danger"),
        "invalid_key" | "unauthorized" | "auth_failed" => ("キー無効", "v8-badge-danger"),
        "quota_exhausted" | "rate_limited" => ("利用枠超過", "v8-badge-warn"),
        "unverified" | "pending" | "" => ("未確認", "v8-badge-muted"),
        _ => ("エラー", "v8-badge-danger"),
    }
}

fn storage_target_label(target: &str) -> &'static str {
    match target {
        "device_only" => "この端末だけで使う",
        _ => "自分のサーバーで使う",
    }
}

fn render_dynamic_field_html(
    field: &AiProviderFieldDto,
    form_values: &BTreeMap<String, String>,
    field_errors: &BTreeMap<String, String>,
    is_edit: bool,
    editing_conn_id: Option<&str>,
    available_models: &[AiConnectionModelDto],
) -> String {
    let input_id = format!("v8-ai-field-{}", field.id);
    let is_required = field.required || field.required_when_visible;
    let aria_req = if is_required && !(is_edit && field.is_secret()) {
        " aria-required=\"true\" required"
    } else if is_required {
        " aria-required=\"true\""
    } else {
        ""
    };
    let max_len_attr = field
        .max_length
        .map(|m| format!(" maxlength=\"{m}\""))
        .unwrap_or_default();

    let current_val = if field.is_secret() {
        // NEVER prefill secrets in edit mode or from default values.
        ""
    } else {
        form_values.get(&field.id).map(String::as_str).unwrap_or("")
    };

    let help_html = field
        .help_text
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|h| {
            format!(
                "<small class=\"v8-field-help\" id=\"{}-help\">{}</small>",
                HtmlEscaped(&input_id),
                HtmlEscaped(h)
            )
        })
        .unwrap_or_default();

    let err_html = field_errors
        .get(&field.id)
        .map(|err| {
            format!(
                "<p class=\"v8-field-error\" role=\"alert\" data-ai-field-error=\"{}\">{}</p>",
                HtmlEscaped(&field.id),
                HtmlEscaped(err)
            )
        })
        .unwrap_or_default();

    let mut control_html = String::new();
    match field.field_type.as_str() {
        "secret" => {
            if is_edit {
                let conn_attr = editing_conn_id.unwrap_or("");
                let _ = write!(
                    control_html,
                    "<div class=\"v8-ai-secret-edit\" data-testid=\"ai-secret-edit-{id}\">\
                       <span class=\"v8-badge v8-badge-ok\" data-testid=\"ai-secret-registered\">登録済み</span>\
                       <input id=\"{input_id}\" type=\"password\" class=\"v8-input\" autocomplete=\"new-password\" placeholder=\"変更する場合のみ新しい値を入力\" data-ai-form-field=\"{id}\"{aria_req}{max_len_attr} />\
                       <div class=\"v8-toolbar\">\
                         <button type=\"button\" class=\"v8-btn\" data-ai-action=\"rotate-secret\" data-ai-conn-id=\"{conn}\" data-ai-field-id=\"{id}\">キーを交換</button>\
                         <button type=\"button\" class=\"v8-btn v8-danger\" data-ai-action=\"delete-secret\" data-ai-conn-id=\"{conn}\" data-ai-field-id=\"{id}\">キーを削除</button>\
                       </div>\
                     </div>",
                    id = HtmlEscaped(&field.id),
                    input_id = HtmlEscaped(&input_id),
                    conn = HtmlEscaped(conn_attr),
                );
            } else {
                let _ = write!(
                    control_html,
                    "<input id=\"{input_id}\" type=\"password\" class=\"v8-input\" autocomplete=\"new-password\" value=\"\" data-ai-form-field=\"{id}\"{aria_req}{max_len_attr} />",
                    input_id = HtmlEscaped(&input_id),
                    id = HtmlEscaped(&field.id),
                );
            }
        }
        "url" => {
            let _ = write!(
                control_html,
                "<input id=\"{input_id}\" name=\"{id}\" type=\"url\" class=\"v8-input\" value=\"{val}\" data-ai-form-field=\"{id}\"{aria_req}{max_len_attr} />",
                input_id = HtmlEscaped(&input_id),
                id = HtmlEscaped(&field.id),
                val = HtmlEscaped(current_val),
            );
        }
        "integer" => {
            let _ = write!(
                control_html,
                "<input id=\"{input_id}\" name=\"{id}\" type=\"number\" step=\"1\" class=\"v8-input\" value=\"{val}\" data-ai-form-field=\"{id}\"{aria_req} />",
                input_id = HtmlEscaped(&input_id),
                id = HtmlEscaped(&field.id),
                val = HtmlEscaped(current_val),
            );
        }
        "select" => {
            let mut opts = String::new();
            let effective = if current_val.is_empty() {
                field.default_value_as_str().unwrap_or_default()
            } else {
                current_val.to_owned()
            };
            for opt in &field.options {
                let sel = if opt.value == effective {
                    " selected"
                } else {
                    ""
                };
                let _ = write!(
                    opts,
                    "<option value=\"{}\"{sel}>{}</option>",
                    HtmlEscaped(&opt.value),
                    HtmlEscaped(&opt.label),
                );
            }
            let _ = write!(
                control_html,
                "<select id=\"{input_id}\" name=\"{id}\" class=\"v8-select\" data-ai-form-field=\"{id}\"{aria_req}>{opts}</select>",
                input_id = HtmlEscaped(&input_id),
                id = HtmlEscaped(&field.id),
            );
        }
        "boolean" => {
            let effective = if current_val.is_empty() {
                field.default_value_as_str().unwrap_or_default()
            } else {
                current_val.to_owned()
            };
            let checked = if matches!(
                effective.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "on" | "yes"
            ) {
                " checked"
            } else {
                ""
            };
            let _ = write!(
                control_html,
                "<input id=\"{input_id}\" name=\"{id}\" type=\"checkbox\" class=\"v8-checkbox\" data-ai-form-field=\"{id}\"{checked} />",
                input_id = HtmlEscaped(&input_id),
                id = HtmlEscaped(&field.id),
            );
        }
        "model_select" => {
            let mut opts = String::from("<option value=\"\">モデルを選択</option>");
            for opt in &field.options {
                let sel = if opt.value == current_val {
                    " selected"
                } else {
                    ""
                };
                let _ = write!(
                    opts,
                    "<option value=\"{}\"{sel}>{}</option>",
                    HtmlEscaped(&opt.value),
                    HtmlEscaped(&opt.label),
                );
            }
            for m in available_models {
                if !field.options.iter().any(|o| o.value == m.model_id) {
                    let sel = if m.model_id == current_val {
                        " selected"
                    } else {
                        ""
                    };
                    let _ = write!(
                        opts,
                        "<option value=\"{}\"{sel}>{}</option>",
                        HtmlEscaped(&m.model_id),
                        HtmlEscaped(&m.display_name),
                    );
                }
            }
            let _ = write!(
                control_html,
                "<select id=\"{input_id}\" name=\"{id}\" class=\"v8-select\" data-ai-form-field=\"{id}\"{aria_req}>{opts}</select>",
                input_id = HtmlEscaped(&input_id),
                id = HtmlEscaped(&field.id),
            );
        }
        _ => {
            // "text"
            let _ = write!(
                control_html,
                "<input id=\"{input_id}\" name=\"{id}\" type=\"text\" class=\"v8-input\" value=\"{val}\" data-ai-form-field=\"{id}\"{aria_req}{max_len_attr} />",
                input_id = HtmlEscaped(&input_id),
                id = HtmlEscaped(&field.id),
                val = HtmlEscaped(current_val),
            );
        }
    }

    format!(
        "<div class=\"v8-form-field\" data-ai-field-wrapper=\"{id}\" data-ai-field-type=\"{ft}\">\
           <label class=\"v8-label\" for=\"{input_id}\">{label}{req_mark}</label>\
           {control_html}\
           {help_html}\
           {err_html}\
         </div>",
        id = HtmlEscaped(&field.id),
        ft = HtmlEscaped(&field.field_type),
        input_id = HtmlEscaped(&input_id),
        label = HtmlEscaped(&field.label),
        req_mark = if is_required { " *" } else { "" },
    )
}

fn render_provider_form_html(
    schema_version: u32,
    defn: &AiProviderDefinitionDto,
    ws: &ProductWorkspaceState,
) -> String {
    let ai = &ws.ai_connections;
    match validate_provider_schema(schema_version, defn) {
        ProviderSchemaCheckResult::RequiresClientUpdate { reason } => {
            return format!(
                "<div class=\"v8-warning-banner\" role=\"alert\" data-testid=\"ai-provider-update-banner\" data-ai-provider-id=\"{}\">\
                   <strong>クライアント更新が必要です ({})</strong>\
                   <p>{}</p>\
                   <p class=\"v8-muted\">他のプロバイダおよび既存接続のステータス確認・削除は引き続き利用できます。</p>\
                 </div>",
                HtmlEscaped(&defn.provider_id),
                HtmlEscaped(&defn.display_name),
                HtmlEscaped(&reason),
            );
        }
        ProviderSchemaCheckResult::InvalidSchema { reason } => {
            return format!(
                "<div class=\"v8-error-banner\" role=\"alert\" data-testid=\"ai-provider-update-banner\" data-ai-provider-id=\"{}\">\
                   <strong>プロバイダ定義エラー ({})</strong>\
                   <p>{}</p>\
                   <p class=\"v8-muted\">他のプロバイダおよび既存接続の確認・削除には影響しません。</p>\
                 </div>",
                HtmlEscaped(&defn.provider_id),
                HtmlEscaped(&defn.display_name),
                HtmlEscaped(&reason),
            );
        }
        ProviderSchemaCheckResult::Valid => {}
    }

    let is_edit = ai.editing_connection_id.is_some();
    let visible_fields = evaluate_visible_fields(defn, &ai.form_values);
    let mut fields_html = String::new();
    for field in visible_fields {
        fields_html.push_str(&render_dynamic_field_html(
            field,
            &ai.form_values,
            &ai.field_errors,
            is_edit,
            ai.editing_connection_id.as_deref(),
            &ai.models,
        ));
    }

    let server_checked = if ai.storage_target != "device_only" {
        " checked"
    } else {
        ""
    };
    let device_checked = if ai.storage_target == "device_only" && ai.device_only_supported {
        " checked"
    } else {
        ""
    };
    let device_disabled = if ai.device_only_supported {
        ""
    } else {
        " disabled aria-disabled=\"true\""
    };
    let device_reason = if ai.device_only_supported {
        String::new()
    } else {
        "<small class=\"v8-muted\" data-testid=\"ai-device-only-disabled-reason\">（Web版ではブラウザ保護領域の制約により利用できません）</small>".to_owned()
    };

    let network_note = defn
        .network_condition
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|n| {
            format!(
                "<p class=\"v8-muted\">ネットワーク条件: {}</p>",
                HtmlEscaped(n)
            )
        })
        .unwrap_or_default();

    let submit_label = if is_edit {
        "接続を更新"
    } else {
        "接続を保存"
    };

    format!(
        "<form id=\"v8-ai-connection-form\" method=\"post\" class=\"v8-form\" data-ai-provider-id=\"{pid}\" data-ai-edit-mode=\"{edit_flag}\" data-testid=\"ai-connection-form\">\
           <h3>{pname}</h3>\
           {network_note}\
           <fieldset class=\"v8-fieldset\" data-testid=\"ai-storage-target-selector\">\
             <legend>保存先</legend>\
             <label class=\"v8-radio-label\">\
               <input type=\"radio\" name=\"storageTarget\" value=\"server\" data-ai-storage-target=\"server\"{server_checked} />\
               自分のサーバーで使う\
             </label>\
             <label class=\"v8-radio-label\">\
               <input type=\"radio\" name=\"storageTarget\" value=\"device_only\" data-ai-storage-target=\"device_only\"{device_checked}{device_disabled} />\
               この端末だけで使う {device_reason}\
             </label>\
           </fieldset>\
           {fields_html}\
           <div class=\"v8-toolbar\">\
             <button type=\"submit\" class=\"v8-btn v8-primary\" data-testid=\"ai-connection-submit\">{submit_label}</button>\
             <button type=\"button\" class=\"v8-btn\" data-ai-action=\"cancel-form\">キャンセル</button>\
           </div>\
         </form>",
        pid = HtmlEscaped(&defn.provider_id),
        edit_flag = if is_edit { "true" } else { "false" },
        pname = HtmlEscaped(&defn.display_name),
    )
}

fn render_subscription_codex_section_html(ws: &ProductWorkspaceState) -> String {
    let ai = &ws.ai_connections;
    let btn_disabled = if ai.windows_codex_bridge_supported {
        ""
    } else {
        " disabled aria-disabled=\"true\""
    };
    let platform_note = if ai.windows_codex_bridge_supported {
        "<p class=\"v8-muted\">Windows デスクトップのローカル Codex 認証ファイルを Rust 経由で直接サーバーへ安全に転送します（WebView へ秘密情報は渡しません）。</p>"
    } else {
        "<p class=\"v8-muted\" data-testid=\"codex-import-unavailable-reason\">この機能は Windows デスクトップアプリからのみ利用できます（Web / Android / iOS ではサーバー側のデバイス認証をご利用ください）。</p>"
    };

    let inspect_html = ai
        .codex_inspect_status
        .as_deref()
        .map(|st| {
            let detail = ai.codex_inspect_detail.as_deref().unwrap_or("");
            format!(
                "<div class=\"v8-status-banner\" role=\"status\" data-testid=\"codex-inspect-status\">Codex 検出状態: {} {}</div>",
                HtmlEscaped(st),
                HtmlEscaped(detail),
            )
        })
        .unwrap_or_default();

    let consent_dialog_html = if ai.codex_consent_pending {
        let target_server = ai
            .codex_target_server
            .as_deref()
            .unwrap_or("現在のサーバー");
        let target_user = ai.codex_target_user.as_deref().unwrap_or("現在のユーザー");
        let replace_label = if ai.codex_will_replace {
            "既存の接続を置き換えます"
        } else {
            "新規登録"
        };
        format!(
            "<div id=\"v8-codex-consent-dialog\" class=\"v8-confirm-dialog\" role=\"alertdialog\" aria-modal=\"true\" data-testid=\"codex-consent-dialog\">\
               <h4>このPCのCodexを接続 — 確認</h4>\
               <p class=\"v8-warning-text\" data-testid=\"codex-consent-warning\">{warning}</p>\
               <dl class=\"v8-kv-list\">\
                 <dt>接続先サーバー</dt><dd>{srv}</dd>\
                 <dt>対象ユーザー</dt><dd>{usr}</dd>\
                 <dt>登録種別</dt><dd>{replace_label}</dd>\
               </dl>\
               <div class=\"v8-toolbar\">\
                 <button type=\"button\" class=\"v8-btn v8-primary\" data-ai-codex-action=\"confirm-import\" data-testid=\"codex-consent-confirm\">同意して接続</button>\
                 <button type=\"button\" class=\"v8-btn\" data-ai-codex-action=\"cancel-import\" data-testid=\"codex-consent-cancel\">キャンセル</button>\
               </div>\
             </div>",
            warning = HtmlEscaped(CODEX_CONSENT_WARNING_TEXT),
            srv = HtmlEscaped(target_server),
            usr = HtmlEscaped(target_user),
        )
    } else {
        String::new()
    };

    let mut cli_rows = String::new();
    if ai.cli_connections.is_empty() {
        cli_rows
            .push_str("<p class=\"v8-muted\">接続済みの CLI サブスクリプションはありません。</p>");
    } else {
        cli_rows.push_str("<ul class=\"v8-list\" data-testid=\"cli-connections-list\">");
        for cli in &ai.cli_connections {
            let (st_label, st_cls) = connection_status_label(&cli.status);
            let quota_str = cli
                .quota_remaining
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("取得できません");
            let quota_time = cli
                .quota_observed_at
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("取得できません");
            let _ = write!(
                cli_rows,
                "<li class=\"v8-card\" data-cli-conn-id=\"{id}\">\
                   <div class=\"v8-card-header\">\
                     <strong>{kind}</strong> — <span>{srv}</span> \
                     <span class=\"v8-badge {st_cls}\">{st_label}</span>\
                   </div>\
                   <dl class=\"v8-kv-list\">\
                     <dt>ユーザー</dt><dd>{owner}</dd>\
                     <dt>利用枠 / リセット</dt><dd data-testid=\"cli-quota\">{quota}（確認時刻: {qtime}）</dd>\
                   </dl>\
                   <div class=\"v8-toolbar\">\
                     <button type=\"button\" class=\"v8-btn\" data-ai-cli-action=\"reconnect\" data-cli-conn-id=\"{id}\">再接続</button>\
                     <button type=\"button\" class=\"v8-btn v8-danger\" data-ai-cli-action=\"disconnect\" data-cli-conn-id=\"{id}\">接続を解除</button>\
                   </div>\
                 </li>",
                id = HtmlEscaped(&cli.id),
                kind = HtmlEscaped(&cli.cli_kind),
                srv = HtmlEscaped(&cli.server_label),
                owner = HtmlEscaped(&cli.owner_user_id),
                quota = HtmlEscaped(quota_str),
                qtime = HtmlEscaped(quota_time),
            );
        }
        cli_rows.push_str("</ul>");
    }

    format!(
        "<section class=\"v8-section\" data-testid=\"ai-subscription-codex-section\">\
           <h3>サブスクリプション / 公式 CLI 接続 (Codex)</h3>\
           {platform_note}\
           <div class=\"v8-toolbar\">\
             <button type=\"button\" class=\"v8-btn v8-primary\" data-ai-codex-action=\"start-import\" data-testid=\"codex-import-btn\"{btn_disabled}>このPCのCodexを接続</button>\
           </div>\
           {inspect_html}\
           {consent_dialog_html}\
           {cli_rows}\
         </section>"
    )
}

fn render_connections_list_html(connections: &[AiConnectionDto]) -> String {
    if connections.is_empty() {
        return "<p class=\"v8-muted\" data-testid=\"ai-connections-empty\">登録済みの AI 接続はありません。</p>".to_owned();
    }
    let mut rows = String::new();
    for conn in connections {
        let (st_label, st_cls) = connection_status_label(&conn.status);
        let verified_at = conn
            .last_verified_at
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("未確認");
        let err_detail = conn
            .last_error_code
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|e| format!(" ({})", HtmlEscaped(e)))
            .unwrap_or_default();
        let _ = write!(
            rows,
            "<tr data-ai-conn-row=\"{id}\" data-ai-conn-status=\"{raw_st}\">\
               <td>{name}</td>\
               <td>{provider}</td>\
               <td>{storage}</td>\
               <td><span class=\"v8-badge {st_cls}\">{st_label}</span>{err_detail}</td>\
               <td>{verified_at}</td>\
               <td>\
                 <button type=\"button\" class=\"v8-btn\" data-ai-action=\"verify\" data-ai-conn-id=\"{id}\">接続を確認</button>\
                 <button type=\"button\" class=\"v8-btn\" data-ai-action=\"edit\" data-ai-conn-id=\"{id}\">編集</button>\
                 <button type=\"button\" class=\"v8-btn\" data-ai-action=\"rotate\" data-ai-conn-id=\"{id}\">キーを交換</button>\
                 <button type=\"button\" class=\"v8-btn v8-danger\" data-ai-action=\"delete\" data-ai-conn-id=\"{id}\">接続を削除</button>\
               </td>\
             </tr>",
            id = HtmlEscaped(&conn.id),
            raw_st = HtmlEscaped(&conn.status),
            name = HtmlEscaped(&conn.display_name),
            provider = HtmlEscaped(&conn.provider_id),
            storage = HtmlEscaped(storage_target_label(&conn.storage_target)),
            verified_at = HtmlEscaped(verified_at),
        );
    }

    format!(
        "<section class=\"v8-section\" data-testid=\"ai-connections-list\">\
           <h3>登録済み接続一覧</h3>\
           <table class=\"v8-table\">\
             <thead>\
               <tr><th>接続名</th><th>プロバイダ</th><th>保存先</th><th>状態</th><th>最終確認</th><th>操作</th></tr>\
             </thead>\
             <tbody>{rows}</tbody>\
           </table>\
         </section>"
    )
}

/// Renders `SettingsSectionId::AiConnections` ("設定 → AI接続").
#[must_use]
pub fn render_ai_connections_section_html(ws: &ProductWorkspaceState) -> String {
    let ai = &ws.ai_connections;

    let mut category_tabs_html = String::new();
    for &(cat_id, cat_label) in CATEGORY_TABS {
        let active = ai.selected_category == cat_id;
        let _ = write!(
            category_tabs_html,
            "<button type=\"button\" role=\"tab\" tabindex=\"{}\" class=\"v8-tab-btn\" data-ai-category=\"{}\" data-testid=\"ai-category-{}\" aria-selected=\"{}\">{}</button>",
            if active { "0" } else { "-1" },
            cat_id,
            cat_id,
            if active { "true" } else { "false" },
            HtmlEscaped(cat_label),
        );
    }

    let status_html = ai
        .status_message
        .as_deref()
        .map(|msg| {
            format!(
                "<div class=\"v8-status-banner\" role=\"status\" data-testid=\"ai-status-message\">{}</div>",
                HtmlEscaped(msg)
            )
        })
        .unwrap_or_default();

    let mut provider_selector_html = String::new();
    let mut active_form_html = String::new();

    if let Some(schema) = &ai.providers_schema {
        let matching: Vec<&AiProviderDefinitionDto> = schema
            .providers
            .iter()
            .filter(|p| normalize_ui_category(&p.category) == ai.selected_category)
            .collect();

        if !matching.is_empty() {
            let mut opts = String::new();
            for p in &matching {
                let sel = if ai.selected_provider_id.as_deref() == Some(p.provider_id.as_str()) {
                    " selected"
                } else {
                    ""
                };
                let _ = write!(
                    opts,
                    "<option value=\"{}\"{sel}>{}</option>",
                    HtmlEscaped(&p.provider_id),
                    HtmlEscaped(&p.display_name),
                );
            }
            let _ = write!(
                provider_selector_html,
                "<div class=\"v8-form-field\">\
                   <label class=\"v8-label\" for=\"v8-ai-provider-select\">プロバイダ</label>\
                   <select id=\"v8-ai-provider-select\" class=\"v8-select\" data-ai-provider-select=\"1\" data-testid=\"ai-provider-select\">{opts}</select>\
                 </div>"
            );

            let selected_defn = ai
                .selected_provider_id
                .as_deref()
                .and_then(|pid| matching.iter().copied().find(|p| p.provider_id == pid))
                .or_else(|| matching.first().copied());

            if let Some(defn) = selected_defn {
                active_form_html = render_provider_form_html(schema.schema_version, defn, ws);
            }
        } else if ai.selected_category != "subscription" {
            provider_selector_html =
                "<p class=\"v8-muted\">このカテゴリに利用可能なプロバイダ定義はありません。</p>"
                    .to_owned();
        }
    } else {
        provider_selector_html = "<p class=\"v8-muted\" data-testid=\"ai-providers-unloaded\">プロバイダ定義を読み込んでいます。「再読込」を押して最新定義を取得してください。</p>".to_owned();
    }

    let subscription_html = if ai.selected_category == "subscription" {
        render_subscription_codex_section_html(ws)
    } else if matches!(ai.selected_category.as_str(), "local" | "local_ai") {
        render_local_allowlist_section_html(&ai.local_allowlist)
    } else {
        String::new()
    };

    let connections_list_html = render_connections_list_html(&ai.connections);

    format!(
        "<div id=\"v8-settings-ai-connections\" class=\"v8-ai-conn-wrap\" data-settings-section=\"ai-connections\" data-active-category=\"{cat}\">\
           <div class=\"v8-settings-card-head\">\
             <div>\
               <h3 class=\"v8-settings-card-title\">AI接続</h3>\
               <p class=\"v8-settings-card-desc\">プロバイダ別のAPIキーやローカル推論サーバーへの接続を管理します。</p>\
             </div>\
             <div class=\"v8-settings-actions\">\
               <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"ai-connections\">AI接続を再読込</button>\
             </div>\
           </div>\
           {status_html}\
           <nav class=\"v8-subtabs v8-ai-subtabs\" role=\"tablist\" aria-label=\"AI接続カテゴリ\" data-testid=\"ai-category-tabs\">{category_tabs_html}</nav>\
           <div class=\"v8-ai-provider-panel\">\
             {provider_selector_html}\
             {active_form_html}\
           </div>\
           {subscription_html}\
           <div class=\"v8-ai-connections-block\">{connections_list_html}</div>\
         </div>",
        cat = HtmlEscaped(&ai.selected_category),
    )
}

fn format_embedding_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", (bytes as f64) / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.0} MB", (bytes as f64) / MIB)
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

/// Renders the Local ONNX Embedding Models management card inside `SettingsSectionId::AiModels`.
#[must_use]
pub fn render_local_embedding_models_card_html(ws: &ProductWorkspaceState) -> String {
    let emb = &ws.local_embedding_models;
    let can_manage = if emb.loaded {
        emb.can_manage
    } else {
        ws.account.is_admin
    };

    let provider_label = if emb.configured_provider.is_empty() {
        "未取得"
    } else {
        emb.configured_provider.as_str()
    };
    let active_label = if emb.explicit_model_dir_configured {
        "手動ディレクトリ指定 (AIAGENT_MEMORY_EMBEDDING_MODEL_DIR)"
    } else {
        emb.active_model_id.as_deref().unwrap_or("未導入")
    };
    let (offline_badge, offline_tone) = if emb.offline_mode {
        ("オフライン強制", "warn")
    } else {
        ("オンライン導入可", "ok")
    };

    let feedback_html = match &emb.feedback {
        Some(msg) if !msg.is_empty() => {
            let tone = if emb.feedback_is_error { "warn" } else { "ok" };
            let role_attr = if emb.feedback_is_error {
                "alert"
            } else {
                "status"
            };
            format!(
                "<p class=\"v8-status-pill\" role=\"{role_attr}\" aria-live=\"polite\" data-tone=\"{tone}\" data-testid=\"embedding-models-feedback\">{}</p>",
                HtmlEscaped(msg),
            )
        }
        _ => String::new(),
    };

    let mut rows_html = String::new();
    if !emb.loaded && emb.models.is_empty() {
        rows_html.push_str(
            "<li class=\"v8-cap-empty v8-muted\" data-testid=\"embedding-models-loading\">ローカル Embedding モデル情報を読み込み中…「状態を再読込」で最新状態を取得できます。</li>",
        );
    } else if emb.models.is_empty() {
        rows_html.push_str(
            "<li class=\"v8-cap-empty v8-muted\" data-testid=\"embedding-models-empty\">利用可能なピン留めモデル定義が見つかりません。</li>",
        );
    } else {
        for m in &emb.models {
            let is_downloading =
                m.download_state == "downloading" || m.download_state == "verifying";
            let (status_label, status_tone) = if m.download_state == "downloading" {
                (format!("ダウンロード中 ({}%)", m.download_percent), "warn")
            } else if m.download_state == "verifying" {
                ("SHA-256 検証中…".to_owned(), "warn")
            } else if m.is_active && m.installed {
                ("利用中".to_owned(), "ok")
            } else if m.installed {
                ("導入済み".to_owned(), "ok")
            } else if m.download_state == "failed" {
                ("失敗".to_owned(), "warn")
            } else {
                ("未導入".to_owned(), "muted")
            };

            let progress_html = if is_downloading {
                let file_note = if m.current_file.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", HtmlEscaped(&m.current_file))
                };
                format!(
                    "<div class=\"v8-muted\" data-testid=\"embedding-model-progress-{mid}\"><progress value=\"{pct}\" max=\"100\"></progress> <span>{dl} / {tot} ({pct}%){file_note}</span></div>",
                    mid = HtmlEscaped(&m.model_id),
                    pct = m.download_percent,
                    dl = HtmlEscaped(&format_embedding_bytes(m.downloaded_bytes)),
                    tot = HtmlEscaped(&format_embedding_bytes(m.total_size_bytes)),
                )
            } else if !m.error.is_empty() {
                format!(
                    "<p class=\"v8-field-error\" role=\"alert\" data-testid=\"embedding-model-error-{}\">{}</p>",
                    HtmlEscaped(&m.model_id),
                    HtmlEscaped(&m.error),
                )
            } else {
                String::new()
            };

            let actions_html = if !can_manage {
                "<span class=\"v8-muted\">管理者のみ操作可</span>".to_owned()
            } else if is_downloading {
                "<button type=\"button\" class=\"v8-btn\" disabled>ダウンロード中…</button>"
                    .to_owned()
            } else if m.installed {
                let disabled_attr = if emb.busy { " disabled" } else { "" };
                let activate_btn = if !m.is_active
                    && !emb.explicit_model_dir_configured
                    && !emb.explicit_model_env_pinned
                {
                    format!(
                        "<button type=\"button\" class=\"v8-btn v8-btn-primary\" data-embedding-model-action=\"activate\" data-embedding-model-id=\"{mid}\" data-testid=\"embedding-model-activate-{mid}\"{disabled_attr}>このモデルを使用</button>",
                        mid = HtmlEscaped(&m.model_id),
                    )
                } else {
                    String::new()
                };
                format!(
                    "{activate_btn}<button type=\"button\" class=\"v8-btn v8-btn-subtle-danger\" data-embedding-model-action=\"delete\" data-embedding-model-id=\"{mid}\" data-testid=\"embedding-model-delete-{mid}\"{disabled_attr}>削除</button>",
                    mid = HtmlEscaped(&m.model_id),
                )
            } else {
                let dl_disabled = if emb.busy || emb.offline_mode {
                    " disabled"
                } else {
                    ""
                };
                format!(
                    "<button type=\"button\" class=\"v8-btn v8-btn-primary\" data-embedding-model-action=\"download\" data-embedding-model-id=\"{mid}\" data-testid=\"embedding-model-download-{mid}\"{dl_disabled}>ダウンロードして導入</button>",
                    mid = HtmlEscaped(&m.model_id),
                )
            };

            let _ = write!(
                rows_html,
                "<li class=\"v8-cap-item\" data-embedding-model-row=\"{mid}\">\
                   <div>\
                     <strong>{dname}</strong> <code>{mid}</code> \
                     <span class=\"v8-status-pill\" data-tone=\"{status_tone}\">{status}</span>\
                     <div class=\"v8-cap-detail\">{desc}</div>\
                     <small class=\"v8-muted\">サイズ: {size} / {dims}次元 / {prec} / {lic} / {rec}</small>\
                     {progress_html}\
                   </div>\
                   <div class=\"v8-toolbar\">{actions_html}</div>\
                 </li>",
                mid = HtmlEscaped(&m.model_id),
                dname = HtmlEscaped(&m.display_name),
                status = HtmlEscaped(&status_label),
                desc = HtmlEscaped(&m.description),
                size = HtmlEscaped(&format_embedding_bytes(m.total_size_bytes)),
                dims = m.dimensions,
                prec = HtmlEscaped(&m.precision.to_ascii_uppercase()),
                lic = HtmlEscaped(&m.license),
                rec = HtmlEscaped(&m.recommended_for),
            );
        }
    }

    let mut guidance_parts: Vec<&str> = Vec::new();
    if emb.loaded && !emb.configured_provider.is_empty() && emb.configured_provider != "local" {
        guidance_parts.push(
            "現在ローカル以外のプロバイダが設定されています。ローカルモデルを利用するには AIAGENT_MEMORY_EMBEDDING_PROVIDER=local を設定してください。",
        );
    }
    if emb.explicit_model_env_pinned {
        guidance_parts.push(
            "環境変数 AIAGENT_MEMORY_EMBEDDING_MODEL でモデルが固定されているため、UIからの切替ボタンは無効化されています。",
        );
    }
    guidance_parts.push(
        "モデル導入・切替後に実行中の model-gateway へ反映するには再起動が必要な場合があります。",
    );
    let guidance_html = format!(
        "<p class=\"v8-muted\" data-testid=\"embedding-models-guidance\">{}</p>",
        HtmlEscaped(&guidance_parts.join(" ")),
    );

    let refresh_disabled = if emb.busy { " disabled" } else { "" };
    format!(
        "<section class=\"v8-settings-card\" aria-label=\"ローカル Embedding モデル\" data-testid=\"settings-local-embedding-models\">\
           <div class=\"v8-settings-card-head\">\
             <div>\
               <h3 class=\"v8-settings-card-title\">ローカル Embedding モデル（オンプレミス記憶検索）</h3>\
               <p class=\"v8-settings-card-desc\">外部APIキー・課金なしで記憶の意味検索を実行できる ONNX モデルを管理画面から導入できます（SHA-256 検証付き・PyTorch 不要）</p>\
             </div>\
             <div class=\"v8-toolbar\">\
               <button type=\"button\" class=\"v8-btn\" data-embedding-model-action=\"refresh\" data-testid=\"embedding-models-refresh-btn\"{refresh_disabled}>状態を再読込</button>\
             </div>\
           </div>\
           {feedback_html}\
           <dl class=\"v8-kv-grid\">\
             <div class=\"v8-kv-cell\"><dt>現在のプロバイダ</dt><dd><code>{}</code></dd></div>\
             <div class=\"v8-kv-cell\"><dt>有効なローカルモデル</dt><dd><code>{}</code></dd></div>\
             <div class=\"v8-kv-cell\"><dt>ダウンロード設定</dt><dd><span class=\"v8-status-pill\" data-tone=\"{offline_tone}\">{offline_badge}</span></dd></div>\
           </dl>\
           <ul class=\"v8-cap-list\">{rows_html}</ul>\
           {guidance_html}\
         </section>",
        HtmlEscaped(provider_label),
        HtmlEscaped(active_label),
    )
}

/// Renders `SettingsSectionId::AiModels` ("設定 → AI接続 → モデル").
#[must_use]
pub fn render_ai_models_section_html(ws: &ProductWorkspaceState) -> String {
    let ai = &ws.ai_connections;
    let last_sync = ai
        .last_sync_at
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("未同期");

    let q_lower = ai.model_filter_query.trim().to_ascii_lowercase();
    let prov_filter = ai.model_filter_provider.trim();
    let cap_filter = ai.model_filter_capability.trim();

    let mut rows_html = String::new();
    let mut shown_count: usize = 0;

    for model in &ai.models {
        if !q_lower.is_empty()
            && !model.model_id.to_ascii_lowercase().contains(&q_lower)
            && !model.display_name.to_ascii_lowercase().contains(&q_lower)
        {
            continue;
        }
        if !prov_filter.is_empty() && model.provider_id != prov_filter {
            continue;
        }
        if !cap_filter.is_empty()
            && !model
                .capabilities
                .iter()
                .any(|c| c.eq_ignore_ascii_case(cap_filter))
        {
            continue;
        }

        shown_count += 1;
        let mut badges = String::new();
        if model.is_new {
            badges.push_str(
                "<span class=\"v8-badge v8-badge-ok\" data-testid=\"model-badge-new\">新着</span>",
            );
        }
        if model.changed {
            badges.push_str("<span class=\"v8-badge v8-badge-info\" data-testid=\"model-badge-changed\">変更あり</span>");
        }
        if model.deprecated {
            badges.push_str("<span class=\"v8-badge v8-badge-danger\" data-testid=\"model-badge-deprecated\">廃止予定</span>");
        }
        if model.availability.eq_ignore_ascii_case("unverified") || model.availability.is_empty() {
            badges.push_str("<span class=\"v8-badge v8-badge-muted\" data-testid=\"model-badge-unverified\">利用可否未確認</span>");
        }

        let deprecation_detail = if model.deprecated {
            let date = model.deprecation_date.as_deref().unwrap_or("未定");
            let repl = model.replacement_model.as_deref().unwrap_or("なし");
            format!(
                "<small class=\"v8-muted\">廃止予定日: {} / 代替: {}</small>",
                HtmlEscaped(date),
                HtmlEscaped(repl),
            )
        } else {
            String::new()
        };

        let pricing_text = model
            .pricing
            .as_ref()
            .map(|p| p.to_string())
            .unwrap_or_else(|| "情報なし".to_owned());
        let observed = model.observed_at.as_deref().unwrap_or("未取得");
        let manual_diff = if model.has_manual_override {
            "<span class=\"v8-badge v8-badge-warn\" data-testid=\"model-manual-override\">手動上書きあり</span>"
        } else {
            "自動値"
        };
        let reset_btn = if model.has_manual_override {
            let conn_id = model.connection_id.as_deref().unwrap_or("");
            format!(
                "<button type=\"button\" class=\"v8-btn\" data-ai-model-action=\"reset-override\" data-ai-conn-id=\"{}\" data-ai-model-id=\"{}\" data-testid=\"model-reset-override\">自動値に戻す</button>",
                HtmlEscaped(conn_id),
                HtmlEscaped(&model.model_id),
            )
        } else {
            String::new()
        };

        let _ = write!(
            rows_html,
            "<tr data-ai-model-row=\"{mid}\">\
               <td><strong>{dname}</strong> <code>{mid}</code> {badges}{deprecation_detail}</td>\
               <td>{prov}</td>\
               <td>{caps}</td>\
               <td><div>{pricing}</div><small class=\"v8-muted\">source: {src} / observedAt: {obs} / {manual_diff}</small></td>\
               <td>{reset_btn}</td>\
             </tr>",
            mid = HtmlEscaped(&model.model_id),
            dname = HtmlEscaped(&model.display_name),
            prov = HtmlEscaped(&model.provider_id),
            caps = HtmlEscaped(&model.capabilities.join(", ")),
            pricing = HtmlEscaped(&pricing_text),
            src = HtmlEscaped(&model.source),
            obs = HtmlEscaped(observed),
        );
    }

    let table_html = if shown_count == 0 {
        "<p class=\"v8-muted\" data-testid=\"ai-models-empty\">条件に一致するモデルはありません。</p>".to_owned()
    } else {
        format!(
            "<table class=\"v8-table\" data-testid=\"ai-models-table\">\
               <thead>\
                 <tr><th>モデル</th><th>プロバイダ</th><th>能力</th><th>料金・取得元</th><th>操作</th></tr>\
               </thead>\
               <tbody>{rows_html}</tbody>\
             </table>"
        )
    };

    let local_embedding_card_html = render_local_embedding_models_card_html(ws);

    format!(
        "<div id=\"v8-settings-ai-models\" class=\"v8-settings-stack\" data-settings-section=\"ai-models\">\
           {local_embedding_card_html}\
           <section class=\"v8-settings-card\" aria-label=\"接続済みAIモデル一覧\">\
             <div class=\"v8-toolbar\">\
               <span data-testid=\"ai-models-last-sync\">最終同期成功: {}</span>\
               <span data-testid=\"ai-models-sync-status\">状態: {}</span>\
               <button type=\"button\" class=\"v8-btn v8-primary\" data-ai-models-action=\"sync\" data-testid=\"ai-models-sync-now\">今すぐ更新</button>\
             </div>\
             <div class=\"v8-toolbar\" data-testid=\"ai-models-filters\">\
               <input type=\"search\" class=\"v8-input\" placeholder=\"モデル名で検索\" value=\"{}\" data-ai-model-filter=\"query\" aria-label=\"モデル名で検索\" />\
               <input type=\"text\" class=\"v8-input\" placeholder=\"プロバイダで絞り込み\" value=\"{}\" data-ai-model-filter=\"provider\" aria-label=\"プロバイダで絞り込み\" />\
               <input type=\"text\" class=\"v8-input\" placeholder=\"必須能力 (例: vision, tools)\" value=\"{}\" data-ai-model-filter=\"capability\" aria-label=\"必須能力で絞り込み\" />\
             </div>\
             {table_html}\
           </section>\
         </div>",
        HtmlEscaped(last_sync),
        HtmlEscaped(&ai.sync_status),
        HtmlEscaped(&ai.model_filter_query),
        HtmlEscaped(&ai.model_filter_provider),
        HtmlEscaped(&ai.model_filter_capability),
    )
}

// ============================================================================
// Wire Response Parsers
// ============================================================================

#[must_use]
pub fn parse_ai_providers_json(raw: &str) -> Option<AiProvidersResponseDto> {
    serde_json::from_str::<AiProvidersResponseDto>(raw).ok()
}

#[must_use]
pub fn parse_ai_connections_json(raw: &str) -> Vec<AiConnectionDto> {
    if let Ok(items) = serde_json::from_str::<Vec<AiConnectionDto>>(raw) {
        return items;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    val.get("items")
        .or_else(|| val.get("connections"))
        .and_then(|v| serde_json::from_value::<Vec<AiConnectionDto>>(v.clone()).ok())
        .unwrap_or_default()
}

#[must_use]
pub fn parse_cli_connections_json(raw: &str) -> Vec<CliConnectionDto> {
    if let Ok(items) = serde_json::from_str::<Vec<CliConnectionDto>>(raw) {
        return items;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    val.get("items")
        .or_else(|| val.get("connections"))
        .and_then(|v| serde_json::from_value::<Vec<CliConnectionDto>>(v.clone()).ok())
        .unwrap_or_default()
}

#[must_use]
pub fn parse_ai_models_json(raw: &str) -> (Vec<AiConnectionModelDto>, Option<String>, String) {
    if let Ok(items) = serde_json::from_str::<Vec<AiConnectionModelDto>>(raw) {
        return (items, None, "ok".to_owned());
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (Vec::new(), None, "error".to_owned());
    };
    let models = val
        .get("models")
        .or_else(|| val.get("items"))
        .and_then(|v| serde_json::from_value::<Vec<AiConnectionModelDto>>(v.clone()).ok())
        .unwrap_or_default();
    let last_sync = val
        .get("lastSyncAt")
        .or_else(|| val.get("last_sync_at"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let sync_status = val
        .get("syncStatus")
        .or_else(|| val.get("sync_status"))
        .and_then(|v| v.as_str())
        .unwrap_or("ok")
        .to_owned();
    (models, last_sync, sync_status)
}

#[must_use]
pub fn parse_ai_local_allowlist_json(raw: &str) -> Vec<AiLocalAllowlistRule> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val
        .get("rules")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array())
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let id = item.get("id")?.as_str()?.to_owned();
            let scheme = item
                .get("scheme")
                .and_then(|v| v.as_str())
                .unwrap_or("http")
                .to_owned();
            let host = item.get("host")?.as_str()?.to_owned();
            let port = item
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(11434);
            let path_prefix = item
                .get("pathPrefix")
                .or_else(|| item.get("path_prefix"))
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .to_owned();
            let allow_unauthenticated_http = item
                .get("allowUnauthenticatedHttp")
                .or_else(|| item.get("allow_unauthenticated_http"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Some(AiLocalAllowlistRule {
                id,
                scheme,
                host,
                port,
                path_prefix,
                allow_unauthenticated_http,
            })
        })
        .collect()
}

fn render_local_allowlist_section_html(rules: &[AiLocalAllowlistRule]) -> String {
    let mut rows = String::new();
    if rules.is_empty() {
        rows.push_str(
            "<li class=\"v8-cap-empty v8-muted\">許可ルールはまだ登録されていません。Ollama や vLLM 等のローカル接続先ホストを追加してください。</li>",
        );
    } else {
        for r in rules {
            let http_badge = if r.allow_unauthenticated_http {
                "HTTP許可"
            } else {
                "標準"
            };
            let _ = write!(
                rows,
                "<li class=\"v8-allowlist-row\" data-allowlist-id=\"{}\">\
                   <div class=\"v8-allowlist-meta\">\
                     <strong>{}://{}:{}{}</strong>\
                     <span class=\"v8-status-pill\" data-tone=\"ok\">{http_badge}</span>\
                   </div>\
                   <button type=\"button\" class=\"v8-btn v8-btn-subtle-danger\" data-ai-allowlist-delete=\"{}\">削除</button>\
                 </li>",
                HtmlEscaped(&r.id),
                HtmlEscaped(&r.scheme),
                HtmlEscaped(&r.host),
                r.port,
                HtmlEscaped(&r.path_prefix),
                HtmlEscaped(&r.id),
            );
        }
    }
    format!(
        "<section id=\"v8-ai-local-allowlist-card\" class=\"v8-subcard\" aria-label=\"ローカルAI接続許可リスト\">\
           <div class=\"v8-settings-card-head\">\
             <div>\
               <h4 class=\"v8-settings-card-title\">ローカル AI 接続許可リスト</h4>\
               <p class=\"v8-settings-card-desc\">SSRF 保護を維持しつつ、許可したローカル／LAN 推論サーバーのみ接続を許可します。</p>\
             </div>\
           </div>\
           <form id=\"v8-ai-allowlist-form\" class=\"v8-allowlist-form\" data-ai-allowlist-form=\"1\">\
             <div class=\"v8-allowlist-grid\">\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">プロトコル</span>\
                 <select id=\"v8-allowlist-scheme\" name=\"scheme\" aria-label=\"スキーム\">\
                   <option value=\"http\" selected>http</option>\
                   <option value=\"https\">https</option>\
                 </select>\
               </label>\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">ホスト</span>\
                 <input id=\"v8-allowlist-host\" name=\"host\" type=\"text\" placeholder=\"127.0.0.1 / host.docker.internal\" required />\
               </label>\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">ポート</span>\
                 <input id=\"v8-allowlist-port\" name=\"port\" type=\"number\" min=\"1\" max=\"65535\" value=\"11434\" aria-label=\"ポート\" required />\
               </label>\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">パス接頭辞</span>\
                 <input id=\"v8-allowlist-path\" name=\"pathPrefix\" type=\"text\" value=\"/\" placeholder=\"/v1\" aria-label=\"パス接頭辞\" />\
               </label>\
             </div>\
             <div class=\"v8-allowlist-actions\">\
               <label class=\"v8-check-label\"><input id=\"v8-allowlist-http\" name=\"allowUnauthenticatedHttp\" type=\"checkbox\" checked /> 非認証 HTTP を許可</label>\
               <button type=\"submit\" class=\"v8-btn v8-primary\">許可ホストを追加</button>\
             </div>\
           </form>\
           <ul class=\"v8-allowlist-list\" role=\"list\">{rows}</ul>\
         </section>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_transport::ai_connections::{
        AiFieldVisibilityRuleDto, AiProviderFieldOptionDto, SUPPORTED_SCHEMA_VERSION,
    };
    use serde_json::json;

    fn sample_workspace_with_schema() -> ProductWorkspaceState {
        let mut ws = ProductWorkspaceState::default();
        ws.ai_connections
            .apply_providers_schema(AiProvidersResponseDto {
                schema_version: SUPPORTED_SCHEMA_VERSION,
                revision: 1,
                providers: vec![AiProviderDefinitionDto {
                    provider_id: "openai".into(),
                    display_name: "OpenAI <script>alert(1)</script>".into(),
                    category: "api_key".into(),
                    route_kind: "litellm".into(),
                    auth_modes: vec!["api_key".into()],
                    fields: vec![
                        AiProviderFieldDto {
                            id: "displayName".into(),
                            field_type: "text".into(),
                            label: "接続名 <img src=x onerror=alert(1)>".into(),
                            required: true,
                            max_length: Some(64),
                            options: vec![],
                            default_value: None,
                            visible_when: None,
                            required_when_visible: false,
                            help_text: Some("<b>plain text</b>".into()),
                        },
                        AiProviderFieldDto {
                            id: "apiKey".into(),
                            field_type: "secret".into(),
                            label: "APIキー".into(),
                            required: true,
                            max_length: Some(256),
                            options: vec![],
                            default_value: None,
                            visible_when: None,
                            required_when_visible: false,
                            help_text: None,
                        },
                        AiProviderFieldDto {
                            id: "endpoint".into(),
                            field_type: "url".into(),
                            label: "エンドポイント".into(),
                            required: false,
                            max_length: None,
                            options: vec![],
                            default_value: None,
                            visible_when: None,
                            required_when_visible: false,
                            help_text: None,
                        },
                        AiProviderFieldDto {
                            id: "timeoutSec".into(),
                            field_type: "integer".into(),
                            label: "タイムアウト".into(),
                            required: false,
                            max_length: None,
                            options: vec![],
                            default_value: Some(json!(30)),
                            visible_when: None,
                            required_when_visible: false,
                            help_text: None,
                        },
                        AiProviderFieldDto {
                            id: "region".into(),
                            field_type: "select".into(),
                            label: "リージョン".into(),
                            required: false,
                            max_length: None,
                            options: vec![AiProviderFieldOptionDto {
                                value: "us".into(),
                                label: "US".into(),
                            }],
                            default_value: Some(json!("us")),
                            visible_when: None,
                            required_when_visible: false,
                            help_text: None,
                        },
                        AiProviderFieldDto {
                            id: "allowAuto".into(),
                            field_type: "boolean".into(),
                            label: "自律実行許可".into(),
                            required: false,
                            max_length: None,
                            options: vec![],
                            default_value: Some(json!(false)),
                            visible_when: None,
                            required_when_visible: false,
                            help_text: None,
                        },
                        AiProviderFieldDto {
                            id: "defaultModel".into(),
                            field_type: "model_select".into(),
                            label: "既定モデル".into(),
                            required: false,
                            max_length: None,
                            options: vec![AiProviderFieldOptionDto {
                                value: "gpt-4o".into(),
                                label: "GPT-4o".into(),
                            }],
                            default_value: None,
                            visible_when: Some(AiFieldVisibilityRuleDto {
                                field: "region".into(),
                                equals: json!("us"),
                            }),
                            required_when_visible: false,
                            help_text: None,
                        },
                    ],
                    actions: vec!["verify".into()],
                    verified: true,
                    enabled_for_execution: true,
                    is_local: false,
                    network_condition: None,
                    windows_only: false,
                }],
            });
        ws
    }

    #[test]
    fn dynamic_form_renders_all_7_field_types_and_escapes_xss_as_plain_text() {
        let ws = sample_workspace_with_schema();
        let html = render_ai_connections_section_html(&ws);
        assert!(html.contains("data-ai-field-type=\"text\""));
        assert!(html.contains("data-ai-field-type=\"secret\""));
        assert!(html.contains("data-ai-field-type=\"url\""));
        assert!(html.contains("data-ai-field-type=\"integer\""));
        assert!(html.contains("data-ai-field-type=\"select\""));
        assert!(html.contains("data-ai-field-type=\"boolean\""));
        assert!(html.contains("data-ai-field-type=\"model_select\""));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("style="));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;b&gt;plain text&lt;/b&gt;"));
        assert!(html.contains("自分のサーバーで使う"));
        assert!(html.contains("この端末だけで使う"));
        assert!(html.contains("data-testid=\"ai-device-only-disabled-reason\""));
    }

    #[test]
    fn edit_mode_displays_registered_badge_and_never_prefills_secret() {
        let mut ws = sample_workspace_with_schema();
        ws.ai_connections.connections.push(AiConnectionDto {
            id: "conn-1".into(),
            display_name: "My OpenAI".into(),
            provider_id: "openai".into(),
            route_kind: "litellm".into(),
            storage_target: "server".into(),
            normalized_endpoint: Some("https://api.openai.com/v1".into()),
            status: "connected".into(),
            last_verified_at: Some("2026-12-17T06:00:00Z".into()),
            last_error_code: None,
            default_model: Some("gpt-4o".into()),
            allow_autonomous: true,
            allow_metered_fallback: false,
            secret_generation: 2,
            has_secret: true,
            schema_revision: 1,
        });
        ws.ai_connections.begin_edit_connection("conn-1");
        ws.ai_connections
            .form_values
            .insert("apiKey".into(), "sk-must-not-render".into());

        let html = render_ai_connections_section_html(&ws);
        assert!(html.contains("登録済み"));
        assert!(html.contains("data-ai-action=\"rotate-secret\""));
        assert!(html.contains("data-ai-action=\"delete-secret\""));
        assert!(!html.contains("sk-must-not-render"));
    }

    #[test]
    fn codex_subscription_section_shows_exact_section_3_3_warning_and_unknown_quota() {
        let mut ws = ProductWorkspaceState::default();
        ws.ai_connections.selected_category = "subscription".into();
        ws.ai_connections.windows_codex_bridge_supported = true;
        ws.ai_connections.codex_consent_pending = true;
        ws.ai_connections.codex_target_server = Some("https://agent.example.com".into());
        ws.ai_connections.codex_target_user = Some("alice@example.com".into());
        ws.ai_connections.cli_connections.push(CliConnectionDto {
            id: "cli-1".into(),
            cli_kind: "codex".into(),
            server_label: "agent.example.com".into(),
            owner_user_id: "alice".into(),
            status: "connected".into(),
            last_verified_at: Some("2026-12-17T06:00:00Z".into()),
            quota_remaining: None,
            quota_observed_at: None,
            last_error_code: None,
            secret_generation: 1,
        });

        let html = render_ai_connections_section_html(&ws);
        assert!(html.contains(CODEX_CONSENT_WARNING_TEXT));
        assert!(html.contains("このPCのCodexを接続"));
        assert!(html.contains("取得できません"));
        assert!(html.contains("data-ai-cli-action=\"reconnect\""));
        assert!(html.contains("data-ai-cli-action=\"disconnect\""));
        assert!(!html.contains("style="));
    }

    #[test]
    fn models_section_renders_all_status_badges_and_reset_override() {
        let mut ws = ProductWorkspaceState::default();
        ws.ai_connections.last_sync_at = Some("2026-12-17T05:30:00Z".into());
        ws.ai_connections.sync_status = "ok".into();
        ws.ai_connections.models.push(AiConnectionModelDto {
            model_id: "openai/gpt-5".into(),
            display_name: "GPT-5".into(),
            provider_id: "openai".into(),
            connection_id: Some("conn-openai-1".into()),
            source: "litellm_catalog".into(),
            observed_at: Some("2026-12-17T05:30:00Z".into()),
            availability: "unverified".into(),
            is_new: true,
            changed: true,
            deprecated: true,
            deprecation_date: Some("2027-06-01".into()),
            replacement_model: Some("openai/gpt-5.1".into()),
            capabilities: vec!["tools".into(), "vision".into()],
            max_context_tokens: Some(128_000),
            max_output_tokens: Some(16_384),
            pricing: Some(json!({"inputPer1M": 2.5, "outputPer1M": 10.0})),
            has_manual_override: true,
        });

        let html = render_ai_models_section_html(&ws);
        assert!(html.contains("今すぐ更新"));
        assert!(html.contains("新着"));
        assert!(html.contains("変更あり"));
        assert!(html.contains("廃止予定"));
        assert!(html.contains("利用可否未確認"));
        assert!(html.contains("自動値に戻す"));
        assert!(!html.contains("style="));
    }

    #[test]
    fn model_selector_includes_connected_models_and_separated_codex_option() {
        let mut ctrl = crate::WebAppController::new();
        ctrl.available_models = vec!["gpt-4o-mini".into()];
        ctrl.state
            .workspace
            .ai_connections
            .models
            .push(AiConnectionModelDto {
                model_id: "anthropic/claude-sonnet-4".into(),
                display_name: "Claude Sonnet 4".into(),
                provider_id: "anthropic".into(),
                connection_id: Some("conn-anth-1".into()),
                source: "litellm".into(),
                observed_at: None,
                availability: "available".into(),
                is_new: false,
                changed: false,
                deprecated: false,
                deprecation_date: None,
                replacement_model: None,
                capabilities: vec!["tools".into()],
                max_context_tokens: None,
                max_output_tokens: None,
                pricing: None,
                has_manual_override: false,
            });
        let html = ctrl.render_model_options_html();
        assert!(html.contains("gpt-4o-mini"));
        assert!(html.contains("anthropic/claude-sonnet-4"));
        assert!(html.contains("Claude Sonnet 4"));
        assert!(html.contains("CLI エージェント"));
        assert!(html.contains(r#"value="cli:codex""#));
        assert!(html.contains("Codexに依頼"));

        ctrl.select_settings_section(client_core::SettingsSectionId::AiConnections);
        let conn_html = ctrl.render_workspace_body_html();
        assert!(conn_html.contains(r#"id="v8-settings-ai-connections""#));
        assert!(conn_html.contains(r#"data-settings-section-tab="ai-connections""#));
        assert!(conn_html.contains(r#"data-settings-section-tab="ai-models""#));

        ctrl.select_settings_section(client_core::SettingsSectionId::AiModels);
        let models_html = ctrl.render_workspace_body_html();
        assert!(models_html.contains(r#"id="v8-settings-ai-models""#));
    }

    #[test]
    fn connection_form_uses_post_method_and_secret_inputs_omit_name_attribute() {
        let mut ws = sample_workspace_with_schema();
        let create_html = render_ai_connections_section_html(&ws);
        assert!(create_html.contains(r#"<form id="v8-ai-connection-form" method="post""#));
        assert!(create_html.contains(r#"id="v8-ai-field-apiKey" type="password""#));
        assert!(!create_html.contains(r#"name="apiKey""#));

        // Edit mode secret input must also omit name="..."
        ws.ai_connections.connections.push(AiConnectionDto {
            id: "conn-sec-1".into(),
            display_name: "OpenAI".into(),
            provider_id: "openai".into(),
            route_kind: "litellm".into(),
            storage_target: "server".into(),
            normalized_endpoint: None,
            status: "connected".into(),
            last_verified_at: None,
            last_error_code: None,
            default_model: None,
            allow_autonomous: false,
            allow_metered_fallback: false,
            secret_generation: 1,
            has_secret: true,
            schema_revision: 1,
        });
        ws.ai_connections.begin_edit_connection("conn-sec-1");
        let edit_html = render_ai_connections_section_html(&ws);
        assert!(edit_html.contains(r#"<form id="v8-ai-connection-form" method="post""#));
        assert!(!edit_html.contains(r#"name="apiKey""#));
    }

    #[test]
    fn begin_edit_connection_switches_category_using_normalized_backend_category() {
        let mut ws = sample_workspace_with_schema();
        if let Some(schema) = &mut ws.ai_connections.providers_schema {
            schema.providers.push(AiProviderDefinitionDto {
                provider_id: "ollama".into(),
                display_name: "Ollama".into(),
                category: "local".into(),
                route_kind: "local".into(),
                auth_modes: vec!["none".into()],
                fields: vec![],
                actions: vec!["verify".into()],
                verified: true,
                enabled_for_execution: true,
                is_local: true,
                network_condition: Some("localhost".into()),
                windows_only: false,
            });
        }
        ws.ai_connections.connections.push(AiConnectionDto {
            id: "conn-local-1".into(),
            display_name: "Local Ollama".into(),
            provider_id: "ollama".into(),
            route_kind: "local".into(),
            storage_target: "server".into(),
            normalized_endpoint: Some("http://127.0.0.1:11434/v1".into()),
            status: "connected".into(),
            last_verified_at: None,
            last_error_code: None,
            default_model: None,
            allow_autonomous: false,
            allow_metered_fallback: false,
            secret_generation: 0,
            has_secret: false,
            schema_revision: 1,
        });
        assert_eq!(ws.ai_connections.selected_category, "api_key");
        ws.ai_connections.begin_edit_connection("conn-local-1");
        assert_eq!(ws.ai_connections.selected_category, "local_ai");
        assert_eq!(
            ws.ai_connections.selected_provider_id.as_deref(),
            Some("ollama")
        );
        let html = render_ai_connections_section_html(&ws);
        assert!(html.contains(r#"data-active-category="local_ai""#));
        assert!(html.contains("Ollama"));
    }

    #[test]
    fn reset_override_button_includes_data_ai_conn_id() {
        let mut ws = ProductWorkspaceState::default();
        ws.ai_connections.models.push(AiConnectionModelDto {
            model_id: "openai/gpt-5".into(),
            display_name: "GPT-5".into(),
            provider_id: "openai".into(),
            connection_id: Some("conn-xyz-99".into()),
            source: "litellm".into(),
            observed_at: None,
            availability: "available".into(),
            is_new: false,
            changed: false,
            deprecated: false,
            deprecation_date: None,
            replacement_model: None,
            capabilities: vec!["tools".into()],
            max_context_tokens: None,
            max_output_tokens: None,
            pricing: None,
            has_manual_override: true,
        });
        let html = render_ai_models_section_html(&ws);
        assert!(html.contains(r#"data-ai-model-action="reset-override""#));
        assert!(html.contains(r#"data-ai-conn-id="conn-xyz-99""#));
        assert!(html.contains(r#"data-ai-model-id="openai/gpt-5""#));
    }

    #[test]
    fn begin_edit_connection_prefills_base_url_and_model_id_aliases() {
        let mut ws = sample_workspace_with_schema();
        ws.ai_connections.connections.push(AiConnectionDto {
            id: "conn-compat-1".into(),
            display_name: "OpenAI Compat".into(),
            provider_id: "openai".into(),
            route_kind: "litellm".into(),
            storage_target: "server".into(),
            normalized_endpoint: Some("https://compat.example.com/v1".into()),
            status: "connected".into(),
            last_verified_at: None,
            last_error_code: None,
            default_model: Some("gpt-5-mini".into()),
            allow_autonomous: false,
            allow_metered_fallback: false,
            secret_generation: 2,
            has_secret: true,
            schema_revision: 1,
        });

        ws.ai_connections.begin_edit_connection("conn-compat-1");
        assert_eq!(
            ws.ai_connections
                .form_values
                .get("endpoint")
                .map(String::as_str),
            Some("https://compat.example.com/v1")
        );
        assert_eq!(
            ws.ai_connections
                .form_values
                .get("baseUrl")
                .map(String::as_str),
            Some("https://compat.example.com/v1")
        );
        assert_eq!(
            ws.ai_connections
                .form_values
                .get("defaultModel")
                .map(String::as_str),
            Some("gpt-5-mini")
        );
        assert_eq!(
            ws.ai_connections
                .form_values
                .get("modelId")
                .map(String::as_str),
            Some("gpt-5-mini")
        );
    }

    #[test]
    fn parse_ai_local_allowlist_json_handles_camel_snake_and_invalid_payloads() {
        let raw = r#"{
            "rules": [
                {
                    "id": "rule-1",
                    "scheme": "http",
                    "host": "127.0.0.1",
                    "port": 11434,
                    "pathPrefix": "/v1",
                    "allowUnauthenticatedHttp": true
                },
                {
                    "id": "rule-2",
                    "scheme": "https",
                    "host": "ollama.local",
                    "port": 8443,
                    "path_prefix": "/api",
                    "allow_unauthenticated_http": false
                },
                {
                    "id": "missing-host"
                }
            ]
        }"#;
        let parsed = parse_ai_local_allowlist_json(raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "rule-1");
        assert_eq!(parsed[0].host, "127.0.0.1");
        assert_eq!(parsed[0].port, 11434);
        assert_eq!(parsed[0].path_prefix, "/v1");
        assert!(parsed[0].allow_unauthenticated_http);
        assert_eq!(parsed[1].id, "rule-2");
        assert_eq!(parsed[1].scheme, "https");
        assert_eq!(parsed[1].port, 8443);
        assert_eq!(parsed[1].path_prefix, "/api");
        assert!(!parsed[1].allow_unauthenticated_http);

        assert!(parse_ai_local_allowlist_json("not json").is_empty());
        assert!(parse_ai_local_allowlist_json("{}").is_empty());
    }

    #[test]
    fn local_embedding_models_card_shows_admin_controls_and_escapes_xss() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.is_admin = true;
        ws.local_embedding_models.loaded = true;
        ws.local_embedding_models.can_manage = true;
        ws.local_embedding_models.configured_provider = "local".to_owned();
        ws.local_embedding_models
            .models
            .push(client_core::LocalEmbeddingModelEntry {
                model_id: "harrier-oss-v1-0.6b-q4".to_owned(),
                display_name: "Harrier <script>alert(1)</script>".to_owned(),
                description: "軽量版".to_owned(),
                precision: "q4".to_owned(),
                dimensions: 1024,
                license: "MIT".to_owned(),
                recommended_for: "16GB RAM".to_owned(),
                installed: false,
                is_active: false,
                is_configured: true,
                total_size_bytes: 408_319_767,
                installed_size_bytes: 0,
                download_state: "not_installed".to_owned(),
                downloaded_bytes: 0,
                download_percent: 0,
                current_file: String::new(),
                error: String::new(),
            });
        let html = render_local_embedding_models_card_html(&ws);
        assert!(html.contains("settings-local-embedding-models"));
        assert!(html.contains("data-embedding-model-action=\"download\""));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("style=\""));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn local_embedding_models_card_hides_mutating_buttons_for_member() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.is_admin = false;
        ws.local_embedding_models.loaded = true;
        ws.local_embedding_models.can_manage = false;
        ws.local_embedding_models
            .models
            .push(client_core::LocalEmbeddingModelEntry {
                model_id: "harrier-oss-v1-0.6b-int8".to_owned(),
                display_name: "Harrier INT8".to_owned(),
                description: "標準".to_owned(),
                precision: "int8".to_owned(),
                dimensions: 1024,
                license: "MIT".to_owned(),
                recommended_for: "標準".to_owned(),
                installed: false,
                is_active: false,
                is_configured: true,
                total_size_bytes: 715_629_047,
                installed_size_bytes: 0,
                download_state: "not_installed".to_owned(),
                downloaded_bytes: 0,
                download_percent: 0,
                current_file: String::new(),
                error: String::new(),
            });
        let html = render_local_embedding_models_card_html(&ws);
        assert!(html.contains("管理者のみ操作可"));
        assert!(!html.contains("data-embedding-model-action=\"download\""));
        assert!(!html.contains("data-embedding-model-action=\"delete\""));
    }

    #[test]
    fn local_embedding_models_card_renders_progress_offline_and_guidance() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.is_admin = true;
        ws.local_embedding_models.loaded = true;
        ws.local_embedding_models.can_manage = false;
        ws.local_embedding_models.offline_mode = true;
        ws.local_embedding_models.configured_provider = "openai".to_owned();
        ws.local_embedding_models.explicit_model_env_pinned = true;
        ws.local_embedding_models
            .models
            .push(client_core::LocalEmbeddingModelEntry {
                model_id: "harrier-oss-v1-0.6b-q4".to_owned(),
                display_name: "Harrier Q4".to_owned(),
                description: "Quantized".to_owned(),
                precision: "q4".to_owned(),
                dimensions: 1024,
                total_size_bytes: 400_000_000,
                license: "MIT".to_owned(),
                recommended_for: "CPU".to_owned(),
                installed: false,
                installed_size_bytes: 0,
                is_active: false,
                is_configured: false,
                download_state: "downloading".to_owned(),
                downloaded_bytes: 200_000_000,
                download_percent: 50,
                current_file: "model_q4.onnx_data".to_owned(),
                error: String::new(),
            });
        let html = render_local_embedding_models_card_html(&ws);
        // Server can_manage=false must take precedence over ws.account.is_admin=true once loaded.
        assert!(html.contains("管理者のみ操作可"));
        assert!(!html.contains("data-embedding-model-action=\"download\""));
        assert!(html.contains("オフライン強制"));
        assert!(html.contains("embedding-model-progress-harrier-oss-v1-0.6b-q4"));
        assert!(html.contains("AIAGENT_MEMORY_EMBEDDING_PROVIDER=local"));
        assert!(html.contains("AIAGENT_MEMORY_EMBEDDING_MODEL"));
    }
}
