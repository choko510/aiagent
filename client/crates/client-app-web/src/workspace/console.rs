//! Unified Agent Console renderer & parsers across all 11 sub-tabs:
//! Tasks & Approvals, Memory & Policy, Browser Takeover, Automation & Notify,
//! Device Control, Web Extraction, Artifacts, Connectors, Intelligence,
//! Events & Webhooks, and Development / ntlint.

use client_core::product_workspace::{
    BrowserSessionItem, CampaignItem, ConnectorItem, ConsoleSubTab, ConsoleTaskSummary,
    DevCycleItem, DevProjectItem, DeviceSessionItem, EmergencyStopStatus, EventDeliveryItem,
    EventSubscriptionItem, ExtractionRecordItem, GeneratedArtifactItem, IntelligenceReportItem,
    MemoryConsentItem, MemoryItem, NotificationBindingItem, NotificationOutboxItem,
    ProductWorkspaceState, RadarItem, ReconciliationUiStatus, TaskApprovalSummary,
    TaskDetailSnapshot, XMonitorItem, XProviderStatusItem,
};
use client_transport::routes;
use client_view_model::escape_html;

pub const ALL_CONSOLE_SUBTABS: [ConsoleSubTab; 11] = [
    ConsoleSubTab::Tasks,
    ConsoleSubTab::Memory,
    ConsoleSubTab::Browser,
    ConsoleSubTab::Automation,
    ConsoleSubTab::Device,
    ConsoleSubTab::Extraction,
    ConsoleSubTab::Artifacts,
    ConsoleSubTab::Connectors,
    ConsoleSubTab::Intelligence,
    ConsoleSubTab::Events,
    ConsoleSubTab::Development,
];

/// Returns the canonical Backend GET route for a given [`ConsoleSubTab`].
#[must_use]
pub const fn console_subtab_route(sub: ConsoleSubTab) -> &'static str {
    match sub {
        ConsoleSubTab::Tasks => routes::ROUTE_TASKS,
        ConsoleSubTab::Memory => routes::ROUTE_MEMORY_CONSENTS,
        ConsoleSubTab::Browser => routes::ROUTE_BROWSER_SESSIONS,
        ConsoleSubTab::Automation => routes::ROUTE_CAMPAIGNS,
        ConsoleSubTab::Device => routes::ROUTE_DEVICES,
        ConsoleSubTab::Extraction => routes::ROUTE_WEB_EXTRACTION_ARTIFACTS,
        ConsoleSubTab::Artifacts => routes::ROUTE_ARTIFACTS_GENERATED,
        ConsoleSubTab::Connectors => routes::ROUTE_CONNECTORS,
        ConsoleSubTab::Intelligence => routes::ROUTE_INTELLIGENCE_STATUS,
        ConsoleSubTab::Events => routes::ROUTE_EVENTS_SUBSCRIPTIONS,
        ConsoleSubTab::Development => routes::ROUTE_DEVELOPMENT_PROJECTS,
    }
}

#[must_use]
pub fn render_console_tab_html(ws: &ProductWorkspaceState) -> String {
    render_console_tab_html_with_locale(ws, client_view_model::WorkspaceLocale::Ja)
}

#[must_use]
pub fn render_console_tab_html_with_locale(
    ws: &ProductWorkspaceState,
    locale: client_view_model::WorkspaceLocale,
) -> String {
    let ja = locale.is_ja();
    let subtab_label_fn = |sub: ConsoleSubTab| -> &'static str {
        if ja {
            match sub {
                ConsoleSubTab::Tasks => "タスク・承認",
                ConsoleSubTab::Memory => "メモリ・ポリシー",
                ConsoleSubTab::Browser => "ブラウザ操作",
                ConsoleSubTab::Automation => "自動化・通知",
                ConsoleSubTab::Device => "デバイス制御",
                ConsoleSubTab::Extraction => "Web抽出",
                ConsoleSubTab::Artifacts => "成果物",
                ConsoleSubTab::Connectors => "外部コネクタ",
                ConsoleSubTab::Intelligence => "インテリジェンス",
                ConsoleSubTab::Events => "イベント・Webhook",
                ConsoleSubTab::Development => "開発 / ntlint",
            }
        } else {
            sub.label()
        }
    };
    let groups: &[(&str, &[ConsoleSubTab])] = if ja {
        &[
            (
                "実行・タスク",
                &[
                    ConsoleSubTab::Tasks,
                    ConsoleSubTab::Automation,
                    ConsoleSubTab::Artifacts,
                ],
            ),
            (
                "操作・外部連携",
                &[
                    ConsoleSubTab::Browser,
                    ConsoleSubTab::Device,
                    ConsoleSubTab::Extraction,
                    ConsoleSubTab::Connectors,
                ],
            ),
            (
                "知識・開発",
                &[
                    ConsoleSubTab::Memory,
                    ConsoleSubTab::Intelligence,
                    ConsoleSubTab::Events,
                    ConsoleSubTab::Development,
                ],
            ),
        ]
    } else {
        &[
            (
                "Execution",
                &[
                    ConsoleSubTab::Tasks,
                    ConsoleSubTab::Automation,
                    ConsoleSubTab::Artifacts,
                ],
            ),
            (
                "Control & Links",
                &[
                    ConsoleSubTab::Browser,
                    ConsoleSubTab::Device,
                    ConsoleSubTab::Extraction,
                    ConsoleSubTab::Connectors,
                ],
            ),
            (
                "Knowledge & Dev",
                &[
                    ConsoleSubTab::Memory,
                    ConsoleSubTab::Intelligence,
                    ConsoleSubTab::Events,
                    ConsoleSubTab::Development,
                ],
            ),
        ]
    };
    let mut subtabs_html = String::new();
    for (group_title, items) in groups {
        subtabs_html.push_str(&format!(
            "<div class=\"v8-console-nav-group\" role=\"presentation\"><div class=\"v8-settings-sidebar-label\">{}</div>",
            escape_html(group_title)
        ));
        for &sub in *items {
            let active = ws.active_console_sub_tab == sub;
            subtabs_html.push_str(&format!(
                "<button type=\"button\" role=\"tab\" tabindex=\"{}\" class=\"v8-settings-nav-btn v8-subtab-btn\" data-console-subtab=\"{}\" data-testid=\"tab-{}\" aria-selected=\"{}\">{}</button>",
                if active { "0" } else { "-1" },
                sub.as_str(),
                sub.as_str(),
                if active { "true" } else { "false" },
                escape_html(subtab_label_fn(sub)),
            ));
        }
        subtabs_html.push_str("</div>");
    }
    let active_sub_title = subtab_label_fn(ws.active_console_sub_tab);

    let sub_body = match ws.active_console_sub_tab {
        ConsoleSubTab::Tasks => render_tasks_subtab(ws),
        ConsoleSubTab::Memory => render_memory_subtab(ws),
        ConsoleSubTab::Browser => render_browser_subtab(ws),
        ConsoleSubTab::Automation => render_automation_subtab(ws),
        ConsoleSubTab::Device => render_device_subtab(ws),
        ConsoleSubTab::Extraction => render_extraction_subtab(ws),
        ConsoleSubTab::Artifacts => render_artifacts_subtab(ws),
        ConsoleSubTab::Connectors => render_connectors_subtab(ws),
        ConsoleSubTab::Intelligence => render_intelligence_subtab(ws),
        ConsoleSubTab::Events => render_events_subtab(ws),
        ConsoleSubTab::Development => render_development_subtab(ws),
    };

    let (reconcile_attr, reconcile_label) = match ws.safe_start.reconciliation_status {
        ReconciliationUiStatus::Idle => ("idle", if ja { "待機" } else { "Idle" }),
        ReconciliationUiStatus::Reconciling => {
            ("reconciling", if ja { "照合中" } else { "Reconciling" })
        }
        ReconciliationUiStatus::ConfirmedCommitted => (
            "confirmed_committed",
            if ja { "確定済み" } else { "Confirmed" },
        ),
        ReconciliationUiStatus::InProgress => {
            ("in_progress", if ja { "処理中" } else { "In Progress" })
        }
        ReconciliationUiStatus::UnknownLocked => (
            "unknown_locked",
            if ja {
                "未確認ロック"
            } else {
                "Unknown (Locked)"
            },
        ),
        ReconciliationUiStatus::Unreconcilable => (
            "unreconcilable",
            if ja { "照合不能" } else { "Unreconcilable" },
        ),
    };
    let reconcile_detail = ws
        .safe_start
        .reconciliation_detail
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|d| format!(" — {}", escape_html(d)))
        .unwrap_or_default();

    let reload_label = if ja {
        "現在のサブタブを再読込"
    } else {
        "Reload Active Subtab"
    };
    let reconcile_btn_label = if ja {
        "未解決操作を照合"
    } else {
        "Reconcile Unresolved"
    };
    let console_desc = if ja {
        "左のメニューから管理したい機能を選んで操作できます。"
    } else {
        "Select a category from the left menu to manage operations."
    };
    format!(
        "<section id=\"v8-console-view\" class=\"v8-settings-layout\" aria-label=\"Agent Console\" data-subtab=\"{}\">\
           <aside class=\"v8-settings-sidebar v8-console-sidebar\">\
             <nav class=\"v8-console-subtabs-vertical\" role=\"tablist\" aria-label=\"Console Subtabs\">{subtabs_html}</nav>\
           </aside>\
           <div class=\"v8-settings-main\">\
             <div class=\"v8-settings-card v8-console-subbody-card\">\
               <div class=\"v8-settings-card-head\">\
                 <div>\
                   <h3 class=\"v8-settings-card-title\">{active_title}</h3>\
                   <p class=\"v8-settings-card-desc\">{console_desc}</p>\
                 </div>\
                 <div class=\"v8-settings-actions\">\
                   <span id=\"v8-reconciliation-status\" class=\"v8-status-pill\" data-tone=\"ok\" data-reconcile-status=\"{reconcile_attr}\">{reconcile_label}{reconcile_detail}</span>\
                   <button id=\"v8-reconcile-unresolved-btn\" type=\"button\" class=\"v8-btn\" data-console-reconcile-unresolved=\"1\">{reconcile_btn_label}</button>\
                   <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"console\">{reload_label}</button>\
                 </div>\
               </div>\
               {sub_body}\
             </div>\
           </div>\
         </section>",
        ws.active_console_sub_tab.as_str(),
        active_title = escape_html(active_sub_title),
    )
}

fn render_tasks_subtab(ws: &ProductWorkspaceState) -> String {
    let mut rows = String::new();
    if ws.console_tasks.is_empty() {
        rows.push_str("<li class=\"v8-empty-box\">タスクはまだありません。上のフォームから新しいタスクを作成できます。</li>");
    } else {
        for task in &ws.console_tasks {
            rows.push_str(&format!(
                "<li class=\"v8-task-row\" data-task-id=\"{id}\">\
                   <strong>{goal}</strong> <span>[{state}]</span> <small>(rev {rev}, {prof})</small>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"task_inspect\" data-target-id=\"{id}\">詳細</button>\
                   <button type=\"button\" class=\"v8-btn\" data-console-task-action=\"pause\" data-task-id=\"{id}\">Pause</button>\
                   <button type=\"button\" class=\"v8-btn\" data-console-task-action=\"resume\" data-task-id=\"{id}\">Resume</button>\
                   <button type=\"button\" class=\"v8-btn\" data-console-task-action=\"cancel\" data-task-id=\"{id}\">Cancel</button>\
                 </li>",
                id = escape_html(&task.id),
                goal = escape_html(&task.goal),
                state = escape_html(&task.state),
                rev = task.goal_revision,
                prof = escape_html(&task.profile),
            ));
        }
    }

    let detail_html = if let Some(ref det) = ws.selected_task_detail {
        let mut ap_rows = String::new();
        for ap in &det.pending_approvals {
            ap_rows.push_str(&format!(
                "<li data-approval-id=\"{aid}\"><strong>{atype}</strong> [{st}]\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"task_approval_decide\" data-target-id=\"{aid}\" data-extra=\"approve\" data-sha=\"{sha}\" data-rec-ver=\"{rv}\" data-goal-rev=\"{gr}\">承認</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"task_approval_decide\" data-target-id=\"{aid}\" data-extra=\"deny\" data-sha=\"{sha}\" data-rec-ver=\"{rv}\" data-goal-rev=\"{gr}\">却下</button>\
                 </li>",
                aid = escape_html(&ap.approval_id),
                atype = escape_html(&ap.action_type),
                st = escape_html(&ap.status),
                sha = escape_html(&ap.request_sha256),
                rv = ap.record_version,
                gr = ap.goal_revision,
            ));
        }
        let partial_banner = if det.state.eq_ignore_ascii_case("PARTIAL") {
            "<div class=\"v8-warning-banner\" data-testid=\"task-partial-banner\">PARTIAL — 一部のみ完了しました</div>"
        } else {
            ""
        };
        let result_md_html = det
            .output_summary
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|md| {
                format!(
                    "<div id=\"v8-task-result-markdown\" data-testid=\"task-result-markdown\" class=\"v8-md\">{}</div>",
                    crate::render_markdown_to_safe_html(md),
                )
            })
            .unwrap_or_default();
        let mut sse_items = String::new();
        for ev in &ws.task_sse_events {
            sse_items.push_str(&format!("<li>{}</li>", escape_html(ev)));
        }
        let trunc_note = if ws.task_sse_truncated_count > 0 {
            format!(
                "<p class=\"v8-muted\" data-testid=\"task-sse-truncated\">古いイベント {} 件は DOM 保護のため省略しています。</p>",
                ws.task_sse_truncated_count
            )
        } else {
            String::new()
        };
        format!(
            "<div class=\"v8-detail-card\" id=\"v8-task-detail-card\" data-testid=\"task-detail-panel\" data-task-id=\"{tid}\">\
               <h4>Task Detail: {tid} [{st}] (rev {rev})</h4>\
               {partial_banner}\
               <p>{goal}</p>\
               {result_md_html}\
               <form id=\"v8-console-steer-task-form\" class=\"v8-inline-form\" data-task-id=\"{tid}\">\
                 <input id=\"v8-console-steer-input\" type=\"text\" placeholder=\"実行中タスクへ指示・Steerを入力...\" required />\
                 <button type=\"submit\" class=\"v8-btn\">Steer 送信</button>\
               </form>\
               <ul>{ap_rows}</ul>\
               <div id=\"v8-task-sse-log\" data-testid=\"task-sse-log\">{trunc_note}<ul class=\"v8-list\">{sse_items}</ul></div>\
             </div>",
            tid = escape_html(&det.id),
            st = escape_html(&det.state),
            rev = det.goal_revision,
            goal = escape_html(&det.goal),
        )
    } else {
        String::new()
    };

    format!(
        "<div class=\"v8-panel v8-tasks-panel\">\
           <div class=\"v8-subblock\">\
             <h4 class=\"v8-subblock-title\">新しいタスクを作成</h4>\
             <form id=\"v8-console-create-task-form\" class=\"v8-task-create-grid\">\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">AI に任せたい内容</span>\
                 <input id=\"v8-console-task-goal\" type=\"text\" value=\"{goal_draft}\" placeholder=\"例: 最新の議事録を整理して要約を作成\" required />\
               </label>\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">プロファイル（任意）</span>\
                 <input id=\"v8-console-task-profile\" type=\"text\" value=\"{prof_draft}\" placeholder=\"default\" />\
               </label>\
               <label class=\"v8-field-stack\">\
                 <span class=\"v8-field-caption\">期限（任意）</span>\
                 <input id=\"v8-console-task-deadline\" type=\"text\" value=\"{dl_draft}\" placeholder=\"2026-12-31T18:00:00Z\" />\
               </label>\
               <button type=\"submit\" class=\"v8-btn v8-primary\">タスクを作成</button>\
             </form>\
           </div>\
           {retry_banner}\
           <div class=\"v8-subblock\">\
             <div class=\"v8-subblock-head\">\
               <h4 class=\"v8-subblock-title\">タスク一覧</h4>\
               <form id=\"v8-console-task-filter-form\" class=\"v8-inline-form v8-compact-filter\">\
                 <input id=\"v8-console-task-search\" type=\"text\" value=\"{q}\" placeholder=\"キーワードで検索...\" />\
                 <select id=\"v8-console-task-status\" aria-label=\"Task Status Filter\">\
                   <option value=\"\">すべての状態</option>\
                   <option value=\"RUNNING\">実行中</option>\
                   <option value=\"PAUSED\">一時停止</option>\
                   <option value=\"WAITING_APPROVAL\">承認待ち</option>\
                   <option value=\"SUCCEEDED\">完了</option>\
                   <option value=\"FAILED\">失敗</option>\
                   <option value=\"CANCELLED\">キャンセル</option>\
                 </select>\
                 <button type=\"submit\" class=\"v8-btn\">絞り込み</button>\
               </form>\
             </div>\
             <ul class=\"v8-task-list\">{rows}</ul>\
           </div>\
           {detail_html}\
         </div>",
        q = escape_html(&ws.console_tasks_query),
        goal_draft = escape_html(&ws.console_task_goal_draft),
        prof_draft = escape_html(&ws.console_task_profile_draft),
        dl_draft = escape_html(&ws.console_task_deadline_draft),
        retry_banner = if let Some(ref key) = ws.last_failed_task_idempotency_key {
            format!(
                "<div id=\"v8-task-submit-recovery\" data-testid=\"task-submit-recovery\" class=\"v8-warning-banner\">                   送信に失敗しました。入力を保持したまま同じ Idempotency-Key ({}) で再試行できます。                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"task_retry_same_key\" data-target-id=\"retry\" data-testid=\"retry-same-idempotency-btn\">同じキーで再試行</button>                 </div>",
                escape_html(key),
            )
        } else {
            String::new()
        },
    )
}

fn render_memory_subtab(ws: &ProductWorkspaceState) -> String {
    let mut mem_rows = String::new();
    if ws.memory_items.is_empty() {
        mem_rows.push_str("<li class=\"v8-muted\">メモリ項目がありません。タスクIDを指定して作成・取得できます。</li>");
    } else {
        for m in &ws.memory_items {
            mem_rows.push_str(&format!(
                "<li data-memory-id=\"{id}\">\
                   <strong>{ns}/{key}</strong> [{cls} / v{ver} / {st}] — {val}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"memory_revisions\" data-target-id=\"{id}\">履歴</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"memory_delete\" data-target-id=\"{id}\" data-confirm-title=\"メモリ削除確認\" data-confirm-detail=\"メモリ {key} を削除 (tombstone) しますか？\">削除</button>\
                 </li>",
                id = escape_html(&m.id),
                ns = escape_html(&m.namespace),
                key = escape_html(&m.key),
                cls = escape_html(&m.classification),
                ver = m.version,
                st = escape_html(&m.status),
                val = escape_html(&m.value_preview),
            ));
        }
    }

    let mut consent_rows = String::new();
    if ws.memory_consents.is_empty() {
        consent_rows.push_str("<li class=\"v8-muted\">同意レコードはありません。</li>");
    } else {
        for c in &ws.memory_consents {
            consent_rows.push_str(&format!(
                "<li data-consent-id=\"{id}\">\
                   <strong>{scope}</strong> — {state}\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"memory_consent_revoke\" data-target-id=\"{scope}\" data-confirm-title=\"同意撤回\" data-confirm-detail=\"{scope} へのメモリ共有同意を撤回しますか？\">撤回</button>\
                 </li>",
                id = escape_html(&c.id),
                scope = escape_html(&c.scope),
                state = if c.granted { "GRANTED" } else { "REVOKED" },
            ));
        }
    }

    let default_policy_tid = ws
        .selected_task_id
        .as_deref()
        .or_else(|| ws.console_tasks.first().map(|t| t.id.as_str()))
        .unwrap_or("");
    let policy_note = format!(
        "<h3>Context Policy</h3>         <form id=\"v8-context-policy-form\" class=\"v8-inline-form\">           <input id=\"v8-context-policy-task-id\" type=\"text\" value=\"{tid}\" placeholder=\"Task ID\" required />           <input id=\"v8-context-policy-recipient\" type=\"text\" value=\"openai\" placeholder=\"Recipient\" required />           <select id=\"v8-context-policy-mode\" aria-label=\"Semantic Verifierモード\">             <option value=\"HEURISTIC\">HEURISTIC</option>             <option value=\"LLM_GATED\">LLM_GATED</option>             <option value=\"OFF\">OFF</option>             <option value=\"ALWAYS\">ALWAYS</option>           </select>           <button type=\"submit\" class=\"v8-btn\">Context Policy 保存</button>         </form>{summary}",
        tid = escape_html(default_policy_tid),
        summary = ws
            .context_policy_summary
            .as_deref()
            .map(|s| format!(
                "<p class=\"v8-muted\" id=\"v8-context-policy-summary\" data-testid=\"context-policy-summary\">Context Policy: {}</p>",
                escape_html(s)
            ))
            .unwrap_or_default(),
    );

    format!(
        "<div class=\"v8-panel\" id=\"v8-memory-panel\">\
           <div class=\"v8-toolbar\">\
             <button type=\"button\" class=\"v8-btn\" data-ws-action=\"memory_reindex\" data-target-id=\"semantic\">Semantic Reindex 実行</button>\
           </div>\
           <h3>Consent Management</h3>\
           <form id=\"v8-memory-consent-form\" class=\"v8-inline-form\">\
             <input id=\"v8-memory-consent-recipient\" type=\"text\" placeholder=\"対象 recipient / scope\" required />\
             <button type=\"submit\" class=\"v8-btn\">同意を付与</button>\
           </form>\
           <ul class=\"v8-list\">{consent_rows}</ul>\
           <h3>Encrypted Task Memory</h3>\
           <form id=\"v8-memory-create-form\" class=\"v8-inline-form\">\
             <input id=\"v8-memory-task-id\" type=\"text\" placeholder=\"Task ID\" required />\
             <input id=\"v8-memory-key\" type=\"text\" placeholder=\"Key\" required />\
             <input id=\"v8-memory-value\" type=\"text\" placeholder=\"Content / Value\" required />\
             <button type=\"submit\" class=\"v8-btn\">メモリ作成</button>\
           </form>\
           <ul class=\"v8-list\">{mem_rows}</ul>\
           {policy_note}\
         </div>"
    )
}

fn render_browser_subtab(ws: &ProductWorkspaceState) -> String {
    let mut rows = String::new();
    if ws.browser_sessions.is_empty() {
        rows.push_str("<li class=\"v8-muted\">アクティブなブラウザセッションはありません。</li>");
    } else {
        for s in &ws.browser_sessions {
            rows.push_str(&format!(
                "<li data-browser-session-id=\"{sid}\" data-testid=\"browser-session-{sid}\">\
                   <strong>{sid}</strong> [{st}] — {url}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_observe\" data-target-id=\"{sid}\">観測</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_status\" data-target-id=\"{sid}\">状態</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_ticket\" data-target-id=\"{sid}\">Ticket発行</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_redeem\" data-target-id=\"{sid}\">Ticket適用</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_start\" data-target-id=\"{sid}\">Takeover開始</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_authenticate\" data-target-id=\"{sid}\">ログイン認証</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_input\" data-target-id=\"{sid}\">操作入力</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_handback\" data-target-id=\"{sid}\">返却</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"browser_takeover_complete\" data-target-id=\"{sid}\">完了</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"browser_takeover_abort\" data-target-id=\"{sid}\">中断</button>\
                 </li>",
                sid = escape_html(&s.session_id),
                st = escape_html(&s.status),
                url = escape_html(&s.current_url),
            ));
        }
    }
    let obs_html = if let Some(ref obs) = ws.selected_browser_observation {
        format!(
            "<div id=\"v8-browser-observation-box\" data-testid=\"browser-observation-box\" class=\"v8-detail-card\">               <h4>Browser Observation ({sid})</h4>               <p>mode={mode} / state={st} / url={url}</p>               <pre>{text}</pre>             </div>",
            sid = escape_html(&obs.session_id),
            mode = escape_html(&obs.mode),
            st = escape_html(&obs.state),
            url = escape_html(&obs.current_url),
            text = escape_html(&obs.observation_text),
        )
    } else {
        String::new()
    };
    format!(
        "<div class=\"v8-panel\" id=\"v8-browser-panel\">\
           <h3>Browser Takeover Sessions</h3>\
           <p class=\"v8-muted\">Live Observe は既定で Fail-Closed (Hard-Off) です。Takeover 操作は明示的な認証・操作セッションでのみ開始します。</p>\
           <ul class=\"v8-list\">{rows}</ul>\
           {obs_html}\
         </div>"
    )
}

fn render_automation_subtab(ws: &ProductWorkspaceState) -> String {
    let mut watch_rows = String::new();
    for w in &ws.watches {
        watch_rows.push_str(&format!(
            "<li data-console-watch-id=\"{id}\"><strong>{name}</strong> [{st}]</li>",
            id = escape_html(&w.id),
            name = escape_html(&w.name),
            st = escape_html(&w.status),
        ));
    }

    let mut camp_rows = String::new();
    if ws.campaigns.is_empty() {
        camp_rows.push_str("<li class=\"v8-muted\">キャンペーンはありません。</li>");
    } else {
        for c in &ws.campaigns {
            camp_rows.push_str(&format!(
                "<li data-campaign-id=\"{id}\" data-testid=\"campaign-item-{id}\">\
                   <strong>{name}</strong> [{st}] {prog}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"campaign_select\" data-target-id=\"{id}\">イベント表示</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"campaign_pause\" data-target-id=\"{id}\">Pause</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"campaign_resume\" data-target-id=\"{id}\">Resume</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"campaign_cancel\" data-target-id=\"{id}\">Stop</button>\
                 </li>",
                id = escape_html(&c.id),
                name = escape_html(&c.name),
                st = escape_html(&c.status),
                prog = escape_html(&c.progress),
            ));
        }
    }
    let camp_log_html = if ws.selected_campaign_id.is_some() || !ws.campaign_sse_events.is_empty() {
        let mut evs = String::new();
        for e in &ws.campaign_sse_events {
            evs.push_str(&format!("<li>{}</li>", escape_html(e)));
        }
        format!(
            "<div id=\"v8-campaign-events-log\" data-testid=\"campaign-events-log\" class=\"v8-detail-card\">               <h4>Campaign Events</h4><ul class=\"v8-list\">{evs}</ul>             </div>"
        )
    } else {
        String::new()
    };

    let mut bind_rows = String::new();
    let mut bind_options = String::from("<option value=\"\">-- 送信先を選択 --</option>");
    if ws.notification_bindings.is_empty() {
        bind_rows.push_str("<li class=\"v8-muted\">通知バインディングはありません。</li>");
    } else {
        for b in &ws.notification_bindings {
            let sel = if ws.notify_selected_binding_id == b.id {
                " selected"
            } else {
                ""
            };
            bind_options.push_str(&format!(
                "<option value=\"{id}\"{sel}>{tgt} ({ch})</option>",
                id = escape_html(&b.id),
                tgt = escape_html(&b.target),
                ch = escape_html(&b.channel_type),
            ));
            bind_rows.push_str(&format!(
                "<li data-binding-id=\"{id}\">\
                   <strong>{ch}</strong>: {tgt} [{st}]\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"notify_consent\" data-target-id=\"{id}\">同意</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"notify_optout\" data-target-id=\"{id}\">オプトアウト</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"notify_delete_binding\" data-target-id=\"{id}\" data-confirm-title=\"バインディング削除\" data-confirm-detail=\"通知先 {tgt} を削除しますか？\">削除</button>\
                 </li>",
                id = escape_html(&b.id),
                ch = escape_html(&b.channel_type),
                tgt = escape_html(&b.target),
                st = if b.enabled { "enabled" } else { "disabled" },
            ));
        }
    }

    let send_disabled = if ws.notify_selected_binding_id.trim().is_empty() {
        " disabled"
    } else {
        ""
    };
    let dryrun_html = ws
        .notify_dry_run_preview
        .as_deref()
        .map(|txt| {
            format!(
                "<div id=\"v8-manual-dryrun-preview\" data-testid=\"manual-dryrun-preview\" class=\"v8-detail-card\"><pre>{}</pre></div>",
                escape_html(txt),
            )
        })
        .unwrap_or_default();

    let mut outbox_rows = String::new();
    for o in &ws.notification_outbox {
        let status_label = match o.status.as_str() {
            "QUEUED" => "送信待機中 (QUEUED)",
            "DELIVERED" => "配信先サーバー受理済み（ユーザー未確認）",
            "READ" => "ユーザー確認済み (READ)",
            other => other,
        };
        let read_btn = if o.status.eq_ignore_ascii_case("READ") {
            String::new()
        } else {
            format!(
                " <button type=\"button\" class=\"v8-btn\" data-ws-action=\"notify_mark_read\" data-target-id=\"{}\">既読にする (READ)</button>",
                escape_html(&o.id),
            )
        };
        outbox_rows.push_str(&format!(
            "<li data-notification-id=\"{id}\" data-testid=\"notification-{id}\"><strong>{ch}</strong> [{st}] — {sum}{read_btn}</li>",
            id = escape_html(&o.id),
            ch = escape_html(&o.channel_type),
            st = escape_html(status_label),
            sum = escape_html(&o.summary),
        ));
    }

    format!(
        "<div class=\"v8-panel\" id=\"v8-automation-panel\">\
           <h3>Watches</h3>\
           <form id=\"v8-console-watch-form\" class=\"v8-inline-form\">\
             <input id=\"v8-console-watch-title\" type=\"text\" placeholder=\"Watch名\" value=\"UI Watch\" required />\
             <input id=\"v8-console-watch-url\" type=\"text\" placeholder=\"対象URL\" value=\"https://example.com/status\" required />\
             <button type=\"submit\" class=\"v8-btn\">Watch 作成</button>\
           </form>\
           <ul class=\"v8-list\">{watch_rows}</ul>\
           <h3>Campaigns</h3>\
           <form id=\"v8-campaign-create-form\" class=\"v8-inline-form\">\
             <input id=\"v8-campaign-name\" type=\"text\" placeholder=\"キャンペーン名\" required />\
             <input id=\"v8-campaign-goal\" type=\"text\" placeholder=\"目標 / テンプレート\" required />\
             <button type=\"submit\" class=\"v8-btn\">キャンペーン作成</button>\
           </form>\
           <ul class=\"v8-list\">{camp_rows}</ul>\
           {camp_log_html}\
           <h3>Notification Bindings &amp; Dispatch</h3>\
           <form id=\"v8-notify-binding-form\" class=\"v8-inline-form\">\
             <select id=\"v8-notify-channel\" aria-label=\"Channel\">\
               <option value=\"webhook\">webhook</option>\
               <option value=\"email\">email</option>\
               <option value=\"slack\">slack</option>\
             </select>\
             <input id=\"v8-notify-label\" type=\"text\" placeholder=\"通知ラベル\" />\
             <input id=\"v8-notify-target\" type=\"text\" placeholder=\"通知先 (URL / アドレス)\" required />\
             <button type=\"submit\" class=\"v8-btn\">バインディング作成</button>\
           </form>\
           <ul class=\"v8-list\">{bind_rows}</ul>\
           <h4>Manual Notification Send</h4>\
           <div id=\"v8-notify-manual-form\" class=\"v8-inline-form\">\
             <select id=\"v8-notify-send-binding\" aria-label=\"送信先Binding\">{bind_options}</select>\
             <input id=\"v8-notify-send-title\" type=\"text\" value=\"{ntitle}\" placeholder=\"通知タイトル\" />\
             <input id=\"v8-notify-send-body\" type=\"text\" value=\"{nbody}\" placeholder=\"通知本文\" />\
             <button id=\"btn-notify-dryrun\" type=\"button\" class=\"v8-btn\" data-ws-action=\"notify_manual_dryrun\" data-target-id=\"manual\"{send_disabled}>プレビュー (Dry-Run)</button>\
             <button id=\"btn-notify-send-live\" type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"notify_manual_live\" data-target-id=\"manual\"{send_disabled}>実際に送信する</button>\
           </div>\
           {dryrun_html}\
           <div class=\"v8-toolbar\">\
             <button type=\"button\" class=\"v8-btn\" data-ws-action=\"notify_dispatch_preview\" data-target-id=\"pending\">保留 Outbox 配送</button>\
           </div>\
           <h4>Outbox ({outbox_len})</h4>\
           <ul class=\"v8-list\">{outbox_rows}</ul>\
         </div>",
        ntitle = escape_html(&ws.notify_draft_title),
        nbody = escape_html(&ws.notify_draft_body),
        outbox_len = ws.notification_outbox.len(),
    )
}

fn render_device_subtab(ws: &ProductWorkspaceState) -> String {
    let mut rows = String::new();
    if ws.device_sessions.is_empty() {
        rows.push_str("<li class=\"v8-muted\">ペアリング済みデバイスはありません。</li>");
    } else {
        for d in &ws.device_sessions {
            rows.push_str(&format!(
                "<li data-device-id=\"{id}\">\
                   <strong>{name}</strong> [{st}] (Consent: {consent})\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"device_consent\" data-target-id=\"{id}\">同意付与</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"device_pause\" data-target-id=\"{id}\">Pause</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"device_resume\" data-target-id=\"{id}\">Resume</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"device_revoke\" data-target-id=\"{id}\" data-confirm-title=\"デバイス失効\" data-confirm-detail=\"デバイス {name} を失効しますか？\">失効</button>\
                 </li>",
                id = escape_html(&d.session_id),
                name = escape_html(&d.device_name),
                st = escape_html(&d.status),
                consent = if d.consent_granted { "YES" } else { "NO" },
            ));
        }
    }
    let (estop_attr, estop_label) = match ws.safe_start.emergency_stop_status {
        EmergencyStopStatus::Idle => ("idle", "Idle"),
        EmergencyStopStatus::Requesting => ("requesting", "要求中"),
        EmergencyStopStatus::Confirmed => ("confirmed", "停止確認済み"),
        EmergencyStopStatus::Failed => ("failed", "停止失敗"),
        EmergencyStopStatus::Unknown => ("unknown", "結果不明"),
    };
    let estop_detail = ws
        .safe_start
        .emergency_stop_detail
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|d| format!(" — {}", escape_html(d)))
        .unwrap_or_default();
    format!(
        "<div class=\"v8-panel\" id=\"v8-device-panel\">\
           <div class=\"v8-toolbar\">\
             <button type=\"button\" class=\"v8-emergency-stop\" data-console-device-estop=\"1\">デバイス緊急停止</button>\
             <span id=\"v8-device-estop-status\" data-estop-status=\"{estop_attr}\">{estop_label}{estop_detail}</span>\
           </div>\
           <form id=\"v8-device-pair-form\" class=\"v8-inline-form\">\
             <input id=\"v8-device-name\" type=\"text\" placeholder=\"デバイス名 (例: MacBook-Pro)\" required />\
             <button type=\"submit\" class=\"v8-btn\">ペアリング開始</button>\
           </form>\
           <ul class=\"v8-list\">{rows}</ul>\
         </div>"
    )
}

fn render_x_connector_section(ws: &ProductWorkspaceState) -> String {
    let mut provider_rows = String::new();
    if ws.x_providers.is_empty() {
        provider_rows.push_str(
            "<li class=\"v8-muted\">X Connector ステータスを取得中または未初期化です。</li>",
        );
    } else {
        for xp in &ws.x_providers {
            let toggle_action = if xp.enabled {
                "x_provider_disable"
            } else {
                "x_provider_enable"
            };
            let toggle_label = if xp.enabled { "無効化" } else { "有効化" };
            let acct_info = match (&xp.connected_username, &xp.connected_account_id) {
                (Some(u), Some(id)) => format!("@{u} ({id})"),
                (None, Some(id)) => format!("Account {id}"),
                _ => "未接続".to_owned(),
            };
            let is_official = xp.provider_id == "official_x_api";
            let connect_action = if is_official {
                "connector_oauth_start"
            } else {
                "x_handoff_start"
            };
            let connect_label = if is_official {
                "OAuth 接続 (公式 X API)"
            } else {
                match xp.connection_state.to_ascii_lowercase().as_str() {
                    "needs_reauth" | "revoked" => "再認証 (Browser Takeover)",
                    "connected_read_only" | "connected_read_write" => "再認証 (Browser Takeover)",
                    _ => "アカウント接続 (Browser Takeover)",
                }
            };
            let perm_scopes = format!(
                "read:{} / write:{}",
                if xp.permission_read_allowed {
                    "可"
                } else {
                    "不可"
                },
                if xp.permission_write_allowed {
                    "可"
                } else {
                    "不可"
                },
            );
            let perm_hosts = if xp.permission_allowed_hosts.is_empty() {
                "-".to_owned()
            } else {
                xp.permission_allowed_hosts.join(", ")
            };
            let perm_rev = xp
                .permission_policy_revision
                .map(|r| format!("rev={r}"))
                .unwrap_or_else(|| "rev=-".to_owned());
            let reason_badge = xp
                .reason_code
                .as_deref()
                .map(|r| format!(" <span class=\"v8-muted\">({})</span>", escape_html(r)))
                .unwrap_or_default();
            let avail_text = if xp.available {
                "available"
            } else {
                "unavailable"
            };
            provider_rows.push_str(&format!(
                "<li data-x-provider-id=\"{pid}\">                   <div>                     <strong>{pid}</strong> [{st}] ({avail} / {enabled_label}){reason_badge}                   </div>                   <div class=\"v8-muted\">                     アカウント: {acct} / Cred v{cver} / Mode: {smode}                   </div>                   <div class=\"v8-muted\">                     Permission: {pstat} ({pscopes}, {prev}, hosts: {phosts})                   </div>                   <div class=\"v8-actions\">                     <button type=\"button\" class=\"v8-btn\" data-ws-action=\"{toggle_action}\" data-target-id=\"{pid}\">{toggle_label}</button>                     <button type=\"button\" class=\"v8-btn\" data-ws-action=\"{connect_action}\" data-target-id=\"{pid}\">{connect_label}</button>                     <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"x_disconnect\" data-target-id=\"{pid}\">切断</button>                   </div>                 </li>",
                pid = escape_html(&xp.provider_id),
                st = escape_html(&xp.connection_state),
                avail = escape_html(avail_text),
                enabled_label = if xp.enabled { "ON" } else { "OFF" },
                reason_badge = reason_badge,
                acct = escape_html(&acct_info),
                cver = xp.credential_version,
                smode = escape_html(&xp.session_mode),
                pstat = escape_html(&xp.permission_status),
                pscopes = escape_html(&perm_scopes),
                prev = escape_html(&perm_rev),
                phosts = escape_html(&perm_hosts),
                toggle_action = toggle_action,
                toggle_label = toggle_label,
                connect_action = connect_action,
                connect_label = connect_label,
            ));
        }
    }

    let handoff_card = if let Some(ref h) = ws.x_active_handoff {
        let bsid_display = h
            .browser_session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("-");
        let takeover_btn = match h
            .browser_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(bsid) => format!(
                "<button type=\"button\" class=\"v8-btn\" data-ws-action=\"x_handoff_open_takeover\" data-target-id=\"{bsid}\">管理ブラウザで Takeover 開始</button>",
                bsid = escape_html(bsid),
            ),
            None => "<span class=\"v8-muted\">管理ブラウザセッション未割当</span>".to_owned(),
        };
        format!(
            "<div class=\"v8-card\" id=\"v8-x-handoff-active\" data-handoff-id=\"{hid}\" data-provider-id=\"{pid}\" data-browser-session-id=\"{bsid}\">               <h5>Human Browser Takeover Handoff 進行中 ({pid})</h5>               <p>状態: <strong>{st}</strong> / Handoff ID: <code>{hid}</code> / Browser Session: <code>{bsid}</code> / 期限: {exp}</p>               <p class=\"v8-muted\">管理対象ブラウザセッション上でログインしてください（生Cookie・パスワードの手動入力は禁止）。</p>               <div class=\"v8-actions\">                 {takeover_btn}                 <button type=\"button\" class=\"v8-btn\" data-ws-action=\"x_handoff_complete\" data-target-id=\"{hid}\">ログイン完了・本人確認</button>                 <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"x_handoff_abort\" data-target-id=\"{hid}\">中断</button>               </div>             </div>",
            hid = escape_html(&h.handoff_id),
            pid = escape_html(&h.provider_id),
            bsid = escape_html(bsid_display),
            st = escape_html(&h.state),
            exp = escape_html(&h.expires_at),
            takeover_btn = takeover_btn,
        )
    } else {
        String::new()
    };

    let mut monitor_rows = String::new();
    if ws.x_monitors.is_empty() {
        monitor_rows.push_str("<li class=\"v8-muted\">X 監視サブスクリプションはありません。</li>");
    } else {
        for m in &ws.x_monitors {
            monitor_rows.push_str(&format!(
                "<li data-x-monitor-id=\"{sid}\">                   <strong>{q}</strong> ({mk} / {tr}) [{st}] ({iv}s)                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"x_monitor_pause\" data-target-id=\"{sid}\">一時停止</button>                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"x_monitor_resume\" data-target-id=\"{sid}\">再開</button>                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"x_monitor_stop\" data-target-id=\"{sid}\">停止</button>                 </li>",
                sid = escape_html(&m.subscription_id),
                q = escape_html(&m.query),
                mk = escape_html(&m.monitor_kind),
                tr = escape_html(&m.transport),
                st = escape_html(&m.state),
                iv = m.interval_s,
            ));
        }
    }

    format!(
        "<section class=\"v8-section\" id=\"v8-x-connector-section\">           <h4>X Connector 2.0 (TwiFork / twscrape / Official X API)</h4>           {handoff_card}           <ul class=\"v8-list\" id=\"v8-x-providers-list\">{provider_rows}</ul>           <h5>X 監視 (Monitoring)</h5>           <form id=\"v8-x-monitor-create-form\" class=\"v8-inline-form\">             <select id=\"v8-x-monitor-transport\" aria-label=\"X Monitor Transport\">               <option value=\"x_twifork_poll\">TwiFork Poll</option>               <option value=\"x_twscrape_poll\">twscrape Poll</option>               <option value=\"x_official_poll\">Official X API Poll</option>             </select>             <select id=\"v8-x-monitor-kind\" aria-label=\"X Monitor Kind\">               <option value=\"keyword_watch\">キーワード監視</option>               <option value=\"account_watch\">アカウント監視</option>               <option value=\"reply_watch\">リプライ監視</option>             </select>             <input id=\"v8-x-monitor-query\" type=\"text\" placeholder=\"監視クエリ / @handle\" required />             <input id=\"v8-x-monitor-interval\" type=\"number\" min=\"10\" max=\"86400\" value=\"60\" aria-label=\"Interval seconds\" />             <button type=\"submit\" class=\"v8-btn\">監視を作成</button>           </form>           <ul class=\"v8-list\" id=\"v8-x-monitors-list\">{monitor_rows}</ul>         </section>"
    )
}

fn render_extraction_subtab(ws: &ProductWorkspaceState) -> String {
    let mut rows = String::new();
    if ws.extraction_records.is_empty() {
        rows.push_str("<li class=\"v8-muted\">Web抽出アーティファクトはありません。</li>");
    } else {
        for r in &ws.extraction_records {
            rows.push_str(&format!(
                "<li data-extraction-id=\"{id}\">\
                   <strong>{url}</strong> [{st}] — {sum}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"extraction_run\" data-target-id=\"{id}\">抽出実行</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"extraction_revoke\" data-target-id=\"{id}\" data-confirm-title=\"抽出データ失効\" data-confirm-detail=\"抽出アーティファクト {id} を失効しますか？\">失効</button>\
                 </li>",
                id = escape_html(&r.extraction_id),
                url = escape_html(&r.url),
                st = escape_html(&r.status),
                sum = escape_html(&r.summary),
            ));
        }
    }
    format!(
        "<div class=\"v8-panel\" id=\"v8-extraction-panel\">\
           <h3>Web Extraction</h3>\
           <form id=\"v8-extraction-form\" class=\"v8-inline-form\">\
             <input id=\"v8-extraction-url\" type=\"url\" placeholder=\"抽出対象URL (https://...)\" required />\
             <button type=\"submit\" class=\"v8-btn\">アーティファクト登録</button>\
           </form>\
           <ul class=\"v8-list\">{rows}</ul>\
         </div>"
    )
}

fn render_artifacts_subtab(ws: &ProductWorkspaceState) -> String {
    let active_id = ws
        .selected_artifact_preview
        .as_ref()
        .map(|p| p.artifact_id.as_str())
        .or(ws.selected_artifact_id.as_deref());

    let progress_html = if let Some(ref job) = ws.artifact_job_progress {
        let cancel_btn = if job.cancellable && job.status == "running" {
            let jid = job.job_id.as_deref().unwrap_or("active");
            format!(
                " <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"artifact_cancel_job\" data-target-id=\"{}\">キャンセル (Cancel)</button>",
                escape_html(jid),
            )
        } else {
            String::new()
        };
        format!(
            "<div class=\"v8-banner v8-info\" id=\"v8-artifact-progress-banner\" data-job-status=\"{st}\">\
               <strong>処理中 ({op}):</strong> {label} [{st}]{cancel_btn}\
             </div>",
            op = escape_html(&job.operation),
            label = escape_html(&job.progress_label),
            st = escape_html(&job.status),
        )
    } else {
        String::new()
    };

    let error_html = if let Some(ref err) = ws.artifact_error_detail {
        let retry_badge = if err.retryable {
            " <span class=\"v8-badge\">retryable</span>"
        } else {
            ""
        };
        let fields_note = if err.fields.is_empty() {
            String::new()
        } else {
            format!(
                " <span class=\"v8-muted\">({})</span>",
                escape_html(&err.fields.join(", "))
            )
        };
        format!(
            "<div class=\"v8-banner v8-error\" id=\"v8-artifact-error-banner\" data-error-code=\"{code}\">\
               <strong>{code}</strong>: {msg}{retry_badge}{fields_note}\
               <button type=\"button\" class=\"v8-btn\" data-ws-action=\"artifact_clear_error\" data-target-id=\"clear\">閉じる</button>\
             </div>",
            code = escape_html(&err.code),
            msg = escape_html(&err.message),
        )
    } else {
        String::new()
    };

    let mut rows = String::new();
    if ws.generated_artifacts.is_empty() {
        rows.push_str("<li class=\"v8-muted\">生成済みアーティファクトはありません。</li>");
    } else {
        for a in &ws.generated_artifacts {
            let is_selected = active_id == Some(a.id.as_str());
            let sha_badge = if a.sha256.is_empty() {
                String::new()
            } else {
                let prefix: String = a.sha256.chars().take(12).collect();
                format!(" <code class=\"v8-sha\">{}</code>", escape_html(&prefix))
            };
            let active_badge = if is_selected {
                " <span class=\"v8-badge v8-badge-active\">ACTIVE</span>"
            } else {
                ""
            };
            rows.push_str(&format!(
                "<li data-artifact-id=\"{id}\" data-selected=\"{is_selected}\">\
                   <strong>{title}</strong> ({kind} / v{ver}) [{st}]{sha_badge}{active_badge}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"artifact_preview\" data-target-id=\"{id}\">プレビュー</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"artifact_detail\" data-target-id=\"{id}\">履歴・詳細</button>\
                   <a class=\"v8-btn\" href=\"/v1/artifacts/generated/{id}/download\" download>ダウンロード</a>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"artifact_delete\" data-target-id=\"{id}\" data-confirm-title=\"アーティファクト削除\" data-confirm-detail=\"{title} を削除しますか？\">削除</button>\
                 </li>",
                id = escape_html(&a.id),
                title = escape_html(&a.title),
                kind = escape_html(&a.kind),
                ver = a.version,
                st = escape_html(&a.status),
            ));
        }
    }

    let repair_html = if let Some(ref rs) = ws.selected_artifact_repair_state {
        let defects_list = if rs.defects.is_empty() {
            String::new()
        } else {
            let items: String = rs
                .defects
                .iter()
                .map(|d| format!("<li>{}</li>", escape_html(d)))
                .collect();
            format!("<ul class=\"v8-defect-list\">{items}</ul>")
        };
        format!(
            "<div class=\"v8-detail-subcard\" id=\"v8-artifact-repair-state\" data-repair-status=\"{st}\">\
               <h5>Repair &amp; Quality Inspection</h5>\
               <p>Status: <strong>{st}</strong> | Inspection: <strong>{insp}</strong> | Rounds: {rounds} | Defects Fixed: {fixed} | Rejected: {rej}</p>\
               {defects_list}\
             </div>",
            st = escape_html(&rs.status),
            insp = if rs.passed { "PASSED" } else { "FAILED" },
            rounds = rs.rounds_attempted,
            fixed = rs.defects_fixed,
            rej = rs.rejected_count,
        )
    } else {
        String::new()
    };

    let versions_html = if !ws.artifact_versions.is_empty() {
        let current_aid = active_id.unwrap_or("");
        let mut vrows = String::new();
        for v in &ws.artifact_versions {
            let sha_prefix: String = v.sha256.chars().take(12).collect();
            let active_tag = if v.is_active || v.artifact_id == current_aid {
                " <span class=\"v8-badge v8-badge-active\">ACTIVE</span>"
            } else {
                ""
            };
            let controls = if !v.is_active
                && !current_aid.is_empty()
                && v.artifact_id != current_aid
            {
                format!(
                    "<button type=\"button\" class=\"v8-btn\" data-ws-action=\"artifact_preview\" data-target-id=\"{vid}\">表示</button>\
                     <button type=\"button\" class=\"v8-btn\" data-ws-action=\"artifact_compare\" data-target-id=\"{cur}\" data-extra=\"{vid}\">比較 (Compare)</button>\
                     <button type=\"button\" class=\"v8-btn\" data-ws-action=\"artifact_rollback\" data-target-id=\"{cur}\" data-extra=\"{vid}\">ロールバック (Rollback)</button>",
                    vid = escape_html(&v.artifact_id),
                    cur = escape_html(current_aid),
                )
            } else {
                String::new()
            };
            vrows.push_str(&format!(
                "<li data-version-artifact-id=\"{vid}\" data-version-number=\"{ver}\">\
                   <strong>v{ver}</strong>{active_tag} <code>{sha}</code> ({bytes} B) <span class=\"v8-muted\">{ts}</span> {controls}\
                 </li>",
                vid = escape_html(&v.artifact_id),
                ver = v.version,
                sha = escape_html(&sha_prefix),
                bytes = v.byte_size,
                ts = escape_html(&v.created_at),
            ));
        }
        format!(
            "<div class=\"v8-detail-subcard\" id=\"v8-artifact-versions-card\">\
               <h5>Version History ({count})</h5>\
               <ul class=\"v8-list\">{vrows}</ul>\
             </div>",
            count = ws.artifact_versions.len(),
        )
    } else {
        String::new()
    };

    let compare_html = if let Some(ref cmp) = ws.selected_artifact_comparison {
        let added = if cmp.added_elements.is_empty() {
            "なし".to_owned()
        } else {
            escape_html(&cmp.added_elements.join(", "))
        };
        let modified = if cmp.changed_elements.is_empty() {
            "なし".to_owned()
        } else {
            escape_html(&cmp.changed_elements.join(", "))
        };
        let removed = if cmp.removed_elements.is_empty() {
            "なし".to_owned()
        } else {
            escape_html(&cmp.removed_elements.join(", "))
        };
        format!(
            "<div class=\"v8-detail-subcard\" id=\"v8-artifact-compare-card\" data-base-id=\"{base}\" data-other-id=\"{other}\">\
               <h5>Version Comparison: v{bv} vs v{ov}</h5>\
               <p>SHA-256 Changed: <strong>{sha_chg}</strong> | Byte Delta: <strong>{bdelta:+} B</strong> | Title Changed: <strong>{tchg}</strong> | Defect Delta: <strong>{ddelta:+}</strong></p>\
               <ul>\
                 <li><strong>Added:</strong> {added}</li>\
                 <li><strong>Modified:</strong> {modified}</li>\
                 <li><strong>Removed:</strong> {removed}</li>\
               </ul>\
             </div>",
            base = escape_html(&cmp.base_artifact_id),
            other = escape_html(&cmp.other_artifact_id),
            bv = cmp.base_version,
            ov = cmp.other_version,
            sha_chg = cmp.sha256_changed,
            bdelta = cmp.byte_size_delta,
            tchg = cmp.title_changed,
            ddelta = cmp.defect_count_delta,
        )
    } else {
        String::new()
    };

    let preview_html = if let Some(ref prev) = ws.selected_artifact_preview {
        let is_html = prev.preview_kind == "html_sandbox"
            || prev.format.eq_ignore_ascii_case("html")
            || prev.mime_type.to_ascii_lowercase().contains("html");
        let is_image = prev.preview_kind == "image"
            || matches!(prev.format.to_ascii_lowercase().as_str(), "png" | "svg")
            || prev.mime_type.to_ascii_lowercase().starts_with("image/");
        let rendered_preview = if is_html {
            format!(
                "<iframe class=\"v8-artifact-sandbox-iframe\" id=\"v8-artifact-sandbox-frame\" sandbox=\"\" srcdoc=\"{srcdoc}\" title=\"Sandboxed Artifact Preview: {title}\"></iframe>",
                srcdoc = escape_html(&prev.content),
                title = escape_html(&prev.title),
            )
        } else if is_image {
            let img_src = prev
                .download_url
                .as_deref()
                .filter(|u| u.starts_with("/v1/artifacts/generated/"))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    format!("/v1/artifacts/generated/{}/download", prev.artifact_id)
                });
            format!(
                "<div class=\"v8-artifact-image-preview\"><img src=\"{src}\" alt=\"{title}\" /></div>",
                src = escape_html(&img_src),
                title = escape_html(&prev.title),
            )
        } else {
            format!(
                "<pre class=\"v8-code-preview\">{body}</pre>",
                body = escape_html(&prev.content),
            )
        };
        let rev_plan_note = ws
            .last_revision_plan_summary
            .as_deref()
            .map(|s| {
                format!(
                    "<p class=\"v8-muted\" id=\"v8-artifact-revision-plan\">Last revision: {}</p>",
                    escape_html(s)
                )
            })
            .unwrap_or_default();
        format!(
            "<div class=\"v8-detail-card\" id=\"v8-artifact-preview-card\" data-artifact-id=\"{aid}\" data-artifact-format=\"{fmt}\">\
               <h4>Preview: {title} (v{ver}, {mime})</h4>\
               <div class=\"v8-artifact-preview-actions\">\
                 <a class=\"v8-btn\" href=\"/v1/artifacts/generated/{aid}/download\" download>ダウンロード (Download)</a>\
               </div>\
               {rendered_preview}\
               {rev_plan_note}\
               {repair_html}\
               <form id=\"v8-artifact-revise-form\" class=\"v8-revise-composer\" data-artifact-id=\"{aid}\" data-artifact-format=\"{fmt}\">\
                 <h5>Targeted Revision Composer</h5>\
                 <input id=\"v8-artifact-revise-prompt\" type=\"text\" placeholder=\"改訂指示を入力 (例: スライド2のタイトルを更新)...\" required />\
                 <select id=\"v8-artifact-revise-scope\" aria-label=\"Revision Target Scope\">\
                   <option value=\"full\">全体 (Full)</option>\
                   <option value=\"slide\">スライド指定 (Slide)</option>\
                   <option value=\"page\">ページ指定 (Page)</option>\
                   <option value=\"section\">セクション指定 (Section)</option>\
                   <option value=\"sheet\">シート / セル指定 (Sheet / Cell)</option>\
                 </select>\
                 <input id=\"v8-artifact-revise-index\" type=\"number\" min=\"1\" max=\"100\" value=\"1\" placeholder=\"番号 (Slide/Page/Section)\" />\
                 <input id=\"v8-artifact-revise-sheet\" type=\"text\" placeholder=\"シート名 (例: Summary)\" />\
                 <input id=\"v8-artifact-revise-cell\" type=\"text\" placeholder=\"セル座標 (例: B2)\" />\
                 <input id=\"v8-artifact-revise-title\" type=\"text\" placeholder=\"更新タイトル / 見出し (任意)\" />\
                 <textarea id=\"v8-artifact-revise-content\" rows=\"2\" placeholder=\"更新本文 / 箇条書き / セル値 (任意)\"></textarea>\
                 <button type=\"submit\" class=\"v8-btn\">改訂版を生成 (Revise)</button>\
               </form>\
               {versions_html}\
               {compare_html}\
             </div>",
            aid = escape_html(&prev.artifact_id),
            fmt = escape_html(&prev.format),
            title = escape_html(&prev.title),
            ver = prev.version,
            mime = escape_html(&prev.mime_type),
        )
    } else if !repair_html.is_empty() || !versions_html.is_empty() || !compare_html.is_empty() {
        format!(
            "<div class=\"v8-detail-card\" id=\"v8-artifact-detail-card\">{repair_html}{versions_html}{compare_html}</div>"
        )
    } else {
        String::new()
    };

    format!(
        "<div class=\"v8-panel\" id=\"v8-artifacts-panel\">\
           <h3>Artifact Generator</h3>\
           {progress_html}\
           {error_html}\
           <form id=\"v8-artifact-generate-form\" class=\"v8-inline-form\">\
             <input id=\"v8-artifact-title\" type=\"text\" placeholder=\"タイトル\" required />\
             <select id=\"v8-artifact-kind\" aria-label=\"Artifact Kind\">\
               <option value=\"html\">HTML Report</option>\
               <option value=\"pdf\">PDF</option>\
               <option value=\"docx\">DOCX</option>\
               <option value=\"xlsx\">XLSX</option>\
               <option value=\"pptx\">PPTX</option>\
               <option value=\"svg\">SVG</option>\
               <option value=\"png\">PNG</option>\
             </select>\
             <input id=\"v8-artifact-prompt\" type=\"text\" placeholder=\"生成内容 / プロンプト\" required />\
             <button type=\"submit\" class=\"v8-btn\">アーティファクト生成</button>\
           </form>\
           <ul class=\"v8-list\">{rows}</ul>\
           {preview_html}\
         </div>"
    )
}

pub fn render_connectors_subtab(ws: &ProductWorkspaceState) -> String {
    let mut rows = String::new();
    if ws.connectors.is_empty() {
        rows.push_str("<li class=\"v8-muted\">コネクタプロバイダはありません。</li>");
    } else {
        for c in &ws.connectors {
            let toggle_action = if c.enabled {
                "connector_disable"
            } else {
                "connector_enable"
            };
            let toggle_label = if c.enabled { "無効化" } else { "有効化" };
            rows.push_str(&format!(
                "<li data-connector-id=\"{id}\">\
                   <strong>{name}</strong> ({ctype} / {auth}) [{st}]\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"connector_review\" data-target-id=\"{id}\">Review</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"connector_activate\" data-target-id=\"{id}\">Activate</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"connector_publish\" data-target-id=\"{id}\">Publish</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"{toggle_action}\" data-target-id=\"{id}\">{toggle_label}</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"connector_test\" data-target-id=\"{id}\">Test</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"connector_oauth_start\" data-target-id=\"{id}\">OAuth</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"connector_revoke\" data-target-id=\"{id}\" data-confirm-title=\"コネクタ失効\" data-confirm-detail=\"コネクタ {name} を失効しますか？\">失効</button>\
                 </li>",
                id = escape_html(&c.id),
                name = escape_html(&c.name),
                ctype = escape_html(&c.connector_type),
                auth = escape_html(&c.auth_mode),
                st = escape_html(&c.status),
            ));
        }
    }
    let x_section = render_x_connector_section(ws);
    format!(
        "<div class=\"v8-panel\" id=\"v8-connectors-panel\">\
           <h3>Connectors</h3>\
           <form id=\"v8-connector-create-form\" class=\"v8-inline-form\">\
             <input id=\"v8-connector-name\" type=\"text\" placeholder=\"コネクタ名\" required />\
             <input id=\"v8-connector-url\" type=\"url\" placeholder=\"Base URL (https://...)\" required />\
             <select id=\"v8-connector-auth\" aria-label=\"Auth Mode\">\
               <option value=\"api_key\">API Key</option>\
               <option value=\"oauth2_pkce\">OAuth2 PKCE</option>\
               <option value=\"none\">None</option>\
             </select>\
             <button type=\"submit\" class=\"v8-btn\">マニフェストをステージ</button>\
           </form>\
           <form id=\"v8-connector-apikey-form\" class=\"v8-inline-form\">\
             <input id=\"v8-connector-cred-id\" type=\"text\" placeholder=\"Provider ID\" required />\
             <input id=\"v8-connector-cred-secret\" type=\"password\" autocomplete=\"off\" placeholder=\"API Key (送信後即消去)\" required />\
             <button type=\"submit\" class=\"v8-btn\">API Key登録</button>\
           </form>\
           <ul class=\"v8-list\">{rows}</ul>\
           {x_section}\
         </div>"
    )
}

fn render_intelligence_subtab(ws: &ProductWorkspaceState) -> String {
    let mut r_rows = String::new();
    if ws.intelligence_reports.is_empty() {
        r_rows.push_str("<li class=\"v8-muted\">分析レポートはまだありません。</li>");
    } else {
        for r in &ws.intelligence_reports {
            r_rows.push_str(&format!(
                "<li data-analysis-id=\"{id}\">\
                   <strong>{title}</strong> [{sev} / {st}] — {sum}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"intelligence_override\" data-target-id=\"{id}\">Override</button>\
                 </li>",
                id = escape_html(&r.id),
                title = escape_html(&r.title),
                sev = escape_html(&r.severity),
                st = escape_html(&r.status),
                sum = escape_html(&r.summary),
            ));
        }
    }
    let mut radar_rows = String::new();
    for item in &ws.radar_items {
        radar_rows.push_str(&format!(
            "<li><strong>{}</strong> [{}] (score: {})</li>",
            escape_html(&item.topic),
            escape_html(&item.status),
            escape_html(&item.score),
        ));
    }
    format!(
        "<div class=\"v8-panel\" id=\"v8-intelligence-panel\">\
           <h3>Intelligence &amp; Radar</h3>\
           <form id=\"v8-intelligence-analyze-form\" class=\"v8-inline-form\">\
             <input id=\"v8-intelligence-query\" type=\"text\" placeholder=\"分析対象トピック / クエリ\" required />\
             <button type=\"submit\" class=\"v8-btn\">Analyze 実行</button>\
           </form>\
           <form id=\"v8-intelligence-radar-form\" class=\"v8-inline-form\">\
             <input id=\"v8-intelligence-radar-topic\" type=\"text\" placeholder=\"Radar 監視計画トピック\" required />\
             <button type=\"submit\" class=\"v8-btn\">Radar Plan 作成</button>\
           </form>\
           <h4>Analyses</h4><ul class=\"v8-list\">{r_rows}</ul>\
           <h4>Radar</h4><ul class=\"v8-list\">{radar_rows}</ul>\
         </div>"
    )
}

fn render_events_subtab(ws: &ProductWorkspaceState) -> String {
    let mut rows = String::new();
    if ws.event_subscriptions.is_empty() {
        rows.push_str("<li class=\"v8-muted\">イベント購読はありません。</li>");
    } else {
        for s in &ws.event_subscriptions {
            let toggle_action = if s.enabled {
                "event_pause"
            } else {
                "event_resume"
            };
            let toggle_label = if s.enabled { "Pause" } else { "Resume" };
            rows.push_str(&format!(
                "<li data-event-sub-id=\"{id}\">\
                   <strong>{url}</strong> [{st}] ({types})\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"event_dry_run\" data-target-id=\"{id}\">Dry-Run</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"{toggle_action}\" data-target-id=\"{id}\">{toggle_label}</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-confirm-kind=\"event_rotate_secret\" data-target-id=\"{id}\" data-confirm-title=\"シークレットローテーション\" data-confirm-detail=\"Webhook {id} の署名シークレットを再生成しますか？\">Rotate Secret</button>\
                   <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"event_delete\" data-target-id=\"{id}\" data-confirm-title=\"購読削除\" data-confirm-detail=\"Webhook購読 {id} を削除しますか？\">削除</button>\
                 </li>",
                id = escape_html(&s.id),
                url = escape_html(&s.target_url),
                st = escape_html(&s.status),
                types = escape_html(&s.event_types.join(", ")),
            ));
        }
    }
    let mut del_rows = String::new();
    for d in &ws.event_deliveries {
        del_rows.push_str(&format!(
            "<li><strong>{}</strong> [{}] HTTP {} ({})</li>",
            escape_html(&d.event_type),
            escape_html(&d.status),
            d.http_status
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            escape_html(&d.created_at),
        ));
    }
    format!(
        "<div class=\"v8-panel\" id=\"v8-events-panel\">\
           <h3>Event Subscriptions &amp; Webhooks</h3>\
           <form id=\"v8-event-sub-form\" class=\"v8-inline-form\">\
             <input id=\"v8-event-target-url\" type=\"url\" placeholder=\"Webhook URL (https://...)\" required />\
             <input id=\"v8-event-types\" type=\"text\" placeholder=\"イベント種別 (例: task.completed,approval.requested)\" required />\
             <button type=\"submit\" class=\"v8-btn\">購読を作成</button>\
           </form>\
           <ul class=\"v8-list\">{rows}</ul>\
           <h4>Deliveries</h4><ul class=\"v8-list\">{del_rows}</ul>\
         </div>"
    )
}

fn render_development_subtab(ws: &ProductWorkspaceState) -> String {
    let mut proj_rows = String::new();
    if ws.dev_projects.is_empty() {
        proj_rows.push_str("<li class=\"v8-muted\">開発プロジェクトはありません。</li>");
    } else {
        for p in &ws.dev_projects {
            proj_rows.push_str(&format!(
                "<li data-dev-project-id=\"{id}\" data-testid=\"dev-project-{id}\">\
                   <strong>{name}</strong> ({repo}) [{st}]\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"dev_select_project\" data-target-id=\"{id}\">選択</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"dev_start_cycle\" data-target-id=\"{id}\">サイクル開始</button>\
                 </li>",
                id = escape_html(&p.id),
                name = escape_html(&p.name),
                repo = escape_html(&p.repo_url),
                st = escape_html(&p.status),
            ));
        }
    }
    let mut cyc_rows = String::new();
    for c in &ws.dev_cycles {
        if let Some(ref pid) = ws.selected_dev_project_id
            && !c.project_id.is_empty()
            && c.project_id != *pid
        {
            continue;
        }
        cyc_rows.push_str(&format!(
            "<li data-dev-cycle-id=\"{id}\" data-testid=\"dev-cycle-{id}\">\
               <strong>{id}</strong> [{st}] — {sum}\
               <button type=\"button\" class=\"v8-btn\" data-ws-action=\"dev_select_cycle\" data-target-id=\"{id}\">Design / Demo</button>\
               <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-action=\"dev_stop_cycle\" data-target-id=\"{id}\">停止</button>\
             </li>",
            id = escape_html(&c.id),
            st = escape_html(&c.status),
            sum = escape_html(&c.summary),
        ));
    }
    let design_html = if let Some(ref cid) = ws.selected_dev_cycle_id {
        let mut cand_cards = String::new();
        let rev_attr = ws.dev_design_revision.unwrap_or(1);
        for cand in &ws.dev_design_candidates {
            let sel_badge = if cand.selected {
                " <span>[選択中]</span>"
            } else {
                ""
            };
            let sel_attr = if cand.selected { "true" } else { "false" };
            cand_cards.push_str(&format!(
                "<li data-design-candidate-id=\"{cid_attr}\" data-candidate-id=\"{cid_attr}\" data-selected=\"{sel_attr}\" data-testid=\"design-candidate-{cid_attr}\">                   <strong>{lbl}</strong>{sel_badge} — {sum}                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"dev_select_design\" data-target-id=\"{cid_attr}\" data-extra=\"{rev_attr}\">この候補を選択</button>                 </li>",
                cid_attr = escape_html(&cand.candidate_id),
                lbl = escape_html(&cand.label),
                sum = escape_html(&cand.summary),
            ));
        }
        let demo_st = ws.dev_demo_decision.as_deref().unwrap_or("PENDING");
        format!(
            "<div id=\"v8-dev-design-picker\" class=\"v8-detail-card\">               <h4>Design Picker (Cycle: {cid})</h4>               <ul class=\"v8-list\">{cand_cards}</ul>               <div id=\"v8-dev-demo-status\" data-testid=\"dev-demo-status\">Demo Status: <strong>{demo_st}</strong></div>               <button type=\"button\" class=\"v8-btn\" data-ws-action=\"dev_demo_approve_open\" data-target-id=\"{cid}\">Demo を承認 (APPROVED)</button>             </div>",
            cid = escape_html(cid),
            demo_st = escape_html(demo_st),
        )
    } else {
        String::new()
    };
    format!(
        "<div class=\"v8-panel\" id=\"v8-development-panel\" data-testid=\"development-panel\">\
           <h3>Development / ntlint Projects</h3>\
           <form id=\"v8-dev-project-form\" class=\"v8-inline-form\">\
             <input id=\"v8-dev-project-name\" type=\"text\" placeholder=\"プロジェクト名\" required />\
             <input id=\"v8-dev-project-repo\" type=\"text\" placeholder=\"リポジトリURL (https://...)\" required />\
             <button type=\"submit\" class=\"v8-btn\">プロジェクト作成</button>\
           </form>\
           <ul class=\"v8-list\">{proj_rows}</ul>\
           <h4>Cycles</h4><ul class=\"v8-list\">{cyc_rows}</ul>\
           {design_html}\
         </div>"
    )
}

// ============================================================================
// Typed Parsers for Console Subtabs
// ============================================================================

#[must_use]
pub fn parse_console_tasks_json(raw: &str) -> Vec<ConsoleTaskSummary> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let arr = val
        .get("tasks")
        .or_else(|| val.get("items"))
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .take(200)
        .filter_map(|item| {
            let id = item
                .get("id")
                .or_else(|| item.get("task_id"))
                .and_then(|v| v.as_str())?
                .to_owned();
            let goal = item
                .get("goalSummary")
                .or_else(|| item.get("goal"))
                .or_else(|| item.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or("(untitled)")
                .to_owned();
            let state = item
                .get("state")
                .or_else(|| item.get("status"))
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_owned();
            let profile = item
                .get("profile")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_owned();
            let model = item
                .get("model")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let goal_revision = item
                .get("goal_revision")
                .and_then(|v| v.as_i64())
                .unwrap_or(1);
            let created_at = item
                .get("created_at")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            Some(ConsoleTaskSummary {
                id,
                goal,
                state,
                profile,
                model,
                goal_revision,
                created_at,
            })
        })
        .collect()
}

fn parse_i64_or_str(obj: &serde_json::Value, camel: &str, snake: &str) -> Option<i64> {
    obj.get(camel).or_else(|| obj.get(snake)).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
    })
}

#[must_use]
pub fn parse_task_detail_json(raw: &str) -> Option<TaskDetailSnapshot> {
    let val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let t = val.get("task").unwrap_or(&val);
    let id = t
        .get("id")
        .or_else(|| t.get("task_id"))
        .and_then(|v| v.as_str())?
        .to_owned();
    let approvals = t
        .get("pending_approvals")
        .or_else(|| val.get("approvals"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    Some(TaskApprovalSummary {
                        approval_id: a
                            .get("approval_id")
                            .or_else(|| a.get("id"))
                            .and_then(|v| v.as_str())?
                            .to_owned(),
                        task_id: id.clone(),
                        action_type: a
                            .get("action_type")
                            .or_else(|| a.get("summary"))
                            .or_else(|| a.get("tool"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("approval")
                            .to_owned(),
                        status: a
                            .get("status")
                            .or_else(|| a.get("decision"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("PENDING")
                            .to_owned(),
                        request_sha256: a
                            .get("requestSha256")
                            .or_else(|| a.get("request_sha256"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        record_version: parse_i64_or_str(a, "recordVersion", "record_version")
                            .unwrap_or(1),
                        goal_revision: parse_i64_or_str(a, "goalRevision", "goal_revision")
                            .unwrap_or(1),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(TaskDetailSnapshot {
        id,
        goal: t
            .get("goalText")
            .or_else(|| t.get("goal"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned(),
        state: t
            .get("state")
            .or_else(|| t.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN")
            .to_owned(),
        profile: t
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .to_owned(),
        model: t
            .get("model")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        goal_revision: parse_i64_or_str(t, "goalRevision", "goal_revision").unwrap_or(1),
        deadline_at: t
            .get("deadlineAt")
            .or_else(|| t.get("deadline_at"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        output_summary: t
            .get("output_summary")
            .or_else(|| val.pointer("/run/result"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        error: t
            .get("error")
            .or_else(|| val.pointer("/run/errorCode"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        pending_approvals: approvals,
    })
}

pub fn apply_console_subtab_payload(ws: &mut ProductWorkspaceState, sub: ConsoleSubTab, raw: &str) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return;
    };
    let arr_of = |keys: &[&str]| -> Vec<serde_json::Value> {
        for k in keys {
            if let Some(a) = val.get(*k).and_then(|v| v.as_array()) {
                return a.clone();
            }
        }
        val.as_array().cloned().unwrap_or_default()
    };

    match sub {
        ConsoleSubTab::Tasks => {
            ws.console_tasks = parse_console_tasks_json(raw);
            ws.console_tasks_next_cursor = val
                .get("next_cursor")
                .or_else(|| val.get("nextCursor"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
        }
        ConsoleSubTab::Memory => {
            ws.memory_consents = arr_of(&["consents", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let scope = v
                        .get("recipient")
                        .or_else(|| v.get("scope"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    Some(MemoryConsentItem {
                        id: v
                            .get("id")
                            .and_then(|x| x.as_str())
                            .unwrap_or(&scope)
                            .to_owned(),
                        scope,
                        granted: v
                            .get("granted")
                            .or_else(|| v.get("active"))
                            .and_then(|x| x.as_bool())
                            .unwrap_or(true),
                        updated_at: v
                            .get("updated_at")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                    })
                })
                .collect();
            let mems = arr_of(&["memories", "memory_items"]);
            if !mems.is_empty() {
                ws.memory_items = mems
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("id")
                            .or_else(|| v.get("memory_id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        Some(MemoryItem {
                            id,
                            namespace: v
                                .get("namespace")
                                .and_then(|x| x.as_str())
                                .unwrap_or("default")
                                .to_owned(),
                            key: v
                                .get("key")
                                .and_then(|x| x.as_str())
                                .unwrap_or("entry")
                                .to_owned(),
                            value_preview: v
                                .get("value")
                                .or_else(|| v.get("content"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .chars()
                                .take(160)
                                .collect(),
                            classification: v
                                .get("classification")
                                .and_then(|x| x.as_str())
                                .unwrap_or("internal")
                                .to_owned(),
                            status: v
                                .get("status")
                                .and_then(|x| x.as_str())
                                .unwrap_or("active")
                                .to_owned(),
                            version: v.get("version").and_then(|x| x.as_i64()).unwrap_or(1),
                        })
                    })
                    .collect();
            }
        }
        ConsoleSubTab::Browser => {
            ws.browser_sessions = arr_of(&["sessions", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let sid = v
                        .get("session_id")
                        .or_else(|| v.get("sessionId"))
                        .or_else(|| v.get("id"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    Some(BrowserSessionItem {
                        session_id: sid,
                        task_id: v
                            .get("task_id")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        status: v
                            .get("status")
                            .or_else(|| v.get("state"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("OPEN")
                            .to_owned(),
                        current_url: v
                            .get("current_url")
                            .or_else(|| v.get("url"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        takeover_active: v
                            .get("takeover_active")
                            .and_then(|x| x.as_bool())
                            .unwrap_or(false),
                    })
                })
                .collect();
        }
        ConsoleSubTab::Automation => {
            if val.get("campaigns").is_some() || val.get("items").is_some() {
                ws.campaigns = arr_of(&["campaigns", "items"])
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("id")
                            .or_else(|| v.get("campaign_id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        Some(CampaignItem {
                            id: id.clone(),
                            name: v
                                .get("name")
                                .or_else(|| v.get("title"))
                                .and_then(|x| x.as_str())
                                .unwrap_or(&id)
                                .to_owned(),
                            status: v
                                .get("status")
                                .or_else(|| v.get("state"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("ACTIVE")
                                .to_owned(),
                            progress: v
                                .get("progress")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                        })
                    })
                    .collect();
            }
            let bindings = arr_of(&["bindings"]);
            if !bindings.is_empty() {
                ws.notification_bindings = bindings
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("id")
                            .or_else(|| v.get("binding_id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        Some(NotificationBindingItem {
                            id,
                            channel_type: v
                                .get("channel_type")
                                .or_else(|| v.get("channel"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("webhook")
                                .to_owned(),
                            target: v
                                .get("target")
                                .or_else(|| v.get("destination"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true),
                        })
                    })
                    .collect();
            }
            let outbox = arr_of(&["notifications", "outbox"]);
            if !outbox.is_empty() {
                ws.notification_outbox = outbox
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("id")
                            .or_else(|| v.get("intentId"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        let status = if v
                            .get("readAt")
                            .and_then(|x| x.as_str())
                            .is_some_and(|s| !s.is_empty())
                        {
                            "READ".to_owned()
                        } else {
                            v.get("status")
                                .or_else(|| v.get("deliveryStatus"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("PENDING")
                                .to_owned()
                        };
                        Some(NotificationOutboxItem {
                            id,
                            channel_type: v
                                .get("channel")
                                .or_else(|| v.get("channelType"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("webhook")
                                .to_owned(),
                            status,
                            summary: v
                                .get("title")
                                .or_else(|| v.get("summaryText"))
                                .or_else(|| v.get("body"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            created_at: v
                                .get("created_at")
                                .or_else(|| v.get("createdAt"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                        })
                    })
                    .collect();
            }
        }
        ConsoleSubTab::Device => {
            ws.device_sessions = arr_of(&["devices", "sessions", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let id = v
                        .get("device_id")
                        .or_else(|| v.get("deviceId"))
                        .or_else(|| v.get("id"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    Some(DeviceSessionItem {
                        session_id: id.clone(),
                        device_name: v
                            .get("name")
                            .or_else(|| v.get("device_name"))
                            .and_then(|x| x.as_str())
                            .unwrap_or(&id)
                            .to_owned(),
                        status: v
                            .get("status")
                            .and_then(|x| x.as_str())
                            .unwrap_or("PAIRED")
                            .to_owned(),
                        consent_granted: v
                            .get("consent_granted")
                            .and_then(|x| x.as_bool())
                            .unwrap_or(false),
                        paused: v.get("paused").and_then(|x| x.as_bool()).unwrap_or(false),
                    })
                })
                .collect();
        }
        ConsoleSubTab::Extraction => {
            ws.extraction_records = arr_of(&["artifacts", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let id = v
                        .get("artifact_id")
                        .or_else(|| v.get("id"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    Some(ExtractionRecordItem {
                        extraction_id: id,
                        url: v
                            .get("url")
                            .or_else(|| v.get("source_url"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        status: v
                            .get("status")
                            .and_then(|x| x.as_str())
                            .unwrap_or("ADMITTED")
                            .to_owned(),
                        summary: v
                            .get("summary")
                            .or_else(|| v.get("title"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        created_at: v
                            .get("createdAt")
                            .or_else(|| v.get("created_at"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                    })
                })
                .collect();
        }
        ConsoleSubTab::Artifacts => {
            ws.generated_artifacts = arr_of(&["artifacts", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let id = v
                        .get("artifactId")
                        .or_else(|| v.get("artifact_id"))
                        .or_else(|| v.get("id"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    Some(GeneratedArtifactItem {
                        id: id.clone(),
                        title: v
                            .get("title")
                            .or_else(|| v.get("fileName"))
                            .or_else(|| v.get("filename"))
                            .and_then(|x| x.as_str())
                            .unwrap_or(&id)
                            .to_owned(),
                        kind: v
                            .get("kind")
                            .or_else(|| v.get("format"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("markdown")
                            .to_owned(),
                        status: v
                            .get("status")
                            .and_then(|x| x.as_str())
                            .unwrap_or("READY")
                            .to_owned(),
                        version: v.get("version").and_then(|x| x.as_i64()).unwrap_or(1),
                        created_at: v
                            .get("createdAt")
                            .or_else(|| v.get("created_at"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        sha256: v
                            .get("sha256")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        byte_size: v
                            .get("byteSize")
                            .or_else(|| v.get("byte_size"))
                            .and_then(|x| x.as_u64())
                            .unwrap_or(0),
                        mime_type: v
                            .get("mimeType")
                            .or_else(|| v.get("mime_type"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                    })
                })
                .collect();
        }
        ConsoleSubTab::Connectors => {
            let is_x_status = val.get("ui_contract_version").and_then(|x| x.as_str())
                == Some("x-connector-ui-v2");
            if is_x_status {
                ws.x_providers = arr_of(&["providers"])
                    .into_iter()
                    .take(16)
                    .filter_map(|v| {
                        let pid = v.get("provider_id").and_then(|x| x.as_str())?.to_owned();
                        let conn = v.get("connection");
                        let perm = v.get("permission");
                        let opt_str = |obj: Option<&serde_json::Value>, key: &str| {
                            obj.and_then(|o| o.get(key))
                                .and_then(|x| x.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned)
                        };
                        let allowed_hosts = perm
                            .and_then(|p| p.get("allowed_hosts"))
                            .and_then(|x| x.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|h| h.as_str().map(ToOwned::to_owned))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        Some(XProviderStatusItem {
                            provider_id: pid,
                            registered: v
                                .get("registered")
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            available: v
                                .get("available")
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
                            connection_state: opt_str(conn, "state")
                                .unwrap_or_else(|| "disconnected".to_owned()),
                            connected_account_id: opt_str(conn, "connected_account_id"),
                            connected_username: opt_str(conn, "connected_username"),
                            credential_version: conn
                                .and_then(|c| c.get("credential_version"))
                                .and_then(|x| x.as_i64())
                                .unwrap_or(0),
                            session_mode: opt_str(conn, "session_mode")
                                .unwrap_or_else(|| "shared_serialized".to_owned()),
                            read_enabled: conn
                                .and_then(|c| c.get("read_enabled"))
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            write_enabled: conn
                                .and_then(|c| c.get("write_enabled"))
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            last_validated_at: opt_str(conn, "last_validated_at"),
                            reason_code: opt_str(conn, "reason_code"),
                            permission_status: opt_str(perm, "status")
                                .unwrap_or_else(|| "missing".to_owned()),
                            permission_read_allowed: perm
                                .and_then(|p| p.get("read_allowed"))
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            permission_write_allowed: perm
                                .and_then(|p| p.get("write_allowed"))
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            permission_purpose: opt_str(perm, "purpose"),
                            permission_policy_revision: perm
                                .and_then(|p| p.get("policy_revision"))
                                .and_then(|x| x.as_i64()),
                            permission_allowed_hosts: allowed_hosts,
                            permission_expires_at: opt_str(perm, "expires_at"),
                        })
                    })
                    .collect();
                ws.x_monitors = arr_of(&["monitors"])
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let sid = v
                            .get("subscription_id")
                            .or_else(|| v.get("id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        Some(XMonitorItem {
                            subscription_id: sid,
                            transport: v
                                .get("transport")
                                .and_then(|x| x.as_str())
                                .unwrap_or("x_twifork_poll")
                                .to_owned(),
                            monitor_kind: v
                                .get("monitor_kind")
                                .and_then(|x| x.as_str())
                                .unwrap_or("keyword_watch")
                                .to_owned(),
                            query: v
                                .get("query")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            state: v
                                .get("status")
                                .or_else(|| v.get("state"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("active")
                                .to_owned(),
                            interval_s: v
                                .get("interval_s")
                                .and_then(|x| x.as_f64())
                                .map(|f| f.round() as i64)
                                .unwrap_or(60),
                            provider_id: v
                                .get("provider_id")
                                .and_then(|x| x.as_str())
                                .map(ToOwned::to_owned),
                        })
                    })
                    .collect();
                return;
            }
            ws.connectors = arr_of(&["providers", "connectors", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let id = v
                        .get("providerId")
                        .or_else(|| v.get("provider_id"))
                        .or_else(|| v.get("id"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    let conn_status = v
                        .get("connection")
                        .and_then(|c| c.get("status"))
                        .and_then(|x| x.as_str());
                    let lifecycle_state = v
                        .get("lifecycleState")
                        .or_else(|| v.get("lifecycle_state"))
                        .and_then(|x| x.as_str());
                    let status = conn_status
                        .or_else(|| v.get("status").and_then(|x| x.as_str()))
                        .or(lifecycle_state)
                        .unwrap_or("staged")
                        .to_owned();
                    let enabled = v
                        .get("enabled")
                        .and_then(|x| x.as_bool())
                        .unwrap_or_else(|| {
                            lifecycle_state == Some("published") || status == "active"
                        });
                    let auth_mode = v
                        .get("auth_mode")
                        .or_else(|| v.get("authMode"))
                        .and_then(|x| x.as_str())
                        .unwrap_or_else(|| {
                            if v.get("allowedRedirectUris").is_some()
                                || v.get("oauthConfig").is_some()
                                || v.get("oauth_config").is_some()
                            {
                                "oauth2"
                            } else {
                                "api_key"
                            }
                        })
                        .to_owned();
                    Some(ConnectorItem {
                        id: id.clone(),
                        name: v
                            .get("displayName")
                            .or_else(|| v.get("display_name"))
                            .or_else(|| v.get("name"))
                            .and_then(|x| x.as_str())
                            .unwrap_or(&id)
                            .to_owned(),
                        connector_type: v
                            .get("adapterKind")
                            .or_else(|| v.get("connector_type"))
                            .or_else(|| v.get("kind"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("http")
                            .to_owned(),
                        status,
                        enabled,
                        auth_mode,
                    })
                })
                .collect();
        }
        ConsoleSubTab::Intelligence => {
            ws.intelligence_reports = arr_of(&["analyses", "mappings", "items"])
                .into_iter()
                .take(100)
                .filter_map(|v| {
                    let id = v
                        .get("id")
                        .or_else(|| v.get("analysis_id"))
                        .and_then(|x| x.as_str())?
                        .to_owned();
                    Some(IntelligenceReportItem {
                        id: id.clone(),
                        title: v
                            .get("title")
                            .or_else(|| v.get("topic"))
                            .and_then(|x| x.as_str())
                            .unwrap_or(&id)
                            .to_owned(),
                        severity: v
                            .get("severity")
                            .and_then(|x| x.as_str())
                            .unwrap_or("info")
                            .to_owned(),
                        status: v
                            .get("status")
                            .and_then(|x| x.as_str())
                            .unwrap_or("completed")
                            .to_owned(),
                        summary: v
                            .get("summary")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_owned(),
                    })
                })
                .collect();
            let radar = arr_of(&["radar", "plans"]);
            if !radar.is_empty() {
                ws.radar_items = radar
                    .into_iter()
                    .take(50)
                    .filter_map(|v| {
                        let id = v.get("id").and_then(|x| x.as_str())?.to_owned();
                        Some(RadarItem {
                            id: id.clone(),
                            topic: v
                                .get("topic")
                                .and_then(|x| x.as_str())
                                .unwrap_or(&id)
                                .to_owned(),
                            score: v
                                .get("score")
                                .map(|x| x.to_string())
                                .unwrap_or_else(|| "-".to_owned()),
                            status: v
                                .get("status")
                                .and_then(|x| x.as_str())
                                .unwrap_or("active")
                                .to_owned(),
                        })
                    })
                    .collect();
            }
        }
        ConsoleSubTab::Events => {
            ws.event_subscriptions =
                arr_of(&["subscriptions", "items"])
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("subscriptionId")
                            .or_else(|| v.get("subscription_id"))
                            .or_else(|| v.get("id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        let event_types = v
                            .get("eventTypes")
                            .or_else(|| v.get("event_types"))
                            .and_then(|x| x.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|e| e.as_str().map(ToOwned::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        Some(EventSubscriptionItem {
                            id,
                            target_url: v
                                .get("displayHint")
                                .or_else(|| v.get("providerStableIdentity"))
                                .or_else(|| v.get("target_url"))
                                .or_else(|| v.get("url"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            event_types,
                            enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or_else(
                                || v.get("status").and_then(|x| x.as_str()) != Some("paused"),
                            ),
                            status: v
                                .get("status")
                                .or_else(|| v.get("state"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("active")
                                .to_owned(),
                        })
                    })
                    .collect();
            let dels = arr_of(&["deliveries"]);
            if !dels.is_empty() {
                ws.event_deliveries = dels
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        Some(EventDeliveryItem {
                            id: v.get("id").and_then(|x| x.as_str())?.to_owned(),
                            subscription_id: v
                                .get("subscription_id")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            event_type: v
                                .get("event_type")
                                .and_then(|x| x.as_str())
                                .unwrap_or("event")
                                .to_owned(),
                            status: v
                                .get("status")
                                .and_then(|x| x.as_str())
                                .unwrap_or("delivered")
                                .to_owned(),
                            http_status: v
                                .get("http_status")
                                .and_then(|x| x.as_u64())
                                .and_then(|n| u16::try_from(n).ok()),
                            created_at: v
                                .get("created_at")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                        })
                    })
                    .collect();
            }
        }
        ConsoleSubTab::Development => {
            if val.get("cycles").is_none() || val.get("projects").is_some() {
                ws.dev_projects = arr_of(&["projects", "items"])
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("projectId")
                            .or_else(|| v.get("project_id"))
                            .or_else(|| v.get("id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        Some(DevProjectItem {
                            id: id.clone(),
                            name: v
                                .get("name")
                                .and_then(|x| x.as_str())
                                .unwrap_or(&id)
                                .to_owned(),
                            repo_url: v
                                .get("repository")
                                .or_else(|| v.get("repo_url"))
                                .or_else(|| v.get("repository_url"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            status: v
                                .get("status")
                                .and_then(|x| x.as_str())
                                .unwrap_or("active")
                                .to_owned(),
                        })
                    })
                    .collect();
            }
            let cycs = arr_of(&["cycles"]);
            if !cycs.is_empty() {
                ws.dev_cycles = cycs
                    .into_iter()
                    .take(100)
                    .filter_map(|v| {
                        let id = v
                            .get("cycle_id")
                            .or_else(|| v.get("id"))
                            .and_then(|x| x.as_str())?
                            .to_owned();
                        Some(DevCycleItem {
                            id,
                            project_id: v
                                .get("project_id")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            status: v
                                .get("status")
                                .and_then(|x| x.as_str())
                                .unwrap_or("running")
                                .to_owned(),
                            summary: v
                                .get("summary")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                        })
                    })
                    .collect();
            }
        }
    }
}

#[cfg(test)]
mod x_connector_ui_tests {
    use super::*;
    use client_core::product_workspace::{ConsoleSubTab, XHandoffActiveState};

    #[test]
    fn x_connector_status_hydrates_renders_and_purges_cleanly() {
        let mut ws = ProductWorkspaceState {
            active_console_sub_tab: ConsoleSubTab::Connectors,
            ..Default::default()
        };
        let payload = serde_json::json!({
            "ui_contract_version": "x-connector-ui-v2",
            "providers": [
                {
                    "provider_id": "twifork",
                    "registered": true,
                    "available": true,
                    "enabled": true,
                    "connection": {
                        "state": "connected_read_only",
                        "connected_account_id": "90001001",
                        "connected_username": "r19_user",
                        "credential_version": 3,
                        "session_mode": "shared_serialized",
                        "read_enabled": true,
                        "write_enabled": false,
                        "last_validated_at": "2026-12-10T17:00:00Z"
                    },
                    "permission": {
                        "status": "active",
                        "read_allowed": true,
                        "write_allowed": false,
                        "purpose": "chat",
                        "policy_revision": 2,
                        "allowed_hosts": ["x.com", "api.x.com"],
                        "expires_at": "2027-01-01T00:00:00Z"
                    }
                },
                {
                    "provider_id": "twscrape",
                    "registered": true,
                    "available": true,
                    "enabled": false,
                    "connection": {
                        "state": "needs_reauth",
                        "reason_code": "session_expired"
                    },
                    "permission": {
                        "status": "missing",
                        "read_allowed": false,
                        "write_allowed": false
                    }
                },
                {
                    "provider_id": "official_x_api",
                    "registered": true,
                    "available": true,
                    "enabled": true,
                    "connection": {
                        "state": "disconnected"
                    },
                    "permission": {
                        "status": "not_required",
                        "read_allowed": true,
                        "write_allowed": false
                    }
                }
            ],
            "monitors": [
                {
                    "subscription_id": "sub_x_01",
                    "transport": "x_twifork_poll",
                    "monitor_kind": "keyword_watch",
                    "query": "aiagent-r19",
                    "status": "paused",
                    "interval_s": 60.0
                }
            ]
        })
        .to_string();

        apply_console_subtab_payload(&mut ws, ConsoleSubTab::Connectors, &payload);
        assert_eq!(ws.x_providers.len(), 3);
        assert_eq!(
            ws.x_providers[0].connected_account_id.as_deref(),
            Some("90001001")
        );
        assert_eq!(
            ws.x_providers[0].connected_username.as_deref(),
            Some("r19_user")
        );
        assert_eq!(ws.x_providers[0].credential_version, 3);
        assert_eq!(ws.x_providers[0].permission_status, "active");
        assert_eq!(
            ws.x_providers[0].permission_allowed_hosts,
            vec!["x.com", "api.x.com"]
        );
        assert_eq!(ws.x_monitors.len(), 1);
        assert_eq!(ws.x_monitors[0].subscription_id, "sub_x_01");
        assert_eq!(ws.x_monitors[0].state, "paused");

        ws.x_active_handoff = Some(XHandoffActiveState {
            handoff_id: "xhnd_live_1".to_owned(),
            provider_id: "twifork".to_owned(),
            login_url: "https://x.com/i/flow/login".to_owned(),
            browser_session_id: Some("bs_live_1".to_owned()),
            state: "waiting_user_login".to_owned(),
            expires_at: "2026-12-10T18:00:00Z".to_owned(),
        });

        let html = render_connectors_subtab(&ws);
        assert!(html.contains("id=\"v8-x-connector-section\""));
        assert!(html.contains("data-x-provider-id=\"twifork\""));
        assert!(html.contains("data-x-provider-id=\"twscrape\""));
        assert!(html.contains("data-x-provider-id=\"official_x_api\""));
        assert!(html.contains("@r19_user (90001001)"));
        assert!(html.contains("Cred v3"));
        assert!(html.contains("x.com, api.x.com"));
        assert!(html.contains("data-ws-action=\"x_provider_disable\""));
        assert!(html.contains("data-ws-action=\"x_provider_enable\""));
        assert!(html.contains("data-ws-action=\"x_handoff_start\""));
        assert!(html.contains("data-ws-action=\"x_handoff_complete\""));
        assert!(html.contains("data-ws-action=\"x_handoff_abort\""));
        assert!(html.contains("data-ws-action=\"x_disconnect\""));
        assert!(html.contains("id=\"v8-x-monitor-create-form\""));
        assert!(html.contains("data-ws-action=\"x_monitor_pause\""));
        assert!(html.contains("data-ws-action=\"x_monitor_resume\""));
        assert!(html.contains("data-ws-action=\"x_monitor_stop\""));
        assert!(!html.contains("target=\"_blank\""));
        assert!(
            html.contains(
                "data-ws-action=\"x_handoff_open_takeover\" data-target-id=\"bs_live_1\""
            )
        );
        assert!(html.contains(
            "data-ws-action=\"connector_oauth_start\" data-target-id=\"official_x_api\""
        ));
        assert!(
            !html.contains("data-ws-action=\"x_handoff_start\" data-target-id=\"official_x_api\"")
        );
        // Zero raw cookie input field
        assert!(!html.contains("auth_token"));
        assert!(!html.contains("ct0"));

        // Ensure javascript: URL in login_url is never rendered as an anchor href
        ws.x_active_handoff.as_mut().unwrap().login_url = "javascript:alert(1)".to_owned();
        let xss_html = render_connectors_subtab(&ws);
        assert!(!xss_html.contains("href=\"javascript:"));

        // Ensure purge clears all tenant-scoped X Connector state
        ws.purge();
        assert!(ws.x_providers.is_empty());
        assert!(ws.x_monitors.is_empty());
        assert!(ws.x_active_handoff.is_none());
    }

    #[test]
    fn r12_artifacts_subtab_renders_sandbox_iframe_composer_lineage_compare_repair_and_errors() {
        let mut ws = ProductWorkspaceState {
            active_console_sub_tab: ConsoleSubTab::Artifacts,
            ..Default::default()
        };
        ws.selected_artifact_id = Some("art-v2".into());
        ws.generated_artifacts.push(GeneratedArtifactItem {
            id: "art-v2".into(),
            title: "report.html".into(),
            kind: "html".into(),
            status: "ready".into(),
            version: 2,
            created_at: "2026-12-12T01:00:00Z".into(),
            sha256: "abcdef1234567890".into(),
            byte_size: 2048,
            mime_type: "text/html".into(),
        });
        ws.selected_artifact_preview =
            Some(client_core::product_workspace::ArtifactPreviewSnapshot {
                artifact_id: "art-v2".into(),
                title: "report.html".into(),
                format: "html".into(),
                mime_type: "text/html".into(),
                preview_kind: "html_sandbox".into(),
                content: "<html><body><h1>Report</h1><script>alert(1)</script></body></html>"
                    .into(),
                download_url: Some("/v1/artifacts/generated/art-v2/download".into()),
                version: 2,
                sha256: "abcdef1234567890".into(),
            });
        ws.artifact_versions = vec![
            client_core::product_workspace::ArtifactVersionItem {
                artifact_id: "art-v1".into(),
                version: 1,
                parent_artifact_id: None,
                file_name: "report.html".into(),
                sha256: "1111222233334444".into(),
                byte_size: 1800,
                status: "ready".into(),
                summary: "v1".into(),
                created_at: "2026-12-12T00:30:00Z".into(),
                is_active: false,
            },
            client_core::product_workspace::ArtifactVersionItem {
                artifact_id: "art-v2".into(),
                version: 2,
                parent_artifact_id: Some("art-v1".into()),
                file_name: "report.html".into(),
                sha256: "abcdef1234567890".into(),
                byte_size: 2048,
                status: "ready".into(),
                summary: "v2".into(),
                created_at: "2026-12-12T01:00:00Z".into(),
                is_active: true,
            },
        ];
        ws.selected_artifact_repair_state = Some(
            client_core::product_workspace::ArtifactRepairStateSnapshot {
                status: "repaired".into(),
                rounds_attempted: 1,
                repaired: true,
                rolled_back: false,
                original_defect_count: 2,
                final_defect_count: 0,
                defects_fixed: 2,
                rejected_count: 0,
                passed: true,
                defects: vec![],
            },
        );
        ws.selected_artifact_comparison =
            Some(client_core::product_workspace::ArtifactComparisonSnapshot {
                base_artifact_id: "art-v2".into(),
                base_version: 2,
                other_artifact_id: "art-v1".into(),
                other_version: 1,
                same_version_group: true,
                sha256_changed: true,
                byte_size_delta: -248,
                title_changed: true,
                base_title: "Report v2".into(),
                other_title: "Report v1".into(),
                added_elements: vec!["section:2".into()],
                changed_elements: vec!["section:1".into()],
                removed_elements: vec![],
                base_passed: true,
                other_passed: true,
                defect_count_delta: 0,
            });
        ws.artifact_job_progress = Some(client_core::product_workspace::ArtifactJobProgress {
            job_id: Some("job-42".into()),
            operation: "revise".into(),
            status: "running".into(),
            progress_label: "Revising section 1...".into(),
            cancellable: true,
        });
        ws.artifact_error_detail = Some(client_core::product_workspace::ArtifactErrorDetail {
            code: "REVISION_NO_EFFECTIVE_CHANGE".into(),
            message: "zero effective changes".into(),
            retryable: false,
            fields: vec![],
        });

        let html = render_artifacts_subtab(&ws);
        // Sandboxed iframe with empty sandbox="" attribute and escaped srcdoc
        assert!(html.contains("id=\"v8-artifact-sandbox-frame\""));
        assert!(html.contains("sandbox=\"\""));
        assert!(html.contains("srcdoc=\"&lt;html&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        // Download link
        assert!(html.contains("/v1/artifacts/generated/art-v2/download"));
        // Targeted revision composer controls
        assert!(html.contains("id=\"v8-artifact-revise-scope\""));
        assert!(html.contains("id=\"v8-artifact-revise-index\""));
        assert!(html.contains("id=\"v8-artifact-revise-sheet\""));
        assert!(html.contains("id=\"v8-artifact-revise-cell\""));
        assert!(html.contains("id=\"v8-artifact-revise-title\""));
        assert!(html.contains("id=\"v8-artifact-revise-content\""));
        // Version history, compare, and rollback controls
        assert!(html.contains("id=\"v8-artifact-versions-card\""));
        assert!(html.contains("data-ws-action=\"artifact_compare\""));
        assert!(html.contains("data-ws-action=\"artifact_rollback\""));
        assert!(html.contains("id=\"v8-artifact-compare-card\""));
        assert!(html.contains("section:2"));
        assert!(html.contains("section:1"));
        // Repair state, progress + cancel, and structured error banner
        assert!(html.contains("id=\"v8-artifact-repair-state\""));
        assert!(html.contains("Defects Fixed: 2"));
        assert!(html.contains("id=\"v8-artifact-progress-banner\""));
        assert!(html.contains("data-ws-action=\"artifact_cancel_job\""));
        assert!(html.contains("id=\"v8-artifact-error-banner\""));
        assert!(html.contains("REVISION_NO_EFFECTIVE_CHANGE"));
    }
}
