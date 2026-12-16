use client_app_web::WebAppController;
use client_app_web::browser_executor::{
    build_workspace_hub_action_request, build_workspace_hub_domain_get_requests,
};
use client_app_web::workspace_hub::{
    apply_workspace_hub_domain_json, parse_workspace_hub_action_from_dom,
};
use client_core::product_workspace::{DevCycleItem, WorkspaceTab};
use client_core::{Action, Capabilities};
use client_view_model::{
    ExecutionTargetKind, WorkspaceHubAction, WorkspaceHubSection, WorkspaceLocale,
};
use std::collections::BTreeMap;

#[test]
fn b_aud_02_web_section_and_locale_switching_update_rendered_html_and_aria() {
    let mut ctrl = WebAppController::new();
    ctrl.set_authenticated_session(
        "user",
        "acc-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-1"),
    );
    ctrl.state.workspace.active_tab = WorkspaceTab::Console;

    // Default is Autonomy + Ja
    let html_ja = ctrl.render_workspace_body_html();
    assert!(html_ja.contains("data-active-section=\"autonomy\""));
    assert!(html_ja.contains("id=\"v8-hub-tab-autonomy\""));
    assert!(html_ja.contains("aria-controls=\"v8-hub-panel-autonomy\""));
    assert!(html_ja.contains("aria-labelledby=\"v8-hub-tab-autonomy\""));
    assert!(html_ja.contains("現在のサブタブを再読込"));

    // Switch section to integrations and locale to en
    assert!(ctrl.select_workspace_hub_section_str("integrations"));
    assert_eq!(
        ctrl.workspace_hub_section,
        WorkspaceHubSection::Integrations
    );
    assert!(ctrl.set_workspace_hub_locale_str("en"));
    assert_eq!(ctrl.workspace_hub_locale, WorkspaceLocale::En);

    let html_en = ctrl.render_workspace_body_html();
    assert!(html_en.contains("data-active-section=\"integrations\""));
    assert!(html_en.contains("aria-labelledby=\"v8-hub-tab-integrations\""));
    assert!(html_en.contains("Reload Active Subtab"));
    assert!(html_en.contains("data-workspace-hub-action=\"start_telegram_link\""));
}

#[test]
fn b_aud_02_web_action_dispatch_builds_canonical_routes_and_rejects_local_windows_exec() {
    let feedback_action = WorkspaceHubAction::SubmitFeedbackCorrection {
        target_run_id: "task-77".to_string(),
        correction_summary: "Prefer concise Japanese".to_string(),
    };
    let (req, path) = build_workspace_hub_action_request(
        "https://app.example.com",
        Some("csrf-tok"),
        &feedback_action,
    )
    .expect("feedback request should build");
    assert_eq!(path, "/v1/feedback-learning");
    assert_eq!(
        req.plan.headers.get("X-CSRF-Token").map(String::as_str),
        Some("csrf-tok")
    );
    assert!(req.plan.headers.contains_key("Idempotency-Key"));
    let body: serde_json::Value = serde_json::from_str(req.body_json.as_deref().unwrap()).unwrap();
    assert_eq!(body["intent"], "correction");
    assert_eq!(body["scope"], "task");
    assert_eq!(body["scope_id"], "task-77");

    let tg_reqs = build_workspace_hub_domain_get_requests("https://app.example.com").unwrap();
    let paths: Vec<&str> = tg_reqs.iter().map(|(p, _)| *p).collect();
    assert!(paths.contains(&"/v1/goals"));
    assert!(paths.contains(&"/v1/feedback-learning"));
    assert!(paths.contains(&"/v1/channels/telegram/status"));

    // Fail-closed: Web cannot execute on LocalWindowsDevice
    let local_exec = WorkspaceHubAction::ExecuteApprovedTask {
        target: ExecutionTargetKind::LocalWindowsDevice,
        device_id: Some("dev-local".to_string()),
        task_summary: "Run local script".to_string(),
    };
    let err = build_workspace_hub_action_request(
        "https://app.example.com",
        Some("csrf-tok"),
        &local_exec,
    )
    .expect_err("Web must reject local Windows execution");
    assert!(err.contains("LocalWindowsDevice") || err.contains("local") || err.contains("Web"));
}

#[test]
fn b_aud_02_no_fabricated_dev_cycle_summaries_and_logout_purges_domains() {
    let mut ctrl = WebAppController::new();
    ctrl.set_authenticated_session(
        "user",
        "acc-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-1"),
    );
    ctrl.state.workspace.dev_cycles.push(DevCycleItem {
        id: "cyc-err".to_string(),
        project_id: "proj-1".to_string(),
        status: "failed".to_string(),
        summary: "clippy failed".to_string(),
    });
    apply_workspace_hub_domain_json(
        &mut ctrl.workspace_hub_domains,
        "/v1/goals",
        200,
        &serde_json::json!({
            "goals": [{"goal_id": "g-1", "objective": "Verify parity", "state": "active"}]
        }),
    );

    let vm = ctrl.project_workspace_hub();
    assert_eq!(vm.autonomy.goals.len(), 1);
    let cyc = &vm.development_execution.dev_cycles[0];
    assert!(!cyc.evidence_complete);
    assert!(cyc.performance_summary.is_empty());
    assert!(cyc.ntlint_summary.is_empty());
    assert!(cyc.scip_summary.is_empty());
    assert_eq!(cyc.blocking_issues, vec!["clippy failed"]);

    // Logout must purge workspace_hub_domains
    let _ = ctrl.dispatch(Action::LogoutAndPurge {
        reason: Some("user_logout".to_string()),
    });
    assert!(ctrl.workspace_hub_domains.goals.is_empty());

    // Form parsing check
    let mut form = BTreeMap::new();
    form.insert(
        "confirmation_phrase".to_string(),
        "DELETE MY DATA".to_string(),
    );
    let parsed = parse_workspace_hub_action_from_dom("request_privacy_erasure", None, &form)
        .expect("erasure form should parse");
    assert_eq!(
        parsed,
        WorkspaceHubAction::RequestPrivacyErasure {
            confirmation_phrase: "DELETE MY DATA".to_string()
        }
    );
}
