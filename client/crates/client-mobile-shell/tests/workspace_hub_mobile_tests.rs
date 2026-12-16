use client_mobile_shell::navigation::{
    MIN_ANDROID_TAP_TARGET_DP, MIN_IOS_TAP_TARGET_PT, MobilePlatform,
    workspace_hub_navigation_entries,
};
use client_mobile_shell::parity::{
    MOBILE_PARITY_ALLOWED_WEB_ACTIONS, MobileParityAction, MobileParityState,
};
use client_view_model::{
    ExecutionTargetKind, WorkspaceActionState, WorkspaceHubAction, WorkspaceHubSection,
    WorkspaceLocale, WorkspacePlatform,
};

#[test]
fn mobile_workspace_hub_nav_enforces_ios_and_android_tap_target_floors() {
    let ios_ja = workspace_hub_navigation_entries(MobilePlatform::Ios, WorkspaceLocale::Ja)
        .expect("iOS nav entries must pass 44pt floor");
    assert_eq!(ios_ja.len(), 4);
    assert!(
        ios_ja
            .iter()
            .all(|e| e.tap_target.height >= MIN_IOS_TAP_TARGET_PT)
    );
    assert!(ios_ja.iter().any(|e| e.label.contains("ゴール")));

    let android_en = workspace_hub_navigation_entries(MobilePlatform::Android, WorkspaceLocale::En)
        .expect("Android nav entries must pass 48dp floor");
    assert_eq!(android_en.len(), 4);
    assert!(
        android_en
            .iter()
            .all(|e| e.tap_target.height >= MIN_ANDROID_TAP_TARGET_DP)
    );
    assert!(android_en.iter().any(|e| e.label.contains("Telegram")));
}

#[test]
fn mobile_parity_dispatches_shared_workspace_hub_without_fake_success_or_local_pc_exec() {
    assert!(MOBILE_PARITY_ALLOWED_WEB_ACTIONS.contains(&"workspace_hub_dispatch"));
    let mut state = MobileParityState::new(7);

    // Switch locale & section
    let out = state.dispatch(MobileParityAction::WorkspaceHubSetLocale {
        locale: WorkspaceLocale::Ja,
    });
    assert!(out.accepted);
    let out = state.dispatch(MobileParityAction::WorkspaceHubSelectSection {
        section: WorkspaceHubSection::DevelopmentExecution,
    });
    assert!(out.accepted);

    // Reject LocalWindowsDevice execution on Android/iOS fail-closed
    for mobile_plat in [WorkspacePlatform::Android, WorkspacePlatform::Ios] {
        let denied = state.dispatch(MobileParityAction::WorkspaceHubDispatch {
            platform: mobile_plat,
            action: WorkspaceHubAction::ExecuteApprovedTask {
                target: ExecutionTargetKind::LocalWindowsDevice,
                device_id: Some("win-1".to_string()),
                task_summary: "Local shell".to_string(),
            },
        });
        assert!(!denied.accepted);
        assert!(denied.requests.is_empty());
        assert!(matches!(
            state.workspace_hub_action_state,
            WorkspaceActionState::Failed { .. }
        ));
    }

    // Approved remote device dispatch emits canonical /v1/devices/* route with PendingServerConfirmation
    let dispatched = state.dispatch(MobileParityAction::WorkspaceHubDispatch {
        platform: WorkspacePlatform::Ios,
        action: WorkspaceHubAction::ExecuteApprovedTask {
            target: ExecutionTargetKind::RemoteApprovedDevice,
            device_id: Some("win-1".to_string()),
            task_summary: "Run diagnostics".to_string(),
        },
    });
    assert!(dispatched.accepted);
    assert_eq!(dispatched.requests.len(), 1);
    assert_eq!(dispatched.requests[0].path, "/v1/devices/route");
    assert!(matches!(
        state.workspace_hub_action_state,
        WorkspaceActionState::PendingServerConfirmation { .. }
    ));

    // Stale session epoch is ignored
    assert!(!state.apply_workspace_hub_response(WorkspacePlatform::Ios, 6, 200, "stale"));
    assert!(matches!(
        state.workspace_hub_action_state,
        WorkspaceActionState::PendingServerConfirmation { .. }
    ));

    // Authoritative 200 confirms action
    assert!(state.apply_workspace_hub_response(
        WorkspacePlatform::Ios,
        7,
        200,
        "Dispatched to win-1"
    ));
    assert_eq!(
        state.workspace_hub_action_state,
        WorkspaceActionState::Confirmed {
            summary: "Dispatched to win-1".to_string()
        }
    );

    let html = state.render_workspace_hub_panel_html(WorkspacePlatform::Ios);
    assert!(html.contains("data-platform=\"ios\""));
    assert!(html.contains("/v1/devices/*"));
    assert!(!html.contains("<script"));
}
