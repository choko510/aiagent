use client_app_desktop::activity_panel::{
    ActivityPanelState, WatchPanelItem, project_desktop_workspace_hub_from_activity,
    render_workspace_hub_activity_section,
};
use client_app_desktop::artifact_panel::{
    ArtifactPanelItem, ArtifactPanelState, project_artifact_safely, render_artifact_panel,
    render_workspace_hub_handoff_section,
};
use client_app_desktop::device_panel::render_workspace_hub_dev_and_device_section;
use client_render_egui::encode_rgba_png;
use client_theme::ProtectedShellInvariants;
use client_view_model::{
    ArtifactHandoffVm, ConnectorOAuthState, ConnectorQuotaVm, DevCycleEvidenceVm,
    ExecutionTargetKind, IntegrationsJourneyVm, MemoryApprovalVm, TelegramLinkVm,
    WorkspaceHubInput, WorkspaceHubSection, WorkspaceHubViewModel, WorkspaceLocale,
    WorkspacePlatform,
};
use egui::{Context, RawInput};

#[test]
fn desktop_artifact_panel_renders_real_png_texture_and_bounded_corrupt_error() {
    let png_bytes = encode_rgba_png(4, 3, &[180u8; 4 * 3 * 4]);
    let projection_ok = project_artifact_safely(
        "diagram.png",
        "image/png",
        &png_bytes,
        png_bytes.len() as u64,
        1024 * 1024,
        Some("sha256-ok"),
    );

    let state = ArtifactPanelState {
        artifacts: vec![ArtifactPanelItem {
            artifact_id: "art-png-ok".to_string(),
            file_name: "diagram.png".to_string(),
            mime_type: "image/png".to_string(),
            byte_length: png_bytes.len() as u64,
            sha256: Some("sha256-ok".to_string()),
            projection: Some(projection_ok),
        }],
        selected_artifact_id: Some("art-png-ok".to_string()),
        locale_ja: true,
        ..ArtifactPanelState::default()
    };
    state.register_image_bytes("art-png-ok", png_bytes);

    let ctx = Context::default();
    let invariants = ProtectedShellInvariants::default();
    let mut tel_ok = None;
    let mut full = ctx.run_ui(RawInput::default(), |ui| {
        tel_ok = Some(render_artifact_panel(ui, &state, &invariants));
    });
    assert!(
        !full.textures_delta.set.is_empty(),
        "real PNG artifact must upload a TextureHandle delta"
    );
    full.textures_delta.clear();
    let tel_ok = tel_ok.unwrap();
    assert_eq!(tel_ok.rendered_image_texture_count, 1);
    assert_eq!(tel_ok.image_error_count, 0);

    // Corrupt image bytes produce bounded localized error without panicking
    state.register_image_bytes("art-png-ok", b"corrupt-bytes".to_vec());
    let mut tel_bad = None;
    let mut full2 = ctx.run_ui(RawInput::default(), |ui| {
        tel_bad = Some(render_artifact_panel(ui, &state, &invariants));
    });
    full2.textures_delta.clear();
    let tel_bad = tel_bad.unwrap();
    assert_eq!(tel_bad.rendered_image_texture_count, 0);
    assert_eq!(tel_bad.image_error_count, 1);
}

#[test]
fn desktop_panels_consume_shared_workspace_hub_view_model_in_ja_and_en() {
    let activity_state = ActivityPanelState {
        watches: vec![WatchPanelItem {
            watch_id: "w-desk-1".to_string(),
            title: "Build Monitor".to_string(),
            status: "ACTIVE".to_string(),
            interval_seconds: Some(60),
            updated_at: Some("2026-12-15T04:00:00Z".to_string()),
        }],
        ..ActivityPanelState::default()
    };

    let input = WorkspaceHubInput {
        active_section: WorkspaceHubSection::DevelopmentExecution,
        memory_approvals: vec![MemoryApprovalVm {
            consent_id: "mc-1".to_string(),
            memory_key: "pref.locale".to_string(),
            scope: "user".to_string(),
            proposed_summary: "ja".to_string(),
            status: "PENDING".to_string(),
            requires_explicit_approval: true,
        }],
        integrations: IntegrationsJourneyVm {
            telegram: TelegramLinkVm {
                linked: true,
                bot_username: Some("@serein_bot".to_string()),
                chat_label: Some("Main".to_string()),
                status: "linked".to_string(),
                pending_code_expires_at: None,
            },
            connectors: vec![ConnectorQuotaVm {
                connector_id: "conn-1".to_string(),
                provider: "github".to_string(),
                display_name: "GitHub".to_string(),
                oauth_state: ConnectorOAuthState::Connected,
                quota_used: 120,
                quota_limit: Some(5000),
                quota_reset_at: None,
                degraded_reason: None,
            }],
        },
        dev_cycles: vec![DevCycleEvidenceVm {
            project_id: "proj-win".to_string(),
            cycle_id: "cyc-1".to_string(),
            status: "verified".to_string(),
            test_summary: "25 passed".to_string(),
            review_summary: "approved".to_string(),
            performance_summary: "p95 18ms".to_string(),
            ntlint_summary: "0 errors".to_string(),
            scip_summary: "indexed".to_string(),
            evidence_complete: true,
            blocking_issues: Vec::new(),
        }],
        preferred_execution_target: Some(ExecutionTargetKind::LocalWindowsDevice),
        handoff_artifacts: vec![ArtifactHandoffVm {
            artifact_id: "art-1".to_string(),
            file_name: "report.png".to_string(),
            mime_type: "image/png".to_string(),
            byte_length: 1024,
            preview_kind: "image".to_string(),
            handoff_target: Some("release".to_string()),
            handoff_status: "ready".to_string(),
            requires_confirmation: true,
        }],
        ..WorkspaceHubInput::default()
    };

    for locale in [WorkspaceLocale::Ja, WorkspaceLocale::En] {
        let vm: WorkspaceHubViewModel =
            project_desktop_workspace_hub_from_activity(&activity_state, input.clone(), locale);
        assert_eq!(vm.platform, WorkspacePlatform::DesktopWindows);
        assert!(
            vm.development_execution
                .device_execution
                .local_execution_allowed
        );
        assert_eq!(vm.autonomy.watches.len(), 1);

        let ctx = Context::default();
        let invariants = ProtectedShellInvariants::default();
        let mut full = ctx.run_ui(RawInput::default(), |ui| {
            let _ = render_workspace_hub_activity_section(ui, &vm, &invariants);
            let _ = render_workspace_hub_dev_and_device_section(ui, &vm, &invariants);
            let _ = render_workspace_hub_handoff_section(ui, &vm, &invariants);
        });
        full.textures_delta.clear();
    }
}
