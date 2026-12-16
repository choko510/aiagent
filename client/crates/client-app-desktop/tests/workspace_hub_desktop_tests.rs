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
        let expected_platform = if cfg!(target_os = "windows") {
            WorkspacePlatform::DesktopWindows
        } else {
            WorkspacePlatform::DesktopNonWindows
        };
        assert_eq!(vm.platform, expected_platform);
        assert_eq!(
            vm.development_execution
                .device_execution
                .local_execution_allowed,
            cfg!(target_os = "windows")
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

#[cfg(not(target_os = "windows"))]
#[test]
fn b_aud_06_non_windows_desktop_yields_desktop_non_windows_and_rejects_local_execution() {
    let activity_state = ActivityPanelState::default();
    let vm = project_desktop_workspace_hub_from_activity(
        &activity_state,
        WorkspaceHubInput {
            preferred_execution_target: Some(ExecutionTargetKind::LocalWindowsDevice),
            ..WorkspaceHubInput::default()
        },
        WorkspaceLocale::En,
    );
    assert_eq!(vm.platform, WorkspacePlatform::DesktopNonWindows);
    assert!(!vm.platform.supports_local_device_execution());
    assert!(
        !vm.development_execution
            .device_execution
            .local_execution_allowed
    );
    assert_ne!(
        vm.development_execution.device_execution.execution_target,
        ExecutionTargetKind::LocalWindowsDevice
    );

    let err = client_view_model::WorkspaceHubAction::ExecuteApprovedTask {
        target: ExecutionTargetKind::LocalWindowsDevice,
        device_id: Some("win-dev-1".to_string()),
        task_summary: "Run local task".to_string(),
    }
    .canonical_public_route(vm.platform)
    .unwrap_err();
    assert!(matches!(
        err,
        client_view_model::WorkspaceActionError::PlatformConstraintViolation { .. }
    ));
}

#[cfg(feature = "allow-loopback-http")]
fn spawn_mock_http_server(
    responses: Vec<(String, u16, String, Vec<u8>)>,
) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");
    let handle = std::thread::spawn(move || {
        listener.set_nonblocking(false).expect("blocking listener");
        let max_reqs = responses.len() + 20;
        let _ = listener.set_nonblocking(false);
        for _ in 0..max_reqs {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_text.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            if path == "/__shutdown" {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK
Content-Length: 2

ok",
                );
                break;
            }
            let matched = responses
                .iter()
                .find(|(prefix, _, _, _)| path.starts_with(prefix.as_str()));
            let (status, content_type, body) = match matched {
                Some((_, st, ct, b)) => (*st, ct.as_str(), b.as_slice()),
                None if path == client_transport::routes::ROUTE_AUTH_SESSION => (
                    200,
                    "application/json",
                    br#"{"schemaVersion":"1.0","authenticated":true,"authMode":"bearer","userId":"u-desk"}"#.as_slice(),
                ),
                None if path == client_transport::routes::ROUTE_UI_CHATS
                    || path == client_transport::routes::ROUTE_UI_SPACES =>
                {
                    (200, "application/json", br#"{"schemaVersion":"1.0","items":[]}"#.as_slice())
                }
                None if path.starts_with("/v1/ui/activity") => (
                    200,
                    "application/json",
                    br#"{"schemaVersion":"1.0","filter":"all","badgeCounts":{"pendingApprovals":0,"runningRuns":0,"activeWatches":0},"items":[]}"#.as_slice(),
                ),
                None if path == client_transport::routes::ROUTE_UI_STUDIO_STATE => (
                    200,
                    "application/json",
                    br#"{"schemaVersion":"1.0","activeThemeRelease":null,"activeWidgetReleases":[],"lkgThemeRelease":null,"revocationEpoch":1,"quarantineEvents":[],"policy":{"wasmEnabled":false}}"#.as_slice(),
                ),
                None => (200, "application/json", b"{}".as_slice()),
            };
            let header = format!(
                "HTTP/1.1 {status} OK
Content-Type: {content_type}
Content-Length: {}
Connection: close

",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
        }
    });
    (base_url, handle)
}

#[cfg(feature = "allow-loopback-http")]
#[test]
fn b_aud_01_desktop_workspace_hub_e2e_mock_http_200_4xx_5xx() {
    use client_app_desktop::cli::CliConfig;
    use client_app_desktop::fonts::LoadedFontInfo;
    use client_app_desktop::state::{CenterView, DesktopAppState};
    use client_view_model::{WorkspaceActionState, WorkspaceHubAction};

    let (base_url, handle) = spawn_mock_http_server(vec![
        (
            "/v1/watches/w-ok/pause".to_string(),
            200,
            "application/json".to_string(),
            br#"{"status":"paused"}"#.to_vec(),
        ),
        (
            "/v1/watches/w-400/pause".to_string(),
            400,
            "application/json".to_string(),
            br#"{"detail":"bad watch id"}"#.to_vec(),
        ),
        (
            "/v1/watches/w-500/pause".to_string(),
            500,
            "application/json".to_string(),
            br#"{"detail":"internal error"}"#.to_vec(),
        ),
    ]);

    let tmp_dir = std::env::temp_dir().join(format!("desktop-wshub-e2e-{}", std::process::id()));
    let cli = CliConfig {
        server_url: Some(base_url.clone()),
        bearer_token: Some("test-token".to_string()),
        theme_dir: Some(tmp_dir),
        ..CliConfig::default()
    };
    let ctx = Context::default();
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
    for _ in 0..40 {
        app.poll_live_sync();
        if matches!(
            app.shell_state.auth_status,
            client_render_egui::AuthStatus::Authenticated { .. }
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    app.center_view = CenterView::WorkspaceLinks;
    app.set_workspace_locale(WorkspaceLocale::Ja);
    assert!(app.artifact_workspace_panel.base.locale_ja);

    // Render CenterView::WorkspaceLinks to ensure live UI wiring runs cleanly
    let mut full = ctx.run_ui(RawInput::default(), |ui| {
        let _ = app.render_ui(ui);
    });
    full.textures_delta.clear();

    // 200 OK
    app.dispatch_workspace_hub_action(WorkspaceHubAction::PauseWatch {
        watch_id: "w-ok".to_string(),
    });
    assert!(matches!(
        app.workspace_hub_action_state,
        WorkspaceActionState::PendingServerConfirmation { .. }
    ));
    for _ in 0..80 {
        app.poll_live_sync();
        if matches!(
            app.workspace_hub_action_state,
            WorkspaceActionState::Confirmed { .. }
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        matches!(
            app.workspace_hub_action_state,
            WorkspaceActionState::Confirmed { .. }
        ),
        "expected Confirmed, got {:?}",
        app.workspace_hub_action_state
    );

    // 400 Bad Request
    app.dispatch_workspace_hub_action(WorkspaceHubAction::PauseWatch {
        watch_id: "w-400".to_string(),
    });
    for _ in 0..80 {
        app.poll_live_sync();
        if matches!(
            app.workspace_hub_action_state,
            WorkspaceActionState::Failed { .. }
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        matches!(
            app.workspace_hub_action_state,
            WorkspaceActionState::Failed { .. }
        ),
        "expected Failed on 400, got {:?}",
        app.workspace_hub_action_state
    );

    // 500 Internal Server Error
    app.dispatch_workspace_hub_action(WorkspaceHubAction::PauseWatch {
        watch_id: "w-500".to_string(),
    });
    for _ in 0..80 {
        app.poll_live_sync();
        if matches!(
            app.workspace_hub_action_state,
            WorkspaceActionState::Failed { .. }
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        matches!(
            app.workspace_hub_action_state,
            WorkspaceActionState::Failed { .. }
        ),
        "expected Failed on 500, got {:?}",
        app.workspace_hub_action_state
    );

    // Shutdown mock server cleanly
    if let Some(addr) = base_url.strip_prefix("http://") {
        if let Ok(mut s) = std::net::TcpStream::connect(addr) {
            use std::io::Write;
            let _ = s.write_all(
                b"GET /__shutdown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
        }
    }
    let _ = handle.join();
}

#[cfg(feature = "allow-loopback-http")]
#[test]
fn b_aud_04_desktop_artifact_http_png_sha256_verify_and_cache_purge() {
    use client_app_desktop::cli::CliConfig;
    use client_app_desktop::fonts::LoadedFontInfo;
    use client_app_desktop::state::DesktopAppState;

    let png_bytes = encode_rgba_png(2, 2, &[200u8; 2 * 2 * 4]);
    let expected_sha = client_transport::sha256_hex(&png_bytes);

    let (base_url, handle) = spawn_mock_http_server(vec![
        (
            "/v1/artifacts/generated/art-ok/download".to_string(),
            200,
            "image/png".to_string(),
            png_bytes.clone(),
        ),
        (
            "/v1/artifacts/generated/art-bad/download".to_string(),
            200,
            "image/png".to_string(),
            png_bytes.clone(),
        ),
    ]);

    let tmp_dir = std::env::temp_dir().join(format!("desktop-art-sha-e2e-{}", std::process::id()));
    let cli = CliConfig {
        server_url: Some(base_url.clone()),
        bearer_token: Some("test-token".to_string()),
        theme_dir: Some(tmp_dir),
        ..CliConfig::default()
    };
    let ctx = Context::default();
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
    for _ in 0..20 {
        app.poll_live_sync();
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    app.artifact_workspace_panel.base.artifacts = vec![
        ArtifactPanelItem {
            artifact_id: "art-ok".to_string(),
            file_name: "ok.png".to_string(),
            mime_type: "image/png".to_string(),
            byte_length: png_bytes.len() as u64,
            sha256: Some(expected_sha),
            projection: None,
        },
        ArtifactPanelItem {
            artifact_id: "art-bad".to_string(),
            file_name: "bad.png".to_string(),
            mime_type: "image/png".to_string(),
            byte_length: png_bytes.len() as u64,
            sha256: Some(
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ),
            projection: None,
        },
    ];

    // 1. Download with matching SHA-256 -> registered in both caches & renders texture
    app.request_artifact_download("art-ok");
    for _ in 0..80 {
        app.poll_live_sync();
        if app
            .artifact_workspace_panel
            .base
            .image_cache
            .borrow()
            .has_artifact("art-ok")
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        app.artifact_workspace_panel
            .base
            .image_cache
            .borrow()
            .has_artifact("art-ok")
    );
    assert!(
        app.platform_v2_shell
            .surface_state
            .image_cache
            .has_artifact("art-ok")
    );

    // 2. Download with mismatched SHA-256 -> fail-closed rejected, NOT in caches
    app.request_artifact_download("art-bad");
    for _ in 0..80 {
        app.poll_live_sync();
        if app
            .artifact_workspace_panel
            .base
            .last_download_error
            .is_some()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        !app.artifact_workspace_panel
            .base
            .image_cache
            .borrow()
            .has_artifact("art-bad")
    );
    assert!(
        !app.platform_v2_shell
            .surface_state
            .image_cache
            .has_artifact("art-bad")
    );
    assert!(app.artifact_workspace_panel.error_detail.is_some());

    // 3. Scope switch / logout clears BOTH caches
    app.request_logout();
    assert!(
        app.artifact_workspace_panel
            .base
            .image_cache
            .borrow()
            .is_empty()
    );
    assert!(app.platform_v2_shell.surface_state.image_cache.is_empty());

    if let Some(addr) = base_url.strip_prefix("http://") {
        if let Ok(mut s) = std::net::TcpStream::connect(addr) {
            use std::io::Write;
            let _ = s.write_all(
                b"GET /__shutdown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
        }
    }
    let _ = handle.join();
}
