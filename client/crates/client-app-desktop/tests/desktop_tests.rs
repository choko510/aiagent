use client_app_desktop::cli::CliConfig;
use client_app_desktop::fonts::LoadedFontInfo;
use client_app_desktop::state::{CenterView, DesktopAppState, FrameTelemetry};
#[cfg(feature = "allow-loopback-http")]
use client_render_egui::AuthStatus;
use client_theme::{SafeStartController, SafeStartSource, builtin_light};
use egui::RawInput;
use serde_json::json;
use std::fs;
#[cfg(feature = "allow-loopback-http")]
use std::io::{BufRead, BufReader, Write};
#[cfg(feature = "allow-loopback-http")]
use std::net::TcpListener;
use std::path::PathBuf;
#[cfg(feature = "allow-loopback-http")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[cfg(feature = "allow-loopback-http")]
use std::thread;
#[cfg(feature = "allow-loopback-http")]
use std::time::Duration;
#[cfg(feature = "allow-loopback-http")]
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_state_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "client-app-desktop-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn run_headless_frame(
    ctx: &egui::Context,
    app: &mut DesktopAppState,
) -> (egui::FullOutput, FrameTelemetry) {
    let input = RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1360.0, 860.0),
        )),
        ..Default::default()
    };
    let mut tel = FrameTelemetry::default();
    let full = ctx.run_ui(input, |ui| {
        tel = app.render_ui(ui);
    });
    (full, tel)
}

#[test]
fn desktop_safe_start_recovers_from_malformed_and_crashed_theme() {
    let theme_dir = temp_state_dir("safe-start");

    // 1. Seed a valid LKG (builtin.light)
    let ctrl = SafeStartController::new(&theme_dir);
    let light = builtin_light();
    ctrl.mark_startup_succeeded(&light).unwrap();

    // 2. Write a malformed requested theme file -> must quarantine and recover to LKG (builtin.light)
    let bad_theme_path = theme_dir.join("bad_theme.json");
    fs::write(
        &bad_theme_path,
        r#"{"schemaVersion":1,"id":"evil","colors":{"background":"javascript:alert(1)"}}"#,
    )
    .unwrap();

    let ctx = egui::Context::default();
    let cli = CliConfig {
        theme_dir: Some(theme_dir.clone()),
        theme_file: Some(bad_theme_path),
        ..Default::default()
    };
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
    assert_eq!(
        app.safe_start_outcome.source,
        SafeStartSource::LastKnownGood
    );
    assert_eq!(app.theme.id, "builtin.light");
    assert_eq!(app.safe_start_outcome.quarantined_themes.len(), 1);

    let (full, _tel) = run_headless_frame(&ctx, &mut app);
    full.drop_without_applying_deltas();
    app.mark_first_frame_succeeded();
    assert!(app.startup_marked);
    assert!(ctrl.read_attempt_marker().is_none());

    // 3. Simulate a crash on next launch (leftover pending startup_attempt.json)
    fs::write(
        theme_dir.join("startup_attempt.json"),
        r#"{"theme_id":"crashed.theme","manifest_sha256":"deadbeef","attempt_count":1,"pending":true}"#,
    )
    .unwrap();
    let app2 = DesktopAppState::new(
        &CliConfig {
            theme_dir: Some(theme_dir.clone()),
            ..Default::default()
        },
        &ctx,
        LoadedFontInfo::default(),
    );
    assert!(app2.safe_start_outcome.recovered_from_crash);
    assert!(
        app2.safe_start_outcome
            .quarantined_themes
            .iter()
            .any(|q| q.manifest_sha256 == "deadbeef")
    );

    let _ = fs::remove_dir_all(&theme_dir);
}

#[test]
fn desktop_renders_experimental_badge_trusted_shell_and_read_only_surface() {
    let theme_dir = temp_state_dir("badge-surface");
    let ctx = egui::Context::default();
    let cli = CliConfig {
        theme_dir: Some(theme_dir.clone()),
        ..Default::default()
    };
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());

    // Frame 1: Messages view with embedded Canonical IR surface
    let (full1, tel1) = run_headless_frame(&ctx, &mut app);
    assert!(!full1.shapes.is_empty());

    let exp_rect = tel1
        .shell
        .experimental_badge_rect
        .expect("EXPERIMENTAL badge must be rendered");
    assert!(exp_rect.width() > 50.0 && exp_rect.height() >= 18.0);

    let ro_rect = tel1
        .shell
        .read_only_notice_rect
        .expect("Read-only notice must be rendered");
    assert!(ro_rect.width() > 50.0 && ro_rect.height() >= 18.0);

    assert!(tel1.shell.shell_events.rendered_auth_rect.is_some());
    assert!(tel1.shell.shell_events.rendered_stop_rect.is_some());
    assert!(!tel1.rendered_surface_outputs.is_empty());
    assert!(!tel1.rendered_surface_outputs[0].rendered_fallback);
    full1.drop_without_applying_deltas();

    // Frame 2: Switch to dedicated IR Surface Preview tab
    app.center_view = CenterView::SurfacePreview;
    let (full2, tel2) = run_headless_frame(&ctx, &mut app);
    assert!(!full2.shapes.is_empty());
    let prev_out = tel2
        .preview_surface_output
        .expect("preview surface rendered");
    assert!(!prev_out.rendered_fallback);
    assert!(!prev_out.rendered_kinds.is_empty());
    full2.drop_without_applying_deltas();

    // Frame 3: Malformed uiSurface in message degrades gracefully to fallback
    app.center_view = CenterView::Messages;
    app.messages[0].ui_surface = Some(json!({
        "schemaVersion": 99,
        "catalog": "evil.v9",
        "fallbackText": "Safe fallback for malformed surface"
    }));
    let (full3, tel3) = run_headless_frame(&ctx, &mut app);
    assert!(
        tel3.rendered_surface_outputs
            .iter()
            .any(|o| o.rendered_fallback)
    );
    full3.drop_without_applying_deltas();

    let _ = fs::remove_dir_all(&theme_dir);
}

#[test]
fn desktop_virtualizes_10k_stress_messages_to_bounded_slice() {
    let theme_dir = temp_state_dir("virt-10k");
    let ctx = egui::Context::default();
    let cli = CliConfig {
        theme_dir: Some(theme_dir.clone()),
        fixture_count: Some(10_000),
        ..Default::default()
    };
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
    assert_eq!(app.messages.len(), 10_000);

    let (full, tel) = run_headless_frame(&ctx, &mut app);
    assert!(!full.shapes.is_empty());
    assert!(
        tel.visible_message_count > 0 && tel.visible_message_count <= 25,
        "expected bounded visible message slice, got {}",
        tel.visible_message_count
    );
    full.drop_without_applying_deltas();

    let _ = fs::remove_dir_all(&theme_dir);
}

#[cfg(feature = "allow-loopback-http")]
fn spawn_test_http_server<F>(handler: F) -> (String, impl FnOnce())
where
    F: Fn(&str) -> (u16, Vec<u8>) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handler = Arc::new(handler);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        if line.trim_end_matches(['\r', '\n']).is_empty() {
                            break;
                        }
                    }

                    let (status, body) = handler(path);
                    let reason = match status {
                        200 => "OK",
                        401 => "Unauthorized",
                        500 => "Internal Server Error",
                        _ => "Error",
                    };
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&body);
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let origin = format!("http://127.0.0.1:{port}");
    let shutdown = move || {
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    };
    (origin, shutdown)
}

#[cfg(feature = "allow-loopback-http")]
fn wait_for_live_sync(app: &mut DesktopAppState) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.is_live_sync_pending() && Instant::now() < deadline {
        app.poll_live_sync();
        if app.is_live_sync_pending() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(
        !app.is_live_sync_pending(),
        "live sync did not complete within timeout"
    );
}

#[test]
#[cfg(feature = "allow-loopback-http")]
fn desktop_live_mode_does_not_show_fake_auth_or_sample_approvals_on_unauth_or_error() {
    // 1. Unauthenticated (/v1/auth/session returns authenticated: false)
    let (origin_unauth, shutdown_unauth) = spawn_test_http_server(|path| match path {
        "/v1/auth/session" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "authenticated": false
            }))
            .unwrap(),
        ),
        _ => (401, b"{}".to_vec()),
    });

    let theme_dir1 = temp_state_dir("live-unauth");
    let ctx1 = egui::Context::default();
    let cli1 = CliConfig {
        server_url: Some(origin_unauth.clone()),
        theme_dir: Some(theme_dir1.clone()),
        ..Default::default()
    };
    let mut app1 = DesktopAppState::new(&cli1, &ctx1, LoadedFontInfo::default());
    // Must NOT optimistically start Authenticated or load offline sample data
    assert!(matches!(
        app1.shell_state.auth_status,
        AuthStatus::NeedsReauth { .. }
    ));
    assert!(app1.chats.is_empty());
    assert!(app1.spaces.is_empty());
    assert!(app1.messages.is_empty());
    assert!(app1.shell_state.pending_approval.is_none());
    assert_eq!(
        app1.trusted_web_url.as_deref(),
        Some(format!("{origin_unauth}/activity").as_str())
    );

    wait_for_live_sync(&mut app1);
    assert!(matches!(
        app1.shell_state.auth_status,
        AuthStatus::NeedsReauth { .. }
    ));
    assert!(app1.shell_state.pending_approval.is_none());
    assert!(app1.chats.is_empty());
    assert!(app1.spaces.is_empty());
    assert!(app1.messages.is_empty());
    shutdown_unauth();
    let _ = fs::remove_dir_all(&theme_dir1);

    // 2. Authenticated session, but studio/state fails with 500 -> error must propagate and force NeedsReauth
    let (origin_err, shutdown_err) = spawn_test_http_server(|path| match path {
        "/v1/auth/session" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "authenticated": true,
                "authMode": "bearer",
                "userId": "u1"
            }))
            .unwrap(),
        ),
        "/v1/ui/chats" | "/v1/ui/spaces" => (
            200,
            serde_json::to_vec(&json!({ "schemaVersion": "1.0", "items": [] })).unwrap(),
        ),
        "/v1/ui/activity?filter=all&limit=50" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "filter": "all",
                "badgeCounts": { "pendingApprovals": 0, "runningRuns": 0, "activeWatches": 0 },
                "items": []
            }))
            .unwrap(),
        ),
        "/v1/ui/studio/state" => (500, br#"{"message":"studio unavailable"}"#.to_vec()),
        _ => (404, b"{}".to_vec()),
    });

    let theme_dir2 = temp_state_dir("live-err");
    let ctx2 = egui::Context::default();
    let cli2 = CliConfig {
        server_url: Some(origin_err),
        bearer_token: Some("test-bearer-token".to_string()),
        theme_dir: Some(theme_dir2.clone()),
        ..Default::default()
    };
    let mut app2 = DesktopAppState::new(&cli2, &ctx2, LoadedFontInfo::default());
    wait_for_live_sync(&mut app2);
    assert!(matches!(
        app2.shell_state.auth_status,
        AuthStatus::NeedsReauth { .. }
    ));
    assert!(app2.shell_state.pending_approval.is_none());
    assert!(app2.chats.is_empty());
    shutdown_err();
    let _ = fs::remove_dir_all(&theme_dir2);

    // 3. Invalid server_url -> trusted_web_url must be None (never raw unvalidated cli.server_url)
    let theme_dir3 = temp_state_dir("live-bad-url");
    let ctx3 = egui::Context::default();
    let cli3 = CliConfig {
        server_url: Some("https://untrusted.example/api/../evil".to_string()),
        theme_dir: Some(theme_dir3.clone()),
        ..Default::default()
    };
    let mut app3 = DesktopAppState::new(&cli3, &ctx3, LoadedFontInfo::default());
    assert!(app3.trusted_web_url.is_none());
    wait_for_live_sync(&mut app3);
    assert!(matches!(
        app3.shell_state.auth_status,
        AuthStatus::NeedsReauth { .. }
    ));
    assert!(app3.shell_state.pending_approval.is_none());
    let _ = fs::remove_dir_all(&theme_dir3);
}

#[test]
#[cfg(feature = "allow-loopback-http")]
fn desktop_live_sync_derives_pending_approval_from_live_activity_and_redacts_cli_debug() {
    let cli_secret = CliConfig {
        server_url: Some("http://127.0.0.1:8080".to_string()),
        bearer_token: Some("bearer_super_secret_123".to_string()),
        cookie: Some("cookie_super_secret_456".to_string()),
        csrf_token: Some("csrf_super_secret_789".to_string()),
        ..Default::default()
    };
    let dbg = format!("{cli_secret:?}");
    assert!(!dbg.contains("bearer_super_secret_123"));
    assert!(!dbg.contains("cookie_super_secret_456"));
    assert!(!dbg.contains("csrf_super_secret_789"));
    assert!(dbg.contains("<REDACTED>"));

    // 1. Successful live sync with NO pending approvals -> pending_approval must be None
    let (origin_ok, shutdown_ok) = spawn_test_http_server(|path| match path {
        "/v1/auth/session" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "authenticated": true,
                "authMode": "bearer",
                "userId": "operator-1"
            }))
            .unwrap(),
        ),
        "/v1/ui/chats" | "/v1/ui/spaces" => (
            200,
            serde_json::to_vec(&json!({ "schemaVersion": "1.0", "items": [] })).unwrap(),
        ),
        "/v1/ui/activity?filter=all&limit=50" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "filter": "all",
                "badgeCounts": { "pendingApprovals": 0, "runningRuns": 0, "activeWatches": 0 },
                "items": []
            }))
            .unwrap(),
        ),
        "/v1/ui/studio/state" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "activeThemeRelease": null,
                "activeWidgetReleases": [],
                "lkgThemeRelease": null,
                "revocationEpoch": 2,
                "quarantineEvents": [],
                "policy": { "wasmEnabled": false, "tier2DisabledReason": "WASM_DISABLED_WAVE5" }
            }))
            .unwrap(),
        ),
        _ => (404, b"{}".to_vec()),
    });

    let theme_dir = temp_state_dir("live-ok-empty-approval");
    let ctx = egui::Context::default();
    let cli = CliConfig {
        server_url: Some(origin_ok),
        bearer_token: Some("test-bearer-token".to_string()),
        theme_dir: Some(theme_dir.clone()),
        ..Default::default()
    };
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
    wait_for_live_sync(&mut app);
    assert_eq!(
        app.shell_state.auth_status,
        AuthStatus::Authenticated {
            principal_label: "operator-1 (bearer)".to_string()
        }
    );
    assert!(app.shell_state.pending_approval.is_none());
    shutdown_ok();
    let _ = fs::remove_dir_all(&theme_dir);

    // 2. Successful live sync WITH a live pending approval -> pending_approval derived from snap.activity
    let (origin_appr, shutdown_appr) = spawn_test_http_server(|path| match path {
        "/v1/auth/session" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "authenticated": true,
                "authMode": "session",
                "userId": "operator-2"
            }))
            .unwrap(),
        ),
        "/v1/ui/chats" | "/v1/ui/spaces" => (
            200,
            serde_json::to_vec(&json!({ "schemaVersion": "1.0", "items": [] })).unwrap(),
        ),
        "/v1/ui/activity?filter=all&limit=50" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "filter": "all",
                "badgeCounts": { "pendingApprovals": 1, "runningRuns": 0, "activeWatches": 0 },
                "items": [{
                    "id": "apr-live-42",
                    "kind": "approval",
                    "toolKey": "browser.checkout",
                    "title": "Confirm hotel booking",
                    "status": "PENDING",
                    "reconciliationRequired": false,
                    "unknownEffectCount": 0,
                    "stale": false,
                    "timedOut": false
                }]
            }))
            .unwrap(),
        ),
        "/v1/ui/studio/state" => (
            200,
            serde_json::to_vec(&json!({
                "schemaVersion": "1.0",
                "activeThemeRelease": null,
                "activeWidgetReleases": [],
                "lkgThemeRelease": null,
                "revocationEpoch": 3,
                "quarantineEvents": [],
                "policy": { "wasmEnabled": false, "tier2DisabledReason": "WASM_DISABLED_WAVE5" }
            }))
            .unwrap(),
        ),
        _ => (404, b"{}".to_vec()),
    });

    let theme_dir_appr = temp_state_dir("live-ok-with-approval");
    let ctx_appr = egui::Context::default();
    let cli_appr = CliConfig {
        server_url: Some(origin_appr),
        cookie: Some("aiagent_session=test-session".to_string()),
        theme_dir: Some(theme_dir_appr.clone()),
        ..Default::default()
    };
    let mut app_appr = DesktopAppState::new(&cli_appr, &ctx_appr, LoadedFontInfo::default());
    wait_for_live_sync(&mut app_appr);
    let banner = app_appr
        .shell_state
        .pending_approval
        .as_ref()
        .expect("live pending approval banner should be derived");
    assert_eq!(banner.approval_id, "apr-live-42");
    assert_eq!(banner.tool_key, "browser.checkout");
    assert!(banner.summary.contains("Confirm hotel booking"));
    shutdown_appr();
    let _ = fs::remove_dir_all(&theme_dir_appr);
}
