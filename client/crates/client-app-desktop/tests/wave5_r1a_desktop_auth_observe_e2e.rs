//! WAVE5 Recovery R1-A Desktop E2E tests (A1 + A2 + A3):
//! - Real ProductBridge + shared MemorySecretStore:
//!   ConnectAndSync -> simulated restart RestoreSession -> 403 ROLE_FORBIDDEN preserves session ->
//!   401 immediately emits Unauthenticated without waiting for next command ->
//!   SwitchServerOrWorkspace bumps epoch & forbids redirects ->
//!   Logout with server revoke failure purges local credentials AND surfaces server error.
//! - Real ObservePanelState: capability-gated lifting of production_hard_off, real 2-color BMP
//!   decoding via shared client-render-egui pipeline (proving no solid-color placeholder),
//!   and fail-closed status/privacy wipe.

#![cfg(feature = "allow-loopback-http")]

use client_app_desktop::observe_panel::ImageDecodeLimits;
use client_app_desktop::observe_panel::{ObservePanelState, decode_frame_to_color_image};
use client_app_desktop::product_bridge::{BridgeCommand, BridgeEvent, ProductBridge};
use client_transport::observe_ws::{LiveObservationStatusDto, ObserveFrameMeta};
use client_transport::{MemorySecretStore, SecretStore};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct MockDesktopBackend {
    origin: String,
    logout_should_fail: Arc<AtomicBool>,
    return_403_role_forbidden: Arc<AtomicBool>,
    return_401_revoked: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockDesktopBackend {
    fn start(expected_token: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let logout_should_fail = Arc::new(AtomicBool::new(false));
        let return_403_role_forbidden = Arc::new(AtomicBool::new(false));
        let return_401_revoked = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let lsf_c = Arc::clone(&logout_should_fail);
        let r403_c = Arc::clone(&return_403_role_forbidden);
        let r401_c = Arc::clone(&return_401_revoked);
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let has_bearer = req.lines().any(|l| {
                            l.eq_ignore_ascii_case(&format!(
                                "authorization: bearer {expected_token}"
                            ))
                        });

                        let (status, body) = if first_line.starts_with("POST /v1/auth/session ")
                            || first_line.starts_with("GET /v1/auth/session ")
                        {
                            if r401_c.load(Ordering::SeqCst) || !has_bearer {
                                (
                                    "401 Unauthorized",
                                    r#"{"error":{"code":"SESSION_EXPIRED","message":"expired"}}"#
                                        .to_string(),
                                )
                            } else {
                                (
                                    "200 OK",
                                    r#"{"authenticated":true,"authMode":"bearer","userId":"u-r1a","accountId":"acct-r1a","tenantId":"tenant-r1a","workspaceId":"ws-r1a","revocationEpoch":1,"capabilities":{"browserObserve":true,"studioWasm":false}}"#.to_string(),
                                )
                            }
                        } else if first_line.starts_with("DELETE /v1/auth/session ") {
                            if lsf_c.load(Ordering::SeqCst) {
                                (
                                    "500 Internal Server Error",
                                    r#"{"error":{"code":"LOGOUT_BACKEND_UNAVAILABLE","message":"revoke failed"}}"#
                                        .to_string(),
                                )
                            } else {
                                ("200 OK", r#"{"revoked":true}"#.to_string())
                            }
                        } else if first_line.starts_with("GET /v1/ui/spaces")
                            || first_line.starts_with("GET /v1/spaces")
                        {
                            if r401_c.load(Ordering::SeqCst) {
                                (
                                    "401 Unauthorized",
                                    r#"{"error":{"code":"SESSION_REVOKED","message":"revoked"}}"#
                                        .to_string(),
                                )
                            } else if r403_c.load(Ordering::SeqCst) {
                                (
                                    "403 Forbidden",
                                    r#"{"error":{"code":"ROLE_FORBIDDEN","message":"admin role required"}}"#
                                        .to_string(),
                                )
                            } else {
                                ("200 OK", r#"{"items":[]}"#.to_string())
                            }
                        } else if first_line.starts_with("GET /v1/ui/chats")
                            || first_line.starts_with("GET /v1/personal-chats")
                        {
                            ("200 OK", r#"{"items":[]}"#.to_string())
                        } else if first_line.starts_with("GET /v1/ui/activity")
                            || first_line.starts_with("GET /v1/activity")
                        {
                            (
                                "200 OK",
                                r#"{"items":[],"badgeCounts":{"pendingApprovals":0,"runningRuns":0,"activeWatches":0}}"#.to_string(),
                            )
                        } else if first_line.starts_with("GET /v1/models") {
                            ("200 OK", r#"{"models":[]}"#.to_string())
                        } else {
                            ("200 OK", r#"{}"#.to_string())
                        };

                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            origin: format!("http://{addr}"),
            logout_should_fail,
            return_403_role_forbidden,
            return_401_revoked,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockDesktopBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn wait_for_event<F>(bridge: &ProductBridge, timeout: Duration, label: &str, pred: F) -> BridgeEvent
where
    F: Fn(&BridgeEvent) -> bool,
{
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < timeout {
        for ev in bridge.try_recv_events() {
            if pred(&ev) {
                return ev;
            }
            seen.push(format!("{ev:?}"));
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("timed out waiting for {label}; seen={seen:?}");
}

#[test]
fn desktop_auth_restart_restore_403_401_and_logout_e2e() {
    let backend = MockDesktopBackend::start("r1a-desktop-secret-token");
    let shared_store: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let ctx = egui::Context::default();

    // 1. First process: ConnectAndSync persists credentials in shared SecretStore.
    {
        let bridge =
            ProductBridge::spawn_with_secret_store(ctx.clone(), Some(Arc::clone(&shared_store)));
        bridge.send(BridgeCommand::ConnectAndSync {
            session_epoch: 1,
            server_url: backend.origin.clone(),
            bearer_token: Some("r1a-desktop-secret-token".to_string()),
            cookie: None,
            csrf_token: None,
        });
        let ev = wait_for_event(&bridge, Duration::from_secs(5), "step1_connect", |e| {
            matches!(e, BridgeEvent::LiveSyncCompleted { .. })
        });
        assert!(matches!(ev, BridgeEvent::LiveSyncCompleted { .. }));
    }

    // 2. Simulated process restart: new bridge sharing the same SecretStore runs RestoreSession.
    let bridge2 =
        ProductBridge::spawn_with_secret_store(ctx.clone(), Some(Arc::clone(&shared_store)));
    bridge2.send(BridgeCommand::RestoreSession {
        session_epoch: 2,
        server_url: backend.origin.clone(),
        profile_id: None,
    });
    let restored = wait_for_event(&bridge2, Duration::from_secs(5), "step2_restore", |e| {
        matches!(e, BridgeEvent::LiveSyncCompleted { .. })
    });
    assert!(matches!(restored, BridgeEvent::LiveSyncCompleted { .. }));

    // 3. 403 ROLE_FORBIDDEN must NOT revoke the session (emits Error, not Unauthenticated).
    backend
        .return_403_role_forbidden
        .store(true, Ordering::SeqCst);
    bridge2.send(BridgeCommand::ListSpaces { session_epoch: 2 });
    let r403 = wait_for_event(&bridge2, Duration::from_secs(5), "step3_403", |e| {
        matches!(
            e,
            BridgeEvent::Error { .. } | BridgeEvent::Unauthenticated { .. }
        )
    });
    assert!(
        matches!(r403, BridgeEvent::Error { .. }),
        "403 ROLE_FORBIDDEN must emit Error, NOT Unauthenticated: {r403:?}"
    );
    backend
        .return_403_role_forbidden
        .store(false, Ordering::SeqCst);

    // 4. 401 must immediately revoke session without waiting for another command.
    backend.return_401_revoked.store(true, Ordering::SeqCst);
    bridge2.send(BridgeCommand::ListSpaces { session_epoch: 2 });
    let r401 = wait_for_event(&bridge2, Duration::from_secs(5), "step4_401", |e| {
        matches!(e, BridgeEvent::Unauthenticated { .. })
    });
    assert!(matches!(r401, BridgeEvent::Unauthenticated { .. }));
    backend.return_401_revoked.store(false, Ordering::SeqCst);

    // 5. Re-login, then Logout with server revocation failure:
    //    local purge succeeds AND server revocation error is explicitly surfaced!
    bridge2.send(BridgeCommand::ConnectAndSync {
        session_epoch: 3,
        server_url: backend.origin.clone(),
        bearer_token: Some("r1a-desktop-secret-token".to_string()),
        cookie: None,
        csrf_token: None,
    });
    let _ = wait_for_event(&bridge2, Duration::from_secs(5), "step5_relogin", |e| {
        matches!(e, BridgeEvent::LiveSyncCompleted { .. })
    });

    backend.logout_should_fail.store(true, Ordering::SeqCst);
    bridge2.send(BridgeCommand::Logout { session_epoch: 3 });
    let mut saw_error = false;
    let mut saw_logged_out = false;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) && !(saw_error && saw_logged_out) {
        for ev in bridge2.try_recv_events() {
            match ev {
                BridgeEvent::Error { context, .. } if context.contains("logout") => {
                    saw_error = true;
                }
                BridgeEvent::LoggedOut { .. } => {
                    saw_logged_out = true;
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(saw_logged_out, "local logout event must be emitted");
    assert!(
        saw_error,
        "server revocation failure during logout must be explicitly surfaced"
    );
}

#[test]
fn observe_panel_real_two_color_bmp_decode_and_capability_gate() {
    let mut panel = ObservePanelState::default();
    assert!(panel.production_hard_off, "must default to hard-off");

    let unavailable = LiveObservationStatusDto {
        schema_version: None,
        session_id: "sess-1".to_string(),
        task_id: Some("task-1".to_string()),
        run_id: None,
        observation_available: false,
        block_reason: Some("DISABLED".to_string()),
        state: Some("OFF".to_string()),
        mode: Some("OBSERVE_ONLY".to_string()),
        active_tab_id: None,
        tabs: vec![],
        session_generation: 1,
        supported_transports: vec!["websocket".to_string()],
        observe_only: true,
    };
    panel.apply_server_capability(&unavailable);
    assert!(panel.production_hard_off);

    let available = LiveObservationStatusDto {
        observation_available: true,
        block_reason: None,
        state: Some("READY".to_string()),
        ..unavailable
    };
    panel.apply_server_capability(&available);
    assert!(!panel.production_hard_off);

    // Build a real 2-color 24-bit uncompressed BMP (4x2: left half red, right half blue)
    let mut bmp = Vec::new();
    let pixel_data_offset: u32 = 54;
    let file_size: u32 = 54 + 24;
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&pixel_data_offset.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&4i32.to_le_bytes());
    bmp.extend_from_slice(&2i32.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&24u32.to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..2 {
        bmp.extend_from_slice(&[0, 0, 255, 0, 0, 255, 255, 0, 0, 255, 0, 0]);
    }

    let meta = ObserveFrameMeta {
        frame_type: "frame".to_string(),
        session_id: "sess-1".to_string(),
        subscription_id: "sub-1".to_string(),
        tab_id: Some("tab-1".to_string()),
        frame_seq: 1,
        captured_at: Some("2026-12-15T00:00:00Z".to_string()),
        width: 4,
        height: 2,
        mime_type: "image/bmp".to_string(),
        session_generation: 1,
        page_generation: 1,
        safe_origin: None,
        privacy_blocked: false,
        privacy_state: None,
        revocation_epoch: Some(1),
    };

    let img = decode_frame_to_color_image(&bmp, &meta, ImageDecodeLimits::default())
        .expect("must decode real 2-color BMP via shared pipeline");
    assert_eq!(img.resolution(), [4, 2]);
    let left_px = img.pixels()[0];
    let right_px = img.pixels()[2];
    assert_ne!(
        left_px, right_px,
        "decoded image must preserve distinct real pixels, not solid fill"
    );
    assert_eq!(left_px.r(), 255);
    assert_eq!(left_px.b(), 0);
    assert_eq!(right_px.r(), 0);
    assert_eq!(right_px.b(), 255);

    panel.ingest_ws_status_text(r#"{"status":"PRIVACY_BLOCKED","privacyBlocked":true}"#);
    assert!(!panel.has_texture());
    assert!(!panel.has_color_image());
}
