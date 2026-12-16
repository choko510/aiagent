//! WAVE5 Recovery R1-A tests for `ObserveSubscriptionLifecycle`:
//! - HTTP 201 `create_subscription` MUST NOT mark freshness `Live` (remains `Stale`).
//! - HTTP 201 + consecutive WS failure loop closes prior subscription, preserves `reconnect_attempt`,
//!   and terminates at `max_attempts` (no infinite loop).
//! - `on_stream_live(current_session_epoch)` resets `reconnect_attempt` only on matching epoch.

#![cfg(feature = "allow-loopback-http")]

use client_core::ObserveFreshness;
use client_runtime::observe::{ObserveReconnectPolicy, ObserveSubscriptionLifecycle};
use client_transport::{AuthCredentials, ProductClient, ProductClientConfig, ProductOrigin};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

fn spawn_observe_http_server() -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let create_count = Arc::new(AtomicUsize::new(0));
    let close_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&create_count);
    let clc = Arc::clone(&close_count);

    let handle = thread::spawn(move || {
        // Handle up to 10 requests for the test
        for _ in 0..10 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let (status, body) = if first_line.contains("/observations ")
                && first_line.starts_with("POST ")
            {
                let idx = cc.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    "201 Created",
                    format!(
                        r#"{{"schemaVersion":"browser-observe-v1","subscriptionId":"sub-{idx}","sessionId":"sess-r1a-1","tabId":"tab-1","sessionGeneration":{idx},"pageGeneration":1,"wsPath":"/v1/browser/sessions/sess-r1a-1/observations/sub-{idx}/frames","ticket":"ticket-{idx}","expiresAt":"2026-12-15T01:00:00Z","transport":"websocket","subprotocol":"aiagent-observe-v1","observeOnly":true}}"#
                    ),
                )
            } else if first_line.contains("/close ") && first_line.starts_with("POST ") {
                clc.fetch_add(1, Ordering::SeqCst);
                ("200 OK", r#"{"closed":true}"#.to_string())
            } else {
                ("404 Not Found", r#"{"error":"not_found"}"#.to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            if cc.load(Ordering::SeqCst) >= 4 && clc.load(Ordering::SeqCst) >= 3 {
                break;
            }
        }
    });

    (format!("http://{addr}"), create_count, close_count, handle)
}

#[test]
fn http_201_plus_ws_failure_hits_bounded_max_attempts_and_closes_old_subs() {
    let (origin_url, create_count, close_count, srv) = spawn_observe_http_server();
    let origin = ProductOrigin::parse_allowing_loopback_http(&origin_url).unwrap();
    let client = ProductClient::new(ProductClientConfig::new(
        origin,
        AuthCredentials::Bearer(client_transport::SecretString::new("test-token").unwrap()),
    ))
    .unwrap();

    let policy = ObserveReconnectPolicy {
        max_attempts: 3,
        initial_delay_ms: 100,
        max_delay_ms: 400,
    };
    let mut lc = ObserveSubscriptionLifecycle::new(5, 1);

    // 1. Initial HTTP 201 create_subscription -> MUST be Stale, NOT Live.
    lc.create_subscription(&client, "sess-r1a-1", "task-1", None, None, None, None)
        .unwrap();
    assert_eq!(lc.freshness, ObserveFreshness::Stale);
    assert_eq!(lc.reconnect_attempt, 0);

    // 2. Simulate 3 consecutive WS failures after HTTP 201 -> each closes old sub and increments attempt.
    for expected_attempt in 1..=3 {
        let next = lc.prepare_reconnect(&client, 5, &policy).unwrap();
        assert!(
            next.is_some(),
            "attempt {expected_attempt} should be permitted"
        );
        assert_eq!(lc.reconnect_attempt, expected_attempt);
        assert_eq!(
            lc.freshness,
            ObserveFreshness::Stale,
            "HTTP 201 during reconnect must NOT mark stream Live"
        );
    }

    // 3. 4th consecutive WS failure MUST return Ok(None) (bounded max_attempts=3).
    let exhausted = lc.prepare_reconnect(&client, 5, &policy).unwrap();
    assert!(exhausted.is_none(), "must stop after max_attempts=3");

    assert_eq!(create_count.load(Ordering::SeqCst), 4);
    assert_eq!(close_count.load(Ordering::SeqCst), 3);

    // 4. on_stream_live rejects stale epoch and resets counter only on matching epoch.
    assert!(!lc.on_stream_live(4));
    assert_eq!(lc.reconnect_attempt, 3);
    assert_eq!(lc.freshness, ObserveFreshness::Stale);

    assert!(lc.on_stream_live(5));
    assert_eq!(lc.reconnect_attempt, 0);
    assert_eq!(lc.freshness, ObserveFreshness::Live);

    srv.join().unwrap();
}
