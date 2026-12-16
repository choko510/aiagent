//! WAVE5 Recovery R1-A Android Browser Live Observation & Takeover E2E test.

#![cfg(feature = "allow-loopback-http")]

use client_app_android::{AndroidAppSession, AndroidCommand};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn b64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn serve_ws_single_binary_frame(stream: &mut std::net::TcpStream, req_str: &str, payload: &[u8]) {
    let key = req_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim())
        })
        .unwrap_or("");
    let accept_src = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = b64_encode(&sha1_digest(accept_src.as_bytes()));
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: aiagent-observe-v1\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes());
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x82); // FIN + Binary
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    let _ = stream.write_all(&frame);
    let _ = stream.flush();
    thread::sleep(Duration::from_millis(200));
    let _ = stream.write_all(&[0x88, 0x00]); // Close frame
}

fn encode_binary_observe_frame(meta_json: &str, image_bytes: &[u8]) -> Vec<u8> {
    let meta = meta_json.as_bytes();
    let mut out = Vec::with_capacity(4 + meta.len() + image_bytes.len());
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(meta);
    out.extend_from_slice(image_bytes);
    out
}

fn spawn_android_observe_backend() -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut peek_buf = [0u8; 4096];
                    let n = stream.peek(&mut peek_buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&peek_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");

                    // WebSocket upgrade path
                    if req.to_ascii_lowercase().contains("upgrade: websocket") {
                        let mut read_buf = [0u8; 4096];
                        let rn = stream.read(&mut read_buf).unwrap_or(0);
                        let full_req = String::from_utf8_lossy(&read_buf[..rn]);
                        let meta_json = r#"{"type":"frame","sessionId":"sess-and-1","subscriptionId":"sub-and-1","tabId":"tab-1","frameSeq":1,"capturedAt":"2026-12-15T00:00:00Z","width":2,"height":2,"mimeType":"image/jpeg","sessionGeneration":1,"pageGeneration":1,"privacyBlocked":false,"revocationEpoch":1}"#;
                        let payload =
                            encode_binary_observe_frame(meta_json, &[0xFF, 0xD8, 0xFF, 0xD9]);
                        serve_ws_single_binary_frame(&mut stream, &full_req, &payload);
                        continue;
                    }

                    let mut read_buf = [0u8; 4096];
                    let _ = stream.read(&mut read_buf);

                    let (status, body) = if first_line.starts_with("POST /v1/auth/session ")
                        || first_line.starts_with("GET /v1/auth/session ")
                    {
                        (
                            "200 OK",
                            r#"{"authenticated":true,"authMode":"bearer","userId":"u-and","accountId":"acct-and","tenantId":"t-and","workspaceId":"ws-and","revocationEpoch":1,"capabilities":{"browserObserve":true,"studioWasm":false}}"#,
                        )
                    } else if first_line
                        .starts_with("GET /v1/browser/sessions/sess-and-1/live-observation")
                    {
                        (
                            "200 OK",
                            r#"{"sessionId":"sess-and-1","observationAvailable":true,"activeSubscriptions":0,"maxFps":2,"supportedFormats":["jpeg"],"takeoverSupported":true}"#,
                        )
                    } else if first_line
                        .starts_with("POST /v1/browser/sessions/sess-and-1/observations ")
                    {
                        (
                            "201 Created",
                            r#"{"schemaVersion":"browser-observe-v1","subscriptionId":"sub-and-1","sessionId":"sess-and-1","tabId":"tab-1","sessionGeneration":1,"pageGeneration":1,"wsPath":"/v1/browser/sessions/sess-and-1/observations/sub-and-1/frames","ticket":"ticket-and-1","expiresAt":"2026-12-15T01:00:00Z","transport":"websocket","subprotocol":"aiagent-observe-v1","observeOnly":true}"#,
                        )
                    } else if first_line.contains("/tab ") {
                        (
                            "200 OK",
                            r#"{"subscriptionId":"sub-and-1","sessionId":"sess-and-1","tabId":"tab-2","pageGeneration":2}"#,
                        )
                    } else if first_line.contains("/takeover/ticket ") {
                        (
                            "200 OK",
                            r#"{"ticketId":"tid-1","ticket":"tk-and-1","sessionId":"sess-and-1","expiresAt":"2026-12-15T01:00:00Z"}"#,
                        )
                    } else if first_line.contains("/takeover/redeem ") {
                        (
                            "200 OK",
                            r#"{"leaseId":"lease-and-1","sessionId":"sess-and-1","mode":"HUMAN_TAKEOVER","generation":2}"#,
                        )
                    } else if first_line.contains("/takeover/input ") {
                        (
                            "200 OK",
                            r#"{"accepted":true,"status":"FORWARDED","leaseId":"lease-and-1","kind":"click","inputCount":1,"masked":false,"agentPaused":true}"#,
                        )
                    } else if first_line.contains("/takeover/handback ") {
                        (
                            "200 OK",
                            r#"{"leaseId":"lease-and-1","mode":"AGENT","generation":3,"state":"IDLE"}"#,
                        )
                    } else if first_line.contains("/close ") {
                        ("200 OK", r#"{"closed":true}"#)
                    } else {
                        ("200 OK", r#"{}"#)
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

    (format!("http://{addr}"), stop, handle)
}

fn poll_until(
    session: &mut AndroidAppSession,
    timeout: Duration,
    pred: impl Fn(&AndroidAppSession) -> bool,
) {
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < timeout {
        let resp = session.poll_events();
        for ev in resp.events {
            seen.push(format!("{}:{:?}", ev.kind, ev.detail));
        }
        if pred(session) {
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "timed out waiting for AndroidAppSession condition; seen={seen:?}; has_frame={}; hard_off={}; auth={:?}; freshness={:?}",
        session.state.browser_observe.has_frame(),
        session.state.browser_observe.production_hard_off,
        session.state.session.status,
        session.state.browser_observe.freshness,
    );
}

#[test]
fn android_observe_ws_takeover_and_background_wipe_e2e() {
    let (origin, stop, srv) = spawn_android_observe_backend();
    let mut session = AndroidAppSession::new();

    // 1. Default production_hard_off == true and EnableObserve rejected fail-closed.
    assert!(session.state.browser_observe.production_hard_off);
    let enable_resp = session.execute_command(AndroidCommand::EnableObserve);
    assert!(!enable_resp.ok);

    // 2. Configure origin & login
    assert!(
        session
            .execute_command(AndroidCommand::SetBackendOrigin { origin_url: origin })
            .ok
    );
    assert!(
        session
            .execute_command(AndroidCommand::LoginWithToken {
                token: "and-token".to_string(),
            })
            .ok
    );
    poll_until(&mut session, Duration::from_secs(5), |s| {
        matches!(
            s.state.session.status,
            client_core::AuthStatus::Authenticated
        )
    });

    // 3. ObserveStart -> verifies capability, creates subscription, connects real WS, receives binary frame
    assert!(
        session
            .execute_command(AndroidCommand::ObserveStart {
                session_id: "sess-and-1".to_string(),
            })
            .ok
    );
    poll_until(&mut session, Duration::from_secs(5), |s| {
        s.state.browser_observe.has_frame() && !s.state.browser_observe.production_hard_off
    });
    assert_eq!(
        session.state.browser_observe.frame_bytes(),
        &[0xFF, 0xD8, 0xFF, 0xD9]
    );

    // 4. SwitchTab + TakeoverStart + TakeoverInput + TakeoverHandback
    assert!(
        session
            .execute_command(AndroidCommand::ObserveSwitchTab {
                session_id: "sess-and-1".to_string(),
                tab_id: "tab-2".to_string(),
            })
            .ok
    );
    assert!(
        session
            .execute_command(AndroidCommand::ObserveTakeoverStart {
                session_id: "sess-and-1".to_string(),
                reason: Some("NEEDS_LOGIN".to_string()),
            })
            .ok
    );
    poll_until(&mut session, Duration::from_secs(5), |s| {
        s.state.browser_observe.takeover.is_active()
    });
    assert!(
        session
            .execute_command(AndroidCommand::ObserveTakeoverInput {
                session_id: "sess-and-1".to_string(),
                kind: "click".to_string(),
                x: Some(120),
                y: Some(240),
                text: None,
                key: None,
                delta_x: None,
                delta_y: None,
                url: None,
            })
            .ok
    );
    assert!(
        session
            .execute_command(AndroidCommand::ObserveTakeoverHandback {
                session_id: "sess-and-1".to_string(),
            })
            .ok
    );
    poll_until(&mut session, Duration::from_secs(5), |s| {
        !s.state.browser_observe.takeover.is_active()
    });

    // 5. Background wipes frames and disconnects WS immediately
    let bg = session.on_background();
    assert!(bg.observe_frame_wiped);
    assert!(!bg.observe_ws_connected);
    assert!(!session.state.browser_observe.has_frame());

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}
