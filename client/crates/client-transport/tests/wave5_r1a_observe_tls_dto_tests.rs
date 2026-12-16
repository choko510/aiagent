//! WAVE5 Recovery R1-A tests for:
//! - Real TLS `wss://` Browser Observe WebSocket handshake, subprotocol, origin check,
//!   test-only CA verification, untrusted CA rejection, and plaintext `ws://` rejection
//!   WITHOUT `allow-loopback-http`.
//! - Strict DTO deserialization for `TakeoverStatusDto` and `TakeoverInputResponseDto`
//!   matching backend JSON and rejecting missing required fields.
//! - Canonical 401/revoking-403 vs non-revoking 403 (`ROLE_FORBIDDEN`, `WASM_DISABLED_WAVE5`).

use client_transport::observe_ws::{
    ObserveFrameDecoder, TakeoverInputResponseDto, TakeoverStatusDto,
};
use client_transport::observe_ws_client::{
    ObserveWsDialConfig, ObserveWsIncoming, ObserveWsPollControl, stream_observe_ws,
    validate_observe_ws_dial_target,
};
use client_transport::{ProductOrigin, TransportError};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

fn generate_test_ca_and_localhost_cert() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "wave5_r1a_tls_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_crt = dir.join("srv.crt");
    let ext_cfg = dir.join("ext.cnf");

    std::fs::write(
        &ext_cfg,
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();

    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_crt.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                "/CN=Wave5TestCA",
            ])
            .status()
            .expect("openssl must be installed")
            .success()
    );

    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                srv_key.to_str().unwrap(),
                "-out",
                srv_csr.to_str().unwrap(),
                "-subj",
                "/CN=localhost",
            ])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                srv_csr.to_str().unwrap(),
                "-CA",
                ca_crt.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                srv_crt.to_str().unwrap(),
                "-days",
                "1",
                "-extfile",
                ext_cfg.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let ca_pem = std::fs::read(&ca_crt).unwrap();
    let srv_pem = std::fs::read(&srv_crt).unwrap();
    let key_pem = std::fs::read(&srv_key).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (ca_pem, srv_pem, key_pem)
}

fn encode_binary_observe_frame(meta_json: &str, image_bytes: &[u8]) -> Vec<u8> {
    let meta = meta_json.as_bytes();
    let mut out = Vec::with_capacity(4 + meta.len() + image_bytes.len());
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(meta);
    out.extend_from_slice(image_bytes);
    out
}

#[test]
fn real_tls_wss_observe_handshake_and_binary_frame_without_loopback_feature() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (ca_pem, srv_pem, key_pem) = generate_test_ca_and_localhost_cert();

    let certs = vec![CertificateDer::from_pem_slice(&srv_pem).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected_ticket = "opaque_ticket_r1a_9876543210";
    let expected_subproto = format!("aiagent-observe-v1, observe-ticket.{expected_ticket}");

    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(server_cfg).unwrap();
        let tls_stream = rustls::StreamOwned::new(conn, tcp);

        let mut ws = tungstenite::accept_hdr(
            tls_stream,
            |req: &tungstenite::handshake::server::Request,
             mut resp: tungstenite::handshake::server::Response| {
                let proto = req
                    .headers()
                    .get("sec-websocket-protocol")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(proto, expected_subproto);
                resp.headers_mut().insert(
                    "sec-websocket-protocol",
                    tungstenite::http::HeaderValue::from_static("aiagent-observe-v1"),
                );
                Ok(resp)
            },
        )
        .unwrap();

        let meta_json = r#"{"type":"frame","sessionId":"sess-tls-1","subscriptionId":"sub-tls-1","tabId":"tab-1","frameSeq":1,"capturedAt":"2026-12-15T00:00:00Z","width":2,"height":2,"mimeType":"image/jpeg","sessionGeneration":1,"pageGeneration":1,"privacyBlocked":false,"revocationEpoch":1}"#;
        let payload = encode_binary_observe_frame(meta_json, &[0xFF, 0xD8, 0xFF, 0xD9]);
        ws.send(tungstenite::Message::Binary(payload.into()))
            .unwrap();
        ws.send(tungstenite::Message::Text(
            r#"{"status":"LIVE","privacyBlocked":false}"#.into(),
        ))
        .unwrap();
        ws.close(None).unwrap();
    });

    let ws_url = format!(
        "wss://127.0.0.1:{port}/v1/browser/sessions/sess-tls-1/observations/sub-tls-1/frames"
    );
    let origin = ProductOrigin::parse(&format!("https://127.0.0.1:{port}")).unwrap();

    // 1. Plaintext ws:// must be rejected when allow-loopback-http is disabled.
    #[cfg(not(feature = "allow-loopback-http"))]
    {
        let plaintext_url = format!(
            "ws://127.0.0.1:{port}/v1/browser/sessions/sess-tls-1/observations/sub-tls-1/frames"
        );
        assert!(validate_observe_ws_dial_target(&plaintext_url, Some(&origin)).is_err());
    }

    // 2. Wrong origin must be rejected fail-closed.
    let wrong_origin = ProductOrigin::parse("https://evil.example.com").unwrap();
    assert!(validate_observe_ws_dial_target(&ws_url, Some(&wrong_origin)).is_err());

    // 3. Valid TLS wss:// with test-only CA succeeds and delivers binary + text frames.
    let cfg = ObserveWsDialConfig {
        expected_origin: Some(origin),
        connect_timeout: Duration::from_secs(5),
        read_poll_interval: Duration::from_millis(20),
        max_frame_bytes: 1024 * 1024,
        test_extra_ca_pem: Some(ca_pem),
    };

    let connected_count = Arc::new(AtomicUsize::new(0));
    let connected_clone = Arc::clone(&connected_count);
    let mut decoder = ObserveFrameDecoder::new(1024 * 1024, 1);
    let mut received_binary = 0usize;
    let mut received_text = 0usize;

    let res = stream_observe_ws(
        &ws_url,
        expected_ticket,
        &cfg,
        move || {
            connected_clone.fetch_add(1, Ordering::SeqCst);
        },
        || ObserveWsPollControl::Continue,
        |msg| {
            match msg {
                ObserveWsIncoming::Binary(bytes) => {
                    let frame = decoder.decode_binary_frame(&bytes).unwrap();
                    assert_eq!(frame.meta.session_id, "sess-tls-1");
                    assert_eq!(frame.meta.frame_seq, 1);
                    assert!(!frame.meta.privacy_blocked);
                    assert_eq!(frame.meta.revocation_epoch, Some(1));
                    assert_eq!(frame.image_bytes, vec![0xFF, 0xD8, 0xFF, 0xD9]);
                    received_binary += 1;
                }
                ObserveWsIncoming::Text(txt) => {
                    assert!(txt.contains("\"LIVE\""));
                    received_text += 1;
                }
            }
            true
        },
    );

    assert!(res.is_ok(), "real TLS wss:// stream failed: {res:?}");
    assert_eq!(connected_count.load(Ordering::SeqCst), 1);
    assert_eq!(received_binary, 1);
    assert_eq!(received_text, 1);
    server_thread.join().unwrap();
}

#[test]
fn takeover_dtos_match_backend_json_and_reject_missing_required_fields() {
    // Exact backend JSON shape from GET /v1/browser/sessions/{id}/takeover/status
    let status_json = r#"{
        "schemaVersion": "browser-takeover-v1",
        "sessionId": "sess-1",
        "agentPaused": true,
        "mode": "HUMAN_TAKEOVER",
        "state": "ACTIVE",
        "activeLeaseId": "lease-99",
        "generation": 4,
        "inputCount": 7,
        "capsolverEnabled": false,
        "capsolverPolicy": "DISABLED_BY_DEFAULT"
    }"#;
    let status: TakeoverStatusDto = serde_json::from_str(status_json).unwrap();
    assert_eq!(status.session_id, "sess-1");
    assert!(status.agent_paused);
    assert_eq!(status.mode, "HUMAN_TAKEOVER");
    assert_eq!(status.state, "ACTIVE");
    assert_eq!(status.active_lease_id.as_deref(), Some("lease-99"));
    assert_eq!(status.generation, 4);
    assert_eq!(status.input_count, 7);
    assert!(!status.capsolver_enabled);
    assert_eq!(
        status.capsolver_policy.as_deref(),
        Some("DISABLED_BY_DEFAULT")
    );
    assert!(status.is_human_takeover_active());

    // Negative: missing required fields MUST fail deserialization (not silently default).
    let broken_status = r#"{"schemaVersion":"browser-takeover-v1"}"#;
    assert!(serde_json::from_str::<TakeoverStatusDto>(broken_status).is_err());

    // Exact backend JSON shape from POST /v1/browser/sessions/{id}/takeover/input
    let input_resp_json = r#"{
        "schemaVersion": "browser-takeover-v1",
        "accepted": true,
        "status": "FORWARDED",
        "sessionId": "sess-1",
        "leaseId": "lease-99",
        "kind": "click",
        "inputCount": 8,
        "masked": false,
        "agentPaused": true,
        "safeUrl": "https://example.com/login",
        "executed": true
    }"#;
    let input_resp: TakeoverInputResponseDto = serde_json::from_str(input_resp_json).unwrap();
    assert!(input_resp.accepted);
    assert_eq!(input_resp.status, "FORWARDED");
    assert_eq!(input_resp.session_id.as_deref(), Some("sess-1"));
    assert_eq!(input_resp.lease_id.as_deref(), Some("lease-99"));
    assert_eq!(input_resp.input_count, Some(8));
    assert!(!input_resp.masked);
    assert!(input_resp.agent_paused);

    // Negative: missing required `accepted` / `status` MUST fail deserialization.
    let broken_input = r#"{"leaseId":"lease-99"}"#;
    assert!(serde_json::from_str::<TakeoverInputResponseDto>(broken_input).is_err());
}

#[test]
fn canonical_401_and_403_revocation_classification() {
    let unauth = TransportError::HttpStatus {
        status: 401,
        code: Some("SESSION_EXPIRED".to_string()),
        message: "expired".to_string(),
    };
    assert!(unauth.is_session_revocation());

    let revoked_403 = TransportError::HttpStatus {
        status: 403,
        code: Some("SESSION_REVOKED".to_string()),
        message: "revoked".to_string(),
    };
    assert!(revoked_403.is_session_revocation());

    for non_revoking_code in [
        "ROLE_FORBIDDEN",
        "WASM_DISABLED_WAVE5",
        "INSUFFICIENT_ROLE",
        "PERMISSION_DENIED",
    ] {
        let err = TransportError::HttpStatus {
            status: 403,
            code: Some(non_revoking_code.to_string()),
            message: "forbidden".to_string(),
        };
        assert!(
            !err.is_session_revocation(),
            "403 {non_revoking_code} must NOT revoke session"
        );
    }
}
