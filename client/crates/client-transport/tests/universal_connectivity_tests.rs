//! R4, R5, and R10-06 unit and mock-server integration tests for `client-transport`:
//! - URL normalization (`normalize_user_server_url`)
//! - Server discovery (`GET /.well-known/aiagent-md`) & origin validation
//! - Connectivity diagnostics & failure classification (`probe_connectivity` / `probe_connectivity_detailed`)
//! - Long-lived SSE client unaffected by REST `overall_timeout`
//! - Explicit CA PEM multi-certificate bundle validation (fail-closed)
//! - Profile-scoped and unprofiled `SecretStore` credential isolation
//! - Strict QR pairing payload parsing & secret rejection

use client_transport::{
    AuthCredentials, ConnectivityFailureKind, DurableSseState, MemorySecretStore, ProductClient,
    ProductClientConfig, ProductOrigin, SECRET_KEY_BEARER_TOKEN, SECRET_KEY_CSRF_TOKEN,
    SECRET_KEY_SESSION_COOKIE, SecretStore, ServerDiscoveryDocument, ServerProfile,
    SseReconnectPolicy, TlsProbeStatus, TlsTrustPolicy, TransportError, classify_probe_error,
    normalize_user_server_url, parse_pairing_qr_payload, scoped_secret_key,
    validate_discovery_origin,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const TEST_ROOT_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBUjCB+aADAgECAhRR4cVXA6ARRP47sQe3A9Wk98PFZzAKBggqhkjOPQQDAjAf\n\
MR0wGwYDVQQDDBRhaWFnZW50LXRlc3Qtcm9vdC1jYTAeFw0yNTAxMDEwMDAwMDBa\n\
Fw0zNTAxMDEwMDAwMDBaMB8xHTAbBgNVBAMMFGFpYWdlbnQtdGVzdC1yb290LWNh\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1qzdAVjrlr1gsj4VGVbXqurYtOSo\n\
yw7Va0DicHUIG/RPVwjYFQ/X46P/essxR/amZyq/NP7qyftve2Ma8dUbQKMTMBEw\n\
DwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiARzT0HKjgAjd9IHeWe\n\
KxVrnZDaWNSX+9YltBVU2s3btgIhAIKSxdlVitAFZjLYWdFVS8qW85wx9rkbYew9\n\
BN783URE\n\
-----END CERTIFICATE-----\n";

const TEST_INTERMEDIATE_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBYzCCAQmgAwIBAgIUGpVTcRrLJF1GSUtHEClIC0Q+hxwwCgYIKoZIzj0EAwIw\n\
JzElMCMGA1UEAwwcYWlhZ2VudC10ZXN0LWludGVybWVkaWF0ZS1jYTAeFw0yNTAx\n\
MDEwMDAwMDBaFw0zNTAxMDEwMDAwMDBaMCcxJTAjBgNVBAMMHGFpYWdlbnQtdGVz\n\
dC1pbnRlcm1lZGlhdGUtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT6567f\n\
YiVuSIKjqMS8mDDuw9p6dlm80jnSBnxoqawsPuexR/8fVlMFJHjyMcRRqk7Bjalz\n\
GQBJkDxr0LNyz02SoxMwETAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gA\n\
MEUCIQCfBkEi0rRfaloTAvlT53xVznxce365Q+7LZRSYUEoeTgIgFUIknuql/9/O\n\
LPZFR7ZSzFOScILJTjOzA5XAkUyZL3A=\n\
-----END CERTIFICATE-----\n";

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn url_normalization_enforces_https_default_and_loopback_only_http() {
    assert_eq!(
        normalize_user_server_url("spaces.example.com").unwrap(),
        "https://spaces.example.com"
    );
    assert_eq!(
        normalize_user_server_url("  SPACES.EXAMPLE.COM:443/// ").unwrap(),
        "https://spaces.example.com"
    );
    assert_eq!(
        normalize_user_server_url("https://spaces.example.com:8443/app/").unwrap(),
        "https://spaces.example.com:8443/app"
    );
    assert_eq!(
        normalize_user_server_url("http://127.0.0.1:8080/").unwrap(),
        "http://127.0.0.1:8080"
    );
    assert_eq!(
        normalize_user_server_url("http://localhost:80/").unwrap(),
        "http://localhost"
    );
    assert_eq!(
        normalize_user_server_url("http://[::1]:8080/").unwrap(),
        "http://[::1]:8080"
    );

    // Reject non-loopback plaintext HTTP, unsupported schemes, userinfo, query, fragment, traversal.
    for bad in [
        "http://spaces.example.com",
        "http://10.0.0.5:8080",
        "http://169.254.169.254",
        "ws://127.0.0.1:8080",
        "ftp://spaces.example.com",
        "https://user:pass@spaces.example.com",
        "https://spaces.example.com?token=abc",
        "https://spaces.example.com#frag",
        "https://spaces.example.com/../etc",
        "",
    ] {
        assert!(
            normalize_user_server_url(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn explicit_ca_pem_accepts_multi_cert_bundle_and_rejects_empty_or_malformed_fail_closed() {
    let origin = ProductOrigin::parse("https://spaces.example.com").unwrap();

    // Single valid CA PEM accepted.
    let single_cfg = ProductClientConfig::new(origin.clone(), AuthCredentials::None)
        .with_tls_trust_policy(TlsTrustPolicy::ExplicitCaPem {
            pem_bytes: TEST_ROOT_CA_PEM.as_bytes().to_vec(),
        });
    assert!(
        ProductClient::new(single_cfg).is_ok(),
        "single valid CA PEM should be accepted"
    );

    // Multi-certificate PEM bundle (root + intermediate CA) accepted.
    let multi_bundle = format!("{TEST_ROOT_CA_PEM}\n{TEST_INTERMEDIATE_CA_PEM}");
    let multi_cfg = ProductClientConfig::new(origin.clone(), AuthCredentials::None)
        .with_tls_trust_policy(TlsTrustPolicy::ExplicitCaPem {
            pem_bytes: multi_bundle.into_bytes(),
        });
    assert!(
        ProductClient::new(multi_cfg).is_ok(),
        "multi-certificate PEM bundle (root + intermediate) should be accepted"
    );

    // Mixed valid + malformed certificate block must fail closed.
    let mixed_malformed = format!(
        "{TEST_ROOT_CA_PEM}\n-----BEGIN CERTIFICATE-----\n@@@not_base64@@@\n-----END CERTIFICATE-----\n"
    );

    let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("whitespace_only", b"   \n\t\r\n  ".to_vec()),
        ("non_utf8", vec![0xff, 0xfe, 0x00, 0x01]),
        ("plain_garbage", b"not-a-valid-pem".to_vec()),
        (
            "unbalanced_markers",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n".to_vec(),
        ),
        (
            "malformed_der_body",
            b"-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n"
                .to_vec(),
        ),
        ("mixed_valid_and_malformed", mixed_malformed.into_bytes()),
    ];

    for (label, pem_bytes) in invalid_cases {
        let cfg = ProductClientConfig::new(origin.clone(), AuthCredentials::None)
            .with_tls_trust_policy(TlsTrustPolicy::ExplicitCaPem { pem_bytes });
        let err = ProductClient::new(cfg).expect_err(&format!(
            "expected invalid ExplicitCaPem case '{label}' to fail closed"
        ));
        assert!(
            matches!(err, TransportError::TlsError(_)),
            "expected TransportError::TlsError for '{label}', got: {err:?}"
        );
    }
}

#[test]
fn discovery_origin_validation_blocks_mismatched_and_non_https_origins() {
    let expected = ProductOrigin::parse("https://spaces.example.com").unwrap();

    let matching = ServerDiscoveryDocument {
        protocol_version: "1".to_string(),
        server_identity: "srv-prod-1".to_string(),
        canonical_origin: "https://spaces.example.com:443/".to_string(),
        api_base: "/v1".to_string(),
        auth_capabilities: serde_json::json!({"bearer": true}),
        sse_capabilities: serde_json::json!({"enabled": true}),
        device_gateway_capabilities: serde_json::json!({"enabled": false}),
        client_compatibility: serde_json::json!({"minVersion": "0.1.0"}),
    };
    validate_discovery_origin(&expected, &matching).unwrap();

    // Arbitrary redirect origin must be rejected!
    let evil = ServerDiscoveryDocument {
        canonical_origin: "https://evil.example.com".to_string(),
        ..matching.clone()
    };
    assert!(matches!(
        validate_discovery_origin(&expected, &evil),
        Err(TransportError::CrossOriginRedirect { .. })
    ));

    // Port mismatch must be rejected!
    let wrong_port = ServerDiscoveryDocument {
        canonical_origin: "https://spaces.example.com:8443".to_string(),
        ..matching.clone()
    };
    assert!(matches!(
        validate_discovery_origin(&expected, &wrong_port),
        Err(TransportError::CrossOriginRedirect { .. })
    ));

    // Non-HTTPS non-loopback origin must be rejected!
    let plaintext = ServerDiscoveryDocument {
        canonical_origin: "http://169.254.169.254".to_string(),
        ..matching
    };
    assert!(matches!(
        validate_discovery_origin(&expected, &plaintext),
        Err(TransportError::InvalidOrigin(_))
    ));
}

#[test]
fn fetch_discovery_and_probe_connectivity_against_mock_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_str = format!("http://127.0.0.1:{}", addr.port());
    let origin_for_server = origin_str.clone();

    let handle = thread::spawn(move || {
        // Serve 2 requests: /.well-known/aiagent-md and /v1/auth/session
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            let (status, body) = if req.starts_with("GET /.well-known/aiagent-md ") {
                (
                    "200 OK",
                    serde_json::json!({
                        "protocolVersion": "1",
                        "serverIdentity": "srv-local-test",
                        "canonicalOrigin": origin_for_server,
                        "apiBase": "/v1",
                        "authCapabilities": {"bearer": true},
                        "sseCapabilities": {"enabled": true},
                        "deviceGatewayCapabilities": {"enabled": false},
                        "clientCompatibility": {"minClientVersion": "0.1.0"}
                    })
                    .to_string(),
                )
            } else {
                (
                    "200 OK",
                    serde_json::json!({
                        "authenticated": true,
                        "authMode": "bearer",
                        "principal": "alice",
                        "role": "admin"
                    })
                    .to_string(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let origin = ProductOrigin::parse_allowing_loopback_http(&origin_str).unwrap();
    let cfg = ProductClientConfig::new(origin, AuthCredentials::bearer("aiag_test_token").unwrap());
    let client = ProductClient::new(cfg).unwrap();

    let report = client.probe_connectivity_detailed();
    let diag = &report.diagnostics;
    assert!(diag.discovery_ok, "expected discovery_ok, got: {diag:?}");
    // Loopback plaintext HTTP never executes a TLS handshake -> tls_ok MUST be false / NotTested.
    assert!(!diag.tls_ok);
    assert_eq!(report.tls_status, TlsProbeStatus::NotTested);
    assert_eq!(report.failure_kind, None);
    assert!(diag.sse_capable);
    assert_eq!(diag.auth_status, "authenticated");
    assert_eq!(diag.server_identity.as_deref(), Some("srv-local-test"));
    assert_eq!(diag.protocol_version.as_deref(), Some("1"));
    assert!(diag.error.is_none());

    handle.join().unwrap();
}

#[test]
fn probe_error_classification_distinguishes_dns_tcp_timeout_tls_and_http_status() {
    // Pre-TLS Io errors MUST NEVER report TlsProbeStatus::Verified (even for HTTPS origins).
    assert_eq!(
        classify_probe_error(
            true,
            &TransportError::Io("dns error: failed to lookup address information".to_string())
        ),
        (ConnectivityFailureKind::Dns, TlsProbeStatus::NotTested)
    );
    assert_eq!(
        classify_probe_error(
            true,
            &TransportError::Io("tcp connect error: Connection refused (os error 111)".to_string())
        ),
        (
            ConnectivityFailureKind::TcpConnect,
            TlsProbeStatus::NotTested
        )
    );
    assert_eq!(
        classify_probe_error(
            true,
            &TransportError::Io("operation timed out: deadline has elapsed".to_string())
        ),
        (ConnectivityFailureKind::Timeout, TlsProbeStatus::NotTested)
    );
    assert_eq!(
        classify_probe_error(
            true,
            &TransportError::TlsError("invalid peer certificate: UnknownIssuer".to_string())
        ),
        (ConnectivityFailureKind::Tls, TlsProbeStatus::Failed)
    );

    // HTTP-layer errors on HTTPS origins prove TLS handshake succeeded.
    assert_eq!(
        classify_probe_error(
            true,
            &TransportError::HttpStatus {
                status: 401,
                code: Some("UNAUTHORIZED".to_string()),
                message: "expired".to_string(),
            }
        ),
        (ConnectivityFailureKind::HttpAuth, TlsProbeStatus::Verified)
    );
    assert_eq!(
        classify_probe_error(
            true,
            &TransportError::HttpStatus {
                status: 503,
                code: None,
                message: "unavailable".to_string(),
            }
        ),
        (
            ConnectivityFailureKind::HttpStatus,
            TlsProbeStatus::Verified
        )
    );
    // On plaintext loopback HTTP, HTTP errors still report TlsProbeStatus::NotTested.
    assert_eq!(
        classify_probe_error(
            false,
            &TransportError::HttpStatus {
                status: 403,
                code: None,
                message: "forbidden".to_string(),
            }
        ),
        (ConnectivityFailureKind::HttpAuth, TlsProbeStatus::NotTested)
    );
}

#[test]
fn probe_connectivity_reports_tls_false_on_tcp_refused_timeout_and_http_errors() {
    // 1. TCP connect refused (bind ephemeral port then close listener immediately).
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let https_closed = ProductOrigin::parse(&format!("https://127.0.0.1:{closed_port}")).unwrap();
    let mut closed_cfg = ProductClientConfig::new(https_closed, AuthCredentials::None);
    // Windows TCP/IP retries SYN to a closed loopback port for ~2s before returning WSAECONNREFUSED.
    closed_cfg.connect_timeout = Duration::from_secs(10);
    closed_cfg.overall_timeout = Duration::from_secs(10);
    let closed_client = ProductClient::new(closed_cfg).unwrap();
    let closed_report = closed_client.probe_connectivity_detailed();
    assert!(!closed_report.diagnostics.discovery_ok);
    assert!(
        !closed_report.diagnostics.tls_ok,
        "pre-TLS TCP connect failure must NEVER report tls_ok=true: {closed_report:?}"
    );
    assert_eq!(closed_report.tls_status, TlsProbeStatus::NotTested);
    assert_eq!(
        closed_report.failure_kind,
        Some(ConnectivityFailureKind::TcpConnect)
    );
    assert_eq!(closed_report.diagnostics.auth_status, "tcp_connect_error");

    // 2. Timeout against a stalling mock TCP server.
    let stall_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let stall_handle = thread::spawn(move || {
        let (mut stream, _) = stall_listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        thread::sleep(Duration::from_millis(350));
    });

    let stall_origin =
        ProductOrigin::parse_allowing_loopback_http(&format!("http://127.0.0.1:{stall_port}"))
            .unwrap();
    let mut stall_cfg = ProductClientConfig::new(stall_origin, AuthCredentials::None);
    stall_cfg.connect_timeout = Duration::from_secs(2);
    stall_cfg.overall_timeout = Duration::from_millis(120);
    let stall_client = ProductClient::new(stall_cfg).unwrap();
    let stall_report = stall_client.probe_connectivity_detailed();
    assert!(!stall_report.diagnostics.discovery_ok);
    assert!(!stall_report.diagnostics.tls_ok);
    assert_eq!(stall_report.tls_status, TlsProbeStatus::NotTested);
    assert_eq!(
        stall_report.failure_kind,
        Some(ConnectivityFailureKind::Timeout)
    );
    assert_eq!(stall_report.diagnostics.auth_status, "timeout");
    stall_handle.join().unwrap();

    // 3. HTTP 401 auth failure vs HTTP 503 status failure on discovery.
    let status_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let status_port = status_listener.local_addr().unwrap().port();
    let status_handle = thread::spawn(move || {
        for (code_line, body) in [
            ("401 Unauthorized", r#"{"error":"UNAUTHORIZED"}"#),
            ("503 Service Unavailable", r#"{"error":"OVERLOADED"}"#),
        ] {
            let (mut stream, _) = status_listener.accept().unwrap();
            let _ = read_http_request(&mut stream);
            let resp = format!(
                "HTTP/1.1 {code_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let status_origin =
        ProductOrigin::parse_allowing_loopback_http(&format!("http://127.0.0.1:{status_port}"))
            .unwrap();
    let status_client = ProductClient::new(ProductClientConfig::new(
        status_origin,
        AuthCredentials::None,
    ))
    .unwrap();

    let auth_report = status_client.probe_connectivity_detailed();
    assert!(!auth_report.diagnostics.discovery_ok);
    assert!(!auth_report.diagnostics.tls_ok);
    assert_eq!(auth_report.tls_status, TlsProbeStatus::NotTested);
    assert_eq!(
        auth_report.failure_kind,
        Some(ConnectivityFailureKind::HttpAuth)
    );
    assert_eq!(auth_report.diagnostics.auth_status, "auth_failed");

    let http_err_report = status_client.probe_connectivity_detailed();
    assert!(!http_err_report.diagnostics.discovery_ok);
    assert!(!http_err_report.diagnostics.tls_ok);
    assert_eq!(http_err_report.tls_status, TlsProbeStatus::NotTested);
    assert_eq!(
        http_err_report.failure_kind,
        Some(ConnectivityFailureKind::HttpStatus)
    );
    assert_eq!(http_err_report.diagnostics.auth_status, "http_error");

    status_handle.join().unwrap();

    // 4. DNS failure on RFC 2606 `.invalid` host must NEVER report tls_ok=true.
    let dns_origin = ProductOrigin::parse("https://nonexistent.aiagent-r10.invalid").unwrap();
    let mut dns_cfg = ProductClientConfig::new(dns_origin, AuthCredentials::None);
    dns_cfg.connect_timeout = Duration::from_secs(2);
    dns_cfg.overall_timeout = Duration::from_secs(2);
    let dns_client = ProductClient::new(dns_cfg).unwrap();
    let dns_report = dns_client.probe_connectivity_detailed();
    assert!(!dns_report.diagnostics.discovery_ok);
    assert!(
        !dns_report.diagnostics.tls_ok,
        "DNS failure must NEVER report tls_ok=true: {dns_report:?}"
    );
    assert_eq!(dns_report.tls_status, TlsProbeStatus::NotTested);
    assert!(
        matches!(
            dns_report.failure_kind,
            Some(ConnectivityFailureKind::Dns | ConnectivityFailureKind::TcpConnect)
        ),
        "expected Dns (or TcpConnect in offline sandbox), got: {:?}",
        dns_report.failure_kind
    );
}

#[test]
fn sse_stream_ignores_rest_overall_timeout_while_rest_enforces_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_str = format!("http://127.0.0.1:{}", addr.port());

    let handle = thread::spawn(move || {
        // Request 1: SSE stream that delays 250ms (> 120ms REST overall_timeout) before emitting frame
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        stream.write_all(headers.as_bytes()).unwrap();
        stream.flush().unwrap();
        thread::sleep(Duration::from_millis(250));
        let frame =
            "id: evt-long-1\nevent: run.state\ndata: {\"runId\":\"r1\",\"state\":\"running\"}\n\n";
        stream.write_all(frame.as_bytes()).unwrap();
        stream.flush().unwrap();
        drop(stream);

        // Request 2: Slow REST request that sleeps 300ms -> should time out at 120ms overall_timeout
        let (mut stream2, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut stream2);
        thread::sleep(Duration::from_millis(300));
        let _ = stream2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    });

    let origin = ProductOrigin::parse_allowing_loopback_http(&origin_str).unwrap();
    let mut cfg = ProductClientConfig::new(origin, AuthCredentials::None);
    cfg.overall_timeout = Duration::from_millis(120);
    cfg.connect_timeout = Duration::from_secs(2);
    let client = ProductClient::new(cfg).unwrap();

    // SSE must survive past overall_timeout (250ms > 120ms)!
    let state = DurableSseState::new(0, SseReconnectPolicy::default());
    let mut sse = client
        .open_channel_sse("chan-1", None, None, state)
        .expect("SSE open should succeed");
    let frame = sse
        .next_frame()
        .expect("SSE read past REST overall_timeout should not abort")
        .expect("expected SSE frame");
    assert_eq!(frame.id.as_deref(), Some("evt-long-1"));

    // REST must still enforce overall_timeout (120ms < 300ms)!
    let rest_res = client.get_json::<serde_json::Value>("/v1/models");
    assert!(
        rest_res.is_err(),
        "expected REST call to time out at overall_timeout"
    );

    handle.join().unwrap();
}

#[test]
fn pairing_qr_parser_validates_uri_and_json_and_rejects_secrets() {
    // Valid URI
    let uri = "aiagent://pair?v=1&url=https%3A%2F%2Fspaces.example.com%3A443%2F&server_id=srv-1&ref=enr_abc123&name=Work+Server";
    let parsed = parse_pairing_qr_payload(uri).unwrap();
    assert_eq!(parsed.protocol_version, 1);
    assert_eq!(parsed.server_url, "https://spaces.example.com");
    assert_eq!(parsed.server_identity.as_deref(), Some("srv-1"));
    assert_eq!(parsed.enrollment_ref.as_deref(), Some("enr_abc123"));
    assert_eq!(parsed.display_name.as_deref(), Some("Work Server"));
    assert!(parsed.requires_user_confirmation);
    assert!(!parsed.grants_device_agent_permissions);

    // Valid versioned JSON
    let json = r#"{"v":1,"url":"spaces.example.com","server_id":"srv-2","ref":"enr_xyz"}"#;
    let parsed_json = parse_pairing_qr_payload(json).unwrap();
    assert_eq!(parsed_json.server_url, "https://spaces.example.com");
    assert!(parsed_json.requires_user_confirmation);
    assert!(!parsed_json.grants_device_agent_permissions);

    // Reject ANY secret key in URI or JSON (including nested)
    let forbidden_cases = [
        "aiagent://pair?v=1&url=https%3A%2F%2Fspaces.example.com&token=aiag_leak",
        "aiagent://pair?v=1&url=https%3A%2F%2Fspaces.example.com&password=hunter2",
        "aiagent://pair?v=1&url=https%3A%2F%2Fspaces.example.com&secret=s3cr3t",
        "aiagent://pair?v=1&url=https%3A%2F%2Fspaces.example.com&private_key=ed25519_raw",
        r#"{"v":1,"url":"https://spaces.example.com","token":"aiag_leak"}"#,
        r#"{"v":1,"url":"https://spaces.example.com","meta":{"private_key":"raw"}}"#,
        r#"{"v":1,"url":"https://spaces.example.com","grantsDeviceAgentPermissions":true}"#,
        r#"{"v":1,"url":"http://spaces.example.com"}"#,
        r#"{"v":2,"url":"https://spaces.example.com"}"#,
    ];
    for bad in forbidden_cases {
        assert!(
            parse_pairing_qr_payload(bad).is_err(),
            "expected QR payload '{bad}' to be rejected"
        );
    }
}

#[test]
fn profile_scoped_secret_store_isolates_credentials_across_servers() {
    let store = Arc::new(MemorySecretStore::new());

    let p_a = ServerProfile::new("srv-a", "Server A", "https://a.example.com").unwrap();
    let p_b = ServerProfile::new("srv-b", "Server B", "https://b.example.com").unwrap();
    assert_ne!(p_a.isolation_scope_key(), p_b.isolation_scope_key());

    let client_a = ProductClient::with_secret_store(
        ProductClientConfig::new(
            ProductOrigin::parse(&p_a.canonical_origin).unwrap(),
            AuthCredentials::bearer("aiag_token_a").unwrap(),
        )
        .with_profile_id(&p_a.profile_id),
        Some(store.clone()),
    )
    .unwrap();

    let client_b = ProductClient::with_secret_store(
        ProductClientConfig::new(
            ProductOrigin::parse(&p_b.canonical_origin).unwrap(),
            AuthCredentials::bearer("aiag_token_b").unwrap(),
        )
        .with_profile_id(&p_b.profile_id),
        Some(store.clone()),
    )
    .unwrap();

    let key_a = scoped_secret_key("srv-a", SECRET_KEY_BEARER_TOKEN).unwrap();
    let key_b = scoped_secret_key("srv-b", SECRET_KEY_BEARER_TOKEN).unwrap();
    assert_eq!(store.get(&key_a).unwrap().unwrap().expose(), "aiag_token_a");
    assert_eq!(store.get(&key_b).unwrap().unwrap().expose(), "aiag_token_b");

    // Purging Server A must NOT delete Server B's credentials!
    client_a.purge_credentials();
    assert!(store.get(&key_a).unwrap().is_none());
    assert_eq!(store.get(&key_b).unwrap().unwrap().expose(), "aiag_token_b");
    assert!(client_b.has_credentials());
}

#[test]
fn unprofiled_purge_credentials_never_wipes_scoped_profiles_and_401_is_isolated() {
    let store = Arc::new(MemorySecretStore::new());

    // 1. Scoped profiles A (session cookie + CSRF) and B (bearer).
    let _client_a = ProductClient::with_secret_store(
        ProductClientConfig::new(
            ProductOrigin::parse("https://a.example.com").unwrap(),
            AuthCredentials::session_cookie(
                "aiagent_session=sess_a",
                Some("csrf_a_token".to_string()),
            )
            .unwrap(),
        )
        .with_profile_id("srv-a"),
        Some(store.clone()),
    )
    .unwrap();

    let client_b = ProductClient::with_secret_store(
        ProductClientConfig::new(
            ProductOrigin::parse("https://b.example.com").unwrap(),
            AuthCredentials::bearer("aiag_token_b").unwrap(),
        )
        .with_profile_id("srv-b"),
        Some(store.clone()),
    )
    .unwrap();

    // 2. Unprofiled client (`profile_id: None`) sharing the same SecretStore.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        let body = r#"{"error":"SESSION_EXPIRED"}"#;
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let unprofiled_origin =
        ProductOrigin::parse_allowing_loopback_http(&format!("http://127.0.0.1:{}", addr.port()))
            .unwrap();
    let unprofiled_client = ProductClient::with_secret_store(
        ProductClientConfig::new(
            unprofiled_origin,
            AuthCredentials::session_cookie(
                "aiagent_session=default_sess",
                Some("default_csrf".to_string()),
            )
            .unwrap(),
        ),
        Some(store.clone()),
    )
    .unwrap();
    // Also populate default bearer key to verify all three unprofiled keys are cleared.
    store
        .set(
            SECRET_KEY_BEARER_TOKEN,
            &client_transport::SecretString::new("aiag_default_bearer").unwrap(),
        )
        .unwrap();

    // Triggering 401 on the unprofiled client calls purge_credentials() internally.
    let err = unprofiled_client
        .get_json::<serde_json::Value>("/v1/models")
        .expect_err("expected 401 error");
    assert!(err.is_auth_failure());
    handle.join().unwrap();

    // Unprofiled keys must be deleted.
    assert!(!unprofiled_client.has_credentials());
    assert!(store.get(SECRET_KEY_SESSION_COOKIE).unwrap().is_none());
    assert!(store.get(SECRET_KEY_CSRF_TOKEN).unwrap().is_none());
    assert!(store.get(SECRET_KEY_BEARER_TOKEN).unwrap().is_none());

    // Scoped profile A and profile B credentials MUST remain completely intact!
    let key_a_cookie = scoped_secret_key("srv-a", SECRET_KEY_SESSION_COOKIE).unwrap();
    let key_a_csrf = scoped_secret_key("srv-a", SECRET_KEY_CSRF_TOKEN).unwrap();
    let key_b_bearer = scoped_secret_key("srv-b", SECRET_KEY_BEARER_TOKEN).unwrap();
    assert_eq!(
        store.get(&key_a_cookie).unwrap().unwrap().expose(),
        "aiagent_session=sess_a"
    );
    assert_eq!(
        store.get(&key_a_csrf).unwrap().unwrap().expose(),
        "csrf_a_token"
    );
    assert_eq!(
        store.get(&key_b_bearer).unwrap().unwrap().expose(),
        "aiag_token_b"
    );
    assert!(client_b.has_credentials());
}
