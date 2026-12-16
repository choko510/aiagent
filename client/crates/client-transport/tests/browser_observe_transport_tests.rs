#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "native-http",
    feature = "allow-loopback-http"
))]

use client_transport::observe_ws::{
    CreateObservationRequestDto, IssueTakeoverTicketRequestDto, ObserveFrameDecoder,
    ObserveFrameMeta, RedeemTakeoverTicketRequestDto, TakeoverHandbackRequestDto,
    TakeoverInputRequestDto,
};
use client_transport::secret_store::{
    MemorySecretStore, PlatformSecretBridge, SECRET_KEY_BEARER_TOKEN, SECRET_KEY_CSRF_TOKEN,
    SECRET_KEY_SESSION_COOKIE, SecretStore, SecretStoreBackend, WindowsCredentialStoreAdapter,
    WindowsCredentialStorePolicy, purge_profile_credentials, scoped_secret_key,
};
use client_transport::{
    AuthCredentials, ProductClient, ProductClientConfig, ProductOrigin, SecretString,
    TransportError,
};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Default)]
struct MockWindowsCredManBridge {
    entries: Mutex<BTreeMap<(String, String), String>>,
}

impl PlatformSecretBridge for MockWindowsCredManBridge {
    fn read_secret(
        &self,
        service: &str,
        key: &str,
    ) -> Result<Option<SecretString>, TransportError> {
        let guard = self.entries.lock().unwrap();
        match guard.get(&(service.to_string(), key.to_string())) {
            Some(v) => Ok(Some(SecretString::new(v.clone())?)),
            None => Ok(None),
        }
    }

    fn write_secret(
        &self,
        service: &str,
        key: &str,
        value: &SecretString,
    ) -> Result<(), TransportError> {
        let mut guard = self.entries.lock().unwrap();
        guard.insert(
            (service.to_string(), key.to_string()),
            value.expose().to_string(),
        );
        Ok(())
    }

    fn delete_secret(&self, service: &str, key: &str) -> Result<(), TransportError> {
        let mut guard = self.entries.lock().unwrap();
        guard.remove(&(service.to_string(), key.to_string()));
        Ok(())
    }

    fn purge_service(&self, service: &str) -> Result<(), TransportError> {
        let mut guard = self.entries.lock().unwrap();
        guard.retain(|(svc, _), _| svc != service);
        Ok(())
    }
}

fn spawn_mock_http<F>(
    expected_requests: usize,
    handler: F,
) -> (String, thread::JoinHandle<Vec<(String, String)>>)
where
    F: Fn(&str, &str, &str) -> (u16, Vec<u8>) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_bytes).unwrap();
            }
            let body_str = String::from_utf8_lossy(&body_bytes).to_string();
            seen.push((method.clone(), path.clone()));
            let (status, resp_body) = handler(&method, &path, &body_str);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                403 => "Forbidden",
                409 => "Conflict",
                503 => "Service Unavailable",
                _ => "Error",
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&resp_body).unwrap();
            stream.flush().unwrap();
        }
        seen
    });
    (base, handle)
}

#[test]
fn spec_gap_0083_windows_dpapi_adapter_contract_and_profile_isolation() {
    // 1. Unattached adapter must fail closed (never fall back to plaintext).
    let unattached =
        WindowsCredentialStoreAdapter::unattached(WindowsCredentialStorePolicy::default());
    assert_eq!(
        unattached.backend_kind(),
        SecretStoreBackend::WindowsDpapiCredentialManager
    );
    assert!(unattached.get(SECRET_KEY_SESSION_COOKIE).is_err());

    // 2. Weakened policy must be rejected.
    let weak_policy = WindowsCredentialStorePolicy {
        service_name: "aiagent-client-desktop".to_string(),
        require_dpapi_current_user: false,
        forbid_plaintext_fallback: true,
    };
    assert!(
        WindowsCredentialStoreAdapter::with_bridge(
            weak_policy,
            Arc::new(MockWindowsCredManBridge::default()),
        )
        .is_err()
    );

    // 3. Valid bridge persists and isolates per-profile credentials across simulated restarts.
    let bridge = Arc::new(MockWindowsCredManBridge::default());
    let adapter = WindowsCredentialStoreAdapter::with_bridge(
        WindowsCredentialStorePolicy::default(),
        Arc::clone(&bridge) as Arc<dyn PlatformSecretBridge>,
    )
    .expect("valid adapter");

    let p1_cookie = scoped_secret_key("prof-a", SECRET_KEY_SESSION_COOKIE).unwrap();
    let p1_csrf = scoped_secret_key("prof-a", SECRET_KEY_CSRF_TOKEN).unwrap();
    let p2_bearer = scoped_secret_key("prof-b", SECRET_KEY_BEARER_TOKEN).unwrap();

    adapter
        .set(
            &p1_cookie,
            &SecretString::new("aiagent_session=s1").unwrap(),
        )
        .unwrap();
    adapter
        .set(&p1_csrf, &SecretString::new("csrf-1").unwrap())
        .unwrap();
    adapter
        .set(&p2_bearer, &SecretString::new("tok-b").unwrap())
        .unwrap();

    // Purging prof-a must NOT touch prof-b.
    purge_profile_credentials(&adapter, Some("prof-a")).unwrap();
    assert!(adapter.get(&p1_cookie).unwrap().is_none());
    assert!(adapter.get(&p1_csrf).unwrap().is_none());
    assert_eq!(adapter.get(&p2_bearer).unwrap().unwrap().expose(), "tok-b");

    // Non-Windows desktop fail-closed fallback reports dedicated backend kind.
    let fallback = MemorySecretStore::desktop_fail_closed();
    assert_eq!(
        fallback.backend_kind(),
        SecretStoreBackend::DesktopFailClosedMemory
    );
}

#[test]
fn spec_gap_0084_browser_observe_and_takeover_http_roundtrip_and_webp_decode() {
    let sess_id = "0193a5b0-1111-7000-8000-000000000001";
    let sub_id = "0193a5b0-2222-7000-8000-000000000002";

    let (base, handle) = spawn_mock_http(11, move |method, path, _body| {
        match (method, path) {
        ("GET", p) if p.ends_with("/live-observation") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "sessionId": sess_id,
                "taskId": "task-1",
                "observationAvailable": true,
                "state": "ACTIVE",
                "mode": "AGENT",
                "sessionGeneration": 1,
                "activeTabId": "tab-1",
                "tabs": [
                    {"tabId": "tab-1", "title": "Docs", "safeOrigin": "https://example.com", "active": true, "pageGeneration": 1},
                    {"tabId": "tab-2", "title": "Login", "safeOrigin": "https://auth.example.com", "active": false, "pageGeneration": 1}
                ],
                "supportedTransports": ["aiagent-observe-v1"],
                "observeOnly": true
            }))
            .unwrap(),
        ),
        ("GET", p) if p.ends_with("/observation") => (
            200,
            serde_json::to_vec(&serde_json::json!({"sessionId": sess_id, "url": "https://example.com"})).unwrap(),
        ),
        ("POST", p) if p.ends_with("/observations") => (
            201,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "subscriptionId": sub_id,
                "sessionId": sess_id,
                "tabId": "tab-1",
                "sessionGeneration": 1,
                "pageGeneration": 1,
                "transport": "ws_frames",
                "subprotocol": "aiagent-observe-v1",
                "wsPath": format!("/v1/browser/sessions/{sess_id}/observations/{sub_id}/frames"),
                "ticket": "secret-observe-ticket-9999",
                "expiresAt": "2026-12-15T05:00:00Z",
                "observeOnly": true
            }))
            .unwrap(),
        ),
        ("GET", p) if p.ends_with(&format!("/observations/{sub_id}")) => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "subscriptionId": sub_id,
                "sessionId": sess_id,
                "tabId": "tab-1",
                "state": "LIVE",
                "framesSent": 12,
                "framesDropped": 0,
                "bytesSent": 48000,
                "observeOnly": true
            }))
            .unwrap(),
        ),
        ("POST", p) if p.ends_with("/tab") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "subscriptionId": sub_id,
                "sessionId": sess_id,
                "tabId": "tab-2",
                "safeOrigin": "https://auth.example.com",
                "pageGeneration": 2,
                "observeOnly": true
            }))
            .unwrap(),
        ),
        ("POST", p) if p.ends_with("/close") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "subscriptionId": sub_id,
                "sessionId": sess_id,
                "state": "ENDED",
                "observeOnly": true
            }))
            .unwrap(),
        ),
        ("POST", p) if p.ends_with("/takeover/ticket") => (
            201,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "sessionId": sess_id,
                "ticketId": "tk-1",
                "ticket": "secret-takeover-ticket-8888",
                "audience": "browser_takeover",
                "reason": "NEEDS_LOGIN",
                "expiresAt": "2026-12-15T05:05:00Z"
            }))
            .unwrap(),
        ),
        ("POST", p) if p.ends_with("/takeover/redeem") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "leaseId": "lease-1",
                "sessionId": sess_id,
                "mode": "HUMAN",
                "generation": 2
            }))
            .unwrap(),
        ),
        ("POST", p) if p.ends_with("/takeover/input") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "accepted": true,
                "status": "APPLIED",
                "sequence": 1,
                "deduplicated": false,
                "inputCount": 1
            }))
            .unwrap(),
        ),
        ("POST", p) if p.ends_with("/takeover/handback") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "1.0",
                "leaseId": "lease-1",
                "mode": "AGENT",
                "generation": 3,
                "state": "ACTIVE"
            }))
            .unwrap(),
        ),
        ("GET", p) if p.ends_with("/takeover/status") => (
            200,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": "browser-takeover-v1",
                "sessionId": sess_id,
                "agentPaused": false,
                "mode": "AGENT",
                "state": "IDLE",
                "generation": 3
            }))
            .unwrap(),
        ),
        _ => (404, b"{}".to_vec()),
    }
    });

    let origin = ProductOrigin::parse_allowing_loopback_http(&base).unwrap();
    let cfg = ProductClientConfig::new(origin, AuthCredentials::bearer("tok-obs").unwrap());
    let client = ProductClient::new(cfg).unwrap();

    let status = client.get_live_observation_status(sess_id).unwrap();
    assert!(status.observation_available);
    assert_eq!(status.tabs.len(), 2);

    let snap = client.get_browser_observation(sess_id).unwrap();
    assert_eq!(snap["sessionId"], sess_id);

    let created = client
        .create_observation(
            sess_id,
            &CreateObservationRequestDto {
                tab_id: Some("tab-1".into()),
                fps: Some(2.0),
                format: Some("webp".into()),
            },
            Some("idem-obs-1"),
        )
        .unwrap();
    // Debug formatting must never leak the opaque observe ticket.
    assert!(!format!("{created:?}").contains("secret-observe-ticket-9999"));
    assert_eq!(created.subscription_id, sub_id);

    let ws_url = client.observe_frames_ws_url(sess_id, sub_id).unwrap();
    assert!(ws_url.starts_with("ws://127.0.0.1:"));
    assert!(!ws_url.contains("ticket"));

    let sub = client
        .get_observation_subscription(sess_id, sub_id)
        .unwrap();
    assert_eq!(sub.state, "LIVE");
    assert_eq!(sub.frames_sent, 12);

    let switched = client
        .switch_observation_tab(sess_id, sub_id, "tab-2")
        .unwrap();
    assert_eq!(switched.tab_id, "tab-2");
    assert_eq!(switched.page_generation, 2);

    let closed = client.close_observation(sess_id, sub_id).unwrap();
    assert_eq!(closed.state, "ENDED");

    let tk = client
        .issue_takeover_ticket(sess_id, &IssueTakeoverTicketRequestDto::default())
        .unwrap();
    assert!(!format!("{tk:?}").contains("secret-takeover-ticket-8888"));

    let redeemed = client
        .redeem_takeover_ticket(
            sess_id,
            &RedeemTakeoverTicketRequestDto {
                ticket: tk.ticket,
                lease_ttl_seconds: Some(300),
            },
        )
        .unwrap();
    assert_eq!(redeemed.lease_id, "lease-1");

    let input_resp = client
        .forward_takeover_input(
            sess_id,
            &TakeoverInputRequestDto {
                lease_id: redeemed.lease_id.clone(),
                kind: "click".into(),
                x: Some(120.0),
                y: Some(240.0),
                selector: None,
                text: None,
                key: None,
                delta_x: None,
                delta_y: None,
                url: None,
                sensitive: false,
                sequence: Some(1),
                idempotency_key: Some("idem-in-1".into()),
            },
        )
        .unwrap();
    assert_eq!(input_resp.status.as_str(), "APPLIED");

    let handback = client
        .handback_takeover_control(
            sess_id,
            &TakeoverHandbackRequestDto {
                lease_id: Some(redeemed.lease_id),
                storage_state_attached: true,
            },
        )
        .unwrap();
    assert_eq!(handback.generation, 3);

    let tk_status = client.get_takeover_status(sess_id).unwrap();
    assert!(!tk_status.is_human_takeover_active());

    let seen = handle.join().unwrap();
    assert_eq!(seen.len(), 11);

    // WebP binary frame decode with backend privacy_state="ALLOW"
    let mut decoder = ObserveFrameDecoder::default();
    let meta = ObserveFrameMeta {
        frame_type: "frame".into(),
        session_id: sess_id.into(),
        subscription_id: sub_id.into(),
        tab_id: Some("tab-2".into()),
        frame_seq: 1,
        captured_at: Some("2026-12-15T05:00:01Z".into()),
        width: 800,
        height: 600,
        mime_type: "image/webp".into(),
        session_generation: 1,
        page_generation: 2,
        privacy_state: Some("ALLOW".into()),
        privacy_blocked: false,
        revocation_epoch: Some(0),
        safe_origin: Some("https://auth.example.com".into()),
    };
    let webp_payload = b"RIFF\x10\x00\x00\x00WEBPVP8 \x04\x00\x00\x00";
    let encoded = ObserveFrameDecoder::encode_binary_frame(&meta, webp_payload).unwrap();
    let decoded = decoder.decode_binary_frame(&encoded).unwrap();
    assert_eq!(decoded.image_bytes, webp_payload);
}
