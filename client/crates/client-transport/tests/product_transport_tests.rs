use client_transport::{
    ApprovalDecisionRequest, AttachmentUploadInitRequest, AuthCredentials, CreateChannelRequest,
    CreateSpaceRequest, DurableSseState, LoginRequestDto, MemorySecretStore, MessagePageQuery,
    ObserveFrameDecoder, ObserveFrameMeta, ProductClient, ProductClientConfig, ProductOrigin,
    RedirectPolicy, SECRET_KEY_CSRF_TOKEN, SECRET_KEY_SESSION_COOKIE, SecretStore, SecretString,
    SendMessageRequest, SseFrame, SseReconnectPolicy, TransportError,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn spawn_mock_server<F>(max_requests: usize, handler: F) -> (String, thread::JoinHandle<()>)
where
    F: Fn(&str, &str, &[(String, String)], &str) -> (u16, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handler = Arc::new(handler);
    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let (mut stream, _) = match listener.accept() {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            let mut headers = Vec::new();
            let mut content_length: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key = k.trim().to_string();
                    let val = v.trim().to_string();
                    if key.eq_ignore_ascii_case("content-length") {
                        content_length = val.parse().unwrap_or(0);
                    }
                    headers.push((key, val));
                }
            }
            let mut body_buf = vec![0u8; content_length];
            if content_length > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let body_str = String::from_utf8_lossy(&body_buf).to_string();
            let (status, resp_headers, resp_body) = handler(&method, &path, &headers, &body_str);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                204 => "No Content",
                302 => "Found",
                401 => "Unauthorized",
                410 => "Gone",
                _ => "Error",
            };
            let mut resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                resp_body.len()
            );
            for (k, v) in resp_headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(&resp_body);
            let _ = stream.flush();
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[test]
fn product_origin_rejects_remote_http_and_query_tokens_and_redacts_secrets() {
    assert!(matches!(
        ProductOrigin::parse("http://api.example.com"),
        Err(TransportError::InvalidOrigin(_))
    ));
    assert!(matches!(
        ProductOrigin::parse("https://api.example.com?token=secret123"),
        Err(TransportError::InvalidOrigin(_))
    ));
    let https = ProductOrigin::parse("https://api.example.com").expect("valid https");
    assert!(https.is_https());

    let creds = AuthCredentials::session_cookie(
        "aiagent_session=cookie_secret_777",
        Some("csrf_secret_888".to_string()),
    )
    .expect("creds");
    let dbg = format!("{creds:?}");
    assert!(!dbg.contains("csrf_secret_888"));
    assert!(!dbg.contains("cookie_secret_777"));
    assert!(dbg.contains("<REDACTED>"));

    let bearer = AuthCredentials::bearer("super_secret_bearer_999").expect("bearer");
    let b_dbg = format!("{bearer:?}");
    assert!(!b_dbg.contains("super_secret_bearer_999"));
    assert!(b_dbg.contains("<REDACTED>"));
}

#[test]
fn auth_login_csrf_secret_store_and_401_purge_work() {
    let store = Arc::new(MemorySecretStore::new());
    let (base, handle) = spawn_mock_server(3, |method, path, headers, _body| {
        if method == "POST" && path == "/v1/auth/session" {
            return (
                200,
                vec![
                    ("Content-Type".into(), "application/json".into()),
                    (
                        "Set-Cookie".into(),
                        "aiagent_session=sess_xyz; HttpOnly".into(),
                    ),
                ],
                br#"{"authenticated":true,"userId":"u1","csrfToken":"csrf_abc"}"#.to_vec(),
            );
        }
        if method == "GET" && path == "/v1/auth/session" {
            let has_cookie = headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("cookie") && v.contains("aiagent_session=sess_xyz")
            });
            assert!(has_cookie, "session cookie must be sent");
            return (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                br#"{"authenticated":true,"userId":"u1","csrfToken":"csrf_abc"}"#.to_vec(),
            );
        }
        if method == "GET" && path == "/v1/ui/spaces" {
            return (
                401,
                vec![("Content-Type".into(), "application/json".into())],
                br#"{"detail":"session revoked"}"#.to_vec(),
            );
        }
        (404, vec![], vec![])
    });

    let cfg = ProductClientConfig::new(
        ProductOrigin::parse_allowing_loopback_http(&base).expect("loopback"),
        AuthCredentials::None,
    );
    let client = ProductClient::with_secret_store(cfg, Some(store.clone())).expect("client");

    let session = client
        .login(&LoginRequestDto {
            token: "dev-bootstrap-token".into(),
            ttl_seconds: Some(3600),
        })
        .expect("login");
    assert!(session.authenticated);
    assert_eq!(
        store
            .get(SECRET_KEY_CSRF_TOKEN)
            .expect("get")
            .unwrap()
            .expose(),
        "csrf_abc"
    );
    assert!(
        store
            .get(SECRET_KEY_SESSION_COOKIE)
            .expect("get")
            .unwrap()
            .expose()
            .contains("sess_xyz")
    );

    let check = client.get_auth_session().expect("session");
    assert_eq!(check.user_id.as_deref(), Some("u1"));

    // 401 must purge credentials from SecretStore
    let err = client.list_spaces().unwrap_err();
    assert!(matches!(
        err,
        TransportError::HttpStatus { status: 401, .. }
    ));
    assert!(store.get(SECRET_KEY_CSRF_TOKEN).expect("get").is_none());
    assert!(store.get(SECRET_KEY_SESSION_COOKIE).expect("get").is_none());

    handle.join().expect("server");
}

#[test]
fn spaces_channels_cursor_idempotency_and_3step_upload_work() {
    let seen_idem = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_idem_srv = seen_idem.clone();
    let (base, handle) = spawn_mock_server(6, move |method, path, headers, body| {
        let csrf = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-csrf-token"))
            .map(|(_, v)| v.as_str());
        if matches!(method, "POST" | "PUT") {
            assert_eq!(
                csrf,
                Some("csrf_tok_1"),
                "CSRF token required on mutating requests"
            );
        }
        if let Some((_, idem)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("idempotency-key"))
        {
            seen_idem_srv.lock().unwrap().push(idem.clone());
        }
        match (method, path) {
            ("POST", "/v1/ui/spaces") => (
                201,
                vec![("Content-Type".into(), "application/json".into())],
                br#"{"space":{"id":"sp1","name":"Work","description":"","pinned":false,"archived":false,"revision":1,"channelCount":1},"defaultChannel":{"id":"ch1","spaceId":"sp1","kind":"text","name":"general","description":"","isDefault":true,"pinned":false,"archived":false,"revision":1}}"#.to_vec(),
            ),
            ("POST", "/v1/ui/spaces/sp1/channels") => (
                201,
                vec![("Content-Type".into(), "application/json".into())],
                br#"{"channel":{"id":"ch2","spaceId":"sp1","kind":"text","name":"dev","description":"","isDefault":false,"pinned":false,"archived":false,"revision":1}}"#.to_vec(),
            ),
            ("GET", p) if p.starts_with("/v1/ui/channels/ch1/messages?") => {
                assert!(p.contains("before=cur_10"));
                assert!(p.contains("limit=50"));
                (
                    200,
                    vec![("Content-Type".into(), "application/json".into())],
                    br#"{"items":[{"id":"m1","spaceId":"sp1","channelId":"ch1","role":"user","content":"hi","artifactIds":[]}],"activeRuns":[],"pageInfo":{"limit":50,"hasMoreOlder":true,"hasMoreNewer":false,"oldestCursor":"cur_1","newestCursor":"cur_10"}}"#.to_vec(),
                )
            }
            ("POST", "/v1/ui/channels/ch1/messages") => {
                assert!(body.contains("hello"));
                (
                    201,
                    vec![("Content-Type".into(), "application/json".into())],
                    br#"{"message":{"id":"m2","spaceId":"sp1","channelId":"ch1","role":"user","content":"hello","artifactIds":[],"idempotencyKey":"idem-msg-1"},"replayed":false}"#.to_vec(),
                )
            }
            ("POST", "/v1/multimodal/uploads") => (
                201,
                vec![("Content-Type".into(), "application/json".into())],
                br#"{"uploadId":"up_1","maxChunkBytes":1048576}"#.to_vec(),
            ),
            ("PUT", "/v1/multimodal/uploads/up_1/chunks/0") => (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                br#"{"uploadId":"up_1","index":0,"receivedBytes":5}"#.to_vec(),
            ),
            _ => (404, vec![], vec![]),
        }
    });

    let creds =
        AuthCredentials::session_cookie("aiagent_session=s1", Some("csrf_tok_1".to_string()))
            .unwrap();
    let cfg = ProductClientConfig::new(
        ProductOrigin::parse_allowing_loopback_http(&base).expect("loopback"),
        creds,
    );
    let client = ProductClient::new(cfg).expect("client");

    let sp = client
        .create_space(&CreateSpaceRequest {
            name: "Work".into(),
            icon: None,
            accent: None,
            description: None,
        })
        .expect("create space");
    assert_eq!(sp.space.id, "sp1");

    let ch = client
        .create_space_channel(
            "sp1",
            &CreateChannelRequest {
                name: "dev".into(),
                kind: None,
                description: None,
            },
        )
        .expect("create channel");
    assert_eq!(ch.id, "ch2");

    let page = client
        .list_channel_messages_page(
            "ch1",
            &MessagePageQuery {
                before: Some("cur_10".into()),
                after: None,
                limit: Some(50),
            },
        )
        .expect("list messages");
    assert_eq!(page.items.len(), 1);
    assert!(page.page_info.has_more_older);

    let sent = client
        .send_channel_message(
            "ch1",
            &SendMessageRequest {
                content: "hello".into(),
                model: Some("gpt-5".into()),
                artifact_ids: vec![],
                idempotency_key: Some("idem-msg-1".into()),
                dispatch_task: Some(true),
                reply_to_message_id: None,
                referenced_channel_ids: vec![],
                referenced_message_ids: vec![],
            },
        )
        .expect("send message");
    assert_eq!(sent.message.id, "m2");

    let init = client
        .upload_attachment_init(&AttachmentUploadInitRequest {
            file_name: "hello.txt".into(),
            declared_media_type: "text/plain".into(),
            byte_length: 5,
            sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
            idempotency_key: "idem-up-1".into(),
        })
        .expect("init upload");
    let ack = client
        .upload_attachment_chunk(&init.upload_id, 0, b"hello")
        .expect("chunk");
    assert_eq!(ack.received_bytes, 5);

    let keys = seen_idem.lock().unwrap();
    assert!(keys.contains(&"idem-msg-1".to_string()));
    assert!(keys.contains(&"idem-up-1".to_string()));
    let _ = SecretString::new("unused_check");
    handle.join().expect("server");
}

#[test]
fn approval_disconnect_returns_outcome_unknown_and_cross_origin_redirect_is_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        // Request 1: drop connection immediately -> OutcomeUnknown
        if let Ok((stream, _)) = listener.accept() {
            drop(stream);
        }
        // Request 2: cross-origin redirect -> CrossOriginRedirect
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/steal\r\nContent-Length: 0\r\n\r\n",
            );
            let _ = stream.flush();
        }
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let mut cfg = ProductClientConfig::new(
        ProductOrigin::parse_allowing_loopback_http(&base).expect("loopback"),
        AuthCredentials::None,
    );
    cfg.redirect_policy = RedirectPolicy::SameOriginOnly { max_redirects: 2 };
    let client = ProductClient::new(cfg).expect("client");

    let err = client
        .submit_approval_decision(
            "apr_1",
            &ApprovalDecisionRequest {
                schema_version: "1.0".into(),
                decision: "approve".into(),
                request_sha256: "deadbeef".into(),
                record_version: 1,
                goal_revision: 1,
                idempotency_key: "idem-apr-1".into(),
                reason: None,
            },
        )
        .unwrap_err();
    assert!(
        err.is_outcome_unknown(),
        "expected OutcomeUnknown, got {err:?}"
    );

    let redir_err = client.list_spaces().unwrap_err();
    assert!(
        matches!(redir_err, TransportError::CrossOriginRedirect { .. }),
        "expected CrossOriginRedirect, got {redir_err:?}"
    );
    handle.join().expect("server");
}

#[test]
fn sse_410_and_last_event_id_and_observe_ws_frame_decoder_work() {
    let (base, handle) = spawn_mock_server(1, |method, path, headers, _body| {
        assert_eq!(method, "GET");
        assert!(path.starts_with("/v1/ui/channels/ch1/stream"));
        let last_id = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("last-event-id"))
            .map(|(_, v)| v.as_str());
        assert_eq!(last_id, Some("evt_99"));
        (410, vec![], br#"{"detail":"cursor expired"}"#.to_vec())
    });

    let cfg = ProductClientConfig::new(
        ProductOrigin::parse_allowing_loopback_http(&base).expect("loopback"),
        AuthCredentials::None,
    );
    let client = ProductClient::new(cfg).expect("client");
    let mut sse_state = DurableSseState::new(1, SseReconnectPolicy::default());
    sse_state
        .record_frame(&SseFrame {
            id: Some("evt_99".into()),
            event: Some("message.delta".into()),
            data: "{}".into(),
            retry_ms: None,
        })
        .expect("record frame");
    let res = client.open_channel_sse("ch1", None, None, sse_state);
    assert!(matches!(res, Err(TransportError::CursorExpired410 { .. })));
    handle.join().expect("server");

    // Observe WS binary frame: [4-byte BE meta len][JSON meta][JPEG bytes]
    let meta = ObserveFrameMeta {
        frame_type: "frame".into(),
        session_id: "obs_1".into(),
        subscription_id: "sub_1".into(),
        tab_id: Some("tab_1".into()),
        frame_seq: 42,
        captured_at: Some("2026-12-07T00:00:00Z".into()),
        width: 1280,
        height: 720,
        mime_type: "image/jpeg".into(),
        session_generation: 3,
        page_generation: 2,
        privacy_state: Some("CLEAR".into()),
        privacy_blocked: false,
        revocation_epoch: Some(1),
        safe_origin: Some("https://example.com".into()),
    };
    let meta_bytes = serde_json::to_vec(&meta).unwrap();
    let jpeg = [0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    let mut payload = Vec::new();
    payload.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
    payload.extend_from_slice(&meta_bytes);
    payload.extend_from_slice(&jpeg);

    let mut decoder = ObserveFrameDecoder::new(4 * 1024 * 1024, 1);
    let frame = decoder
        .decode_binary_frame(&payload)
        .expect("decode observe frame");
    assert_eq!(frame.meta.session_generation, 3);
    assert_eq!(frame.image_bytes, jpeg);
}

#[test]
fn r11_01_capability_execute_request_omits_user_confirmed_and_builds_confirm_request() {
    use client_transport::{
        CapabilityConfirmChallenge, CapabilityConfirmRequest, CapabilityConfirmResponse,
        CapabilityExecuteV2Request, ROUTE_UI_V2_CAPABILITIES_CONFIRM,
        build_confirm_capability_request, parse_confirmation_challenge_from_error,
    };

    let req = CapabilityExecuteV2Request {
        extension_id: "ext.context-meter".to_string(),
        release_sha256: "a".repeat(64),
        capability_id: "context.compact.run".to_string(),
        payload: serde_json::json!({"chatId": "chat-1", "strategy": "auto"}),
        confirmation_token: None,
        artifact_sha256: Some("a".repeat(64)),
        config_revision: Some(4),
        revocation_epoch: Some(2),
        idempotency_key: Some("idem-1".to_string()),
        approval_binding_sha256: None,
    };
    let json = serde_json::to_string(&req).expect("serialize");
    assert!(
        !json.contains("userConfirmed"),
        "must never emit userConfirmed bypass"
    );
    assert!(
        !json.contains("confirmationToken"),
        "None token must be omitted"
    );

    let err_409 = serde_json::json!({
        "detail": {
            "code": "USER_CONFIRMATION_REQUIRED",
            "confirmationChallenge": {
                "challengeId": "ch-99",
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "releaseId": "rel-1",
                "artifactSha256": "a".repeat(64),
                "payloadSha256": "b".repeat(64),
                "configRevision": 4,
                "revocationEpoch": 2,
                "expiresAt": "2026-12-10T14:00:00Z",
                "summary": "Compact context for chat-1"
            }
        }
    })
    .to_string();

    let challenge: CapabilityConfirmChallenge =
        parse_confirmation_challenge_from_error(409, &err_409).expect("parse 409 challenge");
    assert_eq!(challenge.challenge_id, "ch-99");
    assert_eq!(challenge.extension_id, "ext.context-meter");
    assert_eq!(challenge.summary, "Compact context for chat-1");
    assert!(parse_confirmation_challenge_from_error(403, &err_409).is_none());

    let confirm_req = CapabilityConfirmRequest::from(&challenge);
    let http_req = build_confirm_capability_request(
        &confirm_req,
        Some("csrf-secret-123"),
        Some("idem-confirm-1"),
    )
    .expect("build confirm http req");
    assert_eq!(http_req.method, "POST");
    assert_eq!(http_req.path, ROUTE_UI_V2_CAPABILITIES_CONFIRM);
    assert_eq!(
        http_req.headers.get("X-CSRF-Token").map(String::as_str),
        Some("csrf-secret-123")
    );
    assert_eq!(
        http_req.headers.get("Idempotency-Key").map(String::as_str),
        Some("idem-confirm-1")
    );
    assert!(http_req.body_json.contains(r#""challengeId":"ch-99""#));

    let confirm_resp: CapabilityConfirmResponse = serde_json::from_str(
        r#"{"confirmationToken":"tok-single-use-1","challengeId":"ch-99","expiresAt":"2026-12-10T14:01:00Z"}"#,
    )
    .expect("parse confirm response");
    assert_eq!(confirm_resp.confirmation_token, "tok-single-use-1");

    let mut retry_req = req;
    retry_req.confirmation_token = Some(confirm_resp.confirmation_token);
    let retry_json = serde_json::to_string(&retry_req).expect("serialize retry");
    assert!(retry_json.contains(r#""confirmationToken":"tok-single-use-1""#));
    assert!(!retry_json.contains("userConfirmed"));
}
