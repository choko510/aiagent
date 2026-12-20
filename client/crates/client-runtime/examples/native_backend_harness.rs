//! Linux-hosted Native Runtime real PostgreSQL Backend integration harness (R7 D-04).
//!
//! Connects `client-runtime` (`RuntimeExecutor` + `ProductClient`) directly to a live
//! Python Backend (FastAPI + PostgreSQL 15 + pgvector + Queue + Runtime Worker +
//! Fake Model Provider) and verifies end-to-end product connectivity without mocks.
//!
//! Strictly distinct from Windows GUI E2E (which remains `PARKED_EXTERNAL` on Linux).

use client_core::Effect;
use client_runtime::{
    EffectExecutionReport, RuntimeCommand, RuntimeEvent, RuntimeExecutor, RuntimeScopeEnvelope,
    build_runtime_client,
};
use client_transport::{
    ChatSseEvent, DurableSseState, LoginRequestDto, MessagePageQuery, SendMessageRequest,
    SseReconnectPolicy, TransportError,
};
use serde_json::json;
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    let origin = env::var("AIAGENT_LIVE_BACKEND_ORIGIN")
        .expect("AIAGENT_LIVE_BACKEND_ORIGIN env var is required");
    let token = env::var("AIAGENT_LIVE_ACCESS_TOKEN")
        .expect("AIAGENT_LIVE_ACCESS_TOKEN env var is required");

    let started = Instant::now();
    let client = Arc::new(
        build_runtime_client(&origin, None, None, None)
            .expect("build_runtime_client failed for origin"),
    );

    // 1. Unauthenticated probe must fail closed (HTTP 401 or authenticated=false).
    let unauth_closed = match client.get_auth_session() {
        Ok(s) => !s.authenticated,
        Err(TransportError::HttpStatus {
            status: 401 | 403, ..
        }) => true,
        Err(other) => panic!("unexpected unauthenticated GET /v1/auth/session error: {other}"),
    };
    assert!(
        unauth_closed,
        "expected unauthenticated session to fail closed"
    );

    // 2. Real login via POST /v1/auth/session (cookie + X-CSRF-Token).
    let login = client
        .create_session(&LoginRequestDto {
            token,
            ttl_seconds: None,
        })
        .expect("POST /v1/auth/session failed");
    assert!(login.authenticated, "login must authenticate session");
    let principal = login
        .user_id
        .clone()
        .unwrap_or_else(|| "operator".to_owned());

    let mut executor = RuntimeExecutor::new().with_client(Arc::clone(&client));
    let envelope = RuntimeScopeEnvelope::new(1, 0).with_principal(principal);
    executor.set_active_envelope(envelope.clone());

    // 3. Model catalog via RuntimeCommand::FetchModels.
    let mut models_count = 0usize;
    let mut selected_model = String::new();
    executor.execute_command(
        RuntimeCommand::FetchModels {
            envelope: envelope.clone(),
        },
        &mut |evt| {
            if let RuntimeEvent::ModelsLoaded { catalog, .. } = evt {
                models_count = catalog.models.len();
                if let Some(m) = catalog.models.iter().find(|m| m.selectable) {
                    selected_model.clone_from(&m.model);
                }
            }
        },
    );
    assert!(models_count >= 1, "expected >= 1 model from GET /v1/models");

    // 4. Create personal chat via RuntimeCommand::CreatePersonalChat.
    let mut chat_id = String::new();
    executor.execute_command(
        RuntimeCommand::CreatePersonalChat {
            envelope: envelope.clone(),
            title: "R7 Native Harness Chat".to_owned(),
        },
        &mut |evt| {
            if let RuntimeEvent::PersonalChatCreated { chat, .. } = evt {
                chat_id.clone_from(&chat.id);
            }
        },
    );
    assert!(!chat_id.is_empty(), "personal chat creation failed");

    // 5. Create Space & Channel via RuntimeCommand.
    let mut space_id = String::new();
    executor.execute_command(
        RuntimeCommand::CreateSpace {
            envelope: envelope.clone(),
            name: "R7 Native Harness Space".to_owned(),
            description: Some("Created by native_backend_harness".to_owned()),
        },
        &mut |evt| {
            if let RuntimeEvent::SpaceCreated { space, .. } = evt {
                space_id.clone_from(&space.id);
            }
        },
    );
    assert!(!space_id.is_empty(), "space creation failed");

    let mut channel_id = String::new();
    executor.execute_command(
        RuntimeCommand::CreateSpaceChannel {
            envelope: envelope.clone(),
            space_id: space_id.clone(),
            name: "r7-native-channel".to_owned(),
            description: Some("Native runtime PG integration".to_owned()),
        },
        &mut |evt| {
            if let RuntimeEvent::ChannelCreated { channel, .. } = evt {
                channel_id.clone_from(&channel.id);
            }
        },
    );
    assert!(!channel_id.is_empty(), "channel creation failed");

    // 6. Send message via Effect::PostMessage -> triggers Runtime Worker + Fake Model Provider.
    let send_report = executor.execute_effect(Effect::PostMessage {
        session_epoch: 1,
        channel_id: channel_id.clone(),
        thread_id: None,
        content: "Hello from R7 native runtime harness".to_owned(),
        model: if selected_model.is_empty() {
            None
        } else {
            Some(selected_model.clone())
        },
        artifact_ids: Vec::new(),
        idempotency_key: "r7-native-msg-1".to_owned(),
        logical_op_id: "op-r7-native-1".to_owned(),
    });
    assert!(
        matches!(send_report, EffectExecutionReport::Executed { .. }),
        "Effect::PostMessage failed: {send_report:?}"
    );

    // 7. Open real SSE stream and wait for assistant reply (and reconcile via PG messages).
    let mut sse_events_received = 0usize;
    let mut assistant_reply_seen = false;
    let durable = DurableSseState::new(0, SseReconnectPolicy::default());
    let deadline = Instant::now() + Duration::from_secs(15);

    if let Ok(mut stream) = client.open_channel_sse(&channel_id, None, None, durable) {
        let sse_deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < sse_deadline {
            match stream.next_frame() {
                Ok(Some(frame)) => {
                    sse_events_received += 1;
                    if let Ok(ChatSseEvent::MessageFinal { message }) =
                        ChatSseEvent::from_frame(&frame)
                        && message.role.eq_ignore_ascii_case("assistant")
                    {
                        assistant_reply_seen = true;
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    // Reconcile from PostgreSQL via list_channel_messages_page until assistant reply is persisted.
    let mut persisted_total = 0usize;
    let mut persisted_assistant = 0usize;
    let page_query = MessagePageQuery {
        limit: Some(20),
        before: None,
        after: None,
    };
    while Instant::now() < deadline {
        let page = client
            .list_channel_messages_page(&channel_id, &page_query)
            .expect("list_channel_messages_page failed");
        persisted_total = page.items.len();
        persisted_assistant = page
            .items
            .iter()
            .filter(|m| m.role.eq_ignore_ascii_case("assistant") && !m.content.trim().is_empty())
            .count();
        if persisted_assistant >= 1 {
            assistant_reply_seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        assistant_reply_seen && persisted_assistant >= 1,
        "expected persisted assistant reply from Runtime Worker + Fake Model Provider"
    );

    // 8. 3-step Attachment Upload (Init/Chunk/Complete with SHA-256) + message send with artifact_id.
    let sample_bytes = b"item,price\nquantum_widget,4200\n";
    let uploaded = client
        .upload_attachment_bytes(
            "r7-native-prices.csv",
            "text/csv",
            sample_bytes,
            "r7-native-upload-1",
        )
        .expect("3-step attachment upload failed");
    assert!(
        !uploaded.artifact_id.is_empty(),
        "uploaded artifact_id must be non-empty"
    );
    let attach_msg = client
        .send_channel_message(
            &channel_id,
            &SendMessageRequest {
                content: "Message with native 3-step uploaded attachment".to_owned(),
                model: if selected_model.is_empty() {
                    None
                } else {
                    Some(selected_model.clone())
                },
                artifact_ids: vec![uploaded.artifact_id.clone()],
                idempotency_key: Some("r7-native-msg-attach-1".to_owned()),
                dispatch_task: Some(false),
                reply_to_message_id: None,
                referenced_channel_ids: Vec::new(),
                referenced_message_ids: Vec::new(),
            },
        )
        .expect("send_channel_message with attachment failed");
    assert!(
        !attach_msg.message.id.is_empty(),
        "attachment message must return persisted id"
    );

    // 9. Studio state & Activity via live endpoints.
    let studio = client
        .get_studio_state()
        .expect("GET /v1/ui/studio/state failed");
    let activity = client
        .get_activity(Some("all"), Some(20))
        .expect("GET /v1/ui/activity failed");

    // 10. Logout via RuntimeCommand::Logout -> verify post-logout unauthenticated.
    let mut logged_out = false;
    executor.execute_command(
        RuntimeCommand::Logout {
            envelope: envelope.clone(),
        },
        &mut |evt| {
            if matches!(evt, RuntimeEvent::LoggedOut { .. }) {
                logged_out = true;
            }
        },
    );
    assert!(logged_out, "RuntimeCommand::Logout did not emit LoggedOut");

    let post_logout_closed = match client.get_auth_session() {
        Ok(s) => !s.authenticated,
        Err(TransportError::HttpStatus {
            status: 401 | 403, ..
        }) => true,
        Err(other) => panic!("unexpected post-logout GET /v1/auth/session error: {other}"),
    };
    assert!(
        post_logout_closed,
        "post-logout session must fail closed (401 or authenticated=false)"
    );

    let output = json!({
        "schemaVersion": "1",
        "scope": "linux_hosted_native_runtime_vs_real_pg15_backend",
        "windowsGuiE2eStatus": "PARKED_EXTERNAL",
        "note": "Verifies shared Rust client-runtime + client-transport against real PostgreSQL 15 + pgvector + FastAPI + Queue + Runtime Worker + Fake Model Provider on Linux; does NOT substitute for Windows GUI E2E.",
        "allFlowsPassed": true,
        "elapsedMs": started.elapsed().as_millis() as u64,
        "flows": {
            "unauthenticatedProbe": true,
            "loginSessionCookieAndCsrf": true,
            "modelCatalogFetched": models_count >= 1,
            "personalChatCreated": true,
            "spaceAndChannelCreated": true,
            "messageSentWithIdempotencyKey": true,
            "realSseAndAssistantReplyPersisted": assistant_reply_seen,
            "attachment3StepUploadAndMessageBinding": true,
            "studioStateAndActivityFetched": true,
            "logoutAndFailClosedVerified": post_logout_closed
        },
        "counts": {
            "modelsCount": models_count,
            "sseFramesReceived": sse_events_received,
            "persistedMessagesCount": persisted_total,
            "persistedAssistantReplies": persisted_assistant,
            "studioWasmEnabled": studio.policy.wasm_enabled,
            "activityItemsCount": activity.items.len()
        }
    });
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
