use client_core::{
    Action, ActivityBadgeCounts, ActivityItem, ActivityItemKind, AppState, ApprovalItem,
    ApprovalSettleResult, ApprovalStatus, ArtifactDownloadState, ArtifactItem,
    ArtifactPreviewState, AttachmentDraft, AttachmentUploadStatus, AuthMode, AuthStatus,
    Capabilities, ChannelSummary, ChatMessage, ClockPort, ComposerPlacement, DeliveryStatus,
    Effect, FixedClock, IdempotencyError, IdempotencyTracker, KeyValueStoragePort, KeysetPageInfo,
    MemoryKvStore, MemorySecretStore, MessageRole, ObserveFrameMeta, ObserveFreshness,
    ObserveRejectReason, OperationKind, PrimarySection, REDACTED_PLACEHOLDER, RightPanel,
    SecretStorePort, SecretString, SpaceSummary, SseEventKind, SseIncomingEvent, SseIngestOutcome,
    SseIngestionQueue, SseRecoveryAction, StudioError, StudioPackageKind, StudioReleaseRecord,
    StudioReleaseStatus, TakeoverTrustedState, logout_and_purge, redact_secret_text, reduce,
    switch_account_or_workspace,
};
use client_theme::{BUILTIN_DARK_JSON, sha256::sha256_hex};

fn full_caps() -> Capabilities {
    Capabilities {
        can_send_messages: true,
        can_approve: true,
        can_manage_studio: true,
        can_observe_browser: true,
        can_takeover_browser: true,
        can_manage_devices: true,
        can_use_marketplace: true,
        can_use_ntlint: true,
        wasm_guest_enabled: true, // intentionally true to verify sanitization forces false
    }
}

fn login_default(state: &mut AppState) -> u64 {
    reduce(
        state,
        Action::LoginSucceeded {
            auth_mode: AuthMode::SessionCookie,
            principal_label: Some("alice@example.com".to_owned()),
            account_id: "acct-1".to_owned(),
            tenant_id: Some("tenant-a".to_owned()),
            workspace_id: "ws-1".to_owned(),
            revocation_epoch: 1,
            capabilities: full_caps(),
            csrf_token: Some(SecretString::new("super-secret-csrf-token")),
            expires_at_ms: Some(9_999_999),
        },
    );
    state.session.scope.session_epoch
}

fn sample_message(id: &str, channel_id: &str, created_at: &str, content: &str) -> ChatMessage {
    ChatMessage {
        id: id.to_owned(),
        channel_id: channel_id.to_owned(),
        thread_id: None,
        role: MessageRole::User,
        content: content.to_owned(),
        created_at: created_at.to_owned(),
        updated_at: None,
        reply_to_message_id: None,
        run_id: None,
        delivery_status: DeliveryStatus::Sent,
        artifact_ids: Vec::new(),
        ui_surface: None,
        pinned: false,
    }
}

fn sample_frame_meta(seq: u64, session_gen: u64) -> ObserveFrameMeta {
    ObserveFrameMeta {
        session_id: "bs-1".to_owned(),
        subscription_id: "sub-1".to_owned(),
        tab_id: "tab-1".to_owned(),
        frame_seq: seq,
        captured_at: "2026-12-07T12:00:00Z".to_owned(),
        width: 1280,
        height: 720,
        mime_type: "image/jpeg".to_owned(),
        session_generation: session_gen,
        page_generation: 1,
        safe_origin: Some("https://example.com".to_owned()),
    }
}

fn sample_approval(id: &str, expires_at_ms: Option<u64>) -> ApprovalItem {
    ApprovalItem {
        approval_id: id.to_owned(),
        task_id: "task-1".to_owned(),
        summary: "Execute deployment".to_owned(),
        request_sha256: "deadbeef".to_owned(),
        record_version: 1,
        goal_revision: 1,
        expires_at_ms,
        status: ApprovalStatus::Pending,
        idempotency_key: None,
        last_error: None,
    }
}

// 1. Complete synchronous purge on logout
#[test]
fn logout_and_purge_clears_all_state_and_bumps_epoch() {
    let mut state = AppState::default();
    let epoch_before = login_default(&mut state);

    state.chat.channel_id = Some("ch-1".to_owned());
    state.chat.draft_text = "sensitive draft".to_owned();
    state
        .chat
        .upsert_message(sample_message("m-1", "ch-1", "2026-12-07T00:00:01Z", "hi"));
    state.chat.attachments.push(AttachmentDraft {
        local_id: "att-1".to_owned(),
        file_name: "secret.pdf".to_owned(),
        media_type: "application/pdf".to_owned(),
        byte_length: 128,
        sha256: None,
        upload_id: None,
        artifact_id: None,
        progress_bytes: 0,
        status: AttachmentUploadStatus::Pending,
        preview_object_url: Some("blob:https://app/1".to_owned()),
    });
    reduce(
        &mut state,
        Action::RegisterObjectUrl {
            url: "blob:https://app/1".to_owned(),
        },
    );
    state
        .activity
        .upsert_approval(sample_approval("apr-1", None));
    state.browser_observe.production_hard_off = false;
    state
        .browser_observe
        .bind_scope("task-1".into(), "bs-1".into(), "sub-1".into(), 1);
    state
        .browser_observe
        .ingest_frame("task-1", 1, sample_frame_meta(1, 1), vec![0xAA; 64])
        .expect("frame should ingest");
    state.studio.start_draft(
        "draft-1".into(),
        StudioPackageKind::ClientTheme,
        "dark".into(),
    );
    let _ = state.sse.ingest(SseIncomingEvent {
        event_id: Some("ev-1".into()),
        received_at_ms: 100,
        kind: SseEventKind::Heartbeat,
    });

    let effects = logout_and_purge(&mut state, None);

    assert_eq!(state.session.status, AuthStatus::Unauthenticated);
    assert_eq!(state.session.scope.session_epoch, epoch_before + 1);
    assert!(state.session.scope.account_id.is_none());
    assert!(state.session.scope.workspace_id.is_none());
    assert!(state.session.csrf_token.is_none());
    assert_eq!(state.session.capabilities, Capabilities::none());
    assert!(state.session.object_urls.is_empty());
    assert!(state.chat.messages.is_empty());
    assert!(state.chat.draft_text.is_empty());
    assert!(state.chat.attachments.is_empty());
    assert!(state.activity.approvals.is_empty());
    assert!(!state.browser_observe.has_frame());
    assert!(state.browser_observe.frame_bytes().is_empty());
    assert!(state.studio.current_draft.is_none());
    assert!(state.sse.is_empty());
    assert!(state.sse.last_event_id().is_none());

    assert!(effects.contains(&Effect::CloseSseStream));
    assert!(effects.contains(&Effect::CloseBrowserObserveSocket));
    assert!(effects.contains(&Effect::PurgeSecretStore));
    assert!(effects.contains(&Effect::RevokeObjectUrls {
        urls: vec!["blob:https://app/1".to_owned()]
    }));
}

// 2. Account / Workspace switch purges previous tenant state
#[test]
fn switch_account_or_workspace_purges_previous_tenant_data_and_bumps_epoch() {
    let mut state = AppState::default();
    let epoch_before = login_default(&mut state);
    state.chat.channel_id = Some("ch-old".to_owned());
    state.chat.draft_text = "tenant-a secret".to_owned();
    state.chat.upsert_message(sample_message(
        "m-old",
        "ch-old",
        "2026-12-07T00:00:01Z",
        "old",
    ));

    let effects = switch_account_or_workspace(
        &mut state,
        "acct-2".to_owned(),
        Some("tenant-b".to_owned()),
        "ws-2".to_owned(),
    );

    assert_eq!(state.session.status, AuthStatus::Authenticating);
    assert_eq!(state.session.scope.session_epoch, epoch_before + 1);
    assert_eq!(state.session.scope.account_id.as_deref(), Some("acct-2"));
    assert_eq!(state.session.scope.workspace_id.as_deref(), Some("ws-2"));
    assert_eq!(state.session.capabilities, Capabilities::none());
    assert!(state.chat.messages.is_empty());
    assert!(state.chat.draft_text.is_empty());
    assert!(effects.contains(&Effect::CloseSseStream));
    assert!(effects.contains(&Effect::CloseBrowserObserveSocket));
}

// 3. Stale epoch async responses are completely ignored
#[test]
fn stale_session_epoch_async_responses_are_completely_ignored() {
    let mut state = AppState::default();
    let old_epoch = login_default(&mut state);
    state.chat.channel_id = Some("ch-1".to_owned());

    // Logout bumps session_epoch
    logout_and_purge(&mut state, None);
    let new_epoch = login_default(&mut state);
    assert!(new_epoch > old_epoch);
    state.chat.channel_id = Some("ch-1".to_owned());

    // Stale messages page from old_epoch must be ignored
    let effects = reduce(
        &mut state,
        Action::MessagesPageLoaded {
            session_epoch: old_epoch,
            channel_id: "ch-1".to_owned(),
            items: vec![sample_message(
                "stale-msg",
                "ch-1",
                "2026-12-07T00:00:01Z",
                "leaked",
            )],
            page_info: KeysetPageInfo::default(),
            preserve_older: true,
        },
    );
    assert!(effects.is_empty());
    assert!(state.chat.messages.is_empty());

    // Stale SSE event and 410 status from old_epoch must be ignored
    let sse_effects = reduce(
        &mut state,
        Action::SseHttpStatus {
            session_epoch: old_epoch,
            status_code: 410,
        },
    );
    assert!(sse_effects.is_empty());

    // Stale activity load from old_epoch must be ignored
    reduce(
        &mut state,
        Action::ActivityLoaded {
            session_epoch: old_epoch,
            items: vec![ActivityItem {
                id: "act-stale".into(),
                kind: ActivityItemKind::Run,
                title: "stale".into(),
                status: "running".into(),
                created_at: "2026-12-07T00:00:01Z".into(),
                task_id: None,
                channel_id: None,
            }],
            badge_counts: ActivityBadgeCounts {
                pending_approvals: 9,
                running_runs: 9,
                active_watches: 9,
            },
        },
    );
    assert!(state.activity.feed.is_empty());
    assert_eq!(state.activity.badge_counts.pending_approvals, 0);
}

// 4. Revocation epoch advancement triggers fail-closed purge
#[test]
fn revocation_epoch_advancement_triggers_fail_closed_purge() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);
    state.chat.draft_text = "unsent".to_owned();

    let effects = reduce(
        &mut state,
        Action::RevocationEpochObserved {
            session_epoch: epoch,
            revocation_epoch: 5,
        },
    );

    assert!(matches!(
        state.session.status,
        AuthStatus::NeedsReauth { .. }
    ));
    assert_eq!(state.session.scope.revocation_epoch, 5);
    assert_eq!(state.session.scope.session_epoch, epoch + 1);
    assert!(state.chat.draft_text.is_empty());
    assert!(effects.contains(&Effect::PurgeSecretStore));
}

// 5. Server-driven capabilities fail-closed and CUI-T18 wasm_guest_enabled forced false
#[test]
fn server_capabilities_cannot_enable_wasm_guest_and_default_fail_closed() {
    let mut state = AppState::default();
    assert!(!state.session.capabilities.can_send_messages);
    assert!(!state.session.capabilities.can_approve);
    assert!(!state.session.capabilities.wasm_guest_enabled);

    login_default(&mut state);
    assert!(state.session.capabilities.can_send_messages);
    assert!(!state.session.capabilities.wasm_guest_enabled);
}

// 6. SecretString redaction in Debug/Display and text redaction helper
#[test]
fn secret_string_redacts_in_debug_and_display_and_redacts_text() {
    let secret = SecretString::new("tok_live_987654321");
    assert_eq!(format!("{secret:?}"), REDACTED_PLACEHOLDER);
    assert_eq!(format!("{secret}"), REDACTED_PLACEHOLDER);
    assert_eq!(secret.expose(), "tok_live_987654321");

    let log_line = "Authorization: Bearer tok_live_987654321 failed";
    let redacted = redact_secret_text(log_line, &[&secret]);
    assert!(!redacted.contains("tok_live_987654321"));
    assert!(redacted.contains(REDACTED_PLACEHOLDER));
}

// 7. Port traits (ClockPort, KeyValueStoragePort, SecretStorePort)
#[test]
fn port_traits_clock_kv_and_secret_store_work_deterministically() {
    let mut clock = FixedClock::new(1000);
    assert_eq!(clock.now_ms(), 1000);
    clock.advance(250);
    assert_eq!(clock.now_ms(), 1250);

    let mut kv = MemoryKvStore::default();
    kv.set("cache:ch1", "payload").unwrap();
    kv.set("prefs:theme", "dark").unwrap();
    assert_eq!(kv.get("cache:ch1").unwrap().as_deref(), Some("payload"));
    kv.purge_prefix("cache:").unwrap();
    assert_eq!(kv.get("cache:ch1").unwrap(), None);
    assert_eq!(kv.get("prefs:theme").unwrap().as_deref(), Some("dark"));

    let mut secrets = MemorySecretStore::default();
    secrets
        .set_secret("session_token", SecretString::new("secret-val"))
        .unwrap();
    assert_eq!(
        secrets
            .get_secret("session_token")
            .unwrap()
            .as_ref()
            .map(SecretString::expose),
        Some("secret-val")
    );
    secrets.purge_all_secrets().unwrap();
    assert!(secrets.is_empty());
}

// 8. IdempotencyTracker issues stable key and blocks UNKNOWN blind retry
#[test]
fn idempotency_tracker_issues_stable_key_and_blocks_unknown_blind_retry() {
    let mut tracker = IdempotencyTracker::default();
    let key1 = tracker
        .begin_or_reuse("op-1", OperationKind::SendMessage, b"hello", 1, 100)
        .unwrap();

    // Retryable failure reuses the exact same key
    tracker
        .mark_failed_retryable("op-1", "503".into(), 110)
        .unwrap();
    let key2 = tracker
        .begin_or_reuse("op-1", OperationKind::SendMessage, b"hello", 1, 120)
        .unwrap();
    assert_eq!(key1, key2);

    // Network drop -> UNKNOWN locks blind retry
    tracker
        .mark_unknown("op-1", "connection reset".into(), 130)
        .unwrap();
    assert!(tracker.is_locked_unknown("op-1"));

    let blocked = tracker.begin_or_reuse("op-1", OperationKind::SendMessage, b"hello", 1, 140);
    assert!(matches!(
        blocked,
        Err(IdempotencyError::LockedUnknown { .. })
    ));
}

// 9. IdempotencyTracker rejects payload mismatch and unlocks after reconciliation
#[test]
fn idempotency_tracker_rejects_payload_mismatch_and_unlocks_after_reconcile() {
    let mut tracker = IdempotencyTracker::default();
    let key = tracker
        .begin_or_reuse(
            "op-2",
            OperationKind::ApprovalDecision,
            b"approve:1",
            1,
            100,
        )
        .unwrap();

    let mismatch =
        tracker.begin_or_reuse("op-2", OperationKind::ApprovalDecision, b"reject:1", 1, 110);
    assert_eq!(
        mismatch,
        Err(IdempotencyError::PayloadMismatch {
            logical_op_id: "op-2".to_owned()
        })
    );

    tracker.mark_unknown("op-2", "timeout".into(), 120).unwrap();
    // Reconcile as NOT applied -> unlocks with same idempotency key
    tracker.reconcile("op-2", false, 130).unwrap();
    let retry_key = tracker
        .begin_or_reuse(
            "op-2",
            OperationKind::ApprovalDecision,
            b"approve:1",
            1,
            140,
        )
        .unwrap();
    assert_eq!(retry_key, key);

    // Reconcile as confirmed -> blocks further retries with AlreadySucceeded
    tracker
        .mark_unknown("op-2", "timeout2".into(), 150)
        .unwrap();
    tracker.reconcile("op-2", true, 160).unwrap();
    let after_confirm = tracker.begin_or_reuse(
        "op-2",
        OperationKind::ApprovalDecision,
        b"approve:1",
        1,
        170,
    );
    assert_eq!(
        after_confirm,
        Err(IdempotencyError::AlreadySucceeded {
            logical_op_id: "op-2".to_owned()
        })
    );
}

// 10. 10k keyset cursor dedup, append, paging, and O(log N) virtual window
#[test]
fn keyset_cursor_10k_messages_dedup_append_paging_and_virtual_window() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);
    state.chat.channel_id = Some("ch-10k".to_owned());

    // Load 5,000 newer messages first (5000..10000)
    let newer: Vec<ChatMessage> = (5_000..10_000)
        .map(|i| {
            sample_message(
                &format!("msg-{i:05}"),
                "ch-10k",
                &format!(
                    "2026-12-07T00:{:02}:{:02}.{:03}Z",
                    i / 3600,
                    (i / 60) % 60,
                    i % 60
                ),
                &format!("message body line {i}"),
            )
        })
        .collect();
    reduce(
        &mut state,
        Action::MessagesPageLoaded {
            session_epoch: epoch,
            channel_id: "ch-10k".to_owned(),
            items: newer,
            page_info: KeysetPageInfo {
                limit: 5000,
                has_more_before: true,
                has_more_after: false,
                oldest_cursor: Some("cur-5000".into()),
                newest_cursor: Some("cur-9999".into()),
                next_before_cursor: Some("cur-5000".into()),
                next_after_cursor: None,
            },
            preserve_older: false,
        },
    );

    // Prepend 5,100 older messages (0..5100) with 100 overlapping duplicates (5000..5100)
    let older_with_overlap: Vec<ChatMessage> = (0..5_100)
        .map(|i| {
            sample_message(
                &format!("msg-{i:05}"),
                "ch-10k",
                &format!(
                    "2026-12-07T00:{:02}:{:02}.{:03}Z",
                    i / 3600,
                    (i / 60) % 60,
                    i % 60
                ),
                &format!("message body line {i}"),
            )
        })
        .collect();
    reduce(
        &mut state,
        Action::MessagesPageLoaded {
            session_epoch: epoch,
            channel_id: "ch-10k".to_owned(),
            items: older_with_overlap,
            page_info: KeysetPageInfo {
                limit: 5100,
                has_more_before: false,
                has_more_after: true,
                oldest_cursor: Some("cur-0000".into()),
                newest_cursor: Some("cur-5099".into()),
                next_before_cursor: None,
                next_after_cursor: Some("cur-5099".into()),
            },
            preserve_older: true,
        },
    );

    assert_eq!(state.chat.messages.len(), 10_000);
    assert_eq!(state.chat.messages[0].id, "msg-00000");
    assert_eq!(state.chat.messages[9_999].id, "msg-09999");

    // Append 1 new message
    state.chat.upsert_message(sample_message(
        "msg-10000",
        "ch-10k",
        "2026-12-07T23:59:59.000Z",
        "latest",
    ));
    assert_eq!(state.chat.messages.len(), 10_001);

    // Virtual window calculation over 10k+ variable-height messages
    state
        .chat
        .virtualizer
        .sync_messages(&state.chat.messages, 800.0);
    let total = state.chat.virtualizer.total_height();
    assert!(total > 500_000.0);
    let win = state.chat.virtualizer.compute_window(total * 0.5, 900.0, 4);
    assert!(win.end_index > win.start_index);
    assert!(win.end_index - win.start_index < 40);
    assert!(win.top_spacer > 0.0);
    assert!(win.bottom_spacer > 0.0);
}

// 11. preserve_older keeps already-loaded history on refresh
#[test]
fn keyset_preserve_older_keeps_loaded_history_on_refresh() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);
    state.chat.channel_id = Some("ch-1".to_owned());

    reduce(
        &mut state,
        Action::MessagesPageLoaded {
            session_epoch: epoch,
            channel_id: "ch-1".to_owned(),
            items: vec![
                sample_message("m-1", "ch-1", "2026-12-07T00:00:01Z", "older 1"),
                sample_message("m-2", "ch-1", "2026-12-07T00:00:02Z", "older 2"),
            ],
            page_info: KeysetPageInfo {
                limit: 2,
                has_more_before: true,
                has_more_after: false,
                oldest_cursor: Some("c-1".into()),
                newest_cursor: Some("c-2".into()),
                next_before_cursor: Some("c-1".into()),
                next_after_cursor: None,
            },
            preserve_older: false,
        },
    );

    // Refresh returns only latest page (m-2, m-3), preserve_older = true retains m-1
    reduce(
        &mut state,
        Action::MessagesPageLoaded {
            session_epoch: epoch,
            channel_id: "ch-1".to_owned(),
            items: vec![
                sample_message("m-2", "ch-1", "2026-12-07T00:00:02Z", "older 2"),
                sample_message("m-3", "ch-1", "2026-12-07T00:00:03Z", "newest 3"),
            ],
            page_info: KeysetPageInfo {
                limit: 2,
                has_more_before: true,
                has_more_after: false,
                oldest_cursor: Some("c-2".into()),
                newest_cursor: Some("c-3".into()),
                next_before_cursor: Some("c-2".into()),
                next_after_cursor: None,
            },
            preserve_older: true,
        },
    );

    let ids: Vec<&str> = state.chat.messages.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, vec!["m-1", "m-2", "m-3"]);
}

// 12. Streaming delta -> run.state -> message.final lifecycle
#[test]
fn chat_streaming_delta_run_state_and_message_final_lifecycle() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);
    state.chat.channel_id = Some("ch-1".to_owned());

    reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: Some("e1".into()),
                received_at_ms: 10,
                kind: SseEventKind::MessageDelta {
                    run_id: "run-1".into(),
                    task_id: Some("task-1".into()),
                    reply_to_message_id: Some("u-1".into()),
                    chunk_id: "c1".into(),
                    cursor: "cur1".into(),
                    seq: 1,
                    delta: "Hello ".into(),
                },
            },
        },
    );
    reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: Some("e2".into()),
                received_at_ms: 20,
                kind: SseEventKind::MessageDelta {
                    run_id: "run-1".into(),
                    task_id: Some("task-1".into()),
                    reply_to_message_id: Some("u-1".into()),
                    chunk_id: "c2".into(),
                    cursor: "cur2".into(),
                    seq: 2,
                    delta: "world!".into(),
                },
            },
        },
    );
    reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: Some("e3".into()),
                received_at_ms: 30,
                kind: SseEventKind::RunState {
                    run_id: "run-1".into(),
                    task_id: Some("task-1".into()),
                    state: "completing".into(),
                    cursor: None,
                },
            },
        },
    );
    reduce(&mut state, Action::DrainSseQueue { max_items: 16 });

    let stream = state
        .chat
        .active_streams
        .get("run-1")
        .expect("active stream");
    assert_eq!(stream.accumulated_text, "Hello world!");
    assert_eq!(stream.state, "completing");

    let mut final_msg = sample_message("a-1", "ch-1", "2026-12-07T00:00:05Z", "Hello world!");
    final_msg.role = MessageRole::Assistant;
    final_msg.run_id = Some("run-1".into());
    reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: Some("e4".into()),
                received_at_ms: 40,
                kind: SseEventKind::MessageFinal {
                    message: Box::new(final_msg),
                },
            },
        },
    );
    reduce(&mut state, Action::DrainSseQueue { max_items: 16 });

    assert!(!state.chat.active_streams.contains_key("run-1"));
    assert_eq!(state.chat.messages.len(), 1);
    assert_eq!(state.chat.messages[0].content, "Hello world!");
}

// 13. Chat management: pin, search, delete
#[test]
fn chat_management_pin_search_and_delete() {
    let mut state = AppState::default();
    state.chat.upsert_message(sample_message(
        "m-1",
        "ch-1",
        "2026-12-07T00:00:01Z",
        "Rust core",
    ));
    state.chat.upsert_message(sample_message(
        "m-2",
        "ch-1",
        "2026-12-07T00:00:02Z",
        "Mobile shell",
    ));

    reduce(
        &mut state,
        Action::TogglePinMessage {
            message_id: "m-1".into(),
        },
    );
    assert!(state.chat.management.pinned_message_ids.contains("m-1"));
    assert!(state.chat.messages[0].pinned);

    reduce(
        &mut state,
        Action::SetChatSearchQuery {
            query: "rust".into(),
        },
    );
    assert_eq!(state.chat.management.search_matches, vec!["m-1"]);

    reduce(
        &mut state,
        Action::DeleteMessage {
            message_id: "m-1".into(),
        },
    );
    assert_eq!(state.chat.messages.len(), 1);
    assert!(state.chat.management.search_matches.is_empty());
}

// 14. IME composition suppresses Enter submit during and within grace window
#[test]
fn ime_composition_suppresses_enter_submit_during_and_within_grace_window() {
    let mut state = AppState::default();
    login_default(&mut state);
    reduce(
        &mut state,
        Action::UpdateDraft {
            text: "日本語テスト".to_owned(),
        },
    );

    // Active IME composition blocks Enter submission
    reduce(&mut state, Action::ImeCompositionStart);
    assert!(state.chat.ime_guard.should_suppress_enter_submit(1000));
    let effects_during = reduce(
        &mut state,
        Action::SubmitDraft {
            logical_op_id: "op-ime".into(),
            now_ms: 1000,
        },
    );
    assert!(effects_during.is_empty());
    assert_eq!(state.chat.draft_text, "日本語テスト");

    // Immediately after composition end (within 50ms grace window), Enter is still suppressed
    reduce(&mut state, Action::ImeCompositionEnd { now_ms: 1010 });
    let effects_grace = reduce(
        &mut state,
        Action::SubmitDraft {
            logical_op_id: "op-ime".into(),
            now_ms: 1040,
        },
    );
    assert!(effects_grace.is_empty());

    // After grace window elapses, Enter submits cleanly
    let effects_after = reduce(
        &mut state,
        Action::SubmitDraft {
            logical_op_id: "op-ime".into(),
            now_ms: 1070,
        },
    );
    assert_eq!(effects_after.len(), 1);
    assert!(matches!(
        effects_after[0],
        Effect::CreatePersonalChatAndPostMessage { .. }
    ));
}

// 15. 1-topic-1-chat centered -> bottom composer transition
#[test]
fn home_one_topic_one_chat_transitions_composer_centered_to_bottom() {
    let mut state = AppState::default();
    login_default(&mut state);
    reduce(&mut state, Action::OpenHome);

    assert_eq!(state.navigation.section, PrimarySection::Home);
    assert_eq!(
        state.navigation.composer_placement,
        ComposerPlacement::Centered
    );

    reduce(
        &mut state,
        Action::UpdateDraft {
            text: "Start a focused topic".to_owned(),
        },
    );
    let effects = reduce(
        &mut state,
        Action::SubmitDraft {
            logical_op_id: "topic-1".into(),
            now_ms: 5000,
        },
    );

    assert_eq!(
        state.navigation.composer_placement,
        ComposerPlacement::Bottom
    );
    assert!(matches!(
        state.navigation.section,
        PrimarySection::PersonalChat { .. }
    ));
    assert!(matches!(
        effects.first(),
        Some(Effect::CreatePersonalChatAndPostMessage { .. })
    ));
}

// 16. 200ms hover / tap history overlay
#[test]
fn history_overlay_200ms_hover_and_tap_toggle() {
    let mut state = AppState::default();
    reduce(&mut state, Action::HistoryHoverStart { now_ms: 1000 });
    reduce(&mut state, Action::HistoryHoverTick { now_ms: 1150 });
    assert!(!state.navigation.history_overlay.is_open);

    reduce(&mut state, Action::HistoryHoverTick { now_ms: 1200 });
    assert!(state.navigation.history_overlay.is_open);

    reduce(&mut state, Action::HistoryTapToggle);
    assert!(!state.navigation.history_overlay.is_open);

    reduce(&mut state, Action::HistoryTapToggle);
    assert!(state.navigation.history_overlay.is_open);
}

// 17. Space selection immediately activates main channel
#[test]
fn space_selection_immediately_activates_main_channel_and_fetches() {
    let mut state = AppState::default();
    login_default(&mut state);
    state.navigation.spaces.push(SpaceSummary {
        space_id: "sp-eng".into(),
        name: "Engineering".into(),
        default_channel_id: Some("ch-general".into()),
        pinned: true,
        archived: false,
    });
    state.navigation.channels_by_space.insert(
        "sp-eng".into(),
        vec![ChannelSummary {
            channel_id: "ch-general".into(),
            space_id: "sp-eng".into(),
            name: "general".into(),
            topic: Some("Main".into()),
            unread_count: 0,
            pinned: false,
            archived: false,
        }],
    );

    let effects = reduce(
        &mut state,
        Action::SelectSpace {
            space_id: "sp-eng".into(),
        },
    );

    assert_eq!(
        state.navigation.section,
        PrimarySection::Space {
            space_id: "sp-eng".into(),
            channel_id: Some("ch-general".into()),
        }
    );
    assert_eq!(
        state.navigation.composer_placement,
        ComposerPlacement::Bottom
    );
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::FetchChannelMessages { channel_id, .. } if channel_id == "ch-general"
    )));
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::ConnectSseStream { channel_id, .. } if channel_id == "ch-general"
    )));
}

// 18. SSE 410 Gone triggers full snapshot recovery and clears Last-Event-ID
#[test]
fn sse_410_gone_triggers_full_snapshot_reload_and_clears_last_event_id() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);

    reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: Some("cursor-42".into()),
                received_at_ms: 100,
                kind: SseEventKind::Heartbeat,
            },
        },
    );
    assert_eq!(state.sse.last_event_id(), Some("cursor-42"));

    let effects = reduce(
        &mut state,
        Action::SseHttpStatus {
            session_epoch: epoch,
            status_code: 410,
        },
    );

    assert!(state.sse.last_event_id().is_none());
    assert_eq!(state.sse.metrics.recoveries_410, 1);
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::ReloadFullSnapshot { session_epoch, .. } if *session_epoch == epoch
    )));
}

// 19. SSE dedup, out-of-order reorder, and bounded coalescing at 50+ events/s
#[test]
fn sse_dedup_out_of_order_reorder_and_bounded_coalescing_50_plus_eps() {
    let mut queue = SseIngestionQueue::new(16);

    // Out-of-order arrival: seq 1, then seq 3 (buffered), then seq 2 (flushes 2 + 3 coalesced)
    let o1 = queue.ingest(SseIncomingEvent {
        event_id: Some("e1".into()),
        received_at_ms: 1000,
        kind: SseEventKind::MessageDelta {
            run_id: "r1".into(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c1".into(),
            cursor: "cur1".into(),
            seq: 1,
            delta: "A".into(),
        },
    });
    assert_eq!(o1, SseIngestOutcome::Enqueued);

    // Duplicate event_id ignored
    let dup = queue.ingest(SseIncomingEvent {
        event_id: Some("e1".into()),
        received_at_ms: 1005,
        kind: SseEventKind::MessageDelta {
            run_id: "r1".into(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c1".into(),
            cursor: "cur1".into(),
            seq: 1,
            delta: "A".into(),
        },
    });
    assert_eq!(dup, SseIngestOutcome::DuplicateIgnored);

    // Out-of-order seq 3 buffered
    let o3 = queue.ingest(SseIncomingEvent {
        event_id: Some("e3".into()),
        received_at_ms: 1010,
        kind: SseEventKind::MessageDelta {
            run_id: "r1".into(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c3".into(),
            cursor: "cur3".into(),
            seq: 3,
            delta: "C".into(),
        },
    });
    assert_eq!(o3, SseIngestOutcome::ReorderedBuffered);

    // Missing seq 2 arrives -> coalesces with 1 and flushes 3 in exact order "ABC"
    let o2 = queue.ingest(SseIncomingEvent {
        event_id: Some("e2".into()),
        received_at_ms: 1015,
        kind: SseEventKind::MessageDelta {
            run_id: "r1".into(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c2".into(),
            cursor: "cur2".into(),
            seq: 2,
            delta: "B".into(),
        },
    });
    assert_eq!(o2, SseIngestOutcome::Coalesced);

    // Flood 100 events (simulating 100 events/s burst)
    for seq in 4..=103 {
        queue.ingest(SseIncomingEvent {
            event_id: Some(format!("e{seq}")),
            received_at_ms: 1020 + seq * 10,
            kind: SseEventKind::MessageDelta {
                run_id: "r1".into(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c{seq}"),
                cursor: format!("cur{seq}"),
                seq,
                delta: "x".into(),
            },
        });
    }

    assert!(queue.len() <= queue.max_queue_size());
    assert!(queue.metrics.coalesced >= 100);
    let drained = queue.drain_ready(32);
    assert_eq!(drained.len(), 1);
    match &drained[0].kind {
        SseEventKind::MessageDelta { delta, seq, .. } => {
            assert_eq!(*seq, 103);
            assert!(delta.starts_with("ABC"));
            assert_eq!(delta.len(), 103);
        }
        other => panic!("expected coalesced MessageDelta, got {other:?}"),
    }

    // 410 direct recovery check
    assert_eq!(
        queue.on_http_status(410),
        Some(SseRecoveryAction::FullSnapshotReload {
            reason: "SSE cursor expired (410 Gone)".to_owned()
        })
    );
}

// 20. Browser Observe production hard-off & read-only invariant
#[test]
fn browser_observe_production_hard_off_and_read_only_invariant() {
    let mut state = AppState::default();
    assert!(state.browser_observe.production_hard_off);
    assert!(state.browser_observe.is_read_only());

    state
        .browser_observe
        .bind_scope("task-1".into(), "bs-1".into(), "sub-1".into(), 1);
    let res =
        state
            .browser_observe
            .ingest_frame("task-1", 1, sample_frame_meta(1, 1), vec![1, 2, 3, 4]);
    assert_eq!(res, Err(ObserveRejectReason::ProductionHardOff));
    assert!(state.browser_observe.frame_bytes().is_empty());
}

// 21. Browser Observe immediate wipe on STALE / PRIVACY_BLOCKED / REVOKED
#[test]
fn browser_observe_immediate_wipe_on_stale_privacy_blocked_and_revoked() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);
    state.browser_observe.production_hard_off = false;
    state
        .browser_observe
        .bind_scope("task-1".into(), "bs-1".into(), "sub-1".into(), 1);

    for freshness in [
        ObserveFreshness::Stale,
        ObserveFreshness::PrivacyBlocked,
        ObserveFreshness::Revoked,
    ] {
        state.browser_observe.freshness = ObserveFreshness::Live;
        state
            .browser_observe
            .ingest_frame("task-1", 1, sample_frame_meta(1, 1), vec![0x55; 128])
            .unwrap();
        assert!(state.browser_observe.has_frame());

        reduce(
            &mut state,
            Action::BrowserObserveFreshnessChanged {
                session_epoch: epoch,
                freshness,
            },
        );
        assert!(!state.browser_observe.has_frame());
        assert!(state.browser_observe.frame_bytes().is_empty());
        assert!(state.browser_observe.latest_frame_meta.is_none());
    }
}

// 22. Browser Observe immediate wipe on hidden / minimized / background
#[test]
fn browser_observe_immediate_wipe_on_hidden_minimized_and_background() {
    let mut state = AppState::default();
    login_default(&mut state);
    state.browser_observe.production_hard_off = false;
    state
        .browser_observe
        .bind_scope("task-1".into(), "bs-1".into(), "sub-1".into(), 1);

    // Hidden
    state
        .browser_observe
        .ingest_frame("task-1", 1, sample_frame_meta(1, 1), vec![0x77; 64])
        .unwrap();
    reduce(&mut state, Action::AppVisibilityChanged { visible: false });
    assert!(!state.browser_observe.has_frame());

    // Minimized
    reduce(&mut state, Action::AppVisibilityChanged { visible: true });
    state
        .browser_observe
        .ingest_frame("task-1", 1, sample_frame_meta(2, 1), vec![0x77; 64])
        .unwrap();
    reduce(&mut state, Action::WindowMinimized);
    assert!(!state.browser_observe.has_frame());

    // Backgrounded
    reduce(&mut state, Action::AppVisibilityChanged { visible: true });
    state
        .browser_observe
        .ingest_frame("task-1", 1, sample_frame_meta(3, 1), vec![0x77; 64])
        .unwrap();
    reduce(&mut state, Action::AppBackgrounded);
    assert!(!state.browser_observe.has_frame());

    // Closing BrowserObserve right panel also wipes
    reduce(&mut state, Action::AppVisibilityChanged { visible: true });
    reduce(
        &mut state,
        Action::OpenRightPanel {
            panel: RightPanel::BrowserObserve {
                session_id: "bs-1".into(),
                task_id: "task-1".into(),
            },
        },
    );
    state
        .browser_observe
        .ingest_frame("task-1", 1, sample_frame_meta(4, 1), vec![0x77; 64])
        .unwrap();
    reduce(&mut state, Action::CloseRightPanel);
    assert!(!state.browser_observe.has_frame());
}

// 23. Browser Takeover independent trusted state blocks and wipes observation frames
#[test]
fn browser_observe_takeover_independent_trusted_state_blocks_and_wipes_frames() {
    let mut state = AppState::default();
    login_default(&mut state);
    state.browser_observe.production_hard_off = false;
    state
        .browser_observe
        .bind_scope("task-1".into(), "bs-1".into(), "sub-1".into(), 1);
    state
        .browser_observe
        .ingest_frame("task-1", 1, sample_frame_meta(1, 1), vec![0x99; 32])
        .unwrap();

    reduce(
        &mut state,
        Action::ActivateBrowserTakeover {
            session_id: "bs-1".into(),
        },
    );
    assert_eq!(
        state.browser_observe.takeover,
        TakeoverTrustedState::Active {
            session_id: "bs-1".into()
        }
    );
    assert!(!state.browser_observe.has_frame());

    // Subsequent frames while takeover is active are rejected
    let rejected =
        state
            .browser_observe
            .ingest_frame("task-1", 1, sample_frame_meta(2, 1), vec![0x99; 32]);
    assert_eq!(rejected, Err(ObserveRejectReason::HumanTakeoverActive));
}

// 24. Studio cannot persist before explicit approval and digest verification
#[test]
fn studio_cannot_persist_before_explicit_approval_and_digest_verification() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);

    reduce(
        &mut state,
        Action::StudioStartDraft {
            draft_id: "d-theme-1".into(),
            package_kind: StudioPackageKind::ClientTheme,
            prompt: "High contrast dark".into(),
        },
    );
    reduce(
        &mut state,
        Action::StudioCandidateGenerated {
            session_epoch: epoch,
            raw_json: BUILTIN_DARK_JSON.to_owned(),
        },
    );

    // Preview is ready, NOT persisted, and persistence BEFORE approval must be blocked
    assert!(!state.studio.can_persist_current_draft());
    let blocked_effects = reduce(&mut state, Action::StudioPersistApprovedDraft);
    assert!(
        !blocked_effects
            .iter()
            .any(|e| matches!(e, Effect::PersistStudioRelease { .. }))
    );
    assert!(!state.studio.current_draft.as_ref().unwrap().persisted);

    // Wrong digest is rejected
    let wrong_res = state.studio.approve_draft("0000bad");
    assert!(matches!(wrong_res, Err(StudioError::DigestMismatch { .. })));

    // Exact SHA-256 digest approval enables persistence
    let expected_sha = sha256_hex(BUILTIN_DARK_JSON.as_bytes());
    reduce(
        &mut state,
        Action::StudioApproveDraft {
            expected_sha256: expected_sha.clone(),
        },
    );
    assert!(state.studio.can_persist_current_draft());

    let persist_effects = reduce(&mut state, Action::StudioPersistApprovedDraft);
    assert_eq!(
        persist_effects,
        vec![Effect::PersistStudioRelease {
            session_epoch: epoch,
            draft_id: "d-theme-1".into(),
            artifact_sha256: expected_sha,
        }]
    );
    assert!(state.studio.current_draft.as_ref().unwrap().persisted);
}

// 25. Studio bounded repair budget, activate, revoke, and LKG rollback with reauth
#[test]
fn studio_bounded_repair_budget_activate_revoke_and_lkg_rollback_reauth() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);

    reduce(
        &mut state,
        Action::StudioStartDraft {
            draft_id: "d-repair".into(),
            package_kind: StudioPackageKind::ClientTheme,
            prompt: "broken".into(),
        },
    );
    for _ in 0..3 {
        let _ = state.studio.apply_repair_candidate("{invalid".into());
    }
    let fourth = state
        .studio
        .apply_repair_candidate(BUILTIN_DARK_JSON.to_owned());
    assert_eq!(
        fourth,
        Err(StudioError::RepairBudgetExhausted { max_attempts: 3 })
    );

    // Activate v1 then v2 so v1 becomes LKG
    let rel_v1 = StudioReleaseRecord {
        release_id: "rel-v1".into(),
        package_kind: StudioPackageKind::ClientTheme,
        artifact_sha256: "sha1".into(),
        status: StudioReleaseStatus::Installed,
        capabilities: Vec::new(),
        revocation_epoch: 1,
    };
    let rel_v2 = StudioReleaseRecord {
        release_id: "rel-v2".into(),
        package_kind: StudioPackageKind::ClientTheme,
        artifact_sha256: "sha2".into(),
        status: StudioReleaseStatus::Installed,
        capabilities: Vec::new(),
        revocation_epoch: 1,
    };
    reduce(
        &mut state,
        Action::StudioActivateRelease {
            session_epoch: epoch,
            release: rel_v1,
        },
    );
    reduce(
        &mut state,
        Action::StudioActivateRelease {
            session_epoch: epoch,
            release: rel_v2,
        },
    );
    assert_eq!(
        state
            .studio
            .active_theme_release
            .as_ref()
            .unwrap()
            .release_id,
        "rel-v2"
    );
    assert_eq!(
        state.studio.lkg_theme_release.as_ref().unwrap().release_id,
        "rel-v1"
    );

    // Rollback without reauth is rejected (fail-closed)
    let no_reauth = state.studio.rollback_to_lkg(false);
    assert_eq!(no_reauth, Err(StudioError::ReauthRequiredForRollback));

    // Rollback with confirm_reauth succeeds and restores LKG
    let rollback_effects = reduce(
        &mut state,
        Action::StudioRollbackToLkg {
            confirm_reauth: true,
        },
    );
    assert_eq!(
        state
            .studio
            .active_theme_release
            .as_ref()
            .unwrap()
            .release_id,
        "rel-v1"
    );
    assert_eq!(
        rollback_effects,
        vec![Effect::RollbackStudioToLkg {
            session_epoch: epoch,
            release_id: Some("rel-v1".into()),
        }]
    );

    // Revoking rel-v1 bumps revocation_epoch and blocks reactivation
    reduce(
        &mut state,
        Action::StudioRevokeRelease {
            release_id: "rel-v1".into(),
        },
    );
    let reactivate = state.studio.activate_release(StudioReleaseRecord {
        release_id: "rel-v1".into(),
        package_kind: StudioPackageKind::ClientTheme,
        artifact_sha256: "sha1".into(),
        status: StudioReleaseStatus::Installed,
        capabilities: Vec::new(),
        revocation_epoch: 1,
    });
    assert_eq!(
        reactivate,
        Err(StudioError::ReleaseRevoked {
            release_id: "rel-v1".into()
        })
    );
}

// 26. Approval fail-closed on expiry, timeout, and transport UNKNOWN (no fake success)
#[test]
fn approval_fail_closed_on_expiry_timeout_and_transport_unknown() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);

    // Expired approval cannot be submitted
    state
        .activity
        .upsert_approval(sample_approval("apr-exp", Some(1_000)));
    let exp_effects = reduce(
        &mut state,
        Action::SubmitApprovalDecision {
            approval_id: "apr-exp".into(),
            logical_op_id: "op-apr-exp".into(),
            approved: true,
            now_ms: 1_500,
        },
    );
    assert!(
        !exp_effects
            .iter()
            .any(|e| matches!(e, Effect::PostApprovalDecision { .. }))
    );
    assert_eq!(
        state.activity.approvals["apr-exp"].status,
        ApprovalStatus::Expired
    );

    // Transport UNKNOWN must NEVER produce fake Approved, and must lock idempotency retry
    state
        .activity
        .upsert_approval(sample_approval("apr-unk", Some(10_000)));
    let submit_effects = reduce(
        &mut state,
        Action::SubmitApprovalDecision {
            approval_id: "apr-unk".into(),
            logical_op_id: "op-apr-unk".into(),
            approved: true,
            now_ms: 2_000,
        },
    );
    assert!(matches!(
        submit_effects.first(),
        Some(Effect::PostApprovalDecision { .. })
    ));

    reduce(
        &mut state,
        Action::ApprovalDecisionSettled {
            session_epoch: epoch,
            approval_id: "apr-unk".into(),
            logical_op_id: "op-apr-unk".into(),
            result: ApprovalSettleResult::TransportUnknown {
                reason: "network drop".into(),
            },
            now_ms: 2_500,
        },
    );
    assert_eq!(
        state.activity.approvals["apr-unk"].status,
        ApprovalStatus::UnknownRequiresReconcile
    );
    assert!(state.idempotency.is_locked_unknown("op-apr-unk"));

    // Timeout transitions to TimedOut (fail-closed)
    state
        .activity
        .upsert_approval(sample_approval("apr-to", Some(10_000)));
    reduce(
        &mut state,
        Action::SubmitApprovalDecision {
            approval_id: "apr-to".into(),
            logical_op_id: "op-apr-to".into(),
            approved: false,
            now_ms: 3_000,
        },
    );
    reduce(
        &mut state,
        Action::ApprovalDecisionSettled {
            session_epoch: epoch,
            approval_id: "apr-to".into(),
            logical_op_id: "op-apr-to".into(),
            result: ApprovalSettleResult::TimedOut {
                reason: "gateway timeout".into(),
            },
            now_ms: 3_500,
        },
    );
    assert_eq!(
        state.activity.approvals["apr-to"].status,
        ApprovalStatus::TimedOut
    );
    assert!(state.idempotency.is_locked_unknown("op-apr-to"));
}

// 27. Artifact preview enforces size limit fail-closed
#[test]
fn artifact_preview_enforces_size_limit_fail_closed() {
    let mut state = AppState::default();
    let epoch = login_default(&mut state);
    state.activity.max_artifact_preview_bytes = 1024;
    state.activity.artifacts.insert(
        "art-big".into(),
        ArtifactItem {
            artifact_id: "art-big".into(),
            file_name: "dump.bin".into(),
            mime_type: "application/octet-stream".into(),
            byte_length: 2048,
            preview_state: ArtifactPreviewState::Loading,
            download_state: ArtifactDownloadState::Idle,
        },
    );

    reduce(
        &mut state,
        Action::ArtifactPreviewLoaded {
            session_epoch: epoch,
            artifact_id: "art-big".into(),
            mime_type: "application/octet-stream".into(),
            bytes: vec![0u8; 2048],
        },
    );

    assert_eq!(
        state.activity.artifacts["art-big"].preview_state,
        ArtifactPreviewState::TooLarge {
            byte_length: 2048,
            max_bytes: 1024,
        }
    );
}

#[test]
fn clear_messages_and_channel_switch_never_leave_stale_index_by_id() {
    let mut state = AppState::default();
    login_default(&mut state);
    state.chat.upsert_message(sample_message(
        "m-1",
        "ch-1",
        "2026-12-07T00:00:01Z",
        "first",
    ));
    state.chat.upsert_message(sample_message(
        "m-2",
        "ch-1",
        "2026-12-07T00:00:02Z",
        "second",
    ));

    // Switching channel clears both messages and index_by_id
    reduce(
        &mut state,
        Action::SelectChannel {
            space_id: "sp-1".into(),
            channel_id: "ch-2".into(),
        },
    );
    assert!(state.chat.messages.is_empty());

    // Re-upserting a previously seen message ID (index was 1) must not panic
    state.chat.upsert_message(sample_message(
        "m-2",
        "ch-2",
        "2026-12-07T00:00:03Z",
        "re-upserted",
    ));
    assert_eq!(state.chat.messages.len(), 1);
    assert_eq!(state.chat.messages[0].id, "m-2");

    // Defensive guard: even if an external caller clears messages directly,
    // upsert_message and toggle_pin_message rebuild index_by_id without panicking.
    state.chat.upsert_message(sample_message(
        "m-3",
        "ch-2",
        "2026-12-07T00:00:04Z",
        "third",
    ));
    state.chat.messages.clear();
    state.chat.toggle_pin_message("m-3");
    state.chat.upsert_message(sample_message(
        "m-3",
        "ch-2",
        "2026-12-07T00:00:05Z",
        "recovered",
    ));
    assert_eq!(state.chat.messages.len(), 1);
    assert_eq!(state.chat.messages[0].content, "recovered");
}

// R10-0-01: IdempotencyTracker safety across >512 ops, retries, TTL expiration, and purge
#[test]
fn r10_0_01_idempotency_never_drops_active_or_recent_succeeded_past_512() {
    use client_core::{
        DEFAULT_SUCCEEDED_RETENTION_MS, IdempotencyError, IdempotencyTracker, OperationKind,
        OperationOutcome,
    };

    let mut tracker = IdempotencyTracker::default();
    let base_ts: u64 = 1_700_000_000_000;

    // Register Pending, Unknown, and FailedRetryable operations first
    let k_pending = tracker
        .begin_or_reuse("op-pending", OperationKind::SendMessage, b"p", 1, base_ts)
        .unwrap();
    let _k_unknown = tracker
        .begin_or_reuse(
            "op-unknown",
            OperationKind::ApprovalDecision,
            b"u",
            1,
            base_ts,
        )
        .unwrap();
    tracker
        .mark_unknown("op-unknown", "timeout".into(), base_ts + 1)
        .unwrap();
    let k_retry = tracker
        .begin_or_reuse("op-retry", OperationKind::TaskControl, b"r", 1, base_ts)
        .unwrap();
    tracker
        .mark_failed_retryable("op-retry", "503".into(), base_ts + 2)
        .unwrap();

    // Register and succeed 600 operations (> 512) within the same session window
    for i in 0..600u64 {
        let op_id = format!("op-succ-{i:04}");
        let payload = format!("payload-{i}");
        tracker
            .begin_or_reuse(
                &op_id,
                OperationKind::SendMessage,
                payload.as_bytes(),
                1,
                base_ts + 10 + i,
            )
            .unwrap();
        tracker.mark_succeeded(&op_id, base_ts + 10 + i).unwrap();
    }

    // Earliest succeeded op must STILL reject duplicate execution and payload mismatch
    assert_eq!(
        tracker.begin_or_reuse(
            "op-succ-0000",
            OperationKind::SendMessage,
            b"payload-0",
            1,
            base_ts + 1000
        ),
        Err(IdempotencyError::AlreadySucceeded {
            logical_op_id: "op-succ-0000".into()
        })
    );
    assert_eq!(
        tracker.begin_or_reuse(
            "op-succ-0000",
            OperationKind::SendMessage,
            b"tampered",
            1,
            base_ts + 1000
        ),
        Err(IdempotencyError::PayloadMismatch {
            logical_op_id: "op-succ-0000".into()
        })
    );

    // Pending, Unknown, and FailedRetryable must all remain protected
    assert_eq!(
        tracker.begin_or_reuse(
            "op-pending",
            OperationKind::SendMessage,
            b"p",
            1,
            base_ts + 1000
        ),
        Ok(k_pending)
    );
    assert!(tracker.is_locked_unknown("op-unknown"));
    assert_eq!(
        tracker.begin_or_reuse(
            "op-retry",
            OperationKind::TaskControl,
            b"r",
            1,
            base_ts + 1000
        ),
        Ok(k_retry)
    );
    // Put op-retry back to FailedRetryable to verify TTL sweep protects it
    tracker
        .mark_failed_retryable("op-retry", "still 503".into(), base_ts + 1001)
        .unwrap();

    // After DEFAULT_SUCCEEDED_RETENTION_MS (24h), TTL sweep evicts ONLY expired Succeeded ops
    let after_24h = base_ts + DEFAULT_SUCCEEDED_RETENTION_MS + 10_000;
    let evicted = tracker.prune_expired_succeeded(after_24h, DEFAULT_SUCCEEDED_RETENTION_MS);
    assert_eq!(evicted, 600);
    assert!(tracker.get("op-succ-0000").is_none());
    assert_eq!(
        tracker.get("op-pending").unwrap().outcome,
        OperationOutcome::Pending
    );
    assert!(tracker.is_locked_unknown("op-unknown"));
    assert!(matches!(
        tracker.get("op-retry").unwrap().outcome,
        OperationOutcome::FailedRetryable { .. }
    ));

    // Reconcile unknown and session purge
    tracker
        .reconcile("op-unknown", true, after_24h + 1)
        .unwrap();
    assert_eq!(
        tracker.get("op-unknown").unwrap().outcome,
        OperationOutcome::Succeeded { receipt_ref: None }
    );
    tracker.purge();
    assert!(tracker.is_empty());
}

// R10-0-03: Unified SSE RunStatus contract across all backend terminal states & out-of-order events
#[test]
fn r10_0_03_unified_run_status_and_out_of_order_stream_protection() {
    use client_core::{RunStatus, StreamDeltaInput};

    for raw in [
        "SUCCEEDED",
        "PARTIAL",
        "FAILED",
        "CANCELLED",
        "EXPIRED",
        "BUDGET_EXHAUSTED",
        "succeeded",
        "completed",
        "canceled",
        "budget_exhausted",
    ] {
        assert!(
            RunStatus::parse(raw).is_terminal(),
            "expected {raw} to be terminal"
        );
    }
    for raw in [
        "QUEUED",
        "RUNNING",
        "STREAMING",
        "WAITING_APPROVAL",
        "CANCELLING",
    ] {
        assert!(
            !RunStatus::parse(raw).is_terminal(),
            "expected {raw} to be non-terminal"
        );
    }

    let mut state = AppState::default();
    // Terminal state on empty buffer releases immediately and records finalized run
    state.chat.apply_run_state(
        "run-budget".into(),
        Some("t-1".into()),
        "BUDGET_EXHAUSTED".into(),
    );
    assert!(!state.chat.active_streams.contains_key("run-budget"));

    // Delayed out-of-order delta for an already finalized run must not resurrect a zombie buffer
    state.chat.apply_stream_delta(StreamDeltaInput {
        run_id: "run-budget".into(),
        task_id: Some("t-1".into()),
        reply_to_message_id: None,
        chunk_id: "c-late".into(),
        seq: 1,
        delta: "late chunk".into(),
        cursor: None,
    });
    assert!(!state.chat.active_streams.contains_key("run-budget"));

    // Run with accumulated text retains buffer until message_final arrives, normalizing state
    state.chat.apply_stream_delta(StreamDeltaInput {
        run_id: "run-partial".into(),
        task_id: Some("t-2".into()),
        reply_to_message_id: None,
        chunk_id: "c-1".into(),
        seq: 1,
        delta: "partial output".into(),
        cursor: None,
    });
    state
        .chat
        .apply_run_state("run-partial".into(), Some("t-2".into()), "partial".into());
    assert_eq!(
        state.chat.active_streams.get("run-partial").unwrap().state,
        "PARTIAL"
    );
    let mut final_msg = sample_message("m-final", "ch-1", "2026-12-09T00:00:01Z", "partial output");
    final_msg.run_id = Some("run-partial".into());
    state.chat.apply_message_final(final_msg);
    assert!(!state.chat.active_streams.contains_key("run-partial"));
}

// R10-0-04: Incremental search match update on append, edit, out-of-order insert, and delete
#[test]
fn r10_0_04_incremental_search_matches_stay_exact() {
    let mut state = AppState::default();
    state.chat.set_search_query("rust".into());

    // Append matching and non-matching messages
    state.chat.upsert_message(sample_message(
        "m-1",
        "ch-1",
        "2026-12-09T00:00:01Z",
        "Hello Rust",
    ));
    state.chat.upsert_message(sample_message(
        "m-2",
        "ch-1",
        "2026-12-09T00:00:02Z",
        "Hello Python",
    ));
    state.chat.upsert_message(sample_message(
        "m-3",
        "ch-1",
        "2026-12-09T00:00:03Z",
        "Rust WASM",
    ));
    assert_eq!(state.chat.management.search_matches, vec!["m-1", "m-3"]);

    // Edit m-2 to match -> search_matches updates in chronological order
    state.chat.upsert_message(sample_message(
        "m-2",
        "ch-1",
        "2026-12-09T00:00:02Z",
        "Python + Rust",
    ));
    assert_eq!(
        state.chat.management.search_matches,
        vec!["m-1", "m-2", "m-3"]
    );

    // Edit m-1 to stop matching
    state.chat.upsert_message(sample_message(
        "m-1",
        "ch-1",
        "2026-12-09T00:00:01Z",
        "Plain text",
    ));
    assert_eq!(state.chat.management.search_matches, vec!["m-2", "m-3"]);

    // Out-of-order historical insert
    state.chat.upsert_message(sample_message(
        "m-0",
        "ch-1",
        "2026-12-09T00:00:00Z",
        "Earlier Rust",
    ));
    assert_eq!(
        state.chat.management.search_matches,
        vec!["m-0", "m-2", "m-3"]
    );

    // Delete m-2
    state.chat.delete_message("m-2");
    assert_eq!(state.chat.management.search_matches, vec!["m-0", "m-3"]);
}

#[test]
fn p2_01_evicted_finished_run_cursorless_run_state_triggers_snapshot_and_never_resurrects() {
    use client_core::{
        Action, ActiveRunSnapshot, AppState, Effect, KeysetPageInfo, MAX_RECENT_FINALIZED_RUNS,
        RunStateApplyOutcome, SseEventKind, SseIncomingEvent, reduce,
    };

    let mut state = AppState::default();
    state.session.scope.session_epoch = 1;
    let epoch = state.session.scope.session_epoch;
    state.chat.channel_id = Some("ch-1".into());

    // Finalize > MAX_RECENT_FINALIZED_RUNS (256) runs so run-0000 is evicted from Layer 2
    for i in 0..=(MAX_RECENT_FINALIZED_RUNS + 4) {
        let outcome =
            state
                .chat
                .apply_run_state(format!("run-{i:04}"), None, "SUCCEEDED".to_owned());
        assert_eq!(outcome, RunStateApplyOutcome::Applied);
    }
    assert!(state.chat.has_evicted_finalized_runs);
    assert!(state.chat.active_streams.is_empty());

    // Delayed cursor-less RUNNING event for evicted run-0000 arrives over SSE
    let _ = reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: None,
                received_at_ms: 100,
                kind: SseEventKind::RunState {
                    run_id: "run-0000".into(),
                    task_id: None,
                    state: "RUNNING".into(),
                    cursor: None,
                },
            },
        },
    );
    let effects = reduce(&mut state, Action::DrainSseQueue { max_items: 16 });
    assert!(
        !state.chat.active_streams.contains_key("run-0000"),
        "evicted run must NOT be blindly inserted into active_streams"
    );
    assert!(
        effects.iter().any(|e| matches!(
            e,
            Effect::FetchChannelMessages { channel_id, before: None, after: None, .. }
                if channel_id == "ch-1"
        )),
        "expected authoritative FetchChannelMessages reload effect, got {effects:?}"
    );

    // Duplicate cursor-less event while snapshot is already pending must be deduplicated
    let _ = reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: None,
                received_at_ms: 101,
                kind: SseEventKind::RunState {
                    run_id: "run-0000".into(),
                    task_id: None,
                    state: "RUNNING".into(),
                    cursor: None,
                },
            },
        },
    );
    let dup_effects = reduce(&mut state, Action::DrainSseQueue { max_items: 16 });
    assert!(
        dup_effects.is_empty(),
        "in-flight resync must be deduplicated"
    );

    // Authoritative snapshot arrives WITHOUT run-0000 -> remains absent
    let _ = state.chat.hydrate_page(
        Vec::new(),
        Vec::<ActiveRunSnapshot>::new(),
        KeysetPageInfo::default(),
        false,
    );
    assert!(!state.chat.active_streams.contains_key("run-0000"));
    assert!(!state.chat.authoritative_resync_pending);
}

#[test]
fn p2_01_brand_new_running_run_cursorless_run_state_after_eviction_reconciles_via_snapshot() {
    use client_core::{
        Action, ActiveRunSnapshot, AppState, Effect, KeysetPageInfo, MAX_RECENT_FINALIZED_RUNS,
        SseEventKind, SseIncomingEvent, reduce,
    };

    let mut state = AppState::default();
    state.session.scope.session_epoch = 1;
    let epoch = state.session.scope.session_epoch;
    state.chat.channel_id = Some("ch-2".into());

    // Trigger Layer-2 eviction (>256 finished runs)
    for i in 0..=(MAX_RECENT_FINALIZED_RUNS + 4) {
        let _ = state
            .chat
            .apply_run_state(format!("run-old-{i:04}"), None, "SUCCEEDED".to_owned());
    }
    assert!(state.chat.has_evicted_finalized_runs);

    // Brand-new RUNNING run arrives with cursor: None before any delta
    let _ = reduce(
        &mut state,
        Action::SseEventReceived {
            session_epoch: epoch,
            event: SseIncomingEvent {
                event_id: None,
                received_at_ms: 200,
                kind: SseEventKind::RunState {
                    run_id: "run-brand-new".into(),
                    task_id: Some("task-new".into()),
                    state: "RUNNING".into(),
                    cursor: None,
                },
            },
        },
    );
    let effects = reduce(&mut state, Action::DrainSseQueue { max_items: 16 });
    assert!(
        effects.iter().any(|e| matches!(
            e,
            Effect::FetchChannelMessages { channel_id, before: None, after: None, .. }
                if channel_id == "ch-2"
        )),
        "expected authoritative snapshot reload effect for cursor-less new run, got {effects:?}"
    );

    // Authoritative hydrate_page arrives with run-brand-new in activeRuns -> properly displayed!
    let _ = state.chat.hydrate_page(
        Vec::new(),
        vec![ActiveRunSnapshot {
            run_id: "run-brand-new".into(),
            task_id: Some("task-new".into()),
            reply_to_message_id: None,
            status: "RUNNING".into(),
            provisional_content: String::new(),
            chunk_ids: Vec::new(),
            next_cursor: None,
        }],
        KeysetPageInfo::default(),
        false,
    );
    let active = state
        .chat
        .active_streams
        .get("run-brand-new")
        .expect("brand-new RUNNING run must be admitted via authoritative snapshot");
    assert_eq!(active.state, "RUNNING");
    assert_eq!(active.task_id.as_deref(), Some("task-new"));
}

#[test]
fn chat_draft_submit_blocks_uploading_and_failed_only_attachments() {
    let mut state = AppState::default();
    login_default(&mut state);
    state.chat.channel_id = Some("ch-1".to_owned());

    // Uploading attachment blocks submit even with text
    state.chat.draft_text = "check this file".to_owned();
    let _ = reduce(
        &mut state,
        Action::AddAttachmentDraft {
            draft: AttachmentDraft {
                local_id: "pending-1".to_owned(),
                file_name: "photo.png".to_owned(),
                media_type: "image/png".to_owned(),
                byte_length: 1024,
                sha256: None,
                upload_id: None,
                artifact_id: None,
                progress_bytes: 0,
                status: AttachmentUploadStatus::Uploading,
                preview_object_url: Some("blob:https://app/p1".to_owned()),
            },
        },
    );
    assert!(!state.chat.can_submit_draft(1_000));

    // Failed attachment alone with empty text cannot submit
    state.chat.draft_text.clear();
    state.chat.attachments[0].status = AttachmentUploadStatus::Failed {
        reason: "HTTP 500".to_owned(),
    };
    assert!(!state.chat.can_submit_draft(1_000));

    // Completed attachment with artifact_id allows empty-text submit
    state.chat.attachments[0].status = AttachmentUploadStatus::Completed;
    state.chat.attachments[0].artifact_id = Some("art-1".to_owned());
    assert!(state.chat.can_submit_draft(1_000));
}

#[test]
fn attachment_preview_object_urls_revoked_on_remove_submit_and_channel_switch() {
    let mut state = AppState::default();
    login_default(&mut state);
    state.chat.channel_id = Some("ch-1".to_owned());

    let make_draft = |id: &str, url: &str, completed: bool| AttachmentDraft {
        local_id: id.to_owned(),
        file_name: format!("{id}.png"),
        media_type: "image/png".to_owned(),
        byte_length: 512,
        sha256: None,
        upload_id: completed.then(|| id.to_owned()),
        artifact_id: completed.then(|| format!("art-{id}")),
        progress_bytes: 512,
        status: if completed {
            AttachmentUploadStatus::Completed
        } else {
            AttachmentUploadStatus::Uploading
        },
        preview_object_url: Some(url.to_owned()),
    };

    // 1. RemoveAttachmentDraft revokes & unregisters preview URL
    let _ = reduce(
        &mut state,
        Action::AddAttachmentDraft {
            draft: make_draft("a1", "blob:https://app/a1", true),
        },
    );
    assert!(
        state
            .session
            .object_urls
            .contains(&"blob:https://app/a1".to_owned())
    );
    let eff_rm = reduce(
        &mut state,
        Action::RemoveAttachmentDraft {
            local_id: "a1".to_owned(),
        },
    );
    assert!(
        !state
            .session
            .object_urls
            .contains(&"blob:https://app/a1".to_owned())
    );
    assert!(eff_rm.contains(&Effect::RevokeObjectUrls {
        urls: vec!["blob:https://app/a1".to_owned()]
    }));

    // 2. SubmitDraft revokes & unregisters preview URL
    let _ = reduce(
        &mut state,
        Action::AddAttachmentDraft {
            draft: make_draft("a2", "blob:https://app/a2", true),
        },
    );
    let eff_sub = reduce(
        &mut state,
        Action::SubmitDraft {
            logical_op_id: "cm-1".to_owned(),
            now_ms: 1_000,
        },
    );
    assert!(
        !state
            .session
            .object_urls
            .contains(&"blob:https://app/a2".to_owned())
    );
    assert!(eff_sub.contains(&Effect::RevokeObjectUrls {
        urls: vec!["blob:https://app/a2".to_owned()]
    }));

    // 3. SelectChannel revokes & unregisters preview URL
    let _ = reduce(
        &mut state,
        Action::AddAttachmentDraft {
            draft: make_draft("a3", "blob:https://app/a3", false),
        },
    );
    let eff_ch = reduce(
        &mut state,
        Action::SelectChannel {
            space_id: "sp-1".to_owned(),
            channel_id: "ch-2".to_owned(),
        },
    );
    assert!(
        !state
            .session
            .object_urls
            .contains(&"blob:https://app/a3".to_owned())
    );
    assert!(eff_ch.contains(&Effect::RevokeObjectUrls {
        urls: vec!["blob:https://app/a3".to_owned()]
    }));
}
