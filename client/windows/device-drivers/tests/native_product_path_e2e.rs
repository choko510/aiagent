//! R5 Product-Path End-to-End integration tests.
//!
//! Exercises the real SQLite `LocalJournal`, `LocalJournalFence`, `AuthorityGate`,
//! signed Ed25519 `CLOUD_GRANT` / `START_PERMIT`, `RealDriverContext`, and
//! `aiagent-device-exec` (native single ops, parallel batches, scoped cache,
//! replay idempotency, tamper rejection, and concurrent mid-execution Local Stop,
//! Revoke, and Disconnect).

use aiagent_device_core::journal::{ControlRecord, LocalJournal};
use aiagent_device_core::protocol::{Epoch, Scope};
use aiagent_device_drivers::authority_gate::{
    canonical_json_bytes, DriverActionIntent, DriverAuthorityPayload, DriverExecutionOutcome,
    DriverOperation, DriverRuntimeStatus, DriverScopeBinding, GateError, LocalJournalFence,
    SignedDriverEnvelope,
};
use aiagent_device_drivers::project_adb::TrustedProjectRoot;
use aiagent_device_drivers::runtime::{AdmittedDispatch, RealDriverContext};
use aiagent_device_drivers::RealDriverConfig;
use aiagent_device_exec::{
    BatchItem, BatchRequest, BatchStatus, CountLinesRequest, NativeOperation, NativeResult,
    ReadFileRequest,
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;

fn make_signed_dispatch(
    server_key: &SigningKey,
    scope: &DriverScopeBinding,
    intent_id: &str,
    op: DriverOperation,
    nonce_ch: &str,
    args_val: serde_json::Value,
) -> (
    DriverActionIntent,
    SignedDriverEnvelope,
    SignedDriverEnvelope,
) {
    let args_bytes = canonical_json_bytes(&args_val).expect("canonical args");
    let intent = DriverActionIntent::new(intent_id.to_owned(), scope.clone(), None, op, args_bytes);
    let grant_pl = DriverAuthorityPayload {
        kind: "CLOUD_GRANT".to_owned(),
        device_id: scope.device_id.clone(),
        user_id: scope.user_id.clone(),
        tenant_id: scope.tenant_id.clone(),
        workspace_id: scope.workspace_id.clone(),
        run_id: scope.run_id.clone(),
        attempt_id: scope.attempt_id.clone(),
        tool_intent_id: intent.tool_intent_id.clone(),
        operation: op,
        window_identity: String::new(),
        window_generation: String::new(),
        args_digest: intent.args_digest.clone(),
        device_claim_epoch: scope.device_claim_epoch,
        lease_epoch: scope.lease_epoch,
        goal_revision: scope.goal_revision,
        restore_incarnation: scope.restore_incarnation,
        connection_generation: scope.connection_generation,
        policy_revision: scope.policy_revision,
        revocation_generation: scope.revocation_generation,
        issued_at_ms: Epoch(1_000),
        expires_at_ms: Epoch(61_000),
        grant_nonce: nonce_ch.repeat(64),
        permit_nonce: None,
        handoff_revision: None,
    };
    let permit_pl = DriverAuthorityPayload {
        kind: "START_PERMIT".to_owned(),
        expires_at_ms: Epoch(11_000),
        permit_nonce: Some(format!("{nonce_ch}{}", "f".repeat(63))),
        ..grant_pl.clone()
    };
    let grant = SignedDriverEnvelope::sign_for_tests(server_key, &grant_pl).unwrap();
    let permit = SignedDriverEnvelope::sign_for_tests(server_key, &permit_pl).unwrap();
    (intent, grant, permit)
}

#[test]
fn product_path_sqlite_journal_signed_grant_native_exec_replay_and_disconnect() {
    let dir = tempdir().unwrap();
    let ws_root = dir.path().join("workspace");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws_canonical = ws_root.canonicalize().unwrap();
    std::fs::write(ws_canonical.join("README.md"), "# Product E2E\nline2\n").unwrap();
    std::fs::write(ws_canonical.join("data.txt"), "one\ntwo\nthree\n").unwrap();

    let server_key = SigningKey::from_bytes(&[77u8; 32]);
    let scope = DriverScopeBinding {
        device_id: "dev-e2e-1".to_owned(),
        user_id: "user-e2e-1".to_owned(),
        tenant_id: "tenant-e2e-1".to_owned(),
        workspace_id: "ws-e2e-1".to_owned(),
        device_identity_id: "dev-id-e2e-1".to_owned(),
        os_user: "e2e-user".to_owned(),
        run_id: "run-e2e-1".to_owned(),
        task_id: "task-e2e-1".to_owned(),
        attempt_id: "att-e2e-1".to_owned(),
        device_claim_epoch: Epoch(2),
        lease_epoch: Epoch(1),
        goal_revision: Epoch(1),
        restore_incarnation: Epoch(0),
        connection_generation: Epoch(3),
        policy_revision: Epoch(5),
        revocation_generation: Epoch(0),
    };

    let journal_path = dir.path().join("product_e2e_journal.db");
    let core_scope = Scope {
        os_user: scope.os_user.clone(),
        tenant_id: scope.tenant_id.clone(),
        owner_user_id: scope.user_id.clone(),
        device_identity_id: scope.device_identity_id.clone(),
        device_id: scope.device_id.clone(),
    };
    let mut journal = LocalJournal::open(&journal_path, &core_scope).unwrap();
    journal
        .save_control(&ControlRecord {
            stopped: false,
            revoked: false,
            audit: vec![],
        })
        .unwrap();
    let mut fence = LocalJournalFence::new(journal);

    let mut cfg = RealDriverConfig::disabled();
    cfg.enabled = true;
    cfg.native_exec.enabled = true;
    cfg.native_exec.cache_enabled = true;

    let mut ctx = RealDriverContext {
        config: cfg,
        build_workspace: Some(
            TrustedProjectRoot::open_permitted("ws-e2e-1".to_owned(), &ws_canonical, false)
                .unwrap(),
        ),
        ..Default::default()
    };
    ctx.rebuild_workspace_cache();

    let status = DriverRuntimeStatus {
        real_drivers_enabled: true,
        online: true,
        paused: false,
        stopped: false,
        emergency_stopped: false,
        revoked: false,
        server_verifying_key: server_key.verifying_key().to_bytes(),
        active_scope: scope.clone(),
    };

    // 1. Real SQLite LocalJournalFence + signed CLOUD_GRANT/START_PERMIT -> native_read_file
    let read_args = json!({
        "workspaceId": "ws-e2e-1",
        "nativePayload": NativeOperation::ReadFile(ReadFileRequest {
            path: "README.md".to_owned(),
            max_bytes: None,
            encoding: None,
        }),
    });
    let (intent1, grant1, permit1) = make_signed_dispatch(
        &server_key,
        &scope,
        "intent-e2e-read-1",
        DriverOperation::NativeReadFile,
        "a",
        read_args,
    );
    let out1 = ctx
        .execute_native_readonly(
            &mut fence,
            &AdmittedDispatch {
                status: &status,
                intent: &intent1,
                grant: &grant1,
                permit: &permit1,
                now_ms: 2_000,
            },
        )
        .unwrap();
    match out1 {
        DriverExecutionOutcome::Completed(NativeResult::ReadFile(r)) => {
            assert_eq!(r.content, "# Product E2E\nline2\n");
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert!(ctx.workspace_cache.stats().entries >= 1);

    // 2. Replaying the exact same intent ID against SQLite LocalJournal returns AlreadyCompletedLocal
    let replay = ctx
        .execute_native_readonly(
            &mut fence,
            &AdmittedDispatch {
                status: &status,
                intent: &intent1,
                grant: &grant1,
                permit: &permit1,
                now_ms: 2_001,
            },
        )
        .unwrap();
    assert!(matches!(
        replay,
        DriverExecutionOutcome::AlreadyCompletedLocal
    ));

    // 3. Parallel batch through SQLite LocalJournalFence + signed authority
    let batch_args = json!({
        "workspaceId": "ws-e2e-1",
        "nativePayload": BatchRequest {
            items: vec![
                BatchItem {
                    id: "read_readme".to_owned(),
                    operation: NativeOperation::ReadFile(ReadFileRequest {
                        path: "README.md".to_owned(),
                        max_bytes: None,
                        encoding: None,
                    }),
                    after: vec![],
                    target_lock_key: None,
                    timeout_ms: None,
                },
                BatchItem {
                    id: "count_data".to_owned(),
                    operation: NativeOperation::CountLines(CountLinesRequest {
                        path: "data.txt".to_owned(),
                    }),
                    after: vec!["read_readme".to_owned()],
                    target_lock_key: None,
                    timeout_ms: None,
                },
            ],
            max_concurrency: Some(2),
            fail_fast: false,
        },
    });
    let (intent_b, grant_b, permit_b) = make_signed_dispatch(
        &server_key,
        &scope,
        "intent-e2e-batch-1",
        DriverOperation::NativeBatchReadonly,
        "b",
        batch_args,
    );
    let batch_out = ctx
        .execute_native_batch(
            &mut fence,
            &AdmittedDispatch {
                status: &status,
                intent: &intent_b,
                grant: &grant_b,
                permit: &permit_b,
                now_ms: 2_500,
            },
        )
        .unwrap();
    match batch_out {
        DriverExecutionOutcome::Completed(resp) => {
            assert_eq!(resp.status, BatchStatus::Completed);
            assert_eq!(resp.succeeded, 2);
        }
        other => panic!("unexpected batch outcome: {other:?}"),
    }

    // 4. Disconnect immediately cancels token and purges cache; subsequent execution fails closed
    ctx.trigger_disconnect();
    assert!(ctx.cancel_token.is_cancelled());
    assert_eq!(ctx.workspace_cache.stats().entries, 0);

    let mut offline_status = status.clone();
    offline_status.online = false;
    let (intent_off, grant_off, permit_off) = make_signed_dispatch(
        &server_key,
        &scope,
        "intent-e2e-offline",
        DriverOperation::NativeReadFile,
        "c",
        json!({
            "workspaceId": "ws-e2e-1",
            "nativePayload": NativeOperation::ReadFile(ReadFileRequest {
                path: "README.md".to_owned(),
                max_bytes: None,
                encoding: None,
            }),
        }),
    );
    let err_off = ctx
        .execute_native_readonly(
            &mut fence,
            &AdmittedDispatch {
                status: &offline_status,
                intent: &intent_off,
                grant: &grant_off,
                permit: &permit_off,
                now_ms: 3_000,
            },
        )
        .unwrap_err();
    assert!(matches!(err_off, GateError::Offline(_)));
}

#[test]
fn product_path_concurrent_local_stop_aborts_in_flight_native_batch() {
    let dir = tempdir().unwrap();
    let ws_root = dir.path().join("workspace_stop");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws_canonical = ws_root.canonicalize().unwrap();
    for i in 0..16 {
        std::fs::write(
            ws_canonical.join(format!("file_{i}.txt")),
            "line of content\n".repeat(100_000),
        )
        .unwrap();
    }

    let server_key = SigningKey::from_bytes(&[88u8; 32]);
    let scope = DriverScopeBinding {
        device_id: "dev-e2e-stop".to_owned(),
        user_id: "user-e2e-stop".to_owned(),
        tenant_id: "tenant-e2e-stop".to_owned(),
        workspace_id: "ws-stop".to_owned(),
        device_identity_id: "dev-id-stop".to_owned(),
        os_user: "e2e-user".to_owned(),
        run_id: "run-stop".to_owned(),
        task_id: "task-stop".to_owned(),
        attempt_id: "att-stop".to_owned(),
        device_claim_epoch: Epoch(1),
        lease_epoch: Epoch(1),
        goal_revision: Epoch(1),
        restore_incarnation: Epoch(0),
        connection_generation: Epoch(1),
        policy_revision: Epoch(1),
        revocation_generation: Epoch(0),
    };

    let mut cfg = RealDriverConfig::disabled();
    cfg.enabled = true;
    cfg.native_exec.enabled = true;
    cfg.native_exec.max_concurrency = 1;
    let ctx = Arc::new(RealDriverContext {
        config: cfg,
        build_workspace: Some(
            TrustedProjectRoot::open_permitted("ws-stop".to_owned(), &ws_canonical, false).unwrap(),
        ),
        ..Default::default()
    });

    // Build a 16-item chained batch and trigger Local Stop from a second thread mid-flight.
    let items: Vec<BatchItem> = (0..16)
        .map(|i| BatchItem {
            id: format!("step_{i}"),
            operation: NativeOperation::CountLines(CountLinesRequest {
                path: format!("file_{i}.txt"),
            }),
            after: if i == 0 {
                vec![]
            } else {
                vec![format!("step_{}", i - 1)]
            },
            target_lock_key: None,
            timeout_ms: None,
        })
        .collect();
    let batch_args = json!({
        "workspaceId": "ws-stop",
        "nativePayload": BatchRequest {
            items,
            max_concurrency: Some(1),
            fail_fast: false,
        },
    });
    let (intent, grant, permit) = make_signed_dispatch(
        &server_key,
        &scope,
        "intent-stop-batch",
        DriverOperation::NativeBatchReadonly,
        "d",
        batch_args,
    );

    let status = DriverRuntimeStatus {
        real_drivers_enabled: true,
        online: true,
        paused: false,
        stopped: false,
        emergency_stopped: false,
        revoked: false,
        server_verifying_key: server_key.verifying_key().to_bytes(),
        active_scope: scope.clone(),
    };
    let core_scope = Scope {
        os_user: scope.os_user.clone(),
        tenant_id: scope.tenant_id.clone(),
        owner_user_id: scope.user_id.clone(),
        device_identity_id: scope.device_identity_id.clone(),
        device_id: scope.device_id.clone(),
    };
    let mut journal = LocalJournal::open(&dir.path().join("stop_journal.db"), &core_scope).unwrap();
    journal
        .save_control(&ControlRecord {
            stopped: false,
            revoked: false,
            audit: vec![],
        })
        .unwrap();
    let mut fence = LocalJournalFence::new(journal);

    // Trigger Local Stop immediately from another thread (simulating UI/gateway stop signal).
    let ctx_stopper = Arc::clone(&ctx);
    let stop_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1));
        ctx_stopper.trigger_local_stop();
    });

    let res = ctx.execute_native_batch(
        &mut fence,
        &AdmittedDispatch {
            status: &status,
            intent: &intent,
            grant: &grant,
            permit: &permit,
            now_ms: 2_000,
        },
    );
    stop_thread.join().unwrap();

    // Local stop MUST have taken effect, purged cache, and aborted at least one item in-flight.
    assert!(ctx.cancel_token.is_cancelled());
    assert_eq!(ctx.workspace_cache.stats().entries, 0);
    match res.expect("batch must terminate cleanly without hanging") {
        DriverExecutionOutcome::Completed(resp) => {
            assert!(
                resp.status == BatchStatus::Cancelled || resp.cancelled > 0 || resp.denied > 0,
                "expected mid-flight Local Stop to abort at least one batch item, got status={:?} succeeded={} cancelled={} denied={}",
                resp.status,
                resp.succeeded,
                resp.cancelled,
                resp.denied,
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn r7_gateway_dispatch_handler_live_capabilities_concurrent_revoke_and_disconnect() {
    use aiagent_device_core::protocol::hex_digest;
    use aiagent_device_drivers::authority_gate::{verify_dispatch_receipt, SignedDispatchReceipt};
    use aiagent_device_drivers::gateway_dispatch::{DispatchIdentity, GatewayDispatchHandler};
    use ed25519_dalek::Signer;

    struct TestDispatchIdentity {
        device_id: String,
        user_id: String,
        tenant_id: String,
        device_identity_id: String,
        os_user_sid: String,
        revocation_generation: u64,
        key: SigningKey,
    }

    impl DispatchIdentity for TestDispatchIdentity {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn owner_user_id(&self) -> &str {
            &self.user_id
        }
        fn tenant_id(&self) -> &str {
            &self.tenant_id
        }
        fn device_identity_id(&self) -> &str {
            &self.device_identity_id
        }
        fn os_user_sid(&self) -> &str {
            &self.os_user_sid
        }
        fn revocation_generation(&self) -> u64 {
            self.revocation_generation
        }
        fn sign_receipt_bytes(&self, payload: &[u8]) -> [u8; 64] {
            let mut msg = Vec::with_capacity(26 + payload.len());
            msg.extend_from_slice(b"aiagent-device-receipt-v1\0");
            msg.extend_from_slice(payload);
            self.key.sign(&msg).to_bytes()
        }
    }

    let dir = tempdir().unwrap();
    let ws_root = dir.path().join("workspace_r7_gw");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws_canonical = ws_root.canonicalize().unwrap();
    std::fs::write(
        ws_canonical.join("readme.txt"),
        "r7-verified-wire-content\n",
    )
    .unwrap();
    for i in 0..16 {
        std::fs::write(
            ws_canonical.join(format!("item_{i}.txt")),
            "r7 product e2e line\n".repeat(120_000),
        )
        .unwrap();
    }

    let server_key = SigningKey::from_bytes(&[99u8; 32]);
    let device_key = SigningKey::from_bytes(&[77u8; 32]);
    let identity = TestDispatchIdentity {
        device_id: "dev-r7-1".to_owned(),
        user_id: "user-r7-1".to_owned(),
        tenant_id: "tenant-r7-1".to_owned(),
        device_identity_id: "dev-id-r7-1".to_owned(),
        os_user_sid: "r7-user".to_owned(),
        revocation_generation: 0,
        key: device_key,
    };
    let scope = DriverScopeBinding {
        device_id: identity.device_id.clone(),
        user_id: identity.user_id.clone(),
        tenant_id: identity.tenant_id.clone(),
        workspace_id: "ws-r7-1".to_owned(),
        device_identity_id: identity.device_identity_id.clone(),
        os_user: identity.os_user_sid.clone(),
        run_id: "run-r7-1".to_owned(),
        task_id: "task-r7-1".to_owned(),
        attempt_id: "att-r7-1".to_owned(),
        device_claim_epoch: Epoch(1),
        lease_epoch: Epoch(1),
        goal_revision: Epoch(1),
        restore_incarnation: Epoch(0),
        connection_generation: Epoch(1),
        policy_revision: Epoch(1),
        revocation_generation: Epoch(0),
    };

    let make_wire_json = |dispatch_id: &str,
                          intent_id: &str,
                          op: DriverOperation,
                          op_str: &str,
                          nonce_char: &str,
                          args: serde_json::Value,
                          tamper_args: Option<serde_json::Value>,
                          tamper_grant_sig: bool| {
        let (intent, grant, permit) =
            make_signed_dispatch(&server_key, &scope, intent_id, op, nonce_char, args.clone());
        let mut grant_sig = grant.signature;
        if tamper_grant_sig {
            grant_sig[0] ^= 0xFF;
        }
        serde_json::json!({
            "schemaVersion": "device-action/1",
            "dispatchId": dispatch_id,
            "deviceId": scope.device_id,
            "toolIntentId": intent_id,
            "attemptId": scope.attempt_id,
            "operation": op_str,
            "argsSha256": intent.args_digest,
            "arguments": tamper_args.unwrap_or(args),
            "grant": {
                "payload": String::from_utf8(grant.raw_payload).unwrap(),
                "signatureHex": hex_digest(&grant_sig),
            },
            "startPermit": {
                "payload": String::from_utf8(permit.raw_payload).unwrap(),
                "signatureHex": hex_digest(&permit.signature),
            }
        })
        .to_string()
    };

    let journal_path = dir.path().join("r7_gw_journal.db");
    let core_scope = scope.to_core_scope();
    let mut journal = LocalJournal::open(&journal_path, &core_scope).unwrap();
    journal
        .save_control(&ControlRecord {
            stopped: false,
            revoked: false,
            audit: vec![],
        })
        .unwrap();

    let mut cfg = RealDriverConfig::disabled();
    cfg.enabled = true;
    cfg.native_exec.enabled = false; // starts disabled -> capability must not advertise
    let ctx = RealDriverContext {
        config: cfg,
        build_workspace: None,
        ..Default::default()
    };
    let status = DriverRuntimeStatus {
        real_drivers_enabled: true,
        online: true,
        paused: false,
        stopped: false,
        emergency_stopped: false,
        revoked: false,
        server_verifying_key: server_key.verifying_key().to_bytes(),
        active_scope: scope.clone(),
    };

    let mut handler = GatewayDispatchHandler::new(status, ctx, LocalJournalFence::new(journal));
    assert!(
        handler.advertised_capabilities().is_empty(),
        "must not advertise workspace_read_native when disabled or without workspace"
    );

    // Enable native exec + permitted workspace -> capability advertised
    handler.update_native_exec_config(
        true,
        Some(
            TrustedProjectRoot::open_permitted("ws-r7-1".to_owned(), &ws_canonical, false).unwrap(),
        ),
        true,
        Some(16 * 1024 * 1024),
    );
    assert_eq!(
        handler.advertised_capabilities(),
        vec!["project_discover", "workspace_read_native"]
    );

    // Pause drops capability, resume restores it
    handler.set_paused(true);
    assert!(handler.advertised_capabilities().is_empty());
    handler.set_paused(false);
    assert_eq!(
        handler.advertised_capabilities(),
        vec!["project_discover", "workspace_read_native"]
    );

    // 1. Tampered arguments rejected pre-send via handle_dispatch_json_str
    let read_args = json!({
        "workspaceId": "ws-r7-1",
        "nativePayload": {
            "op": "read_file",
            "path": "readme.txt"
        }
    });
    let tampered_wire = make_wire_json(
        "disp-r7-tamper",
        "intent-r7-tamper",
        DriverOperation::NativeReadFile,
        "native_read_file",
        "1",
        read_args.clone(),
        Some(json!({"workspaceId": "ws-r7-1", "path": "other.txt"})),
        false,
    );
    let tampered_resp: serde_json::Value =
        serde_json::from_str(&handler.handle_dispatch_json_str(&identity, &tampered_wire, 2_000))
            .unwrap();
    assert_eq!(tampered_resp["status"], "REJECTED_PRE_SEND");
    assert_eq!(tampered_resp["error"], "ARGS_DIGEST_MISMATCH");

    // 2. Forged grant signature rejected pre-send
    let bad_sig_wire = make_wire_json(
        "disp-r7-badsig",
        "intent-r7-badsig",
        DriverOperation::NativeReadFile,
        "native_read_file",
        "2",
        read_args.clone(),
        None,
        true,
    );
    let bad_sig_resp: serde_json::Value =
        serde_json::from_str(&handler.handle_dispatch_json_str(&identity, &bad_sig_wire, 2_000))
            .unwrap();
    assert_eq!(bad_sig_resp["status"], "REJECTED_PRE_SEND");

    // 3. Expired START_PERMIT rejected pre-send (permit expires_at_ms == 10_000)
    let expired_wire = make_wire_json(
        "disp-r7-expired",
        "intent-r7-expired",
        DriverOperation::NativeReadFile,
        "native_read_file",
        "3",
        read_args.clone(),
        None,
        false,
    );
    let expired_resp: serde_json::Value =
        serde_json::from_str(&handler.handle_dispatch_json_str(&identity, &expired_wire, 25_000))
            .unwrap();
    assert_eq!(expired_resp["status"], "REJECTED_PRE_SEND");

    // 4. Disallowed workspace rejected
    let bad_ws_wire = make_wire_json(
        "disp-r7-badws",
        "intent-r7-badws",
        DriverOperation::NativeReadFile,
        "native_read_file",
        "4",
        json!({"workspaceId": "ws-evil", "nativePayload": {"op": "read_file", "path": "readme.txt"}}),
        None,
        false,
    );
    let bad_ws_resp: serde_json::Value =
        serde_json::from_str(&handler.handle_dispatch_json_str(&identity, &bad_ws_wire, 2_000))
            .unwrap();
    assert_ne!(bad_ws_resp["status"], "COMPLETED");

    // 5. Valid signed native_read_file over wire JSON -> COMPLETED + verifiable Ed25519 receipt
    let valid_read_wire = make_wire_json(
        "disp-r7-read-ok",
        "intent-r7-read-ok",
        DriverOperation::NativeReadFile,
        "native_read_file",
        "5",
        read_args,
        None,
        false,
    );
    let ok_resp: serde_json::Value =
        serde_json::from_str(&handler.handle_dispatch_json_str(&identity, &valid_read_wire, 2_000))
            .unwrap();
    assert_eq!(ok_resp["status"], "COMPLETED", "resp={ok_resp}");
    assert!(ok_resp["result"]
        .to_string()
        .contains("r7-verified-wire-content"));
    let verified = verify_dispatch_receipt(
        identity.key.verifying_key().to_bytes(),
        &SignedDispatchReceipt {
            receipt_id: ok_resp["receipt"].as_str().unwrap().to_owned(),
            payload_json: ok_resp["receiptPayload"].as_str().unwrap().to_owned(),
            signature_hex: ok_resp["receiptSignatureHex"].as_str().unwrap().to_owned(),
        },
    )
    .unwrap();
    assert_eq!(verified.operation, "native_read_file");

    // 6. RECEIPT_QUERY returns cached signed receipt without re-executing
    let receipt_q: serde_json::Value =
        serde_json::from_str(&handler.handle_receipt_query_json_str("intent-r7-read-ok")).unwrap();
    assert_eq!(receipt_q["sent"], true);
    assert_eq!(receipt_q["receipt"], ok_resp["receipt"]);

    // 7. Lock-free control handle aborts an in-flight wire batch via Revoke without waiting
    let ctrl = handler.control_handle();
    let items: Vec<BatchItem> = (0..16)
        .map(|i| BatchItem {
            id: format!("item_{i}"),
            operation: NativeOperation::CountLines(CountLinesRequest {
                path: format!("item_{i}.txt"),
            }),
            after: if i == 0 {
                vec![]
            } else {
                vec![format!("item_{}", i - 1)]
            },
            target_lock_key: None,
            timeout_ms: None,
        })
        .collect();
    let batch_args = json!({
        "workspaceId": "ws-r7-1",
        "nativePayload": BatchRequest {
            items,
            max_concurrency: Some(1),
            fail_fast: false,
        },
    });
    let batch_wire = make_wire_json(
        "disp-r7-revoke-batch",
        "intent-r7-revoke-batch",
        DriverOperation::NativeBatchReadonly,
        "native_batch_readonly",
        "e",
        batch_args,
        None,
        false,
    );

    let ctrl_trigger = ctrl.clone();
    let revoker = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(5));
        ctrl_trigger.trigger_revoke();
    });

    let batch_resp: serde_json::Value =
        serde_json::from_str(&handler.handle_dispatch_json_str(&identity, &batch_wire, 2_000))
            .unwrap();
    revoker.join().unwrap();
    // R9: mid-flight revoke must force UNKNOWN (or FAILED) with no signed completion receipt.
    assert!(
        batch_resp["status"] == "UNKNOWN" || batch_resp["status"] == "FAILED",
        "expected mid-flight revoke cancellation (UNKNOWN/FAILED), got {batch_resp}"
    );
    assert!(
        batch_resp.get("receiptSignatureHex").is_none(),
        "mid-flight revoked dispatch must never emit a signed receipt: {batch_resp}"
    );

    // After revoke, sync_live_status marks handler revoked+paused and rejects post-revoke dispatch
    handler.sync_live_status();
    assert!(handler.status.revoked);
    assert!(handler.status.stopped);
    assert!(handler.status.paused);
    assert!(!handler.status.online);
    assert!(handler.advertised_capabilities().is_empty());

    let post_revoke_wire = make_wire_json(
        "disp-r7-after-revoke",
        "intent-r7-after-revoke",
        DriverOperation::NativeReadFile,
        "native_read_file",
        "f",
        json!({"workspaceId": "ws-r7-1", "nativePayload": {"op": "read_file", "path": "readme.txt"}}),
        None,
        false,
    );
    let post_revoke_resp: serde_json::Value = serde_json::from_str(
        &handler.handle_dispatch_json_str(&identity, &post_revoke_wire, 2_000),
    )
    .unwrap();
    assert_eq!(post_revoke_resp["status"], "REJECTED_PRE_SEND");

    // 8. Separate handler verifies lock-free trigger_disconnect drops capabilities & rejects dispatch
    let journal_disc = LocalJournal::open(&dir.path().join("r7_disc.db"), &core_scope).unwrap();
    let mut cfg_disc = RealDriverConfig::disabled();
    cfg_disc.enabled = true;
    cfg_disc.native_exec.enabled = true;
    let ctx_disc = RealDriverContext {
        config: cfg_disc,
        build_workspace: Some(
            TrustedProjectRoot::open_permitted("ws-r7-1".to_owned(), &ws_canonical, false).unwrap(),
        ),
        ..Default::default()
    };
    let status_disc = DriverRuntimeStatus {
        real_drivers_enabled: true,
        online: true,
        paused: false,
        stopped: false,
        emergency_stopped: false,
        revoked: false,
        server_verifying_key: server_key.verifying_key().to_bytes(),
        active_scope: scope.clone(),
    };
    let mut disc_handler =
        GatewayDispatchHandler::new(status_disc, ctx_disc, LocalJournalFence::new(journal_disc));
    assert_eq!(
        disc_handler.advertised_capabilities(),
        vec!["project_discover", "workspace_read_native"]
    );
    disc_handler.control_handle().trigger_disconnect();
    assert!(disc_handler.advertised_capabilities().is_empty());
    let post_disc_resp: serde_json::Value = serde_json::from_str(
        &disc_handler.handle_dispatch_json_str(&identity, &post_revoke_wire, 2_000),
    )
    .unwrap();
    assert_eq!(post_disc_resp["status"], "REJECTED_PRE_SEND");
    assert!(!disc_handler.status.online);
    assert!(disc_handler.status.paused);
}
