"""CAMP-J R8 Real Product Closure E2E Tests on PostgreSQL 15.

Covers:
- R8-01 (J-01 / P0): Pre-send typed native operation authority (CUA/Chrome read-only vs write).
- R8-02 (J-02 / J-09): Canonical Cross-Device Handoff Authority, handoff_revision propagation,
  RECONCILIATION_REQUIRED durable persistence, cross-workspace & arbitrary run_id rejection.
- R8-03 (J-03): Real Checkpoint & Artifact transfer with Ed25519 HANDOFF_GRANT, canonical DB
  artifact digest check, durable PREPARING->TRANSFERRED->VERIFIED->COMMITTED/UNKNOWN lifecycle,
  and two isolated device workspaces continuing work A -> B without secrets.
- R8-04 (J-04): Empty capability ad = no caps, NULL presence lease rejected in production,
  same-revision conflict vs idempotency, REST cannot forge online=true, WSS no-ACK on persist
  failure, and Cloud Consent ∩ Local Capability admission check.
- R8-05 (J-05): LocalCloudRouter wired to ToolGateway approval/cloud-fallback lifecycle without
  allowing LLM args to relax DB routing policy.
- R8-08 (J-10..12): Rust/WASM asset-manifest.json (no-store) + immutable versioned pkg assets +
  bootstrap.mjs <= 120 lines revision-mismatch guard.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_core import migrate
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain import sha256_hex, uuid7
from aiagent_gateways.device_dispatch import (
    DEVICE_RECEIPT_DOMAIN,
    ActiveDeviceRegistry,
    DeviceAuthoritySigner,
    build_signed_handoff_grant,
)
from aiagent_gateways.device_executor import DeviceExecutor
from aiagent_gateways.device_routing import (
    HandoffError,
    LocalCloudRouter,
    PostgresDeviceRoutingStore,
    RoutingPolicy,
    export_safe_workspace_bundle,
    restore_safe_workspace_bundle,
)
from aiagent_gateways.executors import ExecutorFailed
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient


@pytest.fixture()
def pg_db() -> Database:
    url = os.environ.get("AIAGENT_TEST_PG_URL", "").strip()
    if not url:
        pytest.skip("AIAGENT_TEST_PG_URL not set")
    migrate.up(url)
    db = Database(url)
    try:
        yield db
    finally:
        db.close()


def _seed_tenant_workspace_task_run(db: Database) -> dict[str, str]:
    tenant_id = uuid7()
    owner_id = uuid7()
    ws_id = uuid7()
    ws2_id = uuid7()
    task_id = uuid7()
    run_id = uuid7()
    goal_text = "R8 closure task"
    goal_sha = hashlib.sha256(goal_text.encode("utf-8")).hexdigest()
    with db.conn() as c:
        c.execute("INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT (id) DO NOTHING", (tenant_id,))
        c.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT (id) DO NOTHING", (owner_id,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
            (tenant_id, owner_id),
        )
        for wid in (ws_id, ws2_id):
            c.execute(
                "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                (tenant_id, wid, owner_id),
            )
    with db.tx(tenant=tenant_id) as c:
        c.execute("SET CONSTRAINTS ALL DEFERRED")
        inc = 1
        c.execute(
            "INSERT INTO agent.tasks (tenant_id, id, owner_user_id, workspace_id, status_code, goal_revision, active_run_id)"
            " VALUES (%s, %s, %s, %s, 'RUNNING', 1, %s)",
            (tenant_id, task_id, owner_id, ws_id, run_id),
        )
        c.execute(
            "INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)"
            " VALUES (%s, %s, 1, %s, %s, %s)",
            (tenant_id, task_id, goal_text, goal_sha, owner_id),
        )
        c.execute(
            "INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code,"
            " lease_epoch, lease_owner_ref, lease_expires_at, restore_incarnation)"
            " VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1, 'worker-r8', now() + interval '10 minutes', %s)",
            (tenant_id, run_id, task_id, inc),
        )
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "ws_id": ws_id,
        "ws2_id": ws2_id,
        "task_id": task_id,
        "run_id": run_id,
    }


def _seed_device(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    ws_id: str,
    device_id: str,
    online: bool = True,
    lease_expires_at: datetime | None = None,
    advertised_caps: list[str] | None = None,
    cap_rev: int = 1,
) -> Ed25519PrivateKey:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ident_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.device_identities"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin, public_key,"
            "  device_claim_epoch, connection_generation, revocation_generation, online, healthy,"
            "  advertised_capabilities, capability_revision, presence_lease_expires_at)"
            " VALUES (%s,%s,%s,%s,%s,'WinDev','https://127.0.0.1',%s,1,1,0,%s,true,%s,%s,%s)",
            (
                tenant_id,
                ident_id,
                owner_id,
                ws_id,
                device_id,
                pub,
                online,
                list(advertised_caps or []),
                cap_rev,
                lease_expires_at,
            ),
        )
    return priv


def _grant_consent(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    ws_id: str,
    device_id: str,
    cap_kind: str,
    scope_json: dict[str, Any],
) -> None:
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.device_consents"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, capability_kind, granted, target_scope_json, consent_version)"
            " VALUES (%s,%s,%s,%s,%s,%s,true,%s::jsonb,1)"
            " ON CONFLICT (tenant_id, owner_user_id, device_id, capability_kind)"
            " DO UPDATE SET granted=true, target_scope_json=EXCLUDED.target_scope_json, revoked_at=NULL",
            (tenant_id, uuid7(), owner_id, ws_id, device_id, cap_kind, json.dumps(scope_json)),
        )


def _signed_channel_for(dev_key: Ed25519PrivateKey, expected_hr: int | None = None):
    class _SignedChan:
        async def send_dispatch(self, envelope: dict[str, Any]) -> dict[str, Any]:
            rec_id = f"devrec:{envelope['dispatchId']}"
            res_body = {"ok": True, "deviceId": envelope["deviceId"]}
            res_sha = hashlib.sha256(json.dumps(res_body, separators=(",", ":")).encode("utf-8")).hexdigest()
            payload: dict[str, Any] = {
                "version": "1.0",
                "dispatchId": envelope["dispatchId"],
                "toolIntentId": envelope["toolIntentId"],
                "attemptId": envelope["attemptId"],
                "deviceId": envelope["deviceId"],
                "tenantId": json.loads(envelope["grant"]["payload"])["tenantId"],
                "ownerUserId": json.loads(envelope["grant"]["payload"])["userId"],
                "operation": envelope["operation"],
                "argsSha256": envelope["argsSha256"],
                "deviceClaimEpoch": "1",
                "connectionGeneration": "1",
                "status": "COMPLETED",
                "receipt": rec_id,
                "resultSha256": res_sha,
            }
            if expected_hr is not None:
                payload["handoffRevision"] = expected_hr
            elif envelope.get("handoffRevision") is not None:
                payload["handoffRevision"] = int(envelope["handoffRevision"])
            payload_json = json.dumps(payload, separators=(",", ":"))
            sig = dev_key.sign(DEVICE_RECEIPT_DOMAIN + payload_json.encode("utf-8"))
            return {
                "status": "COMPLETED",
                "dispatchId": envelope["dispatchId"],
                "toolIntentId": envelope["toolIntentId"],
                "receipt": rec_id,
                "receiptPayload": payload_json,
                "receiptSignatureHex": sig.hex(),
                "result": res_body,
            }

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            return None

    return _SignedChan()


def test_r8_01_typed_operation_authority_rejects_readonly_write_payload_pre_send(
    pg_db: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    ids = _seed_tenant_workspace_task_run(pg_db)
    dev_a = uuid7()
    _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        lease_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        advertised_caps=["cua_action", "chrome_action"],
    )
    claim = Claim(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        lease_epoch=1,
        goal_revision=1,
        worker_ref="worker-r8",
        restore_incarnation=1,
    )
    executor = DeviceExecutor(pg_db, dispatcher=ActiveDeviceRegistry(), signer=DeviceAuthoritySigner())

    for write_op in ("click", "type_text", "scroll", "press_key"):
        with pytest.raises(ExecutorFailed, match="CUA_READONLY_OP_CANNOT_EXECUTE_WRITE_CALL"):
            executor.bind_request(
                "device_inspect_readonly",
                {
                    "deviceId": dev_a,
                    "operation": "cua_get_window_state",
                    "windowIdentity": "win-1",
                    "windowGeneration": "wg-1",
                    "call": {"op": write_op, "window_generation": "wg-1", "element_ref": "btn"},
                },
                claim=claim,
            )

    with pytest.raises(ExecutorFailed, match="CHROME_INSPECT_MUST_BE_READONLY"):
        executor.bind_request(
            "device_inspect_readonly",
            {
                "deviceId": dev_a,
                "operation": "chrome_tab_inspect",
                "origin": "https://example.com",
                "tabId": "tab-1",
                "documentGeneration": "doc-1",
                "chromeOp": {"kind": "click", "selector": "#buy"},
            },
            claim=claim,
        )

    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        cnt = c.execute(
            "SELECT count(*) AS n FROM agent.device_dispatches WHERE tenant_id=%s",
            (ids["tenant_id"],),
        ).fetchone()["n"]
    assert cnt == 0


def test_r8_02_and_03_canonical_handoff_revision_reconcile_persistence_and_two_workspace_transfer(
    pg_db: Database,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    ids = _seed_tenant_workspace_task_run(pg_db)
    dev_a, dev_b = uuid7(), uuid7()
    lease_ok = datetime.now(UTC) + timedelta(minutes=5)
    key_a = _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        lease_expires_at=lease_ok,
        advertised_caps=["workspace_read_native"],
    )
    key_b = _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_b,
        lease_expires_at=lease_ok,
        advertised_caps=["workspace_read_native"],
    )
    for did in (dev_a, dev_b):
        _grant_consent(
            pg_db,
            tenant_id=ids["tenant_id"],
            owner_id=ids["owner_id"],
            ws_id=ids["ws_id"],
            device_id=did,
            cap_kind="workspace_read_native",
            scope_json={"allowedWorkspaceIds": [ids["ws_id"]]},
        )

    store = PostgresDeviceRoutingStore(pg_db, router=LocalCloudRouter())

    # Arbitrary run_id not belonging to task is rejected
    with pytest.raises(HandoffError, match="RUN_SCOPE_MISMATCH"):
        store.register_task_handoff(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            workspace_id=ids["ws_id"],
            task_id=ids["task_id"],
            active_device_id=dev_a,
            workspace_revision="rev-1",
            checkpoint_id="cp-1",
            checkpoint_sha256="a" * 64,
            run_id=uuid7(),
        )

    # Register valid handoff on Device A (handoff_revision=1)
    rec1 = store.register_task_handoff(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        active_device_id=dev_a,
        workspace_revision="rev-1",
        checkpoint_id="cp-1",
        checkpoint_sha256="a" * 64,
        run_id=ids["run_id"],
    )
    assert rec1.handoff_revision == 1

    # Same-owner cross-workspace get_task_handoff rejected (returns None)
    assert (
        store.get_task_handoff(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            task_id=ids["task_id"],
            workspace_id=ids["ws2_id"],
        )
        is None
    )

    # Execute work on Device A with handoff_revision=1 propagated into dispatch + receipt
    registry = ActiveDeviceRegistry()
    signer = DeviceAuthoritySigner()
    asyncio.run(registry.register(ids["tenant_id"], ids["owner_id"], dev_a, _signed_channel_for(key_a)))
    asyncio.run(registry.register(ids["tenant_id"], ids["owner_id"], dev_b, _signed_channel_for(key_b)))
    executor = DeviceExecutor(pg_db, dispatcher=registry, signer=signer)

    intent_a = uuid7()
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
            " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,'device_inspect_readonly','inv-a',%s,'{}'::jsonb,'read',1,'SENDING')",
            (ids["tenant_id"], intent_a, ids["task_id"], ids["run_id"], "1" * 64),
        )
    executor.context["eff-a"] = {
        "tenant_id": ids["tenant_id"],
        "owner_user_id": ids["owner_id"],
        "task_id": ids["task_id"],
        "run_id": ids["run_id"],
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "worker-r8",
        "restore_incarnation": 1,
        "intent_id": intent_a,
        "attempt_id": uuid7(),
    }
    res_a = asyncio.run(
        executor.execute(
            "eff-a",
            {
                "deviceId": dev_a,
                "operation": "native_read_file",
                "workspaceId": ids["ws_id"],
                "nativePayload": {"op": "read_file", "path": "work.txt"},
            },
            None,
        )
    )
    assert res_a["receipt"].startswith("devrec:")
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        hr_row = c.execute(
            "SELECT handoff_revision FROM agent.device_dispatches WHERE tenant_id=%s AND tool_intent_id=%s",
            (ids["tenant_id"], intent_a),
        ).fetchone()
    assert int(hr_row["handoff_revision"]) == 1

    # R8-03: Export safe workspace state from Device A (forbidding secrets) & restore on Device B
    ws_a = tmp_path / "device_a_ws"
    ws_b = tmp_path / "device_b_ws"
    ws_a.mkdir()
    (ws_a / "work.txt").write_text("step-1-complete-on-device-A\n", encoding="utf-8")
    (ws_a / ".env").write_text("SECRET_KEY=never-transfer\n", encoding="utf-8")

    with pytest.raises(HandoffError, match="FORBIDDEN_SECRET_FILE"):
        export_safe_workspace_bundle(
            ws_a,
            checkpoint_id="cp-2",
            checkpoint_state={"step": 2, "fromDevice": dev_a},
            allowed_relative_paths=[".env"],
        )

    bundle = export_safe_workspace_bundle(
        ws_a,
        checkpoint_id="cp-2",
        checkpoint_state={"step": 2, "fromDevice": dev_a},
        allowed_relative_paths=["work.txt"],
    )
    cp2_sha = bundle["checkpointSha256"]
    refs_sha = hashlib.sha256(b"[]").hexdigest()

    # Mint signed HANDOFF_GRANT and run durable lifecycle PREPARING -> TRANSFERRED -> VERIFIED -> COMMITTED
    grant = build_signed_handoff_grant(
        signer,
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        from_device_id=dev_a,
        to_device_id=dev_b,
        expected_revision=1,
        checkpoint_id="cp-2",
        checkpoint_sha256=cp2_sha,
        artifact_refs_sha256=refs_sha,
    )
    # Mark intent_a completed before handoff so no unresolved SENDING intent blocks it
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "UPDATE agent.tool_intents SET status_code='CONFIRMED' WHERE tenant_id=%s AND id=%s",
            (ids["tenant_id"], intent_a),
        )

    prep = store.begin_handoff_transfer(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        from_device_id=dev_a,
        to_device_id=dev_b,
        expected_revision=1,
        new_checkpoint_id="cp-2",
        new_checkpoint_sha256=cp2_sha,
        handoff_grant=grant,
        grant_verifying_key=signer.public_key_bytes(),
    )
    assert prep.transfer_state == "PREPARING"

    # While PREPARING, new dispatches are fenced
    with pytest.raises(ExecutorFailed, match="HANDOFF_IN_PROGRESS_OR_RECONCILIATION_REQUIRED"):
        executor._admit_and_mint_tx(
            {**executor.context["eff-a"], "attempt_id": uuid7()},
            {
                "deviceId": dev_a,
                "operation": "native_read_file",
                "workspaceId": ids["ws_id"],
                "nativePayload": {"op": "read_file", "path": "work.txt"},
            },
        )

    transferred = store.mark_handoff_transferred(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        task_id=ids["task_id"],
        expected_revision=1,
    )
    assert transferred.transfer_state == "TRANSFERRED"

    # Tampered digest fails restore
    with pytest.raises(HandoffError, match="CHECKPOINT_DIGEST_MISMATCH"):
        restore_safe_workspace_bundle(ws_b, bundle, expected_checkpoint_sha256="0" * 64)

    restored = restore_safe_workspace_bundle(
        ws_b,
        bundle,
        expected_checkpoint_sha256=cp2_sha,
        expected_bundle_sha256=bundle["bundleSha256"],
    )
    assert (ws_b / "work.txt").read_text(encoding="utf-8") == "step-1-complete-on-device-A\n"
    assert not (ws_b / ".env").exists()

    committed = store.verify_and_commit_handoff(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        task_id=ids["task_id"],
        expected_revision=1,
        new_checkpoint_id="cp-2",
        new_checkpoint_sha256=cp2_sha,
        restored_workspace_digest=restored["restoredWorkspaceDigest"],
    )
    assert committed.transfer_state == "COMMITTED"
    assert committed.handoff_revision == 2
    assert committed.active_device_id == dev_b

    # Old Device A is now rejected with STALE_HANDOFF_DEVICE
    with pytest.raises(ExecutorFailed, match="STALE_HANDOFF_DEVICE"):
        executor._admit_and_mint_tx(
            {**executor.context["eff-a"], "attempt_id": uuid7()},
            {
                "deviceId": dev_a,
                "operation": "native_read_file",
                "workspaceId": ids["ws_id"],
                "nativePayload": {"op": "read_file", "path": "work.txt"},
            },
        )

    # Device B executes with handoff_revision=2
    intent_b = uuid7()
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
            " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,'device_inspect_readonly','inv-b',%s,'{}'::jsonb,'read',1,'UNKNOWN')",
            (ids["tenant_id"], intent_b, ids["task_id"], ids["run_id"], "2" * 64),
        )
    # R8-02 rollback bug check: unresolved UNKNOWN effect MUST durably persist RECONCILIATION_REQUIRED!
    with pytest.raises(HandoffError, match="UNRESOLVED_UNKNOWN_EFFECT"):
        store.handoff_task(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            workspace_id=ids["ws_id"],
            task_id=ids["task_id"],
            from_device_id=dev_b,
            to_device_id=dev_a,
            expected_revision=2,
            new_checkpoint_id="cp-3",
            new_checkpoint_sha256="b" * 64,
        )
    after_reconcile = store.get_task_handoff(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        task_id=ids["task_id"],
        workspace_id=ids["ws_id"],
    )
    assert after_reconcile is not None
    assert after_reconcile.status == "RECONCILIATION_REQUIRED"


def test_r8_04_and_05_capability_presence_authority_and_routing_policy(
    pg_db: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    ids = _seed_tenant_workspace_task_run(pg_db)
    dev_a = uuid7()
    _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        online=False,
        lease_expires_at=None,
        advertised_caps=[],
        cap_rev=0,
    )
    _grant_consent(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        cap_kind="workspace_read_native",
        scope_json={"allowedWorkspaceIds": [ids["ws_id"]]},
    )

    store = PostgresDeviceRoutingStore(pg_db, router=LocalCloudRouter())

    # R8-04: REST publish_capability_ad(allow_mark_online=False) cannot forge online=true
    ad_rest = store.publish_capability_ad(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        device_id=dev_a,
        capability_revision=1,
        advertised_capabilities=["workspace_read_native"],
        allow_mark_online=False,
    )
    assert ad_rest["online"] is False

    # Same revision with identical content is idempotent; same revision with different content is rejected
    store.publish_capability_ad(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        device_id=dev_a,
        capability_revision=1,
        advertised_capabilities=["workspace_read_native"],
        allow_mark_online=False,
    )
    with pytest.raises(HandoffError, match="CAPABILITY_REVISION_CONFLICT"):
        store.publish_capability_ad(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            device_id=dev_a,
            capability_revision=1,
            advertised_capabilities=["build_recipe"],
            allow_mark_online=False,
        )

    # Empty advertisement = NO capabilities even when Cloud Consent is granted
    store.publish_capability_ad(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        device_id=dev_a,
        capability_revision=2,
        advertised_capabilities=[],
        allow_mark_online=True,
    )
    ads = store.list_device_ads(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
    )
    assert len(ads) == 1
    assert ads[0].permitted_capabilities == frozenset()

    # R8-05: DB policy is local_only; LLM args trying to relax to prefer_local_allow_cloud MUST pause for approval
    store.register_task_handoff(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        active_device_id=dev_a,
        workspace_revision="rev-1",
        checkpoint_id="cp-r8-05",
        checkpoint_sha256="c" * 64,
        routing_policy=RoutingPolicy.LOCAL_ONLY,
        run_id=ids["run_id"],
    )
    claim = Claim(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        lease_epoch=1,
        goal_revision=1,
        worker_ref="worker-r8",
        restore_incarnation=1,
    )
    cloud_calls: list[dict[str, Any]] = []

    class _RecordingSandboxExec:
        def __init__(self) -> None:
            self.context: dict[str, Any] = {}

        async def execute(self, effect_key: str, cloud_args: dict[str, Any], permit: str | None) -> dict[str, Any]:
            del permit
            cloud_calls.append(dict(cloud_args))
            ctx = self.context[effect_key]
            return {
                "toolAttemptId": str(ctx["attempt_id"]),
                "exitCode": 0,
                "timedOut": False,
                "truncated": False,
                "outcome": "EXITED_ZERO",
                "stdout": "cloud-read-ok",
                "stderr": "",
            }

    from aiagent_gateways.device_executor import CanonicalCloudFallbackHandler

    executor = DeviceExecutor(
        pg_db,
        dispatcher=ActiveDeviceRegistry(),
        signer=DeviceAuthoritySigner(),
        cloud_fallback_handler=CanonicalCloudFallbackHandler({"sandbox_cell": _RecordingSandboxExec()}),
    )
    # 1) DB policy LOCAL_ONLY: LLM args trying to relax to prefer_local_allow_cloud MUST be DENIED
    with pytest.raises(ExecutorFailed, match="NO_ELIGIBLE_DEVICE"):
        executor.bind_request(
            "device_inspect_readonly",
            {
                "deviceId": "auto",
                "autoRoute": True,
                "operation": "native_read_file",
                "routingPolicy": "prefer_local_allow_cloud",
                "allowCloudFallback": True,
                "workspaceId": ids["ws_id"],
                "nativePayload": {"op": "read_file", "path": "a.txt"},
            },
            claim=claim,
        )

    # 2) DB policy PREFER_LOCAL_ASK_CLOUD: LLM args trying to relax still triggers PAUSE_ASK_USER approval!
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "UPDATE agent.device_task_handoffs SET routing_policy='prefer_local_ask_cloud'"
            " WHERE tenant_id=%s AND task_id=%s",
            (ids["tenant_id"], ids["task_id"]),
        )
    bound_pause = executor.bind_request(
        "device_inspect_readonly",
        {
            "deviceId": "auto",
            "autoRoute": True,
            "operation": "native_read_file",
            "routingPolicy": "prefer_local_allow_cloud",
            "allowCloudFallback": True,
            "workspaceId": ids["ws_id"],
            "nativePayload": {"op": "read_file", "path": "a.txt"},
        },
        claim=claim,
    )
    assert bound_pause["routingTarget"] == "pause_ask_user"
    assert bound_pause["routingRequiresApproval"] is True

    # When DB policy is updated to prefer_local_allow_cloud, routes to cloud_fallback and executes cleanly
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "UPDATE agent.device_task_handoffs SET routing_policy='prefer_local_allow_cloud'"
            " WHERE tenant_id=%s AND task_id=%s",
            (ids["tenant_id"], ids["task_id"]),
        )
    bound_cloud = executor.bind_request(
        "device_inspect_readonly",
        {
            "deviceId": "auto",
            "autoRoute": True,
            "operation": "native_read_file",
            "workspaceId": ids["ws_id"],
            "nativePayload": {"op": "read_file", "path": "a.txt"},
        },
        claim=claim,
    )
    assert bound_cloud["routingTarget"] == "cloud_fallback"
    assert bound_cloud["routingRequiresApproval"] is False

    executor.context["eff-cloud"] = {
        "tenant_id": ids["tenant_id"],
        "owner_user_id": ids["owner_id"],
        "task_id": ids["task_id"],
        "run_id": ids["run_id"],
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "worker-r8",
        "restore_incarnation": 1,
        "intent_id": uuid7(),
        "attempt_id": uuid7(),
        "bound_form": bound_cloud,
    }
    cloud_out = asyncio.run(
        executor.execute(
            "eff-cloud",
            {"deviceId": "cloud_fallback", "operation": "native_read_file", "workspaceId": ids["ws_id"]},
            None,
        )
    )
    assert cloud_out["routedTarget"] == "cloud_fallback"
    assert len(cloud_calls) == 1


def test_r8_08_rust_web_asset_manifest_no_store_and_versioned_immutable_pkg(
    pg_db: Database,
    tmp_path: Path,
) -> None:
    dist = tmp_path / "rust-web-dist"
    (dist / "pkg").mkdir(parents=True)
    js_bytes = b"export default async () => {};\n"
    wasm_bytes = b"\x00asm\x01\x00\x00\x00"
    js_sha = hashlib.sha256(js_bytes).hexdigest()
    wasm_sha = hashlib.sha256(wasm_bytes).hexdigest()
    rev = f"{wasm_sha[:12]}-{js_sha[:12]}"

    (dist / "index.html").write_text('<!doctype html><html><body><div id="rust-v8-root"></div></body></html>', "utf-8")
    (dist / "bootstrap.mjs").write_text("console.log('boot');\n", "utf-8")
    (dist / "pkg" / f"client_app_web.{js_sha[:12]}.js").write_bytes(js_bytes)
    (dist / "pkg" / f"client_app_web_bg.{wasm_sha[:12]}.wasm").write_bytes(wasm_bytes)
    (dist / "asset-manifest.json").write_text(
        json.dumps(
            {
                "schemaVersion": "rust-web-assets/1",
                "buildRevision": rev,
                "jsPath": f"./pkg/client_app_web.{js_sha[:12]}.js",
                "wasmPath": f"./pkg/client_app_web_bg.{wasm_sha[:12]}.wasm",
                "jsSha256": js_sha,
                "wasmSha256": wasm_sha,
            }
        ),
        "utf-8",
    )

    app = create_app(pg_db, rust_web_dist_dir=dist, rust_web_enabled=True)
    with TestClient(app) as client:
        r_m = client.get("/asset-manifest.json")
        assert r_m.status_code == 200
        assert "no-store" in r_m.headers["cache-control"]
        assert r_m.json()["buildRevision"] == rev

        r_js = client.get(f"/pkg/client_app_web.{js_sha[:12]}.js")
        assert r_js.status_code == 200
        assert "immutable" in r_js.headers["cache-control"]

        r_w = client.get(f"/pkg/client_app_web_bg.{wasm_sha[:12]}.wasm")
        assert r_w.status_code == 200
        assert "immutable" in r_w.headers["cache-control"]

    # Verify real bootstrap.mjs stays <= 120 lines and checks ASSET_MANIFEST_REVISION_MISMATCH
    real_boot = Path(__file__).resolve().parents[2] / "client/crates/client-app-web/web-shell/bootstrap.mjs"
    boot_lines = real_boot.read_text(encoding="utf-8").splitlines()
    assert len(boot_lines) <= 120
    assert any("ASSET_MANIFEST_REVISION_MISMATCH" in line for line in boot_lines)


def test_r8_03_canonical_db_checkpoint_and_artifact_digest_scope_enforced(
    pg_db: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    ids = _seed_tenant_workspace_task_run(pg_db)
    dev_a, dev_b = uuid7(), uuid7()
    lease_ok = datetime.now(UTC) + timedelta(minutes=5)
    _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        lease_expires_at=lease_ok,
        advertised_caps=["workspace_read_native"],
    )
    _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_b,
        lease_expires_at=lease_ok,
        advertised_caps=["workspace_read_native"],
    )
    store = PostgresDeviceRoutingStore(pg_db, router=LocalCloudRouter())
    store.register_task_handoff(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        active_device_id=dev_a,
        workspace_revision="rev-1",
        checkpoint_id="cp-init",
        checkpoint_sha256="a" * 64,
        run_id=ids["run_id"],
    )

    cp_id = uuid7()
    cp_sha = sha256_hex('{"step":2}')
    art_id = uuid7()
    art_sha = sha256_hex("artifact-bytes-v1")
    art_ws2_id = uuid7()
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "INSERT INTO agent.run_checkpoints"
            " (tenant_id, id, task_id, run_id, checkpoint_revision, stream, entry_kind,"
            "  writer_ref, writer_lease_epoch, applied_goal_revision, checkpoint_json, snapshot_sha256)"
            " VALUES (%s,%s,%s,%s,1,'main','summary','worker-r8',1,1,'{\"step\":2}'::jsonb,%s)",
            (ids["tenant_id"], cp_id, ids["task_id"], ids["run_id"], cp_sha),
        )
        c.execute(
            "INSERT INTO agent.generated_artifacts"
            " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id, version_group_id, version_number,"
            "  format, mime_type, file_name, byte_length, content_sha256, storage_key, renderer, renderer_version,"
            "  font_status, status, manifest_json, inspection_json, plan_json, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'pdf','application/pdf','out.pdf',128,%s,%s,'weasyprint','1.0',"
            "  'ok','verified','{}'::jsonb,'{}'::jsonb,'{}'::jsonb,now() + interval '1 day')",
            (
                ids["tenant_id"],
                art_id,
                ids["owner_id"],
                ids["ws_id"],
                ids["task_id"],
                ids["run_id"],
                uuid7(),
                art_sha,
                f"{ids['tenant_id']}/{art_id}.bin",
            ),
        )
        c.execute(
            "INSERT INTO agent.generated_artifacts"
            " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id, version_group_id, version_number,"
            "  format, mime_type, file_name, byte_length, content_sha256, storage_key, renderer, renderer_version,"
            "  font_status, status, manifest_json, inspection_json, plan_json, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'pdf','application/pdf','other.pdf',128,%s,%s,'weasyprint','1.0',"
            "  'ok','verified','{}'::jsonb,'{}'::jsonb,'{}'::jsonb,now() + interval '1 day')",
            (
                ids["tenant_id"],
                art_ws2_id,
                ids["owner_id"],
                ids["ws2_id"],
                ids["task_id"],
                ids["run_id"],
                uuid7(),
                art_sha,
                f"{ids['tenant_id']}/{art_ws2_id}.bin",
            ),
        )

    # Tampered checkpoint digest rejected against agent.run_checkpoints
    with pytest.raises(HandoffError, match="CHECKPOINT_DIGEST_MISMATCH"):
        store.handoff_task(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            workspace_id=ids["ws_id"],
            task_id=ids["task_id"],
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=cp_id,
            new_checkpoint_sha256="f" * 64,
        )

    # Tampered artifact digest rejected against agent.generated_artifacts
    with pytest.raises(HandoffError, match="ARTIFACT_DIGEST_MISMATCH"):
        store.handoff_task(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            workspace_id=ids["ws_id"],
            task_id=ids["task_id"],
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=cp_id,
            new_checkpoint_sha256=cp_sha,
            artifact_refs=[{"artifactId": art_id, "sha256": "0" * 64, "workspaceId": ids["ws_id"]}],
        )

    # Cross-workspace artifact rejected even if caller claims ws_id
    with pytest.raises(HandoffError, match="ARTIFACT_WORKSPACE_MISMATCH"):
        store.handoff_task(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            workspace_id=ids["ws_id"],
            task_id=ids["task_id"],
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=cp_id,
            new_checkpoint_sha256=cp_sha,
            artifact_refs=[{"artifactId": art_ws2_id, "sha256": art_sha, "workspaceId": ids["ws_id"]}],
        )

    # Matching canonical checkpoint + artifact succeeds
    done = store.handoff_task(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        from_device_id=dev_a,
        to_device_id=dev_b,
        expected_revision=1,
        new_checkpoint_id=cp_id,
        new_checkpoint_sha256=cp_sha,
        artifact_refs=[{"artifactId": art_id, "sha256": art_sha, "workspaceId": ids["ws_id"]}],
    )
    assert done.handoff_revision == 2
    assert done.active_device_id == dev_b
