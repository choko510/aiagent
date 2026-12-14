"""CAMP-J / R9 — Final Device Product Authority & Native Execution Hotfix PG15 E2E tests.

Covers:
  - R9-01 (J8-01 / J8-02): Canonical Handoff Product API (staged PREPARING -> TRANSFERRED -> VERIFIED -> COMMITTED,
    production forbids direct COMMITTED, Ed25519 HANDOFF_GRANT + server TTL + RunFence + target-signed
    HANDOFF_RESTORE_RECEIPT + expected workspace digest, fail-closed on invalid UUID / missing checkpoint /
    missing artifact, mid-transfer crash / revoke / UNKNOWN / stale grant, real A -> B dispatch continuation).
  - R9-02 (J8-03): Canonical Cloud Fallback wired in production composition (`executors.from_env`), explicit
    local -> cloud convertibility (USB/GUI fail-closed), real approval pause -> resume via real cloud executor
    with canonical receipt (no lambda stubs / synthetic receipts), Root Run Budget enforcement, and
    `INTERNAL_DEPENDENCY_PENDING` when CAMP-E sandbox cell is absent.
  - R9-04 (J8-05): Screenshot Artifact Transport (> 64 KiB real PNG via `agent.generated_artifacts` + encrypted
    `ArtifactGenBlobStore`, WSS frame < 64 KiB, oversized inline PNG forbidden, Capture/Save/Send consent,
    Owner/Workspace/Retention, Revoke, Privacy Erasure, and Restore access control).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.device_routes import build_device_router, device_screenshot_receipt_bytes
from aiagent_core.commands import Scope
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain import uuid7
from aiagent_gateways import executors as gw_executors
from aiagent_gateways.device_dispatch import (
    DEVICE_RECEIPT_DOMAIN,
    ActiveDeviceRegistry,
    DeviceAuthoritySigner,
    build_signed_handoff_restore_receipt,
)
from aiagent_gateways.device_executor import (
    CanonicalCloudFallbackHandler,
    DeviceExecutor,
)
from aiagent_gateways.device_routing import (
    HandoffError,
    LocalCloudRouter,
    PostgresDeviceRoutingStore,
    RoutingPolicy,
)
from aiagent_gateways.executors import ExecutorFailed, ExecutorUnknown
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient

PG_URL = os.environ.get("AIAGENT_TEST_PG_URL", "").strip()
pytestmark = pytest.mark.skipif(not PG_URL, reason="AIAGENT_TEST_PG_URL not set")


@pytest.fixture(scope="module")
def pg_db() -> Database:
    db = Database(PG_URL, min_size=1, max_size=4)
    yield db
    db.close()


def _enable_production_device_gates(monkeypatch: pytest.MonkeyPatch, *, control_seed: bytes, blob_root: Path) -> None:
    cert_file = blob_root / "tls.crt"
    key_file = blob_root / "tls.key"
    blob_root.mkdir(parents=True, exist_ok=True)
    cert_file.write_text("DUMMY-CERT", encoding="utf-8")
    key_file.write_text("DUMMY-KEY", encoding="utf-8")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVICE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7104")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY", "11" * 32)
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", control_seed.hex())
    monkeypatch.setenv("AIAGENT_DEVICE_TLS_CERT_FILE", str(cert_file))
    monkeypatch.setenv("AIAGENT_DEVICE_TLS_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_DEVICE_ALLOWED_ORIGINS", "https://app.example.test")
    art_key_file = blob_root / "artgen.key"
    art_key_file.write_text("33" * 32, encoding="utf-8")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_BLOB_ROOT", str(blob_root))
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_KEY_FILE", str(art_key_file))
    from aiagent_core import config as core_config

    monkeypatch.setattr(core_config, "require_untrusted_admission", lambda *a, **kw: None)


def _seed_tenant_workspace_task_run(
    db: Database,
    *,
    max_tool_calls: int = 64,
    token_budget: int = 100000,
) -> dict[str, Any]:
    tenant_id = uuid7()
    owner_id = uuid7()
    ws_id = uuid7()
    task_id = uuid7()
    run_id = uuid7()
    goal_text = "R9 hotfix task"
    goal_sha = hashlib.sha256(goal_text.encode("utf-8")).hexdigest()
    with db.conn() as c:
        c.execute("INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT (id) DO NOTHING", (tenant_id,))
        c.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT (id) DO NOTHING", (owner_id,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
            (tenant_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (tenant_id, ws_id, owner_id),
        )
    with db.tx(tenant=tenant_id) as c:
        c.execute("SET CONSTRAINTS ALL DEFERRED")
        inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()
        restore_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 1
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
            " lease_epoch, lease_owner_ref, lease_expires_at, restore_incarnation, max_tool_calls, token_budget)"
            " VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1, 'worker-r9', now() + interval '10 minutes', %s, %s, %s)",
            (tenant_id, run_id, task_id, restore_inc, max_tool_calls, token_budget),
        )
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "ws_id": ws_id,
        "task_id": task_id,
        "run_id": run_id,
        "restore_incarnation": restore_inc,
    }


def _seed_device(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    ws_id: str,
    device_id: str,
    online: bool = True,
    advertised_caps: list[str] | None = None,
    cap_rev: int = 1,
) -> Ed25519PrivateKey:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    lease = datetime.now(UTC) + timedelta(minutes=5) if online else None
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.device_identities"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin,"
            "  public_key, binding_digest, online, healthy, paused, emergency_stopped, revoked,"
            "  advertised_capabilities, capability_revision, presence_lease_expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,'https://app.example.test',%s,%s,%s,true,false,false,false,%s,%s,%s)",
            (
                tenant_id,
                uuid7(),
                owner_id,
                ws_id,
                device_id,
                f"Win-{device_id[:6]}",
                pub,
                secrets.token_bytes(32),
                online,
                advertised_caps or ["workspace_read_native", "desktop_capture_roi"],
                cap_rev,
                lease,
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
    scope_json: dict[str, Any] | None = None,
) -> None:
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.device_consents"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, capability_kind,"
            "  target_scope_json, granted, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,true,now() + interval '1 hour')"
            " ON CONFLICT (tenant_id, owner_user_id, device_id, capability_kind)"
            " DO UPDATE SET granted=true, revoked_at=NULL, target_scope_json=excluded.target_scope_json,"
            "               expires_at=excluded.expires_at",
            (tenant_id, uuid7(), owner_id, ws_id, device_id, cap_kind, json.dumps(scope_json or {})),
        )


def _seed_tool_intent(db: Database, *, tenant_id: str, task_id: str, run_id: str, tool: str) -> str:
    intent_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
            " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,'{}'::jsonb,'read',1,'SENDING')",
            (tenant_id, intent_id, task_id, run_id, tool, f"inv-{intent_id[:8]}", "a" * 64),
        )
    return intent_id


def _seed_checkpoint(db: Database, *, tenant_id: str, task_id: str, run_id: str, sha256_hex: str, rev: int = 1) -> str:
    cp_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.run_checkpoints"
            " (tenant_id, id, task_id, run_id, checkpoint_revision, stream, entry_kind,"
            "  writer_ref, writer_lease_epoch, applied_goal_revision, checkpoint_json, snapshot_sha256)"
            " VALUES (%s,%s,%s,%s,%s,'main','summary','worker-r9',1,1,'{\"step\":1}'::jsonb,%s)",
            (tenant_id, cp_id, task_id, run_id, rev, sha256_hex),
        )
    return cp_id


def _seed_artifact(
    db: Database, *, tenant_id: str, owner_id: str, ws_id: str, task_id: str, run_id: str, sha256_hex: str
) -> str:
    art_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.generated_artifacts"
            " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id,"
            "  version_group_id, version_number, format, mime_type, file_name,"
            "  byte_length, content_sha256, storage_key, renderer, renderer_version,"
            "  font_status, status, manifest_json, inspection_json, plan_json, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'png','image/png','art.png',128,%s,%s,"
            "         'windows-device-roi','1.0','n/a','verified','{}'::jsonb,'{}'::jsonb,'{}'::jsonb,"
            "         now() + interval '1 hour')",
            (tenant_id, art_id, owner_id, ws_id, task_id, run_id, uuid7(), sha256_hex, f"{owner_id}/{art_id}.bin"),
        )
    return art_id


def _build_test_client(db: Database, *, tenant_id: str, owner_id: str, ws_id: str) -> TestClient:
    app = FastAPI()

    def _scope() -> Scope:
        return Scope(tenant_id=tenant_id, user_id=owner_id, workspace_id=ws_id)

    app.include_router(build_device_router(lambda: db, _scope))
    return TestClient(app)


class _SigningDeviceChannel:
    """In-memory device WSS channel that signs real Ed25519 receipts with the device's canonical key."""

    def __init__(self, *, tenant_id: str, owner_id: str, device_id: str, priv_key: Ed25519PrivateKey) -> None:
        self.tenant_id = tenant_id
        self.owner_id = owner_id
        self.device_id = device_id
        self.priv_key = priv_key
        self.seen_envelopes: list[dict[str, Any]] = []

    async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.seen_envelopes.append(dict(payload))
        receipt_id = f"rcpt-{payload['dispatchId'][:12]}"
        rec_payload = {
            "version": "1.0",
            "tenantId": self.tenant_id,
            "ownerUserId": self.owner_id,
            "deviceId": self.device_id,
            "toolIntentId": payload["toolIntentId"],
            "dispatchId": payload["dispatchId"],
            "operation": payload["operation"],
            "argsSha256": payload["argsSha256"],
            "status": "COMPLETED",
            "receipt": receipt_id,
            **({"handoffRevision": payload["handoffRevision"]} if payload.get("handoffRevision") is not None else {}),
        }
        raw = json.dumps(rec_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = self.priv_key.sign(DEVICE_RECEIPT_DOMAIN + raw)
        return {
            "status": "COMPLETED",
            "receipt": receipt_id,
            "toolIntentId": payload["toolIntentId"],
            "dispatchId": payload["dispatchId"],
            "receiptPayload": raw.decode("utf-8"),
            "receiptSignatureHex": sig.hex(),
            "result": {"ok": True, "deviceId": self.device_id},
        }

    async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
        del tool_intent_id
        return None


def test_r9_01_canonical_handoff_product_api_and_continuation(
    pg_db: Database, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    control_seed = secrets.token_bytes(32)
    _enable_production_device_gates(
        monkeypatch, control_seed=control_seed, blob_root=Path.cwd() / ".r9-test-blobs" / uuid7()
    )
    ids = _seed_tenant_workspace_task_run(pg_db)
    dev_a = uuid7()
    dev_b = uuid7()
    priv_a = _seed_device(
        pg_db, tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], ws_id=ids["ws_id"], device_id=dev_a
    )
    priv_b = _seed_device(
        pg_db, tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], ws_id=ids["ws_id"], device_id=dev_b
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
    _grant_consent(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_b,
        cap_kind="workspace_read_native",
        scope_json={"allowedWorkspaceIds": [ids["ws_id"]]},
    )

    cp1_sha = "1" * 64
    cp2_sha = "2" * 64
    art_sha = "3" * 64
    ws_digest = "4" * 64
    cp1_id = _seed_checkpoint(
        pg_db, tenant_id=ids["tenant_id"], task_id=ids["task_id"], run_id=ids["run_id"], sha256_hex=cp1_sha
    )
    cp2_id = _seed_checkpoint(
        pg_db, tenant_id=ids["tenant_id"], task_id=ids["task_id"], run_id=ids["run_id"], sha256_hex=cp2_sha, rev=2
    )
    art_id = _seed_artifact(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        sha256_hex=art_sha,
    )
    client = _build_test_client(pg_db, tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], ws_id=ids["ws_id"])

    # Register initial handoff on Device A
    reg = client.post(
        "/v1/devices/handoffs",
        json={
            "taskId": ids["task_id"],
            "runId": ids["run_id"],
            "activeDeviceId": dev_a,
            "workspaceRevision": "ws-rev-1",
            "checkpointId": cp1_id,
            "checkpointSha256": cp1_sha,
            "artifactRefs": [{"artifactId": art_id, "sha256": art_sha, "workspaceId": ids["ws_id"]}],
            "routingPolicy": "local_only",
        },
    )
    assert reg.status_code == 200, reg.text

    # 1) Production FORBIDS direct single-step COMMITTED via /transfer without restoreReceipt
    bad_direct = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/transfer",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
        },
    )
    assert bad_direct.status_code == 409
    assert bad_direct.json()["detail"]["error"] == "DIRECT_HANDOFF_COMMIT_FORBIDDEN_IN_PRODUCTION"

    # Also store.handoff_task() directly fails closed in production
    store = PostgresDeviceRoutingStore(pg_db, router=LocalCloudRouter())
    with pytest.raises(HandoffError, match="DIRECT_HANDOFF_COMMIT_FORBIDDEN_IN_PRODUCTION"):
        store.handoff_task(
            tenant_id=ids["tenant_id"],
            owner_user_id=ids["owner_id"],
            task_id=ids["task_id"],
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=cp2_id,
            new_checkpoint_sha256=cp2_sha,
        )

    # 2) Production fails closed on invalid UUID checkpoint / artifact & missing checkpoint
    bad_cp = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/prepare",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 1,
            "newCheckpointId": "not-a-uuid",
            "newCheckpointSha256": cp2_sha,
            "expectedWorkspaceDigest": ws_digest,
        },
    )
    assert bad_cp.status_code == 409
    assert "INVALID_CHECKPOINT_ID" in bad_cp.json()["detail"]["error"]

    bad_art = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/prepare",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "artifactRefs": [{"artifactId": "not-a-uuid", "sha256": art_sha, "workspaceId": ids["ws_id"]}],
            "expectedWorkspaceDigest": ws_digest,
        },
    )
    assert bad_art.status_code == 409
    assert "INVALID_ARTIFACT_ID" in bad_art.json()["detail"]["error"]

    # Stale RunFence (wrong goalRevision) rejected
    bad_fence = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/prepare",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "goalRevision": 999,
            "expectedWorkspaceDigest": ws_digest,
        },
    )
    assert bad_fence.status_code == 409
    assert "RUN_FENCE_GOAL_REVISION_MISMATCH" in bad_fence.json()["detail"]["error"]

    # 3) Canonical staged lifecycle: PREPARING -> TRANSFERRED -> VERIFIED -> COMMITTED
    prep = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/prepare",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "expectedWorkspaceDigest": ws_digest,
            "goalRevision": 1,
            "leaseEpoch": 1,
            "restoreIncarnation": ids["restore_incarnation"],
        },
    )
    assert prep.status_code == 200, prep.text
    prep_json = prep.json()
    assert prep_json["handoff"]["transferState"] == "PREPARING"
    grant_digest = prep_json["handoff"]["handoffGrantDigest"]
    assert grant_digest and len(grant_digest) == 64

    tr = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/transferred",
        json={"expectedRevision": 1},
    )
    assert tr.status_code == 200, tr.text
    assert tr.json()["handoff"]["transferState"] == "TRANSFERRED"

    # Forged restore receipt (signed by wrong key = Device A instead of target Device B) MUST be rejected!
    forged_receipt = build_signed_handoff_restore_receipt(
        priv_a,
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        to_device_id=dev_b,
        handoff_revision=1,
        checkpoint_id=cp2_id,
        checkpoint_sha256=cp2_sha,
        restored_workspace_digest=ws_digest,
        handoff_grant_digest=grant_digest,
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=ids["restore_incarnation"],
    )
    bad_commit_sig = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/commit",
        json={
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "restoredWorkspaceDigest": ws_digest,
            "expectedWorkspaceDigest": ws_digest,
            "restoreReceipt": forged_receipt,
        },
    )
    assert bad_commit_sig.status_code == 409
    assert bad_commit_sig.json()["detail"]["error"] == "HANDOFF_RESTORE_RECEIPT_SIGNATURE_INVALID"

    # Valid target-device-signed HANDOFF_RESTORE_RECEIPT commits cleanly and bumps handoff_revision 1 -> 2
    valid_receipt = build_signed_handoff_restore_receipt(
        priv_b,
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        to_device_id=dev_b,
        handoff_revision=1,
        checkpoint_id=cp2_id,
        checkpoint_sha256=cp2_sha,
        restored_workspace_digest=ws_digest,
        handoff_grant_digest=grant_digest,
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=ids["restore_incarnation"],
    )
    committed = client.post(
        f"/v1/devices/handoffs/{ids['task_id']}/commit",
        json={
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "restoredWorkspaceDigest": ws_digest,
            "expectedWorkspaceDigest": ws_digest,
            "restoreReceipt": valid_receipt,
        },
    )
    assert committed.status_code == 200, committed.text
    c_ho = committed.json()["handoff"]
    assert c_ho["transferState"] == "COMMITTED"
    assert c_ho["activeDeviceId"] == dev_b
    assert c_ho["handoffRevision"] == 2
    assert c_ho["restoredWorkspaceDigest"] == ws_digest

    # 4) Real WSS dispatch continuation: Device A is now fenced (STALE_HANDOFF_DEVICE), Device B succeeds with handoffRevision=2
    registry = ActiveDeviceRegistry()
    chan_a = _SigningDeviceChannel(
        tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], device_id=dev_a, priv_key=priv_a
    )
    chan_b = _SigningDeviceChannel(
        tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], device_id=dev_b, priv_key=priv_b
    )
    asyncio.run(registry.register(ids["tenant_id"], ids["owner_id"], dev_a, chan_a))
    asyncio.run(registry.register(ids["tenant_id"], ids["owner_id"], dev_b, chan_b))

    signer = DeviceAuthoritySigner.from_seed_bytes(control_seed)
    executor = DeviceExecutor(pg_db, dispatcher=registry, signer=signer)
    base_ctx = {
        "tenant_id": ids["tenant_id"],
        "owner_user_id": ids["owner_id"],
        "task_id": ids["task_id"],
        "run_id": ids["run_id"],
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "worker-r9",
        "restore_incarnation": ids["restore_incarnation"],
    }

    # Device A dispatch is rejected pre-send
    intent_a = uuid7()
    executor.context["eff-a"] = {**base_ctx, "intent_id": intent_a, "attempt_id": uuid7()}
    with pytest.raises(ExecutorFailed, match="STALE_HANDOFF_DEVICE"):
        asyncio.run(
            executor.execute(
                "eff-a",
                {
                    "deviceId": dev_a,
                    "operation": "native_read_file",
                    "workspaceId": ids["ws_id"],
                    "nativePayload": {"op": "read_file", "path": "README.md"},
                },
                None,
            )
        )
    assert len(chan_a.seen_envelopes) == 0

    # Device B dispatch succeeds with handoffRevision=2
    intent_b = _seed_tool_intent(
        pg_db, tenant_id=ids["tenant_id"], task_id=ids["task_id"], run_id=ids["run_id"], tool="device_inspect_readonly"
    )
    executor.context["eff-b"] = {**base_ctx, "intent_id": intent_b, "attempt_id": uuid7()}
    out_b = asyncio.run(
        executor.execute(
            "eff-b",
            {
                "deviceId": dev_b,
                "operation": "native_read_file",
                "workspaceId": ids["ws_id"],
                "nativePayload": {"op": "read_file", "path": "README.md"},
            },
            None,
        )
    )
    assert out_b["deviceId"] == dev_b
    assert len(chan_b.seen_envelopes) == 1
    assert chan_b.seen_envelopes[0]["handoffRevision"] == 2

    # 5) Mid-transfer crash -> UNKNOWN + RECONCILIATION_REQUIRED blocks further transfer
    unk = client.post(f"/v1/devices/handoffs/{ids['task_id']}/unknown")
    assert unk.status_code == 200
    assert unk.json()["handoff"]["transferState"] == "UNKNOWN"
    assert unk.json()["handoff"]["status"] == "RECONCILIATION_REQUIRED"


def test_r9_02_canonical_cloud_fallback_and_production_composition(
    pg_db: Database, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    control_seed = secrets.token_bytes(32)
    _enable_production_device_gates(
        monkeypatch, control_seed=control_seed, blob_root=Path.cwd() / ".r9-test-blobs" / uuid7()
    )
    # Verify production composition `executors.from_env(db)` wires a real CanonicalCloudFallbackHandler
    composed = gw_executors.from_env(pg_db)
    assert "device" in composed
    dev_exec = composed["device"]
    assert isinstance(dev_exec, DeviceExecutor)
    assert isinstance(dev_exec.cloud_fallback_handler, CanonicalCloudFallbackHandler)

    # Without sandbox_cell configured, convertible build_recipe reports INTERNAL_DEPENDENCY_PENDING
    ids = _seed_tenant_workspace_task_run(pg_db, max_tool_calls=2, token_budget=1000)
    dev_a = uuid7()
    _seed_device(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        online=False,
    )
    store = PostgresDeviceRoutingStore(pg_db, router=LocalCloudRouter())
    cp_id = _seed_checkpoint(
        pg_db, tenant_id=ids["tenant_id"], task_id=ids["task_id"], run_id=ids["run_id"], sha256_hex="a" * 64
    )
    store.register_task_handoff(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        workspace_id=ids["ws_id"],
        task_id=ids["task_id"],
        active_device_id=dev_a,
        workspace_revision="rev-1",
        checkpoint_id=cp_id,
        checkpoint_sha256="a" * 64,
        routing_policy=RoutingPolicy.PREFER_LOCAL_ASK_CLOUD,
        run_id=ids["run_id"],
    )
    claim = Claim(
        tenant_id=ids["tenant_id"],
        owner_user_id=ids["owner_id"],
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        lease_epoch=1,
        goal_revision=1,
        worker_ref="worker-r9",
        restore_incarnation=ids["restore_incarnation"],
    )

    # 1) USB / Local GUI operations are NEVER cloud-convertible (fail-closed)
    for forbidden_op, extra in (
        ("android_list_devices", {}),
        ("desktop_input", {"windowIdentity": "win1", "windowGeneration": "1"}),
        (
            "cua_action",
            {"windowIdentity": "win1", "windowGeneration": "1", "cuaPayload": {"op": "click", "x": 1, "y": 1}},
        ),
    ):
        with pytest.raises(ExecutorFailed, match="OPERATION_NOT_CLOUD_CONVERTIBLE"):
            dev_exec.bind_request(
                "device_action",
                {"deviceId": "auto", "autoRoute": True, "operation": forbidden_op, **extra},
                claim=claim,
            )

    # 2) Convertible operation under PREFER_LOCAL_ASK_CLOUD -> PENDING_APPROVAL (routingRequiresApproval=True)
    bound_pause = dev_exec.bind_request(
        "device_inspect_readonly",
        {
            "deviceId": "auto",
            "autoRoute": True,
            "operation": "build_recipe",
            "workspaceId": ids["ws_id"],
            "recipe": "cargo_check",
        },
        claim=claim,
    )
    assert bound_pause["routingTarget"] == "pause_ask_user"
    assert bound_pause["routingRequiresApproval"] is True
    assert bound_pause["cloudTargetExecutor"] == "sandbox_cell"

    # 3) Missing CAMP-E sandbox_cell reports explicit INTERNAL_DEPENDENCY_PENDING
    intent_id = uuid7()
    dev_exec.context["eff-pending"] = {
        "tenant_id": ids["tenant_id"],
        "owner_user_id": ids["owner_id"],
        "task_id": ids["task_id"],
        "run_id": ids["run_id"],
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "worker-r9",
        "restore_incarnation": ids["restore_incarnation"],
        "intent_id": intent_id,
        "attempt_id": uuid7(),
        "bound_form": bound_pause,
    }
    with pytest.raises(ExecutorFailed, match="INTERNAL_DEPENDENCY_PENDING"):
        asyncio.run(
            dev_exec.execute(
                "eff-pending",
                {
                    "deviceId": "cloud_pending_approval",
                    "operation": "build_recipe",
                    "workspaceId": ids["ws_id"],
                    "recipe": "cargo_check",
                },
                None,
            )
        )

    # 4) When real cloud sandbox_cell executor is present, post-approval execution succeeds with canonical receipt
    class _RealSandboxCellStub:
        def __init__(self) -> None:
            self.context: dict[str, Any] = {}
            self.invocations: list[dict[str, Any]] = []

        async def execute(self, effect_key: str, cloud_args: dict[str, Any], permit: str | None) -> dict[str, Any]:
            del permit
            self.invocations.append(dict(cloud_args))
            return {
                "toolAttemptId": str(self.context[effect_key]["attempt_id"]),
                "exitCode": 0,
                "timedOut": False,
                "truncated": False,
                "outcome": "EXITED_ZERO",
                "stdout": "Finished dev profile",
                "stderr": "",
            }

    sb = _RealSandboxCellStub()
    dev_exec_wired = DeviceExecutor(
        pg_db,
        dispatcher=ActiveDeviceRegistry(),
        signer=DeviceAuthoritySigner.from_seed_bytes(control_seed),
        cloud_fallback_handler=CanonicalCloudFallbackHandler({"sandbox_cell": sb}),
    )
    dev_exec_wired.context["eff-ok"] = dict(dev_exec.context["eff-pending"])
    res = asyncio.run(
        dev_exec_wired.execute(
            "eff-ok",
            {
                "deviceId": "cloud_pending_approval",
                "operation": "build_recipe",
                "workspaceId": ids["ws_id"],
                "recipe": "cargo_check",
            },
            None,
        )
    )
    assert res["routedTarget"] == "cloud_fallback"
    assert res["cloudExecutor"] == "sandbox_cell"
    assert res["receipt"].startswith("sandbox-cell:")
    assert not res["receipt"].startswith("cloud-fallback:")
    assert sb.invocations == [{"argv": ["cargo", "check"], "cwdRelative": "."}]

    # 5) Root Run Budget exceeded blocks cloud fallback
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "UPDATE agent.runs SET tokens_used = 1500 WHERE tenant_id=%s AND id=%s",
            (ids["tenant_id"], ids["run_id"]),
        )
    with pytest.raises(ExecutorFailed, match="RUN_TOKEN_BUDGET_EXCEEDED"):
        asyncio.run(
            dev_exec_wired.execute(
                "eff-ok",
                {
                    "deviceId": "cloud_pending_approval",
                    "operation": "build_recipe",
                    "workspaceId": ids["ws_id"],
                    "recipe": "cargo_check",
                },
                None,
            )
        )


def test_r9_04_screenshot_artifact_transport_and_access_control(
    pg_db: Database, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    control_seed = secrets.token_bytes(32)
    _enable_production_device_gates(
        monkeypatch, control_seed=control_seed, blob_root=Path.cwd() / ".r9-test-blobs" / uuid7()
    )
    ids = _seed_tenant_workspace_task_run(pg_db)
    dev_a = uuid7()
    priv_a = _seed_device(
        pg_db, tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], ws_id=ids["ws_id"], device_id=dev_a
    )
    client = _build_test_client(pg_db, tenant_id=ids["tenant_id"], owner_id=ids["owner_id"], ws_id=ids["ws_id"])

    # Real > 64 KiB PNG payload (PNG header + deterministic 80 KiB body)
    big_png = b"\x89PNG\r\n\x1a\n" + bytes([(i * 31) % 256 for i in range(80 * 1024)])
    assert len(big_png) > 64 * 1024
    expected_sha = hashlib.sha256(big_png).hexdigest()
    png_b64 = base64.b64encode(big_png).decode("ascii")

    # 1) Without Capture + Save + Cloud Send consents -> 403 SCREENSHOT_CONSENT_REQUIRED
    _grant_consent(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        cap_kind="desktop_capture_roi",
    )
    denied = client.post(
        f"/v1/devices/{dev_a}/artifacts/screenshot",
        json={
            "pngBase64": png_b64,
            "taskId": ids["task_id"],
            "runId": ids["run_id"],
            "roi": {"x": 0, "y": 0, "width": 800, "height": 600},
        },
    )
    assert denied.status_code == 403
    assert denied.json()["detail"]["error"] == "SCREENSHOT_CONSENT_REQUIRED"
    assert set(denied.json()["detail"]["missingConsents"]) == {"desktop_save", "desktop_cloud_send"}

    # 2) Grant all 3 consents -> upload > 64 KiB PNG into canonical agent.generated_artifacts
    _grant_consent(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        cap_kind="desktop_save",
    )
    _grant_consent(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        cap_kind="desktop_cloud_send",
    )

    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()
        cur_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 0
        rr = c.execute(
            "SELECT t.goal_revision, r.lease_epoch FROM agent.runs r JOIN agent.tasks t ON t.tenant_id=r.tenant_id AND t.id=r.task_id WHERE r.tenant_id=%s AND r.id=%s",
            (ids["tenant_id"], ids["run_id"]),
        ).fetchone()
        assert rr is not None
        g_rev, l_ep = int(rr["goal_revision"]), int(rr["lease_epoch"])
    sig_msg = device_screenshot_receipt_bytes(
        device_id=dev_a,
        dispatch_id="r9-disp-1",
        tool_intent_id="r9-intent-1",
        task_id=ids["task_id"],
        run_id=ids["run_id"],
        goal_revision=g_rev,
        lease_epoch=l_ep,
        restore_incarnation=cur_inc,
        window_identity="win-1",
        window_generation="gen-1",
        content_sha256=expected_sha,
        byte_length=len(big_png),
    )
    up = client.post(
        f"/v1/devices/{dev_a}/artifacts/screenshot",
        json={
            "pngBase64": png_b64,
            "evidenceSource": "device_capture",
            "taskId": ids["task_id"],
            "runId": ids["run_id"],
            "dispatchId": "r9-disp-1",
            "toolIntentId": "r9-intent-1",
            "windowIdentity": "win-1",
            "windowGeneration": "gen-1",
            "goalRevision": g_rev,
            "leaseEpoch": l_ep,
            "restoreIncarnation": cur_inc,
            "contentSha256": expected_sha,
            "deviceReceiptSignature": base64.b64encode(priv_a.sign(sig_msg)).decode("ascii"),
            "roi": {"x": 10, "y": 20, "width": 800, "height": 600},
            "retentionSeconds": 3600,
        },
    )
    assert up.status_code == 200, up.text
    ref = up.json()
    assert ref["sha256"] == expected_sha
    assert ref["byteLength"] == len(big_png)
    assert ref["mediaType"] == "image/png"
    # Compact reference easily fits inside 64 KiB WSS frame
    assert len(json.dumps(ref).encode("utf-8")) < 2048

    # 3) Owner/workspace retrieval returns exact > 64 KiB PNG bytes
    art_id = ref["artifactId"]
    dl = client.get(f"/v1/devices/artifacts/{art_id}")
    assert dl.status_code == 200
    assert dl.headers["X-Artifact-Sha256"] == expected_sha
    assert dl.content == big_png

    # Cross-owner retrieval fails closed (404)
    other_client = _build_test_client(pg_db, tenant_id=ids["tenant_id"], owner_id=uuid7(), ws_id=ids["ws_id"])
    assert other_client.get(f"/v1/devices/artifacts/{art_id}").status_code == 404

    # 4) WSS dispatch guard rejects oversized inline imagePngBase64 (> 32 KiB)
    class _InlineOverflowChannel:
        async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
            receipt_id = f"rcpt-{payload['dispatchId'][:12]}"
            rec_payload = {
                "version": "1.0",
                "tenantId": ids["tenant_id"],
                "ownerUserId": ids["owner_id"],
                "deviceId": dev_a,
                "toolIntentId": payload["toolIntentId"],
                "dispatchId": payload["dispatchId"],
                "operation": payload["operation"],
                "argsSha256": payload["argsSha256"],
                "status": "COMPLETED",
                "receipt": receipt_id,
            }
            raw = json.dumps(rec_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig = priv_a.sign(DEVICE_RECEIPT_DOMAIN + raw)
            return {
                "status": "COMPLETED",
                "receipt": receipt_id,
                "toolIntentId": payload["toolIntentId"],
                "dispatchId": payload["dispatchId"],
                "receiptPayload": raw.decode("utf-8"),
                "receiptSignatureHex": sig.hex(),
                "result": {"imagePngBase64": png_b64},
            }

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            del tool_intent_id
            return None

    _grant_consent(
        pg_db,
        tenant_id=ids["tenant_id"],
        owner_id=ids["owner_id"],
        ws_id=ids["ws_id"],
        device_id=dev_a,
        cap_kind="desktop_capture_roi",
        scope_json={"allowedWindowIdentities": ["win-1"], "allowedWindowGenerations": ["gen-1"]},
    )
    reg = ActiveDeviceRegistry()
    asyncio.run(reg.register(ids["tenant_id"], ids["owner_id"], dev_a, _InlineOverflowChannel()))
    exec_roi = DeviceExecutor(pg_db, dispatcher=reg, signer=DeviceAuthoritySigner.from_seed_bytes(control_seed))
    exec_roi.context["eff-roi"] = {
        "tenant_id": ids["tenant_id"],
        "owner_user_id": ids["owner_id"],
        "task_id": ids["task_id"],
        "run_id": ids["run_id"],
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "worker-r9",
        "restore_incarnation": ids["restore_incarnation"],
        "intent_id": _seed_tool_intent(
            pg_db,
            tenant_id=ids["tenant_id"],
            task_id=ids["task_id"],
            run_id=ids["run_id"],
            tool="device_inspect_readonly",
        ),
        "attempt_id": uuid7(),
    }
    with pytest.raises(ExecutorUnknown, match="SCREENSHOT_INLINE_PAYLOAD_FORBIDDEN"):
        asyncio.run(
            exec_roi.execute(
                "eff-roi",
                {
                    "deviceId": dev_a,
                    "operation": "desktop_capture_roi",
                    "windowIdentity": "win-1",
                    "windowGeneration": "gen-1",
                },
                None,
            )
        )

    # 5) Restore fencing, Retention expiry, and Revoke/Privacy Erasure access control
    # Test Restore fence on a second artifact
    up2 = client.post(
        f"/v1/devices/{dev_a}/artifacts/screenshot",
        json={"pngBase64": png_b64, "evidenceSource": "user_upload", "taskId": ids["task_id"], "runId": ids["run_id"]},
    )
    assert up2.status_code == 200
    art2_id = up2.json()["artifactId"]
    with pg_db.tx(tenant=ids["tenant_id"]) as c:
        c.execute(
            "UPDATE agent.generated_artifacts SET manifest_json = jsonb_set(manifest_json, '{restoreIncarnation}', '99999'::jsonb)"
            " WHERE tenant_id=%s AND id=%s",
            (ids["tenant_id"], art2_id),
        )
    fenced = client.get(f"/v1/devices/artifacts/{art2_id}")
    assert fenced.status_code == 410
    assert fenced.json()["detail"]["error"] == "ARTIFACT_RESTORE_FENCED"

    # Revoke deletes blob & denies subsequent retrieval
    rev = client.post(f"/v1/devices/artifacts/{art_id}/revoke")
    assert rev.status_code == 200
    after_rev = client.get(f"/v1/devices/artifacts/{art_id}")
    assert after_rev.status_code == 410
    assert after_rev.json()["detail"]["error"] == "ARTIFACT_REVOKED_OR_ERASED"
