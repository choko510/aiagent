"""R11-05 real PostgreSQL verification for migration 0068 (workspace_read_native) and consent/permit parity."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from typing import Any

import psycopg
import pytest
from aiagent_api.device_routes import ALLOWED_CAPABILITY_KINDS
from aiagent_core import control, migrate
from aiagent_core.control import Claim
from aiagent_core.db import Database, connect
from aiagent_domain import sha256_hex, uuid7
from aiagent_gateways.device_dispatch import DEVICE_RECEIPT_DOMAIN, DeviceAuthoritySigner
from aiagent_gateways.device_executor import DeviceExecutor
from aiagent_gateways.executors import ExecutorFailed
from conftest import PgEnv, drop_database, make_database
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from helpers import auth, run_of, submit

pytestmark = pytest.mark.pg


class _RecordingDeviceDispatcher:
    def __init__(self, device_privkey: Ed25519PrivateKey) -> None:
        self._key = device_privkey
        self.envelopes: list[dict[str, Any]] = []

    async def dispatch_to_device(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        device_id: str,
        envelope: dict[str, Any],
    ) -> dict[str, Any]:
        self.envelopes.append(envelope)
        receipt_id = f"rcpt-{envelope['dispatchId']}"
        payload_obj = {
            "version": "1.0",
            "tenantId": tenant_id,
            "ownerUserId": owner_user_id,
            "deviceId": device_id,
            "toolIntentId": envelope["toolIntentId"],
            "dispatchId": envelope["dispatchId"],
            "status": "COMPLETED",
            "receipt": receipt_id,
            "operation": envelope["operation"],
            "argsSha256": envelope["argsSha256"],
        }
        payload_raw = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"))
        sig_hex = self._key.sign(DEVICE_RECEIPT_DOMAIN + payload_raw.encode("utf-8")).hex()
        return {
            "receipt": receipt_id,
            "receiptPayload": payload_raw,
            "receiptSignatureHex": sig_hex,
            "result": {"ok": True, "operation": envelope["operation"]},
        }


def _seed_paired_device(
    owner_db: Database,
    tenant: dict[str, str],
    *,
    device_id: str,
    device_pubkey: bytes,
) -> str:
    identity_id = uuid7()
    binding_digest = hashlib.sha256(device_pubkey + device_id.encode("utf-8")).digest()
    with owner_db.tx(tenant=tenant["tenantId"]) as c:
        c.execute(
            "INSERT INTO agent.device_identities"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin,"
            "  public_key, binding_digest, device_claim_epoch, connection_generation,"
            "  revocation_generation, online, paused, emergency_stopped, revoked, last_seen_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,1,1,0,true,false,false,false,now())",
            (
                tenant["tenantId"],
                identity_id,
                tenant["userId"],
                tenant["workspaceId"],
                device_id,
                "R11 PG Test Device",
                "https://localhost",
                device_pubkey,
                binding_digest,
            ),
        )
    return identity_id


def test_r11_05_migration_0068_up_down_up_idempotency(pg: PgEnv) -> None:
    """Apply migrations 0001..0068 and verify 0068 down+up idempotency against real PostgreSQL."""
    del pg
    env = make_database("aiagent_r11_0068")
    try:
        assert migrate.APP_SCHEMA_VERSION >= 1
        os.environ["AIAGENT_ALLOW_DOWN"] = "1"
        assert migrate.down(env.owner, 0) == list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        assert migrate.up(env.owner) == list(range(1, migrate.APP_SCHEMA_VERSION + 1))
        # Repeat down+up to verify idempotent baseline re-application.
        assert migrate.down(env.owner, 0) == list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        assert migrate.up(env.owner) == list(range(1, migrate.APP_SCHEMA_VERSION + 1))
        assert migrate.up(env.owner) == []
        with connect(env.owner) as c:
            migrate.check_compatible(c)
            row = c.execute("SELECT version, name FROM aiagent_meta.schema_migrations WHERE version = 1").fetchone()
            assert row is not None
            assert int(row["version"]) == 1
            assert str(row["name"]) == "initial"
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(env.name)


def test_r11_05_pg_constraint_parity_with_allowed_capability_kinds(dbs: dict[str, Database]) -> None:
    """Schema-vs-Code parity: PostgreSQL CHECK on agent.device_consents must equal ALLOWED_CAPABILITY_KINDS."""
    with dbs["owner"].conn() as c:
        rows = c.execute(
            "SELECT con.conname, pg_get_constraintdef(con.oid) AS condef"
            " FROM pg_constraint con"
            " JOIN pg_class rel ON rel.oid = con.conrelid"
            " JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace"
            " WHERE nsp.nspname = 'agent'"
            "   AND rel.relname = 'device_consents'"
            "   AND con.contype = 'c'"
            "   AND pg_get_constraintdef(con.oid) LIKE '%capability_kind%'"
        ).fetchall()
    assert len(rows) == 1, f"Expected exactly 1 capability_kind CHECK constraint, found: {rows}"
    assert str(rows[0]["conname"]) == "device_consents_capability_kind_check"
    condef = str(rows[0]["condef"])
    pg_capabilities = frozenset(re.findall(r"'([a-z0-9_]+)'", condef))
    assert pg_capabilities == ALLOWED_CAPABILITY_KINDS
    assert len(pg_capabilities) == 11
    assert "workspace_read_native" in pg_capabilities


def test_r11_05_consent_api_and_pg_check_fail_closed(
    api: TestClient,
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """POST /v1/devices/{id}/consents persists workspace_read_native and rejects invalid capabilities at API & PG."""
    device_priv = Ed25519PrivateKey.generate()
    device_pub = device_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    device_id = uuid7()
    _seed_paired_device(dbs["owner"], tenant, device_id=device_id, device_pubkey=device_pub)

    # 1. Grant workspace_read_native via real FastAPI route -> HTTP 200 & persisted in real PostgreSQL.
    resp = api.post(
        f"/v1/devices/{device_id}/consents",
        headers=auth(tenant),
        json={
            "capabilityKind": "workspace_read_native",
            "granted": True,
            "targetScope": {"allowedWorkspaceIds": [tenant["workspaceId"]]},
            "ttlSeconds": 3600,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["consent"]["capabilityKind"] == "workspace_read_native"
    assert body["consent"]["granted"] is True
    assert body["consent"]["targetScope"] == {"allowedWorkspaceIds": [tenant["workspaceId"]]}

    with dbs["api"].tx(tenant=tenant["tenantId"]) as c:
        row = c.execute(
            "SELECT capability_kind, granted, target_scope_json, revoked_at"
            " FROM agent.device_consents"
            " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s AND capability_kind=%s",
            (tenant["tenantId"], tenant["userId"], device_id, "workspace_read_native"),
        ).fetchone()
    assert row is not None
    assert str(row["capability_kind"]) == "workspace_read_native"
    assert bool(row["granted"]) is True
    assert dict(row["target_scope_json"]) == {"allowedWorkspaceIds": [tenant["workspaceId"]]}
    assert row["revoked_at"] is None

    # 2. Invalid capability fails closed at API layer (HTTP 422).
    bad_resp = api.post(
        f"/v1/devices/{device_id}/consents",
        headers=auth(tenant),
        json={
            "capabilityKind": "shell_exec",
            "granted": True,
            "targetScope": {"allowedWorkspaceIds": [tenant["workspaceId"]]},
            "ttlSeconds": 3600,
        },
    )
    assert bad_resp.status_code in (400, 422), bad_resp.text

    # 3. Invalid capability fails closed at PostgreSQL CHECK constraint level.
    with pytest.raises(psycopg.errors.CheckViolation):
        with dbs["owner"].tx(tenant=tenant["tenantId"]) as c:
            c.execute(
                "INSERT INTO agent.device_consents"
                " (tenant_id, id, owner_user_id, workspace_id, device_id, capability_kind,"
                "  target_scope_json, granted)"
                " VALUES (%s,%s,%s,%s,%s,%s,'{}'::jsonb,true)",
                (
                    tenant["tenantId"],
                    uuid7(),
                    tenant["userId"],
                    tenant["workspaceId"],
                    device_id,
                    "shell_exec",
                ),
            )


def test_r11_05_native_readonly_consent_grant_permit_e2e_real_pg(
    pg: PgEnv,
    api: TestClient,
    dbs: dict[str, Database],
    tenant: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end native read-only consent + DeviceExecutor grant/permit issuance against real PostgreSQL."""
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setattr(control, "check_current", lambda _c, _claim: None)
    monkeypatch.setattr(control, "scope_active", lambda _c, _t, _u, _w: True)

    device_priv = Ed25519PrivateKey.generate()
    device_pub = device_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    device_id = uuid7()
    _seed_paired_device(dbs["owner"], tenant, device_id=device_id, device_pubkey=device_pub)

    # Create a real task in PostgreSQL so DeviceExecutor's `SELECT workspace_id FROM agent.tasks` runs against real DB.
    task_id = submit(api, tenant, "Verify workspace_read_native permit")

    # Grant workspace_read_native via API.
    grant_resp = api.post(
        f"/v1/devices/{device_id}/consents",
        headers=auth(tenant),
        json={
            "capabilityKind": "workspace_read_native",
            "granted": True,
            "targetScope": {"allowedWorkspaceIds": [tenant["workspaceId"]]},
            "ttlSeconds": 3600,
        },
    )
    assert grant_resp.status_code == 200, grant_resp.text

    dispatcher = _RecordingDeviceDispatcher(device_priv)
    executor = DeviceExecutor(
        dbs["tool_gateway"],
        dispatcher=dispatcher,  # type: ignore[arg-type]
        signer=DeviceAuthoritySigner(),
    )
    run_row = run_of(pg.owner, task_id)
    run_id = str(run_row["id"])
    claim = Claim(
        tenant_id=tenant["tenantId"],
        owner_user_id=tenant["userId"],
        task_id=task_id,
        run_id=run_id,
        lease_epoch=1,
        goal_revision=1,
        worker_ref="worker-r11-pg",
        restore_incarnation=0,
    )
    args: dict[str, Any] = {
        "deviceId": device_id,
        "operation": "native_read_file",
        "workspaceId": tenant["workspaceId"],
        "nativePayload": {"op": "read_file", "path": "README.md"},
    }
    bound = executor.bind_request("device_inspect_readonly", args, claim=claim)
    intent_id = uuid7()
    with dbs["owner"].tx(tenant=claim.tenant_id) as c:
        c.execute(
            "INSERT INTO agent.tool_intents"
            " (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
            "  safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,'read',1,'SENDING')",
            (
                claim.tenant_id,
                intent_id,
                claim.task_id,
                claim.run_id,
                "device_inspect_readonly",
                f"r11-inv-{intent_id}",
                sha256_hex(args),
                json.dumps(args),
            ),
        )
    effect_key = f"{claim.tenant_id}:{uuid7()}"
    executor.context[effect_key] = {
        "tenant_id": claim.tenant_id,
        "owner_user_id": claim.owner_user_id,
        "task_id": claim.task_id,
        "run_id": claim.run_id,
        "lease_epoch": claim.lease_epoch,
        "goal_revision": claim.goal_revision,
        "worker_ref": claim.worker_ref,
        "restore_incarnation": claim.restore_incarnation,
        "intent_id": intent_id,
        "attempt_id": uuid7(),
        "bound_form": bound,
    }

    out = asyncio.run(executor.execute(effect_key, args, permit=None))
    assert out["operation"] == "native_read_file"
    assert out["untrustedDeviceData"] is True
    assert out["result"]["ok"] is True

    assert len(dispatcher.envelopes) == 1
    env = dispatcher.envelopes[0]
    assert env["schemaVersion"] == "device-action/1"
    assert env["argsSha256"] == sha256_hex(args)
    assert env["grant"] and env["startPermit"]

    # Confirm dispatch row was persisted and finalized in real PostgreSQL.
    with dbs["tool_gateway"].tx(tenant=tenant["tenantId"]) as c:
        drow = c.execute(
            "SELECT status, receipt_ref, result_json FROM agent.device_dispatches WHERE tenant_id=%s AND id=%s",
            (tenant["tenantId"], env["dispatchId"]),
        ).fetchone()
    assert drow is not None
    assert str(drow["status"]) == "COMPLETED"
    assert drow["receipt_ref"] == f"rcpt-{env['dispatchId']}"
    assert dict(drow["result_json"])["signatureVerified"] is True

    # Revoke workspace_read_native via API and verify DeviceExecutor fails closed against real PG.
    revoke_resp = api.post(
        f"/v1/devices/{device_id}/consents",
        headers=auth(tenant),
        json={
            "capabilityKind": "workspace_read_native",
            "granted": False,
            "targetScope": {},
            "ttlSeconds": 3600,
        },
    )
    assert revoke_resp.status_code == 200, revoke_resp.text

    bound2 = executor.bind_request("device_inspect_readonly", args, claim=claim)
    effect_key2 = f"{claim.tenant_id}:{uuid7()}"
    executor.context[effect_key2] = {
        **executor.context[effect_key],
        "intent_id": uuid7(),
        "attempt_id": uuid7(),
        "bound_form": bound2,
    }
    with pytest.raises(ExecutorFailed, match="DEVICE_CONSENT_REQUIRED"):
        asyncio.run(executor.execute(effect_key2, args, permit=None))
