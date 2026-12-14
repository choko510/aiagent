"""Unit tests for AI-03 local device executor, Ed25519 grant/permit signing, and /v1/devices routes."""

from __future__ import annotations

import asyncio
import json
import secrets
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from aiagent_api.device_routes import build_device_router
from aiagent_core import config
from aiagent_core.commands import Scope
from aiagent_core.step4_gate import capability_snapshot
from aiagent_domain import tools as domain_tools
from aiagent_domain import uuid7
from aiagent_gateways.device_dispatch import (
    DRIVER_AUTHORITY_DOMAIN,
    ActiveDeviceRegistry,
    DeviceAuthoritySigner,
    DeviceDispatchError,
    DeviceOutcomeUnknown,
    build_signed_grant_and_permit,
)
from aiagent_gateways.device_executor import DeviceExecutor, device_real_drivers_enabled
from aiagent_gateways.executors import ExecutorFailed, ExecutorUnknown
from aiagent_gateways.executors import from_env as executors_from_env
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

TENANT_A = "01940000-0000-7000-8000-0000000000a1"
TENANT_B = "01940000-0000-7000-8000-0000000000b2"
OWNER_A = "01940000-0000-7000-8000-000000000011"
OWNER_B = "01940000-0000-7000-8000-000000000022"
WORKSPACE_A = "01940000-0000-7000-8000-000000000031"
WORKSPACE_B = "01940000-0000-7000-8000-000000000032"


class _FakeResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeDeviceDb:
    """In-memory tenant/owner-scoped mock matching PostgreSQL SQL in DeviceExecutor and device_routes."""

    def __init__(self) -> None:
        self.pairings: dict[str, dict[str, Any]] = {}
        self.devices: dict[str, dict[str, Any]] = {}
        self.consents: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.dispatches: list[dict[str, Any]] = []
        self.tasks: dict[str, dict[str, Any]] = {}
        self.sessions: list[dict[str, Any]] = []
        self.challenges: list[dict[str, Any]] = []
        self.audit_records: list[dict[str, Any]] = []
        self.active_tenant: str | None = None

    @contextmanager
    def tx(self, *, tenant: str | None = None) -> Any:
        conn = _FakeConn(self, tenant)
        yield conn


class _FakeConn:
    def __init__(self, db: _FakeDeviceDb, tenant: str | None) -> None:
        self._db = db
        self._tenant = tenant

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeResult:
        q = " ".join(sql.split())
        now = datetime.now(tz=UTC)

        if "FROM agent.tasks" in q and "SELECT workspace_id" in q:
            tid, task_id, uid = params
            row = self._db.tasks.get(str(task_id))
            if row and row["tenant_id"] == str(tid) and row["owner_user_id"] == str(uid):
                return _FakeResult([row])
            return _FakeResult([])

        if "INSERT INTO agent.device_pairing_requests" in q:
            if len(params) == 12:
                tid, pid, uid, wid, ident_id, dev_id, dname, origin, tok_dig, nonce, _issued_at, expires_at = params
            else:
                tid, pid, uid, wid, ident_id, dev_id, dname, origin, tok_dig, nonce, expires_at = params
            self._db.pairings[str(pid)] = {
                "tenant_id": str(tid),
                "id": str(pid),
                "owner_user_id": str(uid),
                "workspace_id": str(wid),
                "identity_id": str(ident_id),
                "device_id": str(dev_id),
                "display_name": dname,
                "origin": origin,
                "token_digest": tok_dig,
                "nonce": nonce,
                "verification_code_digest": None,
                "public_key": None,
                "binding_digest": None,
                "state": "WAITING_DEVICE",
                "failures": 0,
                "expires_at": expires_at,
            }
            return _FakeResult([])

        if "FROM agent.device_pairing_requests" in q and q.startswith("SELECT"):
            tid, uid, wid, pid = params
            row = self._db.pairings.get(str(pid))
            if (
                row
                and row["tenant_id"] == str(tid)
                and row["owner_user_id"] == str(uid)
                and row["workspace_id"] == str(wid)
            ):
                out = dict(row)
                out["expired"] = row["expires_at"] <= now
                return _FakeResult([out])
            return _FakeResult([])

        if "UPDATE agent.device_pairing_requests SET public_key=%s" in q:
            pub, bind, cdig, tid, pid = params
            row = self._db.pairings[str(pid)]
            if row["tenant_id"] == str(tid):
                row["public_key"] = pub
                row["binding_digest"] = bind
                row["verification_code_digest"] = cdig
                row["state"] = "WAITING_APPROVAL"
            return _FakeResult([])

        if "UPDATE agent.device_pairing_requests SET failures=%s" in q:
            fails, state, tid, pid = params
            row = self._db.pairings[str(pid)]
            if row["tenant_id"] == str(tid):
                row["failures"] = fails
                row["state"] = state
            return _FakeResult([])

        if "UPDATE agent.device_pairing_requests SET state='CONSUMED'" in q:
            tid, pid = params
            row = self._db.pairings[str(pid)]
            if row["tenant_id"] == str(tid):
                row["state"] = "CONSUMED"
                row["consumed_at"] = now
            return _FakeResult([])

        if "INSERT INTO agent.device_identities" in q:
            tid, ident_id, uid, wid, dev_id, dname, origin, pub, bind = params
            key = f"{tid}:{uid}:{dev_id}"
            existing = self._db.devices.get(key)
            epoch = (int(existing["device_claim_epoch"]) + 1) if existing else 1
            self._db.devices[key] = {
                "tenant_id": str(tid),
                "id": str(ident_id),
                "owner_user_id": str(uid),
                "workspace_id": str(wid),
                "device_id": str(dev_id),
                "display_name": dname,
                "origin": origin,
                "public_key": pub,
                "binding_digest": bind,
                "device_claim_epoch": epoch,
                "connection_generation": 1,
                "revocation_generation": 0,
                "online": True,
                "paused": False,
                "emergency_stopped": False,
                "revoked": False,
                "last_seen_at": now,
                "updated_at": now,
                "created_at": now,
            }
            return _FakeResult([])

        if "FROM agent.device_identities" in q and q.startswith("SELECT"):
            if len(params) == 3 and "workspace_id=%s" not in q:
                tid, uid, dev_id = params
                row = self._db.devices.get(f"{tid}:{uid}:{dev_id}")
                return _FakeResult([dict(row)]) if row else _FakeResult([])
            if len(params) == 3 and "workspace_id=%s" in q:
                tid, uid, wid = params
                rows = [
                    dict(d)
                    for d in self._db.devices.values()
                    if d["tenant_id"] == str(tid) and d["owner_user_id"] == str(uid) and d["workspace_id"] == str(wid)
                ]
                return _FakeResult(rows)
            if len(params) == 4:
                tid, uid, wid, dev_id = params
                row = self._db.devices.get(f"{tid}:{uid}:{dev_id}")
                if row and row["workspace_id"] == str(wid):
                    return _FakeResult([dict(row)])
                return _FakeResult([])

        if "INSERT INTO agent.device_consents" in q:
            tid, _cid, uid, wid, dev_id, cap, scope_s, granted, exp, rev_at = params
            ckey = (str(tid), str(uid), str(dev_id), str(cap))
            prev = self._db.consents.get(ckey)
            ver = (int(prev["consent_version"]) + 1) if prev else 1
            self._db.consents[ckey] = {
                "tenant_id": str(tid),
                "owner_user_id": str(uid),
                "workspace_id": str(wid),
                "device_id": str(dev_id),
                "capability_kind": str(cap),
                "target_scope_json": json.loads(scope_s),
                "granted": bool(granted),
                "consent_version": ver,
                "expires_at": exp,
                "revoked_at": rev_at,
                "updated_at": now,
            }
            return _FakeResult([])

        if "FROM agent.device_consents" in q and q.startswith("SELECT"):
            if len(params) == 4:
                tid, uid, dev_id, cap = params
                row = self._db.consents.get((str(tid), str(uid), str(dev_id), str(cap)))
                if row is None:
                    return _FakeResult([])
                out = dict(row)
                out["expired"] = row["expires_at"] is not None and row["expires_at"] <= now
                return _FakeResult([out])
            tid, uid, dev_id = params
            rows = [
                dict(v)
                for (t, u, d, _c), v in self._db.consents.items()
                if t == str(tid) and u == str(uid) and d == str(dev_id)
            ]
            return _FakeResult(rows)

        if "UPDATE agent.device_identities" in q:
            if "SET emergency_stopped=true" in q:
                revoke, tid, uid, dev_id = params
                dev = self._db.devices[f"{tid}:{uid}:{dev_id}"]
                dev["emergency_stopped"] = True
                dev["paused"] = True
                dev["online"] = False
                dev["revoked"] = bool(dev["revoked"] or revoke)
                dev["revocation_generation"] += 1
                dev["device_claim_epoch"] += 1
                dev["updated_at"] = now
            elif "SET paused=true" in q:
                tid, uid, dev_id = params
                dev = self._db.devices[f"{tid}:{uid}:{dev_id}"]
                dev["paused"] = True
                dev["device_claim_epoch"] += 1
                dev["updated_at"] = now
            elif "SET paused=false" in q:
                tid, uid, dev_id = params
                dev = self._db.devices[f"{tid}:{uid}:{dev_id}"]
                dev["paused"] = False
                dev["device_claim_epoch"] += 1
                dev["updated_at"] = now
            elif "SET device_claim_epoch=device_claim_epoch + 1" in q:
                tid, uid, dev_id = params
                dev = self._db.devices[f"{tid}:{uid}:{dev_id}"]
                dev["device_claim_epoch"] += 1
                dev["revocation_generation"] += 1
                dev["updated_at"] = now
            return _FakeResult([])

        if "UPDATE agent.device_connection_sessions" in q:
            tid, ident_id = params
            for sess in self._db.sessions:
                if sess["tenant_id"] == str(tid) and sess["identity_id"] == str(ident_id):
                    sess["valid"] = False
            return _FakeResult([])

        if "UPDATE agent.device_connection_challenges" in q:
            tid, ident_id = params
            for ch in self._db.challenges:
                if ch["tenant_id"] == str(tid) and ch["identity_id"] == str(ident_id):
                    ch["used"] = True
            return _FakeResult([])

        if "INSERT INTO agent.audit_records" in q:
            tid, audit_id, subject_ref, action_code, target_type, target_ref, detail_json = params
            self._db.audit_records.append(
                {
                    "tenant_id": str(tid),
                    "id": str(audit_id),
                    "subject_ref": subject_ref,
                    "action_code": action_code,
                    "target_type": target_type,
                    "target_ref": target_ref,
                    "detail": getattr(detail_json, "obj", detail_json),
                }
            )
            return _FakeResult([])

        if "UPDATE agent.device_consents SET granted=false" in q:
            tid, uid, dev_id = params
            for (t, u, d, _c), row in self._db.consents.items():
                if t == str(tid) and u == str(uid) and d == str(dev_id) and row["granted"]:
                    row["granted"] = False
                    row["revoked_at"] = now
                    row["updated_at"] = now
            return _FakeResult([])

        if "to_regclass('agent.device_task_handoffs')" in q:
            return _FakeResult([{"reg": None}])

        if "INSERT INTO agent.device_dispatches" in q:
            (
                tid,
                did,
                uid,
                wid,
                dev_id,
                intent_id,
                run_id,
                att_id,
                claim_ep,
                lease_ep,
                op,
                fp,
                asha,
                pnonce,
                win_id,
                win_gen,
                _handoff_rev,
                exp,
            ) = params
            self._db.dispatches.append(
                {
                    "tenant_id": str(tid),
                    "id": str(did),
                    "owner_user_id": str(uid),
                    "workspace_id": str(wid),
                    "device_id": str(dev_id),
                    "tool_intent_id": str(intent_id),
                    "run_id": str(run_id),
                    "attempt_id": str(att_id),
                    "device_claim_epoch": claim_ep,
                    "lease_epoch": lease_ep,
                    "operation": op,
                    "target_fingerprint": fp,
                    "args_sha256": asha,
                    "permit_nonce": pnonce,
                    "window_identity": win_id,
                    "window_generation": win_gen,
                    "status": "PERMITTED",
                    "receipt_ref": None,
                    "result_json": None,
                    "expires_at": exp,
                    "created_at": now,
                    "updated_at": now,
                }
            )
            return _FakeResult([])

        if "FROM agent.device_dispatches" in q and q.startswith("SELECT"):
            if "tool_intent_id=%s AND attempt_id=%s" in q:
                tid, iid, aid = params
                rows = [
                    dict(d)
                    for d in self._db.dispatches
                    if d["tenant_id"] == str(tid) and d["tool_intent_id"] == str(iid) and d["attempt_id"] == str(aid)
                ]
                return _FakeResult(rows)
            if "WHERE tenant_id=%s AND tool_intent_id=%s" in q:
                tid, iid = params
                rows = [
                    dict(d)
                    for d in self._db.dispatches
                    if d["tenant_id"] == str(tid) and d["tool_intent_id"] == str(iid)
                ]
                return _FakeResult(list(reversed(rows))[:1])
            tid, uid, dev_id = params
            rows = [
                dict(d)
                for d in self._db.dispatches
                if d["tenant_id"] == str(tid) and d["owner_user_id"] == str(uid) and d["device_id"] == str(dev_id)
            ]
            return _FakeResult(list(reversed(rows)))

        if "UPDATE agent.device_dispatches" in q:
            if "SET status=%s, receipt_ref=%s" in q:
                st, rref, rjson, tid, did = params
                for d in self._db.dispatches:
                    if d["tenant_id"] == str(tid) and d["id"] == str(did):
                        d["status"] = st
                        d["receipt_ref"] = rref
                        d["result_json"] = json.loads(rjson) if rjson else None
                        d["updated_at"] = now
            elif "status='PERMITTED'" in q:
                tid, uid, dev_id = params
                for d in self._db.dispatches:
                    if (
                        d["tenant_id"] == str(tid)
                        and d["owner_user_id"] == str(uid)
                        and d["device_id"] == str(dev_id)
                        and d["status"] == "PERMITTED"
                    ):
                        d["status"] = "REVOKED"
                        d["updated_at"] = now
            elif "status='DISPATCHED'" in q:
                tid, uid, dev_id = params
                for d in self._db.dispatches:
                    if (
                        d["tenant_id"] == str(tid)
                        and d["owner_user_id"] == str(uid)
                        and d["device_id"] == str(dev_id)
                        and d["status"] == "DISPATCHED"
                    ):
                        d["status"] = "UNKNOWN"
                        d["updated_at"] = now
            return _FakeResult([])

        raise AssertionError(f"unexpected SQL in fake DB: {q}")


def test_tool_registry_and_flags_default_off(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    for var in (
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
        "AIAGENT_DEVICE_GATEWAY_ATTESTED",
        "AIAGENT_PROFILE",
        "AIAGENT_ISOLATION_ATTESTATION_FILE",
    ):
        monkeypatch.delenv(var, raising=False)

    assert "device_inspect_readonly" in domain_tools.TOOLS
    assert "device_action" in domain_tools.TOOLS
    assert domain_tools.TOOLS["device_inspect_readonly"].risk_class == "read"
    assert domain_tools.TOOLS["device_inspect_readonly"].approval_required is False
    assert domain_tools.TOOLS["device_action"].risk_class == "external_irreversible"
    assert domain_tools.TOOLS["device_action"].approval_required is True
    assert "device_inspect_readonly" not in domain_tools.PROFILE_TOOLS["default"]
    assert "device_action" not in domain_tools.PROFILE_TOOLS["default"]
    assert "device_inspect_readonly" not in domain_tools.PROFILE_TOOLS["development"]
    assert "device_action" not in domain_tools.PROFILE_TOOLS["development"]
    snap = {str(item["component"]): item for item in capability_snapshot()}
    assert snap["device"]["integrationState"] == "INTEGRATION_PENDING"

    assert device_real_drivers_enabled() == (False, "DEVICE_REAL_DRIVERS_DISABLED")
    assert "device" not in executors_from_env(db=None, sentinel=None)

    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    assert device_real_drivers_enabled(profile="production") == (False, "DEVICE_PRODUCTION_DISABLED")

    att_file = tmp_path / "att.json"
    att_file.write_text(json.dumps({k: True for k in config.REQUIRED_ATTESTATION}), encoding="utf-8")
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(att_file))
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ATTESTED", "1")
    assert device_real_drivers_enabled(profile="production") == (False, "DEVICE_PRODUCTION_DISABLED")
    assert device_real_drivers_enabled(profile="development") == (True, "ok")
    assert "device" not in executors_from_env(db=object(), sentinel=None)  # type: ignore[arg-type]


def test_ed25519_grant_permit_signing_and_registry() -> None:
    signer = DeviceAuthoritySigner()
    dev_id = uuid7()
    intent_id = uuid7()
    grant_env, permit_env, nonce = build_signed_grant_and_permit(
        signer,
        device_id=dev_id,
        user_id=OWNER_A,
        tenant_id=TENANT_A,
        workspace_id=WORKSPACE_A,
        run_id=uuid7(),
        attempt_id=uuid7(),
        tool_intent_id=intent_id,
        operation="desktop_input",
        window_identity="notepad.exe",
        window_generation="42",
        args_digest="a" * 64,
        device_claim_epoch=1,
        lease_epoch=2,
        goal_revision=3,
        restore_incarnation=0,
        connection_generation=1,
        now_ms=1_700_000_000_000,
    )
    assert len(nonce) == 64
    grant_payload = json.loads(grant_env["payload"])
    permit_payload = json.loads(permit_env["payload"])
    assert grant_payload["kind"] == "CLOUD_GRANT"
    assert grant_payload["permitNonce"] is None
    assert permit_payload["kind"] == "START_PERMIT"
    assert permit_payload["permitNonce"] == nonce
    signer.public_key().verify(
        bytes.fromhex(permit_env["signatureHex"]),
        DRIVER_AUTHORITY_DOMAIN + permit_env["payload"].encode("utf-8"),
    )
    with pytest.raises(ValueError, match="TTL"):
        build_signed_grant_and_permit(
            signer,
            device_id=dev_id,
            user_id=OWNER_A,
            tenant_id=TENANT_A,
            workspace_id=WORKSPACE_A,
            run_id="r",
            attempt_id="a",
            tool_intent_id="i",
            operation="desktop_input",
            window_identity="w",
            window_generation="1",
            args_digest="a" * 64,
            device_claim_epoch=1,
            lease_epoch=1,
            goal_revision=1,
            restore_incarnation=0,
            connection_generation=1,
            grant_ttl_ms=5_000,
            permit_ttl_ms=10_000,
        )

    reg = ActiveDeviceRegistry()
    with pytest.raises(DeviceDispatchError, match="DEVICE_OFFLINE"):
        asyncio.run(reg.dispatch_to_device(tenant_id=TENANT_A, owner_user_id=OWNER_A, device_id=dev_id, envelope={}))

    class _TimeoutChan:
        async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
            del payload
            raise TimeoutError("timed out after send")

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            del tool_intent_id
            return None

    asyncio.run(reg.register(TENANT_A, OWNER_A, dev_id, _TimeoutChan()))
    with pytest.raises(DeviceOutcomeUnknown, match="DEVICE_DISPATCH_TIMEOUT"):
        asyncio.run(reg.dispatch_to_device(tenant_id=TENANT_A, owner_user_id=OWNER_A, device_id=dev_id, envelope={}))


def test_device_executor_fencing_replay_expiry_stop_and_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setattr("aiagent_gateways.device_executor.control.check_current", lambda _c, _cl: None)
    monkeypatch.setattr("aiagent_gateways.device_executor.control.scope_active", lambda *_a: True)

    db = _FakeDeviceDb()
    dev_id = uuid7()
    task_id = uuid7()
    run_id = uuid7()
    db.tasks[task_id] = {"tenant_id": TENANT_A, "owner_user_id": OWNER_A, "workspace_id": WORKSPACE_A}
    db.devices[f"{TENANT_A}:{OWNER_A}:{dev_id}"] = {
        "tenant_id": TENANT_A,
        "id": uuid7(),
        "owner_user_id": OWNER_A,
        "workspace_id": WORKSPACE_A,
        "device_id": dev_id,
        "display_name": "Desk",
        "origin": "https://localhost",
        "device_claim_epoch": 1,
        "connection_generation": 1,
        "revocation_generation": 0,
        "online": True,
        "paused": False,
        "emergency_stopped": False,
        "revoked": False,
        "last_seen_at": datetime.now(tz=UTC),
        "updated_at": datetime.now(tz=UTC),
        "created_at": datetime.now(tz=UTC),
    }
    db.consents[(TENANT_A, OWNER_A, dev_id, "desktop_input")] = {
        "tenant_id": TENANT_A,
        "owner_user_id": OWNER_A,
        "workspace_id": WORKSPACE_A,
        "device_id": dev_id,
        "capability_kind": "desktop_input",
        "target_scope_json": {"allowedWindowIdentities": ["notepad.exe"], "allowedWindowGenerations": ["7"]},
        "granted": True,
        "consent_version": 1,
        "expires_at": datetime.now(tz=UTC) + timedelta(minutes=10),
        "revoked_at": None,
        "updated_at": datetime.now(tz=UTC),
    }

    class _StubChan:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.sent_envelopes: list[dict[str, Any]] = []

        async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
            self.sent_envelopes.append(payload)
            if self.mode == "reject":
                return {"status": "REJECTED_PRE_SEND", "error": "WINDOW_GENERATION_STALE"}
            if self.mode == "drop":
                raise ConnectionResetError("socket vanished post-send")
            return {"status": "COMPLETED", "receipt": "devrec-001", "result": {"ok": True}}

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            return {"sent": True, "receipt": f"rec-{tool_intent_id[:8]}"} if self.mode == "reconcile" else None

    reg = ActiveDeviceRegistry()
    chan = _StubChan("ok")
    asyncio.run(reg.register(TENANT_A, OWNER_A, dev_id, chan))
    ex = DeviceExecutor(db, dispatcher=reg)  # type: ignore[arg-type]

    intent1 = uuid7()
    att1 = uuid7()
    base_ctx = {
        "tenant_id": TENANT_A,
        "owner_user_id": OWNER_A,
        "task_id": task_id,
        "run_id": run_id,
        "intent_id": intent1,
        "attempt_id": att1,
        "goal_revision": 1,
        "lease_epoch": 1,
        "worker_ref": "w1",
        "restore_incarnation": 0,
    }
    good_args = {
        "deviceId": dev_id,
        "operation": "desktop_input",
        "windowIdentity": "notepad.exe",
        "windowGeneration": "7",
        "text": "hello",
    }

    # 1. Missing window binding fails bind_request
    with pytest.raises(ExecutorFailed, match="WINDOW_BINDING_REQUIRED"):
        ex.bind_request(
            "device_action",
            {"deviceId": dev_id, "operation": "desktop_input"},
            claim=type("C", (), {"tenant_id": TENANT_A, "owner_user_id": OWNER_A})(),
        )  # type: ignore[arg-type]

    # 2. Window mismatch denied without dispatching
    ex.context[f"{TENANT_A}:{intent1}"] = base_ctx
    with pytest.raises(ExecutorFailed, match="WINDOW_IDENTITY_MISMATCH"):
        asyncio.run(ex.execute(f"{TENANT_A}:{intent1}", {**good_args, "windowGeneration": "999"}, None))
    assert len(chan.sent_envelopes) == 0

    # 3. Expired permit denied without dispatching
    with pytest.raises(ExecutorFailed, match="EXPIRED_PERMIT"):
        asyncio.run(ex.execute(f"{TENANT_A}:{intent1}", {**good_args, "expiresAtMs": 1000}, None))
    assert len(chan.sent_envelopes) == 0

    # 4. Valid dispatch succeeds and stores signed CLOUD_GRANT + START_PERMIT
    res = asyncio.run(ex.execute(f"{TENANT_A}:{intent1}", good_args, None))
    assert res["receipt"] == "devrec-001"
    assert len(chan.sent_envelopes) == 1

    # 5. Replay on same (intent_id, attempt_id) rejected pre-dispatch
    with pytest.raises(ExecutorFailed, match="DISPATCH_REPLAY_REJECTED"):
        asyncio.run(ex.execute(f"{TENANT_A}:{intent1}", good_args, None))
    assert len(chan.sent_envelopes) == 1

    # 6. Post-send disconnect raises ExecutorUnknown and preserves UNKNOWN (no retry!)
    intent2 = uuid7()
    chan_drop = _StubChan("drop")
    asyncio.run(reg.register(TENANT_A, OWNER_A, dev_id, chan_drop))
    ex.context[f"{TENANT_A}:{intent2}"] = {**base_ctx, "intent_id": intent2}
    with pytest.raises(ExecutorUnknown, match="DEVICE_DISPATCH_LOST"):
        asyncio.run(ex.execute(f"{TENANT_A}:{intent2}", good_args, None))
    assert asyncio.run(ex.query(f"{TENANT_A}:{intent2}")) is None

    # 7. Reconciliation succeeds only when positive receipt exists
    chan_rec = _StubChan("reconcile")
    asyncio.run(reg.register(TENANT_A, OWNER_A, dev_id, chan_rec))
    reconciled = asyncio.run(ex.query(f"{TENANT_A}:{intent2}"))
    assert reconciled is not None and reconciled["sent"] is True

    # 8. Emergency-stopped device rejects execution before dispatch
    db.devices[f"{TENANT_A}:{OWNER_A}:{dev_id}"]["emergency_stopped"] = True
    intent3 = uuid7()
    ex.context[f"{TENANT_A}:{intent3}"] = {**base_ctx, "intent_id": intent3}
    with pytest.raises(ExecutorFailed, match="DEVICE_EMERGENCY_STOPPED"):
        asyncio.run(ex.execute(f"{TENANT_A}:{intent3}", good_args, None))


def test_device_routes_lifecycle_and_cross_owner_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    db = _FakeDeviceDb()
    current_scope = {"s": Scope(TENANT_A, OWNER_A, WORKSPACE_A)}

    app = FastAPI()
    app.include_router(build_device_router(lambda: db, lambda: current_scope["s"]))
    client = TestClient(app)

    cap = client.get("/v1/devices/capabilities")
    assert cap.status_code == 200
    assert cap.json()["enabled"] is False
    assert cap.json()["realDriversWired"] is False
    assert cap.json()["mode"] == "foundation_disabled"
    assert cap.json()["productionReady"] is False

    # Pair start -> attach -> bad code rejection -> valid code approval
    r_start = client.post("/v1/devices/pair/start", json={"displayName": "WinLaptop", "origin": "https://localhost"})
    assert r_start.status_code == 200
    pair_data = r_start.json()
    pid = pair_data["pairingId"]
    dev_id = pair_data["deviceId"]

    r_attach = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": pid,
            "pairingTokenHex": pair_data["pairingTokenHex"],
            "publicKeyHex": Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "bindingDigestHex": secrets.token_hex(32),
        },
    )
    assert r_attach.status_code == 200
    code = r_attach.json()["verificationCode"]

    r_bad = client.post("/v1/devices/pair/approve", json={"pairingId": pid, "verificationCode": "000000"})
    assert r_bad.status_code == 403

    r_ok = client.post("/v1/devices/pair/approve", json={"pairingId": pid, "verificationCode": code})
    assert r_ok.status_code == 200
    assert r_ok.json()["state"] == "CONSUMED"

    # Reject unknown fields (extra="forbid")
    assert client.post("/v1/devices/pair/start", json={"displayName": "X", "extra": 1}).status_code == 422

    # Grant consent & check owner detail
    r_consent = client.post(
        f"/v1/devices/{dev_id}/consents",
        json={
            "capabilityKind": "desktop_capture_roi",
            "granted": True,
            "targetScope": {"allowedWindowIdentities": ["notepad.exe"]},
            "ttlSeconds": 600,
        },
    )
    assert r_consent.status_code == 200
    assert r_consent.json()["consent"]["granted"] is True

    # Add one DISPATCHED row to verify emergency-stop turns it to UNKNOWN
    db.dispatches.append(
        {
            "tenant_id": TENANT_A,
            "id": uuid7(),
            "owner_user_id": OWNER_A,
            "workspace_id": WORKSPACE_A,
            "device_id": dev_id,
            "tool_intent_id": uuid7(),
            "run_id": uuid7(),
            "attempt_id": uuid7(),
            "device_claim_epoch": 1,
            "lease_epoch": 1,
            "operation": "desktop_input",
            "target_fingerprint": "a" * 64,
            "args_sha256": "b" * 64,
            "permit_nonce": "c" * 64,
            "window_identity": "notepad.exe",
            "window_generation": "1",
            "status": "DISPATCHED",
            "receipt_ref": None,
            "result_json": None,
            "expires_at": datetime.now(tz=UTC) + timedelta(seconds=30),
            "created_at": datetime.now(tz=UTC),
            "updated_at": datetime.now(tz=UTC),
        }
    )

    # Cross-owner / cross-tenant access fails closed with 404
    current_scope["s"] = Scope(TENANT_A, OWNER_B, WORKSPACE_A)
    assert client.get(f"/v1/devices/{dev_id}").status_code == 404
    assert client.post(f"/v1/devices/{dev_id}/emergency-stop").status_code == 404
    current_scope["s"] = Scope(TENANT_B, OWNER_A, WORKSPACE_B)
    assert client.get(f"/v1/devices/{dev_id}").status_code == 404

    # Original owner executes emergency-stop -> revokes consent & marks DISPATCHED -> UNKNOWN
    current_scope["s"] = Scope(TENANT_A, OWNER_A, WORKSPACE_A)
    r_stop = client.post(f"/v1/devices/{dev_id}/emergency-stop")
    assert r_stop.status_code == 200
    assert r_stop.json()["device"]["emergencyStopped"] is True
    assert client.post(f"/v1/devices/{dev_id}/resume").status_code == 409

    detail = client.get(f"/v1/devices/{dev_id}").json()
    assert detail["unknownCount"] == 1
    assert detail["consents"][0]["granted"] is False


def test_ldc02_registry_binds_exact_dispatch_id_and_rejects_mismatched_receipt() -> None:
    reg = ActiveDeviceRegistry()
    dev_id = uuid7()
    intent_id = uuid7()
    dispatch_id = uuid7()

    class _StrictChan:
        def __init__(self, reply: dict[str, Any]) -> None:
            self.reply = reply

        async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
            del payload
            return dict(self.reply)

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            del tool_intent_id
            return None

    asyncio.run(
        reg.register(
            TENANT_A,
            OWNER_A,
            dev_id,
            _StrictChan({"status": "COMPLETED", "receipt": "rc-exact", "dispatchId": dispatch_id}),
        )
    )
    asyncio.run(
        reg.dispatch_to_device(
            tenant_id=TENANT_A,
            owner_user_id=OWNER_A,
            device_id=dev_id,
            envelope={"toolIntentId": intent_id, "dispatchId": dispatch_id},
        )
    )
    stored = asyncio.run(reg.lookup_receipt(TENANT_A, OWNER_A, dev_id, intent_id))
    assert stored is not None and stored["dispatchId"] == dispatch_id

    asyncio.run(
        reg.register(
            TENANT_A,
            OWNER_A,
            dev_id,
            _StrictChan({"status": "COMPLETED", "receipt": "rc-bad", "dispatchId": uuid7()}),
        )
    )
    with pytest.raises(DeviceOutcomeUnknown, match="DEVICE_RECEIPT_MISMATCH"):
        asyncio.run(
            reg.dispatch_to_device(
                tenant_id=TENANT_A,
                owner_user_id=OWNER_A,
                device_id=dev_id,
                envelope={"toolIntentId": uuid7(), "dispatchId": dispatch_id},
            )
        )


def test_r2_02_unwired_device_executor_and_factory_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_core.control import Claim

    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    db = _FakeDeviceDb()

    # Normal factory does not register device while real WSS drivers remain unwired.
    assert "device" not in executors_from_env(db=db, sentinel=None)  # type: ignore[arg-type]

    # Directly constructed DeviceExecutor without an injected dispatcher fails closed.
    unwired = DeviceExecutor(db)  # type: ignore[arg-type]
    assert unwired.dispatcher_wired is False
    claim = Claim(
        tenant_id=TENANT_A,
        owner_user_id=OWNER_A,
        task_id=uuid7(),
        run_id=uuid7(),
        lease_epoch=1,
        goal_revision=1,
        worker_ref="w-unwired",
        restore_incarnation=1,
    )
    args = {"deviceId": uuid7(), "operation": "desktop_enumerate_windows"}
    with pytest.raises(ExecutorFailed, match="DEVICE_REAL_DRIVERS_UNWIRED"):
        unwired.bind_request("device_inspect_readonly", args, claim=claim)
    with pytest.raises(ExecutorFailed, match="DEVICE_REAL_DRIVERS_UNWIRED"):
        asyncio.run(unwired.execute(f"{TENANT_A}:{uuid7()}", args, None))

    # Capabilities API exposes honest enabled=False with DEVICE_REAL_DRIVERS_UNWIRED while allowing management.
    app = FastAPI()
    app.include_router(build_device_router(lambda: db, lambda: Scope(TENANT_A, OWNER_A, WORKSPACE_A)))
    client = TestClient(app)
    cap = client.get("/v1/devices/capabilities")
    assert cap.status_code == 200
    body = cap.json()
    assert body["enabled"] is False
    assert body["reason"] == "DEVICE_REAL_DRIVERS_UNWIRED"
    assert body["realDriversFlagEnabled"] is True
    assert body["realDriversWired"] is False
    assert body["managementAvailable"] is True
    assert body["mode"] == "foundation_disabled"


def test_production_admin_gate_blocks_management_but_allows_emergency_stop_and_revoke(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _FakeDeviceDb()
    dev_id = uuid7()
    ident_id = uuid7()
    now = datetime.now(tz=UTC)
    db.devices[f"{TENANT_A}:{OWNER_A}:{dev_id}"] = {
        "tenant_id": TENANT_A,
        "id": ident_id,
        "owner_user_id": OWNER_A,
        "workspace_id": WORKSPACE_A,
        "device_id": dev_id,
        "display_name": "ProdLaptop",
        "origin": "https://localhost",
        "public_key": b"\x01" * 32,
        "binding_digest": b"\x02" * 32,
        "device_claim_epoch": 1,
        "connection_generation": 3,
        "revocation_generation": 0,
        "online": True,
        "paused": False,
        "emergency_stopped": False,
        "revoked": False,
        "last_seen_at": now,
        "updated_at": now,
        "created_at": now,
    }
    db.sessions.append({"tenant_id": TENANT_A, "identity_id": ident_id, "valid": True})
    db.challenges.append({"tenant_id": TENANT_A, "identity_id": ident_id, "used": False})
    db.dispatches.append(
        {
            "tenant_id": TENANT_A,
            "id": uuid7(),
            "owner_user_id": OWNER_A,
            "workspace_id": WORKSPACE_A,
            "device_id": dev_id,
            "tool_intent_id": uuid7(),
            "run_id": uuid7(),
            "attempt_id": uuid7(),
            "device_claim_epoch": 1,
            "lease_epoch": 1,
            "operation": "desktop_input",
            "target_fingerprint": "a" * 64,
            "args_sha256": "b" * 64,
            "permit_nonce": "c" * 64,
            "window_identity": "notepad.exe",
            "window_generation": "1",
            "status": "DISPATCHED",
            "receipt_ref": None,
            "result_json": None,
            "expires_at": now + timedelta(seconds=30),
            "created_at": now,
            "updated_at": now,
        }
    )

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    app = FastAPI()
    app.include_router(build_device_router(lambda: db, lambda: Scope(TENANT_A, OWNER_A, WORKSPACE_A)))
    client = TestClient(app)

    cap = client.get("/v1/devices/capabilities")
    assert cap.status_code == 200
    assert cap.json()["enabled"] is False
    assert cap.json()["managementAvailable"] is False
    assert cap.json()["realDriversWired"] is False

    # Pairing, consent, listing, pause/resume, and dispatches all fail closed with 503 in production.
    assert client.get("/v1/devices").status_code == 503
    assert client.get(f"/v1/devices/{dev_id}").status_code == 503
    assert client.get(f"/v1/devices/{dev_id}/dispatches").status_code == 503
    assert (
        client.post("/v1/devices/pair/start", json={"displayName": "X", "origin": "https://localhost"}).status_code
        == 503
    )
    assert (
        client.post(
            "/v1/devices/pair/attach",
            json={
                "pairingId": uuid7(),
                "pairingTokenHex": "a" * 64,
                "publicKeyHex": "b" * 64,
                "bindingDigestHex": "c" * 64,
            },
        ).status_code
        == 503
    )
    assert (
        client.post("/v1/devices/pair/approve", json={"pairingId": uuid7(), "verificationCode": "123456"}).status_code
        == 503
    )
    assert (
        client.post(
            f"/v1/devices/{dev_id}/consents",
            json={"capabilityKind": "desktop_enumerate", "granted": True, "targetScope": {}},
        ).status_code
        == 503
    )
    assert client.post(f"/v1/devices/{dev_id}/pause").status_code == 503
    assert client.post(f"/v1/devices/{dev_id}/resume").status_code == 503

    # Emergency stop and revoke remain available in production and write audit logs.
    r_stop = client.post(f"/v1/devices/{dev_id}/emergency-stop")
    assert r_stop.status_code == 200
    assert r_stop.json()["device"]["emergencyStopped"] is True
    assert r_stop.json()["device"]["online"] is False
    assert db.sessions[0]["valid"] is False
    assert db.challenges[0]["used"] is True
    assert db.dispatches[0]["status"] == "UNKNOWN"
    assert db.audit_records[-1]["action_code"] == "DEVICE_EMERGENCY_STOPPED"

    r_rev = client.post(f"/v1/devices/{dev_id}/revoke")
    assert r_rev.status_code == 200
    assert r_rev.json()["device"]["revoked"] is True
    assert db.audit_records[-1]["action_code"] == "DEVICE_REVOKED"


def test_cross_process_rpc_signed_dispatch_and_receipt_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from pathlib import Path

    from aiagent_gateways.device_dispatch import DEVICE_RECEIPT_DOMAIN, RpcDeviceDispatcher

    repo_root = str(Path(__file__).resolve().parents[2])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from backend.device_gateway.relay_rpc import build_device_relay_server
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setattr("aiagent_gateways.device_executor.control.check_current", lambda _c, _cl: None)
    monkeypatch.setattr("aiagent_gateways.device_executor.control.scope_active", lambda *_a: True)

    device_priv = Ed25519PrivateKey.generate()
    device_pub = device_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    wrong_priv = Ed25519PrivateKey.generate()

    db = _FakeDeviceDb()
    dev_id = uuid7()
    task_id = uuid7()
    run_id = uuid7()
    now = datetime.now(tz=UTC)
    db.tasks[task_id] = {"tenant_id": TENANT_A, "owner_user_id": OWNER_A, "workspace_id": WORKSPACE_A}
    db.devices[f"{TENANT_A}:{OWNER_A}:{dev_id}"] = {
        "tenant_id": TENANT_A,
        "id": uuid7(),
        "owner_user_id": OWNER_A,
        "workspace_id": WORKSPACE_A,
        "device_id": dev_id,
        "display_name": "Desk",
        "origin": "https://localhost",
        "public_key": device_pub,
        "binding_digest": b"\x04" * 32,
        "device_claim_epoch": 1,
        "connection_generation": 2,
        "revocation_generation": 0,
        "online": True,
        "paused": False,
        "emergency_stopped": False,
        "revoked": False,
        "last_seen_at": now,
        "updated_at": now,
        "created_at": now,
    }
    db.consents[(TENANT_A, OWNER_A, dev_id, "desktop_enumerate")] = {
        "tenant_id": TENANT_A,
        "owner_user_id": OWNER_A,
        "workspace_id": WORKSPACE_A,
        "device_id": dev_id,
        "capability_kind": "desktop_enumerate",
        "target_scope_json": {},
        "granted": True,
        "consent_version": 1,
        "expires_at": now + timedelta(minutes=10),
        "revoked_at": None,
        "updated_at": now,
    }

    rpc_key = secrets.token_bytes(32)
    registry = ActiveDeviceRegistry()

    def _make_signed_reply(
        payload_env: dict[str, Any],
        *,
        signer_key: Ed25519PrivateKey,
        override_dispatch_id: str | None = None,
        inject_self_pubkey: bool = False,
    ) -> dict[str, Any]:
        dispatch_id = override_dispatch_id or str(payload_env["dispatchId"])
        intent_id = str(payload_env["toolIntentId"])
        receipt_id = f"devrec-{dispatch_id[:12]}"
        rec_payload = json.dumps(
            {
                "version": "1.0",
                "dispatchId": dispatch_id,
                "toolIntentId": intent_id,
                "attemptId": str(payload_env["attemptId"]),
                "deviceId": dev_id,
                "tenantId": TENANT_A,
                "ownerUserId": OWNER_A,
                "operation": "desktop_enumerate_windows",
                "argsSha256": str(payload_env["argsSha256"]),
                "deviceClaimEpoch": "1",
                "connectionGeneration": "2",
                "status": "COMPLETED",
                "receipt": receipt_id,
                "resultSha256": "a" * 64,
            },
            separators=(",", ":"),
        )
        sig = signer_key.sign(DEVICE_RECEIPT_DOMAIN + rec_payload.encode("utf-8"))
        out: dict[str, Any] = {
            "status": "COMPLETED",
            "dispatchId": str(payload_env["dispatchId"]),
            "toolIntentId": intent_id,
            "receipt": receipt_id,
            "receiptPayload": rec_payload,
            "receiptSignatureHex": sig.hex(),
            "result": {"windows": [{"title": "Notes", "windowGeneration": "win32:1:2:3"}]},
        }
        if inject_self_pubkey:
            out["publicKeyHex"] = wrong_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        return out

    class _SignedWssChan:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
            if self.mode == "wrong_key":
                return _make_signed_reply(payload, signer_key=wrong_priv)
            if self.mode == "mismatch_dispatch":
                return _make_signed_reply(payload, signer_key=device_priv, override_dispatch_id=uuid7())
            if self.mode == "self_asserted_key":
                return _make_signed_reply(payload, signer_key=device_priv, inject_self_pubkey=True)
            return _make_signed_reply(payload, signer_key=device_priv)

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            return {"sent": True, "receipt": f"devrec-{tool_intent_id[:8]}"}

    async def _run() -> None:
        srv = build_device_relay_server({"tool_gateway": rpc_key}, "tcp:127.0.0.1:0", registry)
        await srv.start()
        try:
            endpoint = f"tcp:127.0.0.1:{srv.port}"
            monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", endpoint)
            monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY", rpc_key.hex())

            execs = executors_from_env(db=db, sentinel=None)  # type: ignore[arg-type]
            assert "device" in execs
            ex = execs["device"]
            assert isinstance(ex, DeviceExecutor)
            assert ex.dispatcher_wired is True
            assert isinstance(ex.dispatcher, RpcDeviceDispatcher)

            # Production profile refuses wiring even when env vars are set.
            monkeypatch.setenv("AIAGENT_PROFILE", "production")
            assert "device" not in executors_from_env(db=db, sentinel=None)  # type: ignore[arg-type]
            monkeypatch.setenv("AIAGENT_PROFILE", "development")

            await registry.register(TENANT_A, OWNER_A, dev_id, _SignedWssChan("ok"))
            intent1 = uuid7()
            ex.context[f"{TENANT_A}:{intent1}"] = {
                "tenant_id": TENANT_A,
                "owner_user_id": OWNER_A,
                "task_id": task_id,
                "run_id": run_id,
                "intent_id": intent1,
                "attempt_id": uuid7(),
                "goal_revision": 1,
                "lease_epoch": 1,
                "worker_ref": "w1",
                "restore_incarnation": 0,
            }
            res = await ex.execute(
                f"{TENANT_A}:{intent1}", {"deviceId": dev_id, "operation": "desktop_enumerate_windows"}, None
            )
            assert res["operation"] == "desktop_enumerate_windows"
            assert res["untrustedDeviceData"] is True

            # Stale deviceClaimEpoch rejected pre-dispatch.
            intent_stale = uuid7()
            ex.context[f"{TENANT_A}:{intent_stale}"] = {
                **ex.context[f"{TENANT_A}:{intent1}"],
                "intent_id": intent_stale,
                "bound_form": {"deviceClaimEpoch": 999},
            }
            with pytest.raises(ExecutorFailed, match="DEVICE_CLAIM_EPOCH_STALE"):
                await ex.execute(
                    f"{TENANT_A}:{intent_stale}", {"deviceId": dev_id, "operation": "desktop_enumerate_windows"}, None
                )

            # Cross-owner rejected pre-dispatch.
            intent_other = uuid7()
            db.tasks[task_id] = {"tenant_id": TENANT_A, "owner_user_id": OWNER_B, "workspace_id": WORKSPACE_A}
            ex.context[f"{TENANT_A}:{intent_other}"] = {
                **ex.context[f"{TENANT_A}:{intent1}"],
                "owner_user_id": OWNER_B,
                "intent_id": intent_other,
            }
            with pytest.raises(ExecutorFailed, match="DEVICE_NOT_FOUND"):
                await ex.execute(
                    f"{TENANT_A}:{intent_other}", {"deviceId": dev_id, "operation": "desktop_enumerate_windows"}, None
                )
            db.tasks[task_id] = {"tenant_id": TENANT_A, "owner_user_id": OWNER_A, "workspace_id": WORKSPACE_A}

            # Wrong-key signed receipt, mismatched dispatchId receipt, and self-asserted publicKey all fail as UNKNOWN.
            for idx, mode in enumerate(("wrong_key", "mismatch_dispatch", "self_asserted_key")):
                await registry.register(TENANT_A, OWNER_A, dev_id, _SignedWssChan(mode))
                bad_intent = uuid7()
                ex.context[f"{TENANT_A}:{bad_intent}"] = {
                    **ex.context[f"{TENANT_A}:{intent1}"],
                    "intent_id": bad_intent,
                    "attempt_id": uuid7(),
                }
                with pytest.raises(ExecutorUnknown):
                    await ex.execute(
                        f"{TENANT_A}:{bad_intent}",
                        {"deviceId": dev_id, "operation": "desktop_enumerate_windows"},
                        None,
                    )
                assert db.dispatches[-1]["status"] == "UNKNOWN", f"mode={mode} idx={idx}"
        finally:
            await srv.close()

    asyncio.run(_run())


def test_dynamic_device_capability_exposure_requires_flag_and_wired_executor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aiagent_core.control import Claim
    from aiagent_gateways.tool_gateway import ToolGateway
    from aiagent_runtime import adapter as runtime_adapter

    db = _FakeDeviceDb()
    task_id = uuid7()
    db.tasks[task_id] = {"tenant_id": TENANT_A, "owner_user_id": OWNER_A, "workspace_id": WORKSPACE_A}
    claim = Claim(
        tenant_id=TENANT_A,
        owner_user_id=OWNER_A,
        task_id=task_id,
        run_id=uuid7(),
        lease_epoch=1,
        goal_revision=1,
        worker_ref="w-cap",
        restore_incarnation=1,
    )

    monkeypatch.setattr("aiagent_gateways.tool_gateway.control.check_current", lambda _c, _cl: None)
    monkeypatch.setattr("aiagent_gateways.tool_gateway.control.scope_active", lambda *_a: True)

    # 1. Flag off -> never exposed even if executor injected.
    monkeypatch.delenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    wired_exec = DeviceExecutor(db, dispatcher=ActiveDeviceRegistry())  # type: ignore[arg-type]
    gw_wired = ToolGateway(db, {"device": wired_exec})  # type: ignore[arg-type]
    assert gw_wired.list_run_capabilities(claim) == []

    # 2. Flag on, unwired executor -> not exposed.
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    unwired_exec = DeviceExecutor(db)  # type: ignore[arg-type]
    gw_unwired = ToolGateway(db, {"device": unwired_exec})  # type: ignore[arg-type]
    assert gw_unwired.list_run_capabilities(claim) == []

    # 3. Flag on + wired executor in development -> exposed.
    assert sorted(gw_wired.list_run_capabilities(claim)) == ["device_action", "device_inspect_readonly"]

    # 4. Production -> never exposed even with flag on + wired executor.
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    assert gw_wired.list_run_capabilities(claim) == []

    # 5. Runtime run_segment only exposes device_* when list_run_capabilities returns them.
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    captured: dict[str, Any] = {}

    def _fake_build_graph(
        profile: str,
        saver: Any,
        *,
        max_input_tokens: int = 0,
        extra_tools: list[Any] | None = None,
        extra_system_prompt: str = "",
    ) -> str:
        del profile, saver, max_input_tokens, extra_system_prompt
        captured["extra_tools"] = sorted(t.name for t in (extra_tools or []))
        return "graph"

    monkeypatch.setattr(runtime_adapter, "build_graph", _fake_build_graph)
    monkeypatch.setattr(runtime_adapter.control, "framework_ref", lambda *_a: None)
    monkeypatch.setattr(runtime_adapter, "context_eligible", lambda _rc: asyncio.sleep(0, result=None))
    monkeypatch.setattr(runtime_adapter, "maybe_compact_context", lambda _rc, **_kw: asyncio.sleep(0, result=None))
    monkeypatch.setattr(runtime_adapter, "list_run_skills", lambda _rc: asyncio.sleep(0, result=[]))
    monkeypatch.setattr(runtime_adapter, "list_run_multimodal_artifacts", lambda _rc: asyncio.sleep(0, result=[]))

    class _FakeRtDb:
        def one(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"status_code": "RUNNING"}

        @contextmanager
        def conn(self) -> Any:
            yield None

    class _FakeToolRpc:
        def __init__(self, caps: list[str]) -> None:
            self._caps = caps

        async def call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
            del payload
            if method == "tool.list_mcp_tools":
                return {"tools": []}
            if method == "tool.list_run_capabilities":
                return {"tools": list(self._caps)}
            raise AssertionError(f"unexpected method {method}")

    class _FakeGw:
        def __init__(self, caps: list[str]) -> None:
            self.tool = _FakeToolRpc(caps)

    monkeypatch.setattr(
        runtime_adapter.DeepAgentsRuntime, "_head", lambda _self, _cl: [{"kind": "user", "content": "hi"}]
    )
    monkeypatch.setattr(runtime_adapter.DeepAgentsRuntime, "_settle_pending", lambda _self, _rc: asyncio.sleep(0))

    rt = runtime_adapter.DeepAgentsRuntime(
        _FakeRtDb(), "postgresql://unused", _FakeGw(gw_wired.list_run_capabilities(claim))
    )  # type: ignore[arg-type]
    # Simulate non-resumable segment exiting cleanly via REBUILD or STOP
    monkeypatch.setattr(runtime_adapter, "final_in_head", lambda _h: True)
    res_seg = asyncio.run(rt.run_segment(claim, "default"))
    assert res_seg.status == "FINAL"
    assert captured["extra_tools"] == ["device_action", "device_inspect_readonly"]
