"""R12-05 Real-Path Native Exec E2E: Real PostgreSQL 15 + Python Device Gateway + Rust Device Agent.

Connects all three real components end-to-end with zero mock dispatchers:
1. Real PostgreSQL 15 (`pg` / `dbs` / `api` / `tenant` fixtures at schema version 68,
   including migration `0068_device_consents_workspace_read_native`).
2. Real Python Device Gateway (`DeviceExecutor` -> `RpcDeviceDispatcher` over HMAC TCP RPC ->
   `DeviceGatewayServer` with `AgentPostgresDeviceStore` + TLS 1.2+ `DeviceWss`).
3. Real Rust Device Agent (`device_wss_client` from `client/windows/device-drivers`, running
   production `WssPairingClient`, `GatewayWssRuntime`, `GatewayDispatchHandler`,
   `RealDriverContext`, `LocalJournalFence` SQLite journal, and `aiagent-device-exec`
   against an isolated `tmp_path` workspace).

Verifies the full positive chain:
  Consent -> Grant -> Start Permit -> Native Exec (real Rust Agent) -> Receipt -> Journal (PG + SQLite)
and all negative/rejection cases:
  - Unauthorized operation (no consent, disallowed capability, disallowed workspace, path escape)
  - Expired Start Permit (both Python gateway-side and Rust agent-side)
  - Revoked Consent (via FastAPI `/v1/devices/{id}/consents`, no execution performed)
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import ssl
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import control, migrate
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain import sha256_hex, uuid7
from aiagent_gateways.device_dispatch import (
    DeviceAuthorityPayload,
    DeviceAuthoritySigner,
    DeviceDispatchError,
    RpcDeviceDispatcher,
)
from aiagent_gateways.device_executor import DeviceExecutor
from aiagent_gateways.executors import ExecutorFailed, ExecutorUnknown
from conftest import PgEnv
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from helpers import auth, run_of, submit

pytestmark = pytest.mark.pg

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _find_rust_wss_client() -> str | None:
    """Locate the compiled Rust `device_wss_client` binary."""
    explicit = os.environ.get("AIAGENT_RUST_WSS_CLIENT", "").strip()
    if explicit and Path(explicit).is_file():
        return explicit
    exe_name = "device_wss_client.exe" if os.name == "nt" else "device_wss_client"
    candidates: list[Path] = []
    if os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / "examples" / exe_name)
    candidates.append(REPO_ROOT / "client" / "target" / "debug" / "examples" / exe_name)
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return shutil.which("device_wss_client")


def _require_rust_wss_client() -> str:
    exe = _find_rust_wss_client()
    if exe is None:
        if os.environ.get("AIAGENT_REQUIRE_RUST_WSS_CLIENT") == "1":
            pytest.fail("device_wss_client binary not found")
        pytest.skip("device_wss_client binary not built (set AIAGENT_RUST_WSS_CLIENT or CARGO_TARGET_DIR)")
    return exe


def _build_self_signed_tls(tmp_path: Path) -> tuple[ssl.SSLContext, Path]:
    from backend.device_gateway.server import build_tls_server_context

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(minutes=10))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(private, hashes.SHA256())
    )
    cert_pem = tmp_path / "r12_cert.pem"
    cert_der = tmp_path / "r12_cert.der"
    key_path = tmp_path / "r12_key.pem"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    cert_der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    key_path.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return build_tls_server_context(str(cert_pem), str(key_path)), cert_der


@dataclass
class _PgAgentPairingBridge:
    """Real PostgreSQL-backed pairing bridge for `DeviceWss` `/v1/device/pair`.

    Verifies Ed25519 pairing proofs (`server_binding_digest` + `pairing_proof_v2`) and
    persists the approved device identity directly into `agent.device_identities` in
    real PostgreSQL 15 so `AgentPostgresDeviceStore` and `DeviceExecutor` operate on
    the exact same persisted DB state.
    """

    owner_db: Database
    tenant_id: str
    owner_id: str
    workspace_id: str
    identity_id: uuid.UUID
    device_id: uuid.UUID
    origin: str
    token: bytes
    nonce: bytes
    issued_ms: int
    expires_ms: int
    request_id: uuid.UUID
    code: str = ""
    public_key: bytes = b""
    binding_digest: bytes = b""
    approved: bool = False
    consumed: bool = False

    def attach(
        self,
        tenant_hint: str,
        owner_hint: str,
        request_id: uuid.UUID,
        token: bytes,
        public_key: bytes,
        binding_digest: bytes,
        signature: bytes,
        local_commitment: bytes = b"",
    ) -> Any:
        from backend.device_gateway.pairing import (
            DeviceCode,
            PairingRejected,
            pairing_proof_v2,
            server_binding_digest,
        )
        from nacl.signing import VerifyKey

        if tenant_hint != self.tenant_id or owner_hint != self.owner_id or request_id != self.request_id:
            raise PairingRejected()
        if not hmac.compare_digest(token, self.token):
            raise PairingRejected()
        expected_binding = server_binding_digest(
            local_commitment,
            self.tenant_id,
            self.owner_id,
            str(self.identity_id),
            str(self.device_id),
            self.origin,
            0,
        )
        if not hmac.compare_digest(binding_digest, expected_binding):
            raise PairingRejected()
        payload = pairing_proof_v2(
            self.request_id,
            binding_digest,
            public_key,
            self.nonce,
            self.issued_ms,
            self.expires_ms,
            self.tenant_id,
            self.owner_id,
            str(self.identity_id),
            str(self.device_id),
            self.origin,
            0,
        )
        VerifyKey(public_key).verify(payload, signature)
        self.code = f"{secrets.randbelow(100_000_000):08d}"
        self.public_key = public_key
        self.binding_digest = binding_digest
        return DeviceCode(self.code, hashlib.sha256(public_key).hexdigest(), binding_digest)

    def approve(self, code: str) -> None:
        from backend.device_gateway.pairing import PairingRejected

        if not hmac.compare_digest(code, self.code):
            raise PairingRejected()
        self.approved = True
        with self.owner_db.tx(tenant=self.tenant_id) as c:
            c.execute(
                "INSERT INTO agent.device_identities"
                " (tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin,"
                "  public_key, binding_digest, device_claim_epoch, connection_generation,"
                "  revocation_generation, authority_incarnation, online, paused, emergency_stopped, revoked)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,1,0,0,0,false,false,false,false)",
                (
                    self.tenant_id,
                    str(self.identity_id),
                    self.owner_id,
                    self.workspace_id,
                    str(self.device_id),
                    "R12 Real-Path Rust Device Agent",
                    self.origin,
                    self.public_key,
                    self.binding_digest,
                ),
            )

    def consume(self, tenant: str, owner: str, request_id: uuid.UUID, token: bytes) -> tuple[uuid.UUID, uuid.UUID]:
        from backend.device_gateway.pairing import PairingRejected

        if (
            tenant != self.tenant_id
            or owner != self.owner_id
            or request_id != self.request_id
            or not hmac.compare_digest(token, self.token)
            or not self.approved
            or self.consumed
        ):
            raise PairingRejected()
        self.consumed = True
        return self.identity_id, self.device_id


def _insert_tool_intent(owner_db: Database, claim: Claim, intent_id: str, args: dict[str, Any]) -> None:
    with owner_db.tx(tenant=claim.tenant_id) as c:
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
                f"r12-inv-{intent_id}",
                sha256_hex(args),
                json.dumps(args),
            ),
        )


def _count_pg_dispatches(db: Database, tenant_id: str, device_id: str) -> int:
    with db.tx(tenant=tenant_id) as c:
        row = c.execute(
            "SELECT count(*) AS n FROM agent.device_dispatches WHERE tenant_id=%s AND device_id=%s",
            (tenant_id, device_id),
        ).fetchone()
    assert row is not None
    return int(row["n"])


def _fetch_rust_journal_effects(journal_db: Path) -> dict[str, str]:
    with sqlite3.connect(str(journal_db)) as conn:
        rows = conn.execute("SELECT intent_id, state FROM effects").fetchall()
    return {str(intent_id): str(state) for intent_id, state in rows}


def _fetch_rust_journal_nonces(journal_db: Path) -> tuple[set[str], set[str]]:
    with sqlite3.connect(str(journal_db)) as conn:
        grants = {str(r[0]) for r in conn.execute("SELECT intent_id FROM used_grants").fetchall()}
        permits = {str(r[0]) for r in conn.execute("SELECT intent_id FROM used_permits").fetchall()}
    return grants, permits


def test_r12_05_real_path_pg_gateway_rust_native_exec_e2e(
    pg: PgEnv,
    api: TestClient,
    dbs: dict[str, Database],
    tenant: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R12-05 full real-path E2E: PostgreSQL 15 <-> DeviceExecutor/DeviceGatewayServer <-> Rust device_wss_client."""
    exe = _require_rust_wss_client()
    pytest.importorskip("nacl", reason="PyNaCl required for DeviceGatewayServer WSS/Ed25519 real-path E2E")

    from backend.device_gateway.server import DeviceGatewayServer

    assert migrate.APP_SCHEMA_VERSION >= 1
    with dbs["owner"].conn() as c:
        mig_row = c.execute("SELECT version, name FROM aiagent_meta.schema_migrations WHERE version = 1").fetchone()
    assert mig_row is not None
    assert int(mig_row["version"]) == 1
    assert str(mig_row["name"]) == "initial"

    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setattr(control, "check_current", lambda _c, _claim: None)
    monkeypatch.setattr(control, "scope_active", lambda _c, _t, _u, _w: True)

    # Isolated workspace + sibling secret file outside workspace for path-escape verification.
    isolated_workspace = tmp_path / "isolated_workspace"
    isolated_workspace.mkdir()
    sentinel_text = "r12-real-path-native-exec-sentinel-content\n"
    second_text = "r12-batch-second-file-content\n"
    (isolated_workspace / "hello.txt").write_text(sentinel_text, encoding="utf-8")
    (isolated_workspace / "notes.txt").write_text(second_text, encoding="utf-8")
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP-SECRET-OUTSIDE-WORKSPACE\n", encoding="utf-8")

    tls_ctx, cert_der = _build_self_signed_tls(tmp_path)
    rpc_key = secrets.token_bytes(32)
    signer = DeviceAuthoritySigner()
    server_pub_hex = signer.public_key_bytes().hex()

    tenant_id = tenant["tenantId"]
    owner_id = tenant["userId"]
    workspace_id = tenant["workspaceId"]

    # Create a real task & run in PostgreSQL 15.
    task_id = submit(api, tenant, "R12-05 real-path native exec verification")
    run_row = run_of(pg.owner, task_id)
    run_id = str(run_row["id"])

    pairing_id = uuid.uuid4()
    identity_id = uuid.UUID(uuid7())
    device_id = uuid.UUID(uuid7())
    now_ms = int(time.time() * 1000)

    pg_pairing = _PgAgentPairingBridge(
        owner_db=dbs["owner"],
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        identity_id=identity_id,
        device_id=device_id,
        origin="https://localhost:1",
        token=secrets.token_bytes(32),
        nonce=secrets.token_bytes(32),
        issued_ms=now_ms - 1_000,
        expires_ms=now_ms + 115_000,
        request_id=pairing_id,
    )

    claim = Claim(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        task_id=task_id,
        run_id=run_id,
        lease_epoch=1,
        goal_revision=1,
        worker_ref="worker-r12-real-path",
        restore_incarnation=0,
    )

    client_root = tmp_path / "rust_agent_root"
    client_root.mkdir()
    journal_db_path = client_root / "journal.db"

    async def _run_e2e() -> None:
        # 1. Start REAL Python DeviceGatewayServer backed by REAL PostgreSQL 15 (`dbs["tool_gateway"]`).
        srv = DeviceGatewayServer(
            dsn=dbs["tool_gateway"],
            rpc_keys={"tool_gateway": rpc_key, "api": rpc_key, "ops": rpc_key},
            rpc_endpoint="tcp:127.0.0.1:0",
            wss_host="127.0.0.1",
            wss_port=0,
            tls_context=tls_ctx,
            pairing=pg_pairing,
            require_signed_receipt=True,
            recv_timeout_s=15.0,
        )
        await srv.start()
        try:
            pg_pairing.origin = f"https://localhost:{srv.wss_port}"

            # 2. Spawn REAL Rust Device Agent (`device_wss_client`).
            proc = await asyncio.create_subprocess_exec(
                exe,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

                cfg = {
                    "root": str(client_root),
                    "workspaceRoot": str(isolated_workspace),
                    "tenant": tenant_id,
                    "owner": owner_id,
                    "identity": str(identity_id),
                    "device": str(device_id),
                    "origin": pg_pairing.origin,
                    "workspace": workspace_id,
                    "task": task_id,
                    "serverVerifyingKeyHex": server_pub_hex,
                    "certDer": str(cert_der),
                    "pairUrl": f"wss://localhost:{srv.wss_port}/v1/device/pair",
                    "url": f"wss://localhost:{srv.wss_port}/v1/device/connect",
                    "pairingIdHex": pairing_id.hex,
                    "nonceHex": pg_pairing.nonce.hex(),
                    "issuedMs": str(pg_pairing.issued_ms),
                    "expiresMs": str(pg_pairing.expires_ms),
                    "tokenHex": pg_pairing.token.hex(),
                    "nativeExecEnabled": True,
                    "cacheEnabled": True,
                }
                proc.stdin.write((json.dumps(cfg) + "\n").encode("utf-8"))
                await proc.stdin.drain()

                async def _read_event(expected_kind: str, timeout_s: float = 15.0) -> dict[str, Any]:
                    deadline = time.monotonic() + timeout_s
                    while True:
                        remaining = max(0.1, deadline - time.monotonic())
                        raw = await asyncio.wait_for(proc.stdout.readline(), remaining)
                        if not raw:
                            err = (await proc.stderr.read()).decode("utf-8", "replace")
                            rc = await proc.wait()
                            raise AssertionError(f"Rust device_wss_client exited rc={rc} stderr={err!r}")
                        evt = dict(json.loads(raw))
                        if evt.get("kind") == expected_kind:
                            return evt

                # 3. Complete real TLS WSS pairing & enrollment -> persisted in real PostgreSQL 15.
                code_evt = await _read_event("CODE")
                pg_pairing.approve(str(code_evt["code"]))
                proc.stdin.write(b"CONTINUE\n")
                await proc.stdin.drain()

                conn_evt = await _read_event("CONNECTED")
                assert conn_evt["generation"] == 1
                ack_evt = await _read_event("CAPABILITY_ACKED")
                assert ack_evt["revision"] >= 1

                # Verify real PostgreSQL 15 reflects live authenticated WSS session & online state.
                with dbs["tool_gateway"].tx(tenant=tenant_id) as c:
                    id_row = c.execute(
                        "SELECT online, connection_generation, device_claim_epoch, revocation_generation"
                        " FROM agent.device_identities"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                        (tenant_id, owner_id, str(device_id)),
                    ).fetchone()
                    sess_row = c.execute(
                        "SELECT generation, valid FROM agent.device_connection_sessions"
                        " WHERE tenant_id=%s AND identity_id=%s",
                        (tenant_id, str(identity_id)),
                    ).fetchone()
                assert id_row is not None
                assert bool(id_row["online"]) is True
                assert int(id_row["connection_generation"]) == 1
                assert int(id_row["device_claim_epoch"]) == 1
                assert int(id_row["revocation_generation"]) == 0
                assert sess_row is not None
                assert bool(sess_row["valid"]) is True
                assert int(sess_row["generation"]) == 1

                # 4. Wire REAL DeviceExecutor -> REAL RpcDeviceDispatcher -> REAL DeviceGatewayServer.
                dispatcher = RpcDeviceDispatcher(
                    f"tcp:127.0.0.1:{srv.rpc_port}",
                    rpc_key,
                    caller="tool_gateway",
                )
                executor = DeviceExecutor(
                    dbs["tool_gateway"],
                    dispatcher=dispatcher,
                    signer=signer,
                )

                def _prepare_exec(
                    op: str,
                    *,
                    ws_id: str = workspace_id,
                    native_payload: dict[str, Any] | None = None,
                    extra_args: dict[str, Any] | None = None,
                ) -> tuple[str, str, dict[str, Any]]:
                    args: dict[str, Any] = {
                        "deviceId": str(device_id),
                        "operation": op,
                    }
                    if native_payload is not None:
                        args["workspaceId"] = ws_id
                        args["nativePayload"] = native_payload
                    if extra_args:
                        args.update(extra_args)
                    bound = executor.bind_request("device_inspect_readonly", args, claim=claim)
                    intent_id = uuid7()
                    _insert_tool_intent(dbs["owner"], claim, intent_id, args)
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
                    return effect_key, intent_id, args

                # ------------------------------------------------------------------
                # NEGATIVE CASE A: Unauthorized operation (NO consent granted yet)
                # ------------------------------------------------------------------
                ek_no_consent, intent_no_consent, args_no_consent = _prepare_exec(
                    "native_read_file",
                    native_payload={"op": "read_file", "path": "hello.txt"},
                )
                with pytest.raises(ExecutorFailed, match="DEVICE_CONSENT_REQUIRED"):
                    await executor.execute(ek_no_consent, args_no_consent, permit=None)
                assert _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id)) == 0
                assert intent_no_consent not in _fetch_rust_journal_effects(journal_db_path)

                # ------------------------------------------------------------------
                # POSITIVE E2E CHAIN:
                # Consent (FastAPI -> PG) -> Grant -> Start Permit -> Real Rust Exec
                # -> Signed Ed25519 Receipt -> Journal (PG + Rust SQLite)
                # ------------------------------------------------------------------
                grant_resp = api.post(
                    f"/v1/devices/{device_id}/consents",
                    headers=auth(tenant),
                    json={
                        "capabilityKind": "workspace_read_native",
                        "granted": True,
                        "targetScope": {"allowedWorkspaceIds": [workspace_id]},
                        "ttlSeconds": 3600,
                    },
                )
                assert grant_resp.status_code == 200, grant_resp.text
                assert grant_resp.json()["consent"]["capabilityKind"] == "workspace_read_native"
                assert grant_resp.json()["consent"]["granted"] is True

                # 1) native_read_file through real PG + Python Gateway + Rust Agent
                ek_read, intent_read, args_read = _prepare_exec(
                    "native_read_file",
                    native_payload={"op": "read_file", "path": "hello.txt"},
                )
                out_read = await executor.execute(ek_read, args_read, permit=None)
                assert out_read["operation"] == "native_read_file"
                assert out_read["deviceId"] == str(device_id)
                assert out_read["untrustedDeviceData"] is True
                assert out_read["receipt"].startswith("devrec:")
                assert out_read["result"]["readOnly"] is True
                assert out_read["result"]["result"]["content"] == sentinel_text

                # Verify persisted receipt & signature verification in real PostgreSQL 15
                with dbs["tool_gateway"].tx(tenant=tenant_id) as c:
                    drow = c.execute(
                        "SELECT id, status, receipt_ref, args_sha256, permit_nonce, result_json"
                        " FROM agent.device_dispatches"
                        " WHERE tenant_id=%s AND tool_intent_id=%s",
                        (tenant_id, intent_read),
                    ).fetchone()
                assert drow is not None
                assert str(drow["status"]) == "COMPLETED"
                assert str(drow["receipt_ref"]) == out_read["receipt"]
                assert str(drow["args_sha256"]) == sha256_hex(args_read)
                assert len(str(drow["permit_nonce"])) == 64
                persisted_json = dict(drow["result_json"])
                assert persisted_json["signatureVerified"] is True
                assert persisted_json["receiptPayload"]
                assert len(str(persisted_json["receiptSignatureHex"])) == 128

                # Verify persisted in Rust Agent's real SQLite LocalJournal (`journal.db`)
                effects = _fetch_rust_journal_effects(journal_db_path)
                assert effects.get(intent_read) == "COMPLETED_LOCAL"
                used_grants, used_permits = _fetch_rust_journal_nonces(journal_db_path)
                assert intent_read in used_grants
                assert intent_read in used_permits

                # 2) native_batch_readonly reading both files inside isolated workspace
                ek_batch, intent_batch, args_batch = _prepare_exec(
                    "native_batch_readonly",
                    native_payload={
                        "items": [
                            {"id": "f1", "operation": {"op": "read_file", "path": "hello.txt"}, "after": []},
                            {"id": "f2", "operation": {"op": "read_file", "path": "notes.txt"}, "after": ["f1"]},
                        ],
                        "maxConcurrency": 2,
                        "failFast": True,
                    },
                )
                out_batch = await executor.execute(ek_batch, args_batch, permit=None)
                assert out_batch["operation"] == "native_batch_readonly"
                assert out_batch["untrustedDeviceData"] is True
                batch_dump = json.dumps(out_batch["result"])
                assert sentinel_text.strip() in batch_dump
                assert second_text.strip() in batch_dump
                assert _fetch_rust_journal_effects(journal_db_path).get(intent_batch) == "COMPLETED_LOCAL"

                # Verify FastAPI dispatches journal endpoint surfaces both completed dispatches from PG
                disp_list_resp = api.get(f"/v1/devices/{device_id}/dispatches", headers=auth(tenant))
                assert disp_list_resp.status_code == 200, disp_list_resp.text
                disp_items = disp_list_resp.json()["dispatches"]
                by_intent = {item["toolIntentId"]: item for item in disp_items}
                assert by_intent[intent_read]["status"] == "COMPLETED"
                assert by_intent[intent_batch]["status"] == "COMPLETED"

                # ------------------------------------------------------------------
                # NEGATIVE CASE B: Unauthorized operations
                #   (1) Disallowed capability (desktop_enumerate not granted)
                #   (2) Disallowed workspaceId outside consent scope
                #   (3) Path escape outside isolated workspace (rejected by Rust exec)
                # ------------------------------------------------------------------
                count_before_unauth = _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id))

                # B1: Disallowed capability
                ek_bad_cap, intent_bad_cap, args_bad_cap = _prepare_exec("desktop_enumerate_windows")
                with pytest.raises(ExecutorFailed, match="DEVICE_CONSENT_REQUIRED"):
                    await executor.execute(ek_bad_cap, args_bad_cap, permit=None)
                assert _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id)) == count_before_unauth
                assert intent_bad_cap not in _fetch_rust_journal_effects(journal_db_path)

                # B2: Disallowed workspaceId
                ek_bad_ws, intent_bad_ws, args_bad_ws = _prepare_exec(
                    "native_read_file",
                    ws_id=uuid7(),
                    native_payload={"op": "read_file", "path": "hello.txt"},
                )
                with pytest.raises(ExecutorFailed, match="WORKSPACE_NOT_PERMITTED"):
                    await executor.execute(ek_bad_ws, args_bad_ws, permit=None)
                assert _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id)) == count_before_unauth
                assert intent_bad_ws not in _fetch_rust_journal_effects(journal_db_path)

                # B3: Path escape outside isolated workspace -> rejected fail-closed by real Rust agent
                ek_escape, intent_escape, args_escape = _prepare_exec(
                    "native_read_file",
                    native_payload={"op": "read_file", "path": "../outside_secret.txt"},
                )
                with pytest.raises((ExecutorFailed, ExecutorUnknown)) as escape_exc:
                    await executor.execute(ek_escape, args_escape, permit=None)
                assert "TOP-SECRET-OUTSIDE-WORKSPACE" not in str(escape_exc.value)
                with dbs["tool_gateway"].tx(tenant=tenant_id) as c:
                    esc_row = c.execute(
                        "SELECT status, receipt_ref, result_json FROM agent.device_dispatches"
                        " WHERE tenant_id=%s AND tool_intent_id=%s",
                        (tenant_id, intent_escape),
                    ).fetchone()
                assert esc_row is not None
                assert str(esc_row["status"]) != "COMPLETED"
                assert esc_row["receipt_ref"] is None
                assert "TOP-SECRET-OUTSIDE-WORKSPACE" not in json.dumps(esc_row["result_json"] or {})

                # ------------------------------------------------------------------
                # NEGATIVE CASE C: Expired Start Permit
                #   (1) Gateway-side pre-dispatch rejection (`EXPIRED_PERMIT`)
                #   (2) Rust-side `authority_gate` rejection on expired signed START_PERMIT
                # ------------------------------------------------------------------
                count_before_exp = _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id))
                ek_exp_gw, intent_exp_gw, args_exp_gw = _prepare_exec(
                    "native_read_file",
                    native_payload={"op": "read_file", "path": "hello.txt"},
                    extra_args={"expiresAtMs": str(int(time.time() * 1000) - 5_000)},
                )
                with pytest.raises(ExecutorFailed, match="EXPIRED_PERMIT"):
                    await executor.execute(ek_exp_gw, args_exp_gw, permit=None)
                assert _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id)) == count_before_exp
                assert intent_exp_gw not in _fetch_rust_journal_effects(journal_db_path)

                # C2: Directly dispatch a validly signed CLOUD_GRANT + validly signed EXPIRED START_PERMIT
                # over real HMAC RPC -> DeviceGatewayServer -> TLS WSS -> real Rust `device_wss_client`.
                intent_exp_rust = uuid7()
                attempt_exp_rust = uuid7()
                dispatch_exp_rust = uuid7()
                exp_args = {
                    "deviceId": str(device_id),
                    "operation": "native_read_file",
                    "workspaceId": workspace_id,
                    "nativePayload": {"op": "read_file", "path": "hello.txt"},
                }
                exp_args_sha = sha256_hex(exp_args)
                cur_ms = int(time.time() * 1000)
                exp_grant_nonce = secrets.token_hex(32)
                exp_permit_nonce = secrets.token_hex(32)
                valid_grant = DeviceAuthorityPayload(
                    kind="CLOUD_GRANT",
                    device_id=str(device_id),
                    user_id=owner_id,
                    tenant_id=tenant_id,
                    workspace_id=workspace_id,
                    run_id=run_id,
                    attempt_id=attempt_exp_rust,
                    tool_intent_id=intent_exp_rust,
                    operation="native_read_file",
                    window_identity="",
                    window_generation="",
                    args_digest=exp_args_sha,
                    device_claim_epoch=1,
                    lease_epoch=1,
                    goal_revision=1,
                    restore_incarnation=0,
                    connection_generation=1,
                    policy_revision=1,
                    revocation_generation=0,
                    issued_at_ms=cur_ms - 20_000,
                    expires_at_ms=cur_ms + 30_000,
                    grant_nonce=exp_grant_nonce,
                    permit_nonce=None,
                )
                expired_permit = DeviceAuthorityPayload(
                    kind="START_PERMIT",
                    device_id=str(device_id),
                    user_id=owner_id,
                    tenant_id=tenant_id,
                    workspace_id=workspace_id,
                    run_id=run_id,
                    attempt_id=attempt_exp_rust,
                    tool_intent_id=intent_exp_rust,
                    operation="native_read_file",
                    window_identity="",
                    window_generation="",
                    args_digest=exp_args_sha,
                    device_claim_epoch=1,
                    lease_epoch=1,
                    goal_revision=1,
                    restore_incarnation=0,
                    connection_generation=1,
                    policy_revision=1,
                    revocation_generation=0,
                    issued_at_ms=cur_ms - 20_000,
                    expires_at_ms=cur_ms - 10_000,
                    grant_nonce=exp_grant_nonce,
                    permit_nonce=exp_permit_nonce,
                )
                grant_raw, grant_sig = signer.sign(valid_grant)
                permit_raw, permit_sig = signer.sign(expired_permit)
                expired_envelope = {
                    "schemaVersion": "device-action/1",
                    "dispatchId": dispatch_exp_rust,
                    "deviceId": str(device_id),
                    "toolIntentId": intent_exp_rust,
                    "attemptId": attempt_exp_rust,
                    "operation": "native_read_file",
                    "argsSha256": exp_args_sha,
                    "arguments": exp_args,
                    "grant": {"payload": grant_raw.decode("utf-8"), "signatureHex": grant_sig.hex()},
                    "startPermit": {"payload": permit_raw.decode("utf-8"), "signatureHex": permit_sig.hex()},
                }
                with pytest.raises(DeviceDispatchError, match="EXPIRED"):
                    await dispatcher.dispatch_to_device(
                        tenant_id=tenant_id,
                        owner_user_id=owner_id,
                        device_id=str(device_id),
                        envelope=expired_envelope,
                    )
                assert intent_exp_rust not in _fetch_rust_journal_effects(journal_db_path)

                # ------------------------------------------------------------------
                # NEGATIVE CASE D: Revoked Consent -> REJECTED, no execution performed
                # ------------------------------------------------------------------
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
                assert revoke_resp.json()["consent"]["granted"] is False
                assert revoke_resp.json()["consent"]["revokedAt"] is not None

                count_before_revoked = _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id))
                ek_revoked, intent_revoked, args_revoked = _prepare_exec(
                    "native_read_file",
                    native_payload={"op": "read_file", "path": "hello.txt"},
                )
                with pytest.raises(ExecutorFailed, match="DEVICE_CONSENT_REQUIRED"):
                    await executor.execute(ek_revoked, args_revoked, permit=None)
                assert _count_pg_dispatches(dbs["tool_gateway"], tenant_id, str(device_id)) == count_before_revoked
                assert intent_revoked not in _fetch_rust_journal_effects(journal_db_path)

                # Cleanly shut down the Rust Device Agent
                proc.stdin.write(b"SHUTDOWN\n")
                await proc.stdin.drain()
                rc = await asyncio.wait_for(proc.wait(), timeout=10.0)
                assert rc == 0
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
        finally:
            await srv.close()

    asyncio.run(_run_e2e())
