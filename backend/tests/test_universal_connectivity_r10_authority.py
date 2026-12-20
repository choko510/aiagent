"""R10-02, R10-03, and R10-05 security & authority verification tests.

Covers:
- R10-02: Canonical Ed25519 control signing key resolution, negative cases, legacy env removal,
  injected-signer production bypass prevention, and consistent signing identity across restarts.
- R10-03: Canonical RPC key contract (singular, plural, conflicts, duplicate/unknown callers,
  invalid hex/length, no arbitrary-first-key fallback), real inter-process RPC dispatch,
  emergency-stop & revoke live disconnect, gateway restart, auth/caller/cross-tenant rejection,
  and disconnect-failure DB persistence + explicit `gatewayDisconnect` reporting.
- R10-05: `/0` CIDR rejection, recursive `sanitize_audit_fields()`, real PostgreSQL pairing
  Ed25519 curve-point & PoP verification, replay prevention, persistent failure lockout across
  HTTP error rollbacks, and `compose.device-gateway.yaml` default-OFF opt-in wiring.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from aiagent_api.device_routes import (
    build_device_router,
    pairing_attach_proof_bytes,
    pairing_server_binding_digest,
    validate_ed25519_public_key,
)
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.rpc import RpcClient
from aiagent_domain import uuid7
from aiagent_domain.rpcwire import RpcAuthError, RpcError
from aiagent_gateways.device_dispatch import (
    DEVICE_RECEIPT_DOMAIN,
    DeviceAuthoritySigner,
    RpcDeviceDispatcher,
)
from aiagent_gateways.device_executor import (
    DeviceExecutor,
    _valid_trusted_proxy_cidrs,
    device_gateway_wired,
    evaluate_device_production_gates,
)
from aiagent_gateways.device_gates import (
    RpcKeyConfigError,
    SigningKeyConfigError,
    parse_hmac_rpc_keys,
    parse_trusted_proxy_cidrs,
    resolve_control_signing_key,
    resolve_rpc_key_for_caller,
    resolve_rpc_keys,
    sanitize_audit_fields,
)
from aiagent_gateways.executors import from_env as executors_from_env
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from device_gateway.gates import (
    evaluate_device_production_gates as gw_evaluate_gates,
)
from device_gateway.registry import GatewayDeviceRegistry
from device_gateway.relay_rpc import build_device_relay_server


class _Ed25519TestKey:
    """Cryptography-backed Ed25519 helper (seed, public key, raw 64-byte signature)."""

    def __init__(self) -> None:
        self._priv = Ed25519PrivateKey.generate()
        self.seed = self._priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        self.public_bytes = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        return self._priv.sign(message)


def _clear_device_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "AIAGENT_PROFILE",
        "AIAGENT_DEVICE_ENABLED",
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
        "AIAGENT_DEVICE_GATEWAY_ENDPOINT",
        "AIAGENT_DEVICE_GATEWAY_RPC_KEY",
        "AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE",
        "AIAGENT_DEVICE_GATEWAY_RPC_KEYS",
        "AIAGENT_DEVICE_GATEWAY_RPC_KEYS_FILE",
        "AIAGENT_DEVICE_CONTROL_SIGNING_KEY",
        "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE",
        "AIAGENT_DEVICE_AUTHORITY_SIGNING_KEY",
        "AIAGENT_DEVICE_AUTHORITY_SIGNING_KEY_FILE",
        "AIAGENT_DEVICE_REQUIRE_SIGNED_RECEIPT",
        "AIAGENT_DEVICE_TLS_CERT_FILE",
        "AIAGENT_DEVICE_TLS_KEY_FILE",
        "AIAGENT_DEVICE_TRUSTED_EDGE_PROXY",
        "AIAGENT_TRUSTED_PROXY_CIDRS",
        "AIAGENT_DEVICE_PAIRING_REQUIRE_POP",
    ):
        monkeypatch.delenv(var, raising=False)


class _StubDb:
    def tx(self, *, tenant: str | None = None) -> Any:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# R10-02: Production Signing Authority
# ---------------------------------------------------------------------------


def test_r10_02_signing_key_resolver_negative_and_format_cases(tmp_path: Path) -> None:
    # Missing when required -> fails closed
    with pytest.raises(SigningKeyConfigError, match="DEVICE_CONTROL_SIGNING_KEY_REQUIRED"):
        resolve_control_signing_key(env={}, required=True)
    assert resolve_control_signing_key(env={}, required=False) is None

    # Legacy env var is completely ignored
    legacy_seed = secrets.token_bytes(32).hex()
    with pytest.raises(SigningKeyConfigError, match="DEVICE_CONTROL_SIGNING_KEY_REQUIRED"):
        resolve_control_signing_key(env={"AIAGENT_DEVICE_AUTHORITY_SIGNING_KEY": legacy_seed}, required=True)
    assert (
        resolve_control_signing_key(env={"AIAGENT_DEVICE_AUTHORITY_SIGNING_KEY": legacy_seed}, required=False) is None
    )

    # Corrupt hex / wrong length / invalid PEM -> never leak secret material in exception message
    corrupt_secret = "deadbeef" * 3 + "zzzz"
    with pytest.raises(SigningKeyConfigError) as exc_info:
        resolve_control_signing_key(env={"AIAGENT_DEVICE_CONTROL_SIGNING_KEY": corrupt_secret}, required=True)
    assert corrupt_secret not in str(exc_info.value)

    short_seed = secrets.token_bytes(16).hex()
    with pytest.raises(SigningKeyConfigError, match="INVALID_LENGTH") as exc_info:
        resolve_control_signing_key(env={"AIAGENT_DEVICE_CONTROL_SIGNING_KEY": short_seed}, required=True)
    assert short_seed not in str(exc_info.value)

    # 64-byte NaCl key with mismatched public key -> rejected
    sk = _Ed25519TestKey()
    bad_nacl_hex = (sk.seed + secrets.token_bytes(32)).hex()
    with pytest.raises(SigningKeyConfigError, match="PUBLIC_MISMATCH"):
        resolve_control_signing_key(env={"AIAGENT_DEVICE_CONTROL_SIGNING_KEY": bad_nacl_hex}, required=True)

    # Valid 64-byte NaCl key -> accepted and repr hides seed
    good_nacl_hex = (sk.seed + sk.public_bytes).hex()
    resolved_nacl = resolve_control_signing_key(
        env={"AIAGENT_DEVICE_CONTROL_SIGNING_KEY": good_nacl_hex}, required=True
    )
    assert resolved_nacl is not None
    assert resolved_nacl.public_key_bytes == sk.public_bytes
    assert sk.seed.hex() not in repr(resolved_nacl)

    # Valid PEM key via _FILE -> matches same public key as 32-byte seed
    priv = Ed25519PrivateKey.generate()
    pem_bytes = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pem_file = tmp_path / "control_signing.pem"
    pem_file.write_bytes(pem_bytes)
    resolved_pem = resolve_control_signing_key(
        env={"AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE": str(pem_file)},
        required=True,
    )
    assert resolved_pem is not None
    expected_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert resolved_pem.public_key_bytes == expected_pub

    # Unreadable _FILE fails closed
    with pytest.raises(SigningKeyConfigError, match="UNREADABLE"):
        resolve_control_signing_key(
            env={"AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE": str(tmp_path / "does-not-exist.key")},
            required=True,
        )

    # Conflicting _FILE and inline env var fails closed
    with pytest.raises(SigningKeyConfigError, match="CONFLICT"):
        resolve_control_signing_key(
            env={
                "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE": str(pem_file),
                "AIAGENT_DEVICE_CONTROL_SIGNING_KEY": secrets.token_bytes(32).hex(),
            },
            required=True,
        )


def test_r10_02_device_executor_and_executors_production_signing_enforcement(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_device_env(monkeypatch)
    seed = secrets.token_bytes(32)
    key_file = tmp_path / "signing.key"
    key_file.write_text(seed.hex(), encoding="utf-8")
    rpc_key = secrets.token_bytes(32)

    monkeypatch.setenv("AIAGENT_PROFILE", "production")

    # Missing canonical key + legacy key set -> DeviceExecutor fails closed even with injected signer
    monkeypatch.setenv("AIAGENT_DEVICE_AUTHORITY_SIGNING_KEY", secrets.token_bytes(32).hex())
    with pytest.raises(RuntimeError, match="DEVICE_CONTROL_SIGNING_KEY_REQUIRED"):
        DeviceExecutor(_StubDb(), signer=DeviceAuthoritySigner())  # type: ignore[arg-type]

    # Canonical key set, but injected signer has wrong key -> fails closed
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE", str(key_file))
    with pytest.raises(RuntimeError, match="DEVICE_CONTROL_SIGNING_KEY_MISMATCH"):
        DeviceExecutor(_StubDb(), signer=DeviceAuthoritySigner())  # type: ignore[arg-type]

    # Canonical key set + matching injected signer -> accepted
    matching_signer = DeviceAuthoritySigner.from_seed_bytes(seed)
    ex_matched = DeviceExecutor(_StubDb(), signer=matching_signer)  # type: ignore[arg-type]
    assert ex_matched.signer.public_key_bytes() == matching_signer.public_key_bytes()

    # Consistent identity across restarts via DeviceExecutor and executors.from_env
    monkeypatch.setenv("AIAGENT_DEVICE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7104")
    monkeypatch.setenv(
        "AIAGENT_DEVICE_GATEWAY_RPC_KEYS", f"tool_gateway={rpc_key.hex()},api={secrets.token_bytes(32).hex()}"
    )
    monkeypatch.setenv("AIAGENT_DEVICE_TRUSTED_EDGE_PROXY", "1")
    monkeypatch.setenv("AIAGENT_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")

    ex1 = executors_from_env(db=_StubDb())["device"]
    ex2 = executors_from_env(db=_StubDb())["device"]
    assert isinstance(ex1, DeviceExecutor) and isinstance(ex2, DeviceExecutor)
    assert ex1.signer.public_key_bytes() == matching_signer.public_key_bytes()
    assert ex2.signer.public_key_bytes() == ex1.signer.public_key_bytes()


# ---------------------------------------------------------------------------
# R10-03: RPC Authentication Contract Unification & Inter-Process RPC
# ---------------------------------------------------------------------------


def test_r10_03_rpc_key_contract_validation(tmp_path: Path) -> None:
    k_tg = secrets.token_bytes(32)
    k_api = secrets.token_bytes(32)
    k_ops = secrets.token_bytes(32)

    # Singular env var -> maps tool_gateway & api
    singular = resolve_rpc_keys(env={"AIAGENT_DEVICE_GATEWAY_RPC_KEY": k_tg.hex()}, required=True)
    assert singular == {"tool_gateway": k_tg, "api": k_tg}
    assert resolve_rpc_key_for_caller("tool_gateway", env={"AIAGENT_DEVICE_GATEWAY_RPC_KEY": k_tg.hex()}) == k_tg
    assert resolve_rpc_key_for_caller("api", env={"AIAGENT_DEVICE_GATEWAY_RPC_KEY": k_tg.hex()}) == k_tg

    # Plural file -> distinct per-caller keys
    keys_file = tmp_path / "rpc_keys"
    keys_file.write_text(f"tool_gateway={k_tg.hex()}\napi={k_api.hex()},ops={k_ops.hex()}\n", encoding="utf-8")
    env_plural = {"AIAGENT_DEVICE_GATEWAY_RPC_KEYS_FILE": str(keys_file)}
    plural = resolve_rpc_keys(env=env_plural, required=True)
    assert plural == {"tool_gateway": k_tg, "api": k_api, "ops": k_ops}
    assert resolve_rpc_key_for_caller("tool_gateway", env=env_plural) == k_tg
    assert resolve_rpc_key_for_caller("api", env=env_plural) == k_api
    assert resolve_rpc_key_for_caller("ops", env=env_plural) == k_ops

    # Conflict between singular and plural -> rejected
    with pytest.raises(RpcKeyConfigError, match="RPC_KEY_ENV_CONFLICT"):
        resolve_rpc_keys(
            env={
                "AIAGENT_DEVICE_GATEWAY_RPC_KEY": k_tg.hex(),
                "AIAGENT_DEVICE_GATEWAY_RPC_KEYS": f"tool_gateway={k_tg.hex()}",
            },
            required=True,
        )

    # Duplicate caller -> rejected
    with pytest.raises(RpcKeyConfigError, match="DUPLICATE_RPC_CALLER:api"):
        parse_hmac_rpc_keys(f"api={k_api.hex()},api={k_tg.hex()}", mode="plural")

    # Unknown caller -> rejected
    with pytest.raises(RpcKeyConfigError, match="UNKNOWN_RPC_CALLER:rogue"):
        parse_hmac_rpc_keys(f"rogue={k_tg.hex()}", mode="plural")

    # Invalid hex / short key -> rejected
    with pytest.raises(RpcKeyConfigError, match="INVALID_HEX"):
        parse_hmac_rpc_keys("tool_gateway=not-hex", mode="plural")
    with pytest.raises(RpcKeyConfigError, match="TOO_SHORT"):
        parse_hmac_rpc_keys(f"tool_gateway={secrets.token_bytes(16).hex()}", mode="plural")

    # Never falls back to arbitrary first key when requested caller is absent
    only_api = {"AIAGENT_DEVICE_GATEWAY_RPC_KEYS": f"api={k_api.hex()}"}
    with pytest.raises(RpcKeyConfigError, match="RPC_KEY_MISSING_FOR_CALLER:tool_gateway"):
        resolve_rpc_key_for_caller("tool_gateway", env=only_api, required=True)
    assert device_gateway_wired(env={**only_api, "AIAGENT_DEVICE_GATEWAY_ENDPOINT": "tcp:127.0.0.1:7104"}) is False

    only_tg = {"AIAGENT_DEVICE_GATEWAY_RPC_KEYS": f"tool_gateway={k_tg.hex()}"}
    with pytest.raises(RpcKeyConfigError, match="RPC_KEY_MISSING_FOR_CALLER:api"):
        resolve_rpc_key_for_caller("api", env=only_tg, required=True)


def test_r10_03_live_rpc_dispatch_disconnect_restart_auth_and_failure_persistence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_device_executor_and_routes import OWNER_A, TENANT_A, TENANT_B, WORKSPACE_A, _FakeDeviceDb

    _clear_device_env(monkeypatch)
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")

    k_tg = secrets.token_bytes(32)
    k_api = secrets.token_bytes(32)
    k_wrong = secrets.token_bytes(32)
    dev_id = uuid7()
    ident_id = uuid7()
    dev_sk = _Ed25519TestKey()

    class _FakeLiveChannel:
        def __init__(self) -> None:
            self.closed_reasons: list[str] = []
            self.dispatches: list[dict[str, Any]] = []

        async def send_dispatch(self, envelope: dict[str, Any]) -> dict[str, Any]:
            self.dispatches.append(envelope)
            payload = json.dumps(
                {
                    "version": "1.0",
                    "tenantId": TENANT_A,
                    "ownerUserId": OWNER_A,
                    "deviceId": dev_id,
                    "toolIntentId": envelope["toolIntentId"],
                    "dispatchId": envelope["dispatchId"],
                    "operation": envelope["operation"],
                    "argsSha256": envelope["argsSha256"],
                    "status": "COMPLETED",
                    "receipt": "rcpt-r10-ok",
                },
                separators=(",", ":"),
            )
            sig = dev_sk.sign(DEVICE_RECEIPT_DOMAIN + payload.encode("utf-8")).hex()
            return {
                "status": "COMPLETED",
                "receipt": "rcpt-r10-ok",
                "toolIntentId": envelope["toolIntentId"],
                "dispatchId": envelope["dispatchId"],
                "receiptPayload": payload,
                "receiptSignatureHex": sig,
            }

        async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
            return None

        async def close(self, reason: str = "closed") -> None:
            self.closed_reasons.append(reason)

    async def _run_rpc_scenarios() -> int:
        reg = GatewayDeviceRegistry()
        chan = _FakeLiveChannel()
        await reg.register(TENANT_A, OWNER_A, dev_id, chan)

        rpc_keys = {"tool_gateway": k_tg, "api": k_api}
        srv = build_device_relay_server(rpc_keys, "tcp:127.0.0.1:0", reg)
        await srv.start()
        endpoint = f"tcp:127.0.0.1:{srv.port}"
        try:
            # 1. Valid tool_gateway dispatch succeeds
            disp = RpcDeviceDispatcher(endpoint, k_tg, caller="tool_gateway")
            res = await disp.dispatch_to_device(
                tenant_id=TENANT_A,
                owner_user_id=OWNER_A,
                device_id=dev_id,
                envelope={
                    "dispatchId": uuid7(),
                    "toolIntentId": uuid7(),
                    "operation": "desktop_enumerate_windows",
                    "argsSha256": "a" * 64,
                },
            )
            assert res["receipt"] == "rcpt-r10-ok"
            assert len(chan.dispatches) == 1

            # 2. Wrong caller: api cannot call device.dispatch; tool_gateway cannot call device.disconnect
            api_client = RpcClient(endpoint, "api", k_api, timeout_s=2.0)
            with pytest.raises(RpcError, match="FORBIDDEN_METHOD"):
                await api_client.call(
                    "device.dispatch",
                    {"tenantId": TENANT_A, "ownerUserId": OWNER_A, "deviceId": dev_id, "envelope": {}},
                )
            tg_client = RpcClient(endpoint, "tool_gateway", k_tg, timeout_s=2.0)
            with pytest.raises(RpcError, match="FORBIDDEN_METHOD"):
                await tg_client.call(
                    "device.disconnect",
                    {"tenantId": TENANT_A, "ownerUserId": OWNER_A, "deviceId": dev_id, "reason": "TEST"},
                )

            # 3. Auth failure: wrong HMAC key rejected
            bad_client = RpcClient(endpoint, "api", k_wrong, timeout_s=2.0)
            with pytest.raises((RpcAuthError, RpcError)):
                await bad_client.call(
                    "device.is_online",
                    {"tenantId": TENANT_A, "ownerUserId": OWNER_A, "deviceId": dev_id},
                )

            # 4. Cross-tenant isolation: Tenant B sees device offline & cannot disconnect Tenant A's device
            cross_online = await api_client.call(
                "device.is_online",
                {"tenantId": TENANT_B, "ownerUserId": OWNER_A, "deviceId": dev_id},
            )
            assert cross_online == {"online": False}
            cross_disc = await api_client.call(
                "device.disconnect",
                {"tenantId": TENANT_B, "ownerUserId": OWNER_A, "deviceId": dev_id, "reason": "CROSS_TENANT"},
            )
            assert cross_disc == {"disconnected": False}
            assert chan.closed_reasons == []

            # 5. API /emergency-stop with plural AIAGENT_DEVICE_GATEWAY_RPC_KEYS disconnects live channel
            monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", endpoint)
            monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEYS", f"tool_gateway={k_tg.hex()},api={k_api.hex()}")

            db = _FakeDeviceDb()
            now = datetime.now(tz=UTC)
            db.devices[f"{TENANT_A}:{OWNER_A}:{dev_id}"] = {
                "tenant_id": TENANT_A,
                "id": ident_id,
                "owner_user_id": OWNER_A,
                "workspace_id": WORKSPACE_A,
                "device_id": dev_id,
                "display_name": "LiveDev",
                "origin": "https://localhost",
                "public_key": dev_sk.public_bytes,
                "binding_digest": b"\x02" * 32,
                "device_claim_epoch": 1,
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
            db.sessions.append({"tenant_id": TENANT_A, "identity_id": ident_id, "valid": True})
            app = FastAPI()
            app.include_router(build_device_router(lambda: db, lambda: Scope(TENANT_A, OWNER_A, WORKSPACE_A)))
            client = TestClient(app)

            r_stop = await asyncio.to_thread(client.post, f"/v1/devices/{dev_id}/emergency-stop")
            assert r_stop.status_code == 200
            body_stop = r_stop.json()
            assert body_stop["device"]["emergencyStopped"] is True
            assert body_stop["gatewayDisconnect"] == {
                "attempted": True,
                "disconnected": True,
                "status": "DISCONNECTED",
                "error": None,
            }
            assert chan.closed_reasons == ["device_stopped_or_revoked"]
            assert await reg.get(TENANT_A, OWNER_A, dev_id) is None
            assert db.audit_records[-1]["action_code"] == "DEVICE_EMERGENCY_STOPPED"
            assert db.audit_records[-1]["detail"]["gatewayDisconnect"]["status"] == "DISCONNECTED"

            # 6. Gateway restart -> re-register and verify /revoke disconnects live channel on restarted server
            await srv.close()
            chan2 = _FakeLiveChannel()
            await reg.register(TENANT_A, OWNER_A, dev_id, chan2)
            srv2 = build_device_relay_server(rpc_keys, "tcp:127.0.0.1:0", reg)
            await srv2.start()
            endpoint2 = f"tcp:127.0.0.1:{srv2.port}"
            monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", endpoint2)
            try:
                r_rev = await asyncio.to_thread(client.post, f"/v1/devices/{dev_id}/revoke")
                assert r_rev.status_code == 200
                assert r_rev.json()["device"]["revoked"] is True
                assert r_rev.json()["gatewayDisconnect"]["status"] == "DISCONNECTED"
                assert chan2.closed_reasons == ["device_stopped_or_revoked"]
                assert db.audit_records[-1]["action_code"] == "DEVICE_REVOKED"
            finally:
                stopped_port = srv2.port
                await srv2.close()
            return stopped_port
        finally:
            await srv.close()

    stopped_port = asyncio.run(_run_rpc_scenarios())

    # 7. Disconnect-failure state persistence: gateway is down -> DB still persists revoked/stopped AND
    #    response + audit record explicitly report gatewayDisconnect failure (never silent success).
    db_fail = _FakeDeviceDb()
    now = datetime.now(tz=UTC)
    dev2 = uuid7()
    ident2 = uuid7()
    db_fail.devices[f"{TENANT_A}:{OWNER_A}:{dev2}"] = {
        "tenant_id": TENANT_A,
        "id": ident2,
        "owner_user_id": OWNER_A,
        "workspace_id": WORKSPACE_A,
        "device_id": dev2,
        "display_name": "DownGwDev",
        "origin": "https://localhost",
        "public_key": dev_sk.public_bytes,
        "binding_digest": b"\x02" * 32,
        "device_claim_epoch": 1,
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
    db_fail.sessions.append({"tenant_id": TENANT_A, "identity_id": ident2, "valid": True})
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", f"tcp:127.0.0.1:{stopped_port}")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEYS", f"tool_gateway={k_tg.hex()},api={k_api.hex()}")

    app2 = FastAPI()
    app2.include_router(build_device_router(lambda: db_fail, lambda: Scope(TENANT_A, OWNER_A, WORKSPACE_A)))
    client2 = TestClient(app2)

    r_fail_stop = client2.post(f"/v1/devices/{dev2}/emergency-stop")
    assert r_fail_stop.status_code == 200
    body_fail = r_fail_stop.json()
    assert body_fail["device"]["emergencyStopped"] is True
    assert body_fail["device"]["online"] is False
    assert db_fail.sessions[0]["valid"] is False
    assert body_fail["gatewayDisconnect"]["attempted"] is True
    assert body_fail["gatewayDisconnect"]["disconnected"] is False
    assert body_fail["gatewayDisconnect"]["status"] == "FAILED"
    assert body_fail["gatewayDisconnect"]["error"]
    audit_detail = db_fail.audit_records[-1]["detail"]
    assert audit_detail["gatewayDisconnect"]["status"] == "FAILED"
    assert audit_detail["gatewayDisconnect"]["error"]


# ---------------------------------------------------------------------------
# R10-05: /0 CIDR Rejection, Recursive Audit Sanitization, Compose, & Real PG Pairing
# ---------------------------------------------------------------------------


def test_r10_05_wildcard_zero_cidr_rejected_everywhere(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for bad_cidr in ("0.0.0.0/0", "::/0", "127.0.0.1/32,0.0.0.0/0", "10.0.0.0/0"):
        with pytest.raises(ValueError, match="wildcard /0"):
            parse_trusted_proxy_cidrs(bad_cidr)
        assert _valid_trusted_proxy_cidrs(bad_cidr) is False

    assert len(parse_trusted_proxy_cidrs("127.0.0.1/32,172.16.0.0/12,::1/128")) == 3
    assert _valid_trusted_proxy_cidrs("172.16.0.0/12") is True

    # Production gate rejects /0 CIDR in AIAGENT_TRUSTED_PROXY_CIDRS
    _clear_device_env(monkeypatch)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVICE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7104")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEYS", f"tool_gateway={('aa' * 32)},api={('bb' * 32)}")
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", "42" * 32)
    monkeypatch.setenv("AIAGENT_DEVICE_TRUSTED_EDGE_PROXY", "1")
    monkeypatch.setenv("AIAGENT_TRUSTED_PROXY_CIDRS", "172.16.0.0/12")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7104")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY", secrets.token_bytes(32).hex())
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", secrets.token_bytes(32).hex())
    monkeypatch.setenv("AIAGENT_DEVICE_TRUSTED_EDGE_PROXY", "1")
    monkeypatch.setenv("AIAGENT_TRUSTED_PROXY_CIDRS", "0.0.0.0/0")

    gw_status = gw_evaluate_gates(profile="production")
    ex_status = evaluate_device_production_gates(profile="production")
    assert gw_status.allowed is False
    assert ex_status.allowed is False
    assert "DEVICE_TRANSPORT_TLS_OR_TRUSTED_EDGE_PROXY" in gw_status.remaining_gates
    assert "DEVICE_TRANSPORT_TLS_OR_TRUSTED_EDGE_PROXY" in ex_status.remaining_gates


def test_r10_05_recursive_sanitize_audit_fields() -> None:
    raw = {
        "tenant_id": "t1",
        "headers": {
            "Authorization": "Bearer super-secret-jwt",
            "Cookie": "sid=abc123",
            "X-Trace-Id": "trace-ok",
        },
        "events": [
            {"deviceId": "d1", "pairingTokenHex": "aa" * 32, "nested": {"rpc_key": "bb" * 32}},
            ("ok-item", {"private_key": "cc" * 32, "signature": "dd" * 64, "raw_bytes": b"\x01\x02\x03"}),
        ],
        "config": {
            "apiKey": "sk-live-123",
            "signingKey": "ee" * 32,
            "password": "hunter2",
            "client_secret": "shh",
            "safe_flag": True,
        },
    }
    clean = sanitize_audit_fields(raw)
    assert clean["tenant_id"] == "t1"
    assert clean["headers"]["Authorization"] == "[REDACTED]"
    assert clean["headers"]["Cookie"] == "[REDACTED]"
    assert clean["headers"]["X-Trace-Id"] == "trace-ok"
    assert clean["events"][0]["deviceId"] == "d1"
    assert clean["events"][0]["pairingTokenHex"] == "[REDACTED]"
    assert clean["events"][0]["nested"]["rpc_key"] == "[REDACTED]"
    assert isinstance(clean["events"][1], tuple)
    assert clean["events"][1][0] == "ok-item"
    assert clean["events"][1][1]["private_key"] == "[REDACTED]"
    assert clean["events"][1][1]["signature"] == "[REDACTED]"
    assert clean["events"][1][1]["raw_bytes"] == "<bytes:3>"
    assert clean["config"]["apiKey"] == "[REDACTED]"
    assert clean["config"]["signingKey"] == "[REDACTED]"
    assert clean["config"]["password"] == "[REDACTED]"
    assert clean["config"]["client_secret"] == "[REDACTED]"
    assert clean["config"]["safe_flag"] is True

    serialized = json.dumps(clean)
    for leaked in (
        "super-secret-jwt",
        "sid=abc123",
        "aa" * 32,
        "bb" * 32,
        "cc" * 32,
        "dd" * 64,
        "sk-live-123",
        "hunter2",
    ):
        assert leaked not in serialized


def test_r10_05_compose_device_gateway_default_off_and_opt_in_wiring() -> None:
    compose_path = Path(__file__).resolve().parents[2] / "deploy" / "compose" / "compose.device-gateway.yaml"
    doc = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    svc = doc["services"]["device-gateway"]
    assert svc["profiles"] == ["device"]
    env = svc["environment"]
    assert env["AIAGENT_DEVICE_ENABLED"] == "${AIAGENT_DEVICE_ENABLED:-0}"
    assert env["AIAGENT_DEVICE_REAL_DRIVERS_ENABLED"] == "${AIAGENT_DEVICE_REAL_DRIVERS_ENABLED:-0}"
    assert "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE" not in env
    assert "AIAGENT_DEVICE_GATEWAY_RPC_KEYS_FILE" in env
    assert "AIAGENT_DEVICE_TRUSTED_EDGE_PROXY" in env
    assert "AIAGENT_TRUSTED_PROXY_CIDRS" in env
    assert "AIAGENT_DEVICE_TLS_CERT_FILE" in env
    assert "AIAGENT_DEVICE_TLS_KEY_FILE" in env
    assert "device_control_signing_key" not in svc["secrets"]
    app_svc = doc["services"]["app"]
    assert "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE" in app_svc["environment"]
    assert "device_control_signing_key" in app_svc["secrets"]
    assert "AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE" in app_svc["environment"]
    assert "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE" in app_svc["environment"]
    assert "device_control_signing_key" in doc["secrets"]


def test_r10_05_real_postgres_pairing_pop_replay_and_persistent_lockout(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real PostgreSQL test: Ed25519 curve-point + PoP verification, replay prevention, and
    persistent failure lockout surviving HTTP 403 error transaction rollbacks."""
    _clear_device_env(monkeypatch)
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_DEVICE_PAIRING_REQUIRE_POP", "1")

    api_db = dbs["api"]
    scope = Scope(tenant["tenantId"], tenant["userId"], tenant["workspaceId"])
    app = FastAPI()
    app.include_router(build_device_router(lambda: api_db, lambda: scope))
    client = TestClient(app)

    # 1. Valid Ed25519 PoP pairing flow -> CONSUMED + replay rejected
    r_start = client.post(
        "/v1/devices/pair/start", json={"displayName": "PgLaptop", "origin": "https://device.example"}
    )
    assert r_start.status_code == 200
    start = r_start.json()
    pid = start["pairingId"]
    ident_id = start["identityId"]
    dev_id = start["deviceId"]
    token_hex = start["pairingTokenHex"]
    nonce_bytes = bytes.fromhex(start["nonceHex"])
    issued_ms = int(start["issuedMs"])
    expires_ms = int(start["expiresMs"])
    origin = start["origin"]

    sk = _Ed25519TestKey()
    pub_bytes = sk.public_bytes
    assert validate_ed25519_public_key(pub_bytes) is True
    assert validate_ed25519_public_key(bytes(32)) is False
    assert validate_ed25519_public_key(bytes([0x95]) + bytes([0x99]) * 31) is False

    local_commitment = secrets.token_bytes(32)
    binding = pairing_server_binding_digest(
        local_commitment, scope.tenant_id, scope.user_id, ident_id, dev_id, origin, 0
    )
    proof_msg = pairing_attach_proof_bytes(
        uuid.UUID(pid),
        binding,
        pub_bytes,
        nonce_bytes,
        issued_ms,
        expires_ms,
        scope.tenant_id,
        scope.user_id,
        ident_id,
        dev_id,
        origin,
        0,
    )
    sig_hex = sk.sign(proof_msg).hex()

    # Wrong signature first -> 403 and failures=1 persisted in real PostgreSQL
    bad_sig_hex = (b"\x00" * 64).hex()
    r_bad_pop = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": pid,
            "pairingTokenHex": token_hex,
            "publicKeyHex": pub_bytes.hex(),
            "bindingDigestHex": binding.hex(),
            "localCommitmentHex": local_commitment.hex(),
            "signatureHex": bad_sig_hex,
        },
    )
    assert r_bad_pop.status_code == 403
    assert r_bad_pop.json()["detail"]["error"] == "PAIRING_PROOF_INVALID"
    assert r_bad_pop.json()["detail"]["failures"] == 1

    with api_db.tx(tenant=scope.tenant_id) as c:
        row = c.execute(
            "SELECT failures, state FROM agent.device_pairing_requests WHERE tenant_id=%s AND id=%s",
            (scope.tenant_id, pid),
        ).fetchone()
    assert row is not None and int(row["failures"]) == 1 and row["state"] == "WAITING_DEVICE"

    # Mixed-order curve point -> 403 and failures=2 persisted
    mixed_order = bytes([0x95]) + bytes([0x99]) * 31
    r_bad_pt = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": pid,
            "pairingTokenHex": token_hex,
            "publicKeyHex": mixed_order.hex(),
            "bindingDigestHex": binding.hex(),
            "localCommitmentHex": local_commitment.hex(),
            "signatureHex": sig_hex,
        },
    )
    assert r_bad_pt.status_code == 403
    assert r_bad_pt.json()["detail"]["error"] == "PAIRING_PUBLIC_KEY_INVALID"
    assert r_bad_pt.json()["detail"]["failures"] == 2

    # Valid attach -> 200 WAITING_APPROVAL
    r_att = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": pid,
            "pairingTokenHex": token_hex,
            "publicKeyHex": pub_bytes.hex(),
            "bindingDigestHex": binding.hex(),
            "localCommitmentHex": local_commitment.hex(),
            "signatureHex": sig_hex,
        },
    )
    assert r_att.status_code == 200
    att = r_att.json()
    assert att["state"] == "WAITING_APPROVAL"
    assert att["publicKeySha256"] == hashlib.sha256(pub_bytes).hexdigest()

    # Replay attach -> 409 PAIRING_NOT_ATTACHABLE
    r_att_replay = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": pid,
            "pairingTokenHex": token_hex,
            "publicKeyHex": pub_bytes.hex(),
            "bindingDigestHex": binding.hex(),
            "localCommitmentHex": local_commitment.hex(),
            "signatureHex": sig_hex,
        },
    )
    assert r_att_replay.status_code == 409

    # Valid approve with expected key & binding digest -> 200 CONSUMED
    r_app = client.post(
        "/v1/devices/pair/approve",
        json={
            "pairingId": pid,
            "verificationCode": att["verificationCode"],
            "expectedPublicKeySha256": att["publicKeySha256"],
            "expectedBindingDigestHex": att["bindingDigestHex"],
        },
    )
    assert r_app.status_code == 200
    assert r_app.json()["state"] == "CONSUMED"
    assert r_app.json()["device"]["deviceId"] == dev_id

    # Replay approve -> 409
    r_app_replay = client.post(
        "/v1/devices/pair/approve",
        json={"pairingId": pid, "verificationCode": att["verificationCode"]},
    )
    assert r_app_replay.status_code == 409

    # 2. Persistent lockout across HTTP 403 rollbacks on /pair/approve (5 bad codes -> LOCKED in PG)
    r_s2 = client.post("/v1/devices/pair/start", json={"displayName": "LockoutDev", "origin": "https://device.example"})
    s2 = r_s2.json()
    sk2 = _Ed25519TestKey()
    pub2 = sk2.public_bytes
    comm2 = secrets.token_bytes(32)
    bind2 = pairing_server_binding_digest(
        comm2, scope.tenant_id, scope.user_id, s2["identityId"], s2["deviceId"], s2["origin"], 0
    )
    msg2 = pairing_attach_proof_bytes(
        uuid.UUID(s2["pairingId"]),
        bind2,
        pub2,
        bytes.fromhex(s2["nonceHex"]),
        int(s2["issuedMs"]),
        int(s2["expiresMs"]),
        scope.tenant_id,
        scope.user_id,
        s2["identityId"],
        s2["deviceId"],
        s2["origin"],
        0,
    )
    r_a2 = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": s2["pairingId"],
            "pairingTokenHex": s2["pairingTokenHex"],
            "publicKeyHex": pub2.hex(),
            "bindingDigestHex": bind2.hex(),
            "localCommitmentHex": comm2.hex(),
            "signatureHex": sk2.sign(msg2).hex(),
        },
    )
    assert r_a2.status_code == 200
    real_code = r_a2.json()["verificationCode"]
    wrong_code = "000000" if real_code != "000000" else "999999"

    for attempt in range(1, 6):
        r_wrong = client.post(
            "/v1/devices/pair/approve",
            json={"pairingId": s2["pairingId"], "verificationCode": wrong_code},
        )
        assert r_wrong.status_code == 403
        assert r_wrong.json()["detail"]["failures"] == attempt
        assert r_wrong.json()["detail"]["locked"] is (attempt == 5)

    # Verify LOCKED state persisted in PostgreSQL
    with api_db.tx(tenant=scope.tenant_id) as c:
        row2 = c.execute(
            "SELECT failures, state FROM agent.device_pairing_requests WHERE tenant_id=%s AND id=%s",
            (scope.tenant_id, s2["pairingId"]),
        ).fetchone()
    assert row2 is not None and int(row2["failures"]) == 5 and row2["state"] == "LOCKED"

    # Even the real verification code is now permanently rejected with 409 PAIRING_LOCKED
    r_locked = client.post(
        "/v1/devices/pair/approve",
        json={"pairingId": s2["pairingId"], "verificationCode": real_code},
    )
    assert r_locked.status_code == 409
    assert r_locked.json()["detail"]["error"] == "PAIRING_LOCKED"

    # 3. Persistent lockout on /pair/attach (5 bad tokens -> LOCKED in PG)
    r_s3 = client.post("/v1/devices/pair/start", json={"displayName": "AttachLock", "origin": "https://device.example"})
    s3 = r_s3.json()
    for attempt in range(1, 6):
        r_tok = client.post(
            "/v1/devices/pair/attach",
            json={
                "pairingId": s3["pairingId"],
                "pairingTokenHex": secrets.token_hex(32),
                "publicKeyHex": pub2.hex(),
                "bindingDigestHex": secrets.token_hex(32),
                "signatureHex": secrets.token_hex(64),
            },
        )
        assert r_tok.status_code == 403
        assert r_tok.json()["detail"]["error"] == "PAIRING_TOKEN_INVALID"
        assert r_tok.json()["detail"]["failures"] == attempt

    r_s3_locked = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": s3["pairingId"],
            "pairingTokenHex": s3["pairingTokenHex"],
            "publicKeyHex": pub2.hex(),
            "bindingDigestHex": secrets.token_hex(32),
            "signatureHex": secrets.token_hex(64),
        },
    )
    assert r_s3_locked.status_code == 409
    assert r_s3_locked.json()["detail"]["error"] == "PAIRING_LOCKED"


def test_r10_r2_gates_require_both_tool_gateway_and_api_rpc_callers_and_dedicated_compose_secret(
    tmp_path: Path,
) -> None:
    """R10-B2-P1-01 & R10-B2-P2-02: production gates require both tool_gateway and api keys; compose uses dedicated secret."""
    key_file = tmp_path / "signing.key"
    key_file.write_text(bytes([0x42] * 32).hex(), encoding="utf-8")
    base_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEVICE_ENABLED": "1",
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED": "1",
        "AIAGENT_DEVICE_GATEWAY_ENDPOINT": "tcp:127.0.0.1:7104",
        "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE": str(key_file),
        "AIAGENT_DEVICE_TRUSTED_EDGE_PROXY": "1",
        "AIAGENT_TRUSTED_PROXY_CIDRS": "172.16.0.0/12",
    }
    # Missing api caller must fail closed
    env_missing_api = dict(base_env, AIAGENT_DEVICE_GATEWAY_RPC_KEYS=f"tool_gateway={('aa' * 32)}")
    res_missing_api = evaluate_device_production_gates(env=env_missing_api)
    assert not res_missing_api.allowed
    assert "AIAGENT_DEVICE_GATEWAY_RPC_KEY" in res_missing_api.remaining_gates

    # Only ops caller must fail closed
    env_only_ops = dict(base_env, AIAGENT_DEVICE_GATEWAY_RPC_KEYS=f"ops={('bb' * 32)}")
    res_only_ops = evaluate_device_production_gates(env=env_only_ops)
    assert not res_only_ops.allowed

    # Both tool_gateway and api present passes
    env_both = dict(
        base_env,
        AIAGENT_DEVICE_GATEWAY_RPC_KEYS=f"tool_gateway={('aa' * 32)},api={('bb' * 32)}",
    )
    res_both = evaluate_device_production_gates(env=env_both)
    assert res_both.allowed, res_both.remaining_gates

    # Compose file must use dedicated device_gateway_rpc_keys secret, not tool_gateway_rpc_keys
    compose_text = (
        Path(__file__).resolve().parents[2] / "deploy" / "compose" / "compose.device-gateway.yaml"
    ).read_text(encoding="utf-8")
    assert "device_gateway_rpc_keys" in compose_text
    assert "/run/secrets/device_gateway_rpc_keys" in compose_text
    assert "/run/secrets/tool_gateway_rpc_keys" not in compose_text


def test_r10_r2_production_pair_attach_requires_local_commitment_hex(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R10-B2-P2-01: production /pair/attach must fail closed if localCommitmentHex is omitted."""
    from test_device_executor_and_routes import OWNER_A, TENANT_A, WORKSPACE_A, _FakeDeviceDb

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVICE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7104")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEYS", f"tool_gateway={('aa' * 32)},api={('bb' * 32)}")
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", "42" * 32)
    monkeypatch.setenv("AIAGENT_DEVICE_TRUSTED_EDGE_PROXY", "1")
    monkeypatch.setenv("AIAGENT_TRUSTED_PROXY_CIDRS", "172.16.0.0/12")
    db = _FakeDeviceDb()
    app = FastAPI()
    app.include_router(build_device_router(lambda: db, lambda: Scope(TENANT_A, OWNER_A, WORKSPACE_A)))
    client = TestClient(app)

    r_start = client.post(
        "/v1/devices/pair/start",
        json={"displayName": "ProdPC", "origin": "https://ai.example.com"},
    )
    assert r_start.status_code == 200
    started = r_start.json()

    sk = _Ed25519TestKey()
    pub_hex = sk.public_bytes.hex()
    r_attach = client.post(
        "/v1/devices/pair/attach",
        json={
            "pairingId": started["pairingId"],
            "pairingTokenHex": started["pairingTokenHex"],
            "publicKeyHex": pub_hex,
            "bindingDigestHex": "11" * 32,
            "signatureHex": "22" * 64,
            # localCommitmentHex intentionally omitted
        },
    )
    assert r_attach.status_code == 403
    assert r_attach.json()["detail"]["error"] == "PAIRING_BINDING_REQUIRED"
    assert r_attach.json()["detail"]["failures"] == 1


def test_r10_device_gates_canonical_mirror_identical() -> None:
    """Verify canonical `backend/device_gateway/gates.py` and packaged `aiagent_gateways/device_gates.py` match byte-for-byte."""
    backend_dir = Path(__file__).resolve().parents[1]
    canonical = backend_dir / "device_gateway" / "gates.py"
    mirror = backend_dir / "packages" / "gateways" / "src" / "aiagent_gateways" / "device_gates.py"
    assert canonical.is_file()
    assert mirror.is_file()
    canonical_bytes = canonical.read_bytes()
    mirror_bytes = mirror.read_bytes()
    assert hashlib.sha256(canonical_bytes).hexdigest() == hashlib.sha256(mirror_bytes).hexdigest()
    assert canonical_bytes == mirror_bytes
