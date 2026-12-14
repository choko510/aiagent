from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import ssl
import struct
import time
import uuid
from contextlib import contextmanager
from typing import Any

import pytest
from backend.device_gateway.agent_store import AgentPostgresDeviceStore
from backend.device_gateway.connections import HEARTBEAT_DOMAIN, ConnectionRejected, connection_proof_bytes
from backend.device_gateway.relay_rpc import build_device_relay_server
from backend.device_gateway.wss import (
    MAX_DISPATCH_BYTES,
    MAX_WSS_FRAME_BYTES,
    RECEIPT_DOMAIN,
    DeviceWss,
    InvalidFrame,
    decode_dispatch_frame,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from nacl.signing import SigningKey
from websockets.asyncio.client import connect as ws_connect


class _FakePgResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeAgentDb:
    def __init__(self) -> None:
        self.identities: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.challenges: dict[tuple[str, str, bytes], dict[str, Any]] = {}
        self.sessions: dict[tuple[str, str], dict[str, Any]] = {}

    @contextmanager
    def tx(self, *, tenant: str | None = None) -> Any:
        del tenant
        yield _FakeAgentConn(self)


class _FakeAgentConn:
    def __init__(self, db: _FakeAgentDb) -> None:
        self._db = db

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakePgResult:
        q = " ".join(sql.split())
        if q.startswith("SELECT set_config"):
            return _FakePgResult([])
        if "SELECT floor(extract(epoch from clock_timestamp()) * 1000)::bigint AS n" in q:
            return _FakePgResult([{"n": int(time.time() * 1000)}])

        if "FROM agent.device_identities WHERE tenant_id=%s AND owner_user_id=%s AND id=%s" in q:
            tid, uid, iid = params
            row = self._db.identities.get((str(tid), str(uid), str(iid)))
            return _FakePgResult([dict(row)]) if row else _FakePgResult([])

        if "SELECT i.revoked, i.emergency_stopped" in q and "JOIN agent.device_connection_sessions" in q:
            tid, uid, iid = params
            ident = self._db.identities.get((str(tid), str(uid), str(iid)))
            sess = self._db.sessions.get((str(tid), str(iid)))
            if ident is None or sess is None:
                return _FakePgResult([])
            merged = {
                **sess,
                "revoked": ident["revoked"],
                "emergency_stopped": ident["emergency_stopped"],
                "current_revocation": ident["revocation_generation"],
                "connection_generation": ident["connection_generation"],
                "authority_incarnation": ident["authority_incarnation"],
                "public_key": ident["public_key"],
                "binding_digest": ident["binding_digest"],
            }
            return _FakePgResult([merged])

        if "UPDATE agent.device_connection_sessions SET valid=false" in q:
            if "channel_digest=%s" in q:
                tid, iid, cdig = params
                sess = self._db.sessions.get((str(tid), str(iid)))
                if sess and sess["channel_digest"] == bytes(cdig):
                    sess["valid"] = False
            elif "restore_incarnation <> %s" in q:
                tid, iid, auth_inc, rev_gen = params
                sess = self._db.sessions.get((str(tid), str(iid)))
                if (
                    sess
                    and sess["valid"]
                    and (sess["restore_incarnation"] != auth_inc or sess["revocation_generation"] != rev_gen)
                ):
                    sess["valid"] = False
            else:
                tid, iid = params
                sess = self._db.sessions.get((str(tid), str(iid)))
                if sess and sess["valid"]:
                    sess["valid"] = False
            return _FakePgResult([])

        if "SELECT * FROM agent.device_connection_challenges" in q:
            tid, iid, cdig = params
            row = self._db.challenges.get((str(tid), str(iid), bytes(cdig)))
            return _FakePgResult([dict(row)]) if row else _FakePgResult([])

        if "DELETE FROM agent.device_connection_challenges" in q:
            if "expires_ms<=%s" in q:
                tid, iid, now = params
                for k in [
                    k
                    for k, v in self._db.challenges.items()
                    if k[0] == str(tid) and k[1] == str(iid) and v["expires_ms"] <= now
                ]:
                    del self._db.challenges[k]
            elif "channel_digest=%s" in q:
                tid, iid, cdig = params
                self._db.challenges.pop((str(tid), str(iid), bytes(cdig)), None)
            else:
                tid, iid = params
                for k in [k for k in self._db.challenges if k[0] == str(tid) and k[1] == str(iid)]:
                    del self._db.challenges[k]
            return _FakePgResult([])

        if "SELECT count(*) AS n FROM agent.device_connection_challenges" in q:
            tid, iid = params
            cnt = sum(1 for k in self._db.challenges if k[0] == str(tid) and k[1] == str(iid))
            return _FakePgResult([{"n": cnt}])

        if "INSERT INTO agent.device_connection_challenges" in q:
            tid, uid, iid, nonce, cdig, gen, iss, exp, rest, rev = params
            self._db.challenges[(str(tid), str(iid), bytes(cdig))] = {
                "tenant_id": str(tid),
                "owner_user_id": str(uid),
                "identity_id": str(iid),
                "nonce": bytes(nonce),
                "channel_digest": bytes(cdig),
                "generation": gen,
                "issued_ms": iss,
                "expires_ms": exp,
                "restore_incarnation": rest,
                "revocation_generation": rev,
                "used": False,
            }
            return _FakePgResult([])

        if "UPDATE agent.device_identities SET connection_generation=%s" in q:
            gen, inc, tid, uid, iid = params
            ident = self._db.identities[(str(tid), str(uid), str(iid))]
            ident["connection_generation"] = gen
            ident["authority_incarnation"] = inc
            ident["online"] = True
            ident["last_seen_at"] = dt.datetime.now(tz=dt.UTC)
            return _FakePgResult([])

        if "UPDATE agent.device_identities SET online=true" in q:
            tid, uid, iid = params
            ident = self._db.identities[(str(tid), str(uid), str(iid))]
            ident["online"] = True
            ident["last_seen_at"] = dt.datetime.now(tz=dt.UTC)
            return _FakePgResult([])

        if "UPDATE agent.device_identities SET online=false" in q:
            tid, uid, iid = params
            ident = self._db.identities[(str(tid), str(uid), str(iid))]
            ident["online"] = False
            return _FakePgResult([])

        if "INSERT INTO agent.device_connection_sessions" in q:
            tid, uid, iid, gen, tdig, cdig, exp, lhb, rest, rev = params
            self._db.sessions[(str(tid), str(iid))] = {
                "tenant_id": str(tid),
                "owner_user_id": str(uid),
                "identity_id": str(iid),
                "generation": gen,
                "token_digest": bytes(tdig),
                "channel_digest": bytes(cdig),
                "expires_ms": exp,
                "last_heartbeat_ms": lhb,
                "heartbeat_sequence": 0,
                "restore_incarnation": rest,
                "revocation_generation": rev,
                "valid": True,
            }
            return _FakePgResult([])

        if "UPDATE agent.device_connection_sessions SET last_heartbeat_ms=%s" in q:
            now, seq, tid, iid = params
            sess = self._db.sessions[(str(tid), str(iid))]
            sess["last_heartbeat_ms"] = now
            sess["heartbeat_sequence"] = seq
            return _FakePgResult([])

        if "SELECT 1 FROM agent.device_connection_sessions" in q:
            tid, iid = params
            sess = self._db.sessions.get((str(tid), str(iid)))
            return _FakePgResult([{"ok": 1}]) if (sess and sess["valid"]) else _FakePgResult([])

        if "FROM agent.device_identities di WHERE di.tenant_id=%s AND di.owner_user_id=%s AND di.device_id=%s" in q:
            tid, uid, did = params
            for (k_tid, k_uid, _k_iid), ident in self._db.identities.items():
                if k_tid == str(tid) and k_uid == str(uid) and str(ident.get("device_id")) == str(did):
                    row = {
                        "id": ident.get("id", _k_iid),
                        "revoked": ident.get("revoked", False),
                        "emergency_stopped": ident.get("emergency_stopped", False),
                        "capability_revision": ident.get("capability_revision", 0),
                        "capability_digest": ident.get("capability_digest"),
                        "connection_generation": ident.get("connection_generation", 0),
                        "device_claim_epoch": ident.get("device_claim_epoch", 1),
                        "revocation_generation": ident.get("revocation_generation", 0),
                        "authority_incarnation": ident.get("authority_incarnation", 0),
                    }
                    return _FakePgResult([row])
            return _FakePgResult([])

        if "UPDATE agent.device_identities SET advertised_capabilities=%s" in q:
            caps, rev, cap_digest, _ttl, tid, uid, did = params
            for (k_tid, k_uid, _k_iid), ident in self._db.identities.items():
                if k_tid == str(tid) and k_uid == str(uid) and str(ident.get("device_id")) == str(did):
                    ident["advertised_capabilities"] = list(caps)
                    ident["capability_revision"] = int(rev)
                    ident["capability_digest"] = cap_digest
                    ident["online"] = True
                    ident["last_seen_at"] = dt.datetime.now(tz=dt.UTC)
            return _FakePgResult([])

        raise AssertionError(f"unexpected SQL: {q}")


class DeviceDispatchError(Exception):
    pass


class DeviceOutcomeUnknown(Exception):
    pass


class _MemoryRegistry:
    def __init__(self) -> None:
        self.channels: dict[tuple[str, str, str], Any] = {}
        self.receipts: dict[tuple[str, str], dict[str, Any]] = {}

    async def register(self, tenant_id: str, owner_user_id: str, device_id: str, sender: Any) -> None:
        self.channels[(tenant_id, owner_user_id, device_id)] = sender

    async def unregister(self, tenant_id: str, owner_user_id: str, device_id: str, sender: Any = None) -> None:
        key = (tenant_id, owner_user_id, device_id)
        if sender is None or self.channels.get(key) is sender:
            self.channels.pop(key, None)

    async def get(self, tenant_id: str, owner_user_id: str, device_id: str) -> Any | None:
        return self.channels.get((tenant_id, owner_user_id, device_id))

    async def record_receipt(self, tenant_id: str, tool_intent_id: str, receipt: dict[str, Any]) -> None:
        self.receipts[(tenant_id, tool_intent_id)] = dict(receipt)

    async def lookup_receipt(
        self, tenant_id: str, owner_user_id: str, device_id: str, tool_intent_id: str
    ) -> dict[str, Any] | None:
        cached = self.receipts.get((tenant_id, tool_intent_id))
        if cached is not None:
            return dict(cached)
        chan = self.channels.get((tenant_id, owner_user_id, device_id))
        if chan is None:
            return None
        return await chan.query_receipt(tool_intent_id)

    async def dispatch_to_device(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        device_id: str,
        envelope: dict[str, Any],
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        del timeout_s
        chan = self.channels.get((tenant_id, owner_user_id, device_id))
        if chan is None:
            raise DeviceDispatchError("DEVICE_OFFLINE")
        res = await chan.send_dispatch(envelope)
        if res.get("status") != "COMPLETED":
            raise DeviceOutcomeUnknown(str(res.get("error") or "DEVICE_OUTCOME_UNKNOWN"))
        return res


def _generate_loopback_tls(tmp_path: Any) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(str(cert_path), str(key_path))
    cli_ctx = ssl.create_default_context(cafile=str(cert_path))
    cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return srv_ctx, cli_ctx


async def _rpc_call(host: str, port: int, caller: str, key: bytes, method: str, body: dict[str, Any]) -> dict[str, Any]:
    env = {
        "v": 1,
        "caller": caller,
        "ts": int(time.time() * 1000),
        "nonce": os.urandom(16).hex(),
        "method": method,
        "body": body,
    }

    def canon(obj: Any) -> bytes:
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )

    env["mac"] = hmac.new(key, canon(env), hashlib.sha256).hexdigest()
    raw = canon(env)
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(struct.pack(">I", len(raw)) + raw)
        await writer.drain()
        header = await reader.readexactly(4)
        (n,) = struct.unpack(">I", header)
        resp = json.loads(await reader.readexactly(n))
        return resp["data"]
    finally:
        writer.close()


def test_wss_frame_limit_and_self_asserted_pubkey_rejected() -> None:
    assert MAX_WSS_FRAME_BYTES >= MAX_DISPATCH_BYTES + 4096
    bad = json.dumps(
        {
            "version": "1.2",
            "kind": "DISPATCH_RESULT",
            "dispatchId": "d-1",
            "toolIntentId": "i-1",
            "status": "COMPLETED",
            "receipt": "r-1",
            "publicKeyHex": "a" * 64,
        }
    )
    with pytest.raises(InvalidFrame):
        decode_dispatch_frame(bad)


def test_wss_agent_store_live_signed_dispatch_large_frame_and_disconnect(tmp_path: Any) -> None:
    tenant_id = str(uuid.uuid4())
    owner_id = str(uuid.uuid4())
    ident_id = str(uuid.uuid4())
    device_id = str(uuid.uuid4())
    signing = SigningKey.generate()
    pub_bytes = bytes(signing.verify_key)
    binding_digest = secrets.token_bytes(32)

    db = _FakeAgentDb()
    db.identities[(tenant_id, owner_id, ident_id)] = {
        "tenant_id": tenant_id,
        "id": ident_id,
        "owner_user_id": owner_id,
        "device_id": device_id,
        "public_key": pub_bytes,
        "binding_digest": binding_digest,
        "connection_generation": 0,
        "revocation_generation": 0,
        "authority_incarnation": 0,
        "online": False,
        "revoked": False,
        "emergency_stopped": False,
    }

    store = AgentPostgresDeviceStore(db, restore_incarnation=0)
    registry = _MemoryRegistry()
    gateway = DeviceWss(store, dispatcher=registry, require_signed_receipt=True)
    srv_tls, cli_tls = _generate_loopback_tls(tmp_path)
    rpc_key = secrets.token_bytes(32)

    async def _run() -> None:
        rpc_srv = build_device_relay_server({"tool_gateway": rpc_key}, "tcp:127.0.0.1:0", registry)
        await rpc_srv.start()
        try:
            async with gateway.listen("127.0.0.1", 0, srv_tls, development_only=True) as ws_srv:
                ws_port = ws_srv.sockets[0].getsockname()[1]

                async def _device_client() -> None:
                    async with ws_connect(
                        f"wss://127.0.0.1:{ws_port}/v1/device/connect",
                        ssl=cli_tls,
                        subprotocols=["aiagent-device.v1"],
                        proxy=None,
                    ) as sock:
                        await sock.send(
                            json.dumps(
                                {
                                    "version": "1.2",
                                    "kind": "HELLO",
                                    "tenantId": tenant_id,
                                    "ownerId": owner_id,
                                    "identityId": ident_id,
                                }
                            )
                        )
                        chal = json.loads(await sock.recv())
                        msg = connection_proof_bytes(
                            binding_digest,
                            pub_bytes,
                            bytes.fromhex(chal["nonce"]),
                            bytes.fromhex(chal["channelDigest"]),
                            int(chal["generation"]),
                            int(chal["issuedMs"]),
                            int(chal["expiresMs"]),
                        )
                        sig = signing.sign(msg).signature
                        await sock.send(json.dumps({"version": "1.2", "kind": "PROOF", "signature": sig.hex()}))
                        accepted = json.loads(await sock.recv())
                        assert accepted["kind"] == "ACCEPTED"

                        # Send a signed heartbeat
                        hb_msg = (
                            HEARTBEAT_DOMAIN
                            + binding_digest
                            + pub_bytes
                            + bytes.fromhex(chal["channelDigest"])
                            + int(accepted["generation"]).to_bytes(8, "big")
                            + (1).to_bytes(8, "big")
                        )
                        hb_sig = signing.sign(hb_msg).signature
                        await sock.send(
                            json.dumps(
                                {
                                    "version": "1.2",
                                    "kind": "HEARTBEAT",
                                    "generation": accepted["generation"],
                                    "sequence": "1",
                                    "signature": hb_sig.hex(),
                                }
                            )
                        )
                        ack = json.loads(await sock.recv())
                        assert ack["kind"] == "HEARTBEAT_ACK"

                        # Receive DISPATCH from RPC relay and reply with > 8192 byte payload + signed receipt
                        disp = json.loads(await sock.recv())
                        assert disp["kind"] == "DISPATCH"
                        large_result = {"windows": ["win-" + ("x" * 12000)]}
                        rec_id = "devrec-live-1"
                        rec_payload = json.dumps(
                            {
                                "version": "1.0",
                                "dispatchId": disp["dispatchId"],
                                "toolIntentId": disp["toolIntentId"],
                                "deviceId": device_id,
                                "tenantId": tenant_id,
                                "ownerUserId": owner_id,
                                "operation": str(disp.get("operation") or "desktop_enumerate_windows"),
                                "argsSha256": str(disp.get("argsSha256") or ("a" * 64)),
                                "status": "COMPLETED",
                                "receipt": rec_id,
                            },
                            separators=(",", ":"),
                        )
                        rec_sig = signing.sign(RECEIPT_DOMAIN + rec_payload.encode("utf-8")).signature
                        reply = json.dumps(
                            {
                                "version": "1.2",
                                "kind": "DISPATCH_RESULT",
                                "dispatchId": disp["dispatchId"],
                                "toolIntentId": disp["toolIntentId"],
                                "status": "COMPLETED",
                                "receipt": rec_id,
                                "receiptPayload": rec_payload,
                                "receiptSignatureHex": rec_sig.hex(),
                                "result": large_result,
                            }
                        )
                        assert len(reply.encode("utf-8")) > 8192
                        await sock.send(reply)

                        # Second dispatch: send forged signature from a different key -> must resolve UNKNOWN
                        wrong_signing = SigningKey.generate()
                        disp2 = json.loads(await sock.recv())
                        rec_payload2 = json.dumps(
                            {
                                "version": "1.0",
                                "dispatchId": disp2["dispatchId"],
                                "toolIntentId": disp2["toolIntentId"],
                                "deviceId": device_id,
                                "tenantId": tenant_id,
                                "ownerUserId": owner_id,
                                "operation": str(disp2.get("operation") or "desktop_enumerate_windows"),
                                "argsSha256": str(disp2.get("argsSha256") or ("a" * 64)),
                                "status": "COMPLETED",
                                "receipt": "devrec-forged",
                            },
                            separators=(",", ":"),
                        )
                        forged_sig = wrong_signing.sign(RECEIPT_DOMAIN + rec_payload2.encode("utf-8")).signature
                        await sock.send(
                            json.dumps(
                                {
                                    "version": "1.2",
                                    "kind": "DISPATCH_RESULT",
                                    "dispatchId": disp2["dispatchId"],
                                    "toolIntentId": disp2["toolIntentId"],
                                    "status": "COMPLETED",
                                    "receipt": "devrec-forged",
                                    "receiptPayload": rec_payload2,
                                    "receiptSignatureHex": forged_sig.hex(),
                                }
                            )
                        )
                        await asyncio.sleep(0.05)

                client_task = asyncio.create_task(_device_client())
                # Wait for registration in WSS server
                for _ in range(50):
                    if await registry.get(tenant_id, owner_id, device_id) is not None:
                        break
                    await asyncio.sleep(0.02)

                ident_row = db.identities[(tenant_id, owner_id, ident_id)]
                assert ident_row["online"] is True
                assert ident_row["connection_generation"] == 1
                assert ident_row["last_seen_at"] is not None

                # Dispatch 1 over HMAC RPC -> succeeds with > 8192 byte payload
                r1 = await _rpc_call(
                    "127.0.0.1",
                    rpc_srv.port,
                    "tool_gateway",
                    rpc_key,
                    "device.dispatch",
                    {
                        "tenantId": tenant_id,
                        "ownerUserId": owner_id,
                        "deviceId": device_id,
                        "envelope": {
                            "dispatchId": "d-live-1",
                            "toolIntentId": "i-live-1",
                            "operation": "desktop_enumerate_windows",
                        },
                    },
                )
                assert r1["outcome"] == "COMPLETED"
                assert r1["response"]["receipt"] == "devrec-live-1"

                # Dispatch 2 with forged receipt signature -> rejected as UNKNOWN
                r2 = await _rpc_call(
                    "127.0.0.1",
                    rpc_srv.port,
                    "tool_gateway",
                    rpc_key,
                    "device.dispatch",
                    {
                        "tenantId": tenant_id,
                        "ownerUserId": owner_id,
                        "deviceId": device_id,
                        "envelope": {
                            "dispatchId": "d-live-2",
                            "toolIntentId": "i-live-2",
                            "operation": "desktop_enumerate_windows",
                        },
                    },
                )
                assert r2["outcome"] == "UNKNOWN"
                assert r2["error"] == "DEVICE_RECEIPT_SIGNATURE_INVALID"

                await client_task
                await asyncio.sleep(0.05)
                assert db.identities[(tenant_id, owner_id, ident_id)]["online"] is False
                assert db.sessions[(tenant_id, ident_id)]["valid"] is False

                # Cross-owner or emergency-stopped device cannot authenticate
                with pytest.raises(ConnectionRejected):
                    store.challenge(
                        tenant_id,
                        str(uuid.uuid4()),
                        uuid.UUID(ident_id),
                        __import__(
                            "backend.device_gateway.connections", fromlist=["ConnectionChannel"]
                        ).ConnectionChannel(),
                    )
                db.identities[(tenant_id, owner_id, ident_id)]["emergency_stopped"] = True
                with pytest.raises(ConnectionRejected):
                    store.challenge(
                        tenant_id,
                        owner_id,
                        uuid.UUID(ident_id),
                        __import__(
                            "backend.device_gateway.connections", fromlist=["ConnectionChannel"]
                        ).ConnectionChannel(),
                    )
        finally:
            await rpc_srv.close()

    asyncio.run(_run())


def test_r2_a2_wss_receipt_lookup_preserves_signed_envelope_when_cache_empty(tmp_path: Any) -> None:
    tenant_id = str(uuid.uuid4())
    owner_id = str(uuid.uuid4())
    ident_id = str(uuid.uuid4())
    device_id = str(uuid.uuid4())
    signing = SigningKey.generate()
    wrong_signing = SigningKey.generate()
    pub_bytes = bytes(signing.verify_key)
    binding_digest = secrets.token_bytes(32)
    args_sha = hashlib.sha256(b'{"deviceId":"d"}').hexdigest()

    db = _FakeAgentDb()
    db.identities[(tenant_id, owner_id, ident_id)] = {
        "tenant_id": tenant_id,
        "id": ident_id,
        "owner_user_id": owner_id,
        "device_id": device_id,
        "public_key": pub_bytes,
        "binding_digest": binding_digest,
        "connection_generation": 0,
        "revocation_generation": 0,
        "authority_incarnation": 0,
        "online": False,
        "revoked": False,
        "emergency_stopped": False,
    }
    store = AgentPostgresDeviceStore(db, restore_incarnation=0)
    registry = _MemoryRegistry()
    gateway = DeviceWss(store, dispatcher=registry, require_signed_receipt=True)
    srv_tls, cli_tls = _generate_loopback_tls(tmp_path)
    rpc_key = secrets.token_bytes(32)

    async def _run() -> None:
        rpc_srv = build_device_relay_server({"tool_gateway": rpc_key}, "tcp:127.0.0.1:0", registry)
        await rpc_srv.start()
        try:
            async with gateway.listen("127.0.0.1", 0, srv_tls, development_only=True) as ws_srv:
                ws_port = ws_srv.sockets[0].getsockname()[1]

                async def _device_client() -> None:
                    async with ws_connect(
                        f"wss://127.0.0.1:{ws_port}/v1/device/connect",
                        ssl=cli_tls,
                        subprotocols=["aiagent-device.v1"],
                        proxy=None,
                    ) as sock:
                        await sock.send(
                            json.dumps(
                                {
                                    "version": "1.2",
                                    "kind": "HELLO",
                                    "tenantId": tenant_id,
                                    "ownerId": owner_id,
                                    "identityId": ident_id,
                                }
                            )
                        )
                        chal = json.loads(await sock.recv())
                        msg = connection_proof_bytes(
                            binding_digest,
                            pub_bytes,
                            bytes.fromhex(chal["nonce"]),
                            bytes.fromhex(chal["channelDigest"]),
                            int(chal["generation"]),
                            int(chal["issuedMs"]),
                            int(chal["expiresMs"]),
                        )
                        sig = signing.sign(msg).signature
                        await sock.send(json.dumps({"version": "1.2", "kind": "PROOF", "signature": sig.hex()}))
                        accepted = json.loads(await sock.recv())
                        assert accepted["kind"] == "ACCEPTED"

                        # 1) First RECEIPT_QUERY -> genuine signed RECEIPT_RESULT
                        q1 = json.loads(await sock.recv())
                        assert q1["kind"] == "RECEIPT_QUERY"
                        pl1 = json.dumps(
                            {
                                "version": "1.0",
                                "dispatchId": "disp-wss-1",
                                "toolIntentId": q1["toolIntentId"],
                                "deviceId": device_id,
                                "tenantId": tenant_id,
                                "ownerUserId": owner_id,
                                "operation": "desktop_enumerate_windows",
                                "argsSha256": args_sha,
                                "status": "COMPLETED",
                                "receipt": "devrec-wss-ok",
                            },
                            separators=(",", ":"),
                        )
                        sig1 = signing.sign(RECEIPT_DOMAIN + pl1.encode("utf-8")).signature
                        await sock.send(
                            json.dumps(
                                {
                                    "version": "1.2",
                                    "kind": "RECEIPT_RESULT",
                                    "toolIntentId": q1["toolIntentId"],
                                    "sent": True,
                                    "status": "COMPLETED",
                                    "receipt": "devrec-wss-ok",
                                    "receiptPayload": pl1,
                                    "receiptSignatureHex": sig1.hex(),
                                }
                            )
                        )

                        # 2) Second RECEIPT_QUERY -> forged signer
                        q2 = json.loads(await sock.recv())
                        assert q2["kind"] == "RECEIPT_QUERY"
                        pl2 = json.dumps(
                            {
                                "version": "1.0",
                                "dispatchId": "disp-wss-2",
                                "toolIntentId": q2["toolIntentId"],
                                "deviceId": device_id,
                                "tenantId": tenant_id,
                                "ownerUserId": owner_id,
                                "operation": "desktop_enumerate_windows",
                                "argsSha256": args_sha,
                                "status": "COMPLETED",
                                "receipt": "devrec-wss-bad",
                            },
                            separators=(",", ":"),
                        )
                        sig2 = wrong_signing.sign(RECEIPT_DOMAIN + pl2.encode("utf-8")).signature
                        await sock.send(
                            json.dumps(
                                {
                                    "version": "1.2",
                                    "kind": "RECEIPT_RESULT",
                                    "toolIntentId": q2["toolIntentId"],
                                    "sent": True,
                                    "status": "COMPLETED",
                                    "receipt": "devrec-wss-bad",
                                    "receiptPayload": pl2,
                                    "receiptSignatureHex": sig2.hex(),
                                }
                            )
                        )
                        await asyncio.sleep(0.05)

                client_task = asyncio.create_task(_device_client())
                for _ in range(50):
                    if await registry.get(tenant_id, owner_id, device_id) is not None:
                        break
                    await asyncio.sleep(0.02)

                # Cache intentionally empty -> must query over WSS and return full signed envelope
                res_ok = await _rpc_call(
                    "127.0.0.1",
                    rpc_srv.port,
                    "tool_gateway",
                    rpc_key,
                    "device.lookup_receipt",
                    {"tenantId": tenant_id, "ownerUserId": owner_id, "deviceId": device_id, "toolIntentId": "int-1"},
                )
                entry = res_ok["receipt"]
                assert isinstance(entry, dict)
                assert entry["receipt"] == "devrec-wss-ok"
                assert entry["dispatchId"] == "disp-wss-1"
                assert (
                    isinstance(entry["receiptPayload"], str) and "desktop_enumerate_windows" in entry["receiptPayload"]
                )
                assert isinstance(entry["receiptSignatureHex"], str) and len(entry["receiptSignatureHex"]) == 128

                # Forged signature over WSS RECEIPT_RESULT MUST NOT be returned as found
                registry.receipts.clear()
                res_bad = await _rpc_call(
                    "127.0.0.1",
                    rpc_srv.port,
                    "tool_gateway",
                    rpc_key,
                    "device.lookup_receipt",
                    {"tenantId": tenant_id, "ownerUserId": owner_id, "deviceId": device_id, "toolIntentId": "int-2"},
                )
                assert res_bad["receipt"] is None

                await client_task
        finally:
            await rpc_srv.close()

    asyncio.run(_run())
