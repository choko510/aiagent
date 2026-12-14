"""Authenticated Device Gateway WSS handler (Direct TLS or verified trusted L7 edge hop)."""

from __future__ import annotations

import asyncio
import contextlib
import importlib.resources
import ipaddress
import json
import logging
import ssl
import uuid
from typing import Any, Protocol

import psycopg
from jsonschema import Draft202012Validator
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.signing import VerifyKey
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from .connections import ConnectionChannel, ConnectionRejected, ConnectionService
from .gates import IpNetwork, emit_audit_log, parse_trusted_proxy_cidrs
from .pairing import PairingRejected, PairingService

MAX_BYTES = 8192
MAX_DISPATCH_BYTES = 65536
MAX_WSS_FRAME_BYTES = MAX_DISPATCH_BYTES + 4096
RECEIPT_DOMAIN = b"aiagent-device-receipt-v1\0"
_SCHEMA_PACKAGE = f"{__package__}.schemas" if __package__ else "device_gateway.schemas"
_SCHEMA_FILES = importlib.resources.files(_SCHEMA_PACKAGE)
SCHEMA = json.loads((_SCHEMA_FILES / "device-connection-v1.schema.json").read_text(encoding="utf-8"))
Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = Draft202012Validator(SCHEMA)
PAIRING_SCHEMA = json.loads((_SCHEMA_FILES / "device-pairing-v3.schema.json").read_text(encoding="utf-8"))
Draft202012Validator.check_schema(PAIRING_SCHEMA)
PAIRING_VALIDATOR = Draft202012Validator(PAIRING_SCHEMA)
_LOGGER = logging.getLogger("aiagent.device-wss")
_LOGGER.setLevel(logging.WARNING)


class InvalidFrame(Exception):
    pass


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidFrame()
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise InvalidFrame()


def decode_frame(raw: str | bytes, expected: str, *, pairing: bool = False) -> dict[str, Any]:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_BYTES:
        raise InvalidFrame()
    try:
        data = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise InvalidFrame() from exc
    validator = PAIRING_VALIDATOR if pairing else VALIDATOR
    if not isinstance(data, dict) or data.get("kind") != expected or not validator.is_valid(data):
        raise InvalidFrame()
    if any(isinstance(value, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in value) for value in data.values()):
        raise InvalidFrame()
    for key in ("generation", "sequence", "issuedMs", "expiresMs"):
        if key in data and int(data[key]) > 2**63 - 1:
            raise InvalidFrame()
    return data


async def _read(socket: ServerConnection, expected: str) -> dict[str, Any]:
    return decode_frame(await asyncio.wait_for(socket.recv(), timeout=15), expected)


async def _send(socket: ServerConnection, payload: dict[str, Any]) -> None:
    # The same schema governs outgoing frames; never emit secrets via diagnostics.
    if not VALIDATOR.is_valid(payload):
        raise InvalidFrame()
    await asyncio.wait_for(socket.send(json.dumps(payload, separators=(",", ":"))), timeout=15)


class DeviceDispatcherPort(Protocol):
    async def register(self, tenant_id: str, owner_user_id: str, device_id: str, sender: Any) -> None: ...
    async def unregister(self, tenant_id: str, owner_user_id: str, device_id: str, sender: Any = None) -> None: ...
    async def record_receipt(self, tenant_id: str, tool_intent_id: str, receipt: dict[str, Any]) -> None: ...


def decode_dispatch_frame(raw: str | bytes) -> dict[str, Any]:
    """Validate an incoming frame when an authenticated dispatch channel is active."""
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_DISPATCH_BYTES:
        raise InvalidFrame()
    try:
        data = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise InvalidFrame() from exc
    if not isinstance(data, dict):
        raise InvalidFrame()
    kind = data.get("kind")
    if kind == "HEARTBEAT":
        return decode_frame(raw, "HEARTBEAT")
    if "publicKey" in data or "publicKeyHex" in data:
        raise InvalidFrame()
    if data.get("version") != "1.2" or kind not in (
        "DISPATCH_RESULT",
        "RECEIPT_RESULT",
        "CAPABILITY_UPDATE",
        "CONTROL",
    ):
        raise InvalidFrame()
    for val in data.values():
        if isinstance(val, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            raise InvalidFrame()
    if kind == "CAPABILITY_UPDATE":
        if len(raw.encode("utf-8")) > MAX_BYTES:
            raise InvalidFrame()
        if set(data.keys()) != {"version", "kind", "revision", "capabilities"}:
            raise InvalidFrame()
        rev_raw = data.get("revision")
        if (
            not isinstance(rev_raw, str)
            or not 1 <= len(rev_raw) <= 20
            or not rev_raw.isascii()
            or not rev_raw.isdigit()
            or (rev_raw != "0" and rev_raw.startswith("0"))
            or int(rev_raw) > 2**63 - 1
        ):
            raise InvalidFrame()
        caps = data.get("capabilities")
        if not isinstance(caps, list) or len(caps) > 32:
            raise InvalidFrame()
        for cap in caps:
            if (
                not isinstance(cap, str)
                or not 1 <= len(cap) <= 64
                or any(not (ch.isascii() and (ch.isalnum() or ch in " _.-")) for ch in cap)
            ):
                raise InvalidFrame()
        return data
    if kind == "CONTROL":
        if len(raw.encode("utf-8")) > MAX_BYTES:
            raise InvalidFrame()
        if set(data.keys()) != {"version", "kind", "action"}:
            raise InvalidFrame()
        if data.get("action") not in ("STOP", "REVOKE", "PAUSE", "DISCONNECT"):
            raise InvalidFrame()
        return data
    if "receiptPayload" in data and (not isinstance(data["receiptPayload"], str) or len(data["receiptPayload"]) > 8192):
        raise InvalidFrame()
    if "receiptSignatureHex" in data:
        sig_hex = data["receiptSignatureHex"]
        if not isinstance(sig_hex, str) or len(sig_hex) != 128 or any(ch not in "0123456789abcdef" for ch in sig_hex):
            raise InvalidFrame()
    if kind == "DISPATCH_RESULT":
        dispatch_id = data.get("dispatchId")
        status = data.get("status")
        if not isinstance(dispatch_id, str) or not 1 <= len(dispatch_id) <= 128:
            raise InvalidFrame()
        if status not in ("COMPLETED", "REJECTED_PRE_SEND", "UNKNOWN", "FAILED"):
            raise InvalidFrame()
    else:
        intent_id = data.get("toolIntentId")
        if not isinstance(intent_id, str) or not 1 <= len(intent_id) <= 128:
            raise InvalidFrame()
    return data


def verify_signed_receipt_frame(
    public_key: bytes,
    frame: dict[str, Any],
    *,
    bound_tenant: str,
    bound_owner: str,
    bound_device_id: str,
) -> tuple[bool, str]:
    """Verify Ed25519 receipt signature strictly against DB-persisted `public_key`."""
    payload_raw = frame.get("receiptPayload")
    sig_hex = frame.get("receiptSignatureHex")
    if not isinstance(payload_raw, str) or not isinstance(sig_hex, str):
        return False, "DEVICE_RECEIPT_SIGNATURE_MISSING"
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        if len(sig_bytes) != 64:
            return False, "DEVICE_RECEIPT_SIGNATURE_INVALID"
        VerifyKey(public_key).verify(RECEIPT_DOMAIN + payload_raw.encode("utf-8"), sig_bytes)
        parsed = json.loads(payload_raw, object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except (ValueError, BadSignatureError, CryptoError, InvalidFrame):
        return False, "DEVICE_RECEIPT_SIGNATURE_INVALID"
    if not isinstance(parsed, dict) or parsed.get("version") != "1.0":
        return False, "DEVICE_RECEIPT_MISMATCH"
    if (
        parsed.get("tenantId") != bound_tenant
        or parsed.get("ownerUserId") != bound_owner
        or parsed.get("deviceId") != bound_device_id
        or parsed.get("toolIntentId") != frame.get("toolIntentId")
        or parsed.get("receipt") != frame.get("receipt")
    ):
        return False, "DEVICE_RECEIPT_MISMATCH"
    if frame.get("kind") == "DISPATCH_RESULT" and (
        parsed.get("dispatchId") != frame.get("dispatchId") or parsed.get("status") != frame.get("status")
    ):
        return False, "DEVICE_RECEIPT_MISMATCH"
    args_sha = parsed.get("argsSha256")
    if (
        parsed.get("status") != "COMPLETED"
        or not isinstance(parsed.get("dispatchId"), str)
        or not parsed["dispatchId"]
        or (frame.get("dispatchId") is not None and parsed["dispatchId"] != frame.get("dispatchId"))
        or not isinstance(parsed.get("operation"), str)
        or not parsed["operation"]
        or not isinstance(args_sha, str)
        or len(args_sha) != 64
        or any(ch not in "0123456789abcdef" for ch in args_sha)
    ):
        return False, "DEVICE_RECEIPT_MISMATCH"
    return True, "ok"


class DeviceWssChannel:
    """Thread-safe/async bidirectional dispatch bridge over an authenticated `ServerConnection`."""

    def __init__(self, socket: ServerConnection, send_lock: asyncio.Lock) -> None:
        self._socket = socket
        self._send_lock = send_lock
        self._pending_dispatch: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._pending_receipt: dict[str, asyncio.Future[dict[str, Any] | None]] = {}
        self._closed = False

    async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        dispatch_id = str(payload.get("dispatchId") or "")
        if self._closed or not dispatch_id:
            raise ConnectionError("dispatch channel unavailable")
        frame = {"version": "1.2", "kind": "DISPATCH", **payload}
        encoded = json.dumps(frame, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > MAX_DISPATCH_BYTES:
            raise InvalidFrame()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_dispatch[dispatch_id] = fut
        try:
            async with self._send_lock:
                if self._closed:
                    raise ConnectionError("dispatch channel closed")
                await asyncio.wait_for(self._socket.send(encoded), timeout=15)
            return await asyncio.wait_for(fut, timeout=15)
        finally:
            self._pending_dispatch.pop(dispatch_id, None)

    async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None:
        if self._closed or not tool_intent_id:
            return None
        frame = {"version": "1.2", "kind": "RECEIPT_QUERY", "toolIntentId": tool_intent_id}
        encoded = json.dumps(frame, separators=(",", ":"))
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any] | None] = loop.create_future()
        self._pending_receipt[tool_intent_id] = fut
        try:
            async with self._send_lock:
                if self._closed:
                    return None
                await asyncio.wait_for(self._socket.send(encoded), timeout=5)
            return await asyncio.wait_for(fut, timeout=5)
        finally:
            self._pending_receipt.pop(tool_intent_id, None)

    def resolve_dispatch(self, frame: dict[str, Any]) -> None:
        dispatch_id = str(frame.get("dispatchId") or "")
        fut = self._pending_dispatch.get(dispatch_id)
        if fut is not None and not fut.done():
            fut.set_result(frame)

    def resolve_receipt(self, frame: dict[str, Any]) -> None:
        intent_id = str(frame.get("toolIntentId") or "")
        fut = self._pending_receipt.get(intent_id)
        if fut is not None and not fut.done():
            receipt = frame.get("receipt")
            if frame.get("sent") is True and isinstance(receipt, str) and receipt.strip():
                envelope: dict[str, Any] = {
                    "sent": True,
                    "status": str(frame.get("status") or "COMPLETED"),
                    "receipt": receipt,
                    "toolIntentId": intent_id,
                }
                for opt_key in (
                    "dispatchId",
                    "ownerUserId",
                    "deviceId",
                    "receiptPayload",
                    "receiptSignatureHex",
                ):
                    if isinstance(frame.get(opt_key), str) and frame[opt_key]:
                        envelope[opt_key] = frame[opt_key]
                fut.set_result(envelope)
            else:
                fut.set_result(None)

    def abort_pending(self, exc: Exception) -> None:
        self._closed = True
        for fut in self._pending_dispatch.values():
            if not fut.done():
                fut.set_exception(exc)
        for receipt_fut in self._pending_receipt.values():
            if not receipt_fut.done():
                receipt_fut.set_result(None)

    async def send_capability_ack(self, revision: str) -> None:
        if self._closed:
            return
        frame = {"version": "1.2", "kind": "CAPABILITY_ACK", "revision": revision}
        encoded = json.dumps(frame, separators=(",", ":"))
        async with self._send_lock:
            if not self._closed:
                await asyncio.wait_for(self._socket.send(encoded), timeout=5)

    async def send_control(self, action: str) -> bool:
        if action not in ("STOP", "REVOKE", "PAUSE"):
            raise ValueError("invalid control action")
        if self._closed:
            return False
        frame = {"version": "1.2", "kind": "CONTROL", "action": action}
        encoded = json.dumps(frame, separators=(",", ":"))
        sent = False
        async with self._send_lock:
            if self._closed:
                return False
            try:
                await asyncio.wait_for(self._socket.send(encoded), timeout=5)
                sent = True
            except (ConnectionClosed, TimeoutError, OSError):
                sent = False
        if not sent:
            await self.close("DEVICE_CONTROL_SEND_FAILED")
            return False
        if action in ("STOP", "REVOKE"):
            await self.close(f"DEVICE_{action}")
        return True

    async def close(self, reason: str = "DEVICE_STOPPED_OR_REVOKED") -> None:
        self.abort_pending(ConnectionError(reason))
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._socket.close(code=1008, reason=reason[:100]), timeout=2.0)


class DeviceWss:
    def __init__(
        self,
        service: ConnectionService | Any,
        pairing: PairingService | None = None,
        *,
        max_connections: int = 32,
        dispatcher: DeviceDispatcherPort | None = None,
        require_signed_receipt: bool = False,
        recv_timeout_s: float = 15.0,
        trusted_edge_proxy: bool = False,
        trusted_proxy_cidrs: str | list[str] | tuple[str, ...] = (),
        attestation_guard: Any = None,
    ) -> None:
        if type(max_connections) is not int or not 1 <= max_connections <= 256:
            raise ValueError("invalid connection limit")
        if not 1.0 <= float(recv_timeout_s) <= 120.0:
            raise ValueError("invalid recv timeout")
        networks: tuple[IpNetwork, ...] = parse_trusted_proxy_cidrs(trusted_proxy_cidrs)
        if trusted_edge_proxy and not networks:
            raise ValueError("trusted_edge_proxy requires non-empty valid trusted_proxy_cidrs")
        self._service = service
        self._pairing = pairing
        self._dispatcher = dispatcher
        self._require_signed_receipt = require_signed_receipt
        self._recv_timeout_s = float(recv_timeout_s)
        self._trusted_edge_proxy = bool(trusted_edge_proxy)
        self._trusted_proxy_networks = networks
        self._slots = asyncio.Semaphore(max_connections)
        self._attestation_guard = attestation_guard

    def _is_transport_authenticated(self, socket: ServerConnection) -> tuple[bool, str]:
        """Verify either direct TLS or an explicitly trusted L7 edge proxy hop."""
        if socket.transport is not None and socket.transport.get_extra_info("ssl_object") is not None:
            return True, "direct_tls"
        if not self._trusted_edge_proxy or not self._trusted_proxy_networks:
            return False, "TLS_REQUIRED"
        if socket.request is None:
            return False, "MISSING_REQUEST_HEADERS"
        peer = getattr(socket, "remote_address", None)
        if peer is None and socket.transport is not None:
            peer = socket.transport.get_extra_info("peername")
        peer_host = peer[0] if isinstance(peer, (tuple, list)) and peer else None
        if not isinstance(peer_host, str) or not peer_host:
            return False, "UNTRUSTED_PROXY_PEER"
        try:
            addr = ipaddress.ip_address(peer_host)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
        except ValueError:
            return False, "UNTRUSTED_PROXY_PEER"
        if not any(addr in net for net in self._trusted_proxy_networks):
            return False, "UNTRUSTED_PROXY_PEER"
        headers = socket.request.headers
        raw_protos: list[str] = []
        get_all = getattr(headers, "get_all", None)
        if callable(get_all):
            raw_protos = [str(v) for v in get_all("X-Forwarded-Proto")]
        else:
            val = headers.get("X-Forwarded-Proto")
            if val is not None:
                raw_protos = [str(val)]
        # Flatten comma-separated values and require strictly "https"
        proto_tokens = [tok.strip().lower() for item in raw_protos for tok in item.split(",") if tok.strip()]
        if len(proto_tokens) != 1 or proto_tokens[0] != "https":
            return False, "INVALID_FORWARDED_PROTO"
        return True, "trusted_edge_proxy"

    async def _pair(self, socket: ServerConnection) -> None:
        if self._pairing is None:
            raise InvalidFrame()
        frame = decode_frame(await asyncio.wait_for(socket.recv(), timeout=15), "ATTACH", pairing=True)
        tenant, owner = frame["tenantId"], frame["ownerId"]
        request_id = uuid.UUID(frame["pairingId"])
        token = bytes.fromhex(frame["token"])
        code = await asyncio.to_thread(
            self._pairing.attach,
            tenant,
            owner,
            request_id,
            token,
            bytes.fromhex(frame["publicKey"]),
            bytes.fromhex(frame["bindingDigest"]),
            bytes.fromhex(frame["signature"]),
            bytes.fromhex(frame["localCommitment"]),
        )
        del frame
        response = {
            "version": "3.0",
            "kind": "CODE",
            "code": code.code,
            "publicKeySha256": code.public_key_sha256,
            "bindingDigest": code.binding_digest.hex(),
        }
        if not PAIRING_VALIDATOR.is_valid(response):
            raise InvalidFrame()
        await asyncio.wait_for(socket.send(json.dumps(response, separators=(",", ":"))), timeout=15)
        # The authenticated owner must approve separately; the socket cannot do so.
        decode_frame(await asyncio.wait_for(socket.recv(), timeout=120), "CONSUME", pairing=True)
        identity_id, device_id = await asyncio.to_thread(self._pairing.consume, tenant, owner, request_id, token)
        response = {"version": "3.0", "kind": "PAIRED", "identityId": str(identity_id), "deviceId": str(device_id)}
        if not PAIRING_VALIDATOR.is_valid(response):
            raise InvalidFrame()
        await asyncio.wait_for(socket.send(json.dumps(response, separators=(",", ":"))), timeout=15)
        await socket.close(code=1000)

    async def handler(self, socket: ServerConnection) -> None:
        # No await between the availability check and acquire: positive permits
        # are acquired immediately in this event loop, without a waiter queue.
        if self._slots.locked():
            await socket.close(code=1013)
            return
        await self._slots.acquire()
        try:
            await self._handle(socket)
        finally:
            self._slots.release()

    async def _handle(self, socket: ServerConnection) -> None:
        channel = ConnectionChannel()
        tenant = owner = None
        identity = None
        device_id_str: str | None = None
        wss_channel: DeviceWssChannel | None = None
        db_bound = False
        try:
            if self._attestation_guard is not None:
                att_res = self._attestation_guard.check()
                if not att_res.ok:
                    emit_audit_log(
                        _LOGGER,
                        "device_wss_attestation_rejected",
                        level=logging.WARNING,
                        reason=att_res.reason,
                    )
                    await socket.close(code=1008, reason=f"ATTESTATION_INVALID:{att_res.reason}"[:100])
                    return
            transport_ok, transport_mode = self._is_transport_authenticated(socket)
            if not transport_ok or socket.subprotocol != "aiagent-device.v1" or socket.request is None:
                emit_audit_log(
                    _LOGGER,
                    "device_wss_transport_rejected",
                    level=logging.WARNING,
                    reason=transport_mode if not transport_ok else "INVALID_SUBPROTOCOL_OR_REQUEST",
                )
                raise InvalidFrame()
            if socket.request.path == "/v1/device/pair":
                await self._pair(socket)
                return
            if socket.request.path != "/v1/device/connect":
                raise InvalidFrame()
            hello = await _read(socket, "HELLO")
            tenant, owner, identity = hello["tenantId"], hello["ownerId"], uuid.UUID(hello["identityId"])
            challenge = await asyncio.to_thread(self._service.challenge, tenant, owner, identity, channel)
            db_bound = True
            await _send(
                socket,
                {
                    "version": "1.2",
                    "kind": "CHALLENGE",
                    "nonce": challenge.nonce.hex(),
                    "channelDigest": challenge.channel_digest.hex(),
                    "generation": str(challenge.generation),
                    "issuedMs": str(challenge.issued_ms),
                    "expiresMs": str(challenge.expires_ms),
                },
            )
            proof = await _read(socket, "PROOF")
            session = await asyncio.to_thread(
                self._service.authenticate, tenant, owner, identity, channel, bytes.fromhex(proof["signature"])
            )
            await _send(
                socket,
                {
                    "version": "1.2",
                    "kind": "ACCEPTED",
                    "generation": str(session.generation),
                    "expiresMs": str(session.expires_ms),
                },
            )
            emit_audit_log(
                _LOGGER,
                "device_wss_authenticated",
                tenant_id=tenant,
                owner_user_id=owner,
                identity_id=str(identity),
                generation=session.generation,
                transport_mode=transport_mode,
            )
            sequence = 0
            if self._dispatcher is None:
                while True:
                    heartbeat = await _read(socket, "HEARTBEAT")
                    next_sequence = int(heartbeat["sequence"])
                    if int(heartbeat["generation"]) != session.generation or next_sequence != sequence + 1:
                        raise InvalidFrame()
                    await asyncio.to_thread(
                        self._service.signed_heartbeat,
                        tenant,
                        owner,
                        identity,
                        channel,
                        session.generation,
                        session.token,
                        next_sequence,
                        bytes.fromhex(heartbeat["signature"]),
                    )
                    sequence = next_sequence
                    await _send(
                        socket,
                        {
                            "version": "1.2",
                            "kind": "HEARTBEAT_ACK",
                            "generation": str(session.generation),
                            "sequence": str(sequence),
                        },
                    )
            else:
                device_uuid = await asyncio.to_thread(self._service.device_id_for_identity, tenant, owner, identity)
                if device_uuid is None:
                    raise ConnectionRejected()
                identity_pubkey: bytes | None = None
                pub_lookup = getattr(self._service, "public_key_for_identity", None)
                if callable(pub_lookup):
                    identity_pubkey = await asyncio.to_thread(pub_lookup, tenant, owner, identity)
                if self._require_signed_receipt and identity_pubkey is None:
                    raise ConnectionRejected()
                device_id_str = str(device_uuid)
                send_lock = asyncio.Lock()
                wss_channel = DeviceWssChannel(socket, send_lock)
                await self._dispatcher.register(tenant, owner, device_id_str, wss_channel)
                while True:
                    frame = decode_dispatch_frame(await asyncio.wait_for(socket.recv(), timeout=self._recv_timeout_s))
                    kind = frame["kind"]
                    if kind == "HEARTBEAT":
                        next_sequence = int(frame["sequence"])
                        if int(frame["generation"]) != session.generation or next_sequence != sequence + 1:
                            raise InvalidFrame()
                        await asyncio.to_thread(
                            self._service.signed_heartbeat,
                            tenant,
                            owner,
                            identity,
                            channel,
                            session.generation,
                            session.token,
                            next_sequence,
                            bytes.fromhex(frame["signature"]),
                        )
                        sequence = next_sequence
                        async with send_lock:
                            await _send(
                                socket,
                                {
                                    "version": "1.2",
                                    "kind": "HEARTBEAT_ACK",
                                    "generation": str(session.generation),
                                    "sequence": str(sequence),
                                },
                            )
                    elif kind == "CAPABILITY_UPDATE":
                        persisted = True
                        persist_fn = getattr(self._service, "persist_capabilities", None)
                        if callable(persist_fn):
                            try:
                                res_persist = await asyncio.to_thread(
                                    persist_fn,
                                    tenant,
                                    owner,
                                    device_id_str,
                                    revision=int(frame["revision"]),
                                    capabilities=list(frame["capabilities"]),
                                    connection_generation=session.generation,
                                )
                                persisted = bool(res_persist) if res_persist is not None else True
                            except TypeError:
                                try:
                                    res_persist = await asyncio.to_thread(
                                        persist_fn,
                                        tenant,
                                        owner,
                                        device_id_str,
                                        revision=int(frame["revision"]),
                                        capabilities=list(frame["capabilities"]),
                                    )
                                    persisted = bool(res_persist) if res_persist is not None else True
                                except Exception:
                                    persisted = False
                            except Exception:
                                persisted = False
                        if persisted:
                            accepted = True
                            update_caps_fn = getattr(self._dispatcher, "update_capabilities", None)
                            if callable(update_caps_fn):
                                accepted = bool(
                                    await update_caps_fn(
                                        tenant,
                                        owner,
                                        device_id_str,
                                        revision=int(frame["revision"]),
                                        capabilities=list(frame["capabilities"]),
                                        sender=wss_channel,
                                    )
                                )
                            if accepted:
                                await wss_channel.send_capability_ack(str(frame["revision"]))
                    elif kind == "CONTROL":
                        action = str(frame["action"])
                        ctrl_fn = getattr(self._dispatcher, "handle_device_control", None)
                        if callable(ctrl_fn):
                            await ctrl_fn(
                                tenant,
                                owner,
                                device_id_str,
                                action=action,
                                sender=wss_channel,
                            )
                        if action in ("STOP", "REVOKE", "DISCONNECT"):
                            close_code = 1000 if action == "DISCONNECT" else 1008
                            with contextlib.suppress(Exception):
                                await asyncio.wait_for(
                                    socket.close(code=close_code, reason=f"DEVICE_{action}"[:100]),
                                    timeout=2.0,
                                )
                            break
                    elif kind == "DISPATCH_RESULT":
                        has_sig = "receiptSignatureHex" in frame or "receiptPayload" in frame
                        if frame.get("status") == "COMPLETED" and (self._require_signed_receipt or has_sig):
                            if identity_pubkey is None:
                                wss_channel.resolve_dispatch(
                                    {
                                        "dispatchId": frame.get("dispatchId"),
                                        "toolIntentId": frame.get("toolIntentId"),
                                        "status": "UNKNOWN",
                                        "error": "DEVICE_RECEIPT_KEY_UNAVAILABLE",
                                    }
                                )
                                continue
                            sig_ok, sig_err = verify_signed_receipt_frame(
                                identity_pubkey,
                                frame,
                                bound_tenant=tenant,
                                bound_owner=owner,
                                bound_device_id=device_id_str,
                            )
                            if not sig_ok:
                                wss_channel.resolve_dispatch(
                                    {
                                        "dispatchId": frame.get("dispatchId"),
                                        "toolIntentId": frame.get("toolIntentId"),
                                        "status": "UNKNOWN",
                                        "error": sig_err,
                                    }
                                )
                                continue
                        wss_channel.resolve_dispatch(frame)
                        intent_id = frame.get("toolIntentId")
                        receipt = frame.get("receipt")
                        if (
                            frame.get("status") == "COMPLETED"
                            and isinstance(intent_id, str)
                            and intent_id
                            and isinstance(receipt, str)
                            and receipt.strip()
                        ):
                            await self._dispatcher.record_receipt(
                                tenant,
                                intent_id,
                                {
                                    "sent": True,
                                    "status": "COMPLETED",
                                    "receipt": receipt,
                                    "ownerUserId": owner,
                                    "deviceId": device_id_str,
                                    "toolIntentId": intent_id,
                                    "dispatchId": frame.get("dispatchId"),
                                    **(
                                        {"receiptPayload": frame["receiptPayload"]}
                                        if isinstance(frame.get("receiptPayload"), str)
                                        else {}
                                    ),
                                    **(
                                        {"receiptSignatureHex": frame["receiptSignatureHex"]}
                                        if isinstance(frame.get("receiptSignatureHex"), str)
                                        else {}
                                    ),
                                },
                            )
                    else:
                        has_sig = "receiptSignatureHex" in frame or "receiptPayload" in frame
                        if frame.get("sent") is True and (self._require_signed_receipt or has_sig):
                            if identity_pubkey is None:
                                wss_channel.resolve_receipt({"toolIntentId": frame.get("toolIntentId"), "sent": False})
                                continue
                            sig_ok, _ = verify_signed_receipt_frame(
                                identity_pubkey,
                                frame,
                                bound_tenant=tenant,
                                bound_owner=owner,
                                bound_device_id=device_id_str,
                            )
                            if not sig_ok:
                                wss_channel.resolve_receipt({"toolIntentId": frame.get("toolIntentId"), "sent": False})
                                continue
                        resolved_frame = dict(frame)
                        resolved_frame["ownerUserId"] = owner
                        resolved_frame["deviceId"] = device_id_str
                        if has_sig and isinstance(frame.get("receiptPayload"), str):
                            with contextlib.suppress(ValueError):
                                parsed_pl = json.loads(frame["receiptPayload"])
                                if isinstance(parsed_pl, dict) and isinstance(parsed_pl.get("dispatchId"), str):
                                    resolved_frame.setdefault("dispatchId", parsed_pl["dispatchId"])
                        wss_channel.resolve_receipt(resolved_frame)
                        intent_id = frame.get("toolIntentId")
                        receipt = frame.get("receipt")
                        if (
                            frame.get("sent") is True
                            and has_sig
                            and isinstance(intent_id, str)
                            and intent_id
                            and isinstance(receipt, str)
                            and receipt.strip()
                        ):
                            rec_entry: dict[str, Any] = {
                                "sent": True,
                                "status": "COMPLETED",
                                "receipt": receipt,
                                "ownerUserId": owner,
                                "deviceId": device_id_str,
                                "toolIntentId": intent_id,
                            }
                            for k_opt in ("dispatchId", "receiptPayload", "receiptSignatureHex"):
                                if isinstance(resolved_frame.get(k_opt), str) and resolved_frame[k_opt]:
                                    rec_entry[k_opt] = resolved_frame[k_opt]
                            await self._dispatcher.record_receipt(tenant, intent_id, rec_entry)
        except (
            InvalidFrame,
            PairingRejected,
            ConnectionRejected,
            ConnectionClosed,
            TimeoutError,
            ValueError,
            psycopg.Error,
        ):
            await socket.close(code=1008)
        finally:
            if (
                wss_channel is not None
                and self._dispatcher is not None
                and tenant is not None
                and owner is not None
                and device_id_str is not None
            ):
                wss_channel.abort_pending(ConnectionError("device_disconnected"))
                await self._dispatcher.unregister(tenant, owner, device_id_str, wss_channel)
            if db_bound and tenant is not None and owner is not None and identity is not None:
                try:
                    await asyncio.to_thread(self._service.disconnect, tenant, owner, identity, channel)
                except (PairingRejected, ConnectionRejected, psycopg.Error):
                    _LOGGER.warning("device gateway disconnect cleanup failed")

    def listen(self, host: str, port: int, tls: ssl.SSLContext, *, development_only: bool = False) -> Any:
        """Direct TLS on loopback only until production gateway gates are met."""
        if development_only is not True or host not in ("127.0.0.1", "::1"):
            raise ValueError("development-only loopback required")
        if tls.protocol != ssl.PROTOCOL_TLS_SERVER or tls.minimum_version < ssl.TLSVersion.TLSv1_2:
            raise ValueError("direct TLS server context required")
        return serve(
            self.handler,
            host,
            port,
            ssl=tls,
            origins=[None],
            subprotocols=["aiagent-device.v1"],
            compression=None,
            max_size=MAX_WSS_FRAME_BYTES,
            max_queue=4,
            open_timeout=10,
            server_header=None,
            logger=_LOGGER,
        )
