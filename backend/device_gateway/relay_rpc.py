"""Authenticated HMAC RPC relay server bridging `ToolGateway` (process A) to `DeviceWss` (process B).

Uses `aiagent_core.rpc.RpcServer` / `Endpoint` when `aiagent_core` is installed, and provides
a wire-compatible HMAC-SHA256 `v=1` fallback so `backend/device_gateway` stays runnable
independently. Never trusts unauthenticated callers or shared in-memory state across processes.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import os
import socket
import struct
import sys
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, cast

_LOGGER = logging.getLogger("aiagent.device-relay-rpc")

_MAX_FRAME = 4 * 1024 * 1024
_CLOCK_SKEW_MS = 30_000
_PROTOCOL = 1

try:
    from aiagent_core.rpc import Endpoint as _CoreEndpoint
    from aiagent_core.rpc import RpcServer as _CoreRpcServer
    from aiagent_domain.rpcwire import RpcError as _CoreRpcError

    _HAS_CORE_RPC = True
except ImportError:  # pragma: no cover - isolated device_gateway test env without backend packages
    _HAS_CORE_RPC = False


class _FallbackRpcAuthError(Exception):
    pass


class _FallbackRpcError(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message


def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _encode_frame(obj: dict[str, Any]) -> bytes:
    data = _canon(obj)
    if len(data) > _MAX_FRAME:
        raise _FallbackRpcError("FRAME_TOO_LARGE")
    return struct.pack(">I", len(data)) + data


async def _read_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    header = await reader.readexactly(4)
    (n,) = struct.unpack(">I", header)
    if n > _MAX_FRAME:
        raise _FallbackRpcError("FRAME_TOO_LARGE")
    data = await reader.readexactly(n)
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise _FallbackRpcError("BAD_FRAME")
    return obj


def _mac(key: bytes, obj: dict[str, Any]) -> str:
    return hmac.new(key, _canon(obj), hashlib.sha256).hexdigest()


class _FallbackNonceCache:
    def __init__(self, size: int = 100_000) -> None:
        self.size = size
        self._seen: OrderedDict[str, int] = OrderedDict()

    def check_and_add(self, nonce: str, ts: int) -> bool:
        now = int(time.time() * 1000)
        while self._seen and next(iter(self._seen.values())) < now - 2 * _CLOCK_SKEW_MS:
            self._seen.popitem(last=False)
        if nonce in self._seen:
            return False
        self._seen[nonce] = ts
        if len(self._seen) > self.size:
            self._seen.popitem(last=False)
        return True


def _verify_request(
    keys: dict[str, bytes], env: Any, nonces: _FallbackNonceCache
) -> tuple[str, str, dict[str, Any], str]:
    if not isinstance(env, dict) or env.get("v") != _PROTOCOL:
        raise _FallbackRpcAuthError("BAD_ENVELOPE")
    caller, method, body, nonce, ts, mac = (env.get(k) for k in ("caller", "method", "body", "nonce", "ts", "mac"))
    if type(caller) is not str or type(method) is not str or not isinstance(body, dict):
        raise _FallbackRpcAuthError("BAD_ENVELOPE")
    if type(nonce) is not str or len(nonce) != 32 or type(ts) is not int or type(mac) is not str:
        raise _FallbackRpcAuthError("BAD_ENVELOPE")
    key = keys.get(caller)
    if key is None:
        raise _FallbackRpcAuthError("UNKNOWN_CALLER")
    unsigned = {k: v for k, v in env.items() if k != "mac"}
    if set(unsigned) != {"v", "caller", "ts", "nonce", "method", "body"}:
        raise _FallbackRpcAuthError("BAD_ENVELOPE")
    if not hmac.compare_digest(mac, _mac(key, unsigned)):
        raise _FallbackRpcAuthError("BAD_MAC")
    now = int(time.time() * 1000)
    if abs(now - ts) > _CLOCK_SKEW_MS:
        raise _FallbackRpcAuthError("STALE_REQUEST")
    if not nonces.check_and_add(nonce, ts):
        raise _FallbackRpcAuthError("REPLAY")
    return caller, method, body, nonce


def _sign_response(key: bytes, nonce: str, frame: dict[str, Any]) -> dict[str, Any]:
    out = {**frame, "re": nonce}
    out["mac"] = _mac(key, out)
    return out


def _peer_uid(writer: asyncio.StreamWriter) -> int | None:
    sock = writer.get_extra_info("socket")
    if sock is None or sys.platform != "linux" or sock.family != socket.AF_UNIX:
        return None
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return int(uid)


@dataclass(slots=True)
class _FallbackEndpoint:
    spec: str

    @property
    def kind(self) -> str:
        return self.spec.split(":", 1)[0]

    @property
    def path(self) -> str:
        return self.spec.split(":", 1)[1]

    @property
    def host_port(self) -> tuple[str, int]:
        host, port = self.spec.split(":", 1)[1].rsplit(":", 1)
        return host, int(port)


@dataclass(slots=True)
class _FallbackMethod:
    handler: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
    callers: frozenset[str]


@dataclass(slots=True)
class _FallbackRpcServer:
    name: str
    endpoint: _FallbackEndpoint
    keys: dict[str, bytes]
    methods: dict[str, _FallbackMethod] = field(default_factory=dict)
    allowed_uids: dict[str, set[int]] = field(default_factory=dict)
    _server: asyncio.base_events.Server | None = None
    _nonces: _FallbackNonceCache = field(default_factory=_FallbackNonceCache)
    _inflight: set[asyncio.Task[Any]] = field(default_factory=set)

    def register(
        self,
        method: str,
        handler: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
        callers: set[str],
        *,
        streaming: bool = False,
    ) -> None:
        del streaming
        self.methods[method] = _FallbackMethod(handler, frozenset(callers))

    async def start(self) -> None:
        if self.endpoint.kind == "unix":
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.endpoint.path)
            start_unix = getattr(asyncio, "start_unix_server", None)
            if start_unix is None:
                raise RuntimeError("unix domain sockets unsupported on this platform")
            self._server = await start_unix(self._handle, path=self.endpoint.path)
            os.chmod(self.endpoint.path, 0o660)
        else:
            host, port = self.endpoint.host_port
            self._server = await asyncio.start_server(self._handle, host, port)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.sockets[0].getsockname()[1])

    async def close(self, grace_s: float = 10.0) -> None:
        if self._server is not None:
            self._server.close()
        if self._inflight:
            await asyncio.wait(self._inflight, timeout=grace_s)
        if self._server is not None:
            with contextlib.suppress(Exception):
                await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._inflight.add(task)
        try:
            env = await asyncio.wait_for(_read_frame(reader), timeout=10)
            try:
                caller, method, body, nonce = _verify_request(self.keys, env, self._nonces)
            except _FallbackRpcAuthError:
                writer.write(_encode_frame({"type": "error", "code": "UNAUTHENTICATED"}))
                return
            uid = _peer_uid(writer)
            if caller in self.allowed_uids and (uid is None or uid not in self.allowed_uids[caller]):
                writer.write(
                    _encode_frame(_sign_response(self.keys[caller], nonce, {"type": "error", "code": "PEER_IDENTITY"}))
                )
                return
            m = self.methods.get(method)
            if m is None or caller not in m.callers:
                writer.write(
                    _encode_frame(
                        _sign_response(self.keys[caller], nonce, {"type": "error", "code": "FORBIDDEN_METHOD"})
                    )
                )
                return
            key = self.keys[caller]
            try:
                res = await m.handler(caller, body)
                writer.write(_encode_frame(_sign_response(key, nonce, {"type": "result", "data": res})))
            except _FallbackRpcError as exc:
                writer.write(
                    _encode_frame(
                        _sign_response(key, nonce, {"type": "error", "code": exc.code, "message": exc.message[:500]})
                    )
                )
            except Exception as exc:
                _LOGGER.warning("device relay rpc failed: %s", type(exc).__name__)
                writer.write(_encode_frame(_sign_response(key, nonce, {"type": "error", "code": "INTERNAL"})))
            await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError, _FallbackRpcError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()
            if task is not None:
                self._inflight.discard(task)


def _bad_request(msg: str = "") -> Exception:
    if _HAS_CORE_RPC:
        return cast(Exception, _CoreRpcError("BAD_REQUEST", msg))
    return _FallbackRpcError("BAD_REQUEST", msg)


def _require_non_empty_str(body: dict[str, Any], key: str, max_len: int = 256) -> str:
    val = body.get(key)
    if not isinstance(val, str) or not 1 <= len(val) <= max_len or val.strip() != val:
        raise _bad_request(key)
    return val


def build_device_relay_server(
    keys: dict[str, bytes],
    endpoint: str,
    registry: Any,
    *,
    allowed_uids: dict[str, set[int]] | None = None,
    attestation_guard: Any = None,
) -> Any:
    """Create the authenticated HMAC RPC server wrapping an active WSS `ActiveDeviceRegistry`."""
    for name, k in keys.items():
        if not isinstance(k, bytes) or len(k) < 32:
            raise ValueError(f"rpc key for {name!r} must be at least 32 bytes")

    srv = (
        _CoreRpcServer("device_gateway", _CoreEndpoint(endpoint), keys, allowed_uids=allowed_uids or {})
        if _HAS_CORE_RPC
        else _FallbackRpcServer("device_gateway", _FallbackEndpoint(endpoint), keys, allowed_uids=allowed_uids or {})
    )

    async def dispatch(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        if attestation_guard is not None:
            att_res = attestation_guard.check()
            if not att_res.ok:
                return {"outcome": "REJECTED_PRE_SEND", "error": f"ATTESTATION_INVALID:{att_res.reason}"[:120]}
        tenant_id = _require_non_empty_str(body, "tenantId")
        owner_user_id = _require_non_empty_str(body, "ownerUserId")
        device_id = _require_non_empty_str(body, "deviceId")
        envelope = body.get("envelope")
        if not isinstance(envelope, dict):
            raise _bad_request("envelope")
        raw_timeout = body.get("timeoutS", 15.0)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise _bad_request("timeoutS")
        timeout_s = float(raw_timeout)
        if not 0.5 <= timeout_s <= 60.0:
            raise _bad_request("timeoutS")
        try:
            res = await registry.dispatch_to_device(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                device_id=device_id,
                envelope=envelope,
                timeout_s=timeout_s,
            )
            return {"outcome": "COMPLETED", "response": res}
        except Exception as exc:
            cls_name = type(exc).__name__
            if cls_name == "DeviceDispatchError":
                return {"outcome": "REJECTED_PRE_SEND", "error": str(exc)[:120]}
            if cls_name == "DeviceOutcomeUnknown":
                return {"outcome": "UNKNOWN", "error": str(exc)[:120]}
            return {"outcome": "UNKNOWN", "error": f"DEVICE_DISPATCH_ERR: {cls_name}"[:120]}

    async def lookup_receipt(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        if attestation_guard is not None:
            att_res = attestation_guard.check()
            if not att_res.ok:
                raise _bad_request(f"ATTESTATION_INVALID:{att_res.reason}"[:120])
        tenant_id = _require_non_empty_str(body, "tenantId")
        owner_user_id = _require_non_empty_str(body, "ownerUserId")
        device_id = _require_non_empty_str(body, "deviceId")
        intent_id = _require_non_empty_str(body, "toolIntentId")
        rec = await registry.lookup_receipt(tenant_id, owner_user_id, device_id, intent_id)
        return {"receipt": rec}

    async def is_online(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id = _require_non_empty_str(body, "tenantId")
        owner_user_id = _require_non_empty_str(body, "ownerUserId")
        device_id = _require_non_empty_str(body, "deviceId")
        chan = await registry.get(tenant_id, owner_user_id, device_id)
        return {"online": chan is not None}

    async def disconnect_device(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id = _require_non_empty_str(body, "tenantId")
        owner_user_id = _require_non_empty_str(body, "ownerUserId")
        device_id = _require_non_empty_str(body, "deviceId")
        chan = await registry.get(tenant_id, owner_user_id, device_id)
        if chan is None:
            return {"disconnected": False}
        close_fn = getattr(chan, "close", None)
        if callable(close_fn):
            await close_fn("device_stopped_or_revoked")
        else:
            abort_fn = getattr(chan, "abort_pending", None)
            if callable(abort_fn):
                abort_fn(ConnectionError("device_stopped_or_revoked"))
        await registry.unregister(tenant_id, owner_user_id, device_id, chan)
        return {"disconnected": True}

    async def get_capabilities(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id = _require_non_empty_str(body, "tenantId")
        owner_user_id = _require_non_empty_str(body, "ownerUserId")
        device_id = _require_non_empty_str(body, "deviceId")
        get_caps = getattr(registry, "get_capabilities", None)
        if callable(get_caps):
            return cast(dict[str, Any], await get_caps(tenant_id, owner_user_id, device_id))
        chan = await registry.get(tenant_id, owner_user_id, device_id)
        return {"online": chan is not None, "revision": 0, "capabilities": [], "lastControl": None}

    async def control_device(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id = _require_non_empty_str(body, "tenantId")
        owner_user_id = _require_non_empty_str(body, "ownerUserId")
        device_id = _require_non_empty_str(body, "deviceId")
        action = _require_non_empty_str(body, "action", max_len=32)
        if action not in ("STOP", "REVOKE", "PAUSE"):
            raise _bad_request("action")
        send_ctrl = getattr(registry, "send_control", None)
        if callable(send_ctrl):
            delivered = bool(await send_ctrl(tenant_id, owner_user_id, device_id, action))
            return {"delivered": delivered, "action": action}
        return {"delivered": False, "action": action}

    srv.register("device.dispatch", dispatch, {"tool_gateway"})
    srv.register("device.lookup_receipt", lookup_receipt, {"tool_gateway"})
    srv.register("device.is_online", is_online, {"tool_gateway", "api"})
    srv.register("device.capabilities", get_capabilities, {"tool_gateway", "api", "ops"})
    srv.register("device.control", control_device, {"api", "ops"})
    srv.register("device.disconnect", disconnect_device, {"api", "ops"})
    return srv
