"""Standalone Device Gateway server bridging authenticated WSS devices and ToolGateway/API RPC.

Production default-OFF: refuses to run when `AIAGENT_PROFILE=production` unless
explicitly opted in (`AIAGENT_DEVICE_ENABLED=1` + `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=1`),
ALL R6/R10/R11 production gates pass, and canonical Docker Isolation Attestation
(12-invariant parity with `aiagent_core.docker_attestation`) is valid at startup and
continuously re-verified during runtime.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import ssl
import sys
from typing import Any

from websockets.asyncio.server import serve as ws_serve
from websockets.typing import Subprotocol

from .agent_store import AgentPostgresDeviceStore, AgentPostgresPairingBridge
from .attestation import (
    DeviceGatewayAttestationGuard,
    verify_production_isolation_attestation,
)
from .gates import (
    ALLOWED_RPC_CALLERS,
    RpcKeyConfigError,
    emit_audit_log,
    evaluate_device_production_gates,
    is_truthy,
    parse_trusted_proxy_cidrs,
    read_secret_value,
    resolve_rpc_keys,
)
from .registry import (
    DeviceDispatchError,
    DeviceOutcomeUnknown,
    GatewayDeviceRegistry,
)
from .relay_rpc import build_device_relay_server
from .wss import MAX_WSS_FRAME_BYTES, DeviceWss

_LOGGER = logging.getLogger("aiagent.device-gateway")

__all__ = [
    "DeviceDispatchError",
    "DeviceGatewayAttestationGuard",
    "DeviceGatewayServer",
    "DeviceOutcomeUnknown",
    "GatewayDeviceRegistry",
    "build_tls_server_context",
    "verify_production_isolation_attestation",
]


def build_tls_server_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx


class DeviceGatewayServer:
    """Coordinated WSS listener + HMAC RPC relay server + optional HTTP health endpoint."""

    def __init__(
        self,
        *,
        dsn: str | Any,
        rpc_keys: dict[str, bytes],
        rpc_endpoint: str,
        wss_host: str,
        wss_port: int,
        tls_context: ssl.SSLContext | None = None,
        trusted_edge_proxy: bool = False,
        trusted_proxy_cidrs: str | list[str] | tuple[str, ...] = (),
        max_connections: int = 32,
        max_queue: int = 4,
        health_host: str = "127.0.0.1",
        health_port: int | None = None,
        require_signed_receipt: bool = True,
        restore_incarnation: int = 0,
        recv_timeout_s: float = 15.0,
        pairing: Any = None,
        enable_pairing: bool = True,
        attestation_guard: DeviceGatewayAttestationGuard | None = None,
        attestation_poll_interval_s: float = 1.5,
    ) -> None:
        if type(max_connections) is not int or not 1 <= max_connections <= 256:
            raise ValueError("max_connections must be between 1 and 256")
        if type(max_queue) is not int or not 1 <= max_queue <= 32:
            raise ValueError("max_queue must be between 1 and 32")
        if not rpc_keys:
            raise RpcKeyConfigError("RPC_KEY_MISSING")
        for caller_name, caller_key in rpc_keys.items():
            if caller_name not in ALLOWED_RPC_CALLERS:
                raise RpcKeyConfigError(f"UNKNOWN_RPC_CALLER:{caller_name}")
            if not isinstance(caller_key, bytes) or len(caller_key) < 32:
                raise RpcKeyConfigError(f"RPC_KEY_TOO_SHORT:{caller_name}")

        has_direct_tls = tls_context is not None
        if tls_context is not None:
            if tls_context.protocol != ssl.PROTOCOL_TLS_SERVER or tls_context.minimum_version < ssl.TLSVersion.TLSv1_2:
                raise ValueError("TLS 1.2+ server context required")
        else:
            networks = parse_trusted_proxy_cidrs(trusted_proxy_cidrs)
            if not (trusted_edge_proxy and networks):
                raise ValueError("TLS 1.2+ server context or trusted_edge_proxy with valid CIDRs required")

        profile = os.environ.get("AIAGENT_PROFILE", "development").strip().lower()
        if profile == "production":
            gate_status = evaluate_device_production_gates(
                profile="production",
                require_signed_receipt=require_signed_receipt,
                has_direct_tls_context=has_direct_tls,
                rpc_endpoint_override=rpc_endpoint,
                rpc_keys_override=rpc_keys,
                trusted_edge_proxy_override=trusted_edge_proxy,
                trusted_proxy_cidrs_override=trusted_proxy_cidrs,
                service_role="device_gateway",
            )
            if not gate_status.device_enabled:
                raise RuntimeError("DEVICE_PRODUCTION_DISABLED")
            if not gate_status.allowed:
                raise RuntimeError(f"DEVICE_PRODUCTION_GATES_UNMET:{','.join(gate_status.remaining_gates)}")
        elif wss_host not in ("127.0.0.1", "::1") and os.environ.get("AIAGENT_DEVICE_ALLOW_NON_LOOPBACK", "0") != "1":
            raise ValueError("development-only loopback required unless explicitly allowed")

        eff_guard = attestation_guard
        if (
            eff_guard is None
            and profile == "production"
            and is_truthy(os.environ.get("AIAGENT_DOCKER_ISOLATION_REQUIRED", "0"))
        ):
            eff_guard = DeviceGatewayAttestationGuard(expected_restore_incarnation=restore_incarnation)
        if eff_guard is not None:
            init_att = eff_guard.check()
            if not init_att.ok:
                raise RuntimeError(f"ATTESTATION_INVALID:{init_att.reason}")

        self.attestation_guard = eff_guard
        self._attestation_poll_interval_s = max(0.25, float(attestation_poll_interval_s))
        self._attestation_watch_task: asyncio.Task[None] | None = None

        self.registry = GatewayDeviceRegistry()
        self.store = AgentPostgresDeviceStore(dsn, restore_incarnation=restore_incarnation)
        effective_pairing = (
            pairing if pairing is not None else (AgentPostgresPairingBridge(dsn) if enable_pairing else None)
        )
        self.pairing = effective_pairing
        self.wss = DeviceWss(
            self.store,
            pairing=effective_pairing,
            max_connections=max_connections,
            dispatcher=self.registry,
            require_signed_receipt=require_signed_receipt,
            recv_timeout_s=recv_timeout_s,
            trusted_edge_proxy=trusted_edge_proxy,
            trusted_proxy_cidrs=trusted_proxy_cidrs,
            attestation_guard=self.attestation_guard,
        )
        self.rpc_server = build_device_relay_server(
            rpc_keys,
            rpc_endpoint,
            self.registry,
            attestation_guard=self.attestation_guard,
        )
        self._wss_host = wss_host
        self._wss_port = wss_port
        self._tls_context = tls_context
        self._transport_mode = "direct_tls" if has_direct_tls else "trusted_edge_proxy"
        self._max_queue = max_queue
        self._health_host = health_host
        self._health_port = health_port
        self._wss_server: Any = None
        self._health_server: asyncio.base_events.Server | None = None
        self.stopping = asyncio.Event()

    @property
    def wss_port(self) -> int:
        assert self._wss_server is not None
        return int(self._wss_server.sockets[0].getsockname()[1])

    @property
    def rpc_port(self) -> int:
        return int(self.rpc_server.port)

    @property
    def health_port(self) -> int:
        assert self._health_server is not None
        return int(self._health_server.sockets[0].getsockname()[1])

    async def _watch_attestation(self) -> None:
        """Continuously re-verify Docker attestation; drain/close active WSS sessions immediately on invalidation."""
        assert self.attestation_guard is not None
        was_valid = True
        while not self.stopping.is_set():
            try:
                await asyncio.wait_for(self.stopping.wait(), timeout=self._attestation_poll_interval_s)
                break
            except TimeoutError:
                pass
            res = self.attestation_guard.check()
            if not res.ok:
                active = await self.registry.active_count()
                if was_valid or active > 0:
                    emit_audit_log(
                        _LOGGER,
                        "device_gateway_attestation_invalidated",
                        level=logging.WARNING,
                        reason=res.reason,
                        active_connections=active,
                    )
                    if active > 0:
                        await self.registry.close_all()
                was_valid = False
            elif not was_valid:
                emit_audit_log(
                    _LOGGER,
                    "device_gateway_attestation_restored",
                    generation=res.generation,
                )
                was_valid = True

    async def start(self) -> None:
        await self.rpc_server.start()
        self._wss_server = await ws_serve(
            self.wss.handler,
            self._wss_host,
            self._wss_port,
            ssl=self._tls_context,
            origins=[None],
            subprotocols=[Subprotocol("aiagent-device.v1")],
            compression=None,
            max_size=MAX_WSS_FRAME_BYTES,
            max_queue=self._max_queue,
            open_timeout=10,
            server_header=None,
            logger=_LOGGER,
        )
        if self._health_port is not None:
            self._health_server = await asyncio.start_server(self._handle_health, self._health_host, self._health_port)
        if self.attestation_guard is not None:
            self._attestation_watch_task = asyncio.create_task(self._watch_attestation())
        emit_audit_log(
            _LOGGER,
            "device_gateway_started",
            wss_host=self._wss_host,
            wss_port=self.wss_port,
            transport_mode=self._transport_mode,
        )

    async def _handle_health(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            line = req.split(b"\r\n", 1)[0].decode("ascii", "replace")
            path = line.split(" ")[1] if len(line.split(" ")) >= 2 else "/"
            if path == "/healthz":
                status, body = 200, json.dumps({"status": "alive", "service": "device_gateway"})
            elif path == "/readyz":
                att_ok = True
                att_reason = "not_required"
                att_gen: int | None = None
                if self.attestation_guard is not None:
                    att_res = self.attestation_guard.check()
                    att_ok = att_res.ok
                    att_reason = att_res.reason
                    att_gen = att_res.generation
                ready = (not self.stopping.is_set()) and (self._wss_server is not None) and att_ok
                active = await self.registry.active_count()
                status = 200 if ready else 503
                body = json.dumps(
                    {
                        "ready": ready,
                        "service": "device_gateway",
                        "activeConnections": active,
                        "transportMode": self._transport_mode,
                        "pairingEnabled": self.pairing is not None,
                        "restoreIncarnation": self.store._restore,
                        "attestationOk": att_ok,
                        "attestationReason": att_reason,
                        "attestationGeneration": att_gen,
                    }
                )
            else:
                status, body = 404, "{}"
            payload = body.encode("utf-8")
            hdr = (
                f"HTTP/1.1 {status} {'OK' if status == 200 else 'ERROR'}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + payload)
            await writer.drain()
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def close(self, grace_s: float = 10.0) -> None:
        self.stopping.set()
        if self._attestation_watch_task is not None:
            self._attestation_watch_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._attestation_watch_task
            self._attestation_watch_task = None
        active_before = await self.registry.active_count()
        emit_audit_log(_LOGGER, "device_gateway_shutdown_start", active_connections=active_before)
        if self._wss_server is not None:
            self._wss_server.close()
        await self.registry.close_all()
        if self._wss_server is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._wss_server.wait_closed(), timeout=grace_s)
        await self.rpc_server.close(grace_s=grace_s)
        if self._health_server is not None:
            self._health_server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._health_server.wait_closed(), timeout=2.0)
        for resource in (self.store, self.pairing):
            close_fn = getattr(resource, "close", None)
            if callable(close_fn):
                with contextlib.suppress(Exception):
                    close_fn()
        emit_audit_log(_LOGGER, "device_gateway_shutdown_complete", drained_connections=active_before)


async def _run_from_env() -> int:
    profile = os.environ.get("AIAGENT_PROFILE", "development").strip().lower()
    gate_status = evaluate_device_production_gates(profile=profile, service_role="device_gateway")
    try:
        restore_incarnation = int(os.environ.get("AIAGENT_DEVICE_RESTORE_INCARNATION", "0").strip() or "0")
    except ValueError:
        print("device_gateway: invalid AIAGENT_DEVICE_RESTORE_INCARNATION", file=sys.stderr)
        return 2

    att_guard: DeviceGatewayAttestationGuard | None = None
    if profile == "production":
        if not gate_status.device_enabled:
            print("device_gateway: production default-off active (DEVICE_PRODUCTION_DISABLED)", file=sys.stderr)
            return 2
        if not gate_status.allowed:
            missing = ",".join(gate_status.remaining_gates)
            print(f"device_gateway: production gates unmet ({missing})", file=sys.stderr)
            return 2
        att_guard = DeviceGatewayAttestationGuard(os.environ, expected_restore_incarnation=restore_incarnation)
        att_res = att_guard.check()
        if not att_res.ok:
            print(f"device_gateway: isolation attestation failed ({att_res.reason})", file=sys.stderr)
            return 2
    elif not gate_status.real_drivers_enabled:
        print("device_gateway: AIAGENT_DEVICE_REAL_DRIVERS_ENABLED is off; exiting safely", file=sys.stderr)
        return 2

    dsn = read_secret_value("AIAGENT_DEVICE_GATEWAY_DSN") or read_secret_value("AIAGENT_TOOL_GATEWAY_DSN")
    try:
        rpc_keys = resolve_rpc_keys(required=True)
    except RpcKeyConfigError as exc:
        print(f"device_gateway: invalid RPC key configuration ({exc})", file=sys.stderr)
        return 2
    rpc_endpoint = os.environ.get("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "").strip()
    cert_path = os.environ.get("AIAGENT_DEVICE_TLS_CERT_FILE", "").strip()
    key_path = os.environ.get("AIAGENT_DEVICE_TLS_KEY_FILE", "").strip()
    trusted_edge = is_truthy(os.environ.get("AIAGENT_DEVICE_TRUSTED_EDGE_PROXY", "0"))
    trusted_cidrs = os.environ.get("AIAGENT_TRUSTED_PROXY_CIDRS", "").strip()

    has_direct_tls = bool(cert_path and key_path)
    if not (dsn and rpc_endpoint and (has_direct_tls or (trusted_edge and trusted_cidrs))):
        print("device_gateway: missing required DSN/RPC/transport configuration", file=sys.stderr)
        return 2

    tls = build_tls_server_context(cert_path, key_path) if has_direct_tls else None
    max_connections = int(os.environ.get("AIAGENT_DEVICE_MAX_CONNECTIONS", "32"))
    max_queue = int(os.environ.get("AIAGENT_DEVICE_MAX_QUEUE", "4"))
    srv = DeviceGatewayServer(
        dsn=dsn,
        rpc_keys=rpc_keys,
        rpc_endpoint=rpc_endpoint,
        wss_host=os.environ.get("AIAGENT_DEVICE_WSS_HOST", "127.0.0.1"),
        wss_port=int(os.environ.get("AIAGENT_DEVICE_WSS_PORT", "8443")),
        tls_context=tls,
        trusted_edge_proxy=trusted_edge,
        trusted_proxy_cidrs=trusted_cidrs,
        max_connections=max_connections,
        max_queue=max_queue,
        health_host=os.environ.get("AIAGENT_HEALTH_HOST", "127.0.0.1"),
        health_port=(int(os.environ["AIAGENT_HEALTH_PORT"]) if os.environ.get("AIAGENT_HEALTH_PORT") else None),
        require_signed_receipt=gate_status.require_signed_receipt,
        restore_incarnation=restore_incarnation,
        pairing=AgentPostgresPairingBridge(dsn),
        attestation_guard=att_guard,
    )
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, srv.stopping.set)
    await srv.start()
    try:
        await srv.stopping.wait()
    finally:
        await srv.close()
    return 0


def main() -> None:
    raise SystemExit(asyncio.run(_run_from_env()))


if __name__ == "__main__":
    main()
