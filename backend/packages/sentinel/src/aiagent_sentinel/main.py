"""Sentinel process: permit authority RPC + Trusted Egress proxy. `python -m aiagent_sentinel.main`.

Production deploys the authority and the egress transport in the same trusted network namespace with the ONLY
outbound route (deploy/compose: `egress` network; deploy/nftables). Fails closed in production without a permit key,
an egress config, or with any `allow_private` destination.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

from aiagent_core import config
from aiagent_core import metrics as core_metrics
from aiagent_core import telemetry as core_telemetry
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_core.logging import setup
from aiagent_core.rpc import Endpoint, RpcServer, parse_keys
from aiagent_core.service import Lifecycle
from aiagent_core.tcpforward import start_forwarder
from aiagent_domain.rpcwire import RpcError

from .authority import _EMPTY_BODY_SHA256, Sentinel, load_config
from .egress import EgressProxy

log = logging.getLogger("aiagent.sentinel")


def build_server(keys: dict[str, bytes], endpoint: str, s: Sentinel) -> RpcServer:
    srv = RpcServer("sentinel", Endpoint(endpoint), keys)

    async def authorize(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            claim = Claim.from_wire(body["claim"])
            args = (
                str(body["intentId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                str(body["method"]),
            )
            target_path = str(body["targetPath"]) if body.get("targetPath") is not None else None
            body_sha256 = str(body["bodySha256"]) if body.get("bodySha256") is not None else None
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        return {
            "permit": await asyncio.to_thread(
                s.authorize, claim, *args, target_path=target_path, body_sha256=body_sha256
            )
        }

    async def authorize_reconcile(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        target_path = str(body["targetPath"]) if body.get("targetPath") is not None else None
        return {
            "permit": await asyncio.to_thread(
                s.authorize_reconcile,
                str(body["tenantId"]),
                str(body["intentId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                target_path=target_path,
            )
        }

    async def authorize_dev_pr_read(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            args = (
                str(body["tenantId"]),
                str(body["ownerUserId"]),
                str(body["intentId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
            )
            target_path = str(body["targetPath"]) if body.get("targetPath") is not None else None
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        return {"permit": await asyncio.to_thread(s.authorize_dev_pr_read, *args, target_path=target_path)}

    async def authorize_human_takeover(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            args = (
                str(body["tenantId"]),
                str(body["userId"]),
                str(body["workspaceId"]),
                str(body["sessionId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                str(body["method"]),
                str(body.get("targetPath", "/")),
                str(body.get("bodySha256", "")),
            )
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        return {"permit": await asyncio.to_thread(s.authorize_human_takeover, *args)}

    async def authorize_notification(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            args = (
                str(body["tenantId"]),
                str(body["userId"]),
                str(body["workspaceId"]),
                str(body["intentId"]),
                str(body["bindingId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                str(body.get("method", "POST")),
                str(body.get("targetPath", "/")),
                str(body.get("bodySha256", "")),
                str(body["attemptId"]),
                int(body["attemptNo"]),
                int(body["leaseEpoch"]),
                str(body["leaseOwnerRef"]),
                str(body["sendToken"]),
            )
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        return {"permit": await asyncio.to_thread(s.authorize_notification, *args)}

    async def authorize_mcp_control(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            args = (
                str(body["tenantId"]),
                str(body["ownerUserId"]),
                str(body["providerId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                str(body["method"]),
                str(body["purpose"]),
            )
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        return {"permit": await asyncio.to_thread(s.authorize_mcp_control, *args)}

    async def authorize_connector_control(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            args = (
                str(body["tenantId"]),
                str(body["ownerUserId"]),
                str(body["workspaceId"]),
                str(body["providerId"]),
                str(body["operation"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                str(body["method"]),
                str(body.get("targetPath", "/")),
                str(body.get("bodySha256") if body.get("bodySha256") is not None else _EMPTY_BODY_SHA256),
            )
            x_rb = str(body["xRuntimeBinding"]) if body.get("xRuntimeBinding") is not None else None
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        if x_rb is not None:
            return {"permit": await asyncio.to_thread(s.authorize_connector_control, *args, x_runtime_binding=x_rb)}
        return {"permit": await asyncio.to_thread(s.authorize_connector_control, *args)}

    async def authorize_marketplace_read(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            args = (
                str(body["tenantId"]),
                str(body["userId"]),
                str(body["workspaceId"]),
                str(body["scheme"]),
                str(body["host"]),
                int(body["port"]),
                str(body.get("targetPath", "/")),
            )
        except Exception:
            raise RpcError("BAD_REQUEST") from None
        return {"permit": await asyncio.to_thread(s.authorize_marketplace_read, *args)}

    def _traced(
        op: str,
        fn: Any,
    ) -> Any:
        async def _wrapped(caller: str, body: dict[str, Any]) -> dict[str, Any]:
            with core_telemetry.with_restored_trace_context(
                body,
                f"sentinel.rpc.{op}",
                kind="SERVER",
                tracer_name="aiagent.sentinel",
                attributes={"sentinel.rpc.op": op, "sentinel.rpc.caller": caller},
            ):
                try:
                    res: dict[str, Any] = await fn(caller, body)
                except BaseException:
                    core_metrics.record_gateway_call("sentinel_authority", "error")
                    raise
                core_metrics.record_gateway_call("sentinel_authority", "ok")
                return res

        return _wrapped

    srv.register("sentinel.authorize", _traced("authorize", authorize), {"tool_gateway"})
    srv.register("sentinel.authorize_reconcile", _traced("authorize_reconcile", authorize_reconcile), {"tool_gateway"})
    srv.register(
        "sentinel.authorize_dev_pr_read", _traced("authorize_dev_pr_read", authorize_dev_pr_read), {"tool_gateway"}
    )
    srv.register(
        "sentinel.authorize_mcp_control",
        _traced("authorize_mcp_control", authorize_mcp_control),
        {"api", "tool_gateway"},
    )
    srv.register(
        "sentinel.authorize_connector_control",
        _traced("authorize_connector_control", authorize_connector_control),
        {"api", "tool_gateway"},
    )
    srv.register(
        "sentinel.authorize_human_takeover",
        _traced("authorize_human_takeover", authorize_human_takeover),
        {"api"},
    )
    srv.register("sentinel.authorize_notification", _traced("authorize_notification", authorize_notification), {"api"})
    srv.register(
        "sentinel.authorize_marketplace_read",
        _traced("authorize_marketplace_read", authorize_marketplace_read),
        {"api", "tool_gateway"},
    )
    return srv


async def serve() -> None:
    setup("sentinel")
    core_telemetry.configure_telemetry(service_name="aiagent-sentinel")
    config.require_isolation("sentinel")
    cfg = load_config()
    config.require_production_safety("sentinel", {"egress destinations configured": bool(cfg.destinations)})
    key = bytes.fromhex(config.secret("AIAGENT_SENTINEL_PERMIT_KEY").reveal())  # type: ignore[union-attr]
    db = Database(config.secret("AIAGENT_SENTINEL_DSN").reveal(), max_size=8, name="sentinel")  # type: ignore[union-attr]
    s = Sentinel(db, cfg, key)
    srv = build_server(
        parse_keys(config.secret("AIAGENT_SENTINEL_RPC_KEYS").reveal()),  # type: ignore[union-attr]
        config.env("AIAGENT_SENTINEL_ENDPOINT"),
        s,
    )
    proxy = EgressProxy(s, cfg)
    life = Lifecycle(
        "sentinel",
        health_port=config.env_int("AIAGENT_HEALTH_PORT", 0) or None,
        health_host=os.environ.get("AIAGENT_HEALTH_HOST", "127.0.0.1"),
    )
    life.install_signals()
    ingress_srv = None
    try:
        await srv.start()
        host, _, port = config.env("AIAGENT_EGRESS_LISTEN", "127.0.0.1:3128").rpartition(":")
        await proxy.start(host, int(port))
        ingress_listen = os.environ.get("AIAGENT_INGRESS_LISTEN", "").strip()
        ingress_target = os.environ.get("AIAGENT_INGRESS_TARGET", "").strip()
        if bool(ingress_listen) != bool(ingress_target):
            log.warning(
                "partial ingress forwarder config ignored; both AIAGENT_INGRESS_LISTEN and AIAGENT_INGRESS_TARGET are required",
                extra={"fields": {"listen": ingress_listen, "target": ingress_target}},
            )
        elif ingress_listen and ingress_target:
            ingress_srv = await start_forwarder(ingress_listen, ingress_target)
        await life.start_health()
        await life.stopping.wait()
    finally:
        if ingress_srv is not None:
            ingress_srv.close()
            await ingress_srv.wait_closed(drain_timeout_s=5.0)
        await proxy.close()
        await srv.close()
        await life.close()
        db.close()


if __name__ == "__main__":
    asyncio.run(serve())
