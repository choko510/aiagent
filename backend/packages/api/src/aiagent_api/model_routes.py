"""API routes and helpers for Model Catalog, Provider Health, Model Selection, and Usage Projection.

All routes enforce owner/tenant authentication (`scope_dep`). No provider keys, secret file
paths, or internal proxy tokens ever enter API responses.
"""

import asyncio
import os
from collections.abc import Callable
from typing import Annotated, Any

from aiagent_core import config
from aiagent_core.commands import DEFAULT_MODELS, Scope
from aiagent_core.db import Database
from aiagent_core.rpc import RpcClient
from aiagent_domain.rpcwire import RpcError
from fastapi import APIRouter, Depends, HTTPException


def _rpc_client() -> RpcClient | None:
    endpoint = os.environ.get("AIAGENT_MODEL_GATEWAY_ENDPOINT", "").strip()
    key = config.secret("AIAGENT_API_MODEL_RPC_KEY", required=False)
    if not endpoint or key is None:
        return None
    return RpcClient(endpoint, "api", bytes.fromhex(key.reveal()))


def _unwired_catalog(*, reason: str = "MODEL_GATEWAY_UNWIRED") -> dict[str, Any]:
    prof = config.profile()
    known = sorted({m for ms in DEFAULT_MODELS.values() for m in ms})
    return {
        "schemaVersion": "1.0",
        "gatewayConnected": False,
        "profile": prof,
        "catalogRevision": "0",
        "reason": reason,
        "models": [
            {
                "model": m,
                "enabled": False,
                "revision": "0",
                "status": "UNWIRED" if reason == "MODEL_GATEWAY_UNWIRED" else "DEGRADED",
                "reason": reason,
                "selectable": False,
                "externalRecipient": m != "fake-gateway",
                "capabilities": None,
                "rate": {"configured": False},
                "routes": [],
            }
            for m in known
        ],
        "providers": [],
        "embedding": None,
    }


def _merge_user_connection_models(
    catalog: dict[str, Any],
    *,
    tenant_id: str,
    owner_user_id: str | None,
    workspace_id: str | None = None,
    ai_connection_store: Any,
) -> dict[str, Any]:
    if ai_connection_store is None or not owner_user_id or not workspace_id:
        return catalog
    selector_fn = getattr(ai_connection_store, "list_models_for_selector", None)
    if not callable(selector_fn):
        return catalog
    try:
        user_models = selector_fn(tenant_id, owner_user_id, workspace_id)
    except (KeyError, RuntimeError):
        return catalog
    if not user_models:
        return catalog
    merged = dict(catalog)
    existing = list(merged.get("models") or [])
    seen: set[tuple[str, str | None]] = {
        (str(item.get("model")), str(item.get("connectionId")) if item.get("connectionId") is not None else None)
        for item in existing
        if isinstance(item, dict)
    }
    for entry in user_models:
        if not isinstance(entry, dict):
            continue
        key = (
            str(entry.get("model")),
            str(entry.get("connectionId")) if entry.get("connectionId") is not None else None,
        )
        if key not in seen:
            existing.append(dict(entry))
            seen.add(key)
    merged["models"] = existing
    return merged


async def fetch_model_catalog(
    tenant_id: str,
    *,
    provider: Any = None,
    owner_user_id: str | None = None,
    workspace_id: str | None = None,
    ai_connection_store: Any = None,
) -> dict[str, Any]:
    if provider is not None:
        if callable(provider):
            res = provider(tenant_id)
            if hasattr(res, "__await__"):
                res = await res
            catalog = dict(res)
        elif hasattr(provider, "catalog_snapshot"):
            catalog = dict(provider.catalog_snapshot(tenant_id=tenant_id))
        else:
            catalog = _unwired_catalog(reason="MODEL_GATEWAY_UNWIRED")
    else:
        client = _rpc_client()
        if client is None:
            catalog = _unwired_catalog(reason="MODEL_GATEWAY_UNWIRED")
        else:
            try:
                catalog = dict(await client.call("model.catalog", {"tenantId": tenant_id}))
            except (RpcError, OSError, EOFError, TimeoutError):
                catalog = _unwired_catalog(reason="MODEL_GATEWAY_UNREACHABLE")
    return _merge_user_connection_models(
        catalog,
        tenant_id=tenant_id,
        owner_user_id=owner_user_id,
        workspace_id=workspace_id,
        ai_connection_store=ai_connection_store,
    )


async def fetch_model_health(*, provider: Any = None) -> dict[str, Any]:
    if provider is not None and hasattr(provider, "health_snapshot"):
        return dict(provider.health_snapshot())
    client = _rpc_client()
    if client is None:
        return {
            "schemaVersion": "1.0",
            "gatewayConnected": False,
            "profile": config.profile(),
            "mode": "passive",
            "status": "UNWIRED",
            "reason": "MODEL_GATEWAY_UNWIRED",
            "providers": [],
        }
    try:
        res = dict(await client.call("model.health", {}))
        res["gatewayConnected"] = True
        return res
    except (RpcError, OSError, EOFError, TimeoutError):
        return {
            "schemaVersion": "1.0",
            "gatewayConnected": False,
            "profile": config.profile(),
            "mode": "passive",
            "status": "DEGRADED",
            "reason": "MODEL_GATEWAY_UNREACHABLE",
            "providers": [],
        }


async def validate_requested_model(
    model: str | None,
    tenant_id: str,
    *,
    provider: Any = None,
) -> str | None:
    if model is None:
        return None
    cleaned = model.strip()
    if not cleaned:
        raise HTTPException(422, detail={"error": "INVALID_MODEL"})
    catalog = await fetch_model_catalog(tenant_id, provider=provider)
    if not catalog.get("gatewayConnected"):
        raise HTTPException(503, detail={"error": catalog.get("reason") or "MODEL_GATEWAY_UNAVAILABLE"})
    entries = {str(item.get("model")): item for item in catalog.get("models") or [] if isinstance(item, dict)}
    entry = entries.get(cleaned)
    if entry is None:
        raise HTTPException(422, detail={"error": "UNKNOWN_MODEL"})
    if not bool(entry.get("selectable")):
        raise HTTPException(422, detail={"error": str(entry.get("reason") or "MODEL_NOT_ALLOWED")})
    return cleaned


def _rates_from_catalog(catalog: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    rates: dict[str, dict[str, Any]] = {}
    if not catalog:
        return rates
    for item in catalog.get("models") or []:
        if not isinstance(item, dict):
            continue
        r = item.get("rate")
        if isinstance(r, dict) and r.get("configured"):
            rates[str(item.get("model"))] = r
    emb = catalog.get("embedding")
    if isinstance(emb, dict) and isinstance(emb.get("rate"), dict) and emb["rate"].get("configured"):
        rates[str(emb.get("modelVersion"))] = emb["rate"]
    return rates


def query_task_usage(
    c: Any,
    tenant_id: str,
    task_id: str,
    *,
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only owner-scoped usage & cost projection from `agent.model_attempts` (RLS + API role SELECT)."""
    attempt_rows = c.execute(
        "SELECT id, run_id, stream, model_key, provider_key, admitted, cached, reason_code,"
        " status_code, input_tokens, output_tokens, usage_quality, provider_attempts, created_at, finished_at"
        " FROM agent.model_attempts"
        " WHERE tenant_id=%s AND task_id=%s"
        " ORDER BY created_at ASC",
        (tenant_id, task_id),
    ).fetchall()

    rates = _rates_from_catalog(catalog)
    quality_counts = {"MEASURED": 0, "ESTIMATED": 0, "UNKNOWN": 0}
    total_input = 0
    total_output = 0
    total_micro_usd = 0
    has_cost = False
    has_unknown_usage = False

    attempts_out: list[dict[str, Any]] = []
    embed_out: list[dict[str, Any]] = []
    for a in attempt_rows:
        q = str(a["usage_quality"])
        if q in quality_counts and a["status_code"] in ("COMPLETED", "FAILED", "CANCELLED"):
            quality_counts[q] += 1
        if q == "UNKNOWN" and a["status_code"] in ("FAILED", "CANCELLED", "RESERVED", "STREAMING"):
            has_unknown_usage = True
        in_tok = int(a["input_tokens"]) if a["input_tokens"] is not None else None
        out_tok = int(a["output_tokens"]) if a["output_tokens"] is not None else None
        if in_tok is not None:
            total_input += in_tok
        if out_tok is not None:
            total_output += out_tok

        mk = str(a["model_key"])
        rate_info = rates.get(mk)
        micro_usd: int | None = None
        if rate_info is not None and q != "UNKNOWN" and in_tok is not None and out_tok is not None:
            micro_usd = (
                in_tok * int(rate_info.get("inputMicroUsdPer1M", 0))
                + out_tok * int(rate_info.get("outputMicroUsdPer1M", 0))
            ) // 1_000_000
            total_micro_usd += micro_usd
            has_cost = True

        item = {
            "id": str(a["id"]),
            "runId": str(a["run_id"]),
            "stream": str(a["stream"]),
            "model": mk,
            "provider": a["provider_key"],
            "admitted": bool(a["admitted"]),
            "cached": bool(a["cached"]),
            "status": str(a["status_code"]),
            "reasonCode": a["reason_code"],
            "usageQuality": q,
            "inputTokens": in_tok,
            "outputTokens": out_tok,
            "estimatedCostMicroUsd": micro_usd,
            "providerAttempts": int(a["provider_attempts"]),
            "createdAt": a["created_at"].isoformat(),
            "finishedAt": a["finished_at"].isoformat() if a["finished_at"] is not None else None,
        }
        if str(a["stream"]) == "embed":
            embed_out.append(item)
        else:
            attempts_out.append(item)

    return {
        "currency": "USD",
        "totalInputTokens": total_input,
        "totalOutputTokens": total_output,
        "estimatedCostMicroUsd": total_micro_usd if has_cost else None,
        "hasUnknownUsage": has_unknown_usage,
        "qualityCounts": quality_counts,
        "attempts": attempts_out,
        "embeddingUsage": embed_out,
    }


def build_model_router(
    get_db: Callable[[], Database],
    scope_dep: Callable[..., Any],
    *,
    model_catalog_provider: Any = None,
    ai_connection_store: Any = None,
) -> APIRouter:
    router = APIRouter()
    S = Annotated[Scope, Depends(scope_dep)]

    @router.get("/v1/models")
    async def list_models(s: S) -> dict[str, Any]:
        return await fetch_model_catalog(
            s.tenant_id,
            provider=model_catalog_provider,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            ai_connection_store=ai_connection_store,
        )

    @router.get("/v1/models/health")
    async def models_health(s: S) -> dict[str, Any]:
        del s
        return await fetch_model_health(provider=model_catalog_provider)

    @router.get("/v1/tasks/{task_id}/usage")
    async def task_usage(task_id: str, s: S) -> dict[str, Any]:
        catalog = await fetch_model_catalog(s.tenant_id, provider=model_catalog_provider)

        def q() -> dict[str, Any] | None:
            with get_db().tx(tenant=s.tenant_id) as c:
                owned = c.execute(
                    "SELECT 1 FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (s.tenant_id, task_id, s.user_id),
                ).fetchone()
                if owned is None:
                    return None
                return query_task_usage(c, s.tenant_id, task_id, catalog=catalog)

        out = await asyncio.to_thread(q)
        if out is None:
            raise HTTPException(404, "not found")
        return {"schemaVersion": "1.0", "taskId": task_id, "usage": out}

    return router
