"""Process entry points: `python -m aiagent_gateways.servers model|tool`.

Each gateway is its own OS process with its own DB login (least privilege), its own RPC keys and its own secrets.
Model Gateway holds provider keys; Tool Gateway holds receiver credentials; neither is reachable without a per-caller
RPC key. Production start-up fails closed when a safety prerequisite is missing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from collections.abc import AsyncIterator, Callable, Coroutine, Sequence
from typing import TYPE_CHECKING, Any

from aiagent_core import config, memory_tombstones, resources
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_core.logging import register_secret, setup
from aiagent_core.migrate import check_compatible
from aiagent_core.rpc import Endpoint, RpcClient, RpcServer, parse_keys
from aiagent_core.service import Lifecycle
from aiagent_domain.rpcwire import RpcError

from .context_ingest import MemoryIngest, ingest_handler
from .context_keys import KeyRing
from .executors import from_env as executors_from_env
from .model_gateway import ModelGateway, SealedModelRequest
from .providers import (
    AnthropicProvider,
    Capability,
    FakeEmbeddingProvider,
    FakeModelProvider,
    GeminiEmbeddingProvider,
    GeminiProvider,
    LocalOnnxEmbeddingProvider,
    OpenAIEmbeddingProvider,
    OpenAIProvider,
)
from .router import ModelCatalog, ModelCatalogEntry, ProviderMetadata, Route, RouteRates
from .sentinel_port import RpcSentinel

log = logging.getLogger("aiagent.servers")

if TYPE_CHECKING:
    from .tool_gateway import ToolGateway


def build_model_server(
    db: Database,
    keys: dict[str, bytes],
    endpoint: str,
    gw: ModelGateway,
    *,
    ingest: MemoryIngest | None = None,
) -> RpcServer:
    srv = RpcServer("model_gateway", Endpoint(endpoint), keys)

    async def complete(caller: str, body: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        req = SealedModelRequest.from_wire(body)
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

        async def on_delta(text: str) -> None:
            await queue.put({"delta": text, "provisional": True})

        async def run() -> dict[str, Any]:
            try:
                return await gw.complete(req, on_delta if body.get("streamDeltas") is True else None)
            finally:
                await queue.put(None)

        task = asyncio.create_task(run())
        while (item := await queue.get()) is not None:
            yield item
        yield {**(await task), "__final__": True}

    srv.register("model.complete", complete, {"runtime"}, streaming=True)

    async def context_eligible(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            claim = Claim.from_wire(body["claim"])
        except (KeyError, ValueError, TypeError):
            raise RpcError("BAD_REQUEST") from None
        return await asyncio.to_thread(gw.context_eligible, claim)

    srv.register("model.context_eligible", context_eligible, {"runtime"})

    async def context_compact(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            claim = Claim.from_wire(body["claim"])
            auto_if_needed = bool(body.get("autoIfNeeded", False))
            threshold_chars = int(body.get("thresholdChars", 4096))
        except (KeyError, ValueError, TypeError):
            raise RpcError("BAD_REQUEST") from None
        return await asyncio.to_thread(
            gw.compact_context, claim, auto_if_needed=auto_if_needed, threshold_chars=threshold_chars
        )

    srv.register("model.context_compact", context_compact, {"runtime"})

    async def complete_context(caller: str, body: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        try:
            claim = Claim.from_wire(body["claim"])
            value = body["contextHead"]
            if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or str(int(value)) != value:
                raise ValueError("invalid head")
            head = int(value)
            if not 1 <= head <= 9223372036854775807:
                raise ValueError("invalid head")
        except (KeyError, TypeError, ValueError):
            raise RpcError("BAD_REQUEST") from None
        yield {**(await gw.complete_context(claim, head)), "__final__": True}

    srv.register("model.context", complete_context, {"runtime"}, streaming=True)

    async def embed(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            claim = Claim.from_wire(body["claim"])
            text = body["text"]
            purpose = str(body.get("purpose") or "")
            model_version = body.get("modelVersion")
            if model_version is not None:
                model_version = str(model_version)
            deadline_ms = int(body.get("deadlineMs", 1500))
        except (KeyError, TypeError, ValueError):
            raise RpcError("BAD_REQUEST") from None
        return await gw.embed(
            claim,
            text=text,
            purpose=purpose,
            model_version=model_version,
            deadline_ms=deadline_ms,
        )

    srv.register("model.embed", embed, {"runtime", "api"})

    async def model_catalog(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id = str(body.get("tenantId") or "*").strip() or "*"
        return gw.catalog_snapshot(tenant_id=tenant_id)

    srv.register("model.catalog", model_catalog, {"api", "runtime"})

    async def model_health(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller, body
        return gw.health_snapshot()

    srv.register("model.health", model_health, {"api", "ops"})

    async def model_probe(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        provider_id = str(body.get("providerId") or "").strip()
        if not provider_id:
            raise RpcError("BAD_REQUEST", "providerId")
        mode = str(body.get("mode") or "passive").strip()
        if mode not in ("passive", "models_api", "inference"):
            raise RpcError("BAD_REQUEST", "mode")
        model_id = body.get("modelId")
        allow_paid = bool(body.get("allowPaidProbe", False))
        return await gw.probe_provider(
            provider_id,
            mode=mode,  # type: ignore[arg-type]
            model_id=str(model_id) if model_id is not None else None,
            allow_paid_probe=allow_paid,
        )

    srv.register("model.probe", model_probe, {"api", "ops"})

    async def embed_info(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller, body
        return gw.embedding_info()

    srv.register("model.embed_info", embed_info, {"api", "runtime"})

    async def studio_complete(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            tenant_id = str(body["tenantId"]).strip()
            owner_user_id = str(body["ownerUserId"]).strip()
            workspace_id = str(body["workspaceId"]).strip()
            system = str(body.get("system") or "")
            messages = body["messages"]
            if not tenant_id or not owner_user_id or not workspace_id or not isinstance(messages, list):
                raise ValueError("invalid studio_complete request")
            model = body.get("model")
            if model is not None:
                model = str(model)
            max_output_tokens = body.get("maxOutputTokens", 2048)
            timeout_ms = body.get("timeoutMs", 15_000)
            max_cost_micro_usd = body.get("maxCostMicroUsd", 50_000)
            if type(max_output_tokens) is not int or type(timeout_ms) is not int or type(max_cost_micro_usd) is not int:
                raise ValueError("invalid studio_complete numeric bounds")
        except (KeyError, TypeError, ValueError):
            raise RpcError("BAD_REQUEST") from None
        return await gw.studio_complete(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            model=model,
            system=system,
            messages=messages,
            max_output_tokens=max_output_tokens,
            timeout_ms=timeout_ms,
            max_cost_micro_usd=max_cost_micro_usd,
        )

    srv.register("model.studio_complete", studio_complete, {"api"})

    async def vision_attest(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        return gw.attest_vision(
            tenant_id=str(body.get("tenantId") or "*"),
            owner_user_id=str(body.get("ownerUserId") or ""),
            workspace_id=str(body.get("workspaceId") or ""),
            provider_id=str(body["providerId"]) if body.get("providerId") else None,
            model=str(body["model"]) if body.get("model") else None,
            crop_count=int(body.get("cropCount", 1) or 1),
            max_tokens=int(body.get("maxTokens", 4096) or 4096),
        )

    srv.register("model.vision_attest", vision_attest, {"api", "runtime"})

    async def vision_invoke(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        try:
            tenant_id = str(body["tenantId"]).strip()
            owner_user_id = str(body["ownerUserId"]).strip()
            workspace_id = str(body["workspaceId"]).strip()
            artifact_id = str(body["artifactId"]).strip()
            crops = body.get("crops")
            if not tenant_id or not owner_user_id or not workspace_id or not artifact_id or not isinstance(crops, list):
                raise ValueError("invalid vision_invoke payload")
        except (KeyError, TypeError, ValueError):
            raise RpcError("BAD_REQUEST") from None
        return await gw.invoke_vision(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            artifact_id=artifact_id,
            job_id=str(body.get("jobId") or ""),
            task_id=str(body["taskId"]) if body.get("taskId") else None,
            run_id=str(body["runId"]) if body.get("runId") else None,
            provider=str(body["provider"]) if body.get("provider") else None,
            model=str(body["model"]) if body.get("model") else None,
            requested_fields=list(body.get("requestedFields") or ()),
            crops=crops,
            consent_token=str(body.get("consentToken") or ""),
            consent_id=str(body["consentId"]) if body.get("consentId") else None,
            content_hash=str(body["contentHash"]) if body.get("contentHash") else None,
            effect_id=str(body["effectId"]) if body.get("effectId") else None,
            timeout_ms=int(body.get("timeoutMs", 15_000) or 15_000),
            parent_run_budget_micro_usd=int(body["parentRunBudgetMicroUsd"])
            if body.get("parentRunBudgetMicroUsd") is not None
            else None,
        )

    srv.register("model.vision_invoke", vision_invoke, {"api", "runtime"})

    async def memory_semantic_retrieve(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        return await gw.retrieve_owner_memory(
            tenant_id=str(body["tenantId"]),
            owner_user_id=str(body["ownerUserId"]),
            workspace_id=str(body["workspaceId"]),
            query=str(body["query"]),
            top_k=int(body.get("topK", 5)),
            task_id=str(body["taskId"]) if body.get("taskId") else None,
            billing_task_id=str(body["billingTaskId"]) if body.get("billingTaskId") else None,
        )

    srv.register("memory.semantic.retrieve", memory_semantic_retrieve, {"api", "runtime"})
    if ingest is not None:
        srv.register("memory.artifact.put", ingest_handler(ingest), {"api"}, streaming=False)
    return srv


def build_tool_server(keys: dict[str, bytes], endpoint: str, gw: ToolGateway) -> RpcServer:
    ntlint_service = getattr(gw, "_ntlint_dry_run_service", None)
    bind_ntlint_service = getattr(ntlint_service, "bind_gateway", None)
    if ntlint_service is not None:
        if not callable(bind_ntlint_service):
            raise ValueError("ntlint dry-run service binding unavailable")
        bind_ntlint_service(gw)
    srv = RpcServer("tool_gateway", Endpoint(endpoint), keys)

    def claim_of(body: dict[str, Any]) -> Claim:
        try:
            return Claim.from_wire(body["claim"])
        except Exception:
            raise RpcError("BAD_REQUEST", "claim") from None

    async def submit(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        args = body.get("args")
        if (
            not isinstance(args, dict)
            or not isinstance(body.get("toolCallId"), str)
            or not isinstance(body.get("tool"), str)
        ):
            raise RpcError("BAD_REQUEST")
        return await gw.submit(claim_of(body), body["toolCallId"], body["tool"], args)

    async def submit_development_git(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        args, tool_call_id = body.get("args"), body.get("toolCallId")
        if not isinstance(args, dict) or not isinstance(tool_call_id, str):
            raise RpcError("BAD_REQUEST")
        return await gw.submit_development_git(claim_of(body), tool_call_id, args)

    async def record_internal(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        return await asyncio.to_thread(
            gw.record_internal, claim_of(body), str(body["toolCallId"]), str(body["tool"]), str(body["content"])
        )

    async def list_mcp_tools(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"tools": await asyncio.to_thread(gw.list_mcp_tools, claim_of(body))}

    async def list_run_skills(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"skills": await asyncio.to_thread(gw.list_run_skills, claim_of(body))}

    async def reconcile(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        owner_id = str(body["ownerUserId"]) if caller == "api" else None
        if caller == "api" and not owner_id:
            raise RpcError("BAD_REQUEST")
        return await gw.reconcile(str(body["tenantId"]), str(body["intentId"]), owner_user_id=owner_id)

    async def dev_pr_dispatch(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        args = body.get("args")
        if not isinstance(args, dict):
            raise RpcError("BAD_REQUEST")
        return await gw.dispatch_approved_dev_pr(
            tenant_id=str(body["tenantId"]),
            owner_user_id=str(body["ownerUserId"]),
            workspace_id=str(body["workspaceId"]),
            intent_id=str(body["intentId"]),
            expected_args=args,
        )

    async def preview_debug(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        raw_port = body.get("targetPort")
        if type(raw_port) is not int:
            raise RpcError("BAD_REQUEST")
        return await gw.dispatch_preview_debug(
            tenant_id=str(body["tenantId"]),
            owner_user_id=str(body["ownerUserId"]),
            cycle_id=str(body["cycleId"]),
            lease_id=str(body["leaseId"]),
            preview_token=str(body["previewToken"]),
            target_port=raw_port,
            task_id=str(body.get("taskId") or ""),
            run_id=str(body.get("runId") or ""),
            path=str(body.get("path") or "/"),
            revoke_after=bool(body.get("revokeAfter", True)),
        )

    async def ntlint_dry_run_candidates(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        return await gw.ntlint_dry_run_candidates(
            tenant_id=str(body.get("tenantId") or ""),
            owner_user_id=str(body.get("ownerUserId") or ""),
            workspace_id=str(body.get("workspaceId") or ""),
            project_id=str(body.get("projectId") or ""),
            cycle_id=str(body.get("cycleId") or ""),
        )

    async def ntlint_dry_run(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        paths, arm = body.get("paths"), body.get("arm")
        if not isinstance(paths, list) or type(arm) is not str:
            raise RpcError("BAD_REQUEST")
        return await gw.run_ntlint_dry_run(
            tenant_id=str(body.get("tenantId") or ""),
            owner_user_id=str(body.get("ownerUserId") or ""),
            workspace_id=str(body.get("workspaceId") or ""),
            project_id=str(body.get("projectId") or ""),
            cycle_id=str(body.get("cycleId") or ""),
            paths=paths,
            arm=arm,
        )

    async def ntlint_user_dry_run(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        paths, arm, request_id = body.get("paths"), body.get("arm"), body.get("requestId")
        if not isinstance(paths, list) or type(arm) is not str or type(request_id) is not str:
            raise RpcError("BAD_REQUEST")
        return await gw.run_ntlint_user_request(
            tenant_id=str(body.get("tenantId") or ""),
            owner_user_id=str(body.get("ownerUserId") or ""),
            workspace_id=str(body.get("workspaceId") or ""),
            project_id=str(body.get("projectId") or ""),
            cycle_id=str(body.get("cycleId") or ""),
            paths=paths,
            arm=arm,
            request_id=request_id,
        )

    async def ntlint_dry_run_history(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        return await gw.ntlint_dry_run_history(
            tenant_id=str(body.get("tenantId") or ""),
            owner_user_id=str(body.get("ownerUserId") or ""),
            workspace_id=str(body.get("workspaceId") or ""),
            project_id=str(body.get("projectId") or ""),
            cycle_id=str(body.get("cycleId") or ""),
        )

    async def dev_pr_read(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        return await gw.dispatch_dev_pr_read(
            tenant_id=str(body["tenantId"]),
            owner_user_id=str(body["ownerUserId"]),
            workspace_id=str(body["workspaceId"]),
            project_id=str(body["projectId"]),
            intent_id=str(body["intentId"]),
            repository=str(body["repository"]),
            branch=str(body["branch"]),
            path=str(body["path"]),
        )

    async def list_run_multimodal_artifacts(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"artifacts": await asyncio.to_thread(gw.list_run_multimodal_artifacts, claim_of(body))}

    async def list_run_connectors(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"connectors": await asyncio.to_thread(gw.list_run_connectors, claim_of(body))}

    async def list_run_capabilities(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        return {"tools": await asyncio.to_thread(gw.list_run_capabilities, claim_of(body))}

    def _observe_scope(body: dict[str, Any]) -> tuple[str, str, str]:
        tenant_id = body.get("tenantId")
        owner_user_id = body.get("ownerUserId")
        session_id = body.get("sessionId")
        if (
            not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or not isinstance(owner_user_id, str)
            or not owner_user_id.strip()
            or not isinstance(session_id, str)
            or not session_id.strip()
        ):
            raise RpcError("BAD_REQUEST")
        return tenant_id.strip(), owner_user_id.strip(), session_id.strip()

    async def observe_status(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id, owner_user_id, session_id = _observe_scope(body)
        return await gw.browser_observe_status(tenant_id=tenant_id, owner_user_id=owner_user_id, session_id=session_id)

    async def observe_list_tabs(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id, owner_user_id, session_id = _observe_scope(body)
        return await gw.browser_observe_list_tabs(
            tenant_id=tenant_id, owner_user_id=owner_user_id, session_id=session_id
        )

    async def observe_select_tab(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id, owner_user_id, session_id = _observe_scope(body)
        tab_id = body.get("tabId")
        if not isinstance(tab_id, str) or not tab_id.strip() or len(tab_id) > 64:
            raise RpcError("BAD_REQUEST")
        return await gw.browser_observe_select_tab(
            tenant_id=tenant_id, owner_user_id=owner_user_id, session_id=session_id, tab_id=tab_id.strip()
        )

    async def observe_subscribe(caller: str, body: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        del caller
        tenant_id, owner_user_id, session_id = _observe_scope(body)
        sub_id = body.get("subscriptionId")
        if not isinstance(sub_id, str) or not sub_id.strip() or len(sub_id) > 64:
            raise RpcError("BAD_REQUEST")
        tab_id_raw = body.get("tabId")
        if tab_id_raw is not None and (
            not isinstance(tab_id_raw, str) or not tab_id_raw.strip() or len(tab_id_raw) > 64
        ):
            raise RpcError("BAD_REQUEST")
        fps_raw = body.get("fps")
        fps_val: float | None = None
        if fps_raw is not None:
            if isinstance(fps_raw, bool) or not isinstance(fps_raw, (int, float)):
                raise RpcError("BAD_REQUEST")
            fps_val = float(fps_raw)
        fmt_raw = body.get("imageFormat")
        if fmt_raw is not None and fmt_raw not in ("jpeg", "webp"):
            raise RpcError("BAD_REQUEST")
        async for chunk in gw.browser_observe_subscribe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
            subscription_id=sub_id.strip(),
            tab_id=tab_id_raw.strip() if isinstance(tab_id_raw, str) else None,
            fps=fps_val,
            image_format=fmt_raw,
        ):
            yield chunk

    async def observe_revoke(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id, owner_user_id, session_id = _observe_scope(body)
        action = str(body.get("action") or "revoke").strip().lower()
        if action == "reattach":
            gen = body.get("sessionGeneration")
            if type(gen) is not int or gen < 1:
                raise RpcError("BAD_REQUEST")
            return await gw.browser_observe_reattach(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                session_id=session_id,
                session_generation=gen,
            )
        reason = str(body.get("reason") or "REVOKED").strip()[:64] or "REVOKED"
        return await gw.browser_observe_revoke(
            tenant_id=tenant_id, owner_user_id=owner_user_id, session_id=session_id, reason=reason
        )

    async def observe_reattach(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        tenant_id, owner_user_id, session_id = _observe_scope(body)
        gen = body.get("sessionGeneration")
        if type(gen) is not int or gen < 1:
            raise RpcError("BAD_REQUEST")
        return await gw.browser_observe_reattach(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
            session_generation=gen,
        )

    async def takeover_input(_caller: str, body: dict[str, Any]) -> dict[str, Any]:
        tenant_id = str(body.get("tenantId") or "")
        owner_user_id = str(body.get("ownerUserId") or "")
        workspace_id = str(body["workspaceId"]) if body.get("workspaceId") is not None else None
        session_id = str(body.get("sessionId") or "")
        lease_id = str(body["leaseId"]) if body.get("leaseId") is not None else None
        generation = int(body["generation"]) if body.get("generation") is not None else None
        sequence = int(body["sequence"]) if body.get("sequence") is not None else None
        idempotency_key = str(body["idempotencyKey"]) if body.get("idempotencyKey") is not None else None
        request_digest = str(body["requestDigest"]) if body.get("requestDigest") is not None else None
        event = body.get("event")
        if not isinstance(event, dict):
            raise RpcError("BAD_REQUEST")
        return await gw.browser_takeover_input(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            session_id=session_id,
            lease_id=lease_id,
            generation=generation,
            sequence=sequence,
            idempotency_key=idempotency_key,
            request_digest=request_digest,
            event=event,
        )

    async def sandbox_preflight(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        workspace_id = body.get("workspaceId")
        revision = body.get("revision")
        target_commit_sha = body.get("targetCommitSha")
        if (
            not isinstance(workspace_id, str)
            or isinstance(revision, bool)
            or not isinstance(revision, int)
            or not isinstance(target_commit_sha, str)
        ):
            raise RpcError("BAD_REQUEST")
        return await asyncio.to_thread(
            gw.sandbox_preflight,
            claim_of(body),
            workspace_id=workspace_id,
            revision=revision,
            target_commit_sha=target_commit_sha,
        )

    async def sandbox_read_receipt(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        del caller
        execution_id = body.get("executionId")
        receipt_id = body.get("receiptId")
        if not isinstance(execution_id, str) or not isinstance(receipt_id, str):
            raise RpcError("BAD_REQUEST")
        return await asyncio.to_thread(
            gw.sandbox_read_receipt,
            claim_of(body),
            execution_id=execution_id,
            receipt_id=receipt_id,
        )

    srv.register("tool.submit", submit, {"runtime"})
    srv.register("sandbox.preflight", sandbox_preflight, {"runtime"})
    srv.register("sandbox.read_receipt", sandbox_read_receipt, {"runtime"})
    srv.register("tool.list_mcp_tools", list_mcp_tools, {"runtime"})
    srv.register("tool.list_run_skills", list_run_skills, {"runtime"})
    if gw._development_git_enabled:
        key = keys.get("development")
        if key is None or len(key) < 32 or any(value == key for name, value in keys.items() if name != "development"):
            raise ValueError("development Git RPC requires a separate caller key")
        srv.register("tool.development_git_commit", submit_development_git, {"development"})
    srv.register("tool.record_internal", record_internal, {"runtime"})
    srv.register("tool.reconcile", reconcile, {"ops", "api"})
    srv.register("tool.dev_pr_dispatch", dev_pr_dispatch, {"api"})
    srv.register("tool.dev_pr_read", dev_pr_read, {"api"})
    srv.register("tool.preview_debug", preview_debug, {"api"})
    srv.register("tool.ntlint_dry_run_candidates", ntlint_dry_run_candidates, {"api"})
    srv.register("tool.ntlint_dry_run", ntlint_dry_run, {"api"})
    srv.register("tool.ntlint_user_dry_run", ntlint_user_dry_run, {"api"})
    srv.register("tool.ntlint_dry_run_history", ntlint_dry_run_history, {"api"})
    srv.register("tool.list_run_multimodal_artifacts", list_run_multimodal_artifacts, {"runtime"})
    srv.register("tool.list_run_connectors", list_run_connectors, {"runtime"})
    srv.register("tool.list_run_capabilities", list_run_capabilities, {"runtime"})
    srv.register("browser.observe.status", observe_status, {"api"})
    srv.register("browser.observe.list_tabs", observe_list_tabs, {"api"})
    srv.register("browser.observe.select_tab", observe_select_tab, {"api"})
    srv.register("browser.observe.subscribe", observe_subscribe, {"api"}, streaming=True)
    srv.register("browser.observe.revoke", observe_revoke, {"api"})
    srv.register("browser.observe.reattach", observe_reattach, {"api"})
    srv.register("browser.takeover.input", takeover_input, {"api"})
    return srv


async def _serve(
    name: str,
    srv: RpcServer,
    db: Database,
    health_port: int | None,
    *,
    background_tasks: Sequence[Callable[[asyncio.Event], Coroutine[Any, Any, None]]] | None = None,
    governor: resources.ResourceGovernor | None = None,
    on_close: Callable[[], Any] | None = None,
    extra_checks: dict[str, Callable[[], Coroutine[Any, Any, tuple[bool, str]]]] | None = None,
) -> None:
    life = Lifecycle(
        name,
        health_port=health_port,
        health_host=os.environ.get("AIAGENT_HEALTH_HOST", "127.0.0.1"),
        governor=governor,
    )

    async def db_ready() -> tuple[bool, str]:
        def check() -> tuple[bool, str]:
            with db.conn() as c:
                check_compatible(c)
            return True, "ok"

        return await asyncio.to_thread(check)

    life.checks["database"] = db_ready
    if extra_checks:
        for check_name, check_fn in extra_checks.items():
            life.checks[check_name] = check_fn
    life.install_signals()
    await srv.start()
    await life.start_health()
    bg_handles: list[asyncio.Task[None]] = [asyncio.create_task(fn(life.stopping)) for fn in (background_tasks or ())]
    try:
        await life.stopping.wait()
    finally:
        life.stop()
        if bg_handles:
            _done, pending = await asyncio.wait(bg_handles, timeout=float(os.environ.get("AIAGENT_DRAIN_S", "20")))
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
    await srv.close(grace_s=float(os.environ.get("AIAGENT_DRAIN_S", "20")))
    if on_close is not None:
        try:
            res = on_close()
            if asyncio.iscoroutine(res):
                await res
        except Exception:
            pass
    await life.close()
    db.close()


def load_key_ring() -> KeyRing:
    """Deployment key ring from a mounted file; the single test key is a compatibility input only."""
    path = os.environ.get("AIAGENT_CONTEXT_ARTIFACT_KEYS_FILE")
    if path:
        try:
            ring = KeyRing.from_file(path)
        except (OSError, ValueError) as exc:
            raise config.ConfigError("invalid Context artifact key ring") from exc
        return ring
    if config.profile() == "production":
        raise config.ConfigError("AIAGENT_CONTEXT_ARTIFACT_KEYS_FILE is required in production")
    single = config.secret("AIAGENT_CONTEXT_ARTIFACT_KEY", required=False)
    if single is None:
        raise config.ConfigError("no Context artifact key ring configured")
    try:
        key = bytes.fromhex(single.reveal())
    except ValueError as exc:
        raise config.ConfigError("invalid Context artifact key") from exc
    try:
        return KeyRing.single(key)
    except ValueError as exc:
        raise config.ConfigError("invalid Context artifact key") from exc


def load_browser_key_ring() -> KeyRing:
    """Dedicated AES-GCM key ring for browser storageState shared strictly between API and Tool Gateway."""
    path = os.environ.get("AIAGENT_BROWSER_STORAGE_KEYS_FILE")
    if path:
        try:
            return KeyRing.from_file(path)
        except (OSError, ValueError) as exc:
            raise config.ConfigError("invalid browser storage key ring") from exc
    raw_json = config.secret("AIAGENT_BROWSER_STORAGE_KEYS", required=False)
    if raw_json is not None:
        try:
            return KeyRing.from_json(raw_json.reveal())
        except ValueError as exc:
            raise config.ConfigError("invalid browser storage key ring") from exc
    if config.profile() == "production":
        raise config.ConfigError("AIAGENT_BROWSER_STORAGE_KEYS_FILE is required in production")
    return load_key_ring()


def _parse_rate_spec(rspec: dict[str, Any]) -> RouteRates:
    raw_in = rspec.get("input_micro_usd_per_1m", rspec.get("inputMicroUsdPer1M"))
    raw_out = rspec.get("output_micro_usd_per_1m", rspec.get("outputMicroUsdPer1M"))
    if raw_in is None or raw_out is None:
        raise ValueError("input/output micro-USD rates are required")
    return RouteRates(
        input_micro_usd_per_1m=int(raw_in),
        output_micro_usd_per_1m=int(raw_out),
        currency=str(rspec.get("currency") or "USD"),
        cached_input_micro_usd_per_1m=(
            int(rspec["cached_input_micro_usd_per_1m"])
            if rspec.get("cached_input_micro_usd_per_1m") is not None
            else (int(rspec["cachedInputMicroUsdPer1M"]) if rspec.get("cachedInputMicroUsdPer1M") is not None else None)
        ),
        reasoning_micro_usd_per_1m=(
            int(rspec["reasoning_micro_usd_per_1m"])
            if rspec.get("reasoning_micro_usd_per_1m") is not None
            else (int(rspec["reasoningMicroUsdPer1M"]) if rspec.get("reasoningMicroUsdPer1M") is not None else None)
        ),
        observed_at=(
            str(rspec.get("observed_at") or rspec.get("observedAt"))
            if (rspec.get("observed_at") or rspec.get("observedAt"))
            else None
        ),
        source=str(rspec["source"]) if rspec.get("source") else None,
    )


def _parse_capability_override(raw: dict[str, Any], *, provider: str, external_recipient: bool) -> Capability:
    return Capability(
        tools=bool(raw.get("tools", True)),
        streaming=bool(raw.get("streaming", True)),
        max_context_chars=int(raw.get("maxContextChars", raw.get("max_context_chars", 400_000))),
        provider=provider,
        external_recipient=external_recipient,
        output_limit_param=str(raw.get("outputLimitParam", raw.get("output_limit_param", "max_tokens"))),
        text=bool(raw.get("text", True)),
        structured_output=bool(raw.get("structuredOutput", raw.get("structured_output", False))),
        image=bool(raw.get("image", False)),
        reasoning=bool(raw.get("reasoning", False)),
        embedding=bool(raw.get("embedding", False)),
        max_context_tokens=(
            int(raw["maxContextTokens"])
            if raw.get("maxContextTokens") is not None
            else (int(raw["max_context_tokens"]) if raw.get("max_context_tokens") is not None else None)
        ),
        max_output_tokens=int(raw.get("maxOutputTokens", raw.get("max_output_tokens", 4096))),
        thinking_param=(
            str(raw.get("thinkingParam") or raw.get("thinking_param"))
            if (raw.get("thinkingParam") or raw.get("thinking_param"))
            else None
        ),
        verified=bool(raw.get("verified", False)),
        verification_status=str(raw.get("verificationStatus", raw.get("verification_status", "STATIC_CONFIGURED"))),
    )


def _provider_meta(
    pid: str,
    kind: str,
    prov: Any,
    *,
    enabled: bool = True,
    revision: str = "1",
) -> ProviderMetadata:
    from urllib.parse import urlsplit

    raw_url = getattr(prov, "url", None) or getattr(prov, "url_template", None) or ""
    parts = urlsplit(str(raw_url)) if raw_url else None
    return ProviderMetadata(
        provider_id=pid,
        kind=kind,
        endpoint_host=(parts.hostname or "local") if parts else "local",
        endpoint_scheme=(parts.scheme or "local") if parts else "local",
        external_recipient=bool(getattr(prov, "external_recipient", pid != "fake")),
        enabled=enabled,
        has_credential=getattr(prov, "key", None) is not None or pid == "fake",
        proxy_configured=bool(getattr(prov, "proxy", None)),
        revision=revision,
        supports_models_api=callable(getattr(prov, "list_models", None)),
    )


def load_model_registry_from_env() -> tuple[
    dict[str, Any], dict[str, list[Route]], list[str], dict[str, RouteRates], ModelCatalog
]:
    from pathlib import Path

    providers: dict[str, Any] = {"fake": FakeModelProvider()}
    routes: dict[str, list[Route]] = {"fake-gateway": [Route("fake", "fake-1")]}
    route_rates: dict[str, RouteRates] = {}
    secrets: list[str] = []
    providers_meta: dict[str, ProviderMetadata] = {
        "fake": _provider_meta("fake", "fake", providers["fake"]),
    }
    models_meta: dict[str, ModelCatalogEntry] = {
        "fake-gateway": ModelCatalogEntry(logical_model="fake-gateway", enabled=True, revision="1"),
    }
    proxy_url = os.environ.get("AIAGENT_EGRESS_PROXY_MODEL")
    proxy_token = config.secret("AIAGENT_EGRESS_MODEL_TOKEN", required=False)
    catalog_revision = os.environ.get("AIAGENT_MODEL_CATALOG_REVISION", "1").strip() or "1"

    def require_model_proxy(label: str) -> None:
        if config.profile() == "production" and not proxy_url:
            raise config.ConfigError(f"AIAGENT_EGRESS_PROXY_MODEL is required in production ({label})")

    anth = config.secret("AIAGENT_ANTHROPIC_API_KEY", required=False)
    if anth is not None:
        register_secret(anth.reveal())
        secrets.append(anth.reveal())
        require_model_proxy("anthropic")
        try:
            providers["anthropic"] = AnthropicProvider(
                anth,
                proxy_url,
                proxy_token=proxy_token,
                url=os.environ.get("AIAGENT_ANTHROPIC_URL"),  # provider-compatible local test server only
                timeout_s=float(os.environ.get("AIAGENT_ANTHROPIC_TIMEOUT_S", "120")),
            )
        except ValueError as exc:
            raise config.ConfigError(f"invalid anthropic provider configuration: {exc}") from exc
        providers_meta["anthropic"] = _provider_meta("anthropic", "anthropic", providers["anthropic"])
        anth_models_raw = os.environ.get("AIAGENT_ANTHROPIC_MODELS", "").strip()
        if anth_models_raw:
            for m in [x.strip() for x in anth_models_raw.split(",") if x.strip()]:
                routes[m] = [Route("anthropic", m)]
                models_meta[m] = ModelCatalogEntry(logical_model=m, enabled=True, revision="1")
        else:
            routes["claude-sonnet-5-5"] = [
                Route("anthropic", "claude-sonnet-5-5"),
                Route("anthropic", "claude-haiku-5-5"),
            ]
            models_meta["claude-sonnet-5-5"] = ModelCatalogEntry(
                logical_model="claude-sonnet-5-5", enabled=True, revision="1"
            )

    openai_key = config.secret("AIAGENT_OPENAI_API_KEY", required=False)
    if openai_key is not None:
        register_secret(openai_key.reveal())
        secrets.append(openai_key.reveal())
        require_model_proxy("openai")
        try:
            providers["openai"] = OpenAIProvider(
                openai_key,
                proxy_url,
                proxy_token=proxy_token,
                url=os.environ.get("AIAGENT_OPENAI_URL"),
                timeout_s=float(os.environ.get("AIAGENT_OPENAI_TIMEOUT_S", "120")),
            )
        except ValueError as exc:
            raise config.ConfigError(f"invalid openai provider configuration: {exc}") from exc
        providers_meta["openai"] = _provider_meta("openai", "openai", providers["openai"])
        for m in [
            x.strip() for x in os.environ.get("AIAGENT_OPENAI_MODELS", "gpt-4o,gpt-4o-mini").split(",") if x.strip()
        ]:
            routes[m] = [Route("openai", m)]
            models_meta[m] = ModelCatalogEntry(logical_model=m, enabled=True, revision="1")

    compat_url = os.environ.get("AIAGENT_OPENAI_COMPAT_URL")
    if compat_url:
        compat_id = os.environ.get("AIAGENT_OPENAI_COMPAT_PROVIDER_ID", "openai_compat").strip() or "openai_compat"
        compat_key = config.secret("AIAGENT_OPENAI_COMPAT_API_KEY", required=False)
        if compat_key is not None:
            register_secret(compat_key.reveal())
            secrets.append(compat_key.reveal())
        compat_external = os.environ.get("AIAGENT_OPENAI_COMPAT_EXTERNAL", "1") != "0"
        if compat_external:
            require_model_proxy(compat_id)
        compat_headers: dict[str, str] | None = None
        raw_hdrs = os.environ.get("AIAGENT_OPENAI_COMPAT_HEADERS_JSON", "").strip()
        if raw_hdrs:
            try:
                parsed_hdrs = json.loads(raw_hdrs)
                if not isinstance(parsed_hdrs, dict):
                    raise ValueError("must be object")
                compat_headers = {str(k): str(v) for k, v in parsed_hdrs.items()}
            except ValueError as exc:
                raise config.ConfigError("invalid AIAGENT_OPENAI_COMPAT_HEADERS_JSON") from exc
        try:
            providers[compat_id] = OpenAIProvider(
                compat_key,
                proxy_url if compat_external else None,
                proxy_token=proxy_token if compat_external else None,
                url=compat_url,
                provider_name=compat_id,
                external_recipient=compat_external,
                timeout_s=float(os.environ.get("AIAGENT_OPENAI_COMPAT_TIMEOUT_S", "120")),
                extra_headers=compat_headers,
            )
        except ValueError as exc:
            raise config.ConfigError(f"AIAGENT_OPENAI_COMPAT invalid: {exc}") from exc
        providers_meta[compat_id] = _provider_meta(compat_id, "openai_compat", providers[compat_id])
        for m in [
            x.strip() for x in os.environ.get("AIAGENT_OPENAI_COMPAT_MODELS", "local-llm").split(",") if x.strip()
        ]:
            routes[m] = [Route(compat_id, m)]
            models_meta[m] = ModelCatalogEntry(logical_model=m, enabled=True, revision="1")

    gemini_key = config.secret("AIAGENT_GEMINI_API_KEY", required=False)
    if gemini_key is not None:
        register_secret(gemini_key.reveal())
        secrets.append(gemini_key.reveal())
        require_model_proxy("gemini")
        try:
            providers["gemini"] = GeminiProvider(
                gemini_key,
                proxy_url,
                proxy_token=proxy_token,
                url_template=os.environ.get("AIAGENT_GEMINI_URL_TEMPLATE"),
                timeout_s=float(os.environ.get("AIAGENT_GEMINI_TIMEOUT_S", "120")),
            )
        except ValueError as exc:
            raise config.ConfigError(f"invalid gemini provider configuration: {exc}") from exc
        providers_meta["gemini"] = _provider_meta("gemini", "gemini", providers["gemini"])
        for m in [
            x.strip()
            for x in os.environ.get("AIAGENT_GEMINI_MODELS", "gemini-2.5-flash,gemini-2.5-pro").split(",")
            if x.strip()
        ]:
            routes[m] = [Route("gemini", m)]
            models_meta[m] = ModelCatalogEntry(logical_model=m, enabled=True, revision="1")

    # Optional structured operator catalog (file or JSON env; never carries inline secrets).
    raw_catalog = os.environ.get("AIAGENT_MODEL_CATALOG_JSON", "").strip()
    catalog_file = os.environ.get("AIAGENT_MODEL_CATALOG_FILE", "").strip()
    if catalog_file:
        try:
            raw_catalog = Path(catalog_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise config.ConfigError(f"cannot read AIAGENT_MODEL_CATALOG_FILE: {exc}") from exc
    if raw_catalog:
        try:
            cat_doc = json.loads(raw_catalog)
            if not isinstance(cat_doc, dict):
                raise ValueError("catalog must be a JSON object")
        except ValueError as exc:
            raise config.ConfigError(f"invalid model catalog JSON: {exc}") from exc
        if cat_doc.get("revision") is not None:
            catalog_revision = str(cat_doc["revision"])
        for pid, pspec in (cat_doc.get("providers") or {}).items():
            if not isinstance(pspec, dict):
                raise config.ConfigError(f"invalid provider spec for {pid}")
            if "apiKey" in pspec or "api_key" in pspec or "secret" in pspec:
                raise config.ConfigError("inline API keys are forbidden in model catalog; use apiKeySecretName")
            p_enabled = bool(pspec.get("enabled", True))
            p_rev = str(pspec.get("revision", "1"))
            kind = str(pspec.get("kind") or pid)
            ext = bool(pspec.get("externalRecipient", pspec.get("external_recipient", kind != "fake")))
            secret_name = pspec.get("apiKeySecretName") or pspec.get("api_key_secret_name")
            p_key = config.secret(str(secret_name), required=False) if secret_name else None
            if p_key is not None:
                register_secret(p_key.reveal())
                secrets.append(p_key.reveal())
            if ext and p_enabled:
                require_model_proxy(pid)
            endpoint = pspec.get("endpoint")
            timeout_s = float(pspec.get("timeoutS", 120.0))
            max_ctx_chars = int(pspec.get("maxContextChars", 400_000))
            max_out_tokens = int(pspec.get("maxOutputTokens", 4096))
            try:
                if kind == "fake":
                    prov_obj: Any = FakeModelProvider()
                elif kind == "anthropic":
                    if p_key is None:
                        raise config.ConfigError(f"provider {pid}: anthropic requires apiKeySecretName")
                    prov_obj = AnthropicProvider(
                        p_key,
                        proxy_url if ext else None,
                        proxy_token=proxy_token if ext else None,
                        url=str(endpoint) if endpoint else None,
                        provider_name=pid,
                        external_recipient=ext,
                        max_context_chars=max_ctx_chars,
                        max_output_tokens=max_out_tokens,
                        timeout_s=timeout_s,
                    )
                elif kind == "gemini":
                    if p_key is None:
                        raise config.ConfigError(f"provider {pid}: gemini requires apiKeySecretName")
                    prov_obj = GeminiProvider(
                        p_key,
                        proxy_url if ext else None,
                        proxy_token=proxy_token if ext else None,
                        url_template=str(endpoint) if endpoint else None,
                        provider_name=pid,
                        external_recipient=ext,
                        max_context_chars=max_ctx_chars,
                        max_output_tokens=max_out_tokens,
                        timeout_s=timeout_s,
                    )
                elif kind in ("openai", "openai_compat"):
                    prov_obj = OpenAIProvider(
                        p_key,
                        proxy_url if ext else None,
                        proxy_token=proxy_token if ext else None,
                        url=str(endpoint) if endpoint else None,
                        provider_name=pid,
                        external_recipient=ext,
                        max_context_chars=max_ctx_chars,
                        max_output_tokens=max_out_tokens,
                        timeout_s=timeout_s,
                        include_usage=bool(pspec.get("includeUsage", True)),
                        extra_headers=pspec.get("extraHeaders"),
                        supports_tools=bool(pspec.get("supportsTools", True)),
                    )
                else:
                    raise config.ConfigError(f"unsupported provider kind {kind!r}")
            except ValueError as exc:
                raise config.ConfigError(f"invalid provider {pid}: {exc}") from exc
            if p_enabled:
                providers[pid] = prov_obj
            providers_meta[pid] = _provider_meta(pid, kind, prov_obj, enabled=p_enabled, revision=p_rev)

        for mk, mspec in (cat_doc.get("models") or {}).items():
            if not isinstance(mspec, dict):
                raise config.ConfigError(f"invalid model spec for {mk}")
            m_enabled = bool(mspec.get("enabled", True))
            m_rev = str(mspec.get("revision", "1"))
            models_meta[str(mk)] = ModelCatalogEntry(
                logical_model=str(mk),
                enabled=m_enabled,
                revision=m_rev,
                require_known_rate=bool(mspec.get("requireKnownRate", False)),
                require_provider_hard_cap=bool(mspec.get("requireProviderHardCap", False)),
            )
            if isinstance(mspec.get("rate"), dict):
                try:
                    route_rates[str(mk)] = _parse_rate_spec(mspec["rate"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise config.ConfigError(f"invalid rate for model {mk}: {exc}") from exc
            route_items = mspec.get("routes")
            if isinstance(route_items, list) and route_items:
                built_routes: list[Route] = []
                for it in route_items:
                    if not isinstance(it, dict):
                        raise config.ConfigError(f"invalid route item for {mk}")
                    rp = str(it["provider"])
                    rm = str(it["model"])
                    cap_ovr = None
                    if isinstance(it.get("capabilities"), dict):
                        p_obj = providers.get(rp)
                        ext_rec = (
                            bool(getattr(p_obj, "external_recipient", rp != "fake")) if p_obj is not None else True
                        )
                        cap_ovr = _parse_capability_override(
                            it["capabilities"], provider=rp, external_recipient=ext_rec
                        )
                    built_routes.append(
                        Route(
                            provider=rp,
                            provider_model=rm,
                            weight=int(it.get("weight", 1)),
                            revision=str(it.get("revision", m_rev)),
                            enabled=bool(it.get("enabled", True)),
                            capability_override=cap_ovr,
                            provider_hard_cap_verified=bool(it.get("providerHardCapVerified", False)),
                        )
                    )
                routes[str(mk)] = built_routes

    custom_routes_raw = os.environ.get("AIAGENT_MODEL_ROUTES_JSON")
    if custom_routes_raw:
        try:
            parsed_routes = json.loads(custom_routes_raw)
            if not isinstance(parsed_routes, dict):
                raise ValueError("AIAGENT_MODEL_ROUTES_JSON must be a JSON object")
            for model_key, items in parsed_routes.items():
                if not isinstance(items, list) or not items:
                    raise ValueError(f"invalid route list for {model_key}")
                routes[str(model_key)] = [
                    Route(
                        str(it["provider"]),
                        str(it["model"]),
                        int(it.get("weight", 1)),
                        revision=str(it.get("revision", "1")),
                        enabled=bool(it.get("enabled", True)),
                        provider_hard_cap_verified=bool(it.get("providerHardCapVerified", False)),
                    )
                    for it in items
                ]
                models_meta.setdefault(
                    str(model_key),
                    ModelCatalogEntry(logical_model=str(model_key), enabled=True, revision="1"),
                )
        except (ValueError, KeyError, TypeError) as exc:
            raise config.ConfigError("invalid AIAGENT_MODEL_ROUTES_JSON") from exc

    raw_rates = os.environ.get("AIAGENT_MODEL_RATES_JSON")
    if raw_rates:
        try:
            parsed_rates = json.loads(raw_rates)
            if not isinstance(parsed_rates, dict):
                raise ValueError("AIAGENT_MODEL_RATES_JSON must be a JSON object")
            for mk, rspec in parsed_rates.items():
                if isinstance(rspec, dict):
                    route_rates[str(mk)] = _parse_rate_spec(rspec)
        except Exception as exc:
            raise config.ConfigError(f"invalid AIAGENT_MODEL_RATES_JSON: {exc}") from exc

    catalog = ModelCatalog(revision=catalog_revision, providers_meta=providers_meta, models_meta=models_meta)
    return providers, routes, secrets, route_rates, catalog


def load_model_config_from_env() -> tuple[dict[str, Any], dict[str, list[Route]], list[str]]:
    providers, routes, secrets, _, _ = load_model_registry_from_env()
    return providers, routes, secrets


def load_embedding_providers_from_env() -> dict[str, Any]:
    """Configure gateway-held embedding providers (secrets never leave Model Gateway)."""
    provider_name, _, cfg_dims = config.configured_embedding_provider_and_model()
    emb: dict[str, Any] = {}
    if config.profile() != "production":
        emb["fake"] = FakeEmbeddingProvider(dimensions=cfg_dims)
    if provider_name == "local":
        from pathlib import Path

        from .local_embedding_manager import EmbeddingModelManagerError, resolve_local_embedding_model_dir
        from .providers import ProviderError

        try:
            model_dir, _ = resolve_local_embedding_model_dir()
        except EmbeddingModelManagerError as exc:
            log.warning("local embedding provider not wired: %s", exc.code)
            model_dir = ""
        if not model_dir:
            log.warning(
                "local embedding provider not wired: no local model installed "
                "(download via Settings -> AI Models UI or set AIAGENT_MEMORY_EMBEDDING_MODEL_DIR)"
            )
        elif not Path(model_dir).expanduser().is_dir():
            log.warning("local embedding provider not wired: EMBEDDING_MODEL_DIR_MISSING")
        else:
            try:
                emb["local"] = LocalOnnxEmbeddingProvider.from_env(dimensions=cfg_dims)
            except ProviderError as exc:
                log.warning("local embedding provider not wired: %s", exc.code)
            except config.ConfigError as exc:
                log.warning("local embedding provider not wired: CONFIG_ERROR (%s)", exc)
    proxy_url = os.environ.get("AIAGENT_EGRESS_PROXY_MODEL")
    proxy_token = config.secret("AIAGENT_EGRESS_MODEL_TOKEN", required=False)

    openai_key = config.secret("AIAGENT_OPENAI_API_KEY", required=False)
    if openai_key is not None and (config.profile() != "production" or proxy_url):
        emb["openai"] = OpenAIEmbeddingProvider(
            openai_key,
            proxy_url,
            proxy_token=proxy_token,
            url=os.environ.get("AIAGENT_OPENAI_EMBED_URL"),
            dimensions=cfg_dims,
            timeout_s=float(os.environ.get("AIAGENT_OPENAI_TIMEOUT_S", "30")),
        )

    compat_embed_url = os.environ.get("AIAGENT_OPENAI_COMPAT_EMBED_URL")
    if compat_embed_url:
        compat_key = config.secret("AIAGENT_OPENAI_COMPAT_API_KEY", required=False)
        compat_external = os.environ.get("AIAGENT_OPENAI_COMPAT_EXTERNAL", "1") != "0"
        if not compat_external or config.profile() != "production" or proxy_url:
            emb["openai_compat"] = OpenAIEmbeddingProvider(
                compat_key,
                proxy_url if compat_external else None,
                proxy_token=proxy_token if compat_external else None,
                url=compat_embed_url,
                provider_name="openai_compat",
                external_recipient=compat_external,
                dimensions=cfg_dims,
                timeout_s=float(os.environ.get("AIAGENT_OPENAI_COMPAT_TIMEOUT_S", "30")),
            )

    gemini_key = config.secret("AIAGENT_GEMINI_API_KEY", required=False)
    if gemini_key is not None and (config.profile() != "production" or proxy_url):
        emb["gemini"] = GeminiEmbeddingProvider(
            gemini_key,
            proxy_url,
            proxy_token=proxy_token,
            url_template=os.environ.get("AIAGENT_GEMINI_EMBED_URL_TEMPLATE"),
            dimensions=cfg_dims,
            timeout_s=float(os.environ.get("AIAGENT_GEMINI_TIMEOUT_S", "30")),
        )
    return emb


def build_providers_ready_check(
    providers: dict[str, Any],
    routes: dict[str, Any],
    *,
    profile: str | None = None,
) -> Callable[[], Coroutine[Any, Any, tuple[bool, str]]]:
    """Secret-free readiness check for Model Gateway provider/route configuration."""

    async def providers_ready() -> tuple[bool, str]:
        prof = profile if profile is not None else config.profile()
        if not providers:
            return False, "no_providers_configured"
        if prof == "production" and set(providers.keys()) <= {"fake"}:
            return False, "no_real_provider_configured"
        if not routes:
            return False, "no_routes_configured"
        return True, "ok"

    return providers_ready


def build_memory_extraction_worker(
    db: Database,
    gw: ModelGateway,
    ingest: MemoryIngest,
    *,
    worker_id: str = "mem0-extract",
) -> Any:
    """Composition-root factory wiring MemoryExtractionWorker with real ModelGateway + MemoryIngest (P1-01)."""
    from datetime import UTC, datetime

    from .memory_indexer import MemoryExtractionWorker

    def _ingest_put_canonical(tid: str, oid: str, wid: str, task_id: str, text: str, loc: str) -> str:
        return ingest.put_source(
            tenant_id=tid,
            owner_id=oid,
            workspace_id=wid,
            task_id=task_id,
            source_ref=task_id,
            locator_ref=loc,
            observed_at=datetime.now(UTC).isoformat(),
            body=text.encode("utf-8"),
        )

    ring = getattr(ingest, "ring", None) or getattr(gw, "context_key", None)
    return MemoryExtractionWorker(
        db,
        worker_id=worker_id,
        complete_fn=gw.complete_background_extraction_sync,
        ingest_put_fn=_ingest_put_canonical,
        key_ring=ring,
    )


def main_model() -> None:
    setup("model_gateway")
    config.require_isolation("model_gateway")
    keys = parse_keys(config.secret("AIAGENT_MODEL_GATEWAY_RPC_KEYS").reveal())  # type: ignore[union-attr]
    dsn = config.secret("AIAGENT_MODEL_GATEWAY_DSN").reveal()  # type: ignore[union-attr]

    providers, routes, secrets, route_rates, catalog = load_model_registry_from_env()

    if config.profile() == "production" and providers.keys() == {"fake"}:
        providers.pop("fake", None)
        routes.pop("fake-gateway", None)
        if catalog is not None:
            catalog.providers_meta.pop("fake", None)
            catalog.models_meta.pop("fake-gateway", None)
        print(
            "model_gateway: starting without static provider keys (user-managed AI connections mode; FakeModel disabled in production)",
            file=sys.stderr,
        )
    # Static recipient consent is a deployment fact (data-processing agreement); the
    # per-user grant is separate and is re-checked in the database on every admission.
    consent = {
        (a, b) for x in os.environ.get("AIAGENT_MODEL_CONSENT", "").split(",") if ":" in x for a, b in [x.split(":", 1)]
    }
    resources.enforce_startup_feasibility("model_gateway")
    gov = resources.ResourceGovernor()
    db = Database(dsn, max_size=resources.db_pool_max_size("model_gateway", default=8), name="model_gateway")
    ring = load_key_ring()
    for key in ring.keys.values():
        register_secret(key.hex())
    context_key = ring
    # The external tombstone log is a Memory egress authority, not only a restore
    # input. Without it the gateway still starts (ordinary model calls keep
    # working) but every Context/Memory send is denied.
    tombstone_log = None
    try:
        tombstone_log = memory_tombstones.log_from_env()
    except (memory_tombstones.TombstoneError, config.ConfigError) as exc:
        if config.profile() == "production":
            print(f"model_gateway: Memory egress disabled: {type(exc).__name__}", file=sys.stderr)
    mcp_authority = None
    if os.environ.get("AIAGENT_MCP_ENABLED", "").strip() == "1":
        from aiagent_mcp_adapter.config import adapter_enabled

        from .mcp_authority import PostgresMcpAuthority

        if not adapter_enabled():
            raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires MCP_ADAPTER_ENABLED=1")
        mcp_authority = PostgresMcpAuthority(db, require_core_run=True)
        if not mcp_authority.schema_ready():
            raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires applied 0001_initial (MCP authority) migration")
    embedding_providers = load_embedding_providers_from_env()
    gw = ModelGateway(  # type: ignore[arg-type]
        db,
        providers,
        routes,
        consent=consent,
        secrets=secrets,
        context_key=context_key,
        tombstone_log=tombstone_log,
        nli_model=os.environ.get("AIAGENT_NLI_MODEL"),
        route_rates=route_rates,
        mcp_authority=mcp_authority,
        embedding_providers=embedding_providers,
        catalog=catalog,
        governor=gov,
    )
    gw.recover_orphans(float(config.env_int("AIAGENT_ATTEMPT_ORPHAN_S", 600)))
    ingest = MemoryIngest(db, ring, max_bytes=config.env_int("AIAGENT_MEMORY_SOURCE_MAX_BYTES", 2_000_000))
    mem_worker = None
    extract_worker = None
    bg_tasks: list[Any] = []
    if config.semantic_memory_availability_decision(profile=config.profile())[0]:
        from .memory_indexer import MemoryIndexWorker

        mem_worker = MemoryIndexWorker(db, ring, embedding_providers=embedding_providers, governor=gov)
        gw.memory_index_worker = mem_worker
        bg_tasks.append(mem_worker.run_loop)
        if config.memory_extraction_availability_decision(profile=config.profile())[0]:
            extract_worker = build_memory_extraction_worker(db, gw, ingest, worker_id=f"mem0-extract-{os.getpid()}")
            bg_tasks.append(extract_worker.run_loop)
    srv = build_model_server(
        db,
        keys,
        config.env("AIAGENT_MODEL_GATEWAY_ENDPOINT"),
        gw,
        ingest=ingest,
    )
    asyncio.run(
        _serve(
            "model_gateway",
            srv,
            db,
            config.env_int("AIAGENT_HEALTH_PORT", 0) or None,
            background_tasks=bg_tasks or None,
            governor=gov,
            on_close=gw.close,
            extra_checks={"providers": build_providers_ready_check(providers, routes)},
        )
    )


async def _browser_idle_cleanup_loop(
    gw: ToolGateway,
    gov: resources.ResourceGovernor,
    stopping: asyncio.Event,
    *,
    poll_interval_s: float = 15.0,
) -> None:
    """Reclaim idle Chromium processes periodically or immediately under memory pressure/drain."""
    idle_s = float(max(10, config.env_int("AIAGENT_BROWSER_IDLE_SHUTDOWN_S", 120)))
    while not stopping.is_set():
        try:
            await asyncio.wait_for(stopping.wait(), timeout=poll_interval_s)
            break
        except TimeoutError:
            pass
        browser_exec = gw.executors.get("browser_fixture")
        fn = getattr(browser_exec, "shutdown_if_idle", None)
        if not callable(fn):
            continue
        decision = gov.current_decision()
        effective_idle_s = 0.0 if decision.pressure_level in ("SOFT_PRESSURE", "DRAINING", "EMERGENCY_STOP") else idle_s
        try:
            await fn(max_idle_s=effective_idle_s)
        except TypeError:
            await fn()
        except Exception:
            pass


def main_tool() -> None:
    setup("tool_gateway")
    config.require_isolation("tool_gateway")
    keys = parse_keys(config.secret("AIAGENT_TOOL_GATEWAY_RPC_KEYS").reveal())  # type: ignore[union-attr]
    dsn = config.secret("AIAGENT_TOOL_GATEWAY_DSN").reveal()  # type: ignore[union-attr]
    sentinel = None
    if os.environ.get("AIAGENT_SENTINEL_ENDPOINT"):
        skey = bytes.fromhex(config.secret("AIAGENT_SENTINEL_CLIENT_KEY").reveal())  # type: ignore[union-attr]
        sentinel = RpcSentinel(RpcClient(os.environ["AIAGENT_SENTINEL_ENDPOINT"], "tool_gateway", skey))
    browser_ring_ok = False
    if config.profile() == "production":
        try:
            ring = load_browser_key_ring()
            for key in ring.keys.values():
                register_secret(key.hex())
            browser_ring_ok = True
        except config.ConfigError:
            browser_ring_ok = False
    for sec_name in ("AIAGENT_PREVIEW_ATTESTATION_KEY", "AIAGENT_PREVIEW_CAPABILITY_KEY"):
        sec_val = config.secret(sec_name, required=False)
        if sec_val is not None:
            register_secret(sec_val.reveal())
    gh_tokens_raw = config.secret("AIAGENT_GITHUB_BINDING_TOKENS_JSON", required=False)
    if gh_tokens_raw is not None:
        try:
            gh_tokens_obj = json.loads(gh_tokens_raw.reveal())
            if isinstance(gh_tokens_obj, dict):
                for entry in gh_tokens_obj.values():
                    if isinstance(entry, dict) and isinstance(entry.get("token"), str) and entry["token"].strip():
                        register_secret(entry["token"].strip())
        except ValueError:
            pass
    config.require_production_safety(
        "tool_gateway",
        {
            "Sentinel endpoint configured": sentinel is not None,
            "egress proxy configured": bool(os.environ.get("AIAGENT_EGRESS_PROXY")),
            "browser storage key ring configured": browser_ring_ok,
        },
    )
    resources.enforce_startup_feasibility("tool_gateway")
    gov = resources.ResourceGovernor()
    db = Database(dsn, max_size=resources.db_pool_max_size("tool_gateway", default=8), name="tool_gateway")
    from .ntlint_configured_runtime import configured_ntlint_runtime
    from .ntlint_dry_run_service import NtlintDryRunServiceAdapter

    ntlint_runtime = configured_ntlint_runtime(db)
    ntlint_service = NtlintDryRunServiceAdapter(ntlint_runtime) if ntlint_runtime is not None else None
    from .tool_gateway import ToolGateway

    gw = ToolGateway(
        db,
        executors_from_env(db=db, sentinel=sentinel),
        sentinel=sentinel,
        governor=gov,
        ntlint_dry_run_service=ntlint_service,
    )
    srv = build_tool_server(keys, config.env("AIAGENT_TOOL_GATEWAY_ENDPOINT"), gw)

    async def idle_cleanup_task(stopping: asyncio.Event) -> None:
        await _browser_idle_cleanup_loop(gw, gov, stopping)

    asyncio.run(
        _serve(
            "tool_gateway",
            srv,
            db,
            config.env_int("AIAGENT_HEALTH_PORT", 0) or None,
            background_tasks=[idle_cleanup_task],
            governor=gov,
            on_close=gw.aclose,
        )
    )


if __name__ == "__main__":
    {"model": main_model, "tool": main_tool}[sys.argv[1]]()
