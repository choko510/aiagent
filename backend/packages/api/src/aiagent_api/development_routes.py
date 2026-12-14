"""DEV-09 FastAPI routes for Autonomous Software Development (Projects, Cycles, Design/Demo, Previews, Debug, PRs).

Hardened against PR #122 Round 1..5 reviews:
- Zero Tool Gateway DB credentials or GitHub binding tokens in API: mutating PR dispatches, reconciliations, and
  PR Guardian GitHub reads route exclusively through authenticated ToolGateway RPC
  (`AIAGENT_TOOL_GATEWAY_ENDPOINT` + `AIAGENT_API_TOOL_RPC_KEY`).
- Browser Debugger routes strictly through ToolGateway (`tool.preview_debug` -> signed `PreviewCapability` to Sandbox Cell).
- Repository Binding is verified in PostgreSQL (`agent.verify_dev_repository_binding`) before project creation or PR dispatch.
- Preflight intent & approval validation runs BEFORE `begin_pr_record` so invalid/tampered requests never consume an intent.
- Reconcile refuses `FAILED` records and delegates strictly to ToolGateway's canonical CAS reconciler.
- Required CI checks are derived authoritatively from Project policy + GitHub Branch Protection.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from aiagent_core import commands, config, control
from aiagent_core.commands import CommandError, Scope
from aiagent_core.db import Database
from aiagent_core.events import append_event
from aiagent_core.rpc import RpcClient
from aiagent_development.browser_debugger import AutonomousBrowserDebugger, DebugReport
from aiagent_development.contracts import (
    DevelopmentError,
    EffectUnknown,
    InvalidEvidence,
    InvalidPath,
    ProjectScope,
    ScopeDenied,
    StaleReference,
    StateConflict,
    require_sha,
)
from aiagent_development.github_egress import canonical_pr_request, pr_request_sha256
from aiagent_development.pg_store import PostgresCycleStore, PreviewBroker
from aiagent_development.pr_guardian import PrGuardian
from aiagent_development.store import PostgresDevStore
from aiagent_domain import is_uuid7, sha256_hex, uuid7
from aiagent_domain.rpcwire import RpcError
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

_SYNTHETIC_DEMO_ACTIONS = frozenset({"click_demo", "toggle_theme", "switch_viewport"})


_MAX_JSON_BODY_BYTES = 65_536


async def _parse_json_obj(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > _MAX_JSON_BODY_BYTES:
        raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
    try:
        body = json.loads(raw) if raw else {}
    except ValueError:
        raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
    if not isinstance(body, dict):
        raise HTTPException(422, detail={"error": "JSON_OBJECT_REQUIRED"})
    return body


def _raise_dev_http(exc: DevelopmentError) -> None:
    if isinstance(exc, (InvalidEvidence, InvalidPath)):
        raise HTTPException(422, detail={"error": str(exc)}) from None
    if isinstance(exc, ScopeDenied):
        raise HTTPException(403, detail={"error": str(exc)}) from None
    if isinstance(exc, (StateConflict, StaleReference)):
        raise HTTPException(409, detail={"error": str(exc)}) from None
    if isinstance(exc, EffectUnknown):
        raise HTTPException(502, detail={"error": "EFFECT_UNKNOWN", "message": str(exc)}) from None
    raise HTTPException(400, detail={"error": str(exc)}) from None


def _resolve_tool_gateway_rpc() -> RpcClient:
    endpoint = (os.environ.get("AIAGENT_TOOL_GATEWAY_ENDPOINT") or "").strip()
    key = config.secret("AIAGENT_API_TOOL_RPC_KEY", required=False)
    if not endpoint or key is None:
        raise HTTPException(503, detail={"error": "TOOL_GATEWAY_RPC_UNAVAILABLE"})
    return RpcClient(endpoint, "api", bytes.fromhex(key.reveal().strip()), timeout_s=35.0)


def register_development_routes(
    app: FastAPI,
    *,
    get_db: Callable[[], Database],
    scope_dep: Any,
    sentinel: Any = None,
    egress_proxy: str | None = None,
    dev_github_client: Any = None,
    dev_debug_probe_fn: Any = None,
    tool_gateway: Any = None,
) -> None:
    del sentinel, egress_proxy

    async def _ntlint_gateway_call(method: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            direct_method = {
                "run_ntlint_user_dry_run": "run_ntlint_user_request",
            }.get(method, method)
            direct = getattr(tool_gateway, direct_method, None) if tool_gateway is not None else None
            if callable(direct):
                direct_args = {
                    "tenant_id": str(body["tenantId"]),
                    "owner_user_id": str(body["ownerUserId"]),
                    "workspace_id": str(body["workspaceId"]),
                    "project_id": str(body["projectId"]),
                    "cycle_id": str(body["cycleId"]),
                    **({"paths": body["paths"], "arm": body["arm"]} if "paths" in body else {}),
                    **({"request_id": body["requestId"]} if "requestId" in body else {}),
                }
                return cast(dict[str, Any], await direct(**direct_args))
            cli = (
                tool_gateway
                if tool_gateway is not None and hasattr(tool_gateway, "call")
                else _resolve_tool_gateway_rpc()
            )
            rpc_method = {
                "ntlint_dry_run_candidates": "ntlint_dry_run_candidates",
                "run_ntlint_dry_run": "ntlint_dry_run",
                "run_ntlint_user_dry_run": "ntlint_user_dry_run",
                "ntlint_dry_run_history": "ntlint_dry_run_history",
            }.get(method)
            if rpc_method is None:
                raise RuntimeError("ntlint RPC method is unavailable")
            return await cli.call("tool." + rpc_method, body)
        except RpcError as exc:
            if exc.code in {"NOT_FOUND", "NTLINT_CYCLE_UNAVAILABLE"}:
                raise HTTPException(404, detail={"error": "NTLINT_CYCLE_UNAVAILABLE"}) from None
            if exc.code.endswith("_UNAVAILABLE"):
                raise HTTPException(503, detail={"error": exc.code}) from None
            if exc.code == "BAD_REQUEST":
                raise HTTPException(422, detail={"error": "INVALID_NTLINT_REQUEST"}) from None
            if exc.code == "NTLINT_RUNNER_BUSY":
                raise HTTPException(429, detail={"error": exc.code}) from None
            if exc.code in {"INTENT_CONFLICT", "NTLINT_EFFECT_UNKNOWN"}:
                raise HTTPException(409, detail={"error": exc.code}) from None
            if exc.code == "NTLINT_RUN_CLAIM_UNAVAILABLE":
                raise HTTPException(409, detail={"error": exc.code}) from None
            raise HTTPException(502, detail={"error": "NTLINT_GATEWAY_ERROR", "code": exc.code}) from None
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(503, detail={"error": "TOOL_GATEWAY_RPC_UNAVAILABLE"}) from exc

    def _ntlint_estimate(value: object, *, expected_files: int | None = None) -> dict[str, Any]:
        if not isinstance(value, dict) or value.get("status") not in ("ESTIMATED", "NO_TESTS"):
            raise HTTPException(502, detail={"error": "NTLINT_ESTIMATE_STATUS_INVALID"})
        counts = ("tests", "files", "questions", "estimatedInputTokens")
        if any(type(value.get(key)) is not int or not 0 <= value[key] <= 10_000_000 for key in counts):
            raise HTTPException(502, detail={"error": "NTLINT_ESTIMATE_COUNT_INVALID"})
        if expected_files is not None and value["files"] != expected_files:
            raise HTTPException(502, detail={"error": "NTLINT_ESTIMATE_FILE_COUNT_MISMATCH"})
        if (
            type(value.get("displayedUsd")) is not str
            or re.fullmatch(r"[0-9]{1,8}\.[0-9]{4}", value["displayedUsd"]) is None
        ):
            raise HTTPException(502, detail={"error": "NTLINT_ESTIMATE_USD_INVALID"})
        if (
            type(value.get("displayedUsdPerMillion")) is not str
            or re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8})?", value["displayedUsdPerMillion"]) is None
        ):
            raise HTTPException(502, detail={"error": "NTLINT_ESTIMATE_RATE_INVALID"})
        return {key: value[key] for key in (*counts, "status", "displayedUsd", "displayedUsdPerMillion")}

    def _ntlint_history_item(value: object, *, expected_commit: str) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise HTTPException(502, detail={"error": "NTLINT_HISTORY_INVALID"})
        status = value.get("status")
        execution_id, receipt_id = value.get("executionId"), value.get("receiptId")
        commit_sha, paths = value.get("commitSha"), value.get("paths")
        if (
            status not in ("ESTIMATED", "NO_TESTS")
            or type(execution_id) is not str
            or not is_uuid7(execution_id)
            or type(receipt_id) is not str
            or not is_uuid7(receipt_id)
            or commit_sha != expected_commit
            or not isinstance(paths, list)
            or not 1 <= len(paths) <= 55
            or any(type(path) is not str for path in paths)
            or len(set(paths)) != len(paths)
        ):
            raise HTTPException(502, detail={"error": "NTLINT_HISTORY_INVALID"})
        from aiagent_development.paths import safe_relative_path

        try:
            if any(safe_relative_path(path) != path or path.startswith("-") for path in paths):
                raise ValueError
        except (InvalidPath, ValueError):
            raise HTTPException(502, detail={"error": "NTLINT_HISTORY_INVALID"}) from None
        created_at = value.get("createdAt")
        if created_at is not None and (type(created_at) is not str or len(created_at) > 64):
            raise HTTPException(502, detail={"error": "NTLINT_HISTORY_INVALID"})
        return {
            "status": status,
            "commitSha": commit_sha,
            "paths": paths,
            "executionId": execution_id,
            "receiptId": receipt_id,
            "estimate": _ntlint_estimate(value.get("estimate"), expected_files=len(paths)),
            **({"createdAt": created_at} if created_at is not None else {}),
        }

    async def _ntlint_cycle_scope(project_id: str, cycle_id: str, s: Scope) -> tuple[dict[str, Any], dict[str, Any]]:
        if (
            not isinstance(project_id, str)
            or re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,62}", project_id) is None
            or not isinstance(cycle_id, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", cycle_id) is None
        ):
            raise HTTPException(404)
        st = _store()
        project = await asyncio.to_thread(
            st.get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
        )
        cycle = await asyncio.to_thread(
            st.get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if project is None or cycle is None or cycle.get("projectId") != project_id:
            raise HTTPException(404)
        if cycle.get("phase") not in ("COMMITTED", "REVIEWING", "CODE_READY") or not isinstance(
            cycle.get("commitSha"), str
        ):
            raise HTTPException(409, detail={"error": "NTLINT_REQUIRES_COMMITTED_CYCLE"})
        return project, cycle

    def _store() -> PostgresDevStore:
        return PostgresDevStore(get_db())

    def _previews() -> PreviewBroker:
        return PreviewBroker(get_db())

    def _read_pr_via_gateway(scope: ProjectScope, intent_ref: str, path: str) -> tuple[int, Any]:
        if dev_github_client is not None:
            return tuple(dev_github_client.read_get(scope, intent_ref, path))  # type: ignore[return-value]
        try:
            if tool_gateway is not None:
                res = asyncio.run(
                    tool_gateway.dispatch_dev_pr_read(
                        tenant_id=scope.tenant_id,
                        owner_user_id=scope.owner_user_id,
                        workspace_id=scope.workspace_id,
                        project_id=scope.project_id,
                        intent_id=intent_ref,
                        repository=scope.repository,
                        branch=scope.branch,
                        path=path,
                    )
                )
            else:
                cli = _resolve_tool_gateway_rpc()
                res = asyncio.run(
                    cli.call(
                        "tool.dev_pr_read",
                        {
                            "tenantId": scope.tenant_id,
                            "ownerUserId": scope.owner_user_id,
                            "workspaceId": scope.workspace_id,
                            "projectId": scope.project_id,
                            "intentId": intent_ref,
                            "repository": scope.repository,
                            "branch": scope.branch,
                            "path": path,
                        },
                    )
                )
        except RpcError as exc:
            if exc.code == "EFFECT_UNKNOWN":
                raise EffectUnknown(str(exc)) from None
            raise ScopeDenied(str(exc)) from None
        return int(res["status"]), res["body"]

    async def _dispatch_pr_via_gateway(
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        intent_id: str,
        expected_args: dict[str, Any],
    ) -> dict[str, Any]:
        if tool_gateway is not None:
            return dict(
                await tool_gateway.dispatch_approved_dev_pr(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    intent_id=intent_id,
                    expected_args=expected_args,
                )
            )
        cli = _resolve_tool_gateway_rpc()
        return dict(
            await cli.call(
                "tool.dev_pr_dispatch",
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "workspaceId": workspace_id,
                    "intentId": intent_id,
                    "args": expected_args,
                },
            )
        )

    async def _reconcile_via_gateway(*, tenant_id: str, owner_user_id: str, intent_id: str) -> dict[str, Any]:
        if tool_gateway is not None:
            return dict(await tool_gateway.reconcile(tenant_id, intent_id, owner_user_id=owner_user_id))
        cli = _resolve_tool_gateway_rpc()
        return dict(
            await cli.call(
                "tool.reconcile",
                {"tenantId": tenant_id, "ownerUserId": owner_user_id, "intentId": intent_id},
            )
        )

    async def _dispatch_preview_debug_via_gateway(
        *,
        tenant_id: str,
        owner_user_id: str,
        cycle_id: str,
        lease_id: str,
        preview_token: str,
        target_port: int,
        task_id: str,
        run_id: str,
        path: str,
        revoke_after: bool,
    ) -> DebugReport:
        """Route Browser Preview debug strictly through ToolGateway so API never holds Sandbox/Capability keys (R3-02/R3-03)."""
        if tool_gateway is not None:
            raw = dict(
                await tool_gateway.dispatch_preview_debug(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    cycle_id=cycle_id,
                    lease_id=lease_id,
                    preview_token=preview_token,
                    target_port=target_port,
                    task_id=task_id,
                    run_id=run_id,
                    path=path,
                    revoke_after=revoke_after,
                )
            )
        else:
            endpoint = (os.environ.get("AIAGENT_TOOL_GATEWAY_ENDPOINT") or "").strip()
            key = config.secret("AIAGENT_API_TOOL_RPC_KEY", required=False)
            if not endpoint or key is None:
                raise ScopeDenied("SANDBOX_CELL_REQUIRED: ToolGateway preview RPC is not configured")
            cli = RpcClient(endpoint, "api", bytes.fromhex(key.reveal().strip()), timeout_s=65.0)
            raw = dict(
                await cli.call(
                    "tool.preview_debug",
                    {
                        "tenantId": tenant_id,
                        "ownerUserId": owner_user_id,
                        "cycleId": cycle_id,
                        "leaseId": lease_id,
                        "previewToken": preview_token,
                        "targetPort": target_port,
                        "taskId": task_id,
                        "runId": run_id,
                        "path": path,
                        "revokeAfter": revoke_after,
                    },
                )
            )
        return DebugReport(
            commit_sha=str(raw["commitSha"]),
            source_url_redacted=str(raw["sourceUrlRedacted"]),
            console_errors=tuple(str(x) for x in raw.get("consoleErrors", ())),
            network_errors=tuple(str(x) for x in raw.get("networkErrors", ())),
            layout_issues=tuple(str(x) for x in raw.get("layoutIssues", ())),
            status=str(raw["status"]),
        )

    # ------------------------------------------------------------------ Projects
    @app.get("/v1/development/projects")
    async def list_dev_projects(s: Scope = Depends(scope_dep), limit: int = 50) -> dict[str, Any]:  # noqa: B008
        items = await asyncio.to_thread(
            _store().list_projects,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            limit=limit,
        )
        return {"schemaVersion": "1.0", "items": items}

    @app.post("/v1/development/projects", status_code=201)
    async def create_dev_project(request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        try:
            proj = await asyncio.to_thread(
                _store().create_project,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                project_id=body.get("projectId"),
                name=str(body.get("name") or ""),
                repository=str(body.get("repository") or ""),
                default_branch=str(body.get("defaultBranch") or "main"),
                framework=str(body.get("framework") or "web"),
                repository_binding_id=body.get("repositoryBindingId"),
                github_api_base=body.get("githubApiBase"),
                preferences=body.get("preferences") if isinstance(body.get("preferences"), dict) else None,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "project": proj}

    @app.get("/v1/development/projects/{project_id}/cycles/{cycle_id}/ntlint/candidates")
    async def list_ntlint_candidates(
        project_id: str,
        cycle_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        _, cycle = await _ntlint_cycle_scope(project_id, cycle_id, s)
        response = await _ntlint_gateway_call(
            "ntlint_dry_run_candidates",
            {
                "tenantId": s.tenant_id,
                "ownerUserId": s.user_id,
                "workspaceId": s.workspace_id,
                "projectId": project_id,
                "cycleId": cycle_id,
            },
        )
        files = response.get("files")
        approved_arm = response.get("approvedArm")
        if (
            response.get("status") != "AVAILABLE"
            or response.get("commitSha") != cycle["commitSha"]
            or not isinstance(files, list)
            or len(files) > 10_000
            or (approved_arm is not None and approved_arm not in ("bare", "file"))
        ):
            raise HTTPException(502, detail={"error": "NTLINT_CANDIDATES_INVALID"})
        from aiagent_development.paths import safe_relative_path

        clean: list[dict[str, str]] = []
        try:
            for item in files:
                if not isinstance(item, dict) or type(item.get("path")) is not str:
                    raise ValueError
                path = safe_relative_path(item["path"])
                if path != item["path"] or item["path"].startswith("-"):
                    raise ValueError
                clean.append({"path": path, "language": str(item.get("language") or "unknown")[:32]})
        except (InvalidPath, ValueError, TypeError):
            raise HTTPException(502, detail={"error": "NTLINT_CANDIDATES_INVALID"}) from None
        return {
            "schemaVersion": "1.0",
            "status": "AVAILABLE",
            "projectId": project_id,
            "cycleId": cycle_id,
            "commitSha": cycle["commitSha"],
            "files": clean,
            **({"approvedArm": approved_arm} if approved_arm is not None else {}),
        }

    @app.get("/v1/development/projects/{project_id}/cycles/{cycle_id}/ntlint/history")
    async def list_ntlint_history(
        project_id: str,
        cycle_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        _, cycle = await _ntlint_cycle_scope(project_id, cycle_id, s)
        response = await _ntlint_gateway_call(
            "ntlint_dry_run_history",
            {
                "tenantId": s.tenant_id,
                "ownerUserId": s.user_id,
                "workspaceId": s.workspace_id,
                "projectId": project_id,
                "cycleId": cycle_id,
            },
        )
        items = response.get("items")
        if response.get("status") == "UNAVAILABLE":
            raise HTTPException(503, detail={"error": "NTLINT_HISTORY_UNAVAILABLE"})
        if response.get("commitSha") != cycle["commitSha"] or not isinstance(items, list) or len(items) > 50:
            raise HTTPException(502, detail={"error": "NTLINT_HISTORY_INVALID"})
        return {
            "schemaVersion": "1.0",
            "status": "AVAILABLE",
            "items": [_ntlint_history_item(item, expected_commit=cycle["commitSha"]) for item in items],
        }

    async def _run_ntlint_dry_run(
        project_id: str,
        cycle_id: str,
        request: Request,
        s: Scope,
        *,
        user_requested: bool,
    ) -> dict[str, Any]:
        _, cycle = await _ntlint_cycle_scope(project_id, cycle_id, s)
        body = await _parse_json_obj(request)
        paths, arm = body.get("paths"), body.get("arm", "bare")
        request_id = body.get("requestId")
        valid_request_id = (
            isinstance(request_id, str)
            and re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}",
                request_id,
            )
            is not None
        )
        allowed_fields = {"paths", "arm", "requestId"} if user_requested else {"paths", "arm"}
        if (
            set(body) - allowed_fields
            or not isinstance(paths, list)
            or not 1 <= len(paths) <= 55
            or type(arm) is not str
            or arm not in ("bare", "file")
            or (user_requested and not valid_request_id)
            or any(type(path) is not str for path in paths)
            or len(set(paths)) != len(paths)
        ):
            raise HTTPException(422, detail={"error": "INVALID_NTLINT_REQUEST"})
        from aiagent_development.paths import safe_relative_path

        try:
            checked_paths = tuple(safe_relative_path(path) for path in paths)
        except InvalidPath:
            raise HTTPException(422, detail={"error": "INVALID_NTLINT_REQUEST"}) from None
        if any(path.startswith("-") for path in checked_paths):
            raise HTTPException(422, detail={"error": "INVALID_NTLINT_REQUEST"})
        gateway_body = {
            "tenantId": s.tenant_id,
            "ownerUserId": s.user_id,
            "workspaceId": s.workspace_id,
            "projectId": project_id,
            "cycleId": cycle_id,
            "paths": list(checked_paths),
            "arm": arm,
        }
        if user_requested:
            assert isinstance(request_id, str)
            gateway_body["requestId"] = request_id
        response = await _ntlint_gateway_call(
            "run_ntlint_user_dry_run" if user_requested else "run_ntlint_dry_run",
            gateway_body,
        )
        estimate = _ntlint_estimate(response.get("estimate"), expected_files=len(checked_paths))
        if (
            response.get("status") not in ("ESTIMATED", "NO_TESTS")
            or response.get("commitSha") != cycle["commitSha"]
            or response.get("paths") != list(checked_paths)
            or type(response.get("executionId")) is not str
            or not is_uuid7(response["executionId"])
            or type(response.get("receiptId")) is not str
            or not is_uuid7(response["receiptId"])
        ):
            raise HTTPException(502, detail={"error": "NTLINT_DRY_RUN_RESULT_INVALID"})
        created_at = response.get("createdAt")
        if created_at is not None and (type(created_at) is not str or len(created_at) > 64):
            raise HTTPException(502, detail={"error": "NTLINT_DRY_RUN_RESULT_INVALID"})
        return {
            "schemaVersion": "1.0",
            "status": response["status"],
            "commitSha": cycle["commitSha"],
            "paths": list(checked_paths),
            "executionId": response["executionId"],
            "receiptId": response["receiptId"],
            "estimate": estimate,
            **({"createdAt": created_at} if created_at is not None else {}),
        }

    @app.post("/v1/development/projects/{project_id}/cycles/{cycle_id}/ntlint/dry-run")
    async def run_ntlint_dry_run(
        project_id: str,
        cycle_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        """Run an already committed assistant proposal through the existing ledger."""
        return await _run_ntlint_dry_run(project_id, cycle_id, request, s, user_requested=False)

    @app.post("/v1/development/projects/{project_id}/cycles/{cycle_id}/ntlint/dry-run/user-request")
    async def run_ntlint_user_dry_run(
        project_id: str,
        cycle_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        """Run an explicit owner-originated dry-run through the same Tool Intent ledger."""
        return await _run_ntlint_dry_run(project_id, cycle_id, request, s, user_requested=True)

    @app.get("/v1/development/projects/{project_id}")
    async def get_dev_project(project_id: str, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        st = _store()
        proj = await asyncio.to_thread(
            st.get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
        )
        if proj is None:
            raise HTTPException(404)
        cycles = await asyncio.to_thread(
            st.list_cycles,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
            limit=50,
        )
        prs = await asyncio.to_thread(
            st.list_pr_records,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
            limit=50,
        )
        return {"schemaVersion": "1.0", "project": proj, "cycles": cycles, "prRecords": prs}

    # ------------------------------------------------------------------ Cycles & Reviews
    @app.post("/v1/development/cycles", status_code=201)
    async def start_dev_cycle(request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        if not config.development_production_allowed():
            raise HTTPException(503, detail={"error": "PRODUCTION_DEVELOPMENT_DISABLED"})
        if config.profile() == "production":
            has_tool_gw = tool_gateway is not None or bool(
                (os.environ.get("AIAGENT_TOOL_GATEWAY_ENDPOINT") or "").strip()
            )
            has_cell = bool((os.environ.get("AIAGENT_SANDBOX_ENDPOINT") or "").strip())
            if not has_tool_gw or not has_cell:
                raise HTTPException(503, detail={"error": "PRODUCTION_DEVELOPMENT_AUTHORITY_UNAVAILABLE"})
        body = await _parse_json_obj(request)
        project_id = str(body.get("projectId") or "").strip()
        goal = str(body.get("goal") or "").strip()
        if not project_id or not goal:
            raise HTTPException(422, detail={"error": "INVALID_REQUEST", "fields": ["projectId", "goal"]})
        st = _store()
        proj = await asyncio.to_thread(
            st.get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
        )
        if proj is None:
            raise HTTPException(404)
        branch = str(body.get("branch") or proj.get("defaultBranch") or "feat/autonomous").strip()
        if not branch or branch.lower() in ("main", "master", "head"):
            raise HTTPException(422, detail={"error": "INVALID_BRANCH"})
        base_sha = str(body.get("baseSha") or "").strip()
        if base_sha:
            try:
                require_sha(base_sha)
            except DevelopmentError as exc:
                _raise_dev_http(exc)
        model = str(body.get("model") or "fake-gateway").strip() or "fake-gateway"
        raw_repairs = body.get("maxRepairs", 2)
        if isinstance(raw_repairs, bool) or not isinstance(raw_repairs, int) or not 0 <= raw_repairs <= 5:
            raise HTTPException(422, detail={"error": "INVALID_MAX_REPAIRS"})
        raw_cost = body.get("maxCostMicroUsd", 500_000)
        if isinstance(raw_cost, bool) or not isinstance(raw_cost, int) or raw_cost < 1:
            raise HTTPException(422, detail={"error": "INVALID_MAX_COST"})

        cycle_kind = str(body.get("cycleKind") or "feature").strip().lower()
        if cycle_kind not in ("feature", "bugfix"):
            raise HTTPException(422, detail={"error": "INVALID_CYCLE_KIND"})
        tournament_enabled = bool(body.get("tournamentEnabled", False))
        if tournament_enabled and config.profile() == "production":
            ok_prod, reasons_prod = config.verify_development_production_preconditions()
            if not ok_prod or not config.development_production_allowed():
                raise HTTPException(
                    409,
                    detail={
                        "error": "PRODUCTION_TOURNAMENT_REQUIRES_ATTESTED_CELL",
                        "reasons": list(reasons_prod),
                    },
                )
        raw_t_cands = body.get("tournamentCandidates", 2)
        if isinstance(raw_t_cands, bool) or not isinstance(raw_t_cands, int) or not 2 <= raw_t_cands <= 3:
            raise HTTPException(422, detail={"error": "INVALID_TOURNAMENT_CANDIDATES"})
        repro_cmd = body.get("reproductionCommand")
        if repro_cmd is not None and (
            not isinstance(repro_cmd, list) or not all(isinstance(x, str) and x for x in repro_cmd)
        ):
            raise HTTPException(422, detail={"error": "INVALID_REPRODUCTION_COMMAND"})
        expert_enabled = bool(body.get("expertAdvisorEnabled", False))
        expert_consent = bool(body.get("expertAdvisorConsent", False))
        env_template_id = str(body.get("envTemplateId") or "").strip() or None

        def _enqueue_atomic() -> tuple[str, str, str]:
            # Single atomic transaction on the API DB role (never Runtime/Owner DB credentials):
            # verifies canonical repo binding in production, creates durable Task/Run with canonical
            # max_cost_micro_usd + QueuePort 'run' job + queued REQUESTED dev_cycles row.
            with get_db().tx(tenant=s.tenant_id) as c:
                if config.profile() == "production":
                    bind_row = c.execute(
                        "SELECT binding_id FROM agent.lookup_active_repo_binding(%s::uuid, %s::uuid, %s::uuid, %s, %s)",
                        (s.tenant_id, s.user_id, s.workspace_id, str(proj["repository"]), branch),
                    ).fetchone()
                    if bind_row is None:
                        raise ScopeDenied("CANONICAL_REPO_BINDING_REQUIRED")
                created = commands.create_task_tx(
                    c,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=s.workspace_id,
                    goal=goal,
                    profile="development",
                    actor=s.actor,
                    max_cost_micro_usd=raw_cost,
                    allowed_models=[model],
                )
                task_id = str(created["taskId"])
                run_id = str(created["runId"])
                cycle_id = uuid7()
                change_ref = f"task:{task_id}:{sha256_hex(goal)[:12]}"
                dispatch_meta: dict[str, Any] = {
                    "queued": True,
                    "goal": goal,
                    "model": model,
                    "max_repairs": raw_repairs,
                    "max_cost_micro_usd": raw_cost,
                    "branch": branch,
                    "base_sha": base_sha,
                    "repository": str(proj["repository"]),
                    "cycle_kind": cycle_kind,
                    "tournament_enabled": tournament_enabled,
                    "tournament_candidates": raw_t_cands,
                    "expert_advisor_enabled": expert_enabled,
                    "expert_advisor_consent": expert_consent,
                }
                if repro_cmd is not None:
                    dispatch_meta["reproduction_argv"] = list(repro_cmd)
                if env_template_id is not None:
                    dispatch_meta["env_template_id"] = env_template_id
                initial_json: dict[str, Any] = {
                    "cycle_id": cycle_id,
                    "phase": "REQUESTED",
                    "version": 0,
                    "round_number": 1,
                    "change_request_ref": change_ref,
                    "scope": {
                        "tenant_id": s.tenant_id,
                        "owner_user_id": s.user_id,
                        "project_id": project_id,
                        "workspace_id": s.workspace_id,
                        "repository": str(proj["repository"]),
                        "branch": branch,
                        "base_sha": base_sha,
                        "workspace_revision": "1",
                    },
                    "run": {
                        "task_id": task_id,
                        "run_id": run_id,
                        "goal_revision": 1,
                    },
                    "dispatch": dispatch_meta,
                }
                c.execute(
                    "INSERT INTO agent.dev_cycles(tenant_id, id, owner_user_id, project_id, workspace_id,"
                    " task_id, run_id, version, phase, cycle_json)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,0,'REQUESTED',%s)",
                    (
                        s.tenant_id,
                        cycle_id,
                        s.user_id,
                        project_id,
                        s.workspace_id,
                        task_id,
                        run_id,
                        Jsonb(initial_json),
                    ),
                )
            return task_id, run_id, cycle_id

        try:
            task_id, run_id, cycle_id = await asyncio.to_thread(_enqueue_atomic)
        except CommandError as exc:
            raise HTTPException(exc.http, detail={"error": exc.code, "detail": exc.detail}) from None
        except DevelopmentError as exc:
            _raise_dev_http(exc)

        cycle_view = await asyncio.to_thread(
            st.get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        return {
            "schemaVersion": "1.0",
            "taskId": task_id,
            "runId": run_id,
            "cycleId": cycle_id,
            "phase": "REQUESTED",
            "status": "QUEUED",
            "commitSha": None,
            "cycle": cycle_view,
        }

    @app.get("/v1/development/cycles")
    async def list_dev_cycles(
        projectId: str | None = None,
        limit: int = 50,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        items = await asyncio.to_thread(
            _store().list_cycles,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=projectId,
            workspace_id=s.workspace_id,
            limit=limit,
        )
        return {"schemaVersion": "1.0", "items": items}

    @app.get("/v1/development/cycles/{cycle_id}")
    async def get_dev_cycle(cycle_id: str, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        st = _store()
        cycle = await asyncio.to_thread(
            st.get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cycle is None:
            raise HTTPException(404)
        designs = await asyncio.to_thread(
            st.list_design_decisions,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        findings = await asyncio.to_thread(
            st.list_debug_findings,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        raw_reviews = cycle.get("reviews")
        reviews: list[Any] = raw_reviews if isinstance(raw_reviews, list) else []
        commit_sha = cycle.get("commitSha")
        pinned = [r for r in reviews if isinstance(r, dict) and r.get("target_sha") == commit_sha]
        roles = sorted({str(r.get("reviewer_role")) for r in pinned if r.get("reviewer_role")})
        open_p0_p1 = sum(
            1
            for r in pinned
            for f in (r.get("findings") or [])
            if isinstance(f, dict) and f.get("severity") in ("P0", "P1") and f.get("status") in ("OPEN", "UNVERIFIED")
        )
        branch_name = str(cycle.get("branch") or "")
        push_preflight = (
            {
                "repository": cycle.get("repository"),
                "branch": branch_name,
                "baseSha": cycle.get("baseSha"),
                "headSha": commit_sha,
                "protectedBranch": branch_name in ("main", "master"),
                "approvalRequired": True,
            }
            if commit_sha
            else None
        )
        return {
            "schemaVersion": "1.0",
            "cycle": cycle,
            "designDecisions": designs,
            "debugFindings": findings,
            "reviewSummary": {
                "allThreeRolesPresent": set(roles) == {"functional", "security", "ui-e2e"},
                "roles": roles,
                "openP0P1Count": open_p0_p1,
            },
            "pushPreflight": push_preflight,
        }

    @app.post("/v1/development/cycles/{cycle_id}/stop")
    async def stop_dev_cycle(cycle_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        reason = str(body.get("reason") or "USER_STOP_REQUESTED")
        try:
            stopped = await asyncio.to_thread(
                _store().stop_cycle,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                cycle_id=cycle_id,
                workspace_id=s.workspace_id,
                reason=reason,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "cycle": stopped}

    @app.get("/v1/development/cycles/{cycle_id}/reviews")
    async def get_dev_cycle_reviews(cycle_id: str, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        cycle = await asyncio.to_thread(
            _store().get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cycle is None:
            raise HTTPException(404)
        reviews = cycle["reviews"]
        commit_sha = cycle["commitSha"]
        pinned = [r for r in reviews if isinstance(r, dict) and r.get("target_sha") == commit_sha]
        roles = {str(r.get("reviewer_role")) for r in pinned}
        open_p0_p1 = sum(
            1
            for r in pinned
            for f in (r.get("findings") or [])
            if isinstance(f, dict) and f.get("severity") in ("P0", "P1") and f.get("status") in ("OPEN", "UNVERIFIED")
        )
        return {
            "schemaVersion": "1.0",
            "cycleId": cycle_id,
            "commitSha": commit_sha,
            "allThreeRolesPresent": roles == {"functional", "security", "ui-e2e"},
            "openP0P1Count": open_p0_p1,
            "reviews": pinned,
        }

    # ------------------------------------------------------------------ Design Picker & Demo Approval (DEV-03 / R2-11)
    @app.post("/v1/development/cycles/{cycle_id}/design", status_code=201)
    async def create_dev_design(cycle_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        if "demoChoice" in body:
            raise HTTPException(
                422,
                detail={"error": "DEPRECATED_DEMO_CHOICE_AUTO: use explicit designPolicy and demoAcceptancePolicy"},
            )
        cands = body.get("candidates")
        if not isinstance(cands, list):
            raise HTTPException(422, detail={"error": "CANDIDATES_LIST_REQUIRED"})
        try:
            dec = await asyncio.to_thread(
                _store().create_design_proposal,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                cycle_id=cycle_id,
                candidates=cands,
                design_policy=body.get("designPolicy"),
                demo_acceptance_policy=body.get("demoAcceptancePolicy"),
                recommended_candidate_id=body.get("recommendedCandidateId"),
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "design": dec}

    @app.post("/v1/development/cycles/{cycle_id}/design-decision")
    async def decide_dev_design(cycle_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        raw_rev = body.get("designRevision")
        if isinstance(raw_rev, bool) or not isinstance(raw_rev, int) or raw_rev < 1:
            raise HTTPException(422, detail={"error": "DESIGN_REVISION_REQUIRED"})
        cid = str(body.get("selectedCandidateId") or "").strip()
        if not cid:
            raise HTTPException(422, detail={"error": "SELECTED_CANDIDATE_REQUIRED"})
        try:
            dec = await asyncio.to_thread(
                _store().record_design_decision,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                cycle_id=cycle_id,
                design_revision=raw_rev,
                selected_candidate_id=cid,
                feedback=body.get("feedback"),
                demo_render_artifact_id=body.get("demoRenderArtifactId"),
                demo_artifact_ref=body.get("demoArtifactRef"),
                demo_artifact_sha256=body.get("demoArtifactSha256"),
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "design": dec}

    @app.post("/v1/development/cycles/{cycle_id}/demo-decision")
    async def decide_dev_demo(cycle_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        raw_rev = body.get("designRevision")
        if isinstance(raw_rev, bool) or not isinstance(raw_rev, int) or raw_rev < 1:
            raise HTTPException(422, detail={"error": "DESIGN_REVISION_REQUIRED"})
        decision = str(body.get("decision") or "").strip()
        digest = str(body.get("demoSnapshotDigest") or "").strip()
        try:
            dec = await asyncio.to_thread(
                _store().record_demo_decision,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                cycle_id=cycle_id,
                design_revision=raw_rev,
                decision=decision,
                demo_snapshot_digest=digest,
                feedback=body.get("feedback"),
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "design": dec,
            "grantsExternalApproval": False,
        }

    # ------------------------------------------------------------------ Preview Leases & Browser Debug (DEV-06 / R2-01 / R2-06)
    @app.post("/v1/development/cycles/{cycle_id}/previews", status_code=201)
    async def issue_dev_preview(cycle_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        raw_port = body.get("targetPort")
        raw_ttl = body.get("ttlSeconds", 120)
        preview_instance_id = body.get("previewInstanceId")
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise HTTPException(422, detail={"error": "TARGET_PORT_REQUIRED"})
        if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
            raise HTTPException(422, detail={"error": "INVALID_TTL"})
        if preview_instance_id is not None and not is_uuid7(str(preview_instance_id)):
            raise HTTPException(422, detail={"error": "INVALID_PREVIEW_INSTANCE_ID"})
        cy_dto = await asyncio.to_thread(
            _store().get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cy_dto is None or cy_dto["workspaceId"] != s.workspace_id:
            raise HTTPException(404)
        proj_scope = ProjectScope(
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=cy_dto["projectId"],
            workspace_id=s.workspace_id,
            repository=cy_dto["repository"],
            branch=cy_dto["branch"],
            base_sha=cy_dto["baseSha"],
            workspace_revision="1",
        )
        try:
            cycle_obj = await asyncio.to_thread(PostgresCycleStore(get_db()).load, proj_scope, cycle_id)
            lease_id, raw_token = await asyncio.to_thread(
                _previews().issue_lease,
                cycle_obj,
                target_port=raw_port,
                ttl_s=raw_ttl,
                preview_instance_id=str(preview_instance_id) if preview_instance_id else None,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "leaseId": lease_id,
            "previewToken": raw_token,
            "targetPort": raw_port,
            "commitSha": cy_dto["commitSha"],
            "mode": "preview:observe",
        }

    @app.post("/v1/development/previews/{lease_id}/commands")
    async def preview_command(lease_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        if not is_uuid7(lease_id):
            raise HTTPException(404)
        body = await _parse_json_obj(request)
        action = str(body.get("action") or "").strip()
        if action == "revoke":
            try:
                revoked = await asyncio.to_thread(
                    _previews().revoke_lease,
                    s.tenant_id,
                    s.user_id,
                    lease_id,
                    workspace_id=s.workspace_id,
                )
            except DevelopmentError as exc:
                _raise_dev_http(exc)
            if not revoked:
                raise HTTPException(404)

            def _emit_revoked() -> None:
                with get_db().tx(tenant=s.tenant_id) as c:
                    meta = c.execute(
                        "SELECT cy.task_id, cy.run_id FROM agent.preview_leases l"
                        " JOIN agent.dev_cycles cy ON cy.tenant_id=l.tenant_id AND cy.id=l.cycle_id"
                        " WHERE l.tenant_id=%s AND l.id=%s AND l.owner_user_id=%s AND l.workspace_id=%s",
                        (s.tenant_id, lease_id, s.user_id, s.workspace_id),
                    ).fetchone()
                    if meta is not None:
                        append_event(
                            c,
                            tenant_id=s.tenant_id,
                            aggregate_type="task",
                            aggregate_id=str(meta["task_id"]),
                            kind="dev.preview_revoked",
                            payload={"leaseId": lease_id},
                            actor={"type": "user", "id": s.user_id},
                            owner_user_id=s.user_id,
                            task_id=str(meta["task_id"]),
                            run_id=str(meta["run_id"]),
                        )

            await asyncio.to_thread(_emit_revoked)
            return {"schemaVersion": "1.0", "leaseId": lease_id, "status": "REVOKED"}

        token = str(body.get("previewToken") or "")
        raw_port = body.get("targetPort")
        expected_cycle_id = str(body["cycleId"]) if body.get("cycleId") else None
        if not token or isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise HTTPException(422, detail={"error": "PREVIEW_TOKEN_AND_PORT_REQUIRED"})
        try:
            commit_sha = await asyncio.to_thread(
                _previews().verify_lease,
                s.tenant_id,
                s.user_id,
                lease_id,
                token,
                raw_port,
                expected_cycle_id=expected_cycle_id,
                expected_workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)

        if action == "observe":
            if body.get("input") is not None or body.get("syntheticAction") is not None:
                raise HTTPException(403, detail={"error": "OBSERVE_MODE_READ_ONLY"})
            return {
                "schemaVersion": "1.0",
                "leaseId": lease_id,
                "action": "observe",
                "commitSha": commit_sha,
                "cdpExposed": False,
            }
        if action == "synthetic_interact":
            syn = str(body.get("syntheticAction") or "").strip()
            if syn not in _SYNTHETIC_DEMO_ACTIONS:
                raise HTTPException(422, detail={"error": "INVALID_SYNTHETIC_ACTION"})
            return {
                "schemaVersion": "1.0",
                "leaseId": lease_id,
                "action": "synthetic_interact",
                "syntheticAction": syn,
                "commitSha": commit_sha,
                "syntheticFixtureOnly": True,
                "cdpExposed": False,
            }
        raise HTTPException(422, detail={"error": "UNSUPPORTED_PREVIEW_ACTION"})

    @app.post("/v1/development/cycles/{cycle_id}/debug", status_code=201)
    async def run_dev_debug(cycle_id: str, request: Request, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        body = await _parse_json_obj(request)
        lease_id = str(body.get("leaseId") or "")
        token = str(body.get("previewToken") or "")
        raw_port = body.get("targetPort")
        path = str(body.get("path") or "/")
        revoke_after = body.get("revokeAfter", True)
        if not is_uuid7(lease_id) or not token or isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise HTTPException(422, detail={"error": "LEASE_TOKEN_AND_PORT_REQUIRED"})
        if not isinstance(revoke_after, bool):
            raise HTTPException(422, detail={"error": "REVOKE_AFTER_MUST_BE_BOOLEAN"})
        cy_dto = await asyncio.to_thread(
            _store().get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cy_dto is None:
            raise HTTPException(404)
        try:
            if dev_debug_probe_fn is not None:
                await asyncio.to_thread(
                    _previews().verify_lease_details,
                    s.tenant_id,
                    s.user_id,
                    lease_id,
                    token,
                    raw_port,
                    expected_cycle_id=cycle_id,
                    expected_workspace_id=s.workspace_id,
                )
                dbg = AutonomousBrowserDebugger(_previews())
                report = await asyncio.to_thread(
                    dbg.debug_preview,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    cycle_id=cycle_id,
                    lease_id=lease_id,
                    token=token,
                    port=raw_port,
                    task_id=cy_dto["taskId"],
                    run_id=cy_dto["runId"],
                    path=path,
                    revoke_after=revoke_after,
                    probe_fn=dev_debug_probe_fn,
                )
            else:
                # Verify lease upfront in API for fast 403, then delegate Sandbox Cell capability signing & execution
                # strictly to ToolGateway so API never holds Sandbox/Capability keys (R3-02/R3-03).
                await asyncio.to_thread(
                    _previews().verify_lease_details,
                    s.tenant_id,
                    s.user_id,
                    lease_id,
                    token,
                    raw_port,
                    expected_cycle_id=cycle_id,
                    expected_workspace_id=s.workspace_id,
                )
                report = await _dispatch_preview_debug_via_gateway(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    cycle_id=cycle_id,
                    lease_id=lease_id,
                    preview_token=token,
                    target_port=raw_port,
                    task_id=cy_dto["taskId"],
                    run_id=cy_dto["runId"],
                    path=path,
                    revoke_after=revoke_after,
                )
            finding = await asyncio.to_thread(
                _store().record_debug_finding,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                cycle_id=cycle_id,
                preview_lease_id=lease_id,
                report=report,
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        except RpcError as exc:
            detail_msg = str(exc)
            if exc.code == "DENIED":
                raise HTTPException(403, detail={"error": detail_msg}) from None
            if exc.code == "BAD_REQUEST":
                raise HTTPException(422, detail={"error": detail_msg}) from None
            if "BROWSER_DEBUG_UNAVAILABLE" in detail_msg:
                raise HTTPException(503, detail={"error": "BROWSER_DEBUG_UNAVAILABLE"}) from None
            raise HTTPException(502, detail={"error": detail_msg}) from None
        except RuntimeError as exc:
            if str(exc) == "BROWSER_DEBUG_UNAVAILABLE":
                raise HTTPException(503, detail={"error": "BROWSER_DEBUG_UNAVAILABLE"}) from None
            raise
        return {"schemaVersion": "1.0", "finding": finding}

    @app.get("/v1/development/cycles/{cycle_id}/debug-evidence")
    async def list_dev_debug_evidence(cycle_id: str, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        cycle = await asyncio.to_thread(
            _store().get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cycle is None:
            raise HTTPException(404)
        items = await asyncio.to_thread(
            _store().list_debug_findings,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        return {"schemaVersion": "1.0", "items": items}

    # ------------------------------------------------------------------ PR Integrations, Reconcile & Guardian (R2-02..R2-13)
    @app.get("/v1/development/projects/{project_id}/integration-receipts")
    async def list_dev_integration_receipts(
        project_id: str,
        limit: int = 50,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        st = _store()
        proj = await asyncio.to_thread(
            st.get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
        )
        if proj is None:
            raise HTTPException(404)
        items = await asyncio.to_thread(
            st.list_pr_records,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
            limit=limit,
        )
        return {"schemaVersion": "1.0", "items": items}

    @app.post("/v1/development/projects/{project_id}/integrations", status_code=201)
    async def create_dev_pr_integration(
        project_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> Any:
        body = await _parse_json_obj(request)
        cycle_id = str(body.get("cycleId") or "").strip()
        expected_head_sha = str(body.get("expectedHeadSha") or "").strip()
        intent_id = str(body.get("intentId") or "").strip()
        idem_key = str(request.headers.get("idempotency-key") or body.get("idempotencyKey") or "").strip()
        title = str(body.get("title") or "Autonomous development PR").strip()
        pr_body = str(body.get("body") or "Created under bounded development workflow.").strip()
        draft = body.get("draft", True)
        max_repairs = body.get("maxRepairAttempts", 3)
        raw_req_checks = body.get("requiredChecks") or []
        if not isinstance(draft, bool):
            raise HTTPException(422, detail={"error": "DRAFT_MUST_BE_BOOLEAN"})
        if isinstance(max_repairs, bool) or not isinstance(max_repairs, int) or not 1 <= max_repairs <= 10:
            raise HTTPException(422, detail={"error": "INVALID_MAX_REPAIR_ATTEMPTS"})
        if not isinstance(raw_req_checks, list) or any(not isinstance(x, str) or not x.strip() for x in raw_req_checks):
            raise HTTPException(422, detail={"error": "INVALID_REQUIRED_CHECKS"})
        if not cycle_id or not is_uuid7(intent_id) or not idem_key:
            raise HTTPException(422, detail={"error": "CYCLE_INTENT_AND_IDEMPOTENCY_REQUIRED"})
        try:
            require_sha(expected_head_sha)
        except DevelopmentError as exc:
            _raise_dev_http(exc)

        st = _store()
        proj = await asyncio.to_thread(
            st.get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
        )
        if proj is None:
            raise HTTPException(404)
        cycle = await asyncio.to_thread(
            st.get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cycle is None or cycle["projectId"] != project_id:
            raise HTTPException(404)
        if cycle["phase"] != "CODE_READY" or cycle["commitSha"] != expected_head_sha:
            raise HTTPException(409, detail={"error": "CYCLE_NOT_CODE_READY_OR_HEAD_MISMATCH"})

        expected_args = canonical_pr_request(
            project_id=project_id,
            cycle_id=cycle_id,
            repository=proj["repository"],
            branch=cycle["branch"],
            head_sha=expected_head_sha,
            base_branch=proj["defaultBranch"],
            title=title,
            body=pr_body,
            draft=draft,
        )
        expected_sha = pr_request_sha256(expected_args)

        # R2-02 + R2-13: Preflight binding & approved intent check BEFORE reserving dev_pr_records so invalid/tampered
        # requests NEVER consume or poison the intent slot!
        def _preflight() -> dict[str, Any] | None:
            with get_db().tx(tenant=s.tenant_id) as c:
                if not control.scope_active(c, s.tenant_id, s.user_id, s.workspace_id):
                    raise ScopeDenied("workspace scope inactive")
                prior = c.execute(
                    "SELECT r.*, p.workspace_id AS proj_workspace_id FROM agent.dev_pr_records r"
                    " JOIN agent.dev_projects p ON p.tenant_id=r.tenant_id AND p.id=r.project_id"
                    " WHERE r.tenant_id=%s AND (r.idempotency_key=%s OR r.intent_id=%s)"
                    " ORDER BY r.created_at ASC LIMIT 1",
                    (s.tenant_id, idem_key, intent_id),
                ).fetchone()
                if prior is not None:
                    if str(prior["owner_user_id"]) != s.user_id or str(prior["proj_workspace_id"]) != s.workspace_id:
                        raise ScopeDenied("pr record belongs to another owner or workspace")
                    return {"existing": dict(prior)}
                if not proj.get("repositoryBindingId"):
                    raise ScopeDenied("REPOSITORY_BINDING_REQUIRED")
                bound = c.execute(
                    "SELECT * FROM agent.verify_dev_repository_binding(%s,%s,%s,%s,%s,%s)",
                    (
                        s.tenant_id,
                        s.user_id,
                        s.workspace_id,
                        proj["repositoryBindingId"],
                        proj["repository"],
                        cycle["branch"],
                    ),
                ).fetchone()
                if bound is None:
                    raise ScopeDenied("REPOSITORY_BINDING_UNAUTHORIZED")
                it = c.execute(
                    "SELECT i.task_id, i.run_id, i.tool_key, i.status_code, i.request_sha256,"
                    " i.safe_arguments_json, i.goal_revision AS intent_goal_rev,"
                    " t.owner_user_id, t.workspace_id, t.goal_revision,"
                    " a.decision_code, a.owner_user_id AS apr_owner, a.request_sha256 AS apr_sha,"
                    " a.goal_revision AS apr_goal, (a.expires_at > now()) AS apr_alive"
                    " FROM agent.tool_intents i"
                    " JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
                    " LEFT JOIN agent.approval_records a ON a.tenant_id=i.tenant_id AND a.tool_intent_id=i.id"
                    " WHERE i.tenant_id=%s AND i.id=%s",
                    (s.tenant_id, intent_id),
                ).fetchone()
                if (
                    it is None
                    or str(it["tool_key"]) != "dev_github_pr"
                    or str(it["owner_user_id"]) != s.user_id
                    or str(it["workspace_id"]) != s.workspace_id
                    or str(it["task_id"]) != cycle["taskId"]
                    or str(it["run_id"]) != cycle["runId"]
                    or int(it["intent_goal_rev"]) != cycle["goalRevision"]
                    or int(it["goal_revision"]) != cycle["goalRevision"]
                ):
                    raise ScopeDenied("tool intent missing or out of cycle scope")
                if str(it["status_code"]) == "UNKNOWN":
                    raise EffectUnknown("tool intent is UNKNOWN; reconcile before retry")
                safe_args = dict(it["safe_arguments_json"]) if isinstance(it["safe_arguments_json"], dict) else {}
                if safe_args != expected_args or str(it["request_sha256"]) != expected_sha:
                    raise ScopeDenied("PR request arguments or digest mismatch approved tool_intent")
                if (
                    str(it["decision_code"] or "") != "APPROVED"
                    or not it["apr_alive"]
                    or str(it["apr_owner"] or "") != s.user_id
                    or str(it["apr_sha"] or "") != expected_sha
                    or int(it["apr_goal"] or 0) != cycle["goalRevision"]
                ):
                    raise ScopeDenied("explicit owner approval required or expired for GitHub PR creation")
            return None

        try:
            pre = await asyncio.to_thread(_preflight)
        except DevelopmentError as exc:
            _raise_dev_http(exc)

        if pre is not None:
            prior_rec = await asyncio.to_thread(
                st.get_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=str(pre["existing"]["id"]),
                workspace_id=s.workspace_id,
            )
            assert prior_rec is not None
            if prior_rec["effectStatus"] in ("EFFECT_UNKNOWN", "PENDING"):
                return JSONResponse(
                    {
                        "schemaVersion": "1.0",
                        "error": "EFFECT_UNKNOWN",
                        "prRecord": prior_rec,
                        "reconcileRequired": True,
                    },
                    status_code=409,
                )
            if prior_rec["effectStatus"] == "FAILED":
                raise HTTPException(409, detail={"error": "INTENT_ALREADY_FAILED", "prRecord": prior_rec})
            return {"schemaVersion": "1.0", "prRecord": prior_rec, "idempotentReplay": True}

        # R2-08: Required CI checks are union of authoritative project policy + stricter request checks
        policy_checks = [
            str(x).strip()
            for x in (proj.get("preferences", {}).get("requiredChecks") or [])
            if isinstance(x, str) and x.strip()
        ]
        merged_req_checks = list(dict.fromkeys([*policy_checks, *(x.strip() for x in raw_req_checks)]))

        try:
            record, created = await asyncio.to_thread(
                st.begin_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                project_id=project_id,
                cycle_id=cycle_id,
                repository=proj["repository"],
                branch=cycle["branch"],
                head_sha=expected_head_sha,
                idempotency_key=idem_key,
                intent_id=intent_id,
                git_push_receipt_ref=cycle.get("pushReceipt"),
                required_checks=merged_req_checks,
                max_repair_attempts=max_repairs,
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        if not created:
            if record["effectStatus"] in ("EFFECT_UNKNOWN", "PENDING"):
                return JSONResponse(
                    {"schemaVersion": "1.0", "error": "EFFECT_UNKNOWN", "prRecord": record, "reconcileRequired": True},
                    status_code=409,
                )
            if record["effectStatus"] == "FAILED":
                raise HTTPException(409, detail={"error": "INTENT_ALREADY_FAILED", "prRecord": record})
            return {"schemaVersion": "1.0", "prRecord": record, "idempotentReplay": True}

        try:
            gw_outcome = await _dispatch_pr_via_gateway(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                intent_id=intent_id,
                expected_args=expected_args,
            )
        except RpcError as exc:
            await asyncio.to_thread(
                st.settle_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=record["id"],
                effect_status="FAILED",
                last_error_code=f"gateway:{exc.code}"[:120],
            )
            status_code = 409 if exc.code in ("INTENT_CONFLICT", "FENCED", "STALE_GOAL") else 403
            raise HTTPException(status_code, detail={"error": exc.code}) from None
        except HTTPException:
            await asyncio.to_thread(
                st.settle_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=record["id"],
                effect_status="FAILED",
                last_error_code="TOOL_GATEWAY_RPC_UNAVAILABLE",
            )
            raise
        except Exception as exc:
            unknown_rec = await asyncio.to_thread(
                st.settle_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=record["id"],
                effect_status="EFFECT_UNKNOWN",
                last_error_code=f"gateway_io:{type(exc).__name__}"[:120],
            )
            return JSONResponse(
                {"schemaVersion": "1.0", "error": "EFFECT_UNKNOWN", "prRecord": unknown_rec, "reconcileRequired": True},
                status_code=502,
            )

        gw_status = str(gw_outcome.get("status") or "")
        gw_result = dict(gw_outcome.get("result") or {})
        if gw_status == "CONFIRMED":
            settled = await asyncio.to_thread(
                st.settle_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=record["id"],
                effect_status="CONFIRMED",
                pr_number=gw_result.get("prNumber"),
                pr_url=gw_result.get("prUrl"),
                ci_state="PENDING",
            )
            return {"schemaVersion": "1.0", "prRecord": settled}
        if gw_status == "UNKNOWN":
            unknown_rec = await asyncio.to_thread(
                st.settle_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=record["id"],
                effect_status="EFFECT_UNKNOWN",
                last_error_code=str(gw_result.get("note") or "EFFECT_UNKNOWN")[:120],
            )
            return JSONResponse(
                {"schemaVersion": "1.0", "error": "EFFECT_UNKNOWN", "prRecord": unknown_rec, "reconcileRequired": True},
                status_code=502,
            )

        err_msg = str(gw_result.get("error") or gw_status or "DISPATCH_FAILED")[:120]
        await asyncio.to_thread(
            st.settle_pr_record,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            record_id=record["id"],
            effect_status="FAILED",
            last_error_code=err_msg,
        )
        if "STALE_REMOTE_HEAD" in err_msg or gw_status in ("STALE_GOAL", "EXPIRED"):
            raise HTTPException(409, detail={"error": err_msg})
        raise HTTPException(403, detail={"error": err_msg})

    @app.post("/v1/development/prs/{pr_record_id}/reconcile")
    async def reconcile_dev_pr(pr_record_id: str, s: Scope = Depends(scope_dep)) -> dict[str, Any]:  # noqa: B008
        if not is_uuid7(pr_record_id):
            raise HTTPException(404)
        st = _store()
        rec = await asyncio.to_thread(
            st.get_pr_record,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            record_id=pr_record_id,
            workspace_id=s.workspace_id,
        )
        if rec is None:
            raise HTTPException(404)
        if not rec["intentId"]:
            raise HTTPException(409, detail={"error": "PR_RECONCILE_SCOPE_MISSING"})
        # R2-05: Never reconcile FAILED records; only reconcile legitimately dispatched PENDING / EFFECT_UNKNOWN records.
        if rec["effectStatus"] == "FAILED":
            raise HTTPException(409, detail={"error": "PR_RECORD_FAILED_NOT_RECONCILABLE"})
        if rec["effectStatus"] == "CONFIRMED":
            return {"schemaVersion": "1.0", "reconciled": True, "prRecord": rec}

        try:
            rec_out = await _reconcile_via_gateway(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                intent_id=rec["intentId"],
            )
        except RpcError as exc:
            raise HTTPException(409 if exc.code == "NOT_IN_HEAD" else 403, detail={"error": exc.code}) from None

        if str(rec_out.get("status") or "") != "CONFIRMED":
            return {"schemaVersion": "1.0", "reconciled": False, "prRecord": rec}

        # Read canonical receipt & PR metadata settled by ToolGateway into tool_intents.result_json
        def _read_settled_intent() -> dict[str, Any] | None:
            with get_db().tx(tenant=s.tenant_id) as c:
                row = c.execute(
                    "SELECT status_code, result_json FROM agent.tool_intents WHERE tenant_id=%s AND id=%s",
                    (s.tenant_id, rec["intentId"]),
                ).fetchone()
                return dict(row) if row is not None else None

        it_row = await asyncio.to_thread(_read_settled_intent)
        res_json = dict(it_row["result_json"] or {}) if it_row and isinstance(it_row.get("result_json"), dict) else {}
        if it_row is None or str(it_row["status_code"]) != "CONFIRMED" or not res_json.get("prNumber"):
            return {"schemaVersion": "1.0", "reconciled": False, "prRecord": rec}

        try:
            updated = await asyncio.to_thread(
                st.settle_pr_record,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                record_id=rec["id"],
                effect_status="CONFIRMED",
                pr_number=int(res_json["prNumber"]),
                pr_url=str(res_json.get("prUrl") or ""),
                ci_state="PENDING",
                event_kind="dev.pr_reconciled",
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "reconciled": True, "prRecord": updated}

    @app.post("/v1/development/prs/{pr_record_id}/guardian-check")
    async def guardian_check_dev_pr(
        pr_record_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        if not is_uuid7(pr_record_id):
            raise HTTPException(404)
        body = await _parse_json_obj(request)
        claim_repair = body.get("claimRepair", False)
        if not isinstance(claim_repair, bool):
            raise HTTPException(422, detail={"error": "CLAIM_REPAIR_MUST_BE_BOOLEAN"})
        st = _store()
        rec = await asyncio.to_thread(
            st.get_pr_record,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            record_id=pr_record_id,
            workspace_id=s.workspace_id,
        )
        if rec is None:
            raise HTTPException(404)
        if not rec["prNumber"] or not rec["intentId"]:
            raise HTTPException(409, detail={"error": "PR_NOT_CONFIRMED_YET"})
        proj = await asyncio.to_thread(
            st.get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=rec["projectId"],
            workspace_id=s.workspace_id,
        )
        if proj is None:
            raise HTTPException(404)
        proj_scope = ProjectScope(
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=rec["projectId"],
            workspace_id=s.workspace_id,
            repository=rec["repository"],
            branch=rec["branch"],
            base_sha=rec["headSha"],
            workspace_revision="1",
        )
        policy_checks = [
            str(x).strip()
            for x in (proj.get("preferences", {}).get("requiredChecks") or [])
            if isinstance(x, str) and x.strip()
        ]
        effective_required_checks = list(dict.fromkeys([*policy_checks, *rec["requiredChecks"]]))
        guardian = PrGuardian(_read_pr_via_gateway)
        try:
            ev = await asyncio.to_thread(
                guardian.inspect_pr,
                scope=proj_scope,
                intent_ref=rec["intentId"],
                pr_number=rec["prNumber"],
                head_sha=rec["headSha"],
                repair_attempts=rec["repairAttempts"],
                max_repair_attempts=rec["maxRepairAttempts"],
                required_checks=effective_required_checks,
                base_branch=proj["defaultBranch"],
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)

        repair_claimed = False
        try:
            if claim_repair and ev.ci_state in ("FAIL", "CONFLICT"):
                updated, repair_claimed = await asyncio.to_thread(
                    st.claim_guardian_repair_slot,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    record_id=rec["id"],
                    ci_state=ev.ci_state,
                    workspace_id=s.workspace_id,
                )
            else:
                updated = await asyncio.to_thread(
                    st.settle_pr_record,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    record_id=rec["id"],
                    effect_status=rec["effectStatus"],
                    ci_state=ev.ci_state,
                    event_kind="dev.guardian_escalated" if ev.escalated else "dev.pr_reconciled",
                    workspace_id=s.workspace_id,
                )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "prRecord": updated,
            "repairClaimed": repair_claimed,
            "evaluation": {
                "ciState": updated["ciState"],
                "failingChecks": list(ev.failing_checks),
                "missingRequiredChecks": list(ev.missing_required_checks),
                "observedHeadSha": ev.observed_head_sha,
                "mergeableState": ev.mergeable_state,
                "shouldRepair": repair_claimed if claim_repair else ev.should_repair,
                "escalated": updated["ciState"] == "ESCALATED_LIMIT_REACHED",
            },
        }

    # -----------------------------------------------------------------------
    # CAMP-E Advanced Software Factory Product Routes (DEV-16..DEV-19, R4)
    # -----------------------------------------------------------------------
    def _review_pref_store() -> Any:
        from aiagent_development.factory_pg_stores import PostgresReviewPreferenceStore

        return PostgresReviewPreferenceStore(get_db())

    def _env_tpl_store() -> Any:
        from aiagent_development.factory_pg_stores import PostgresEnvTemplateStore

        root = Path(
            os.environ.get("AIAGENT_ENV_TEMPLATE_ROOT") or (Path(tempfile.gettempdir()) / "aiagent-env-templates")
        )
        return PostgresEnvTemplateStore(get_db(), snapshot_root=root)

    def _cross_repo_store() -> Any:
        from aiagent_development.factory_pg_stores import PostgresCrossRepoStore

        return PostgresCrossRepoStore(get_db())

    def _perf_store() -> Any:
        from aiagent_development.factory_pg_stores import PostgresPerfBenchmarkStore

        return PostgresPerfBenchmarkStore(get_db())

    @app.post("/v1/development/projects/{project_id}/review-preferences", status_code=201)
    async def propose_review_preference(
        project_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        body = await _parse_json_obj(request)
        try:
            proj = await asyncio.to_thread(
                _store().get_project,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                project_id=project_id,
                workspace_id=s.workspace_id,
            )
            if proj is None:
                raise HTTPException(404, "PROJECT_NOT_FOUND")
            pref = await asyncio.to_thread(
                _review_pref_store().propose,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                repo_binding_id=project_id,
                repository=str(proj["repository"]),
                rule_text=str(body.get("ruleText") or ""),
                provenance_pr=str(body.get("provenancePr") or ""),
                provenance_sha=str(body["provenanceSha"]) if body.get("provenanceSha") else None,
                ttl_days=int(body.get("ttlDays", 90)),
            )
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "preference": {
                "prefId": pref.pref_id,
                "repoBindingId": pref.repo_binding_id,
                "repository": pref.repository,
                "ruleText": pref.rule_text,
                "provenancePr": pref.provenance_pr,
                "status": pref.status,
                "expiresAt": pref.expires_at,
            },
        }

    @app.get("/v1/development/projects/{project_id}/review-preferences")
    async def list_review_preferences(
        project_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        prefs = await asyncio.to_thread(
            _review_pref_store().active_for_repo,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            repo_binding_id=project_id,
        )
        return {
            "schemaVersion": "1.0",
            "preferences": [
                {
                    "prefId": pr.pref_id,
                    "repoBindingId": pr.repo_binding_id,
                    "repository": pr.repository,
                    "ruleText": pr.rule_text,
                    "provenancePr": pr.provenance_pr,
                    "status": pr.status,
                    "approvedBy": pr.approved_by,
                    "expiresAt": pr.expires_at,
                }
                for pr in prefs
            ],
        }

    @app.post("/v1/development/projects/{project_id}/review-preferences/{pref_id}/approve")
    async def approve_review_preference(
        project_id: str,
        pref_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        body = await _parse_json_obj(request)
        try:
            pref = await asyncio.to_thread(
                _review_pref_store().approve,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                pref_id=pref_id,
                approved_by=str(body.get("approvedBy") or s.user_id),
                edited_rule_text=str(body["ruleText"]) if body.get("ruleText") is not None else None,
            )
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "prefId": pref.pref_id, "status": pref.status, "ruleText": pref.rule_text}

    @app.post("/v1/development/projects/{project_id}/review-preferences/{pref_id}/revoke")
    async def revoke_review_preference(
        project_id: str,
        pref_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            pref = await asyncio.to_thread(
                _review_pref_store().revoke,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                pref_id=pref_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {"schemaVersion": "1.0", "prefId": pref.pref_id, "status": pref.status}

    @app.post("/v1/development/env-templates", status_code=201)
    async def create_env_template(
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        body = await _parse_json_obj(request)
        lock_text = str(body.get("dependencyLock") or "")
        if not lock_text:
            raise HTTPException(400, "dependencyLock is required")
        recipe = body.get("buildRecipe") or []
        if not isinstance(recipe, list):
            raise HTTPException(400, "buildRecipe must be a list")
        policy_digest = str(body.get("policyDigest") or hashlib.sha256(b"default-cell-policy-v1").hexdigest())
        try:
            tpl, cache_hit = await asyncio.to_thread(
                _env_tpl_store().build_or_reuse,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                dependency_lock_bytes=lock_text.encode("utf-8"),
                runtime_version=str(body.get("runtimeVersion") or "python-3.13"),
                os_arch=str(body.get("osArch") or "linux-x86_64"),
                policy_digest=policy_digest,
                build_recipe=[str(x) for x in recipe],
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "cacheHit": cache_hit,
            "template": {
                "templateId": tpl.template_id,
                "compositeDigest": tpl.composite_digest,
                "dependencyDigest": tpl.dependency_digest,
                "runtimeVersion": tpl.runtime_version,
                "osArch": tpl.os_arch,
                "snapshotDigest": tpl.snapshot_digest,
                "snapshotBytes": tpl.snapshot_bytes,
                "status": tpl.status,
            },
        }

    @app.get("/v1/development/env-templates/{template_id}")
    async def get_env_template(
        template_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            tpl = await asyncio.to_thread(
                _env_tpl_store().resolve,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                template_id=template_id,
            )
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        return {
            "schemaVersion": "1.0",
            "template": {
                "templateId": tpl.template_id,
                "compositeDigest": tpl.composite_digest,
                "snapshotDigest": tpl.snapshot_digest,
                "status": tpl.status,
            },
        }

    @app.delete("/v1/development/env-templates/{template_id}")
    async def delete_env_template(
        template_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            deleted = await asyncio.to_thread(
                _env_tpl_store().revoke_and_gc,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                template_id=template_id,
            )
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        return {"schemaVersion": "1.0", "templateId": template_id, "gcDeleted": deleted, "status": "GC_DELETED"}

    @app.post("/v1/development/cross-repo/plans", status_code=201)
    async def create_cross_repo_plan(
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        from aiagent_development.advanced_factory import CrossRepoExecutionEngine, RepoChangePlan

        body = await _parse_json_obj(request)
        raw_repos = body.get("repos")
        if not isinstance(raw_repos, list) or not raw_repos:
            raise HTTPException(400, "repos list is required")
        changes: list[RepoChangePlan] = []
        repo_specs: dict[str, dict[str, Any]] = {}
        for item in raw_repos:
            if not isinstance(item, dict):
                raise HTTPException(400, "each repo entry must be an object")
            repo = str(item.get("repository") or "").strip()
            changes.append(
                RepoChangePlan(
                    repo_id=repo,
                    target_version=str(item.get("targetVersion") or "1.0.0"),
                    depends_on_repos=tuple(str(d) for d in (item.get("dependsOn") or ())),
                    approved=False,
                )
            )
            repo_specs[repo] = {
                "project_id": str(item.get("projectId") or ""),
                "repository": repo,
                "base_sha": str(item.get("baseSha") or ""),
                "approved": False,
                "approval_ref": None,
            }
        engine = CrossRepoExecutionEngine(_cross_repo_store())
        try:
            plan = await asyncio.to_thread(
                engine.plan_and_persist,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                changes=changes,
                repo_specs=repo_specs,
            )
        except (PermissionError, ValueError) as exc:
            raise HTTPException(400 if isinstance(exc, ValueError) else 403, str(exc)) from exc
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "plan": {
                "planId": plan.plan_id,
                "manifestSha256": plan.manifest_sha256,
                "orderedRepos": list(plan.ordered_repos),
                "status": plan.status,
            },
        }

    @app.get("/v1/development/cross-repo/plans/{plan_id}")
    async def get_cross_repo_plan(
        plan_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            plan = await asyncio.to_thread(
                _cross_repo_store().get_plan,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                plan_id=plan_id,
                workspace_id=s.workspace_id,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "plan": {
                "planId": plan.plan_id,
                "manifestSha256": plan.manifest_sha256,
                "orderedRepos": list(plan.ordered_repos),
                "status": plan.status,
                "deliveries": [
                    {
                        "repository": d.repository,
                        "status": d.status,
                        "approved": d.approved,
                        "prId": d.pr_id,
                        "prUrl": d.pr_url,
                        "errorCode": d.error_code,
                    }
                    for d in plan.deliveries
                ],
            },
        }

    @app.get("/v1/development/cycles/{cycle_id}/perf-benchmarks")
    async def list_cycle_perf_benchmarks(
        cycle_id: str,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        recs = await asyncio.to_thread(
            _perf_store().list_for_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
        )
        return {
            "schemaVersion": "1.0",
            "benchmarks": [
                {
                    "benchmarkId": b.benchmark_id,
                    "baseSha": b.base_sha,
                    "candidateSha": b.candidate_sha,
                    "passed": b.passed,
                    "receiptSha256": b.receipt_sha256,
                    "comparison": b.comparison,
                }
                for b in recs
            ],
        }

    @app.post("/v1/development/projects/{project_id}/cycles/{cycle_id}/ntlint/scan")
    async def run_ntlint_advisory_scan(
        project_id: str,
        cycle_id: str,
        request: Request,
        s: Scope = Depends(scope_dep),  # noqa: B008
    ) -> dict[str, Any]:
        from aiagent_development.code_intelligence.scip_service import run_advisory_ntlint_scan

        body = await _parse_json_obj(request)
        proj = await asyncio.to_thread(
            _store().get_project,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            project_id=project_id,
            workspace_id=s.workspace_id,
        )
        if proj is None:
            raise HTTPException(404, "PROJECT_NOT_FOUND")
        cyc = await asyncio.to_thread(
            _store().get_cycle,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            cycle_id=cycle_id,
            workspace_id=s.workspace_id,
        )
        if cyc is None or str(cyc.get("project_id") or "") != project_id:
            raise HTTPException(404, "CYCLE_NOT_FOUND")
        test_files = body.get("testFiles")
        if not isinstance(test_files, dict) or not test_files or len(test_files) > 256:
            raise HTTPException(400, "testFiles mapping is required (1..256 files)")
        total_bytes = sum(len(str(v).encode("utf-8")) for v in test_files.values())
        if total_bytes > 2 * 1024 * 1024:
            raise HTTPException(413, "testFiles payload exceeds 2MiB limit")
        cyc_json = cyc.get("cycle_json") if isinstance(cyc.get("cycle_json"), dict) else {}
        commit_sha = str((cyc_json.get("commit") or {}).get("commit_sha") or "") if isinstance(cyc_json, dict) else ""
        source_sha = commit_sha or str(body.get("sourceSha") or "")
        if commit_sha and body.get("sourceSha") and str(body["sourceSha"]) != commit_sha:
            raise HTTPException(409, "SOURCE_SHA_MISMATCH_WITH_CYCLE_COMMIT")
        raw_budget = body.get("llmBudgetMicroUsd", 0)
        if isinstance(raw_budget, bool) or not isinstance(raw_budget, int) or raw_budget < 0:
            raise HTTPException(400, "llmBudgetMicroUsd must be a non-negative integer")
        offline_only = bool(body.get("offlineOnly", True))
        try:
            outcome = await asyncio.to_thread(
                run_advisory_ntlint_scan,
                source_sha=source_sha,
                test_files={str(k): str(v) for k, v in test_files.items()},
                offline_only=offline_only,
                llm_consent_granted=bool(body.get("llmConsentGranted", False)),
                llm_budget_micro_usd=raw_budget,
            )
        except DevelopmentError as exc:
            _raise_dev_http(exc)
        return {
            "schemaVersion": "1.0",
            "advisoryOnly": True,
            "offlineMode": outcome.offline_mode,
            "llmCallsMade": outcome.llm_calls_made,
            "evidenceSha256": outcome.evidence_sha256,
            "status": outcome.report.status,
            "findingsCount": len(outcome.report.findings),
            "findings": [
                {"ruleId": f.rule_id, "file": f.file, "line": f.line, "severity": f.severity}
                for f in outcome.report.findings
            ],
        }
