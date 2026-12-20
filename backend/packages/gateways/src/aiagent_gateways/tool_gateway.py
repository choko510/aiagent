"""Tool Execution Gateway (independent process; Intent / Approval / Effect Ledger owner).

Pipeline for every proposal (an untrusted input):
  HEAD proposal check (LOOP-004) -> registry schema -> profile surface -> tenant/owner/fence/goal/cancel admission ->
  budget -> Tool Intent -> [Approval] -> FINAL ADMISSION + SENDING (one TX, row locks) -> Sentinel permit ->
  executor -> receipt -> ledger + event -> HEAD tool result.

* Final admission and the transition to SENDING are one transaction holding the run (FOR SHARE), approval (FOR SHARE)
  and intent (FOR UPDATE) rows. Steer/Cancel/Revoke update those rows, so they serialize with it: committed before ->
  the send is refused; committed after -> the send was admitted (the SENDING commit is the linearization point).
* SENDING found on a later submit (gateway died between send and confirm) becomes UNKNOWN for non-read tools and is
  never retried automatically; only reconciliation (receipt query) or a human resolves it.
* Read-only tools (risk_class=read) are idempotent and may be re-executed after a crash.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import inspect
import json
import logging
import os
import re
import secrets
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, ClassVar, Literal, Protocol, cast

from aiagent_browser import BrowserError, browser_live_observe_availability_decision
from aiagent_core import config, control
from aiagent_core import metrics as core_metrics
from aiagent_core import telemetry as core_telemetry
from aiagent_core.control import Claim
from aiagent_core.db import Database, Row
from aiagent_core.events import append_event, enqueue_run_job
from aiagent_core.resources import ResourceClass, ResourceExhaustedError, ResourceGovernor
from aiagent_core.step4_gate import is_reserved_tool
from aiagent_domain import canonical_json, is_uuid7, sha256_hex, uuid7
from aiagent_domain.rpcwire import RpcError
from aiagent_domain.tools import ALL_REGISTERED_TOOLS, INTERNAL_TOOLS, PROFILE_TOOLS, TOOLS, ToolSpec
from aiagent_mcp_adapter.canonical import digest
from aiagent_mcp_adapter.contracts import RegistrySnapshot, ToolEntry, ToolRef
from aiagent_mcp_adapter.errors import McpError
from aiagent_mcp_adapter.registry_snapshot import ref_from_entry
from jsonschema import Draft202012Validator
from psycopg.types.json import Jsonb

from .executors import Destination, Executor, ExecutorFailed, ExecutorUnknown, valid_receipt
from .mcp_authority import RunAdmission

if TYPE_CHECKING:
    from .mcp_executor import McpCallContext
from .search_router import PostgresSearchBudgetReserver

log = logging.getLogger("aiagent.tool_gateway")
SERVICE = {"type": "service", "id": "tool_gateway"}
TERMINAL_INTENT = (
    "DONE",
    "CONFIRMED",
    "DENIED",
    "EXPIRED",
    "STALE_GOAL",
    "REVOKED",
    "CANCELLED",
    "BUDGET_EXHAUSTED",
    "FAILED",
)
MAX_CONTENT = 64 * 1024


class NtlintDryRunService(Protocol):
    """Trusted, server-constructed adapter to the existing authorized Cell runner.

    It receives only a Gateway-rehydrated committed cycle and current canonical
    snapshot. The adapter must use an existing trusted worker Run/Execution and
    the fixed ntlint dry-run recipe. It must not synthesize claims, read source
    on the Gateway host, or accept manifest/commit data from the API request.
    """

    async def candidates(self, scope: dict[str, Any]) -> dict[str, Any]: ...

    async def run(self, scope: dict[str, Any], paths: tuple[str, ...], arm: str) -> dict[str, Any]: ...

    async def run_user_request(
        self, scope: dict[str, Any], paths: tuple[str, ...], arm: str, request_id: str
    ) -> dict[str, Any]: ...

    async def history(self, scope: dict[str, Any]) -> dict[str, Any]: ...


def fault(point: str) -> None:
    from aiagent_core.fault_injection import maybe_fault

    maybe_fault(point)


def outcome(status: str, result: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return {"status": status, "result": result or {}, **extra}


def content_of(o: dict[str, Any]) -> str:
    return canonical_json({"status": o["status"], **o["result"]})


class ToolGateway:
    _EXECUTOR_RESOURCE_CLASS: ClassVar[dict[str, ResourceClass]] = {
        "browser_fixture": "browser",
        "camp_d_browser": "browser",
        "sandbox_cell": "build",
        "web_extraction": "parser",
        "artifact_gen": "build",
        "camp_g_artifact": "build",
        "camp_g_evidence": "parser",
        "chat_history": "parser",
        "camp_a_pipeline": "tool",
        "multimodal": "parser",
    }

    def __init__(
        self,
        db: Database,
        executors: dict[str, Executor],
        *,
        sentinel: Any = None,
        approval_ttl_s: int = 3600,
        max_tool_calls: int = 32,
        development_git_enabled: bool = False,
        mcp_authority: Any = None,
        ntlint_dry_run_service: NtlintDryRunService | None = None,
        governor: ResourceGovernor | None = None,
        test_goal_policy_resolver: Any = None,
        sandbox_receipt_key: bytes | None = None,
    ) -> None:
        if development_git_enabled and config.profile() == "production" and not config.development_production_allowed():
            raise ValueError("Git commit requires verified production isolation")
        if test_goal_policy_resolver is not None and config.profile() == "production":
            raise ValueError("test_goal_policy_resolver is forbidden in production")
        self.db, self.executors, self.sentinel = db, executors, sentinel
        self.ttl, self.max_tool_calls = approval_ttl_s, max_tool_calls
        self._development_git_enabled = development_git_enabled
        self._ntlint_dry_run_service = ntlint_dry_run_service
        self._test_goal_policy_resolver = test_goal_policy_resolver
        # Internal-only per-async-call executor binding for the already admitted
        # dry-run proposal. ContextVar is copied into asyncio.to_thread.
        self._sandbox_executor_override: contextvars.ContextVar[Executor | None] = contextvars.ContextVar(
            f"tool_gateway_sandbox_executor_{id(self)}", default=None
        )
        self._mcp_authority = mcp_authority
        self.governor = governor
        self._sandbox_receipt_key: bytes | None = sandbox_receipt_key
        # Dynamic specs cannot be recovered from the static TOOLS catalog. Keep the admitted
        # (spec, context) for an approval continuation in-process; a production implementation
        # must persist this binding alongside the intent (migration integration is still gated).
        self._mcp_pending: dict[tuple[str, str, str], tuple[ToolSpec, McpCallContext]] = {}

    def _ntlint_cycle_scope(
        self, *, tenant_id: str, owner_user_id: str, workspace_id: str, project_id: str, cycle_id: str
    ) -> dict[str, Any]:
        """Rehydrate the owner cycle and current immutable snapshot before delegated dry-run work."""
        if (
            re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,62}", project_id) is None
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", cycle_id) is None
        ):
            raise RpcError("BAD_REQUEST")
        with self.db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT cy.cycle_json, cy.phase, cy.task_id, cy.run_id, cy.workspace_id, cy.project_id, p.status,"
                " p.owner_user_id, p.repository_binding_id, p.default_branch, p.repository "
                "FROM agent.dev_cycles cy JOIN agent.dev_projects p ON p.tenant_id=cy.tenant_id AND p.id=cy.project_id "
                "WHERE cy.tenant_id=%s AND cy.id=%s AND cy.owner_user_id=%s AND cy.workspace_id=%s"
                " AND cy.project_id=%s AND p.owner_user_id=%s AND p.workspace_id=%s",
                (tenant_id, cycle_id, owner_user_id, workspace_id, project_id, owner_user_id, workspace_id),
            ).fetchone()
            if row is None or not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                raise RpcError("NOT_FOUND")
            cycle = dict(row["cycle_json"] or {})
            raw_scope = cycle.get("scope")
            raw_commit = cycle.get("commit")
            if (
                row["phase"] not in ("COMMITTED", "REVIEWING", "CODE_READY")
                or not isinstance(raw_scope, dict)
                or not isinstance(raw_commit, dict)
                or not isinstance(raw_commit.get("commit_sha"), str)
                or re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", raw_commit["commit_sha"]) is None
                or not isinstance(raw_scope.get("base_sha"), str)
                or re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", raw_scope["base_sha"]) is None
                or type(raw_scope.get("workspace_revision")) is not str
                or not raw_scope["workspace_revision"].isascii()
                or not raw_scope["workspace_revision"].isdecimal()
                or len(raw_scope["workspace_revision"]) > 19
                or str(int(raw_scope["workspace_revision"])) != raw_scope["workspace_revision"]
                or raw_scope.get("tenant_id") != tenant_id
                or raw_scope.get("owner_user_id") != owner_user_id
                or raw_scope.get("workspace_id") != workspace_id
                or raw_scope.get("project_id") != project_id
                or raw_scope.get("repository") != row["repository"]
                or not isinstance(raw_scope.get("branch"), str)
            ):
                raise RpcError("NTLINT_SNAPSHOT_UNAVAILABLE")
            raw_binding_id = row["repository_binding_id"]
            if raw_binding_id is None:
                raise RpcError("NTLINT_SNAPSHOT_UNAVAILABLE")
            binding_id = str(raw_binding_id)
            snapshot = c.execute(
                "SELECT s.id, s.commit_sha, s.workspace_revision, s.manifest_sha256, s.source_sha256, s.source_bytes"
                " FROM agent.workspace_snapshot_heads h JOIN agent.workspace_snapshot_attestations s"
                " ON s.tenant_id=h.tenant_id AND s.id=h.snapshot_id"
                " JOIN agent.repository_bindings b ON b.tenant_id=s.tenant_id AND b.id=s.binding_id"
                " WHERE h.tenant_id=%s AND h.workspace_id=%s AND s.binding_id=%s AND b.active"
                " AND b.owner_user_id=%s AND b.generation=s.binding_generation"
                " AND b.workspace_revision=s.workspace_revision AND b.approved_commit=s.commit_sha"
                " AND b.repository_ref=%s AND (b.approved_branch IS NULL OR b.approved_branch=%s)"
                " AND s.owner_user_id=%s",
                (
                    tenant_id,
                    workspace_id,
                    binding_id,
                    owner_user_id,
                    row["repository"],
                    raw_scope["branch"],
                    owner_user_id,
                ),
            ).fetchone()
            if (
                row["status"] != "ACTIVE"
                or snapshot is None
                or str(snapshot["commit_sha"]) != raw_commit["commit_sha"]
                or (
                    int(snapshot["workspace_revision"]) < int(raw_scope["workspace_revision"])
                    if raw_commit["commit_sha"] == raw_scope["base_sha"]
                    else int(snapshot["workspace_revision"]) <= int(raw_scope["workspace_revision"])
                )
            ):
                raise RpcError("NTLINT_SNAPSHOT_UNAVAILABLE")
            return {
                "tenantId": tenant_id,
                "ownerUserId": owner_user_id,
                "workspaceId": workspace_id,
                "projectId": project_id,
                "cycleId": cycle_id,
                "taskId": str(row["task_id"]),
                "runId": str(row["run_id"]),
                "repository": raw_scope.get("repository"),
                "branch": raw_scope.get("branch"),
                "commitSha": str(snapshot["commit_sha"]),
                "snapshotId": str(snapshot["id"]),
                "bindingId": binding_id,
                "workspaceRevision": str(snapshot["workspace_revision"]),
                "manifestSha256": str(snapshot["manifest_sha256"]).strip(),
                "sourceSha256": str(snapshot["source_sha256"]).strip(),
                "sourceBytes": int(snapshot["source_bytes"]),
            }

    def _ntlint_scope_for_claim(self, claim: Claim) -> dict[str, Any] | None:
        """Resolve the sole current Development cycle attached to this canonical Run."""
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                current = control.check_current(c, claim)
            except control.ControlError as exc:
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE") from exc
            workspace_id = str(current["workspace_id"])
            cycles = c.execute(
                "SELECT id,project_id FROM agent.dev_cycles WHERE tenant_id=%s AND owner_user_id=%s "
                "AND workspace_id=%s AND task_id=%s AND run_id=%s "
                "AND phase IN ('COMMITTED','REVIEWING','CODE_READY') ORDER BY id LIMIT 2",
                (claim.tenant_id, claim.owner_user_id, workspace_id, claim.task_id, claim.run_id),
            ).fetchall()
        if not cycles:
            return None
        if len(cycles) != 1:
            raise RpcError("NTLINT_CYCLE_UNAVAILABLE")
        return self._ntlint_cycle_scope(
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            workspace_id=workspace_id,
            project_id=str(cycles[0]["project_id"]),
            cycle_id=str(cycles[0]["id"]),
        )

    async def ntlint_dry_run_candidates(
        self, *, tenant_id: str, owner_user_id: str, workspace_id: str, project_id: str, cycle_id: str
    ) -> dict[str, Any]:
        scope = await asyncio.to_thread(
            self._ntlint_cycle_scope,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        service = self._ntlint_dry_run_service
        if service is None or not callable(getattr(service, "candidates", None)):
            raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
        return await service.candidates(scope)

    async def run_ntlint_dry_run(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        cycle_id: str,
        paths: list[str],
        arm: str,
    ) -> dict[str, Any]:
        from aiagent_development.contracts import InvalidPath
        from aiagent_development.ntlint_limits import MAX_NTLINT_FILES
        from aiagent_development.paths import safe_relative_path

        if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_NTLINT_FILES or arm not in ("bare", "file"):
            raise RpcError("BAD_REQUEST")
        try:
            if any(
                type(path) is not str or safe_relative_path(path) != path or path.startswith("-") or len(path) > 1024
                for path in paths
            ) or len(set(paths)) != len(paths):
                raise RpcError("BAD_REQUEST")
        except (InvalidPath, TypeError, ValueError):
            raise RpcError("BAD_REQUEST") from None
        scope = await asyncio.to_thread(
            self._ntlint_cycle_scope,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        service = self._ntlint_dry_run_service
        if service is None or not callable(getattr(service, "run", None)):
            raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
        return await service.run(scope, tuple(paths), arm)

    async def run_ntlint_user_request(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        cycle_id: str,
        paths: list[str],
        arm: str,
        request_id: str,
    ) -> dict[str, Any]:
        from aiagent_development.contracts import InvalidPath
        from aiagent_development.ntlint_limits import MAX_NTLINT_FILES
        from aiagent_development.paths import safe_relative_path

        if (
            not isinstance(request_id, str)
            or re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}",
                request_id,
            )
            is None
            or not isinstance(paths, list)
            or not 1 <= len(paths) <= MAX_NTLINT_FILES
            or arm not in ("bare", "file")
        ):
            raise RpcError("BAD_REQUEST")
        try:
            checked_paths = tuple(safe_relative_path(path) for path in paths)
            if (
                checked_paths != tuple(paths)
                or len(set(checked_paths)) != len(checked_paths)
                or any(path.startswith("-") for path in checked_paths)
            ):
                raise RpcError("BAD_REQUEST")
        except (InvalidPath, TypeError, ValueError):
            raise RpcError("BAD_REQUEST") from None
        scope = await asyncio.to_thread(
            self._ntlint_cycle_scope,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        service = self._ntlint_dry_run_service
        if service is None or not callable(getattr(service, "run_user_request", None)):
            raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
        return await service.run_user_request(scope, checked_paths, arm, request_id)

    async def dispatch_approved_ntlint_dry_run(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        cycle_id: str,
        paths: tuple[str, ...],
        arm: str,
        expected_args: dict[str, Any],
        command_executor: Executor,
    ) -> dict[str, Any]:
        """Submit only an already committed, recipe-approved fixed dry-run proposal.

        The claim is rehydrated from the exact current Run row; request callers
        cannot supply a Claim, Tool Call ID, executable, manifest or recipe.
        The ordinary submit path remains the only way to create an Intent or
        dispatch the sandbox executor.
        """
        from aiagent_development.code_intelligence.indexer_recipe import approved_recipe_digest
        from aiagent_development.code_intelligence.projection import projection_manifest_digest
        from aiagent_development.ntlint_recipe import NTLINT_VERSION, NtlintDryRunRecipe, validate_ntlint_dry_run_recipe
        from aiagent_sandbox.command_authority import command_template_digest

        from .command_dispatch import AuthorizedCommandExecutor

        scope = self._ntlint_cycle_scope(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        argv = expected_args.get("argv") if isinstance(expected_args, dict) else None
        if (
            not isinstance(expected_args, dict)
            or not isinstance(paths, tuple)
            or not 1 <= len(paths) <= 55
            or len(set(paths)) != len(paths)
            or any(not isinstance(path, str) for path in paths)
            or set(expected_args) != {"argv", "cwdRelative"}
            or type(expected_args.get("cwdRelative")) is not str
            or expected_args["cwdRelative"] != "."
            or not isinstance(argv, list)
            or tuple(argv[4:-5]) != paths
            or len(argv) < 10
            or argv[-3] != arm
            or arm not in ("bare", "file")
        ):
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
        manifest_sha = scope["manifestSha256"]
        recipe_sha = sha256_hex(
            {
                "version": "ntlint-dry-run-v1",
                "tool_version": NTLINT_VERSION,
                "argv": tuple(argv),
                "manifest": manifest_sha,
            }
        )
        try:
            recipe = NtlintDryRunRecipe(tuple(argv), manifest_sha, recipe_sha)
            validate_ntlint_dry_run_recipe(recipe)
        except Exception:
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE") from None
        if not isinstance(command_executor, AuthorizedCommandExecutor) or command_executor._ntlint_dry_run != recipe:
            raise RpcError("NTLINT_EXECUTOR_UNAVAILABLE")
        if (
            command_executor._snapshot_id != scope["snapshotId"]
            or command_executor._manifest.identity.commit != scope["commitSha"]
            or command_executor._manifest.identity.revision != scope["workspaceRevision"]
            or projection_manifest_digest(command_executor._manifest) != scope["manifestSha256"]
        ):
            raise RpcError("NTLINT_EXECUTOR_UNAVAILABLE")
        request_sha = sha256_hex({"tool": "sandbox_exec", "args": expected_args})
        descriptor = {"kind": "static-check", "test_id": None, "argv": argv, "cwdRelative": "."}
        template_sha = command_template_digest(descriptor)

        with self.db.tx(tenant=tenant_id) as c:
            task_run = c.execute(
                "SELECT t.owner_user_id,t.workspace_id,t.goal_revision,t.active_run_id,"
                " r.id AS run_id,r.status_code,r.lease_epoch,r.lease_owner_ref,r.lease_expires_at,"
                " r.restore_incarnation,r.cancel_requested,r.pause_requested "
                "FROM agent.tasks t JOIN agent.runs r ON r.tenant_id=t.tenant_id AND r.id=%s AND r.task_id=t.id "
                "WHERE t.tenant_id=%s AND t.id=%s",
                (scope["runId"], tenant_id, scope["taskId"]),
            ).fetchone()
            if (
                task_run is None
                or str(task_run["owner_user_id"]) != owner_user_id
                or str(task_run["workspace_id"]) != workspace_id
                or str(task_run["active_run_id"]) != scope["runId"]
                or task_run["status_code"] not in ("CLAIMED", "RUNNING")
                or task_run["lease_owner_ref"] is None
                or task_run["lease_expires_at"] is None
                or task_run["lease_expires_at"] <= datetime.now(UTC)
                or task_run["cancel_requested"]
                or task_run["pause_requested"]
            ):
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE")
            claim = Claim(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                task_id=str(scope["taskId"]),
                run_id=str(task_run["run_id"]),
                lease_epoch=int(task_run["lease_epoch"]),
                goal_revision=int(task_run["goal_revision"]),
                worker_ref=str(task_run["lease_owner_ref"]),
                restore_incarnation=int(task_run["restore_incarnation"]),
            )
            if command_executor._claim != claim:
                raise RpcError("NTLINT_EXECUTOR_UNAVAILABLE")
            try:
                control.check_current(c, claim)
            except control.ControlError:
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE") from None
            cycle = c.execute(
                "SELECT cycle_json FROM agent.dev_cycles WHERE tenant_id=%s AND id=%s AND project_id=%s"
                " AND owner_user_id=%s AND workspace_id=%s AND task_id=%s AND run_id=%s FOR SHARE",
                (tenant_id, cycle_id, project_id, owner_user_id, workspace_id, claim.task_id, claim.run_id),
            ).fetchone()
            if cycle is None:
                raise RpcError("NTLINT_CYCLE_UNAVAILABLE")
            cycle_json = dict(cycle["cycle_json"] or {})
            plan = cycle_json.get("plan")
            if not isinstance(plan, dict):
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            plan_sha = sha256_hex(plan)
            recipes = c.execute(
                "SELECT id,plan_sha256,plan_json,template_sha256,recipe_sha256,toolchain_sha256,image_digest "
                "FROM agent.execution_recipe_approvals WHERE tenant_id=%s AND cycle_id=%s AND goal_revision=%s "
                "AND active AND kind='static-check' AND test_id IS NULL AND request_sha256=%s "
                "ORDER BY created_at DESC LIMIT 2",
                (tenant_id, cycle_id, claim.goal_revision, request_sha),
            ).fetchall()
            if len(recipes) != 1:
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            approved = recipes[0]
            if (
                str(approved["id"]) != command_executor._recipe_id
                or str(approved["plan_sha256"]).strip() != plan_sha
                or dict(approved["plan_json"]) != plan
                or str(approved["template_sha256"]).strip() != template_sha
                or str(approved["recipe_sha256"]).strip()
                != approved_recipe_digest(
                    kind="static-check",
                    test_id=None,
                    plan_sha256=plan_sha,
                    request_sha256=request_sha,
                    template_sha256=template_sha,
                    toolchain_sha256=str(approved["toolchain_sha256"]).strip(),
                    image_digest=str(approved["image_digest"]),
                )
            ):
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            proposals: list[tuple[str, str]] = []
            for entry in control.head_entries(c, tenant_id, claim.run_id):
                checkpoint = entry["checkpoint_json"]
                calls = checkpoint.get("tool_calls", []) if isinstance(checkpoint, dict) else []
                if not isinstance(calls, list):
                    continue
                for call in calls:
                    if (
                        isinstance(call, dict)
                        and call.get("name") == "sandbox_exec"
                        and call.get("args") == expected_args
                        and type(call.get("id")) is str
                    ):
                        proposals.append((call["id"], str(entry["stream"])))
            if len(proposals) != 1:
                raise RpcError("NTLINT_PROPOSAL_UNAVAILABLE")
            tool_call_id = proposals[0][0]
            if not control.verify_head_chain(c, tenant_id, claim.run_id):
                raise RpcError("NTLINT_PROPOSAL_UNAVAILABLE")
        token = self._sandbox_executor_override.set(command_executor)
        try:
            # The ordinary submit path verifies the committed proposal and then
            # creates the Tool Intent/Attempt/side-effect ledger before dispatch.
            return await self.submit(claim, tool_call_id, "sandbox_exec", expected_args)
        finally:
            self._sandbox_executor_override.reset(token)

    async def replay_user_requested_ntlint_dry_run(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        cycle_id: str,
        request_id: str,
        paths: tuple[str, ...],
        arm: str,
    ) -> dict[str, Any] | None:
        """Replay a saved owner request without fetching source or dispatching again."""
        from aiagent_development.ntlint_recipe import ntlint_dry_run_recipe_for_snapshot

        if (
            not isinstance(request_id, str)
            or re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}",
                request_id,
            )
            is None
            or not isinstance(paths, tuple)
            or not 1 <= len(paths) <= 55
            or len(set(paths)) != len(paths)
            or arm not in ("bare", "file")
        ):
            raise RpcError("BAD_REQUEST")
        scope = await asyncio.to_thread(
            self._ntlint_cycle_scope,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        try:
            recipe = ntlint_dry_run_recipe_for_snapshot(
                scope["manifestSha256"], paths, arm="bare" if arm == "bare" else "file"
            )
        except Exception:
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE") from None
        args = {"argv": list(recipe.argv), "cwdRelative": "."}
        request_sha = sha256_hex({"tool": "sandbox_exec", "args": args})
        stream = "subagent:ntlint"
        request_key = sha256_hex({"schema": "ntlint-user-request-v1", "runId": scope["runId"], "requestId": request_id})
        invocation_key = (
            "ntlintui_"
            + sha256_hex(
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "runId": scope["runId"],
                    "requestId": request_id,
                }
            )[:40]
        )
        with self.db.tx(tenant=tenant_id) as c:
            if not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                raise RpcError("NTLINT_SCOPE_REVOKED")
            if not control.verify_head_chain(c, tenant_id, str(scope["runId"])):
                raise RpcError("NTLINT_USER_REQUEST_UNAVAILABLE")
            task = c.execute(
                "SELECT owner_user_id,workspace_id,active_run_id,goal_revision FROM agent.tasks "
                "WHERE tenant_id=%s AND id=%s",
                (tenant_id, scope["taskId"]),
            ).fetchone()
            if (
                task is None
                or str(task["owner_user_id"]) != owner_user_id
                or str(task["workspace_id"]) != workspace_id
                or str(task["active_run_id"]) != str(scope["runId"])
            ):
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE")
            request_row = c.execute(
                "SELECT checkpoint_json FROM agent.run_checkpoints WHERE tenant_id=%s AND run_id=%s "
                "AND stream=%s AND entry_kind='user' AND writer_ref='development_ui_ntlint' AND request_key=%s",
                (tenant_id, scope["runId"], stream, request_key),
            ).fetchone()
            intent = c.execute(
                "SELECT status_code,tool_key,safe_arguments_json,request_sha256,result_json,goal_revision,stream "
                "FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s AND invocation_key=%s",
                (tenant_id, scope["runId"], invocation_key),
            ).fetchone()
            if request_row is None:
                if intent is not None:
                    raise RpcError("INTENT_CONFLICT")
                return None
            checkpoint = request_row["checkpoint_json"]
            request = checkpoint.get("ntlintRequest") if isinstance(checkpoint, dict) else None
            if (
                not isinstance(request, dict)
                or request.get("requestId") != request_id
                or request.get("tenantId") != tenant_id
                or request.get("ownerUserId") != owner_user_id
                or request.get("workspaceId") != workspace_id
                or request.get("projectId") != project_id
                or request.get("cycleId") != cycle_id
                or request.get("taskId") != scope["taskId"]
                or request.get("runId") != scope["runId"]
                or request.get("snapshotId") != scope["snapshotId"]
                or request.get("manifestSha256") != scope["manifestSha256"]
                or request.get("commitSha") != scope["commitSha"]
                or request.get("paths") != list(paths)
                or request.get("arm") != arm
                or request.get("requestSha256") != request_sha
                or request.get("goalRevision") != int(task["goal_revision"])
            ):
                raise RpcError("INTENT_CONFLICT")
            if intent is None:
                return None
            if (
                intent["tool_key"] != "sandbox_exec"
                or intent["safe_arguments_json"] != args
                or str(intent["request_sha256"]).strip() != request_sha
                or int(intent["goal_revision"]) != int(task["goal_revision"])
                or intent["stream"] != stream
            ):
                raise RpcError("INTENT_CONFLICT")
            if intent["status_code"] in ("SENDING", "UNKNOWN"):
                raise RpcError("NTLINT_EFFECT_UNKNOWN")
            return outcome(str(intent["status_code"]), dict(intent["result_json"] or {}), replayed=True)

    async def dispatch_user_requested_ntlint_dry_run(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        cycle_id: str,
        request_id: str,
        paths: tuple[str, ...],
        arm: str,
        expected_args: dict[str, Any],
        command_executor: Executor,
        toolchain_sha256: str,
        image_digest: str,
    ) -> dict[str, Any]:
        """Record an authenticated owner request and run its approved command.

        This is a first-class user request on an isolated Run stream. It never
        writes an assistant proposal. The fixed command still passes through the
        existing Tool Intent/Attempt/effect ledger and command receipt path.
        """
        from aiagent_development.code_intelligence.indexer_recipe import approved_recipe_digest
        from aiagent_development.code_intelligence.projection import projection_manifest_digest
        from aiagent_development.ntlint_recipe import ntlint_dry_run_recipe_for_snapshot, validate_ntlint_dry_run_recipe
        from aiagent_sandbox.command_authority import command_template_digest

        from .command_dispatch import AuthorizedCommandExecutor

        if (
            not isinstance(request_id, str)
            or re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}",
                request_id,
            )
            is None
        ):
            raise RpcError("BAD_REQUEST")
        scope = self._ntlint_cycle_scope(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        if (
            not isinstance(paths, tuple)
            or not 1 <= len(paths) <= 55
            or len(set(paths)) != len(paths)
            or any(type(path) is not str for path in paths)
            or arm not in ("bare", "file")
            or not isinstance(toolchain_sha256, str)
            or re.fullmatch(r"[a-f0-9]{64}", toolchain_sha256) is None
            or not isinstance(image_digest, str)
            or re.fullmatch(r"sha256:[a-f0-9]{64}", image_digest) is None
            or not isinstance(expected_args, dict)
            or set(expected_args) != {"argv", "cwdRelative"}
            or expected_args.get("cwdRelative") != "."
            or not isinstance(expected_args.get("argv"), list)
            or any(type(item) is not str for item in expected_args["argv"])
        ):
            raise RpcError("BAD_REQUEST")
        selected_arm: Literal["bare", "file"] = "bare" if arm == "bare" else "file"
        argv = expected_args["argv"]
        try:
            expected_recipe = ntlint_dry_run_recipe_for_snapshot(scope["manifestSha256"], paths, arm=selected_arm)
            validate_ntlint_dry_run_recipe(expected_recipe)
        except Exception:
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE") from None
        if tuple(argv) != expected_recipe.argv:
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
        if not isinstance(command_executor, AuthorizedCommandExecutor) or (
            command_executor._ntlint_dry_run != expected_recipe
        ):
            raise RpcError("NTLINT_EXECUTOR_UNAVAILABLE")
        if (
            command_executor._snapshot_id != scope["snapshotId"]
            or command_executor._manifest.identity.tenant_id != tenant_id
            or command_executor._manifest.identity.owner_id != owner_user_id
            or command_executor._manifest.identity.commit != scope["commitSha"]
            or str(command_executor._manifest.identity.revision) != scope["workspaceRevision"]
            or projection_manifest_digest(command_executor._manifest) != scope["manifestSha256"]
            or command_executor._receipt.sha256 != scope["sourceSha256"]
            or command_executor._receipt.byte_length != scope["sourceBytes"]
        ):
            raise RpcError("NTLINT_EXECUTOR_UNAVAILABLE")
        claim = command_executor._claim
        if (
            claim.tenant_id != tenant_id
            or claim.owner_user_id != owner_user_id
            or claim.task_id != scope["taskId"]
            or claim.run_id != scope["runId"]
        ):
            raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE")

        request_sha = sha256_hex({"tool": "sandbox_exec", "args": expected_args})
        template_sha = command_template_digest({"kind": "static-check", "test_id": None, **expected_args})
        stream = "subagent:ntlint"
        request_scope = {
            "tenantId": tenant_id,
            "ownerUserId": owner_user_id,
            "workspaceId": workspace_id,
            "projectId": project_id,
            "cycleId": cycle_id,
            "taskId": claim.task_id,
            "runId": claim.run_id,
            "snapshotId": scope["snapshotId"],
            "manifestSha256": scope["manifestSha256"],
            "commitSha": scope["commitSha"],
            "paths": list(paths),
            "arm": selected_arm,
            "requestSha256": request_sha,
            "recipeId": command_executor._recipe_id,
            "goalRevision": claim.goal_revision,
        }
        request_key = sha256_hex({"schema": "ntlint-user-request-v1", "runId": claim.run_id, "requestId": request_id})
        invocation_key = (
            "ntlintui_"
            + sha256_hex(
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "runId": claim.run_id,
                    "requestId": request_id,
                }
            )[:40]
        )
        request_payload = {
            "kind": "user",
            "content": "Run the operator-approved ntlint dry-run for the selected test files.",
            "tool_calls": [],
            "ntlintRequest": {**request_scope, "requestId": request_id},
        }

        with self.db.tx(tenant=tenant_id) as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (claim.run_id,))
            try:
                current = control.check_current(c, claim)
            except control.ControlError:
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE") from None
            if (
                current.get("workspace_id") != workspace_id
                or not control.verify_head_chain(c, tenant_id, claim.run_id)
                or not control.scope_active(c, tenant_id, owner_user_id, workspace_id)
            ):
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE")
            cycle = c.execute(
                "SELECT cycle_json,phase FROM agent.dev_cycles WHERE tenant_id=%s AND id=%s AND project_id=%s "
                "AND owner_user_id=%s AND workspace_id=%s AND task_id=%s AND run_id=%s FOR SHARE",
                (tenant_id, cycle_id, project_id, owner_user_id, workspace_id, claim.task_id, claim.run_id),
            ).fetchone()
            if cycle is None or cycle["phase"] not in ("COMMITTED", "REVIEWING", "CODE_READY"):
                raise RpcError("NTLINT_CYCLE_UNAVAILABLE")
            cycle_json = dict(cycle["cycle_json"] or {})
            plan = cycle_json.get("plan")
            if not isinstance(plan, dict):
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            commit = cycle_json.get("commit")
            if not isinstance(commit, dict) or commit.get("commit_sha") != scope["commitSha"]:
                raise RpcError("NTLINT_SNAPSHOT_UNAVAILABLE")
            # Verify the same snapshot is still the active, owner-bound repository
            # input after source preparation and before persisting this request.
            snapshot_row = c.execute(
                "SELECT s.id,s.commit_sha,s.workspace_revision,s.manifest_sha256,s.source_sha256,s.source_bytes,"
                "s.owner_user_id,s.binding_generation,b.owner_user_id AS binding_owner,b.active,b.generation,"
                "b.workspace_revision AS binding_revision,b.approved_commit FROM agent.workspace_snapshot_heads h "
                "JOIN agent.workspace_snapshot_attestations s ON s.tenant_id=h.tenant_id AND s.id=h.snapshot_id "
                "JOIN agent.repository_bindings b ON b.tenant_id=s.tenant_id AND b.id=s.binding_id "
                "WHERE h.tenant_id=%s AND h.workspace_id=%s AND b.id=%s AND b.active "
                "AND b.owner_user_id=%s AND b.repository_ref=%s AND (b.approved_branch IS NULL OR b.approved_branch=%s)",
                (tenant_id, workspace_id, scope["bindingId"], owner_user_id, scope["repository"], scope["branch"]),
            ).fetchone()
            if (
                snapshot_row is None
                or str(snapshot_row["id"]) != scope["snapshotId"]
                or str(snapshot_row["commit_sha"]) != scope["commitSha"]
                or str(snapshot_row["workspace_revision"]) != scope["workspaceRevision"]
                or str(snapshot_row["manifest_sha256"]).strip() != scope["manifestSha256"]
                or str(snapshot_row["source_sha256"]).strip() != scope["sourceSha256"]
                or int(snapshot_row["source_bytes"]) != scope["sourceBytes"]
                or str(snapshot_row["owner_user_id"]) != owner_user_id
                or str(snapshot_row["binding_owner"]) != owner_user_id
                or not snapshot_row["active"]
                or int(snapshot_row["generation"]) != int(snapshot_row["binding_generation"])
                or str(snapshot_row["binding_revision"]) != scope["workspaceRevision"]
                or str(snapshot_row["approved_commit"]) != scope["commitSha"]
            ):
                raise RpcError("NTLINT_SNAPSHOT_UNAVAILABLE")
            approved_rows = c.execute(
                "SELECT id,plan_json,plan_sha256,template_sha256,recipe_sha256,toolchain_sha256,image_digest,"
                "ntlint_paths_json,ntlint_arm FROM agent.execution_recipe_approvals "
                "WHERE tenant_id=%s AND cycle_id=%s AND goal_revision=%s AND active "
                "AND kind='static-check' AND test_id IS NULL AND request_sha256=%s "
                "ORDER BY created_at DESC LIMIT 2 FOR SHARE",
                (tenant_id, cycle_id, claim.goal_revision, request_sha),
            ).fetchall()
            if len(approved_rows) != 1:
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            approved = approved_rows[0]
            plan_sha = sha256_hex(plan)
            expected_approval_recipe = approved_recipe_digest(
                kind="static-check",
                test_id=None,
                plan_sha256=plan_sha,
                request_sha256=request_sha,
                template_sha256=template_sha,
                toolchain_sha256=str(approved["toolchain_sha256"]).strip(),
                image_digest=str(approved["image_digest"]),
            )
            if (
                str(approved["id"]) != command_executor._recipe_id
                or dict(approved["plan_json"]) != plan
                or str(approved["plan_sha256"]).strip() != plan_sha
                or str(approved["template_sha256"]).strip() != template_sha
                or str(approved["recipe_sha256"]).strip() != expected_approval_recipe
                or str(approved["toolchain_sha256"]).strip() != toolchain_sha256
                or str(approved["image_digest"]) != image_digest
                or approved["ntlint_paths_json"] != list(paths)
                or approved["ntlint_arm"] != selected_arm
            ):
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            if not control.verify_head_chain(c, tenant_id, claim.run_id):
                raise RpcError("NTLINT_RUN_CLAIM_UNAVAILABLE")
            prior_request = c.execute(
                "SELECT checkpoint_json FROM agent.run_checkpoints WHERE tenant_id=%s AND run_id=%s "
                "AND stream=%s AND entry_kind='user' AND writer_ref='development_ui_ntlint' AND request_key=%s",
                (tenant_id, claim.run_id, stream, request_key),
            ).fetchone()
            if prior_request is not None:
                if prior_request["checkpoint_json"] != request_payload:
                    raise RpcError("INTENT_CONFLICT")
            else:
                control.append_head(
                    c,
                    claim,
                    "user",
                    request_payload,
                    writer="development_ui_ntlint",
                    stream=stream,
                    request_key=request_key,
                    require_current_goal=True,
                )
            intent = c.execute(
                "SELECT status_code,tool_key,safe_arguments_json FROM agent.tool_intents "
                "WHERE tenant_id=%s AND run_id=%s AND invocation_key=%s",
                (tenant_id, claim.run_id, invocation_key),
            ).fetchone()
            if intent is not None:
                if intent["tool_key"] != "sandbox_exec" or intent["safe_arguments_json"] != expected_args:
                    raise RpcError("INTENT_CONFLICT")
                if intent["status_code"] in ("SENDING", "UNKNOWN"):
                    raise RpcError("NTLINT_EFFECT_UNKNOWN")
            unresolved = c.execute(
                "SELECT invocation_key FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s "
                "AND tool_key='sandbox_exec' AND request_sha256=%s AND status_code IN ('SENDING','UNKNOWN') LIMIT 1",
                (tenant_id, claim.run_id, request_sha),
            ).fetchone()
            if unresolved is not None:
                raise RpcError("NTLINT_EFFECT_UNKNOWN")

        token = self._sandbox_executor_override.set(command_executor)
        try:
            call = asyncio.create_task(
                asyncio.to_thread(self._submit_sync, claim, invocation_key, "sandbox_exec", expected_args, stream)
            )
            try:
                return await asyncio.shield(call)
            except asyncio.CancelledError:
                # A disconnected browser cannot cancel a command that already
                # crossed Tool Intent admission. Wait for settlement before the
                # single-flight slot is released by the caller.
                try:
                    await asyncio.shield(call)
                except Exception:
                    pass
                raise
        finally:
            self._sandbox_executor_override.reset(token)

    async def ntlint_dry_run_history(
        self, *, tenant_id: str, owner_user_id: str, workspace_id: str, project_id: str, cycle_id: str
    ) -> dict[str, Any]:
        scope = await asyncio.to_thread(
            self._ntlint_cycle_scope,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
        )
        service = self._ntlint_dry_run_service
        if service is None or not callable(getattr(service, "history", None)):
            raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
        return await service.history(scope)

    def close(self) -> None:
        """Release bounded executor resources (browser contexts/loops, HTTP clients, cached contexts)."""
        self._mcp_pending.clear()
        for ex in self.executors.values():
            close_fn = getattr(ex, "close", None) or getattr(ex, "aclose", None)
            if callable(close_fn):
                try:
                    res = close_fn()
                    if asyncio.iscoroutine(res):
                        _run(res)
                except Exception:
                    pass

    async def aclose(self) -> None:
        """Async shutdown hook that awaits executor `aclose()` / `close()` on the active event loop."""
        self._mcp_pending.clear()
        for ex in self.executors.values():
            close_fn = getattr(ex, "aclose", None) or getattr(ex, "close", None)
            if callable(close_fn):
                try:
                    res = close_fn()
                    if asyncio.iscoroutine(res):
                        await res
                except Exception:
                    pass

    # ------------------------------------------------------------------ helpers
    def _record_head(self, claim: Claim, tool_call_id: str, tool: str, o: dict[str, Any], stream: str) -> None:
        with self.db.tx() as c:
            control.append_head(
                c,
                claim,
                "tool",
                {"kind": "tool", "tool_call_id": tool_call_id, "tool_name": tool, "content": content_of(o)},
                writer="tool_gateway",
                stream=stream,
                tool_call_id=tool_call_id,
                require_current_goal=False,
            )

    def _event(self, c: Any, claim: Claim, kind: str, intent_id: str, payload: dict[str, Any]) -> None:
        append_event(
            c,
            tenant_id=claim.tenant_id,
            aggregate_type="tool",
            aggregate_id=intent_id,
            kind=kind,
            payload=payload,
            actor=SERVICE,
            owner_user_id=claim.owner_user_id,
            task_id=claim.task_id,
            run_id=claim.run_id,
        )

    def _deny(self, claim: Claim, tool_call_id: str, tool: str, reason: str, stream: str) -> dict[str, Any]:
        o = outcome("DENIED", {"error": reason})
        self._record_head(claim, tool_call_id, tool, o, stream)
        return o

    def _executor_for(self, spec: ToolSpec) -> Executor | None:
        if spec.executor == "sandbox_cell":
            override = self._sandbox_executor_override.get()
            if override is not None:
                return override
        existing = self.executors.get(spec.executor)
        if existing is not None:
            return existing
        if spec.executor == "camp_d_browser" and "browser_fixture" in self.executors:
            from .executors import CampDBrowserToolExecutor

            adapter: Executor = CampDBrowserToolExecutor(self.db, browser_executor=self.executors["browser_fixture"])
            self.executors["camp_d_browser"] = adapter
            return adapter
        if spec.executor == "camp_g_artifact" and "artifact_gen" in self.executors:
            from .executors import CampGArtifactRevisionExecutor

            adapter = CampGArtifactRevisionExecutor(self.db, artifact_gen_executor=self.executors["artifact_gen"])
            self.executors["camp_g_artifact"] = adapter
            return adapter
        if spec.executor == "camp_g_evidence" and self.db is not None:
            from .executors import CampGCanonicalEvidenceExecutor

            adapter = CampGCanonicalEvidenceExecutor(self.db)
            self.executors["camp_g_evidence"] = adapter
            return adapter
        if spec.executor == "chat_history" and self.db is not None:
            from .executors import ChatHistoryExecutor

            adapter = ChatHistoryExecutor(self.db)
            self.executors["chat_history"] = adapter
            return adapter
        if spec.executor == "camp_a_pipeline" and self.db is not None:
            from .executors import CampASandboxPipelineExecutor

            adapter = CampASandboxPipelineExecutor(self.db, tool_gateway=self)
            self.executors["camp_a_pipeline"] = adapter
            return adapter
        return None

    # ------------------------------------------------------------------ mcp persistence helpers
    def _mcp_authority_obj(self) -> Any:
        return self._mcp_authority or getattr(self.executors.get("mcp"), "authority", None)

    def _mcp_destination_for_entry(self, entry: ToolEntry) -> Destination:
        executor = self.executors.get("mcp")
        dest_fn = getattr(executor, "destination_for_entry", None)
        if callable(dest_fn):
            try:
                return cast(Destination, dest_fn(entry))
            except Exception:
                pass
        return Destination("https", "mcp.invalid", 443, "POST")

    def _save_pending_mcp(
        self,
        claim: Claim,
        tool_call_id: str,
        spec: ToolSpec,
        context: McpCallContext,
        *,
        deadline_at: datetime | None = None,
    ) -> None:
        while len(self._mcp_pending) >= 256:
            oldest = next(iter(self._mcp_pending))
            self._mcp_pending.pop(oldest, None)
        self._mcp_pending[(claim.tenant_id, claim.run_id, tool_call_id)] = (spec, context)
        authority = self._mcp_authority_obj()
        if (
            authority is None
            or not hasattr(authority, "save_pending_intent")
            or context.entry is None
            or context.admission is None
        ):
            return
        dest = self._mcp_destination_for_entry(context.entry)
        authority.save_pending_intent(
            admission=context.admission,
            tool_call_id=tool_call_id,
            provider_id=context.entry.provider_id,
            alias=spec.key,
            endpoint_scheme=dest.scheme,
            endpoint_host=dest.host,
            endpoint_port=dest.port,
            risk_class=spec.risk_class,
            approval_required=spec.approval_required,
            arguments_digest=context.arguments_digest,
            spec_json={
                "key": spec.key,
                "description": spec.description,
                "parameters": spec.parameters,
                "risk_class": spec.risk_class,
                "approval_required": spec.approval_required,
                "executor": spec.executor,
                "egress": list(spec.egress),
            },
            tool_ref_json=context.tool_ref.model_dump(mode="json"),
            entry_json=context.entry.model_dump(mode="json"),
            deadline_at=deadline_at,
        )

    def _load_durable_mcp_pending(self, claim: Claim, tool_call_id: str) -> tuple[ToolSpec, McpCallContext] | None:
        key = (claim.tenant_id, claim.run_id, tool_call_id)
        cached = self._mcp_pending.get(key)
        if cached is not None:
            return cached
        authority = self._mcp_authority_obj()
        if authority is None or not hasattr(authority, "load_pending_intent"):
            return None
        row = authority.load_pending_intent(claim.tenant_id, claim.run_id, tool_call_id)
        if row is None:
            return None
        if (
            str(row["tenant_id"]) != claim.tenant_id
            or str(row["owner_user_id"]) != claim.owner_user_id
            or str(row["task_id"]) != claim.task_id
            or str(row["run_id"]) != claim.run_id
            or int(row["lease_epoch"]) != claim.lease_epoch
            or int(row["goal_revision"]) != claim.goal_revision
        ):
            return None
        spec_data = dict(row["spec_json"])
        spec = ToolSpec(
            key=str(spec_data["key"]),
            description=str(spec_data["description"]),
            parameters=dict(spec_data["parameters"]),
            risk_class=str(spec_data["risk_class"]),
            approval_required=bool(spec_data["approval_required"]),
            executor=str(spec_data["executor"]),
            egress=tuple(spec_data.get("egress") or ()),
        )
        entry = ToolEntry.model_validate(row["entry_json"])
        tool_ref = ToolRef.model_validate(row["tool_ref_json"])
        admission = RunAdmission.from_claim(claim, str(row["workspace_id"]))
        deadline_raw = row.get("deadline_at")
        deadline_epoch_s = deadline_raw.timestamp() if isinstance(deadline_raw, datetime) else None
        from .mcp_executor import McpCallContext

        ctx = McpCallContext(
            effect_key="",
            tool_ref=tool_ref,
            run_id=claim.run_id,
            intent_id=str(row["tool_intent_id"] or ""),
            arguments_digest=str(row["arguments_digest"]),
            entry=entry,
            admission=admission,
            deadline_epoch_s=deadline_epoch_s,
        )
        self._mcp_pending[key] = (spec, ctx)
        return spec, ctx

    def _delete_pending_mcp(self, claim: Claim, tool_call_id: str) -> None:
        self._mcp_pending.pop((claim.tenant_id, claim.run_id, tool_call_id), None)
        authority = self._mcp_authority_obj()
        if authority is not None and hasattr(authority, "delete_pending_intent"):
            authority.delete_pending_intent(claim.tenant_id, claim.run_id, tool_call_id)

    def list_mcp_tools(self, claim: Claim) -> list[dict[str, Any]]:
        """Return DB-verified active MCP tool specifications for this claim's run."""
        authority = self._mcp_authority_obj()
        if authority is None or not hasattr(authority, "list_active_tools"):
            return []
        try:
            items = authority.list_active_tools(claim.tenant_id, claim.owner_user_id, run_id=claim.run_id)
        except McpError:
            return []
        return [
            {
                "name": entry.alias,
                "description": entry.description[:1024],
                "parameters": entry.input_schema,
                "riskClass": entry.risk_class,
                "approvalRequired": bool(entry.approval_required),
            }
            for _, entry in items
        ]

    def list_run_skills(self, claim: Claim) -> list[dict[str, Any]]:
        """List enabled Skill metadata for an active Run without disclosing any Skill body text."""
        try:
            with self.db.tx(tenant=claim.tenant_id) as c:
                control.check_current(c, claim)
        except control.ControlError as e:
            raise RpcError(e.code) from None
        executor = self.executors.get("skill")
        list_fn = getattr(executor, "list_run_skills", None) if executor is not None else None
        if not callable(list_fn):
            return []
        result = list_fn(claim)
        return list(result) if isinstance(result, list) else []

    @staticmethod
    def _require_attestation() -> None:
        try:
            config.require_untrusted_admission("tool_gateway")
        except config.UntrustedAdmissionError as exc:
            raise RpcError("ATTESTATION_REQUIRED", str(exc)) from exc

    # ------------------------------------------------------------------ submit
    async def _submit_plugin_tool(
        self,
        claim: Claim,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        stream: str,
    ) -> dict[str, Any]:
        """Execute a bound plugin tool through ToolGateway with live DB authority & real executor check (R17-04)."""
        from aiagent_domain.tools import get_tool_registry
        from aiagent_skills.plugin_lifecycle import (
            DEFAULT_PLUGIN_RUNTIME_BINDER,
            verify_plugin_execution_authority,
        )

        from .goal_authority import (
            GoalAuthorityUnavailableError,
            RootRunUnresolvedError,
            enforce_goal_policy,
            resolve_persistent_goal_policy,
            resolve_root_run_and_budget,
        )

        reg_manifest = get_tool_registry().resolve(tool, include_revoked=False)
        binder = getattr(self, "_plugin_binder", None) or DEFAULT_PLUGIN_RUNTIME_BINDER
        meta = binder.get_tool_meta(tool)
        req_sha = sha256_hex({"tool": tool, "args": args})
        resolved_meta: dict[str, Any] = dict(meta) if meta is not None else {}

        def _check_live_authority() -> tuple[str, str]:
            with self.db.tx(claim.tenant_id) as conn:
                try:
                    control.check_current(conn, claim)
                except control.ControlError as exc:
                    return "DENIED", exc.code
                trow = conn.execute(
                    "SELECT workspace_id::text AS workspace_id FROM agent.tasks "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid AND owner_user_id = %s::uuid",
                    (claim.tenant_id, claim.task_id, claim.owner_user_id),
                ).fetchone()
                if trow is None:
                    return "DENIED", "RUN_OR_TASK_NOT_FOUND"
                ws_id = str(trow["workspace_id"])

                # W3-B-01: Hydrate plugin metadata from PostgreSQL when Gateway runs in a separate process or after restart
                if not resolved_meta:
                    parts = tool.split(".")
                    if len(parts) >= 2:
                        if len(parts) >= 5:
                            t_ns, w_ns, cand_pid, cand_tool_name = parts[1], parts[2], parts[3], ".".join(parts[4:])
                            if t_ns != claim.tenant_id.replace("-", "")[:12] or w_ns != ws_id.replace("-", "")[:12]:
                                return "DENIED", "PLUGIN_SCOPE_MISMATCH"
                        else:
                            cand_pid = parts[1]
                            cand_tool_name = ".".join(parts[2:]) if len(parts) >= 3 else ""
                        prow = conn.execute(
                            "SELECT plugin_id, version, content_digest, manifest_json, declared_capabilities_json, status "
                            "FROM agent.plugin_packages "
                            "WHERE tenant_id = %s::uuid AND workspace_id = %s::uuid AND plugin_id = %s AND status = 'enabled' "
                            "ORDER BY updated_at DESC LIMIT 1",
                            (claim.tenant_id, ws_id, cand_pid),
                        ).fetchone()
                        if prow is not None:
                            mjson = prow["manifest_json"] or {}
                            tools_list = mjson.get("tools") or []
                            matched_tool_entry: dict[str, Any] | None = None
                            if isinstance(tools_list, list):
                                for te in tools_list:
                                    if isinstance(te, dict) and str(te.get("name") or "") == cand_tool_name:
                                        matched_tool_entry = te
                                        break
                                    if isinstance(te, str) and te == cand_tool_name:
                                        matched_tool_entry = {"name": te}
                                        break
                            if matched_tool_entry is None:
                                return "DENIED", "PLUGIN_TOOL_NOT_IN_MANIFEST"
                            caps = (
                                prow.get("declared_capabilities_json")
                                or mjson.get("declared_capabilities")
                                or mjson.get("capabilities")
                                or []
                            )
                            default_risk = (
                                "read"
                                if caps
                                and all(
                                    str(c).strip().lower().endswith(".read") or str(c).strip().lower() == "read"
                                    for c in caps
                                )
                                else "external_irreversible"
                            )
                            te_risk = str(
                                matched_tool_entry.get("risk_class") or mjson.get("risk_class") or default_risk
                            ).lower()
                            if te_risk not in ("read", "write_reversible", "external_irreversible"):
                                te_risk = "external_irreversible"
                            te_approval = bool(
                                matched_tool_entry.get("approval_required", False)
                                or mjson.get("approval_required", False)
                                or te_risk == "external_irreversible"
                            )
                            resolved_meta.update(
                                {
                                    "tenant_id": claim.tenant_id,
                                    "workspace_id": ws_id,
                                    "plugin_id": str(prow["plugin_id"]),
                                    "version": str(prow["version"]),
                                    "content_digest": str(prow["content_digest"]),
                                    "required_capability": str(caps[0]) if isinstance(caps, list) and caps else "",
                                    "required_capabilities": [str(c) for c in caps] if isinstance(caps, list) else [],
                                    "risk_class": te_risk,
                                    "approval_required": te_approval,
                                }
                            )
                if not resolved_meta:
                    return "DENIED", "TOOL_UNREGISTERED_OR_REVOKED" if reg_manifest is None else "PLUGIN_NOT_BOUND"
                if reg_manifest is None and not resolved_meta.get("plugin_id"):
                    return "DENIED", "TOOL_UNREGISTERED_OR_REVOKED"
                if str(resolved_meta["tenant_id"]) != claim.tenant_id or str(resolved_meta["workspace_id"]) != ws_id:
                    return "DENIED", "PLUGIN_SCOPE_MISMATCH"

                # W3-C-02 / W4-I00: Enforce Persistent Goal tool & active-state authority on Plugin tools (fail-closed)
                try:
                    goal_policy = resolve_persistent_goal_policy(
                        conn, claim.tenant_id, claim.task_id, claim.goal_revision
                    )
                except GoalAuthorityUnavailableError as exc:
                    return "DENIED", exc.code
                ok_goal, goal_reason = enforce_goal_policy(goal_policy, tool_name=tool)
                if not ok_goal:
                    return "DENIED", goal_reason

                # W3-B-01: Enforce unified Root Run Budget authority (fail-closed)
                try:
                    _root_id, budget_cap, spent = resolve_root_run_and_budget(conn, claim.tenant_id, claim.run_id)
                except RootRunUnresolvedError as exc:
                    return "DENIED", exc.code
                if budget_cap is not None and spent >= budget_cap:
                    return "DENIED", "BUDGET_EXHAUSTED"

                raw_risk_cls = str(
                    (reg_manifest.risk_class if reg_manifest is not None else None)
                    or resolved_meta.get("risk_class")
                    or "external_irreversible"
                ).lower()
                risk_cls = (
                    raw_risk_cls
                    if raw_risk_cls in ("read", "write_reversible", "external_irreversible")
                    else "external_irreversible"
                )
                intent_tool_key = f"plugin.{hashlib.sha256(tool.encode('utf-8')).hexdigest()[:32]}"
                needs_approval = bool(
                    (
                        reg_manifest is not None
                        and (reg_manifest.approval_required or reg_manifest.risk_class == "external_irreversible")
                    )
                    or resolved_meta.get("approval_required")
                    or goal_policy.require_all_approvals
                    or tool in goal_policy.approval_required_tools
                )

            # Verify trust, capabilities & executor BEFORE transitioning tool_intents to 'SENDING'
            req_caps_list = list(resolved_meta.get("required_capabilities") or [])
            if not req_caps_list and resolved_meta.get("required_capability"):
                req_caps_list = [str(resolved_meta["required_capability"])]
            for cap_item in req_caps_list or [None]:
                ok, reason, _rec = verify_plugin_execution_authority(
                    self.db,
                    tenant_id=claim.tenant_id,
                    workspace_id=ws_id,
                    plugin_id=str(resolved_meta["plugin_id"]),
                    expected_version=str(resolved_meta["version"]),
                    expected_digest=str(resolved_meta["content_digest"]),
                    required_capability=cap_item,
                )
                if not ok:
                    return "DENIED", f"PLUGIN_AUTHORITY_DENIED:{reason}"

            if resolved_ex_fn is None:
                return "DENIED", f"PLUGIN_EXECUTOR_UNAVAILABLE:{tool}"

            with self.db.tx(claim.tenant_id) as conn:
                # W3-B-01: Durable Effect Ledger / Intent admission & idempotency guard
                def _load_intent() -> dict[str, Any] | None:
                    return conn.execute(
                        "SELECT i.id, i.status_code, i.request_sha256, a.decision_code, a.goal_revision AS app_rev, a.expires_at "
                        "FROM agent.tool_intents i "
                        "LEFT JOIN agent.approval_records a "
                        "  ON a.tenant_id = i.tenant_id AND a.tool_intent_id = i.id "
                        "WHERE i.tenant_id = %s::uuid AND i.run_id = %s::uuid AND i.invocation_key = %s "
                        "FOR UPDATE OF i",
                        (claim.tenant_id, claim.run_id, tool_call_id),
                    ).fetchone()

                intent_row = _load_intent()
                if intent_row is None and not needs_approval:
                    ins = conn.execute(
                        "INSERT INTO agent.tool_intents ("
                        "  tenant_id, id, task_id, run_id, goal_revision, invocation_key, "
                        "  tool_key, risk_class, status_code, request_sha256, safe_arguments_json, submissions"
                        ") VALUES ("
                        "  %s::uuid, gen_random_uuid(), %s::uuid, %s::uuid, %s, %s, "
                        "  %s, %s, 'SENDING', %s, %s::jsonb, 1"
                        ") ON CONFLICT DO NOTHING RETURNING id",
                        (
                            claim.tenant_id,
                            claim.task_id,
                            claim.run_id,
                            claim.goal_revision,
                            tool_call_id,
                            intent_tool_key,
                            risk_cls,
                            req_sha,
                            json.dumps({"plugin_tool": tool, "args": args}, default=str),
                        ),
                    ).fetchone()
                    if ins is not None:
                        return "OK", "ok"
                    intent_row = _load_intent()
                elif intent_row is None and needs_approval:
                    conn.execute(
                        "INSERT INTO agent.tool_intents ("
                        "  tenant_id, id, task_id, run_id, goal_revision, invocation_key, "
                        "  tool_key, risk_class, status_code, request_sha256, safe_arguments_json, submissions"
                        ") VALUES ("
                        "  %s::uuid, gen_random_uuid(), %s::uuid, %s::uuid, %s, %s, "
                        "  %s, %s, 'PENDING_APPROVAL', %s, %s::jsonb, 1"
                        ") ON CONFLICT DO NOTHING",
                        (
                            claim.tenant_id,
                            claim.task_id,
                            claim.run_id,
                            claim.goal_revision,
                            tool_call_id,
                            intent_tool_key,
                            risk_cls,
                            req_sha,
                            json.dumps({"plugin_tool": tool, "args": args}, default=str),
                        ),
                    )
                    return "PENDING_APPROVAL", "PLUGIN_APPROVAL_REQUIRED"

                if intent_row is None:
                    return "DENIED", "INTENT_CONFLICT"
                if str(intent_row["request_sha256"]) != req_sha:
                    return "DENIED", "INTENT_CONFLICT"
                ist = str(intent_row["status_code"] or "")
                if ist in ("DONE", "CONFIRMED"):
                    return "ALREADY_DONE", "ok"
                if ist in ("DENIED", "CANCELLED", "FAILED", "EXPIRED", "STALE_GOAL"):
                    return "DENIED", f"PLUGIN_INTENT_TERMINAL:{ist}"
                if ist in ("UNKNOWN", "UNCERTAIN", "SENDING"):
                    return "DENIED", "PLUGIN_UNKNOWN_EFFECT_REPLAY_DENIED"
                if needs_approval:
                    approved = (
                        str(intent_row["decision_code"] or "") == "APPROVED"
                        and int(intent_row["app_rev"] or 0) == claim.goal_revision
                        and (intent_row["expires_at"] is None or intent_row["expires_at"] > datetime.now(UTC))
                    )
                    if not approved:
                        return "PENDING_APPROVAL", "PLUGIN_APPROVAL_REQUIRED"
                conn.execute(
                    "UPDATE agent.tool_intents SET status_code = 'SENDING', submissions = submissions + 1 "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (claim.tenant_id, intent_row["id"]),
                )
            return "OK", "ok"

        resolved_ex_fn = binder.get_tool_executor(tool)
        if resolved_ex_fn is None:
            raw_ex = self.executors.get(tool)
            if raw_ex is not None:
                if callable(raw_ex):
                    resolved_ex_fn = raw_ex
                elif hasattr(raw_ex, "invoke"):

                    def _invoke_exec(a: dict[str, Any], _e: Any = raw_ex, _t: str = tool) -> Any:
                        return _e.invoke(_t, a)

                    resolved_ex_fn = _invoke_exec
                elif hasattr(raw_ex, "execute"):

                    def _exec_fn(a: dict[str, Any], _e: Any = raw_ex, _tc: str = tool_call_id) -> Any:
                        return _e.execute(_tc, a, None)

                    resolved_ex_fn = _exec_fn

        auth_state, auth_reason = await asyncio.to_thread(_check_live_authority)
        if auth_state == "ALREADY_DONE":
            return outcome("DONE", {"tool_call_id": tool_call_id, "tool": tool, "replayed": True})
        if auth_state == "PENDING_APPROVAL":
            return outcome("PENDING_APPROVAL", {"tool_call_id": tool_call_id, "tool": tool, "reason": auth_reason})
        if auth_state != "OK":
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, auth_reason, stream)
        ex_fn = resolved_ex_fn
        assert ex_fn is not None

        def _finalize_plugin_intent(final_status: str) -> None:
            with self.db.tx(claim.tenant_id) as conn:
                conn.execute(
                    "UPDATE agent.tool_intents SET status_code = %s "
                    "WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND invocation_key = %s",
                    (final_status, claim.tenant_id, claim.run_id, tool_call_id),
                )

        try:
            res = ex_fn(dict(args))
            if inspect.isawaitable(res):
                res = await res
            payload = res if isinstance(res, dict) else {"result": res}
        except ExecutorUnknown as exc:
            await asyncio.to_thread(_finalize_plugin_intent, "UNKNOWN")
            unk_out = outcome("UNKNOWN", {"error": f"PLUGIN_EFFECT_UNKNOWN:{exc}"})
            await asyncio.to_thread(self._record_head, claim, tool_call_id, tool, unk_out, stream)
            return unk_out
        except Exception as exc:
            await asyncio.to_thread(_finalize_plugin_intent, "FAILED")
            fail_out = outcome("FAILED", {"error": f"PLUGIN_EXECUTION_FAILED:{type(exc).__name__}:{exc}"})
            await asyncio.to_thread(self._record_head, claim, tool_call_id, tool, fail_out, stream)
            return fail_out
        await asyncio.to_thread(_finalize_plugin_intent, "DONE")
        done_out = outcome(
            "DONE", {"plugin_id": resolved_meta["plugin_id"], "version": resolved_meta["version"], **payload}
        )
        await asyncio.to_thread(self._record_head, claim, tool_call_id, tool, done_out, stream)
        return done_out

    def sandbox_preflight(
        self,
        claim: Claim,
        *,
        workspace_id: str,
        revision: int,
        target_commit_sha: str,
    ) -> dict[str, Any]:
        """Verify canonical workspace snapshot attestation & active repository binding before Cell execution (R11-01)."""
        if (
            not isinstance(workspace_id, str)
            or not workspace_id.strip()
            or isinstance(revision, bool)
            or not isinstance(revision, int)
            or revision < 1
            or not isinstance(target_commit_sha, str)
            or re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", target_commit_sha) is None
        ):
            raise RpcError("BAD_REQUEST")
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                current = control.check_current(c, claim)
            except control.ControlError as exc:
                raise RpcError("SANDBOX_PREFLIGHT_REJECTED") from exc
            if str(current["workspace_id"]) != workspace_id:
                raise RpcError("SANDBOX_PREFLIGHT_REJECTED")
            row = c.execute(
                """
                SELECT s.id, s.commit_sha, s.workspace_revision, s.binding_id
                  FROM agent.workspace_snapshot_attestations s
                  JOIN agent.repository_bindings b
                    ON b.tenant_id = s.tenant_id AND b.id = s.binding_id
                 WHERE s.tenant_id = %s::uuid
                   AND s.owner_user_id = %s::uuid
                   AND s.workspace_id = %s::uuid
                   AND s.workspace_revision = %s
                   AND s.commit_sha = %s
                   AND b.active = true
                   AND b.owner_user_id = %s::uuid
                   AND b.generation = s.binding_generation
                 ORDER BY s.created_at DESC
                 LIMIT 1
                """,
                (
                    claim.tenant_id,
                    claim.owner_user_id,
                    workspace_id,
                    revision,
                    target_commit_sha,
                    claim.owner_user_id,
                ),
            ).fetchone()
            if row is None:
                raise RpcError("SANDBOX_PREFLIGHT_REJECTED")
            return {
                "ok": True,
                "snapshotId": str(row["id"]),
                "commitSha": str(row["commit_sha"]),
                "workspaceRevision": int(row["workspace_revision"]),
                "bindingId": str(row["binding_id"]),
            }

    def sandbox_read_receipt(
        self,
        claim: Claim,
        *,
        execution_id: str,
        receipt_id: str,
    ) -> dict[str, Any]:
        """Rehydrate and authenticate a canonical Cell command execution receipt (R11-01)."""
        if (
            not isinstance(execution_id, str)
            or not execution_id.strip()
            or not isinstance(receipt_id, str)
            or not receipt_id.strip()
        ):
            raise RpcError("BAD_REQUEST")
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                control.check_current(c, claim)
            except control.ControlError as exc:
                raise RpcError("SANDBOX_RECEIPT_UNAVAILABLE") from exc

        receipt_key = self._sandbox_receipt_key
        if receipt_key is None:
            raw_secret = config.secret("AIAGENT_SANDBOX_RECEIPT_KEY", required=False)
            if raw_secret is not None:
                try:
                    receipt_key = bytes.fromhex(raw_secret.reveal().strip())
                except ValueError:
                    receipt_key = None

        if receipt_key is not None and len(receipt_key) >= 32:
            from .execution_artifacts import ExecutionArtifactError
            from .execution_capture_proof import HmacCaptureVerifier
            from .execution_lifecycle import ExecutionLifecycle

            try:
                lifecycle = ExecutionLifecycle(self.db, claim, HmacCaptureVerifier(self.db, receipt_key))
                payload, digest = lifecycle.fetch_command_receipt(
                    execution_id,
                    receipt_id,
                    receipt_key,
                    deadline=time.monotonic() + 5.0,
                )
                return {"payload": payload, "digest": digest}
            except ExecutionArtifactError as exc:
                raise RpcError("SANDBOX_RECEIPT_UNAVAILABLE") from exc

        # Fallback only if the bound sandbox executor itself provides authenticated receipt lookup
        sb_exec = self.executors.get("sandbox_cell") or self.executors.get("sandbox")
        reader = getattr(sb_exec, "read_receipt", None) if sb_exec is not None else None
        if callable(reader):
            try:
                payload, digest = reader(claim, execution_id, receipt_id)
                if isinstance(payload, dict) and isinstance(digest, str):
                    return {"payload": dict(payload), "digest": digest}
            except Exception as exc:
                raise RpcError("SANDBOX_RECEIPT_UNAVAILABLE") from exc

        raise RpcError("SANDBOX_RECEIPT_UNAVAILABLE")

    async def submit(self, claim: Claim, tool_call_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        with core_telemetry.start_span(
            "gateway.tool.execute",
            kind="CLIENT",
            tracer_name="aiagent.tool_gateway",
            attributes={"gateway.name": "tool_gateway", "tool.name": tool},
        ) as span:
            try:
                res = await self._submit_impl(claim, tool_call_id, tool, args)
            except BaseException:
                core_metrics.record_gateway_call("tool_gateway", "error")
                raise
            raw_status = str(res.get("status", "ok")).lower()
            span.set_attribute("tool.status", raw_status)
            if res.get("replayed"):
                span.set_attribute("tool.replayed", True)
            core_metrics.record_gateway_call("tool_gateway", raw_status)
            return res

    async def _submit_impl(self, claim: Claim, tool_call_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        self._require_attestation()
        with self.db.conn() as c:
            prop = control.find_proposal(c, claim.tenant_id, claim.run_id, tool_call_id)
            hit = control.find_tool(c, claim.tenant_id, claim.run_id, tool_call_id)
            if prop is None and "__pipe__" in tool_call_id:
                parent_tc_id, pipe_idem = tool_call_id.split("__pipe__", 1)
                parent_prop = control.find_proposal(c, claim.tenant_id, claim.run_id, parent_tc_id)
                if parent_prop is not None and parent_prop[0].get("name") == "run_sandbox_pipeline":
                    p_args = parent_prop[0].get("args") or {}
                    p_id = str(p_args.get("pipeline_id") or "")
                    for s in p_args.get("steps") or ():
                        if not isinstance(s, dict):
                            continue
                        sid = str(s.get("step_id") or "")
                        raw_idem = str(s.get("idempotency_key") or f"{p_id}:{sid}")
                        expected_tag = sha256_hex(f"{p_id}:{raw_idem}")[:24]
                        legacy_idem = re.sub(r"[^A-Za-z0-9_-]", "_", raw_idem)
                        s_args = s.get("args") if isinstance(s.get("args"), dict) else {}
                        deps = {str(d) for d in (s.get("depends_on") or ()) if str(d).strip()}
                        if "_depends_outputs" in args:
                            dep_out = args.get("_depends_outputs")
                            if not deps or not isinstance(dep_out, dict) or not set(dep_out.keys()).issubset(deps):
                                continue
                        req_args_clean = {k: v for k, v in args.items() if k != "_depends_outputs"}
                        if (
                            pipe_idem in (expected_tag, legacy_idem)
                            and s.get("tool_name") == tool
                            and s_args == req_args_clean
                        ):
                            prop = (
                                {"id": tool_call_id, "name": tool, "args": args},
                                f"subagent:pipe_{re.sub(r'[^a-z0-9_-]', '_', parent_tc_id.lower())[:40]}",
                            )
                            break
        if prop is None and tool_call_id.startswith("recipe__"):
            # R17-01 / B-P0-1: Verify active running agent_recipe_runs row for THIS run/task/revision/epoch,
            # matching workspace_id, pinned recipe_version, approval_digest = digest, and deterministic args_template equality.
            def _resolve_tpl_val(val: Any, r_inputs: dict[str, Any], r_outputs: dict[str, Any]) -> Any:
                if isinstance(val, str) and val.startswith("${") and val.endswith("}"):
                    expr = val[2:-1].strip()
                    if expr.startswith("inputs."):
                        key = expr[len("inputs.") :]
                        if key in r_inputs:
                            return r_inputs[key]
                        return val
                    if expr.startswith("steps."):
                        parts_e = expr.split(".")
                        if len(parts_e) >= 4 and parts_e[2] == "output":
                            cur_v: Any = r_outputs.get(parts_e[1])
                            for seg in parts_e[3:]:
                                if isinstance(cur_v, dict) and seg in cur_v:
                                    cur_v = cur_v[seg]
                                else:
                                    return val
                            return cur_v
                    return val
                if isinstance(val, dict):
                    return {k: _resolve_tpl_val(v, r_inputs, r_outputs) for k, v in val.items()}
                if isinstance(val, list):
                    return [_resolve_tpl_val(v, r_inputs, r_outputs) for v in val]
                return val

            with self.db.tx(claim.tenant_id) as rc:
                rr_row = rc.execute(
                    "SELECT rr.recipe_id, rr.recipe_version, rr.checkpoint_json, r.dag_steps_json "
                    "FROM agent.agent_recipe_runs rr "
                    "JOIN agent.agent_recipes r "
                    "  ON r.tenant_id = rr.tenant_id AND r.recipe_id = rr.recipe_id AND r.version = rr.recipe_version "
                    "JOIN agent.tasks t "
                    "  ON t.tenant_id = rr.tenant_id AND t.id::text = rr.task_id "
                    "WHERE rr.tenant_id = %s::uuid AND rr.run_id = %s AND rr.task_id = %s "
                    "  AND rr.goal_revision = %s AND rr.lease_epoch = %s AND rr.status = 'running' "
                    "  AND r.status = 'enabled' AND r.workspace_id = t.workspace_id "
                    "  AND r.approval_digest = r.digest "
                    "ORDER BY rr.updated_at DESC LIMIT 1",
                    (claim.tenant_id, claim.run_id, claim.task_id, claim.goal_revision, claim.lease_epoch),
                ).fetchone()
            if rr_row is not None and isinstance(rr_row.get("dag_steps_json"), list):
                rec_id = str(rr_row["recipe_id"])
                raw_cp = rr_row.get("checkpoint_json")
                cp: dict[str, Any] = raw_cp if isinstance(raw_cp, dict) else {}
                raw_in = cp.get("inputs")
                cp_inputs: dict[str, Any] = raw_in if isinstance(raw_in, dict) else {}
                raw_out = cp.get("step_outputs")
                cp_outputs: dict[str, Any] = raw_out if isinstance(raw_out, dict) else {}
                for st in rr_row["dag_steps_json"]:
                    if not isinstance(st, dict):
                        continue
                    sid = str(st.get("step_id") or "")
                    expected_tc_id = f"recipe__{rec_id}__{sid}__g{claim.goal_revision}"[:64]
                    if expected_tc_id == tool_call_id and str(st.get("tool_name") or "") == tool:
                        raw_tpl = st.get("args_template")
                        tpl: dict[str, Any] = raw_tpl if isinstance(raw_tpl, dict) else {}
                        expected_args = {k: _resolve_tpl_val(v, cp_inputs, cp_outputs) for k, v in tpl.items()}
                        if expected_args == args:
                            prop = ({"id": tool_call_id, "name": tool, "args": expected_args}, "main")
                        break
        if prop is None or prop[0].get("name") != tool or prop[0].get("args") != args:
            raise RpcError("NOT_IN_HEAD", "tool call is not a committed proposal or differs from it")
        stream = prop[1]
        from .goal_authority import (
            GoalAuthorityUnavailableError,
            enforce_goal_policy,
            resolve_persistent_goal_policy,
        )

        def _check_goal_chokepoint() -> tuple[bool, str]:
            prov = args.get("providerId") or args.get("provider")
            is_provider_tool = (
                tool in ("connector_invoke_readonly", "connector_call", "web_search")
                or tool.startswith(("mcp_", "mcp."))
                or prov is not None
            )
            if self._test_goal_policy_resolver is not None:
                gp = self._test_goal_policy_resolver(claim, tool, args)
            else:
                if self.db is None or not hasattr(self.db, "tx"):
                    return False, "GOAL_AUTHORITY_UNAVAILABLE"
                try:
                    with self.db.tx(claim.tenant_id) as conn:
                        gp = resolve_persistent_goal_policy(conn, claim.tenant_id, claim.task_id, claim.goal_revision)
                except GoalAuthorityUnavailableError as exc:
                    return False, exc.code
                except Exception:
                    return False, "GOAL_AUTHORITY_DB_ERROR"
            return enforce_goal_policy(
                gp,
                tool_name=tool,
                provider_id=str(prov) if prov is not None else None,
                check_provider=is_provider_tool,
            )

        ok_goal_all, goal_reason_all = await asyncio.to_thread(_check_goal_chokepoint)
        if not ok_goal_all:
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, goal_reason_all, stream)
        if hit is not None:
            import json

            data = json.loads(hit["content"])
            await asyncio.to_thread(self._delete_pending_mcp, claim, tool_call_id)
            return outcome(data.pop("status"), data, replayed=True)
        if tool == "git.commit":
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "DEVELOPMENT_ONLY", stream)
        # STEP 4 names must remain fail-closed even if a registry/profile changes
        # before the PostgreSQL, Run/Goal/fence, effect-ledger and Sentinel adapters exist.
        if is_reserved_tool(tool) and not (
            tool in ALL_REGISTERED_TOOLS and ALL_REGISTERED_TOOLS[tool].executor == "camp_d_browser"
        ):
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "STEP4_NOT_INTEGRATED", stream)
        pending = await asyncio.to_thread(self._load_durable_mcp_pending, claim, tool_call_id)
        if pending is not None:
            pending_spec, pending_context = pending
            if pending_spec.key != tool:
                return self._deny(claim, tool_call_id, tool, "mcp_binding_mismatch", stream)
            if not Draft202012Validator(pending_spec.parameters).is_valid(args):
                return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "schema", stream)
            if digest(args) != pending_context.arguments_digest:
                return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "mcp_binding_mismatch", stream)
            result = await asyncio.to_thread(
                self._submit_sync,
                claim,
                tool_call_id,
                tool,
                args,
                stream,
                spec=pending_spec,
                mcp_context=pending_context,
            )
            if result.get("status") != "PENDING_APPROVAL":
                await asyncio.to_thread(self._delete_pending_mcp, claim, tool_call_id)
            return result
        if tool.startswith("mcp_"):
            authority = self._mcp_authority_obj()
            if authority is not None and hasattr(authority, "resolve_alias"):
                try:
                    resolved = await asyncio.to_thread(
                        authority.resolve_alias, claim.tenant_id, claim.owner_user_id, tool, run_id=claim.run_id
                    )
                except McpError as exc:
                    return await asyncio.to_thread(
                        self._deny, claim, tool_call_id, tool, f"{exc.code}:{exc.detail}", stream
                    )
                if resolved is not None:
                    task = self.db.one(
                        "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s",
                        (claim.tenant_id, claim.task_id),
                    )
                    if task is None:
                        return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "task_not_found", stream)
                    snapshot, entry = resolved
                    admission = RunAdmission.from_claim(claim, str(task["workspace_id"]))
                    try:
                        await asyncio.to_thread(authority.admit_run, admission)
                    except McpError as exc:
                        return await asyncio.to_thread(
                            self._deny, claim, tool_call_id, tool, f"{exc.code}:{exc.detail}", stream
                        )
                    return await self.submit_mcp(
                        claim,
                        tool_call_id,
                        tool,
                        args,
                        admission=admission,
                        snapshot=snapshot,
                        entry=entry,
                    )
        from aiagent_domain.tools import get_tool_registry

        if get_tool_registry().is_revoked(tool):
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "TOOL_REVOKED", stream)
        if tool.startswith("plugin."):
            return await self._submit_plugin_tool(claim, tool_call_id, tool, args, stream)
        spec = ALL_REGISTERED_TOOLS.get(tool)
        if spec is None:
            return self._deny(claim, tool_call_id, tool, "unknown tool", stream)

        if not Draft202012Validator(spec.parameters).is_valid(args):
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "schema", stream)
        if tool == "sandbox_exec":
            service = self._ntlint_dry_run_service
            recognize = getattr(service, "is_ntlint_dry_run_proposal", None) if service is not None else None
            prepare = getattr(service, "prepare_committed_proposal", None) if service is not None else None
            # API initiated dry-runs already install an executor override after
            # preparing the same committed proposal; do not resolve source twice.
            if (
                self._sandbox_executor_override.get() is None
                and callable(recognize)
                and callable(prepare)
                and recognize(args)
            ):

                async def _submit_approved_ntlint() -> dict[str, Any]:
                    try:
                        scope = await asyncio.to_thread(self._ntlint_scope_for_claim, claim)
                    except RpcError:
                        try:
                            return await asyncio.to_thread(
                                self._deny, claim, tool_call_id, tool, "NTLINT_RUNNER_UNAVAILABLE", stream
                            )
                        except control.ControlError:
                            return outcome("DENIED", {"error": "NTLINT_RUNNER_UNAVAILABLE"})
                    if scope is None:
                        return await asyncio.to_thread(self._submit_sync, claim, tool_call_id, tool, args, stream)
                    try:
                        prepared = await prepare(claim, scope, tool_call_id, args)
                    except RpcError:
                        try:
                            return await asyncio.to_thread(
                                self._deny, claim, tool_call_id, tool, "NTLINT_RUNNER_UNAVAILABLE", stream
                            )
                        except control.ControlError:
                            return outcome("DENIED", {"error": "NTLINT_RUNNER_UNAVAILABLE"})
                    if prepared is None:
                        return await asyncio.to_thread(
                            self._deny, claim, tool_call_id, tool, "NTLINT_RECIPE_UNAVAILABLE", stream
                        )
                    token = self._sandbox_executor_override.set(prepared.executor)
                    try:
                        result = await asyncio.to_thread(self._submit_sync, claim, tool_call_id, tool, args, stream)
                    finally:
                        self._sandbox_executor_override.reset(token)
                    recorder = getattr(service, "record_committed_proposal", None)
                    if callable(recorder):
                        await recorder(prepared, result)
                    return result

                single_flight = getattr(service, "with_single_flight", None)
                if callable(single_flight):
                    return cast(dict[str, Any], await single_flight(_submit_approved_ntlint))
                return await _submit_approved_ntlint()
        return await asyncio.to_thread(self._submit_sync, claim, tool_call_id, tool, args, stream)

    async def submit_mcp(
        self,
        claim: Claim,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        *,
        admission: Any,
        snapshot: RegistrySnapshot,
        entry: ToolEntry,
    ) -> dict[str, Any]:
        """Submit an already-resolved MCP tool through the *same* admission/approval/ledger path.

        The caller supplies a tenant-scoped entry and a Run admission; this method verifies both
        against the committed Task/Run/Claim and pins before dispatch. Nothing from MCP metadata is
        trusted here: the alias, schema, risk class and approval flag come from the pinned entry,
        and the Gateway still owns proposal matching, budget, approval and ledger.
        """
        with self.db.conn() as c:
            prop = control.find_proposal(c, claim.tenant_id, claim.run_id, tool_call_id)
            hit = control.find_tool(c, claim.tenant_id, claim.run_id, tool_call_id)
        if prop is None or prop[0].get("name") != tool or prop[0].get("args") != args:
            raise RpcError("NOT_IN_HEAD", "tool call is not a committed proposal or differs from it")
        stream = prop[1]
        if hit is not None:
            import json

            data = json.loads(hit["content"])
            await asyncio.to_thread(self._delete_pending_mcp, claim, tool_call_id)
            return outcome(data.pop("status"), data, replayed=True)
        if entry.alias != tool or (entry.tenant_id, entry.owner_user_id) != (claim.tenant_id, claim.owner_user_id):
            return self._deny(claim, tool_call_id, tool, "mcp_binding_mismatch", stream)
        if (
            getattr(admission, "tenant_id", None),
            getattr(admission, "owner_user_id", None),
            getattr(admission, "task_id", None),
            getattr(admission, "run_id", None),
            getattr(admission, "lease_epoch", None),
            getattr(admission, "goal_revision", None),
        ) != (
            claim.tenant_id,
            claim.owner_user_id,
            claim.task_id,
            claim.run_id,
            claim.lease_epoch,
            claim.goal_revision,
        ):
            return self._deny(claim, tool_call_id, tool, "mcp_admission_mismatch", stream)
        task = self.db.one(
            "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s",
            (claim.tenant_id, claim.task_id),
        )
        if task is None or task["workspace_id"] != getattr(admission, "workspace_id", None):
            return self._deny(claim, tool_call_id, tool, "mcp_workspace_mismatch", stream)
        if (snapshot.tenant_id, snapshot.owner_user_id, snapshot.provider_id) != (
            entry.tenant_id,
            entry.owner_user_id,
            entry.provider_id,
        ):
            return self._deny(claim, tool_call_id, tool, "mcp_snapshot_scope", stream)
        try:
            if not Draft202012Validator(entry.input_schema).is_valid(args):
                return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "schema", stream)
            arguments_digest = digest(args)
        except Exception:
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "schema", stream)
        executor = self.executors.get("mcp")
        if executor is None:
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, "mcp_executor_unavailable", stream)
        authority = self._mcp_authority or getattr(executor, "authority", None)
        try:
            if authority is not None:
                await asyncio.to_thread(authority.pin_run, admission, snapshot)
            else:
                await cast(Any, executor).store.pin_run(snapshot, run_id=claim.run_id)
        except McpError as exc:
            return await asyncio.to_thread(self._deny, claim, tool_call_id, tool, f"{exc.code}:{exc.detail}", stream)
        spec = ToolSpec(
            key=tool,
            description=entry.description[:1024],
            parameters=entry.input_schema,
            risk_class=entry.risk_class,
            approval_required=bool(entry.approval_required),
            executor="mcp",
        )
        from .mcp_executor import McpCallContext

        context = McpCallContext(
            effect_key="",
            tool_ref=ref_from_entry(entry),
            run_id=claim.run_id,
            intent_id="",
            arguments_digest=arguments_digest,
            entry=entry,
            admission=admission,
        )
        await asyncio.to_thread(self._save_pending_mcp, claim, tool_call_id, spec, context)
        result = await asyncio.to_thread(
            self._submit_sync,
            claim,
            tool_call_id,
            tool,
            args,
            stream,
            spec=spec,
            mcp_context=context,
        )
        if result.get("status") != "PENDING_APPROVAL":
            await asyncio.to_thread(self._delete_pending_mcp, claim, tool_call_id)
        return result

    async def submit_development_git(self, claim: Claim, tool_call_id: str, args: dict[str, Any]) -> dict[str, Any]:
        """Internal Development endpoint; caller authentication is enforced by the RPC server."""
        self._require_attestation()
        if not self._development_git_enabled or (
            config.profile() == "production" and not config.development_production_allowed()
        ):
            raise RpcError("DENIED", "development Git is disabled")
        with self.db.conn() as c:
            control.check_current(c, claim)
            rows = c.execute(
                "SELECT tc,stream,writer_ref FROM agent.run_checkpoints, "
                "jsonb_array_elements(checkpoint_json->'tool_calls') tc WHERE tenant_id=%s AND run_id=%s "
                "AND entry_kind='assistant' AND tc->>'id'=%s",
                (claim.tenant_id, claim.run_id, tool_call_id),
            ).fetchall()
            hit = control.find_tool(c, claim.tenant_id, claim.run_id, tool_call_id)
        if (
            len(rows) != 1
            or rows[0]["writer_ref"] != "development_git_adapter"
            or rows[0]["tc"].get("name") != "git.commit"
            or rows[0]["tc"].get("args") != args
        ):
            raise RpcError("NOT_IN_HEAD", "development proposal mismatch")
        from .goal_authority import (
            GoalAuthorityUnavailableError,
            enforce_goal_policy,
            resolve_persistent_goal_policy,
        )

        def _check_dev_git_goal() -> tuple[bool, str]:
            if self._test_goal_policy_resolver is not None:
                gp = self._test_goal_policy_resolver(claim, "git.commit", args)
            else:
                if self.db is None or not hasattr(self.db, "tx"):
                    return False, "GOAL_AUTHORITY_UNAVAILABLE"
                try:
                    with self.db.tx(claim.tenant_id) as conn:
                        gp = resolve_persistent_goal_policy(conn, claim.tenant_id, claim.task_id, claim.goal_revision)
                except GoalAuthorityUnavailableError as exc:
                    return False, exc.code
                except Exception:
                    return False, "GOAL_AUTHORITY_DB_ERROR"
            return enforce_goal_policy(gp, tool_name="git.commit", provider_id=None, check_provider=False)

        ok_goal, goal_reason = await asyncio.to_thread(_check_dev_git_goal)
        if not ok_goal:
            return await asyncio.to_thread(
                self._deny, claim, tool_call_id, "git.commit", goal_reason, rows[0]["stream"]
            )
        if hit is not None:
            import json

            data = json.loads(hit["content"])
            return outcome(data.pop("status"), data, replayed=True)
        if not Draft202012Validator(TOOLS["git.commit"].parameters).is_valid(args):
            return await asyncio.to_thread(self._deny, claim, tool_call_id, "git.commit", "schema", rows[0]["stream"])
        return await asyncio.to_thread(
            self._submit_sync, claim, tool_call_id, "git.commit", args, rows[0]["stream"], development_git=True
        )

    def _submit_sync(
        self,
        claim: Claim,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        stream: str,
        *,
        development_git: bool = False,
        spec: ToolSpec | None = None,
        mcp_context: McpCallContext | None = None,
    ) -> dict[str, Any]:
        spec = spec or ALL_REGISTERED_TOOLS[tool]
        executor = self._executor_for(spec)
        bind_fn = getattr(executor, "bind_request", None) if executor is not None else None
        bound_form: dict[str, Any] | None = None
        bind_error: str | None = None
        if mcp_context is not None:
            bind_fn = None
        if development_git and (tool != "git.commit" or not callable(bind_fn)):
            bind_error = "Git authority unavailable"
        req_sha = sha256_hex({"tool": tool, "args": args})
        if callable(bind_fn):
            needs_bind = False
            with self.db.tx() as peek_c:
                try:
                    control.check_current(peek_c, claim)
                except control.ControlError:
                    pre_run_ok = False
                else:
                    pre_run_ok = True
                pre_task = peek_c.execute(
                    "SELECT profile_code FROM agent.tasks WHERE tenant_id=%s AND id=%s",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                existing_peek = peek_c.execute(
                    "SELECT i.status_code, i.tool_key, i.safe_arguments_json, i.request_sha256, a.decision_code"
                    " FROM agent.tool_intents i"
                    " LEFT JOIN agent.approval_records a ON a.tenant_id=i.tenant_id AND a.tool_intent_id=i.id"
                    " WHERE i.tenant_id=%s AND i.run_id=%s AND i.invocation_key=%s",
                    (claim.tenant_id, claim.run_id, tool_call_id),
                ).fetchone()
            if existing_peek is not None and (
                existing_peek["status_code"] in ("SENDING", "UNKNOWN")
                or existing_peek["status_code"] in TERMINAL_INTENT
                or (
                    existing_peek["status_code"] == "PENDING_APPROVAL"
                    and existing_peek["decision_code"] in ("REJECTED", "REVOKED", "EXPIRED")
                )
            ):
                if existing_peek["tool_key"] != tool or canonical_json(
                    dict(existing_peek["safe_arguments_json"] or {})
                ) != canonical_json(args):
                    raise RpcError("INTENT_CONFLICT")
                req_sha = str(existing_peek["request_sha256"])
            elif (
                pre_run_ok
                and pre_task is not None
                and (
                    tool in PROFILE_TOOLS.get(pre_task["profile_code"], ())
                    or (development_git and tool == "git.commit")
                    or mcp_context is not None
                    or (
                        stream == "main"
                        and tool in ("device_inspect_readonly", "device_action")
                        and "device" in self.executors
                    )
                    or (stream == "main" and spec.executor == "camp_d_browser" and executor is not None)
                )
            ):
                needs_bind = True
            if needs_bind:
                try:
                    bound_form = bind_fn(tool, args, claim=claim)
                except ExecutorFailed as exc:
                    bind_error = str(exc)[:100]
                if bound_form is not None:
                    req_sha = sha256_hex({"tool": tool, "args": args, "bound": bound_form})
        with self.db.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (claim.run_id,))
            try:
                run = control.check_current(c, claim)
            except control.Cancelled:
                run = None
                cancelled = True
            except control.ControlError as e:
                if isinstance(e, control.StaleGoal):
                    return self._finish_denied(c, claim, tool_call_id, tool, args, req_sha, spec, "STALE_GOAL", stream)
                raise RpcError(e.code) from None
            else:
                cancelled = False
            task = c.execute(
                "SELECT profile_code FROM agent.tasks WHERE tenant_id=%s AND id=%s", (claim.tenant_id, claim.task_id)
            ).fetchone()
            assert task is not None
            intent = c.execute(
                "SELECT * FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s AND invocation_key=%s FOR UPDATE",
                (claim.tenant_id, claim.run_id, tool_call_id),
            ).fetchone()
            if intent is not None:
                if bind_error is not None and intent["status_code"] == "PENDING_APPROVAL":
                    raise RpcError("INTENT_CONFLICT")
                if intent["request_sha256"] != req_sha or intent["tool_key"] != tool:
                    raise RpcError("INTENT_CONFLICT")
                c.execute(
                    "UPDATE agent.tool_intents SET submissions=submissions+1 WHERE tenant_id=%s AND id=%s",
                    (claim.tenant_id, intent["id"]),
                )
                st = intent["status_code"]
                if cancelled and st in ("SENDING", "PENDING_APPROVAL") and spec.risk_class == "read":
                    return outcome("CANCELLED")
                if st == "SENDING":
                    if spec.risk_class == "read":
                        pass  # idempotent read: re-execute below
                    else:
                        c.execute(
                            "UPDATE agent.tool_intents SET status_code='UNKNOWN', updated_at=now()"
                            " WHERE tenant_id=%s AND id=%s AND status_code='SENDING'",
                            (claim.tenant_id, intent["id"]),
                        )
                        c.execute(
                            "UPDATE agent.side_effect_records SET outcome_code='UNKNOWN', updated_at=now()"
                            " WHERE tenant_id=%s AND tool_intent_id=%s AND outcome_code='SENDING'",
                            (claim.tenant_id, intent["id"]),
                        )
                        self._event(c, claim, "tool.effect_unknown", intent["id"], {"tool": tool})
                        return outcome("UNKNOWN", {"note": "MAY_HAVE_SENT; reconcile before any retry"})
                elif st == "UNKNOWN":
                    return outcome("UNKNOWN", {"note": "MAY_HAVE_SENT; reconcile before any retry"})
                elif st in TERMINAL_INTENT:
                    return outcome(st, dict(intent["result_json"] or {}))
                elif st == "PENDING_APPROVAL":
                    pass  # handled by final admission below (outside this TX)
            else:
                if cancelled:
                    return self._finish_denied(c, claim, tool_call_id, tool, args, req_sha, spec, "CANCELLED", stream)
                assert run is not None
                from aiagent_artifact_generation.contracts import artgen_availability_decision
                from aiagent_connectors.service import connector_availability_decision
                from aiagent_core.capability_gate import evaluate_capability
                from aiagent_intelligence import intelligence_availability_decision
                from aiagent_multimodal.limits import mmi_availability_decision
                from aiagent_web_extraction.service import web_extraction_availability_decision

                from .device_executor import device_real_drivers_enabled

                multimodal_main = (
                    stream == "main"
                    and tool == "ingest_file_readonly"
                    and "multimodal" in self.executors
                    and evaluate_capability("multimodal_general", profile=config.profile()).allowed
                    and mmi_availability_decision(profile=config.profile(), require_worker_rpc_secret=False)[0]
                )
                device_exec = self.executors.get("device")
                device_main = (
                    stream == "main"
                    and tool in ("device_inspect_readonly", "device_action")
                    and device_exec is not None
                    and bool(getattr(device_exec, "dispatcher_wired", False))
                    and device_real_drivers_enabled(profile=config.profile())[0]
                )
                web_extract_main = (
                    stream == "main"
                    and tool == "web_extract_artifact"
                    and "web_extraction" in self.executors
                    and web_extraction_availability_decision(profile=config.profile())[0]
                )
                artgen_main = (
                    stream == "main"
                    and tool == "generate_artifact"
                    and "artifact_gen" in self.executors
                    and artgen_availability_decision(profile=config.profile())[0]
                )
                connector_main = (
                    stream == "main"
                    and tool == "connector_invoke_readonly"
                    and "connector" in self.executors
                    and connector_availability_decision(profile=config.profile())[0]
                )
                intelligence_main = (
                    stream == "main"
                    and tool == "intelligence_analyze"
                    and "intelligence" in self.executors
                    and intelligence_availability_decision(profile=config.profile())[0]
                )
                from aiagent_domain.tools import get_tool_registry

                reg_manifest = get_tool_registry().resolve(tool, include_revoked=False)
                registry_profile_allowed = reg_manifest is not None and task["profile_code"] in reg_manifest.profiles
                camp_d_browser_main = (
                    stream == "main"
                    and spec.executor == "camp_d_browser"
                    and ("camp_d_browser" in self.executors or "browser_fixture" in self.executors)
                )
                camp_g_artifact_main = (
                    stream == "main"
                    and tool == "artifact_revision"
                    and ("camp_g_artifact" in self.executors or "artifact_gen" in self.executors)
                    and artgen_availability_decision(profile=config.profile())[0]
                )
                camp_g_evidence_main = (
                    stream == "main"
                    and tool == "canonical_evidence_query"
                    and ("camp_g_evidence" in self.executors or self.db is not None)
                )
                chat_history_main = (
                    stream == "main"
                    and tool in ("chat_history_search", "chat_read")
                    and ("chat_history" in self.executors or self.db is not None)
                )
                camp_a_pipeline_main = (
                    stream == "main"
                    and tool == "run_sandbox_pipeline"
                    and ("camp_a_pipeline" in self.executors or self.db is not None)
                )
                if (
                    tool not in PROFILE_TOOLS.get(task["profile_code"], ())
                    and not registry_profile_allowed
                    and not (development_git and tool == "git.commit")
                    and mcp_context is None
                    and not (tool == "skill_read" and stream == "main" and "skill" in self.executors)
                    and not multimodal_main
                    and not device_main
                    and not web_extract_main
                    and not artgen_main
                    and not connector_main
                    and not intelligence_main
                    and not camp_d_browser_main
                    and not camp_g_artifact_main
                    and not camp_g_evidence_main
                    and not chat_history_main
                    and not camp_a_pipeline_main
                ):
                    return self._finish_denied(
                        c,
                        claim,
                        tool_call_id,
                        tool,
                        args,
                        req_sha,
                        spec,
                        "DENIED",
                        stream,
                        error="tool not allowed for this profile",
                    )
                if bind_error is not None:
                    return self._finish_denied(
                        c,
                        claim,
                        tool_call_id,
                        tool,
                        args,
                        req_sha,
                        spec,
                        "FAILED",
                        stream,
                        error=bind_error,
                    )
                # R3-01: Enforce Development Cycle CODE_READY, Commit SHA, RunFence & RepositoryBinding admission
                # inside ToolGateway for ALL `dev_github_pr` callers (runtime tool.submit AND api tool.dev_pr_dispatch).
                if tool == "dev_github_pr":
                    dev_exec = self.executors.get(spec.executor)
                    verify_cycle = getattr(dev_exec, "verify_cycle_admission", None)
                    if not callable(verify_cycle):
                        return self._finish_denied(
                            c,
                            claim,
                            tool_call_id,
                            tool,
                            args,
                            req_sha,
                            spec,
                            "DENIED",
                            stream,
                            error="DEV_PR_EXECUTOR_UNAVAILABLE",
                        )
                    try:
                        verify_cycle(claim, args)
                    except ExecutorFailed as exc:
                        return self._finish_denied(
                            c,
                            claim,
                            tool_call_id,
                            tool,
                            args,
                            req_sha,
                            spec,
                            "DENIED",
                            stream,
                            error=str(exc)[:100],
                        )
                n = c.execute(
                    "SELECT count(*) AS n FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s",
                    (claim.tenant_id, claim.run_id),
                ).fetchone()
                run_tool_cap = (
                    int(run["max_tool_calls"]) if run.get("max_tool_calls") is not None else self.max_tool_calls
                )
                effective_limit = min(self.max_tool_calls, run_tool_cap)
                if n is not None and n["n"] >= effective_limit:
                    return self._finish_denied(
                        c,
                        claim,
                        tool_call_id,
                        tool,
                        args,
                        req_sha,
                        spec,
                        "BUDGET_EXHAUSTED",
                        stream,
                        error="tool_budget_exceeded",
                    )
                intent_id = uuid7()
                needs_approval = bool(
                    spec.approval_required
                    or (isinstance(bound_form, dict) and bound_form.get("routingRequiresApproval"))
                )
                status = "PENDING_APPROVAL" if needs_approval else "SENDING"
                c.execute(
                    "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
                    " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code, stream)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        claim.tenant_id,
                        intent_id,
                        claim.task_id,
                        claim.run_id,
                        tool,
                        tool_call_id,
                        req_sha,
                        Jsonb(args),
                        spec.risk_class,
                        claim.goal_revision,
                        status,
                        stream,
                    ),
                )
                self._event(c, claim, "tool.intent_recorded", intent_id, {"tool": tool, "risk": spec.risk_class})
                if needs_approval:
                    apr = uuid7()
                    if bound_form is not None and "method" in bound_form:
                        summary = (
                            f"{tool} {bound_form['method']} {bound_form['action']}"
                            f" sha={str(bound_form['payloadDigest'])[:12]}"
                        )[:200]
                    elif bound_form is not None and tool in ("device_inspect_readonly", "device_action"):
                        summary = (
                            f"{tool} device={bound_form.get('deviceId', '')} op={bound_form.get('operation', '')}"
                        )[:200]
                    else:
                        summary = f"{tool} to={args.get('to', '')}"[:200]
                    c.execute(
                        "INSERT INTO agent.approval_records(tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id,"
                        " tool_key, request_sha256, goal_revision, safe_summary, expires_at)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, now() + make_interval(secs => %s))",
                        (
                            claim.tenant_id,
                            apr,
                            intent_id,
                            claim.task_id,
                            claim.run_id,
                            claim.owner_user_id,
                            tool,
                            req_sha,
                            claim.goal_revision,
                            summary,
                            self.ttl,
                        ),
                    )
                    append_event(
                        c,
                        tenant_id=claim.tenant_id,
                        aggregate_type="approval",
                        aggregate_id=apr,
                        kind="approval.requested",
                        payload={"tool": tool},
                        actor=SERVICE,
                        owner_user_id=claim.owner_user_id,
                        task_id=claim.task_id,
                        run_id=claim.run_id,
                    )
                    return outcome("PENDING_APPROVAL", approvalId=apr, requestSha256=req_sha)
                intent = c.execute(
                    "SELECT * FROM agent.tool_intents WHERE tenant_id=%s AND id=%s", (claim.tenant_id, intent_id)
                ).fetchone()
        assert intent is not None
        if intent["status_code"] == "PENDING_APPROVAL":
            return self._final_admission(
                claim,
                intent,
                tool_call_id,
                tool,
                args,
                req_sha,
                stream,
                bound_form=bound_form,
                spec=spec,
                mcp_context=mcp_context,
            )
        return self._dispatch(
            claim,
            intent,
            tool_call_id,
            tool,
            args,
            stream,
            fence=1,
            bound_form=bound_form,
            spec=spec,
            mcp_context=mcp_context,
        )

    def _finish_denied(
        self,
        c: Any,
        claim: Claim,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        req_sha: str,
        spec: Any,
        status: str,
        stream: str,
        *,
        error: str | None = None,
    ) -> dict[str, Any]:
        intent_id = uuid7()
        res = {"error": error} if error else {}
        c.execute(
            "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
            " safe_arguments_json, risk_class, goal_revision, status_code, stream, result_json)"
            " SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s, t.goal_revision, %s, %s, %s FROM agent.tasks t"
            " WHERE t.tenant_id=%s AND t.id=%s ON CONFLICT (tenant_id, run_id, invocation_key) DO NOTHING",
            (
                claim.tenant_id,
                intent_id,
                claim.task_id,
                claim.run_id,
                tool,
                tool_call_id,
                req_sha,
                Jsonb(args),
                spec.risk_class,
                status,
                stream,
                Jsonb(res),
                claim.tenant_id,
                claim.task_id,
            ),
        )
        o = outcome(status, res)
        if status not in ("CANCELLED",):
            try:
                control.append_head(
                    c,
                    claim,
                    "tool",
                    {"kind": "tool", "tool_call_id": tool_call_id, "tool_name": tool, "content": content_of(o)},
                    writer="tool_gateway",
                    stream=stream,
                    tool_call_id=tool_call_id,
                    require_current_goal=False,
                )
            except control.ControlError:
                pass  # stale worker: ledger records the refusal, the next worker re-submits and reads it
        return o

    # ------------------------------------------------------------------ final admission
    def _final_admission(
        self,
        claim: Claim,
        intent: Row,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        req_sha: str,
        stream: str,
        *,
        bound_form: dict[str, Any] | None = None,
        spec: ToolSpec | None = None,
        mcp_context: McpCallContext | None = None,
    ) -> dict[str, Any]:
        self._require_attestation()
        with self.db.tx() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (claim.run_id,))
            run = c.execute(
                "SELECT r.status_code, r.lease_epoch, r.lease_owner_ref,"
                " coalesce(r.lease_expires_at > clock_timestamp(), false) AS lease_valid,"
                " r.cancel_requested, r.pause_requested, r.restore_incarnation, t.goal_revision,"
                " t.owner_user_id, t.workspace_id, s.restore_incarnation AS cur_inc FROM agent.runs r JOIN agent.tasks t ON"
                " t.tenant_id=r.tenant_id AND t.id=r.task_id CROSS JOIN agent.schema_control s"
                " WHERE r.tenant_id=%s AND r.id=%s FOR SHARE OF r",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            apr = c.execute(
                "SELECT id, decision_code, request_sha256, goal_revision, owner_user_id, expires_at < now() AS expired"
                " FROM agent.approval_records WHERE tenant_id=%s AND tool_intent_id=%s FOR SHARE",
                (claim.tenant_id, intent["id"]),
            ).fetchone()
            led = c.execute(
                "SELECT status_code, result_json FROM agent.tool_intents WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (claim.tenant_id, intent["id"]),
            ).fetchone()
            assert run is not None and apr is not None and led is not None
            if led["status_code"] != "PENDING_APPROVAL":
                return outcome(led["status_code"], dict(led["result_json"] or {}))
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, str(run["workspace_id"])):
                raise RpcError("SCOPE_REVOKED")
            if run["pause_requested"] or run["status_code"] == "PAUSED":
                raise RpcError("PAUSED")
            if (
                run["lease_epoch"] != claim.lease_epoch
                or run["lease_owner_ref"] != claim.worker_ref
                or not run["lease_valid"]
                or run["owner_user_id"] != claim.owner_user_id
                or run["restore_incarnation"] != run["cur_inc"]
                or claim.restore_incarnation != run["cur_inc"]
            ):
                raise RpcError("FENCED")
            final: str | None = None
            if run["status_code"] in ("CANCELLED", "CANCELLING") or run["cancel_requested"]:
                final = "CANCELLED"
            elif apr["decision_code"] == "REVOKED":
                final = "REVOKED"
            elif apr["decision_code"] == "REJECTED":
                final = "DENIED"
            elif apr["decision_code"] == "EXPIRED" or apr["expired"]:
                final = "EXPIRED"
            elif apr["decision_code"] == "PENDING":
                return outcome("PENDING_APPROVAL", approvalId=apr["id"], requestSha256=apr["request_sha256"])
            elif apr["request_sha256"] != req_sha or apr["owner_user_id"] != claim.owner_user_id:
                final = "DENIED"
            elif not (run["goal_revision"] == apr["goal_revision"] == claim.goal_revision == intent["goal_revision"]):
                final = "STALE_GOAL"
            elif tool == "dev_github_pr":
                dev_exec = self.executors.get(TOOLS[tool].executor)
                verify_cycle = getattr(dev_exec, "verify_cycle_admission", None)
                if not callable(verify_cycle):
                    final = "DENIED"
                else:
                    try:
                        verify_cycle(claim, args)
                    except ExecutorFailed:
                        final = "DENIED"
            if final is not None:
                c.execute(
                    "UPDATE agent.tool_intents SET status_code=%s, updated_at=now(), record_version=record_version+1"
                    " WHERE tenant_id=%s AND id=%s",
                    (final, claim.tenant_id, intent["id"]),
                )
                self._event(c, claim, "tool.effect_recorded", intent["id"], {"tool": tool, "outcome": final})
                o = outcome(final)
            else:
                c.execute(
                    "UPDATE agent.tool_intents SET status_code='SENDING', updated_at=now(),"
                    " record_version=record_version+1 WHERE tenant_id=%s AND id=%s",
                    (claim.tenant_id, intent["id"]),
                )
                o = None
        if o is not None:
            if o["status"] != "CANCELLED":
                self._record_head(claim, tool_call_id, tool, o, stream)
            return o
        return self._dispatch(
            claim,
            intent,
            tool_call_id,
            tool,
            args,
            stream,
            fence=1,
            bound_form=bound_form,
            spec=spec,
            mcp_context=mcp_context,
        )

    # ------------------------------------------------------------------ dispatch
    def _dispatch(
        self,
        claim: Claim,
        intent: Row,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        stream: str,
        *,
        fence: int,
        bound_form: dict[str, Any] | None = None,
        spec: ToolSpec | None = None,
        mcp_context: McpCallContext | None = None,
    ) -> dict[str, Any]:
        spec = spec or ALL_REGISTERED_TOOLS[tool]
        effect_key = f"{claim.tenant_id}:{intent['id']}"
        with self.db.tx() as c:
            prev = c.execute(
                "SELECT coalesce(max(attempt_no), 0) AS n FROM agent.tool_attempts WHERE tenant_id=%s"
                " AND tool_intent_id=%s",
                (claim.tenant_id, intent["id"]),
            ).fetchone()
            attempt_no = (prev["n"] if prev else 0) + 1
            attempt_id = uuid7()
            c.execute(
                "INSERT INTO agent.tool_attempts(tenant_id, id, tool_intent_id, attempt_no, fence_token, worker_ref,"
                " run_lease_epoch, status_code) VALUES (%s,%s,%s,%s,%s,%s,%s,'SENDING')",
                (
                    claim.tenant_id,
                    attempt_id,
                    intent["id"],
                    attempt_no,
                    attempt_no,
                    claim.worker_ref,
                    claim.lease_epoch,
                ),
            )
            if spec.risk_class != "read":
                c.execute(
                    "INSERT INTO agent.side_effect_records(tenant_id, id, tool_intent_id, effect_key, request_sha256,"
                    " outcome_code, attempt_fence) VALUES (%s,%s,%s,%s,%s,'SENDING',%s)",
                    (claim.tenant_id, uuid7(), intent["id"], effect_key, intent["request_sha256"], attempt_no),
                )
        executor = self._executor_for(spec)
        if executor is None:
            return self._settle(
                claim,
                intent,
                attempt_id,
                tool_call_id,
                tool,
                stream,
                "FAILED",
                {"error": "executor unavailable"},
                effect="FAILED",
            )
        res_class: ResourceClass = self._EXECUTOR_RESOURCE_CLASS.get(spec.executor, "tool")
        res_lease = None
        if self.governor is not None:
            try:
                res_lease = self.governor.admit(
                    res_class,
                    owner_key=claim.owner_user_id,
                    task_id=claim.task_id,
                    run_id=claim.run_id,
                    lease_epoch=claim.lease_epoch,
                )
                core_metrics.record_resource_admission("allow")
            except ResourceExhaustedError as exc:
                core_metrics.record_resource_admission("deny")
                return self._settle(
                    claim,
                    intent,
                    attempt_id,
                    tool_call_id,
                    tool,
                    stream,
                    "FAILED",
                    {"error": f"RESOURCE_EXHAUSTED:{exc.reason}"[:100]},
                    effect="FAILED",
                )
        try:
            return self._dispatch_with_lease(
                claim,
                intent,
                attempt_id,
                tool_call_id,
                tool,
                args,
                stream,
                effect_key=effect_key,
                executor=executor,
                bound_form=bound_form,
                spec=spec,
                mcp_context=mcp_context,
            )
        finally:
            if self.governor is not None and res_lease is not None:
                self.governor.release(res_lease, run_id=claim.run_id, lease_epoch=claim.lease_epoch)

    def _dispatch_with_lease(
        self,
        claim: Claim,
        intent: Row,
        attempt_id: str,
        tool_call_id: str,
        tool: str,
        args: dict[str, Any],
        stream: str,
        *,
        effect_key: str,
        executor: Executor,
        bound_form: dict[str, Any] | None,
        spec: ToolSpec,
        mcp_context: McpCallContext | None,
    ) -> dict[str, Any]:
        permit = None
        try:
            if mcp_context is not None and mcp_context.entry is not None:
                dest = cast(Any, executor).destination_for_entry(mcp_context.entry)
            else:
                dest_tool_fn = getattr(executor, "destination_for_tool", None)
                dest_fn = getattr(executor, "destination_for", None)
                if callable(dest_tool_fn):
                    try:
                        dest = dest_tool_fn(tool, args, bound_form=bound_form, claim=claim, intent=intent)
                    except TypeError:
                        try:
                            dest = dest_tool_fn(tool, args, bound_form=bound_form, claim=claim)
                        except TypeError:
                            try:
                                dest = dest_tool_fn(tool, args, bound_form=bound_form)
                            except TypeError:
                                dest = dest_tool_fn(tool, args)
                else:
                    dest = dest_fn(args) if callable(dest_fn) else executor.destination()
        except ExecutorFailed as e:
            return self._settle(
                claim,
                intent,
                attempt_id,
                tool_call_id,
                tool,
                stream,
                "FAILED",
                {"error": str(e)[:100]},
                effect="FAILED",
            )
        mcp_deadline_s: float | None = None
        if mcp_context is not None:
            timeout_s = float(getattr(getattr(executor, "limits", None), "call_timeout_s", 30.0))
            mcp_deadline_s = (
                mcp_context.deadline_epoch_s if mcp_context.deadline_epoch_s is not None else (time.time() + timeout_s)
            )
            authority = self._mcp_authority_obj()
            if authority is not None and hasattr(authority, "bind_pending_intent_id"):
                authority.bind_pending_intent_id(
                    claim.tenant_id,
                    claim.run_id,
                    tool_call_id,
                    str(intent["id"]),
                    deadline_at=datetime.fromtimestamp(mcp_deadline_s, tz=UTC),
                )
        if dest is not None:
            if self.sentinel is None:
                return self._settle(
                    claim,
                    intent,
                    attempt_id,
                    tool_call_id,
                    tool,
                    stream,
                    "FAILED",
                    {"error": "egress requires Sentinel"},
                    effect="FAILED",
                )
            try:
                permit = self.sentinel.authorize(claim, intent["id"], dest)
            except RpcError as e:
                return self._settle(
                    claim,
                    intent,
                    attempt_id,
                    tool_call_id,
                    tool,
                    stream,
                    "DENIED",
                    {"error": f"sentinel:{e.code}"},
                    effect="FAILED",
                )
        if mcp_context is not None:
            from .mcp_executor import McpCallContext

            cast(Any, executor).context[effect_key] = McpCallContext(
                effect_key=effect_key,
                tool_ref=mcp_context.tool_ref,
                run_id=mcp_context.run_id,
                intent_id=str(intent["id"]),
                arguments_digest=mcp_context.arguments_digest,
                entry=mcp_context.entry,
                admission=mcp_context.admission,
                deadline_epoch_s=mcp_deadline_s,
            )
        if mcp_context is None and hasattr(executor, "context"):  # executors that need the admitted identity

            async def _issue_hop_permit(hop_dest: Destination) -> str:
                if self.sentinel is None:
                    raise ExecutorFailed("egress requires Sentinel")
                try:
                    return await asyncio.to_thread(self.sentinel.authorize, claim, intent["id"], hop_dest)
                except RpcError as e:
                    raise ExecutorFailed(f"sentinel:{e.code}") from e

            async def _issue_reconcile_permit(hop_dest: Destination) -> str:
                if self.sentinel is None:
                    raise ExecutorFailed("egress requires Sentinel")
                try:
                    return await asyncio.to_thread(
                        self.sentinel.authorize_reconcile, claim.tenant_id, intent["id"], hop_dest
                    )
                except RpcError as e:
                    raise ExecutorFailed(f"sentinel:{e.code}") from e

            executor.context[effect_key] = {
                "tool": tool,
                "tool_call_id": tool_call_id,
                "tool_gateway": self,
                "tenant_id": claim.tenant_id,
                "owner_user_id": claim.owner_user_id,
                "workspace_id": str(intent.get("workspace_id") or args.get("workspaceId") or ""),
                "task_id": claim.task_id,
                "run_id": claim.run_id,
                "intent_id": intent["id"],
                "request_sha256": str(intent["request_sha256"]),
                "attempt_id": str(attempt_id),
                "goal_revision": claim.goal_revision,
                "lease_epoch": claim.lease_epoch,
                "worker_ref": claim.worker_ref,
                "restore_incarnation": claim.restore_incarnation,
                "permit_issuer": _issue_hop_permit,
                "reconcile_permit_issuer": _issue_reconcile_permit,
                "budget_reserver": PostgresSearchBudgetReserver(self.db) if isinstance(self.db, Database) else None,
                "bound_form": bound_form,
            }
        if tool == "git.commit":
            from .git_operation import admit_git_operation

            if (
                not self._development_git_enabled
                or (config.profile() == "production" and not config.development_production_allowed())
                or not hasattr(executor, "context")
            ):
                return self._settle(
                    claim,
                    intent,
                    attempt_id,
                    tool_call_id,
                    tool,
                    stream,
                    "FAILED",
                    {"error": "Git authority unavailable"},
                    effect="FAILED",
                )
            try:
                with self.db.tx(tenant=claim.tenant_id) as c:
                    workspace_id = str(control.check_current(c, claim)["workspace_id"])

                operation_id = admit_git_operation(
                    self.db,
                    claim,
                    workspace_id=workspace_id,
                    attempt_id=attempt_id,
                    binding_id=args["bindingId"],
                    patch_id=args["patchId"],
                    deadline=time.monotonic() + 10,
                )
                executor.context[effect_key]["operation_id"] = operation_id
            except ExecutorFailed:
                return self._settle(
                    claim,
                    intent,
                    attempt_id,
                    tool_call_id,
                    tool,
                    stream,
                    "FAILED",
                    {"error": "Git operation denied"},
                    effect="FAILED",
                )
            except (ExecutorUnknown, control.ControlError):
                return self._settle(
                    claim,
                    intent,
                    attempt_id,
                    tool_call_id,
                    tool,
                    stream,
                    "UNKNOWN",
                    {"note": "Git operation requires reconciliation"},
                    effect="UNKNOWN",
                )
        fault("gateway_before_send")
        try:
            res = _run(executor.execute(effect_key, args, permit))
        except ExecutorFailed as e:
            return self._settle(
                claim,
                intent,
                attempt_id,
                tool_call_id,
                tool,
                stream,
                "FAILED",
                {"error": str(e)[:100]},
                effect="FAILED",
            )
        except ExecutorUnknown:
            return self._settle(
                claim,
                intent,
                attempt_id,
                tool_call_id,
                tool,
                stream,
                "UNKNOWN",
                {"note": "MAY_HAVE_SENT; reconcile before any retry"},
                effect="UNKNOWN",
            )
        fault("gateway_after_send")  # external effect happened, ledger still SENDING
        status = "DONE" if spec.risk_class == "read" else "CONFIRMED"
        return self._settle(
            claim,
            intent,
            attempt_id,
            tool_call_id,
            tool,
            stream,
            status,
            res,
            effect="CONFIRMED",
            receipt=res.get("receipt"),
        )

    def _settle(
        self,
        claim: Claim,
        intent: Row,
        attempt_id: str,
        tool_call_id: str,
        tool: str,
        stream: str,
        status: str,
        result: dict[str, Any],
        *,
        effect: str,
        receipt: str | None = None,
    ) -> dict[str, Any]:
        with self.db.tx() as c:
            c.execute(
                "UPDATE agent.tool_intents SET status_code=%s,"
                " result_json=CASE WHEN %s = 'UNKNOWN' THEN coalesce(result_json, '{}'::jsonb) || %s::jsonb ELSE %s::jsonb END,"
                " updated_at=now(), record_version=record_version+1"
                " WHERE tenant_id=%s AND id=%s AND status_code='SENDING'",
                (status, status, Jsonb(result), Jsonb(result), claim.tenant_id, intent["id"]),
            )
            c.execute(
                "UPDATE agent.tool_attempts SET status_code=%s, ended_at=now() WHERE tenant_id=%s AND id=%s",
                (
                    "CONFIRMED"
                    if status in ("DONE", "CONFIRMED")
                    else ("UNKNOWN" if status == "UNKNOWN" else "FAILED"),
                    claim.tenant_id,
                    attempt_id,
                ),
            )
            c.execute(
                "UPDATE agent.side_effect_records SET outcome_code=%s, external_receipt_ref=%s, updated_at=now()"
                " WHERE tenant_id=%s AND tool_intent_id=%s AND outcome_code='SENDING'",
                (effect, receipt, claim.tenant_id, intent["id"]),
            )
            self._event(
                c,
                claim,
                "tool.effect_unknown" if status == "UNKNOWN" else "tool.effect_recorded",
                intent["id"],
                {"tool": tool, "outcome": status},
            )
        o = outcome(status, result)
        if status != "UNKNOWN":
            try:
                self._record_head(claim, tool_call_id, tool, o, stream)
            except control.ControlError:
                pass  # ledger is authoritative; a newer worker will read the stored outcome
        return o

    def list_run_multimodal_artifacts(self, claim: Claim) -> list[dict[str, Any]]:
        """List admitted, non-expired multimodal artifacts scoped to this Claim's owner and workspace."""
        executor = self.executors.get("multimodal")
        list_fn = getattr(executor, "list_run_artifacts", None)
        if not callable(list_fn) or config.profile() == "production":
            return []
        result = list_fn(claim)
        return result if isinstance(result, list) else []

    def list_run_connectors(self, claim: Claim) -> list[dict[str, Any]]:
        """List published read-only connector metadata scoped to this Claim's owner and workspace."""
        from aiagent_connectors.service import connector_availability_decision

        executor = self.executors.get("connector")
        list_fn = getattr(executor, "list_run_connectors", None)
        if not callable(list_fn) or not connector_availability_decision(profile=config.profile())[0]:
            return []
        result = list_fn(claim)
        return result if isinstance(result, list) else []

    def list_run_capabilities(self, claim: Claim) -> list[str]:
        """Return enabled Next-Wave main-stream tool names admitted for this Claim's active scope."""
        from aiagent_artifact_generation.contracts import artgen_availability_decision
        from aiagent_intelligence import intelligence_availability_decision
        from aiagent_web_extraction.service import web_extraction_availability_decision

        from .device_executor import device_tool_surface_allowed

        eff_profile = config.profile()
        with self.db.tx() as c:
            try:
                control.check_current(c, claim)
            except control.ControlError:
                return []
            task = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (claim.tenant_id, claim.task_id, claim.owner_user_id),
            ).fetchone()
            if task is None or not control.scope_active(
                c, claim.tenant_id, claim.owner_user_id, str(task["workspace_id"])
            ):
                return []

        tools: list[str] = []
        if "artifact_gen" in self.executors and artgen_availability_decision(profile=eff_profile)[0]:
            tools.append("generate_artifact")
        if "web_extraction" in self.executors and web_extraction_availability_decision(profile=eff_profile)[0]:
            tools.append("web_extract_artifact")
        if "intelligence" in self.executors and intelligence_availability_decision(profile=eff_profile)[0]:
            tools.append("intelligence_analyze")
        dev_exec = self.executors.get("device")
        if (
            dev_exec is not None
            and device_tool_surface_allowed(
                profile=eff_profile, wired=bool(getattr(dev_exec, "dispatcher_wired", False))
            )[0]
        ):
            tools.extend(["device_inspect_readonly", "device_action"])
        return tools

    # ------------------------------------------------------------------ child result admission
    def record_internal(self, claim: Claim, tool_call_id: str, tool: str, content: str) -> dict[str, Any]:
        """Framework-internal tool results (subagent `task`) enter HEAD only if grounded: the content must be exactly
        the final answer of a sub-agent stream committed in HEAD (by the Model Gateway) after the proposal."""
        if (tool not in INTERNAL_TOOLS and tool != "run_sandbox_pipeline") or len(content) > MAX_CONTENT:
            raise RpcError("DENIED", "not an internal tool")
        with self.db.tx(tenant=claim.tenant_id) as c:
            control.check_current(c, claim)
            prop = control.find_proposal(c, claim.tenant_id, claim.run_id, tool_call_id)
            if prop is None or prop[0].get("name") != tool:
                raise RpcError("NOT_IN_HEAD")
            entries = control.head_entries(c, claim.tenant_id, claim.run_id)
            prop_rev = next(
                e["checkpoint_revision"]
                for e in entries
                if e["entry_kind"] == "assistant"
                and any(t.get("id") == tool_call_id for t in e["checkpoint_json"].get("tool_calls", []))
            )
            if tool == "task":
                prop_args = prop[0].get("args") or {}
                sub_type = str(prop_args.get("subagent_type") or "").strip().lower()
                if sub_type == "durable" or sub_type.startswith("durable:"):
                    drow = c.execute(
                        "SELECT id::text, child_task_id::text, child_run_id::text, status,"
                        " verification_verdict, result_summary, evidence_ids_json, spent_micro_usd, error_message"
                        " FROM agent.subagent_delegations"
                        " WHERE tenant_id = %s AND parent_run_id = %s AND subagent_id = %s",
                        (claim.tenant_id, claim.run_id, tool_call_id),
                    ).fetchone()
                    if drow is not None and str(drow["status"]) not in ("queued", "running", "paused"):
                        verdict = str(drow.get("verification_verdict") or "INCONCLUSIVE").upper()
                        st = str(drow["status"])
                        admitted_ok = st == "completed" and verdict == "VERIFIED"
                        expected = canonical_json(
                            {
                                "status": "DONE" if admitted_ok else "FAILED",
                                "delegation_id": str(drow["id"]),
                                "child_task_id": drow.get("child_task_id"),
                                "child_run_id": drow.get("child_run_id"),
                                "delegation_status": st,
                                "verification_verdict": verdict,
                                "result_summary": drow.get("result_summary") or "",
                                "evidence_ids": list(drow.get("evidence_ids_json") or []),
                                "spent_micro_usd": int(drow.get("spent_micro_usd") or 0),
                                "error": drow.get("error_message"),
                            }
                        )
                        admitted = content == expected
                    else:
                        admitted = False
                else:
                    finals = {
                        e["checkpoint_json"].get("content")
                        for e in entries
                        if e["checkpoint_revision"] > prop_rev
                        and e["stream"].startswith("subagent:")
                        and e["entry_kind"] == "assistant"
                        and not e["checkpoint_json"].get("tool_calls")
                    }
                    admitted = content in finals
            elif tool == "run_sandbox_pipeline":
                import json

                prop_args = prop[0].get("args") or {}
                p_id = str(prop_args.get("pipeline_id") or "")
                prow = c.execute(
                    "SELECT status, completed_outputs_json, artifact_refs_json, effect_receipts_json,"
                    " failed_step_id, error_message"
                    " FROM agent.sandbox_pipeline_runs"
                    " WHERE tenant_id = %s AND run_id = %s AND pipeline_id = %s",
                    (claim.tenant_id, claim.run_id, p_id),
                ).fetchone()
                if prow is not None and str(prow["status"]) in ("succeeded", "failed"):
                    expected_payload = {
                        "status": "DONE" if str(prow["status"]) == "succeeded" else "FAILED",
                        "pipeline_id": p_id,
                        "succeeded": str(prow["status"]) == "succeeded",
                        "outputs": dict(prow["completed_outputs_json"] or {}),
                        "artifact_refs": dict(prow["artifact_refs_json"] or {}),
                        "effect_receipts": dict(prow["effect_receipts_json"] or {}),
                        "failed_step_id": prow["failed_step_id"],
                        "error": prow["error_message"],
                    }
                    admitted = content == canonical_json(expected_payload)
                elif prow is None:
                    try:
                        parsed = json.loads(content)
                    except ValueError:
                        parsed = None
                    admitted = (
                        isinstance(parsed, dict)
                        and str(parsed.get("pipeline_id") or "") == p_id
                        and parsed.get("status") == "FAILED"
                        and not parsed.get("succeeded")
                        and not parsed.get("outputs")
                        and not parsed.get("effect_receipts")
                        and not parsed.get("artifact_refs")
                    )
                else:
                    admitted = False
            else:
                admitted = _grounded_read(content, entries, prop[0])
            o = outcome(
                "DONE" if admitted else "DENIED",
                {"childResult": content} if admitted else {"error": "child result not grounded in HEAD"},
            )
            entry_content = content if admitted else content_of(o)
            control.append_head(
                c,
                claim,
                "tool",
                {"kind": "tool", "tool_call_id": tool_call_id, "tool_name": tool, "content": entry_content},
                writer="tool_gateway",
                stream=prop[1],
                tool_call_id=tool_call_id,
                require_current_goal=False,
            )
        return {**o, "content": entry_content}

    async def dispatch_approved_dev_pr(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        intent_id: str,
        expected_args: dict[str, Any],
    ) -> dict[str, Any]:
        """Dispatch an already-proposed `dev_github_pr` intent through canonical ToolGateway.submit (R2-04/R2-09)."""
        self._require_attestation()
        if not is_uuid7(intent_id):
            raise RpcError("BAD_REQUEST")
        with self.db.conn() as c:
            row = c.execute(
                "SELECT i.task_id, i.run_id, i.tool_key, i.invocation_key, i.request_sha256, i.safe_arguments_json,"
                " i.goal_revision AS intent_goal_rev, r.lease_epoch, r.lease_owner_ref, r.restore_incarnation,"
                " t.owner_user_id, t.workspace_id, t.goal_revision"
                " FROM agent.tool_intents i"
                " JOIN agent.runs r ON r.tenant_id=i.tenant_id AND r.id=i.run_id"
                " JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
                " WHERE i.tenant_id=%s AND i.id=%s",
                (tenant_id, intent_id),
            ).fetchone()
        if (
            row is None
            or str(row["tool_key"]) != "dev_github_pr"
            or str(row["owner_user_id"]) != owner_user_id
            or str(row["workspace_id"]) != workspace_id
            or not row["lease_owner_ref"]
        ):
            raise RpcError("DENIED", "dev_github_pr intent out of scope or inactive")
        expected_sha = sha256_hex({"tool": "dev_github_pr", "args": expected_args})
        if dict(row["safe_arguments_json"] or {}) != expected_args or str(row["request_sha256"]) != expected_sha:
            raise RpcError("INTENT_CONFLICT", "dev_github_pr arguments mismatch approved tool_intent")
        claim = Claim(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            task_id=str(row["task_id"]),
            run_id=str(row["run_id"]),
            lease_epoch=int(row["lease_epoch"]),
            goal_revision=int(row["goal_revision"]),
            worker_ref=str(row["lease_owner_ref"]),
            restore_incarnation=int(row["restore_incarnation"]),
        )
        return await self.submit(claim, str(row["invocation_key"]), "dev_github_pr", expected_args)

    async def dispatch_dev_pr_read(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        intent_id: str,
        repository: str,
        branch: str,
        path: str,
    ) -> dict[str, Any]:
        """Execute read-only PR Guardian GitHub GET inside ToolGateway using binding-scoped credentials (R5-06)."""
        from aiagent_core.egress_http import ForwardProxyError, send_via_forward_proxy

        from .dev_github_executor import normalize_api_origin, resolve_binding_github_token

        if not is_uuid7(intent_id) or not path.startswith(f"/repos/{repository}/") or len(path) > 2048:
            raise RpcError("BAD_REQUEST", "invalid PR read target")
        path_only = path.split("?", 1)[0]
        lowered_path = path_only.lower()
        if (
            any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in path)
            or "\\" in path
            or any(seg in (".", "..") for seg in path_only.split("/"))
            or any(tok in lowered_path for tok in ("%2e", "%2f", "%5c", "%00"))
        ):
            raise RpcError("BAD_REQUEST", "invalid PR read path")
        if self.sentinel is None:
            raise RpcError("DENIED", "SENTINEL_REQUIRED_FOR_DEV_PR_READ")

        def _load_and_verify() -> tuple[str, str]:
            with self.db.tx(tenant=tenant_id) as c:
                if not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                    raise RpcError("DENIED", "scope inactive")
                proj = c.execute(
                    "SELECT repository, repository_binding_id, github_api_base"
                    " FROM agent.dev_projects"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (tenant_id, project_id, owner_user_id, workspace_id),
                ).fetchone()
                if (
                    proj is None
                    or str(proj["repository"]) != repository
                    or not proj["repository_binding_id"]
                    or not proj["github_api_base"]
                ):
                    raise RpcError("DENIED", "PROJECT_OR_BINDING_MISMATCH")
                binding = c.execute(
                    "SELECT * FROM agent.verify_dev_repository_binding(%s,%s,%s,%s,%s,%s)",
                    (
                        tenant_id,
                        owner_user_id,
                        workspace_id,
                        str(proj["repository_binding_id"]),
                        repository,
                        branch,
                    ),
                ).fetchone()
                if binding is None:
                    raise RpcError("DENIED", "REPOSITORY_BINDING_UNAUTHORIZED")
                return str(proj["repository_binding_id"]), str(proj["github_api_base"]).rstrip("/")

        binding_id, github_api_base = await asyncio.to_thread(_load_and_verify)
        executor = self.executors.get("dev_github_pr")
        proxy_url = str(getattr(executor, "_proxy", None) or os.environ.get("AIAGENT_EGRESS_PROXY") or "").strip()
        if not proxy_url:
            raise RpcError("DENIED", "EGRESS_PROXY_REQUIRED_FOR_DEV_PR_READ")

        try:
            scheme, host, port, origin = normalize_api_origin(github_api_base)
            token = resolve_binding_github_token(
                tenant_id=tenant_id,
                workspace_id=workspace_id,
                repository_binding_id=binding_id,
                repository=repository,
                api_origin=origin,
            )
        except ExecutorFailed as exc:
            raise RpcError("DENIED", str(exc)) from None

        host_hdr = (
            host if (port == 80 and scheme == "http") or (port == 443 and scheme == "https") else f"{host}:{port}"
        )
        permit = await asyncio.to_thread(
            self.sentinel.authorize_dev_pr_read,
            tenant_id,
            owner_user_id,
            intent_id,
            Destination(scheme, host, port, "GET", target_path=path),
        )
        try:
            st, _, raw_body = await send_via_forward_proxy(
                proxy_url,
                identity="tool_gateway",
                permit=permit,
                method="GET",
                target_url=f"{origin}{path}",
                host_header=host_hdr,
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "aiagent-dev-guardian/1.0",
                    "Authorization": f"Bearer {token}",
                },
                body=None,
                timeout_s=15.0,
            )
        except ForwardProxyError as exc:
            if exc.post_send:
                raise RpcError("EFFECT_UNKNOWN", f"GitHub read failed ({exc.code})") from None
            raise RpcError("DENIED", f"Sentinel proxy denied read ({exc.code})") from None

        if not raw_body.strip():
            return {"status": st, "body": {}}
        try:
            obj = json.loads(raw_body)
        except ValueError as exc:
            raise RpcError("EFFECT_UNKNOWN", "malformed JSON response from GitHub") from exc
        if isinstance(obj, dict):
            return {"status": st, "body": obj}
        if isinstance(obj, list):
            return {"status": st, "body": {"items": obj}}
        return {"status": st, "body": {}}

    async def dispatch_preview_debug(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        cycle_id: str,
        lease_id: str,
        preview_token: str,
        target_port: int,
        task_id: str,
        run_id: str,
        path: str = "/",
        revoke_after: bool = True,
    ) -> dict[str, Any]:
        """Authorize & dispatch Browser Preview debug via dedicated PreviewCapability to Sandbox Cell (R3-02/R3-03/R3-05)."""
        self._require_attestation()
        from aiagent_development.browser_debugger import run_sandbox_cell_preview_debug_async
        from aiagent_development.contracts import ScopeDenied
        from aiagent_development.pg_store import PreviewBroker

        if not path.startswith("/") or ".." in path or "\\" in path or len(path) > 256:
            raise RpcError("BAD_REQUEST", "invalid preview path")
        broker = PreviewBroker(self.db)
        try:
            lease = await asyncio.to_thread(
                broker.verify_lease_details,
                tenant_id,
                owner_user_id,
                lease_id,
                preview_token,
                target_port,
                expected_cycle_id=cycle_id,
            )
        except ScopeDenied as exc:
            raise RpcError("DENIED", str(exc)) from None
        # R4-04: Derive task_id and run_id strictly from the DB-verified lease/cycle (NEVER trust caller-supplied IDs).
        if (task_id and task_id != lease.task_id) or (run_id and run_id != lease.run_id):
            raise RpcError("DENIED", "PREVIEW_TASK_OR_RUN_MISMATCH")

        target_url = f"http://127.0.0.1:{target_port}{path}"

        def _lease_alive() -> bool:
            try:
                live = broker.verify_lease_details(
                    tenant_id,
                    owner_user_id,
                    lease_id,
                    preview_token,
                    target_port,
                    expected_cycle_id=cycle_id,
                )
                return (
                    live.task_id == lease.task_id
                    and live.run_id == lease.run_id
                    and live.goal_revision == lease.goal_revision
                )
            except Exception:
                return False

        try:
            report = await run_sandbox_cell_preview_debug_async(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                task_id=lease.task_id,
                run_id=lease.run_id,
                lease=lease,
                target_url=target_url,
                lease_alive_check=_lease_alive,
            )
        except ScopeDenied as exc:
            raise RpcError("DENIED", str(exc)) from None
        except RuntimeError as exc:
            raise RpcError("FAILED", str(exc)) from None
        finally:
            if revoke_after:
                await asyncio.to_thread(broker.revoke_lease, tenant_id, owner_user_id, lease_id)

        return {
            "commitSha": report.commit_sha,
            "sourceUrlRedacted": report.source_url_redacted,
            "consoleErrors": list(report.console_errors),
            "networkErrors": list(report.network_errors),
            "layoutIssues": list(report.layout_issues),
            "status": report.status,
        }

    # ------------------------------------------------------------------ browser live observation RPC
    def _browser_executor(self) -> Any:
        ex = self.executors.get("browser_fixture")
        if ex is not None and hasattr(ex, "observe_status"):
            return ex
        for candidate in self.executors.values():
            if hasattr(candidate, "observe_status") and hasattr(candidate, "observe_subscribe"):
                return candidate
        return None

    async def _require_browser_observe(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        require_active: bool = False,
        require_flag_on: bool = True,
    ) -> Any:
        if require_flag_on:
            avail, reason = browser_live_observe_availability_decision(profile=config.profile())
            if not avail:
                raise RpcError("UNAVAILABLE", reason)
        if not tenant_id.strip() or not owner_user_id.strip() or not is_uuid7(session_id):
            raise RpcError("BAD_REQUEST")
        ex = self._browser_executor()
        if ex is None:
            raise RpcError("UNAVAILABLE", "BROWSER_WORKER_OBSERVE_UNWIRED")
        if isinstance(self.db, Database):

            def _check_db() -> dict[str, Any] | None:
                with self.db.tx(tenant=tenant_id) as c:
                    return c.execute(
                        "SELECT bs.state, bs.mode, bs.closed_at"
                        " FROM agent.browser_sessions bs"
                        " JOIN agent.tasks t ON t.tenant_id = bs.tenant_id AND t.id = bs.task_id"
                        " WHERE bs.tenant_id = %s AND bs.owner_user_id = %s AND bs.id = %s"
                        " AND agent.scope_active(%s, %s, t.workspace_id)",
                        (tenant_id, owner_user_id, session_id, tenant_id, owner_user_id),
                    ).fetchone()

            row = await asyncio.to_thread(_check_db)
            if row is None:
                raise RpcError("NOT_FOUND")
            if require_active and (row["closed_at"] is not None or row["mode"] != "AGENT" or row["state"] != "ACTIVE"):
                raise RpcError("SESSION_NOT_ACTIVE")
        verify_scope = getattr(ex, "_verify_observe_scope", None)
        if callable(verify_scope):
            try:
                verify_scope(session_id, tenant_id, owner_user_id)
            except BrowserError as exc:
                raise RpcError(exc.code) from None
        return ex

    async def browser_observe_status(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
    ) -> dict[str, Any]:
        ex = await self._require_browser_observe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
        )
        try:
            res: dict[str, Any] = await ex.observe_status(session_id, tenant_id=tenant_id, owner_user_id=owner_user_id)
            return res
        except BrowserError as exc:
            raise RpcError(exc.code) from None

    async def browser_observe_list_tabs(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
    ) -> dict[str, Any]:
        ex = await self._require_browser_observe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
        )
        try:
            tabs = await ex.observe_list_tabs(session_id, tenant_id=tenant_id, owner_user_id=owner_user_id)
            return {"tabs": tabs}
        except BrowserError as exc:
            raise RpcError(exc.code) from None

    async def browser_observe_select_tab(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        tab_id: str,
    ) -> dict[str, Any]:
        if not tab_id.strip() or len(tab_id) > 64:
            raise RpcError("BAD_REQUEST")
        ex = await self._require_browser_observe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
            require_active=True,
        )
        try:
            res: dict[str, Any] = await ex.observe_select_tab(
                session_id, tab_id, tenant_id=tenant_id, owner_user_id=owner_user_id
            )
            return res
        except BrowserError as exc:
            raise RpcError(exc.code) from None

    async def browser_observe_subscribe(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        subscription_id: str,
        tab_id: str | None = None,
        fps: float | None = None,
        image_format: Literal["jpeg", "webp"] | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        if not subscription_id.strip() or len(subscription_id) > 64:
            raise RpcError("BAD_REQUEST")
        if image_format is not None and image_format not in ("jpeg", "webp"):
            raise RpcError("BAD_REQUEST")
        ex = await self._require_browser_observe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
            require_active=True,
        )
        try:
            meta = await ex.observe_subscribe(
                session_id,
                subscription_id,
                tab_id=tab_id,
                fps=fps,
                image_format=image_format,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
            )
        except BrowserError as exc:
            raise RpcError(exc.code) from None

        yield {"kind": "subscribed", **meta}
        last_heartbeat = time.monotonic()
        try:
            while True:
                evt = await ex.observe_pop_event(subscription_id, wait_seconds=0.5)
                if evt is None:
                    if await ex.observe_is_viewer_closed(subscription_id):
                        break
                    now_mono = time.monotonic()
                    if now_mono - last_heartbeat >= 2.0:
                        last_heartbeat = now_mono
                        yield {"kind": "heartbeat", "timestamp": datetime.now(UTC).isoformat()}
                    continue
                last_heartbeat = time.monotonic()
                if evt.kind == "frame" and evt.frame is not None:
                    yield {
                        "kind": "frame",
                        "state": evt.state,
                        "tabId": evt.tab_id,
                        "sessionGeneration": evt.session_generation,
                        "pageGeneration": evt.page_generation,
                        "timestamp": evt.timestamp,
                        "safeOrigin": evt.safe_origin,
                        "wipeFrame": False,
                        "frame": {
                            "sessionId": evt.frame.session_id,
                            "tabId": evt.frame.tab_id,
                            "frameSeq": evt.frame.frame_seq,
                            "capturedAt": evt.frame.captured_at,
                            "width": evt.frame.width,
                            "height": evt.frame.height,
                            "mimeType": evt.frame.mime_type,
                            "sessionGeneration": evt.frame.session_generation,
                            "pageGeneration": evt.frame.page_generation,
                            "privacyState": evt.frame.privacy_state,
                            "safeOrigin": evt.frame.safe_origin,
                            "dataB64": base64.b64encode(evt.frame.data).decode("ascii"),
                        },
                    }
                else:
                    yield {
                        "kind": "status",
                        "state": evt.state,
                        "reason": evt.reason,
                        "tabId": evt.tab_id,
                        "sessionGeneration": evt.session_generation,
                        "pageGeneration": evt.page_generation,
                        "timestamp": evt.timestamp,
                        "safeOrigin": evt.safe_origin,
                        "wipeFrame": evt.wipe_frame,
                    }
                    if evt.state == "ENDED":
                        break
            yield {"__final__": True, "ended": True}
        finally:
            await ex.observe_unsubscribe(subscription_id)

    async def browser_observe_revoke(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        reason: str = "REVOKED",
    ) -> dict[str, Any]:
        ex = await self._require_browser_observe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
            require_flag_on=False,
        )
        try:
            res: dict[str, Any] = await ex.observe_revoke(
                session_id, reason=reason, tenant_id=tenant_id, owner_user_id=owner_user_id
            )
            return res
        except BrowserError as exc:
            raise RpcError(exc.code) from None

    async def browser_observe_reattach(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        session_generation: int,
    ) -> dict[str, Any]:
        ex = await self._require_browser_observe(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            session_id=session_id,
        )
        try:
            res: dict[str, Any] = await ex.observe_reattach(
                session_id,
                session_generation=session_generation,
                state="ACTIVE",
                mode="AGENT",
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
            )
            return res
        except BrowserError as exc:
            raise RpcError(exc.code) from None

    async def browser_takeover_input(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        event: dict[str, Any],
        workspace_id: str | None = None,
        lease_id: str | None = None,
        generation: int | None = None,
        sequence: int | None = None,
        idempotency_key: str | None = None,
        request_digest: str | None = None,
    ) -> dict[str, Any]:
        """Authenticated cross-process Human Takeover input RPC with pre-side-effect authority check (R17-02)."""
        from urllib.parse import urlsplit

        from aiagent_browser.takeover_controller import (
            ALLOWED_TAKEOVER_INPUT_KINDS,
            TakeoverError,
            TakeoverHandoffManager,
            TakeoverInputEvent,
            compute_input_request_digest,
        )

        if not tenant_id.strip() or not owner_user_id.strip() or not is_uuid7(session_id):
            raise RpcError("BAD_REQUEST")
        kind = str(event.get("kind") or "").strip().lower()
        if kind not in ALLOWED_TAKEOVER_INPUT_KINDS:
            raise RpcError("UNSUPPORTED_INPUT_KIND")
        raw_url = str(event["url"]) if event.get("url") is not None else None
        if kind == "navigate" and raw_url is not None:
            try:
                scheme = urlsplit(raw_url.strip()).scheme.lower()
            except ValueError:
                scheme = ""
            if scheme not in ("http", "https"):
                raise RpcError("FORBIDDEN_NAVIGATION_SCHEME")

        evt = TakeoverInputEvent(
            kind=kind,  # type: ignore[arg-type]
            x=float(event["x"]) if event.get("x") is not None else None,
            y=float(event["y"]) if event.get("y") is not None else None,
            selector=str(event["selector"]) if event.get("selector") is not None else None,
            text=str(event["text"]) if event.get("text") is not None else None,
            key=str(event["key"]) if event.get("key") is not None else None,
            delta_x=int(event["deltaX"]) if event.get("deltaX") is not None else None,
            delta_y=int(event["deltaY"]) if event.get("deltaY") is not None else None,
            url=raw_url,
            sensitive=bool(event.get("sensitive", False)),
            sequence=sequence,
            idempotency_key=idempotency_key,
        )

        ex = self._browser_executor()
        if ex is None or not hasattr(ex, "forward_takeover_input"):
            raise RpcError("UNAVAILABLE", "TAKEOVER_INPUT_SINK_UNAVAILABLE")

        del compute_input_request_digest
        exec_owner = f"gw:{secrets.token_hex(8)}"
        claim_info: dict[str, Any] | None = None
        if isinstance(self.db, Database):
            if (
                not lease_id
                or not workspace_id
                or generation is None
                or sequence is None
                or not idempotency_key
                or not request_digest
            ):
                raise RpcError("TAKEOVER_LEASE_MISMATCH")

            def _claim_gateway_execution() -> dict[str, Any]:
                mgr = TakeoverHandoffManager(db=self.db)
                return mgr.claim_gateway_input_execution(
                    tenant_id=tenant_id,
                    owner_id=owner_user_id,
                    workspace_id=workspace_id,
                    session_id=session_id,
                    lease_id=lease_id,
                    generation=generation,
                    sequence=sequence,
                    idempotency_key=idempotency_key,
                    request_digest=request_digest,
                    execution_owner=exec_owner,
                    event=evt,
                )

            try:
                claim_info = await asyncio.to_thread(_claim_gateway_execution)
            except TakeoverError as exc:
                raise RpcError(exc.code) from None

            if claim_info.get("alreadyApplied"):
                cached = dict(claim_info.get("cachedResult") or {})
                return {
                    "accepted": bool(cached.get("accepted", True)),
                    "executed": bool(cached.get("executed", True)),
                    "deduplicated": True,
                    "kind": kind,
                    "safeUrl": cached.get("safeUrl"),
                    "executionOwner": claim_info.get("executionOwner"),
                }

        def _invoke_browser() -> Any:
            try:
                return ex.forward_takeover_input(
                    session_id,
                    evt,
                    tenant_id=tenant_id,
                    expected_generation=generation,
                )
            except TypeError:
                return ex.forward_takeover_input(session_id, evt)

        try:
            result = await asyncio.to_thread(_invoke_browser)
        except BrowserError as exc:
            if isinstance(self.db, Database) and lease_id and workspace_id and idempotency_key and request_digest:
                try:
                    mgr = TakeoverHandoffManager(db=self.db)
                    await asyncio.to_thread(
                        mgr.finalize_human_input,
                        tenant_id=tenant_id,
                        owner_id=owner_user_id,
                        workspace_id=workspace_id,
                        session_id=session_id,
                        lease_id=lease_id,
                        idempotency_key=idempotency_key,
                        request_digest=request_digest,
                        event=evt,
                        input_count=int((claim_info or {}).get("inputCount", sequence or 1)),
                        status="REJECTED" if exc.code in ("TAKEOVER_GENERATION_STALE", "SESSION_CLOSED") else "UNKNOWN",
                        sink_result=None,
                        expected_generation=generation,
                        execution_owner=exec_owner,
                    )
                except Exception:
                    pass
            raise RpcError(exc.code) from None
        except Exception as exc:
            if isinstance(self.db, Database) and lease_id and workspace_id and idempotency_key and request_digest:
                try:
                    mgr = TakeoverHandoffManager(db=self.db)
                    await asyncio.to_thread(
                        mgr.finalize_human_input,
                        tenant_id=tenant_id,
                        owner_id=owner_user_id,
                        workspace_id=workspace_id,
                        session_id=session_id,
                        lease_id=lease_id,
                        idempotency_key=idempotency_key,
                        request_digest=request_digest,
                        event=evt,
                        input_count=int((claim_info or {}).get("inputCount", sequence or 1)),
                        status="UNKNOWN",
                        sink_result=None,
                        expected_generation=generation,
                        execution_owner=exec_owner,
                    )
                except Exception:
                    pass
            raise RpcError("TAKEOVER_INPUT_EXECUTION_FAILED", str(exc)[:200]) from None

        out_res = (
            {
                "accepted": bool(result.get("accepted", True)),
                "executed": bool(result.get("executed", True)),
                "kind": kind,
                "safeUrl": result.get("safeUrl"),
                "executionOwner": exec_owner,
            }
            if isinstance(result, dict)
            else {"accepted": True, "executed": True, "kind": kind, "executionOwner": exec_owner}
        )
        if isinstance(self.db, Database) and lease_id and workspace_id and idempotency_key and request_digest:
            try:
                mgr = TakeoverHandoffManager(db=self.db)
                await asyncio.to_thread(
                    mgr.finalize_human_input,
                    tenant_id=tenant_id,
                    owner_id=owner_user_id,
                    workspace_id=workspace_id,
                    session_id=session_id,
                    lease_id=lease_id,
                    idempotency_key=idempotency_key,
                    request_digest=request_digest,
                    event=evt,
                    input_count=int((claim_info or {}).get("inputCount", sequence or 1)),
                    status="APPLIED",
                    sink_result=out_res,
                    expected_generation=generation,
                    execution_owner=exec_owner,
                )
            except TakeoverError as exc:
                raise RpcError(exc.code) from None
        return out_res

    # ------------------------------------------------------------------ reconciliation (operator / api)
    async def reconcile(self, tenant_id: str, intent_id: str, *, owner_user_id: str | None = None) -> dict[str, Any]:
        initial = self.db.one(
            "SELECT i.*, t.owner_user_id, se.outcome_code AS side_effect_outcome"
            " FROM agent.tool_intents i"
            " JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
            " LEFT JOIN agent.side_effect_records se ON se.tenant_id=i.tenant_id AND se.tool_intent_id=i.id"
            " WHERE i.tenant_id=%s AND i.id=%s",
            (tenant_id, intent_id),
        )
        if initial is None:
            raise RpcError("NOT_FOUND")
        if owner_user_id is not None and str(initial["owner_user_id"]) != owner_user_id:
            raise RpcError("NOT_FOUND")
        if initial["status_code"] not in ("UNKNOWN", "SENDING"):
            return {"status": initial["status_code"]}
        tool_key = str(initial["tool_key"])
        spec = ALL_REGISTERED_TOOLS.get(tool_key)
        if spec is None:
            if not tool_key.startswith("mcp_"):
                raise RpcError("UNKNOWN_TOOL")
            risk_class = str(initial.get("risk_class") or "write_reversible")
            executor_name = "mcp"
        else:
            risk_class = spec.risk_class
            executor_name = spec.executor
        if risk_class != "read" and initial.get("side_effect_outcome") not in ("SENDING", "UNKNOWN"):
            return {"status": initial["status_code"]}
        executor = self.executors.get(executor_name)
        permit = None
        dest_reconcile_fn = getattr(executor, "destination_for_reconcile", None) if executor else None
        try:
            dest = (
                dest_reconcile_fn(tenant_id, initial)
                if callable(dest_reconcile_fn)
                else (executor.destination() if executor else None)
            )
        except ExecutorFailed:
            return {"status": "UNKNOWN"}
        if dest is not None and self.sentinel is not None:
            permit = await asyncio.to_thread(self.sentinel.authorize_reconcile, tenant_id, intent_id, dest)
        reconcile_key = f"{tenant_id}:{intent_id}"
        if executor is not None and hasattr(executor, "context") and self.sentinel is not None:

            async def _reconcile_page_permit(hop_dest: Destination) -> str:
                assert self.sentinel is not None
                return await asyncio.to_thread(self.sentinel.authorize_reconcile, tenant_id, intent_id, hop_dest)

            executor.context[reconcile_key] = {"reconcile_permit_issuer": _reconcile_page_permit}
        try:
            answer = await executor.query(reconcile_key, permit) if executor else None
        finally:
            if executor is not None and hasattr(executor, "context"):
                executor.context.pop(reconcile_key, None)
        # An unproven negative or malformed positive must never clear the
        # Effect Ledger. Only an authenticated, receipt-backed positive is
        # supported; strong negative proofs require a separate verified contract.
        if not isinstance(answer, dict) or answer.get("sent") is not True or not valid_receipt(answer.get("receipt")):
            return {"status": "UNKNOWN"}
        status, effect = "CONFIRMED", "RECONCILED_SENT"
        result: dict[str, Any] = {"receipt": answer["receipt"]}
        # Command reconciliation may restore only the redacted fields derived
        # from its signature-verified canonical receipt. Other executors keep
        # the original receipt-only reconciliation contract.
        from .artifact_gen_executor import ArtifactGenToolExecutor
        from .command_dispatch import AuthorizedCommandExecutor
        from .dev_github_executor import DevGitHubPrExecutor

        if isinstance(executor, ArtifactGenToolExecutor):
            art_res = answer.get("artifactResult")
            if (
                not isinstance(art_res, dict)
                or set(art_res) != {"artifact", "manifest", "inspection"}
                or not isinstance(art_res.get("artifact"), dict)
                or not isinstance(art_res.get("manifest"), dict)
                or not isinstance(art_res.get("inspection"), dict)
                or not isinstance(art_res["artifact"].get("artifactId"), str)
                or not art_res["artifact"]["artifactId"]
                or answer["receipt"] != "artgen:" + art_res["artifact"]["artifactId"]
            ):
                return {"status": "UNKNOWN"}
            result.update(art_res)
        elif isinstance(executor, DevGitHubPrExecutor):
            pr_res = answer.get("prResult")
            if (
                not isinstance(pr_res, dict)
                or type(pr_res.get("prNumber")) is not int
                or pr_res["prNumber"] < 1
                or not isinstance(pr_res.get("prUrl"), str)
                or not pr_res["prUrl"]
            ):
                return {"status": "UNKNOWN"}
            result.update(pr_res)
        elif isinstance(executor, AuthorizedCommandExecutor):
            command = answer.get("commandResult")
            if not isinstance(command, dict) or set(command) != {
                "toolAttemptId",
                "executionId",
                "receiptId",
                "bodySha256",
                "kind",
                "testId",
            }:
                return {"status": "UNKNOWN"}
            if (
                not all(
                    isinstance(command.get(k), str) and command[k]
                    for k in ("toolAttemptId", "executionId", "receiptId", "bodySha256", "kind")
                )
                or command["kind"] not in ("build", "static-check", "test")
                or (command["kind"] == "test") != (isinstance(command["testId"], str) and bool(command["testId"]))
                or (command["kind"] != "test" and command["testId"] is not None)
                or any(not is_uuid7(command[k]) for k in ("toolAttemptId", "executionId", "receiptId"))
                or re.fullmatch(r"[0-9a-f]{64}", command["bodySha256"]) is None
                or answer["receipt"] != "command:" + command["receiptId"]
            ):
                return {"status": "UNKNOWN"}
            result.update(command)
        # Lock order is task -> run -> intent, matching claim/segment settlement.
        # Do not keep these DB locks across the external receipt query.
        with self.db.tx() as c:
            pointer = c.execute(
                "SELECT task_id, run_id FROM agent.tool_intents WHERE tenant_id=%s AND id=%s",
                (tenant_id, intent_id),
            ).fetchone()
            if pointer is None:
                raise RpcError("NOT_FOUND")
            task = c.execute(
                "SELECT id, owner_user_id, workspace_id, goal_revision, status_code, active_run_id"
                " FROM agent.tasks WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (tenant_id, pointer["task_id"]),
            ).fetchone()
            run = c.execute(
                "SELECT id, status_code, lease_epoch, restore_incarnation, cancel_requested, pause_requested"
                " FROM agent.runs WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (tenant_id, pointer["run_id"]),
            ).fetchone()
            intent = c.execute(
                "SELECT * FROM agent.tool_intents WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (tenant_id, intent_id),
            ).fetchone()
            if task is None or run is None or intent is None:
                raise RpcError("NOT_FOUND")
            if intent["status_code"] not in ("UNKNOWN", "SENDING"):
                return {"status": intent["status_code"]}  # concurrent operator already committed
            # A reconciled result is admissible to HEAD only when backed by the
            # exact frozen assistant proposal, intent hash, and stream.
            proposal = control.find_proposal(c, tenant_id, intent["run_id"], intent["invocation_key"])
            if (
                proposal is None
                or proposal[0].get("name") != intent["tool_key"]
                or proposal[1] != intent["stream"]
                or sha256_hex({"tool": intent["tool_key"], "args": proposal[0].get("args")}) != intent["request_sha256"]
            ):
                raise RpcError("NOT_IN_HEAD", "reconciled intent is not grounded in a frozen tool proposal")
            c.execute(
                "UPDATE agent.tool_intents SET status_code=%s, result_json=%s,"
                " record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (status, Jsonb(result), tenant_id, intent_id),
            )
            c.execute(
                "UPDATE agent.side_effect_records SET outcome_code=%s, external_receipt_ref=%s,"
                " last_checked_at=now(), updated_at=now() WHERE tenant_id=%s AND tool_intent_id=%s",
                (effect, answer.get("receipt"), tenant_id, intent_id),
            )
            c.execute(
                "UPDATE agent.tool_attempts SET status_code=%s, ended_at=now()"
                " WHERE tenant_id=%s AND tool_intent_id=%s AND status_code IN ('SENDING','UNKNOWN')",
                ("CONFIRMED" if status == "CONFIRMED" else "FAILED", tenant_id, intent_id),
            )
            # The ledger remains the source of truth. Append the receipt-backed
            # tool result through HEAD's idempotent CAS, not by calling execute().
            if run["status_code"] not in control.TERMINAL:
                claim = Claim(
                    tenant_id,
                    task["owner_user_id"],
                    task["id"],
                    run["id"],
                    run["lease_epoch"],
                    intent["goal_revision"],
                    "tool_gateway:reconcile",
                    run["restore_incarnation"],
                )
                control.append_reconciled_head(
                    c,
                    claim,
                    stream=intent["stream"],
                    intent_id=intent_id,
                )
            append_event(
                c,
                tenant_id=tenant_id,
                aggregate_type="tool",
                aggregate_id=intent_id,
                kind="tool.effect_recorded",
                payload={"tool": intent["tool_key"], "outcome": status, "reconciled": True},
                actor=SERVICE,
                owner_user_id=task["owner_user_id"],
                task_id=task["id"],
                run_id=run["id"],
            )
            pending = control._has_unresolved_effects(c, tenant_id, run["id"])
            # Only the final resolution may release WAITING_RECONCILIATION.
            # Never make a cancelled/revoked run claimable again.
            if not pending and run["status_code"] in ("WAITING_RECONCILIATION", "CANCELLING"):
                revoked = not control.scope_active(c, tenant_id, str(task["owner_user_id"]), str(task["workspace_id"]))
                if run["cancel_requested"] or revoked or run["status_code"] == "CANCELLING":
                    target = "CANCELLED"
                elif run["pause_requested"]:
                    target = "PAUSED"
                else:
                    target = "CREATED"
                c.execute(
                    "UPDATE agent.runs SET status_code=%s, lease_epoch=lease_epoch+1,"
                    " lease_expires_at=now()-interval '1 millisecond', framework_ref=NULL,"
                    " error_code=NULL, ended_at=CASE WHEN %s THEN now() ELSE ended_at END,"
                    " record_version=record_version+1, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s",
                    (target, target == "CANCELLED", tenant_id, run["id"]),
                )
                task_state = "RUNNING" if target == "CREATED" else target
                if task["status_code"] not in control.TERMINAL:
                    c.execute(
                        "UPDATE agent.tasks SET status_code=%s, record_version=record_version+1,"
                        " updated_at=now() WHERE tenant_id=%s AND id=%s",
                        (task_state, tenant_id, task["id"]),
                    )
                ev = append_event(
                    c,
                    tenant_id=tenant_id,
                    aggregate_type="run",
                    aggregate_id=run["id"],
                    kind="run.state_changed",
                    payload={"from": run["status_code"], "to": target, "cause": "effect_reconciled"},
                    actor=SERVICE,
                    owner_user_id=task["owner_user_id"],
                    task_id=task["id"],
                    run_id=run["id"],
                )
                if target == "CREATED" and task["active_run_id"] == run["id"]:
                    enqueue_run_job(
                        c,
                        tenant_id=tenant_id,
                        task_id=task["id"],
                        run_id=run["id"],
                        kind="run.resume",
                        goal_revision=task["goal_revision"],
                        dedupe_key=f"run:{run['id']}:reconciled:{intent_id}",
                        event_id=ev,
                    )
        return {"status": status}


# DeepAgents 0.7.34 text read_file uses an unnumbered verbatim page below this header.
# Reject notices, midline-truncated content, bogus pagination, and ungrounded state files.
_READ_HEADER = re.compile(
    r"\A@@ lines ([1-9][0-9]*)-([1-9][0-9]*) of ([1-9][0-9]*)(?: \| next offset ([1-9][0-9]*))? @@\n"
)
_HISTORY_PATH = re.compile(
    r"/conversation_history/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.md\Z"
)


def _exact_read_page(content: str, args: dict[str, Any], source: str) -> bool:
    """Compare the full DeepAgents text page against a known HEAD or packaged source.

    Neither the header nor the proposed path grants trust; every page field and
    byte must agree with the source after DeepAgents' newline normalization.
    """
    offset, limit = args.get("offset", 0), args.get("limit", 100)
    if type(offset) is not int or type(limit) is not int or offset < 0 or limit <= 0:
        return False
    header = _READ_HEADER.match(content)
    if header is None:
        return False
    start, end, total = (int(header.group(i)) for i in (1, 2, 3))
    next_offset = int(header.group(4)) if header.group(4) is not None else None
    lines = source.splitlines(keepends=True)
    end_expected = min(offset + limit, len(lines))
    if (start, end, total) != (offset + 1, end_expected, len(lines)) or start > end:
        return False
    if next_offset != (end_expected if end_expected < len(lines) else None):
        return False
    raw_page = "".join(lines[offset:end_expected]).replace("\r\n", "\n").replace("\r", "\n")
    rows = raw_page.split("\n")
    if rows and rows[-1] == "":
        rows.pop()
    # The pinned formatter pads blank final source rows to the advertised range.
    rows.extend([""] * max(0, end - start + 1 - len(rows)))
    return content[header.end() :] == "\n".join(rows)


def _grounded_packaged_skill_read(content: str, args: dict[str, Any]) -> bool:
    """Verify the exact packaged file and rendered page; never trust path alone."""
    from aiagent_domain.tools import SKILLS_DIR

    file_path = args.get("file_path")
    if not isinstance(file_path, str) or not file_path.startswith("/skills/"):
        return False
    posix = PurePosixPath(file_path)
    if str(posix) != file_path or ".." in file_path.split("/") or "." in file_path.split("/"):
        return False
    parts = posix.parts
    if len(parts) < 4 or parts[:2] != ("/", "skills") or not parts[-1].endswith((".md", ".txt")):
        return False
    if any(part.startswith(".") for part in parts[2:]):
        return False
    candidate = SKILLS_DIR.joinpath(*parts[2:])
    if not candidate.is_file() or any(p.is_symlink() for p in (candidate, *candidate.parents)):
        return False
    return _exact_read_page(content, args, candidate.read_text(encoding="utf-8"))


def _sanitized_tool_id(tool_call_id: str) -> str:
    """Mirror pinned DeepAgents 0.7.34 sanitize_tool_call_id (128-byte path component)."""
    sanitized = tool_call_id.replace(".", "_").replace("/", "_").replace("\\", "_")
    if len(sanitized.encode("utf-8")) > 128:
        return "call-" + sha256(tool_call_id.encode("utf-8")).hexdigest()
    return sanitized


def _grounded_offload_read(content: str, entries: list[Row], args: dict[str, Any]) -> bool:
    """Admit only exact pages derived from this Run's original HEAD tool/user messages.

    Large tool result paths encode the committed tool_call_id. Conversation history
    uses a fresh UUID unrelated to HEAD; it is allowed only if the *entire page*
    reconstructs exactly from a HEAD user message. No arbitrary state files,
    path-only matches, or concatenated HEAD excerpts are accepted.
    """
    path = args.get("file_path")
    if not isinstance(path, str) or str(PurePosixPath(path)) != path:
        return False
    parts = PurePosixPath(path).parts
    if len(parts) == 3 and parts[:2] == ("/", "large_tool_results"):
        tool_component = parts[2]
        for entry in entries:
            if entry["entry_kind"] != "tool":
                continue
            message = entry["checkpoint_json"]
            tool_id, source = message.get("tool_call_id"), message.get("content")
            if (
                isinstance(tool_id, str)
                and isinstance(source, str)
                and _sanitized_tool_id(tool_id) == tool_component
                and _exact_read_page(content, args, source)
            ):
                return True
        return False
    if _HISTORY_PATH.fullmatch(path):
        return any(
            entry["entry_kind"] == "user"
            and isinstance(entry["checkpoint_json"].get("content"), str)
            and _exact_read_page(content, args, entry["checkpoint_json"]["content"])
            for entry in entries
        )
    return False


def _grounded_read(content: str, entries: list[Row], proposal: dict[str, Any]) -> bool:
    """All internal file reads must be exactly grounded in packaged data or the current Run HEAD."""
    args = proposal.get("args")
    if not isinstance(args, dict) or not isinstance(args.get("file_path"), str):
        return False
    if args["file_path"].startswith("/skills"):
        return _grounded_packaged_skill_read(content, args)
    return _grounded_offload_read(content, entries, args)


def _run(coro: Any) -> Any:
    """Executors are async; _dispatch runs in a worker thread (blocking DB code), so drive the coroutine here."""
    return asyncio.run(coro)
