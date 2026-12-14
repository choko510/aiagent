"""Development-only composition for an existing approved ntlint proposal.

No Claim, recipe or source is accepted from the API. Git objects are read by
the separately isolated Git worker and verified against the current snapshot.
"""

from __future__ import annotations

import asyncio
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_core.logging import register_secret
from aiagent_development.code_intelligence.indexer_recipe import approved_recipe_digest
from aiagent_development.code_intelligence.projection import projection_manifest_digest
from aiagent_development.contracts import InvalidEvidence
from aiagent_development.ntlint_dry_run import NtlintDryRunEstimate
from aiagent_development.ntlint_limits import MAX_NTLINT_FILES
from aiagent_development.ntlint_recipe import (
    NTLINT_VERSION,
    NtlintDryRunRecipe,
    ntlint_dry_run_recipe_for_snapshot,
    validate_ntlint_dry_run_recipe,
)
from aiagent_domain import is_uuid7, sha256_hex
from aiagent_domain.rpcwire import RpcError
from aiagent_sandbox.command_authority import command_template_digest
from psycopg.types.json import Jsonb

from .development_authorization import find_operator_approved_ntlint_dry_run
from .execution_capture_proof import HmacCaptureVerifier
from .execution_lifecycle import ExecutionLifecycle
from .git_source_projection import fetch_git_source_projection
from .ntlint_dry_run_service import NtlintDryRunExecution, NtlintDryRunProjection

_NTLINT_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
    ".rs": "rust",
    ".go": "go",
}


@dataclass(frozen=True, slots=True)
class NtlintRuntimeConfig:
    git_endpoint: str
    git_rpc_key: bytes = field(repr=False)
    git_grant_key: bytes = field(repr=False)
    git_transfer_key: bytes = field(repr=False)
    supervisor_endpoint: str
    supervisor_rpc_key: bytes = field(repr=False)
    ticket_key: bytes = field(repr=False)
    grant_key: bytes = field(repr=False)
    receipt_key: bytes = field(repr=False)
    private_parent: Path = field(repr=False)
    toolchain_sha256: str
    image_digest: str

    def __post_init__(self) -> None:
        keys = (
            self.git_rpc_key,
            self.git_grant_key,
            self.git_transfer_key,
            self.supervisor_rpc_key,
            self.ticket_key,
            self.grant_key,
            self.receipt_key,
        )
        if (
            not self.git_endpoint.startswith("unix:/")
            or not self.supervisor_endpoint.startswith("unix:/")
            or not self.private_parent.is_absolute()
            or any(not isinstance(key, bytes) or len(key) < 32 for key in keys)
            or len(set(keys)) != len(keys)
            or re.fullmatch(r"[a-f0-9]{64}", self.toolchain_sha256) is None
            or re.fullmatch(r"sha256:[a-f0-9]{64}", self.image_digest) is None
        ):
            raise ValueError("ntlint runtime configuration unavailable")


class ConfiguredNtlintRuntime:
    """Resolve only current operator-approved Development dry-run selections."""

    def __init__(self, db: Database, settings: NtlintRuntimeConfig) -> None:
        if not config.development_production_allowed():
            raise ValueError("ntlint runtime unavailable in production")
        self._db, self._settings = db, settings
        self._source_lock = threading.Lock()

    def _approved_scope_recipe(
        self,
        scope: dict[str, Any],
        *,
        requested_paths: tuple[str, ...] | None = None,
        requested_arm: str | None = None,
    ) -> tuple[Claim, tuple[str, ...], str, str, NtlintDryRunRecipe]:
        """Resolve a unique current operator-approved recipe from canonical scope."""
        required = (
            "tenantId",
            "ownerUserId",
            "workspaceId",
            "projectId",
            "cycleId",
            "taskId",
            "runId",
            "snapshotId",
            "manifestSha256",
            "commitSha",
        )
        if not config.development_production_allowed() or any(
            not isinstance(scope.get(key), str) or not scope[key] for key in required
        ):
            raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
        if re.fullmatch(r"[0-9a-f]{64}", str(scope["manifestSha256"])) is None:
            raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")

        with self._db.tx(tenant=str(scope["tenantId"])) as c:
            c.execute("SELECT set_config('statement_timeout', '2000ms', true)")
            task = c.execute(
                "SELECT t.owner_user_id,t.workspace_id,t.goal_revision,t.active_run_id,"
                "r.lease_epoch,r.lease_owner_ref,r.restore_incarnation "
                "FROM agent.tasks t JOIN agent.runs r ON r.tenant_id=t.tenant_id AND r.task_id=t.id AND r.id=%s "
                "WHERE t.tenant_id=%s AND t.id=%s",
                (scope["runId"], scope["tenantId"], scope["taskId"]),
            ).fetchone()
            if (
                task is None
                or str(task["owner_user_id"]) != scope["ownerUserId"]
                or str(task["workspace_id"]) != scope["workspaceId"]
                or str(task["active_run_id"]) != scope["runId"]
                or not task["lease_owner_ref"]
            ):
                raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
            claim = Claim(
                str(scope["tenantId"]),
                str(scope["ownerUserId"]),
                str(scope["taskId"]),
                str(scope["runId"]),
                int(task["lease_epoch"]),
                int(task["goal_revision"]),
                str(task["lease_owner_ref"]),
                int(task["restore_incarnation"]),
            )
            try:
                current = control.check_current(c, claim)
            except control.ControlError as exc:
                raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE") from exc
            if not control.verify_head_chain(c, claim.tenant_id, claim.run_id):
                raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
            row = c.execute(
                "SELECT c.owner_user_id,c.workspace_id,c.project_id,c.task_id,c.run_id,c.phase,c.cycle_json,"
                "s.id AS current_snapshot,s.owner_user_id AS snapshot_owner,s.binding_id,s.commit_sha,s.tree_sha,"
                "s.workspace_revision,s.manifest_sha256,b.owner_user_id AS binding_owner,b.active AS binding_active,"
                "b.repository_ref,b.approved_commit,b.approved_branch,b.generation AS binding_generation,"
                "s.binding_generation AS snapshot_generation,b.workspace_revision AS binding_revision,"
                "s.workspace_revision AS snapshot_revision "
                "FROM agent.dev_cycles c "
                "JOIN agent.workspace_snapshot_heads h ON h.tenant_id=c.tenant_id AND h.workspace_id=c.workspace_id "
                "JOIN agent.workspace_snapshot_attestations s ON s.tenant_id=h.tenant_id AND s.id=h.snapshot_id "
                "JOIN agent.repository_bindings b ON b.tenant_id=s.tenant_id AND b.id=s.binding_id "
                "WHERE c.tenant_id=%s AND c.id=%s AND c.owner_user_id=%s AND c.workspace_id=%s "
                "AND c.project_id=%s AND c.task_id=%s AND c.run_id=%s",
                (
                    scope["tenantId"],
                    scope["cycleId"],
                    scope["ownerUserId"],
                    scope["workspaceId"],
                    scope["projectId"],
                    scope["taskId"],
                    scope["runId"],
                ),
            ).fetchone()
            if row is None:
                raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
            cycle = dict(row["cycle_json"] or {})
            plan = cycle.get("plan")
            cycle_scope = cycle.get("scope")
            commit = cycle.get("commit")
            if (
                str(current["workspace_id"]) != str(scope["workspaceId"])
                or row["phase"] not in ("COMMITTED", "REVIEWING", "CODE_READY")
                or row["snapshot_owner"] != scope["ownerUserId"]
                or row["binding_owner"] != scope["ownerUserId"]
                or not row["binding_active"]
                or int(row["binding_generation"]) != int(row["snapshot_generation"])
                or int(row["binding_revision"]) != int(row["snapshot_revision"])
                or row["approved_commit"] != row["commit_sha"]
                or str(row["current_snapshot"]) != scope["snapshotId"]
                or str(row["manifest_sha256"]).strip() != scope["manifestSha256"]
                or str(row["commit_sha"]) != scope["commitSha"]
                or not isinstance(cycle_scope, dict)
                or cycle_scope.get("tenant_id") != scope["tenantId"]
                or cycle_scope.get("owner_user_id") != scope["ownerUserId"]
                or cycle_scope.get("workspace_id") != scope["workspaceId"]
                or cycle_scope.get("repository") != row["repository_ref"]
                or (row["approved_branch"] is not None and cycle_scope.get("branch") != row["approved_branch"])
                or not isinstance(commit, dict)
                or commit.get("commit_sha") != scope["commitSha"]
                or not isinstance(plan, dict)
            ):
                raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
            plan_sha = sha256_hex(plan)
            approved_rows = c.execute(
                "SELECT id,plan_sha256,plan_json,request_sha256,template_sha256,recipe_sha256,"
                "toolchain_sha256,image_digest,approval_ref,ntlint_paths_json,ntlint_arm "
                "FROM agent.execution_recipe_approvals WHERE tenant_id=%s AND cycle_id=%s AND goal_revision=%s "
                "AND active AND kind='static-check' AND test_id IS NULL "
                "AND ntlint_paths_json IS NOT NULL AND ntlint_arm IS NOT NULL ORDER BY created_at DESC LIMIT 17",
                (claim.tenant_id, scope["cycleId"], claim.goal_revision),
            ).fetchall()
            if len(approved_rows) > 16:
                raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")

        valid: list[tuple[tuple[str, ...], str, str, NtlintDryRunRecipe]] = []
        for approval in approved_rows:
            raw_paths = approval["ntlint_paths_json"]
            arm = approval["ntlint_arm"]
            if (
                not isinstance(raw_paths, list)
                or not 1 <= len(raw_paths) <= MAX_NTLINT_FILES
                or any(type(path) is not str for path in raw_paths)
                or len(set(raw_paths)) != len(raw_paths)
                or arm not in ("bare", "file")
                or approval["plan_json"] != plan
                or str(approval["plan_sha256"]).strip() != plan_sha
                or str(approval["toolchain_sha256"]).strip() != self._settings.toolchain_sha256
                or str(approval["image_digest"]) != self._settings.image_digest
                or not isinstance(approval["approval_ref"], str)
                or not approval["approval_ref"]
            ):
                continue
            paths = tuple(raw_paths)
            if (requested_paths is not None and paths != requested_paths) or (
                requested_arm is not None and arm != requested_arm
            ):
                continue
            try:
                recipe = ntlint_dry_run_recipe_for_snapshot(str(row["manifest_sha256"]).strip(), paths, arm=arm)
                validate_ntlint_dry_run_recipe(recipe)
            except (InvalidEvidence, TypeError, ValueError):
                continue
            args = {"argv": list(recipe.argv), "cwdRelative": "."}
            request_sha = sha256_hex({"tool": "sandbox_exec", "args": args})
            template_sha = command_template_digest(
                {"kind": "static-check", "test_id": None, "argv": list(recipe.argv), "cwdRelative": "."}
            )
            expected = approved_recipe_digest(
                kind="static-check",
                test_id=None,
                plan_sha256=plan_sha,
                request_sha256=request_sha,
                template_sha256=template_sha,
                toolchain_sha256=self._settings.toolchain_sha256,
                image_digest=self._settings.image_digest,
            )
            if (
                str(approval["request_sha256"]).strip() != request_sha
                or str(approval["template_sha256"]).strip() != template_sha
                or str(approval["recipe_sha256"]).strip() != expected
            ):
                continue
            valid.append((paths, arm, str(approval["id"]), recipe))

        if len(valid) != 1:
            raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
        paths, arm, recipe_id, recipe = valid[0]
        return claim, paths, arm, recipe_id, recipe

    def approved_scope_candidates(self, scope: dict[str, Any]) -> dict[str, Any]:
        """List one approved selection before the Run emits a proposal."""
        claim, paths, arm, recipe_id, recipe = self._approved_scope_recipe(scope)
        projection = self._source(scope, claim, recipe)
        if (
            projection.manifest.identity.commit != scope["commitSha"]
            or projection_manifest_digest(projection.manifest) != scope["manifestSha256"]
            or projection.allowed_paths != paths
            or projection.allowed_arm != arm
        ):
            raise RpcError("NTLINT_CANDIDATES_UNAVAILABLE")
        return {
            "status": "AVAILABLE",
            "commitSha": scope["commitSha"],
            "recipeId": recipe_id,
            "files": [
                {"path": path, "language": _NTLINT_LANGUAGE[PurePosixPath(path).suffix.lower()]}
                for path in paths
                if PurePosixPath(path).suffix.lower() in _NTLINT_LANGUAGE
            ],
            "approvedArm": arm,
        }

    def execution_for_user_request(
        self, scope: dict[str, Any], paths: tuple[str, ...], arm: Literal["bare", "file"]
    ) -> NtlintDryRunExecution:
        """Prepare a user-requested dry-run against one exact approved recipe."""
        if not isinstance(paths, tuple) or not 1 <= len(paths) <= MAX_NTLINT_FILES:
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
        claim, approved_paths, approved_arm, _, recipe = self._approved_scope_recipe(
            scope, requested_paths=paths, requested_arm=arm
        )
        if approved_paths != paths or approved_arm != arm:
            raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
        projection = self._source(scope, claim, recipe)
        if (
            projection.manifest.identity.commit != scope["commitSha"]
            or projection_manifest_digest(projection.manifest) != scope["manifestSha256"]
            or projection.allowed_paths != paths
            or projection.allowed_arm != arm
        ):
            raise RpcError("NTLINT_SNAPSHOT_UNAVAILABLE")
        settings = self._settings
        recipe_id, verified_recipe = find_operator_approved_ntlint_dry_run(
            self._db,
            claim,
            cycle_id=str(scope["cycleId"]),
            snapshot_id=str(scope["snapshotId"]),
            manifest=projection.manifest,
            paths=paths,
            arm=arm,
            toolchain_sha256=settings.toolchain_sha256,
            image_digest=settings.image_digest,
        )
        lifecycle = ExecutionLifecycle(self._db, claim, HmacCaptureVerifier(self._db, settings.receipt_key))
        return NtlintDryRunExecution(
            claim,
            str(scope["snapshotId"]),
            recipe_id,
            verified_recipe,
            projection,
            settings.receipt_key,
            lifecycle,
            settings.supervisor_endpoint,
            settings.supervisor_rpc_key,
            settings.ticket_key,
            settings.grant_key,
            settings.private_parent,
        )

    def _proposal(
        self,
        scope: dict[str, Any],
        paths: tuple[str, ...] | None = None,
        arm: str | None = None,
        tool_call_id: str | None = None,
    ) -> tuple[Claim, str, NtlintDryRunRecipe]:
        if not config.development_production_allowed():
            raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
        with self._db.tx(tenant=str(scope["tenantId"])) as c:
            c.execute("SELECT set_config('statement_timeout', '2000ms', true)")
            row = c.execute(
                "SELECT t.owner_user_id,t.workspace_id,t.goal_revision,t.active_run_id,"
                "r.lease_epoch,r.lease_owner_ref,r.restore_incarnation "
                "FROM agent.tasks t JOIN agent.runs r ON r.tenant_id=t.tenant_id AND r.task_id=t.id AND r.id=%s "
                "WHERE t.tenant_id=%s AND t.id=%s",
                (scope["runId"], scope["tenantId"], scope["taskId"]),
            ).fetchone()
            if (
                row is None
                or str(row["owner_user_id"]) != scope["ownerUserId"]
                or str(row["workspace_id"]) != scope["workspaceId"]
                or str(row["active_run_id"]) != scope["runId"]
                or not row["lease_owner_ref"]
            ):
                raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
            claim = Claim(
                str(scope["tenantId"]),
                str(scope["ownerUserId"]),
                str(scope["taskId"]),
                str(scope["runId"]),
                int(row["lease_epoch"]),
                int(row["goal_revision"]),
                str(row["lease_owner_ref"]),
                int(row["restore_incarnation"]),
            )
            control.check_current(c, claim)
            if not control.verify_head_chain(c, claim.tenant_id, claim.run_id):
                raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
            cycle = c.execute(
                "SELECT cycle_json FROM agent.dev_cycles WHERE tenant_id=%s AND id=%s AND owner_user_id=%s "
                "AND workspace_id=%s AND task_id=%s AND run_id=%s",
                (
                    claim.tenant_id,
                    scope["cycleId"],
                    claim.owner_user_id,
                    scope["workspaceId"],
                    claim.task_id,
                    claim.run_id,
                ),
            ).fetchone()
            plan = cycle["cycle_json"].get("plan") if cycle is not None else None
            if not isinstance(plan, dict):
                raise RpcError("NTLINT_RUNNER_UNAVAILABLE")
            found: list[tuple[str, NtlintDryRunRecipe]] = []
            for entry in control.head_entries(c, claim.tenant_id, claim.run_id):
                checkpoint = entry["checkpoint_json"]
                if entry["entry_kind"] != "assistant" or not isinstance(checkpoint, dict):
                    continue
                for call in checkpoint.get("tool_calls", []):
                    if (
                        not isinstance(call, dict)
                        or call.get("name") != "sandbox_exec"
                        or type(call.get("id")) is not str
                        or (tool_call_id is not None and call["id"] != tool_call_id)
                    ):
                        continue
                    args = call.get("args")
                    if (
                        not isinstance(args, dict)
                        or set(args) != {"argv", "cwdRelative"}
                        or args.get("cwdRelative") != "."
                    ):
                        continue
                    argv = args.get("argv")
                    if (
                        not isinstance(argv, list)
                        or len(argv) < 10
                        or (paths is not None and tuple(argv[4:-5]) != paths)
                    ):
                        continue
                    if arm is not None and argv[-3] != arm:
                        continue
                    recipe_sha = sha256_hex(
                        {
                            "version": "ntlint-dry-run-v1",
                            "tool_version": NTLINT_VERSION,
                            "argv": tuple(argv),
                            "manifest": scope["manifestSha256"],
                        }
                    )
                    recipe = NtlintDryRunRecipe(tuple(argv), str(scope["manifestSha256"]), recipe_sha)
                    try:
                        validate_ntlint_dry_run_recipe(recipe)
                    except (InvalidEvidence, TypeError, ValueError):
                        continue
                    request_sha = sha256_hex({"tool": "sandbox_exec", "args": args})
                    template = command_template_digest({"kind": "static-check", "test_id": None, **args})
                    approved = c.execute(
                        "SELECT id,plan_json,plan_sha256,recipe_sha256,ntlint_paths_json,ntlint_arm "
                        "FROM agent.execution_recipe_approvals "
                        "WHERE tenant_id=%s AND cycle_id=%s AND goal_revision=%s AND active "
                        "AND kind='static-check' AND test_id IS NULL AND request_sha256=%s AND template_sha256=%s "
                        "AND toolchain_sha256=%s AND image_digest=%s LIMIT 2",
                        (
                            claim.tenant_id,
                            scope["cycleId"],
                            claim.goal_revision,
                            request_sha,
                            template,
                            self._settings.toolchain_sha256,
                            self._settings.image_digest,
                        ),
                    ).fetchall()
                    if len(approved) != 1:
                        continue
                    approval = approved[0]
                    plan_sha = sha256_hex(plan)
                    expected = approved_recipe_digest(
                        kind="static-check",
                        test_id=None,
                        plan_sha256=plan_sha,
                        request_sha256=request_sha,
                        template_sha256=template,
                        toolchain_sha256=self._settings.toolchain_sha256,
                        image_digest=self._settings.image_digest,
                    )
                    if (
                        approval["plan_json"] == plan
                        and str(approval["plan_sha256"]).strip() == plan_sha
                        and str(approval["recipe_sha256"]).strip() == expected
                        and approval["ntlint_paths_json"] == list(recipe.argv[4:-5])
                        and approval["ntlint_arm"] == recipe.argv[-3]
                    ):
                        found.append((call["id"], recipe))
            if not found or (paths is not None and len(found) != 1):
                raise RpcError("NTLINT_RECIPE_UNAVAILABLE")
            return claim, found[-1][0], found[-1][1]

    def _source(self, scope: dict[str, Any], claim: Claim, recipe: NtlintDryRunRecipe) -> NtlintDryRunProjection:
        settings = self._settings
        if not self._source_lock.acquire(blocking=False):
            raise RpcError("NTLINT_RUNNER_BUSY")
        try:
            bundle = asyncio.run(
                fetch_git_source_projection(
                    self._db,
                    claim,
                    snapshot_id=str(scope["snapshotId"]),
                    binding_id=str(scope["bindingId"]),
                    selected_paths=tuple(recipe.argv[4:-5]),
                    arm=recipe.argv[-3],
                    branch=str(scope["branch"]),
                    worker_endpoint=settings.git_endpoint,
                    rpc_key=settings.git_rpc_key,
                    grant_key=settings.git_grant_key,
                    transfer_key=settings.git_transfer_key,
                    deadline=time.monotonic() + 15,
                )
            )
        finally:
            self._source_lock.release()
        return NtlintDryRunProjection(
            bundle.manifest,
            bundle.receipt,
            bundle.proof,
            bundle.chunks,
            bundle.selected_paths,
            "bare" if recipe.argv[-3] == "bare" else "file",
        )

    def projection(self, scope: dict[str, Any]) -> NtlintDryRunProjection:
        claim, _, recipe = self._proposal(scope)
        return self._source(scope, claim, recipe)

    def _execution(
        self,
        scope: dict[str, Any],
        paths: tuple[str, ...],
        arm: Literal["bare", "file"],
        tool_call_id: str | None = None,
    ) -> NtlintDryRunExecution:
        claim, _, recipe = self._proposal(scope, paths, arm, tool_call_id)
        projection = self._source(scope, claim, recipe)
        settings = self._settings
        recipe_id, verified_recipe = find_operator_approved_ntlint_dry_run(
            self._db,
            claim,
            cycle_id=str(scope["cycleId"]),
            snapshot_id=str(scope["snapshotId"]),
            manifest=projection.manifest,
            paths=paths,
            arm=arm,
            toolchain_sha256=settings.toolchain_sha256,
            image_digest=settings.image_digest,
        )
        lifecycle = ExecutionLifecycle(self._db, claim, HmacCaptureVerifier(self._db, settings.receipt_key))
        return NtlintDryRunExecution(
            claim,
            str(scope["snapshotId"]),
            recipe_id,
            verified_recipe,
            projection,
            settings.receipt_key,
            lifecycle,
            settings.supervisor_endpoint,
            settings.supervisor_rpc_key,
            settings.ticket_key,
            settings.grant_key,
            settings.private_parent,
        )

    def execution(
        self, scope: dict[str, Any], paths: tuple[str, ...], arm: Literal["bare", "file"]
    ) -> NtlintDryRunExecution:
        return self._execution(scope, paths, arm)

    def execution_for_proposal(
        self,
        scope: dict[str, Any],
        paths: tuple[str, ...],
        arm: Literal["bare", "file"],
        tool_call_id: str,
    ) -> NtlintDryRunExecution | None:
        """Resolve a freshly submitted exact proposal through existing Run authority."""
        try:
            return self._execution(scope, paths, arm, tool_call_id)
        except RpcError as exc:
            if exc.code == "NTLINT_RECIPE_UNAVAILABLE":
                return None
            raise

    def history(self, scope: dict[str, Any]) -> dict[str, Any]:
        required = (
            "tenantId",
            "ownerUserId",
            "workspaceId",
            "projectId",
            "cycleId",
            "snapshotId",
            "manifestSha256",
            "commitSha",
        )
        if any(not isinstance(scope.get(key), str) or not scope[key] for key in required):
            raise RpcError("NTLINT_HISTORY_UNAVAILABLE")
        with self._db.tx(tenant=str(scope["tenantId"])) as c:
            c.execute("SELECT set_config('statement_timeout', '2000ms', true)")
            rows = c.execute(
                "SELECT * FROM agent.ntlint_dry_run_history_list(%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    scope["tenantId"],
                    scope["ownerUserId"],
                    scope["workspaceId"],
                    scope["projectId"],
                    scope["cycleId"],
                    scope["snapshotId"],
                    scope["manifestSha256"],
                    scope["commitSha"],
                ),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            paths = row["paths_json"]
            if (
                not isinstance(paths, list)
                or not 1 <= len(paths) <= 55
                or any(type(path) is not str for path in paths)
                or not is_uuid7(str(row["execution_id"]))
                or not is_uuid7(str(row["receipt_id"]))
            ):
                raise RpcError("NTLINT_HISTORY_UNAVAILABLE")
            items.append(
                {
                    "status": row["status"],
                    "commitSha": row["commit_sha"],
                    "paths": paths,
                    "executionId": str(row["execution_id"]),
                    "receiptId": str(row["receipt_id"]),
                    "createdAt": row["created_at"],
                    "estimate": {
                        "status": row["status"],
                        "tests": row["tests"],
                        "files": row["files"],
                        "questions": row["questions"],
                        "estimatedInputTokens": row["estimated_input_tokens"],
                        "displayedUsd": row["displayed_usd"],
                        "displayedUsdPerMillion": row["displayed_usd_per_million"],
                    },
                }
            )
        return {"status": "AVAILABLE", "items": items}

    def history_item(self, scope: dict[str, Any], execution_id: str) -> dict[str, Any] | None:
        """Fetch one replay summary by execution id under the current scope.

        The UI history page is intentionally capped at fifty entries. A
        canonical idempotency replay must not depend on whether its record is
        still inside that presentation window.
        """
        required = (
            "tenantId",
            "ownerUserId",
            "workspaceId",
            "projectId",
            "cycleId",
            "snapshotId",
            "manifestSha256",
            "commitSha",
        )
        if any(not isinstance(scope.get(key), str) or not scope[key] for key in required) or not is_uuid7(execution_id):
            raise RpcError("NTLINT_HISTORY_UNAVAILABLE")
        with self._db.tx(tenant=str(scope["tenantId"])) as c:
            c.execute("SELECT set_config('statement_timeout', '2000ms', true)")
            row = c.execute(
                "SELECT * FROM agent.ntlint_dry_run_history_get(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    scope["tenantId"],
                    scope["ownerUserId"],
                    scope["workspaceId"],
                    scope["projectId"],
                    scope["cycleId"],
                    scope["snapshotId"],
                    scope["manifestSha256"],
                    scope["commitSha"],
                    execution_id,
                ),
            ).fetchone()
        if row is None:
            return None
        paths = row["paths_json"]
        if (
            not isinstance(paths, list)
            or not 1 <= len(paths) <= 55
            or any(type(path) is not str for path in paths)
            or str(row["execution_id"]) != execution_id
            or not is_uuid7(str(row["receipt_id"]))
        ):
            raise RpcError("NTLINT_HISTORY_UNAVAILABLE")
        return {
            "status": row["status"],
            "commitSha": row["commit_sha"],
            "paths": paths,
            "executionId": str(row["execution_id"]),
            "receiptId": str(row["receipt_id"]),
            "createdAt": row["created_at"],
            "estimate": {
                "status": row["status"],
                "tests": row["tests"],
                "files": row["files"],
                "questions": row["questions"],
                "estimatedInputTokens": row["estimated_input_tokens"],
                "displayedUsd": row["displayed_usd"],
                "displayedUsdPerMillion": row["displayed_usd_per_million"],
            },
        }

    def record_history(
        self,
        scope: dict[str, Any],
        execution: NtlintDryRunExecution,
        execution_id: str,
        receipt_id: str,
        body_sha256: str,
        paths: tuple[str, ...],
        arm: Literal["bare", "file"],
        estimate: NtlintDryRunEstimate,
    ) -> None:
        required = (
            "tenantId",
            "ownerUserId",
            "workspaceId",
            "projectId",
            "cycleId",
            "snapshotId",
            "manifestSha256",
            "commitSha",
        )
        if (
            any(not isinstance(scope.get(key), str) or not scope[key] for key in required)
            or not isinstance(estimate, NtlintDryRunEstimate)
            or not is_uuid7(execution_id)
            or not is_uuid7(receipt_id)
            or re.fullmatch(r"[a-f0-9]{64}", body_sha256) is None
            or not 1 <= len(paths) <= 55
            or len(set(paths)) != len(paths)
            or arm not in ("bare", "file")
        ):
            raise RpcError("NTLINT_HISTORY_INVALID")
        claim = execution.claim
        if (
            claim.tenant_id != scope["tenantId"]
            or claim.owner_user_id != scope["ownerUserId"]
            or claim.task_id != scope.get("taskId")
            or claim.run_id != scope.get("runId")
            or execution.snapshot_id != scope["snapshotId"]
            or execution.recipe.manifest_sha256 != scope["manifestSha256"]
            or tuple(execution.recipe.argv[4:-5]) != paths
            or execution.recipe.argv[-3] != arm
        ):
            raise RpcError("NTLINT_HISTORY_SCOPE_UNAVAILABLE")
        with self._db.tx(tenant=str(scope["tenantId"])) as c:
            c.execute("SELECT set_config('statement_timeout', '2000ms', true)")
            c.execute(
                "SELECT agent.ntlint_dry_run_history_record(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    scope["tenantId"],
                    scope["ownerUserId"],
                    scope["workspaceId"],
                    scope["projectId"],
                    scope["cycleId"],
                    execution.snapshot_id,
                    scope["manifestSha256"],
                    scope["commitSha"],
                    execution.recipe_id,
                    execution_id,
                    receipt_id,
                    body_sha256,
                    arm,
                    Jsonb(list(paths)),
                    estimate.status,
                    estimate.tests,
                    estimate.files,
                    estimate.questions,
                    estimate.estimated_input_tokens,
                    estimate.displayed_usd,
                    estimate.displayed_usd_per_million,
                ),
            )


def configured_ntlint_runtime(db: Database) -> ConfiguredNtlintRuntime | None:
    if os.environ.get("AIAGENT_NTLINT_DRY_RUN_ENABLED", "0") != "1":
        return None
    if not config.development_production_allowed():
        raise config.ConfigError("ntlint dry-run is unavailable in production")

    def key(name: str) -> bytes:
        secret = config.secret(name)
        assert secret is not None
        try:
            value = bytes.fromhex(secret.reveal())
        except ValueError as exc:
            raise config.ConfigError(f"invalid {name}") from exc
        register_secret(secret.reveal())
        return value

    settings = NtlintRuntimeConfig(
        config.env("AIAGENT_NTLINT_GIT_WORKER_ENDPOINT"),
        key("AIAGENT_NTLINT_GIT_RPC_KEY"),
        key("AIAGENT_NTLINT_GIT_GRANT_KEY"),
        key("AIAGENT_NTLINT_GIT_TRANSFER_KEY"),
        config.env("AIAGENT_SANDBOX_ENDPOINT"),
        key("AIAGENT_SANDBOX_RPC_KEY"),
        key("AIAGENT_SANDBOX_SOURCE_TICKET_KEY"),
        key("AIAGENT_SANDBOX_GRANT_KEY"),
        key("AIAGENT_SANDBOX_CAPTURE_KEY"),
        Path(config.env("AIAGENT_NTLINT_CAPTURE_ROOT")),
        config.env("AIAGENT_NTLINT_TOOLCHAIN_SHA256"),
        config.env("AIAGENT_NTLINT_IMAGE_DIGEST"),
    )
    return ConfiguredNtlintRuntime(db, settings)
