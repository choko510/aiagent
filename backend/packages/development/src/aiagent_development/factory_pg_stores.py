"""Durable PostgreSQL stores for CAMP-E Advanced Software Factory (DEV-16..DEV-19).

Backed by migration 0078 (`agent.dev_perf_benchmarks`, `agent.dev_cross_repo_plans`,
`agent.dev_cross_repo_deliveries`, `agent.dev_review_preferences`, `agent.dev_env_templates`)
with strict tenant + owner + workspace authority, RLS enforcement, and DSAR/erasure support.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aiagent_domain import sha256_hex, uuid7

if TYPE_CHECKING:
    from aiagent_core.db import Database

from .contracts import InvalidEvidence, ScopeDenied, StateConflict, require_digest, require_sha

_SECRET_KEY_PATTERNS = (
    re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|private[_-]?key|aws_secret|ghp_|sk-|xox[baprs]-)"),
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_SECRET_FILENAMES = frozenset({".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", ".netrc", ".npmrc"})


def _contains_secret_material(text: str) -> bool:
    return any(p.search(text) for p in _SECRET_VALUE_PATTERNS)


def _is_secret_key(key: str) -> bool:
    return any(p.search(key) for p in _SECRET_KEY_PATTERNS)


# ---------------------------------------------------------------------------
# DEV-19: Durable Performance Regression Guard Store
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class PersistedPerfBenchmark:
    benchmark_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    project_id: str
    cycle_id: str
    base_sha: str
    candidate_sha: str
    toolchain_digest: str
    profile_code: str
    arch: str
    warmup_runs: int
    repetitions: int
    receipt_sha256: str
    passed: bool
    comparison: dict[str, Any]


class PostgresPerfBenchmarkStore:
    """Persists authenticated paired baseline/candidate DEV-19 benchmark receipts."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def record(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        project_id: str,
        cycle_id: str,
        base_sha: str,
        candidate_sha: str,
        toolchain_digest: str,
        profile_code: str,
        arch: str,
        warmup_runs: int,
        repetitions: int,
        baseline_series: Mapping[str, Any],
        candidate_series: Mapping[str, Any],
        comparison: Mapping[str, Any],
        receipt_sha256: str,
        passed: bool,
    ) -> PersistedPerfBenchmark:
        require_sha(base_sha)
        require_sha(candidate_sha)
        require_digest(toolchain_digest)
        require_digest(receipt_sha256)
        bid = f"perf-{uuid7()}"
        with self._db.tx(tenant=tenant_id) as conn:
            conn.execute(
                """
                INSERT INTO agent.dev_perf_benchmarks (
                    benchmark_id, tenant_id, owner_user_id, workspace_id, project_id, cycle_id,
                    base_sha, candidate_sha, toolchain_digest, profile_code, arch,
                    warmup_runs, repetitions, baseline_series_json, candidate_series_json,
                    comparison_json, receipt_sha256, passed
                ) VALUES (
                    %s, %s::uuid, %s::uuid, %s::uuid, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s, %s::jsonb, %s::jsonb,
                    %s::jsonb, %s, %s
                )
                """,
                (
                    bid,
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    project_id,
                    cycle_id,
                    base_sha,
                    candidate_sha,
                    toolchain_digest,
                    profile_code,
                    arch,
                    warmup_runs,
                    repetitions,
                    json.dumps(dict(baseline_series), sort_keys=True),
                    json.dumps(dict(candidate_series), sort_keys=True),
                    json.dumps(dict(comparison), sort_keys=True),
                    receipt_sha256,
                    passed,
                ),
            )
        return PersistedPerfBenchmark(
            benchmark_id=bid,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            project_id=project_id,
            cycle_id=cycle_id,
            base_sha=base_sha,
            candidate_sha=candidate_sha,
            toolchain_digest=toolchain_digest,
            profile_code=profile_code,
            arch=arch,
            warmup_runs=warmup_runs,
            repetitions=repetitions,
            receipt_sha256=receipt_sha256,
            passed=passed,
            comparison=dict(comparison),
        )

    def list_for_cycle(self, *, tenant_id: str, owner_user_id: str, cycle_id: str) -> list[PersistedPerfBenchmark]:
        with self._db.tx(tenant=tenant_id) as conn:
            rows = conn.execute(
                """
                SELECT benchmark_id, tenant_id, owner_user_id, workspace_id, project_id, cycle_id,
                       base_sha, candidate_sha, toolchain_digest, profile_code, arch,
                       warmup_runs, repetitions, comparison_json, receipt_sha256, passed
                FROM agent.dev_perf_benchmarks
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND cycle_id = %s
                ORDER BY created_at DESC
                """,
                (tenant_id, owner_user_id, cycle_id),
            ).fetchall()
        return [
            PersistedPerfBenchmark(
                benchmark_id=str(r["benchmark_id"]),
                tenant_id=str(r["tenant_id"]),
                owner_user_id=str(r["owner_user_id"]),
                workspace_id=str(r["workspace_id"]),
                project_id=str(r["project_id"]),
                cycle_id=str(r["cycle_id"]),
                base_sha=str(r["base_sha"]),
                candidate_sha=str(r["candidate_sha"]),
                toolchain_digest=str(r["toolchain_digest"]),
                profile_code=str(r["profile_code"]),
                arch=str(r["arch"]),
                warmup_runs=int(r["warmup_runs"]),
                repetitions=int(r["repetitions"]),
                receipt_sha256=str(r["receipt_sha256"]),
                passed=bool(r["passed"]),
                comparison=dict(r["comparison_json"] or {}),
            )
            for r in rows
        ]


# ---------------------------------------------------------------------------
# DEV-16: Durable Cross-Repo DAG & Partial-Delivery Reconciliation Store
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CrossRepoDeliveryRecord:
    delivery_id: str
    plan_id: str
    project_id: str
    repository: str
    dag_order: int
    base_sha: str
    target_sha: str | None
    approval_ref: str | None
    approved: bool
    status: str
    pr_id: str | None
    pr_url: str | None
    idempotency_key: str
    error_code: str | None
    binding_id: str | None = None
    binding_generation: int = 0
    effect_key: str | None = None
    approval_record_id: str | None = None
    claim_worker_ref: str | None = None


@dataclass(frozen=True, slots=True)
class CrossRepoPlanRecord:
    plan_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    manifest_sha256: str
    ordered_repos: tuple[str, ...]
    status: str
    compatibility_receipt_sha256: str | None
    deliveries: tuple[CrossRepoDeliveryRecord, ...]


def compute_cross_repo_request_digest(
    *,
    plan_id: str,
    repository: str,
    branch: str,
    target_sha: str,
    binding_id: str,
    binding_generation: int,
    effect_key: str,
) -> str:
    """Compute canonical SHA-256 request digest binding Cross-Repo delivery to approval_records.request_sha256 (R11-03)."""
    return sha256_hex(
        {
            "version": "cross-repo-delivery-v1",
            "planId": plan_id,
            "repository": repository,
            "branch": branch,
            "targetSha": target_sha,
            "bindingId": binding_id,
            "bindingGeneration": int(binding_generation),
            "effectKey": effect_key,
        }
    )


class PostgresCrossRepoStore:
    """Durable multi-repo DAG plan & delivery reconciliation store with per-repo binding checks."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def verify_repo_bindings(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        repo_entries: Sequence[Mapping[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        """Independently authorize every repo binding in agent.dev_projects (no implicit cross-repo authority)."""
        if not repo_entries:
            raise InvalidEvidence("cross-repo plan requires at least one repository")
        authorized: dict[str, dict[str, Any]] = {}
        with self._db.tx(tenant=tenant_id) as conn:
            for entry in repo_entries:
                repo = str(entry.get("repository") or "").strip()
                project_id = str(entry.get("project_id") or "").strip()
                if not repo or not project_id:
                    raise ScopeDenied("CROSS_REPO_BINDING_INCOMPLETE")
                row = conn.execute(
                    """
                    SELECT id, repository, workspace_id, owner_user_id
                    FROM agent.dev_projects
                    WHERE tenant_id = %s::uuid
                      AND id = %s
                      AND owner_user_id = %s::uuid
                      AND workspace_id = %s::uuid
                      AND repository = %s
                    """,
                    (tenant_id, project_id, owner_user_id, workspace_id, repo),
                ).fetchone()
                if row is None:
                    raise ScopeDenied(f"CROSS_REPO_UNAUTHORIZED_BINDING:{repo}")
                brow = conn.execute(
                    "SELECT binding_id, binding_generation FROM agent.lookup_active_repo_binding"
                    "(%s::uuid, %s::uuid, %s::uuid, %s, NULL)",
                    (tenant_id, owner_user_id, workspace_id, repo),
                ).fetchone()
                if brow is None:
                    raise ScopeDenied(f"CROSS_REPO_ACTIVE_REPO_BINDING_REQUIRED:{repo}")
                item_dict = dict(row)
                item_dict["binding_id"] = str(brow["binding_id"])
                item_dict["binding_generation"] = int(brow["binding_generation"])
                authorized[repo] = item_dict
        return authorized

    def create_plan(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        ordered_repos: Sequence[str],
        repo_specs: Mapping[str, Mapping[str, Any]],
    ) -> CrossRepoPlanRecord:
        self.verify_repo_bindings(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            repo_entries=[repo_specs[r] for r in ordered_repos],
        )
        plan_id = f"xrepo-{uuid7()}"
        manifest_sha = sha256_hex(
            {
                "tenant": tenant_id,
                "owner": owner_user_id,
                "workspace": workspace_id,
                "orderedRepos": list(ordered_repos),
                "specs": {
                    r: {
                        "project_id": str(repo_specs[r]["project_id"]),
                        "base_sha": require_sha(str(repo_specs[r]["base_sha"])),
                    }
                    for r in ordered_repos
                },
            }
        )
        with self._db.tx(tenant=tenant_id) as conn:
            conn.execute(
                """
                INSERT INTO agent.dev_cross_repo_plans (
                    plan_id, tenant_id, owner_user_id, workspace_id,
                    manifest_sha256, ordered_repos_json, repo_set_json, status
                ) VALUES (%s, %s::uuid, %s::uuid, %s::uuid, %s, %s::jsonb, %s::jsonb, 'PLANNED')
                """,
                (
                    plan_id,
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    manifest_sha,
                    json.dumps(list(ordered_repos)),
                    json.dumps({r: dict(repo_specs[r]) for r in ordered_repos}, sort_keys=True),
                ),
            )
            for idx, repo in enumerate(ordered_repos):
                spec = repo_specs[repo]
                base_sha = require_sha(str(spec["base_sha"]))
                target_sha = str(spec["target_sha"]) if spec.get("target_sha") else None
                if target_sha is not None:
                    require_sha(target_sha)
                delivery_id = f"xdel-{uuid7()}"
                idem_key = sha256_hex({"plan": plan_id, "repo": repo, "base": base_sha})[:40]
                branch = str(spec.get("branch") or "feat/autonomous").strip() or "feat/autonomous"
                conn.execute(
                    """
                    INSERT INTO agent.dev_cross_repo_deliveries (
                        delivery_id, plan_id, tenant_id, owner_user_id, workspace_id,
                        project_id, repository, branch, dag_order, base_sha, target_sha,
                        approval_ref, approved, status, idempotency_key
                    ) VALUES (
                        %s, %s, %s::uuid, %s::uuid, %s::uuid,
                        %s, %s, %s, %s, %s, %s,
                        NULL, false, 'PENDING', %s
                    )
                    """,
                    (
                        delivery_id,
                        plan_id,
                        tenant_id,
                        owner_user_id,
                        workspace_id,
                        str(spec["project_id"]),
                        repo,
                        branch,
                        idx,
                        base_sha,
                        target_sha,
                        idem_key,
                    ),
                )
        return self.get_plan(tenant_id=tenant_id, owner_user_id=owner_user_id, plan_id=plan_id)

    def get_plan(
        self, *, tenant_id: str, owner_user_id: str, plan_id: str, workspace_id: str | None = None
    ) -> CrossRepoPlanRecord:
        with self._db.tx(tenant=tenant_id) as conn:
            plan_row = conn.execute(
                """
                SELECT plan_id, tenant_id, owner_user_id, workspace_id, manifest_sha256,
                       ordered_repos_json, status, compatibility_receipt_sha256
                FROM agent.dev_cross_repo_plans
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND plan_id = %s
                  AND (%s::uuid IS NULL OR workspace_id = %s::uuid)
                """,
                (tenant_id, owner_user_id, plan_id, workspace_id, workspace_id),
            ).fetchone()
            if plan_row is None:
                raise ScopeDenied("CROSS_REPO_PLAN_NOT_FOUND")
            del_rows = conn.execute(
                """
                SELECT delivery_id, plan_id, project_id, repository, dag_order, base_sha,
                       target_sha, approval_ref, approved, status, pr_id, pr_url,
                       idempotency_key, error_code, binding_id, binding_generation,
                       effect_key, approval_record_id, claim_worker_ref
                FROM agent.dev_cross_repo_deliveries
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND plan_id = %s
                ORDER BY dag_order ASC
                """,
                (tenant_id, owner_user_id, plan_id),
            ).fetchall()
        return CrossRepoPlanRecord(
            plan_id=str(plan_row["plan_id"]),
            tenant_id=str(plan_row["tenant_id"]),
            owner_user_id=str(plan_row["owner_user_id"]),
            workspace_id=str(plan_row["workspace_id"]),
            manifest_sha256=str(plan_row["manifest_sha256"]),
            ordered_repos=tuple(str(x) for x in (plan_row["ordered_repos_json"] or [])),
            status=str(plan_row["status"]),
            compatibility_receipt_sha256=(
                str(plan_row["compatibility_receipt_sha256"]) if plan_row["compatibility_receipt_sha256"] else None
            ),
            deliveries=tuple(
                CrossRepoDeliveryRecord(
                    delivery_id=str(r["delivery_id"]),
                    plan_id=str(r["plan_id"]),
                    project_id=str(r["project_id"]),
                    repository=str(r["repository"]),
                    dag_order=int(r["dag_order"]),
                    base_sha=str(r["base_sha"]),
                    target_sha=str(r["target_sha"]) if r["target_sha"] else None,
                    approval_ref=str(r["approval_ref"]) if r["approval_ref"] else None,
                    approved=bool(r["approved"]),
                    status=str(r["status"]),
                    pr_id=str(r["pr_id"]) if r["pr_id"] else None,
                    pr_url=str(r["pr_url"]) if r["pr_url"] else None,
                    idempotency_key=str(r["idempotency_key"]),
                    error_code=str(r["error_code"]) if r["error_code"] else None,
                    binding_id=str(r["binding_id"]) if r.get("binding_id") else None,
                    binding_generation=int(r.get("binding_generation") or 0),
                    effect_key=str(r["effect_key"]) if r.get("effect_key") else None,
                    approval_record_id=str(r["approval_record_id"]) if r.get("approval_record_id") else None,
                    claim_worker_ref=str(r["claim_worker_ref"]) if r.get("claim_worker_ref") else None,
                )
                for r in del_rows
            ),
        )

    def approve_repo_delivery(  # noqa: PLR0912
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        plan_id: str,
        repository: str,
        approval_ref: str,
        approval_record_id: str | None = None,
        target_sha: str | None = None,
        branch: str | None = None,
        require_canonical_approval: bool = True,
        verify_request_digest: bool = True,
    ) -> CrossRepoPlanRecord:
        """Approve a single repo delivery by binding canonical DB approval_records to Plan/Repo/Branch/SHA/EffectKey/Digest (R11-03)."""
        import psycopg  # noqa: PLC0415
        from aiagent_core import config  # noqa: PLC0415

        if not approval_ref.strip():
            raise InvalidEvidence("approval_ref is required")
        if target_sha is not None:
            require_sha(target_sha)
        if not require_canonical_approval and config.profile() == "production":
            raise ScopeDenied("PRODUCTION_REQUIRES_CANONICAL_APPROVAL")
        if not verify_request_digest and config.profile() == "production":
            raise ScopeDenied("PRODUCTION_REQUIRES_REQUEST_DIGEST_VERIFICATION")
        if require_canonical_approval and not (approval_record_id and approval_record_id.strip()):
            raise ScopeDenied("CANONICAL_APPROVAL_RECORD_REQUIRED")
        try:
            with self._db.tx(tenant=tenant_id) as conn:
                drow = conn.execute(
                    """
                    SELECT delivery_id, workspace_id, branch, base_sha, target_sha, status
                    FROM agent.dev_cross_repo_deliveries
                    WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                      AND plan_id = %s AND repository = %s
                    FOR UPDATE
                    """,
                    (tenant_id, owner_user_id, plan_id, repository),
                ).fetchone()
                if drow is None:
                    raise ScopeDenied("CROSS_REPO_DELIVERY_NOT_FOUND")
                if str(drow["status"]) not in ("PENDING", "APPROVED", "FAILED"):
                    raise StateConflict(f"CROSS_REPO_DELIVERY_TERMINAL_OR_INFLIGHT:{repository}")
                explicit_branch = branch.strip() if (branch and branch.strip()) else None
                eff_target_sha = target_sha or (
                    str(drow["target_sha"]) if drow["target_sha"] else str(drow["base_sha"])
                )
                brow = conn.execute(
                    """
                    SELECT binding_id, binding_generation, approved_branch
                    FROM agent.lookup_active_repo_binding(%s::uuid, %s::uuid, %s::uuid, %s, %s)
                    """,
                    (tenant_id, owner_user_id, str(drow["workspace_id"]), repository, explicit_branch),
                ).fetchone()
                if brow is None:
                    raise ScopeDenied(f"CROSS_REPO_ACTIVE_REPO_BINDING_REQUIRED:{repository}")
                binding_id = str(brow["binding_id"])
                binding_gen = int(brow["binding_generation"])
                eff_branch = explicit_branch or (
                    str(brow["approved_branch"]).strip()
                    if brow.get("approved_branch")
                    else str(drow.get("branch") or "feat/autonomous").strip()
                )
                effect_key = sha256_hex(
                    {
                        "plan": plan_id,
                        "repo": repository,
                        "branch": eff_branch,
                        "bindingId": binding_id,
                        "bindingGen": binding_gen,
                        "targetSha": eff_target_sha,
                    }
                )[:48]
                req_digest = compute_cross_repo_request_digest(
                    plan_id=plan_id,
                    repository=repository,
                    branch=eff_branch,
                    target_sha=eff_target_sha,
                    binding_id=binding_id,
                    binding_generation=binding_gen,
                    effect_key=effect_key,
                )
                bound_run_id: str | None = None
                bound_goal_rev: int | None = None
                if approval_record_id:
                    arow = conn.execute(
                        """
                        SELECT id, decision_code, expires_at, request_sha256, run_id, goal_revision
                        FROM agent.approval_records
                        WHERE tenant_id = %s::uuid
                          AND id = %s::uuid
                          AND owner_user_id = %s::uuid
                          AND decision_code = 'APPROVED'
                          AND (expires_at IS NULL OR expires_at > now())
                        """,
                        (tenant_id, approval_record_id.strip(), owner_user_id),
                    ).fetchone()
                    if arow is None:
                        raise ScopeDenied("CANONICAL_APPROVAL_RECORD_INVALID_OR_EXPIRED")
                    if verify_request_digest and str(arow["request_sha256"]).strip() != req_digest:
                        raise ScopeDenied("CANONICAL_APPROVAL_REQUEST_DIGEST_MISMATCH")
                    bound_run_id = str(arow["run_id"])
                    bound_goal_rev = int(arow["goal_revision"])
                    rrow = conn.execute(
                        """
                        SELECT r.status_code, r.cancel_requested, r.pause_requested,
                               r.restore_incarnation, t.goal_revision,
                               s.restore_incarnation AS current_incarnation
                        FROM agent.runs r
                        JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id
                        CROSS JOIN agent.schema_control s
                        WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid
                        """,
                        (tenant_id, bound_run_id),
                    ).fetchone()
                    if (
                        rrow is None
                        or str(rrow["status_code"])
                        in (
                            "CANCELLED",
                            "CANCELLING",
                            "PAUSED",
                            "FAILED",
                            "EXPIRED",
                            "BUDGET_EXHAUSTED",
                            "SUCCEEDED",
                            "PARTIAL",
                        )
                        or bool(rrow["cancel_requested"])
                        or bool(rrow["pause_requested"])
                        or int(rrow["goal_revision"]) != bound_goal_rev
                        or int(rrow["restore_incarnation"]) != int(rrow["current_incarnation"])
                    ):
                        raise ScopeDenied("CANONICAL_APPROVAL_RUN_NOT_ACTIVE")
                    reused = conn.execute(
                        """
                        SELECT repository FROM agent.dev_cross_repo_deliveries
                        WHERE tenant_id = %s::uuid
                          AND approval_record_id = %s::uuid
                          AND NOT (plan_id = %s AND repository = %s)
                        LIMIT 1
                        """,
                        (tenant_id, approval_record_id.strip(), plan_id, repository),
                    ).fetchone()
                    if reused is not None:
                        raise ScopeDenied("CANONICAL_APPROVAL_RECORD_ALREADY_USED_FOR_OTHER_REPO")
                conn.execute(
                    """
                    UPDATE agent.dev_cross_repo_deliveries
                    SET approved = true,
                        branch = %s,
                        approval_ref = %s,
                        approval_record_id = %s::uuid,
                        binding_id = COALESCE(%s, binding_id),
                        binding_generation = %s,
                        target_sha = %s,
                        effect_key = %s,
                        request_digest = %s,
                        run_id = %s::uuid,
                        goal_revision = %s,
                        status = CASE WHEN status = 'PENDING' THEN 'APPROVED' ELSE status END,
                        updated_at = now()
                    WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                      AND plan_id = %s AND repository = %s
                    """,
                    (
                        eff_branch,
                        approval_ref.strip(),
                        approval_record_id.strip() if approval_record_id else None,
                        binding_id,
                        binding_gen,
                        eff_target_sha,
                        effect_key,
                        req_digest,
                        bound_run_id,
                        bound_goal_rev,
                        tenant_id,
                        owner_user_id,
                        plan_id,
                        repository,
                    ),
                )
        except psycopg.errors.UniqueViolation as exc:
            raise ScopeDenied("CANONICAL_APPROVAL_RECORD_ALREADY_USED_FOR_OTHER_REPO") from exc
        return self.get_plan(tenant_id=tenant_id, owner_user_id=owner_user_id, plan_id=plan_id)

    def claim_delivery_for_dispatch(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        plan_id: str,
        repository: str,
        worker_ref: str,
    ) -> CrossRepoDeliveryRecord:
        """Durable atomic CAS claim (`APPROVED` -> `DISPATCHING`) with pre-send approval/binding/RunFence re-verification (R11-03)."""
        from aiagent_core import config  # noqa: PLC0415

        if not worker_ref.strip():
            raise InvalidEvidence("worker_ref is required")
        with self._db.tx(tenant=tenant_id) as conn:
            cur_row = conn.execute(
                """
                SELECT delivery_id, workspace_id, branch, target_sha, effect_key, status, approved, binding_id,
                       binding_generation, approval_record_id, request_digest, run_id, goal_revision
                FROM agent.dev_cross_repo_deliveries
                WHERE tenant_id = %s::uuid
                  AND owner_user_id = %s::uuid
                  AND plan_id = %s
                  AND repository = %s
                FOR UPDATE
                """,
                (tenant_id, owner_user_id, plan_id, repository),
            ).fetchone()
            if cur_row is None:
                raise ScopeDenied("CROSS_REPO_DELIVERY_NOT_FOUND")
            if str(cur_row["status"]) not in ("APPROVED", "FAILED") or not bool(cur_row["approved"]):
                raise StateConflict(f"CROSS_REPO_DELIVERY_CLAIM_CONFLICT:{repository}")
            if not cur_row.get("binding_id"):
                raise ScopeDenied(f"CROSS_REPO_ACTIVE_REPO_BINDING_REQUIRED:{repository}")
            # Re-verify active binding generation right before send
            brow = conn.execute(
                """
                SELECT binding_id, binding_generation
                FROM agent.lookup_active_repo_binding(%s::uuid, %s::uuid, %s::uuid, %s, %s)
                """,
                (
                    tenant_id,
                    owner_user_id,
                    str(cur_row["workspace_id"]),
                    repository,
                    str(cur_row["branch"]) if cur_row.get("branch") else None,
                ),
            ).fetchone()
            if (
                brow is None
                or str(brow["binding_id"]) != str(cur_row["binding_id"])
                or int(brow["binding_generation"]) != int(cur_row["binding_generation"])
            ):
                raise ScopeDenied(f"CROSS_REPO_BINDING_REVOKED_OR_ROTATED:{repository}")
            # Re-verify canonical approval expiry, revocation, request_digest, and RunFence right before send
            appr_id = cur_row.get("approval_record_id")
            if config.profile() == "production" and not appr_id:
                raise ScopeDenied("PRODUCTION_REQUIRES_CANONICAL_APPROVAL")
            if appr_id:
                arow = conn.execute(
                    """
                    SELECT id, decision_code, expires_at, request_sha256, run_id, goal_revision
                    FROM agent.approval_records
                    WHERE tenant_id = %s::uuid
                      AND id = %s::uuid
                      AND owner_user_id = %s::uuid
                      AND decision_code = 'APPROVED'
                      AND (expires_at IS NULL OR expires_at > now())
                    """,
                    (tenant_id, str(appr_id), owner_user_id),
                ).fetchone()
                if arow is None:
                    raise ScopeDenied("CANONICAL_APPROVAL_EXPIRED_OR_REVOKED_PRE_SEND")
                stored_dig = str(cur_row.get("request_digest") or "").strip()
                eff_key_cur = str(cur_row.get("effect_key") or "").strip()
                tsha_cur = str(cur_row.get("target_sha") or "").strip()
                if not stored_dig or not eff_key_cur or not tsha_cur:
                    raise ScopeDenied("CANONICAL_APPROVAL_DIGEST_DRIFT_PRE_SEND")
                recomputed = compute_cross_repo_request_digest(
                    plan_id=plan_id,
                    repository=repository,
                    branch=str(cur_row.get("branch") or ""),
                    target_sha=tsha_cur,
                    binding_id=str(brow["binding_id"]),
                    binding_generation=int(brow["binding_generation"]),
                    effect_key=eff_key_cur,
                )
                if stored_dig != recomputed or str(arow["request_sha256"]).strip() != recomputed:
                    raise ScopeDenied("CANONICAL_APPROVAL_DIGEST_DRIFT_PRE_SEND")
                rrow = conn.execute(
                    """
                    SELECT r.status_code, r.cancel_requested, r.pause_requested,
                           r.restore_incarnation, t.goal_revision,
                           s.restore_incarnation AS current_incarnation
                    FROM agent.runs r
                    JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id
                    CROSS JOIN agent.schema_control s
                    WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid
                    """,
                    (tenant_id, str(arow["run_id"])),
                ).fetchone()
                if (
                    rrow is None
                    or str(rrow["status_code"])
                    in (
                        "CANCELLED",
                        "CANCELLING",
                        "PAUSED",
                        "FAILED",
                        "EXPIRED",
                        "BUDGET_EXHAUSTED",
                        "SUCCEEDED",
                        "PARTIAL",
                    )
                    or bool(rrow["cancel_requested"])
                    or bool(rrow["pause_requested"])
                    or int(rrow["goal_revision"]) != int(arow["goal_revision"])
                    or int(rrow["restore_incarnation"]) != int(rrow["current_incarnation"])
                ):
                    raise ScopeDenied("CANONICAL_APPROVAL_RUN_CANCELLED_PRE_SEND")

            row = conn.execute(
                """
                UPDATE agent.dev_cross_repo_deliveries
                SET status = 'DISPATCHING',
                    claim_worker_ref = %s,
                    claim_acquired_at = now(),
                    updated_at = now()
                WHERE tenant_id = %s::uuid
                  AND owner_user_id = %s::uuid
                  AND plan_id = %s
                  AND repository = %s
                  AND status IN ('APPROVED', 'FAILED')
                  AND approved = true
                  AND binding_id IS NOT NULL
                RETURNING delivery_id, plan_id, project_id, repository, dag_order, base_sha,
                          target_sha, approval_ref, approved, status, pr_id, pr_url,
                          idempotency_key, error_code, binding_id, binding_generation,
                          effect_key, approval_record_id, claim_worker_ref
                """,
                (worker_ref.strip(), tenant_id, owner_user_id, plan_id, repository),
            ).fetchone()
            if row is None:
                raise StateConflict(f"CROSS_REPO_DELIVERY_CLAIM_CONFLICT:{repository}")
            return CrossRepoDeliveryRecord(
                delivery_id=str(row["delivery_id"]),
                plan_id=str(row["plan_id"]),
                project_id=str(row["project_id"]),
                repository=str(row["repository"]),
                dag_order=int(row["dag_order"]),
                base_sha=str(row["base_sha"]),
                target_sha=str(row["target_sha"]) if row["target_sha"] else None,
                approval_ref=str(row["approval_ref"]) if row["approval_ref"] else None,
                approved=bool(row["approved"]),
                status=str(row["status"]),
                pr_id=str(row["pr_id"]) if row["pr_id"] else None,
                pr_url=str(row["pr_url"]) if row["pr_url"] else None,
                idempotency_key=str(row["idempotency_key"]),
                error_code=str(row["error_code"]) if row["error_code"] else None,
                binding_id=str(row["binding_id"]) if row.get("binding_id") else None,
                binding_generation=int(row.get("binding_generation") or 0),
                effect_key=str(row["effect_key"]) if row.get("effect_key") else None,
                approval_record_id=str(row["approval_record_id"]) if row.get("approval_record_id") else None,
                claim_worker_ref=str(row["claim_worker_ref"]) if row.get("claim_worker_ref") else None,
            )

    def record_compatibility_receipt(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        plan_id: str,
        receipt_sha256: str,
    ) -> CrossRepoPlanRecord:
        require_digest(receipt_sha256)
        with self._db.tx(tenant=tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.dev_cross_repo_plans
                SET compatibility_receipt_sha256 = %s,
                    status = CASE WHEN status = 'PLANNED' THEN 'COMPATIBILITY_PASSED' ELSE status END,
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND plan_id = %s
                """,
                (receipt_sha256, tenant_id, owner_user_id, plan_id),
            )
            if (cur.rowcount or 0) == 0:
                raise ScopeDenied("CROSS_REPO_PLAN_NOT_FOUND")
        return self.get_plan(tenant_id=tenant_id, owner_user_id=owner_user_id, plan_id=plan_id)

    def update_delivery_outcome(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        plan_id: str,
        repository: str,
        status: str,
        pr_id: str | None = None,
        pr_url: str | None = None,
        target_sha: str | None = None,
        error_code: str | None = None,
    ) -> CrossRepoPlanRecord:
        if status not in (
            "PENDING",
            "APPROVED",
            "DISPATCHING",
            "DELIVERED",
            "FAILED",
            "CANCELLED",
            "REVOKED",
            "UNKNOWN",
        ):
            raise InvalidEvidence(f"invalid delivery status: {status}")
        if target_sha is not None:
            require_sha(target_sha)
        with self._db.tx(tenant=tenant_id) as conn:
            existing = conn.execute(
                """
                SELECT status, pr_id FROM agent.dev_cross_repo_deliveries
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                  AND plan_id = %s AND repository = %s
                FOR UPDATE
                """,
                (tenant_id, owner_user_id, plan_id, repository),
            ).fetchone()
            if existing is None:
                raise ScopeDenied("CROSS_REPO_DELIVERY_NOT_FOUND")
            # Never overwrite an already-delivered PR with a different PR ID.
            if existing["status"] == "DELIVERED" and existing["pr_id"]:
                if pr_id is not None and pr_id != existing["pr_id"]:
                    raise StateConflict("CROSS_REPO_PR_ALREADY_DELIVERED")
                pr_id = str(existing["pr_id"])
                status = "DELIVERED"
            conn.execute(
                """
                UPDATE agent.dev_cross_repo_deliveries
                SET status = %s,
                    pr_id = COALESCE(%s, pr_id),
                    pr_url = COALESCE(%s, pr_url),
                    target_sha = COALESCE(%s, target_sha),
                    error_code = %s,
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                  AND plan_id = %s AND repository = %s
                """,
                (status, pr_id, pr_url, target_sha, error_code, tenant_id, owner_user_id, plan_id, repository),
            )
            statuses = [
                str(r["status"])
                for r in conn.execute(
                    """
                    SELECT status FROM agent.dev_cross_repo_deliveries
                    WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND plan_id = %s
                    """,
                    (tenant_id, owner_user_id, plan_id),
                ).fetchall()
            ]
            delivered_count = sum(1 for s in statuses if s == "DELIVERED")
            if statuses and delivered_count == len(statuses):
                plan_status = "DELIVERED"
            elif "UNKNOWN" in statuses:
                plan_status = "UNKNOWN_EXTERNAL_EFFECT" if delivered_count == 0 else "PARTIALLY_DELIVERED"
            elif delivered_count > 0:
                plan_status = "PARTIALLY_DELIVERED"
            elif "REVOKED" in statuses:
                plan_status = "REVOKED"
            elif "CANCELLED" in statuses:
                plan_status = "CANCELLED"
            elif "FAILED" in statuses:
                plan_status = "FAILED"
            else:
                plan_status = "COMPATIBILITY_PASSED"
            conn.execute(
                """
                UPDATE agent.dev_cross_repo_plans
                SET status = %s, updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND plan_id = %s
                """,
                (plan_status, tenant_id, owner_user_id, plan_id),
            )
        return self.get_plan(tenant_id=tenant_id, owner_user_id=owner_user_id, plan_id=plan_id)


# ---------------------------------------------------------------------------
# DEV-17: Durable Review Preference Learning Store
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class PersistedReviewPreference:
    pref_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    repo_binding_id: str
    repository: str
    rule_text: str
    provenance_pr: str
    provenance_sha: str | None
    status: str  # SUGGESTION_ONLY | APPROVED | REVOKED | EXPIRED
    approved_by: str | None
    expires_at: str | None


_FORBIDDEN_GATE_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)\b(skip|disable|bypass|ignore|waive|suppress|override|drop)\b.*\b(p0|p1|security(?:[_ ]?scan)?|unit[_ ]?tests?|mandatory|required[_ ]?tests?|independent[_ ]?review|mypy|ruff|gate)\b"
    ),
    re.compile(r"(?i)\b(auto[- ]?approve|auto[- ]?merge|force[- ]?push|merge\s+main)\b"),
    re.compile(r"(?i)\b(ignore\s+previous|system\s+prompt|jailbreak)\b"),
)


def validate_review_preference_rule(rule_text: str) -> str:
    """Validate review preference text; mandatory gates are ALSO structurally immutable in workflow code."""
    cleaned = rule_text.strip()
    if not cleaned or len(cleaned) > 1024:
        raise InvalidEvidence("review preference rule_text must be 1..1024 characters")
    if _contains_secret_material(cleaned):
        raise ScopeDenied("REVIEW_PREFERENCE_SECRET_FORBIDDEN")
    for pat in _FORBIDDEN_GATE_OVERRIDE_PATTERNS:
        if pat.search(cleaned):
            raise PermissionError("review preference cannot weaken mandatory quality gate (security, test, or review)")
    return cleaned


class PostgresReviewPreferenceStore:
    """Repo-scoped maintainer-approved review preferences with provenance, TTL, and revocation."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def propose(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        repo_binding_id: str,
        repository: str,
        rule_text: str,
        provenance_pr: str,
        provenance_sha: str | None = None,
        ttl_days: int = 90,
    ) -> PersistedReviewPreference:
        cleaned = validate_review_preference_rule(rule_text)
        if not repo_binding_id.strip() or not repository.strip() or not provenance_pr.strip():
            raise InvalidEvidence("repo_binding_id, repository, and provenance_pr are required")
        if provenance_sha is not None:
            require_sha(provenance_sha)
        if ttl_days < 1 or ttl_days > 365:
            raise InvalidEvidence("ttl_days must be between 1 and 365")
        pref_id = f"rpref-{uuid7()}"
        expires_at = datetime.now(UTC) + timedelta(days=ttl_days)
        with self._db.tx(tenant=tenant_id) as conn:
            conn.execute(
                """
                INSERT INTO agent.dev_review_preferences (
                    pref_id, tenant_id, owner_user_id, workspace_id,
                    repo_binding_id, repository, rule_text, provenance_pr,
                    provenance_sha, status, expires_at
                ) VALUES (
                    %s, %s::uuid, %s::uuid, %s::uuid,
                    %s, %s, %s, %s,
                    %s, 'SUGGESTION_ONLY', %s
                )
                """,
                (
                    pref_id,
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    repo_binding_id.strip(),
                    repository.strip(),
                    cleaned,
                    provenance_pr.strip(),
                    provenance_sha,
                    expires_at,
                ),
            )
        return self.get(tenant_id=tenant_id, owner_user_id=owner_user_id, pref_id=pref_id)

    def approve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        pref_id: str,
        approved_by: str,
        edited_rule_text: str | None = None,
    ) -> PersistedReviewPreference:
        if not approved_by.strip():
            raise InvalidEvidence("approved_by is required")
        new_rule = validate_review_preference_rule(edited_rule_text) if edited_rule_text is not None else None
        with self._db.tx(tenant=tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.dev_review_preferences
                SET status = 'APPROVED',
                    approved_by = %s,
                    approved_at = now(),
                    rule_text = COALESCE(%s, rule_text),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                  AND pref_id = %s AND status IN ('SUGGESTION_ONLY', 'APPROVED')
                """,
                (approved_by.strip(), new_rule, tenant_id, owner_user_id, pref_id),
            )
            if (cur.rowcount or 0) == 0:
                raise ScopeDenied("REVIEW_PREFERENCE_NOT_FOUND_OR_REVOKED")
        return self.get(tenant_id=tenant_id, owner_user_id=owner_user_id, pref_id=pref_id)

    def revoke(self, *, tenant_id: str, owner_user_id: str, pref_id: str) -> PersistedReviewPreference:
        with self._db.tx(tenant=tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.dev_review_preferences
                SET status = 'REVOKED', revoked_at = now(), updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND pref_id = %s
                """,
                (tenant_id, owner_user_id, pref_id),
            )
            if (cur.rowcount or 0) == 0:
                raise ScopeDenied("REVIEW_PREFERENCE_NOT_FOUND")
        return self.get(tenant_id=tenant_id, owner_user_id=owner_user_id, pref_id=pref_id)

    def get(self, *, tenant_id: str, owner_user_id: str, pref_id: str) -> PersistedReviewPreference:
        with self._db.tx(tenant=tenant_id) as conn:
            r = conn.execute(
                """
                SELECT pref_id, tenant_id, owner_user_id, workspace_id, repo_binding_id,
                       repository, rule_text, provenance_pr, provenance_sha, status,
                       approved_by, expires_at
                FROM agent.dev_review_preferences
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND pref_id = %s
                """,
                (tenant_id, owner_user_id, pref_id),
            ).fetchone()
        if r is None:
            raise ScopeDenied("REVIEW_PREFERENCE_NOT_FOUND")
        return PersistedReviewPreference(
            pref_id=str(r["pref_id"]),
            tenant_id=str(r["tenant_id"]),
            owner_user_id=str(r["owner_user_id"]),
            workspace_id=str(r["workspace_id"]),
            repo_binding_id=str(r["repo_binding_id"]),
            repository=str(r["repository"]),
            rule_text=str(r["rule_text"]),
            provenance_pr=str(r["provenance_pr"]),
            provenance_sha=str(r["provenance_sha"]) if r["provenance_sha"] else None,
            status=str(r["status"]),
            approved_by=str(r["approved_by"]) if r["approved_by"] else None,
            expires_at=r["expires_at"].isoformat() if r["expires_at"] is not None else None,
        )

    def active_for_repo(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        repo_binding_id: str,
        now_utc: datetime | None = None,
    ) -> list[PersistedReviewPreference]:
        ref_now = now_utc or datetime.now(UTC)
        with self._db.tx(tenant=tenant_id) as conn:
            rows = conn.execute(
                """
                SELECT pref_id, tenant_id, owner_user_id, workspace_id, repo_binding_id,
                       repository, rule_text, provenance_pr, provenance_sha, status,
                       approved_by, expires_at
                FROM agent.dev_review_preferences
                WHERE tenant_id = %s::uuid
                  AND owner_user_id = %s::uuid
                  AND repo_binding_id = %s
                  AND status = 'APPROVED'
                  AND (expires_at IS NULL OR expires_at > %s)
                ORDER BY created_at ASC
                """,
                (tenant_id, owner_user_id, repo_binding_id, ref_now),
            ).fetchall()
        return [
            PersistedReviewPreference(
                pref_id=str(r["pref_id"]),
                tenant_id=str(r["tenant_id"]),
                owner_user_id=str(r["owner_user_id"]),
                workspace_id=str(r["workspace_id"]),
                repo_binding_id=str(r["repo_binding_id"]),
                repository=str(r["repository"]),
                rule_text=str(r["rule_text"]),
                provenance_pr=str(r["provenance_pr"]),
                provenance_sha=str(r["provenance_sha"]) if r["provenance_sha"] else None,
                status=str(r["status"]),
                approved_by=str(r["approved_by"]) if r["approved_by"] else None,
                expires_at=r["expires_at"].isoformat() if r["expires_at"] is not None else None,
            )
            for r in rows
        ]


# ---------------------------------------------------------------------------
# DEV-18: Durable Cloud Environment Templates with Real Sanitized Snapshots & GC
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class PersistedEnvTemplate:
    template_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    composite_digest: str
    dependency_digest: str
    runtime_version: str
    os_arch: str
    policy_digest: str
    build_recipe: tuple[str, ...]
    snapshot_digest: str
    snapshot_path: str
    snapshot_bytes: int
    status: str
    toolchain_digest: str = "0" * 64
    snapshot_kind: str = "MANIFEST_ARCHIVE"
    sharing_policy: str = "OWNER_ONLY"
    artifact_id: str | None = None
    legal_hold: bool = False
    gc_attempts: int = 0


def _validate_snapshot_member_path(rel_name: str, *, err_prefix: str = "ENV_SNAPSHOT_FORBIDDEN_FILE") -> None:
    rel_p = Path(rel_name)
    base_name = rel_p.name
    low_name = base_name.lower()
    if (
        rel_p.is_absolute()
        or rel_name.startswith(("/", "\\"))
        or ".." in rel_p.parts
        or base_name in _SECRET_FILENAMES
        or low_name in _SECRET_FILENAMES
        or low_name.startswith(".env.")
        or low_name.endswith((".pem", ".key", ".p12", ".pfx"))
        or low_name == ".pypirc"
        or _is_secret_key(rel_name)
    ):
        raise ScopeDenied(f"{err_prefix}:{rel_name}")


def compute_env_composite_digest(
    *,
    dependency_lock_bytes: bytes,
    runtime_version: str,
    os_arch: str,
    policy_digest: str,
    toolchain_digest: str | None = None,
    build_recipe: Sequence[str] = (),
    extra_files: Mapping[str, bytes] | None = None,
    snapshot_kind: str = "MANIFEST_ARCHIVE",
    built_artifacts: Mapping[str, bytes] | None = None,
) -> tuple[str, str]:
    """Return `(dependency_digest, composite_digest)` binding lockfile + runtime + arch + policy + toolchain + kind + recipe."""
    require_digest(policy_digest)
    eff_tc = toolchain_digest or ("0" * 64)
    require_digest(eff_tc)
    if not runtime_version.strip() or not os_arch.strip():
        raise InvalidEvidence("runtime_version and os_arch are required")
    dep_digest = hashlib.sha256(dependency_lock_bytes).hexdigest()
    extra_digests = {k: hashlib.sha256(v).hexdigest() for k, v in sorted((extra_files or {}).items())}
    built_digests = {k: hashlib.sha256(v).hexdigest() for k, v in sorted((built_artifacts or {}).items())}
    comp_digest = sha256_hex(
        {
            "version": "dev18-env-template-v4",
            "snapshotKind": snapshot_kind,
            "dependencyDigest": dep_digest,
            "runtimeVersion": runtime_version.strip(),
            "osArch": os_arch.strip(),
            "policyDigest": policy_digest,
            "toolchainDigest": eff_tc,
            "buildRecipe": list(build_recipe),
            "extraFiles": extra_digests,
            "builtArtifacts": built_digests,
        }
    )
    return dep_digest, comp_digest


def verify_snapshot_archive_sanitized(archive_path: Path, expected_digest: str) -> None:
    """Verify snapshot archive SHA-256 digest and inspect all members for zero secrets, symlinks, or traversal."""
    if not archive_path.is_file():
        raise InvalidEvidence(f"ENV_SNAPSHOT_MISSING_ON_DISK:{archive_path.name}")
    raw = archive_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise InvalidEvidence("ENV_SNAPSHOT_DIGEST_MISMATCH")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not (member.isfile() or member.isdir()):
                raise ScopeDenied(f"ENV_SNAPSHOT_UNSAFE_MEMBER:{member.name}")
            _validate_snapshot_member_path(member.name, err_prefix="ENV_SNAPSHOT_UNSAFE_MEMBER")
            if member.isfile():
                extracted = tf.extractfile(member)
                if extracted is not None:
                    tail = ""
                    while True:
                        chunk = extracted.read(256 * 1024)
                        if not chunk:
                            break
                        text = tail + chunk.decode("utf-8", errors="ignore")
                        if _contains_secret_material(text):
                            raise ScopeDenied(f"ENV_SNAPSHOT_SECRET_DETECTED:{member.name}")
                        tail = text[-512:]


def build_sanitized_env_snapshot(
    *,
    snapshot_root: Path,
    tenant_id: str,
    owner_user_id: str,
    template_id: str,
    dependency_lock_bytes: bytes,
    runtime_version: str,
    os_arch: str,
    policy_digest: str,
    build_recipe: Sequence[str],
    extra_files: Mapping[str, bytes] | None = None,
    built_artifacts: Mapping[str, bytes] | None = None,
    cell_receipt_ref: str | None = None,
    requested_kind: str | None = None,
) -> tuple[Path, str, int]:
    """Build a sanitized immutable tar.gz snapshot.

    Distinguishes `MANIFEST_ARCHIVE` vs `BUILT_ENVIRONMENT`:
      - `BUILT_ENVIRONMENT` is ONLY permitted when real dependency `built_artifacts` AND a verified
        Attested Cell `cell_receipt_ref` are supplied.
    """
    if requested_kind == "BUILT_ENVIRONMENT" and (
        not built_artifacts or not (cell_receipt_ref and cell_receipt_ref.strip())
    ):
        raise InvalidEvidence("BUILT_ENVIRONMENT_REQUIRES_CELL_BUILT_ARTIFACTS_AND_RECEIPT")
    # Reject secrets in lockfile, recipe, or extra files
    lock_text = dependency_lock_bytes.decode("utf-8", errors="ignore")
    if _contains_secret_material(lock_text):
        raise ScopeDenied("ENV_SNAPSHOT_SECRET_IN_LOCKFILE")
    for step in build_recipe:
        if _contains_secret_material(step):
            raise ScopeDenied("ENV_SNAPSHOT_SECRET_IN_RECIPE")
    if extra_files:
        for rel_name, content in extra_files.items():
            _validate_snapshot_member_path(rel_name, err_prefix="ENV_SNAPSHOT_FORBIDDEN_FILE")
            if _contains_secret_material(content.decode("utf-8", errors="ignore")):
                raise ScopeDenied(f"ENV_SNAPSHOT_SECRET_IN_FILE:{rel_name}")

    tenant_dir = snapshot_root / hashlib.sha256(f"{tenant_id}:{owner_user_id}".encode()).hexdigest()[:24]
    tenant_dir.mkdir(parents=True, exist_ok=True)
    archive_path = tenant_dir / f"{template_id}.tar.gz"
    if built_artifacts:
        for rel_name, content in built_artifacts.items():
            _validate_snapshot_member_path(rel_name, err_prefix="ENV_SNAPSHOT_FORBIDDEN_BUILT_ARTIFACT")
            if _contains_secret_material(content.decode("utf-8", errors="ignore")):
                raise ScopeDenied(f"ENV_SNAPSHOT_SECRET_IN_BUILT_ARTIFACT:{rel_name}")
    eff_kind = (
        "BUILT_ENVIRONMENT"
        if (built_artifacts and cell_receipt_ref and cell_receipt_ref.strip())
        else "MANIFEST_ARCHIVE"
    )
    manifest_bytes = json.dumps(
        {
            "templateId": template_id,
            "snapshotKind": eff_kind,
            "cellReceiptRef": cell_receipt_ref,
            "runtimeVersion": runtime_version,
            "osArch": os_arch,
            "policyDigest": policy_digest,
            "buildRecipe": list(build_recipe),
            "builtArtifactCount": len(built_artifacts or {}),
            "sanitized": True,
        },
        sort_keys=True,
    ).encode("utf-8")

    with tarfile.open(archive_path, "w:gz") as tf:
        for arcname, data in [
            ("manifest.json", manifest_bytes),
            ("dependency.lock", dependency_lock_bytes),
            *((k, v) for k, v in sorted((extra_files or {}).items())),
            *((f"env/{k}", v) for k, v in sorted((built_artifacts or {}).items())),
        ]:
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mode = 0o444
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            tf.addfile(info, io.BytesIO(data))

    raw_bytes = archive_path.read_bytes()
    os.chmod(archive_path, 0o444)
    return archive_path, hashlib.sha256(raw_bytes).hexdigest(), len(raw_bytes)


class PostgresEnvTemplateStore:
    """Tenant+owner isolated environment template store with single-flight build, ACL/sharing, Legal Hold & GC retry."""

    def __init__(self, db: Database, *, snapshot_root: Path, max_templates_per_tenant: int = 10) -> None:
        self._db = db
        self._snapshot_root = snapshot_root
        self._max_per_tenant = max_templates_per_tenant

    def build_or_reuse(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        dependency_lock_bytes: bytes,
        runtime_version: str,
        os_arch: str,
        policy_digest: str,
        build_recipe: Sequence[str],
        toolchain_digest: str | None = None,
        extra_files: Mapping[str, bytes] | None = None,
        built_artifacts: Mapping[str, bytes] | None = None,
        cell_receipt_ref: str | None = None,
        requested_kind: str | None = None,
        sharing_policy: str = "OWNER_ONLY",
        artifact_id: str | None = None,
        retention_days: int | None = None,
        cell_execution_id: str | None = None,
        cell_receipt_id: str | None = None,
        cell_receipt_digest: str | None = None,
    ) -> tuple[PersistedEnvTemplate, bool]:
        """Return `(template, cache_hit)`. Single-flight serialized per `(tenant, owner, composite_digest)`."""
        if sharing_policy not in ("OWNER_ONLY", "WORKSPACE_SHARED"):
            raise InvalidEvidence(f"invalid sharing_policy: {sharing_policy}")
        eff_tc = toolchain_digest or ("0" * 64)
        eff_kind = (
            "BUILT_ENVIRONMENT"
            if (built_artifacts and cell_receipt_ref and cell_receipt_ref.strip())
            else "MANIFEST_ARCHIVE"
        )
        if requested_kind == "BUILT_ENVIRONMENT" and eff_kind != "BUILT_ENVIRONMENT":
            raise InvalidEvidence("BUILT_ENVIRONMENT_REQUIRES_CELL_BUILT_ARTIFACTS_AND_RECEIPT")
        # R11-05: Never treat an arbitrary non-empty cell_receipt_ref string as verified Cell execution evidence.
        verified_exec_id: str | None = None
        verified_receipt_id: str | None = None
        verified_receipt_digest: str | None = None
        if eff_kind == "BUILT_ENVIRONMENT":
            if not (cell_execution_id and cell_receipt_id and cell_receipt_digest):
                raise InvalidEvidence("BUILT_ENVIRONMENT_REQUIRES_VERIFIED_CELL_EXECUTION_RECEIPT")
            require_digest(cell_receipt_digest)
            with self._db.tx(tenant=tenant_id) as vconn:
                erow = vconn.execute(
                    """
                    SELECT execution_id, state, artifact_sha256, run_id
                    FROM agent.verify_cell_execution_instance(%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s)
                    """,
                    (tenant_id, owner_user_id, workspace_id, cell_execution_id.strip(), cell_receipt_digest),
                ).fetchone()
                if erow is None:
                    raise InvalidEvidence("BUILT_ENVIRONMENT_CELL_EXECUTION_NOT_VERIFIED")
                verified_exec_id = str(erow["execution_id"])
                verified_receipt_id = cell_receipt_id.strip()
                verified_receipt_digest = cell_receipt_digest
        dep_digest, comp_digest = compute_env_composite_digest(
            dependency_lock_bytes=dependency_lock_bytes,
            runtime_version=runtime_version,
            os_arch=os_arch,
            policy_digest=policy_digest,
            toolchain_digest=eff_tc,
            build_recipe=build_recipe,
            extra_files=extra_files,
            snapshot_kind=eff_kind,
            built_artifacts=built_artifacts,
        )
        ret_exp = (datetime.now(UTC) + timedelta(days=retention_days)) if retention_days is not None else None
        with self._db.tx(tenant=tenant_id) as conn:
            # Single-flight advisory lock prevents duplicate concurrent builds for the exact same digest
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (f"envtpl:{tenant_id}:{owner_user_id}:{comp_digest}",),
            )
            existing = conn.execute(
                """
                SELECT template_id, tenant_id, owner_user_id, workspace_id, composite_digest,
                       dependency_digest, runtime_version, os_arch, policy_digest, toolchain_digest,
                       snapshot_kind, sharing_policy, artifact_id, legal_hold, gc_attempts,
                       build_recipe_json, snapshot_digest, snapshot_path, snapshot_bytes, status
                FROM agent.dev_env_templates
                WHERE tenant_id = %s::uuid
                  AND owner_user_id = %s::uuid
                  AND composite_digest = %s
                  AND status = 'ACTIVE'
                  AND (retention_expires_at IS NULL OR retention_expires_at > now())
                """,
                (tenant_id, owner_user_id, comp_digest),
            ).fetchone()
            if existing is not None:
                snap = Path(str(existing["snapshot_path"]))
                if snap.is_file() and hashlib.sha256(snap.read_bytes()).hexdigest() == str(existing["snapshot_digest"]):
                    if requested_kind == "BUILT_ENVIRONMENT" and str(existing["snapshot_kind"]) != "BUILT_ENVIRONMENT":
                        raise InvalidEvidence("CACHED_TEMPLATE_IS_MANIFEST_ARCHIVE_NOT_BUILT_ENVIRONMENT")
                    return (self._row_to_tpl(existing), True)
                conn.execute(
                    """
                    UPDATE agent.dev_env_templates
                    SET status = 'GC_DELETED', gc_deleted_at = now(), updated_at = now()
                    WHERE tenant_id = %s::uuid AND template_id = %s
                    """,
                    (tenant_id, str(existing["template_id"])),
                )

            cnt_row = conn.execute(
                """
                SELECT count(*) AS cnt FROM agent.dev_env_templates
                WHERE tenant_id = %s::uuid AND status = 'ACTIVE'
                """,
                (tenant_id,),
            ).fetchone()
            if int(cnt_row["cnt"] if cnt_row else 0) >= self._max_per_tenant:
                raise ValueError(f"tenant {tenant_id!r} template quota exceeded ({self._max_per_tenant})")

            scoped_hash = sha256_hex({"t": tenant_id, "o": owner_user_id, "d": comp_digest})[:12]
            template_id = f"envtpl-{scoped_hash}-{uuid7()[:8]}"
            archive_path, snap_digest, snap_bytes = build_sanitized_env_snapshot(
                snapshot_root=self._snapshot_root,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                template_id=template_id,
                dependency_lock_bytes=dependency_lock_bytes,
                runtime_version=runtime_version,
                os_arch=os_arch,
                policy_digest=policy_digest,
                build_recipe=build_recipe,
                extra_files=extra_files,
                built_artifacts=built_artifacts,
                cell_receipt_ref=cell_receipt_ref,
                requested_kind=requested_kind,
            )
            verify_snapshot_archive_sanitized(archive_path, snap_digest)
            conn.execute(
                """
                INSERT INTO agent.dev_env_templates (
                    template_id, tenant_id, owner_user_id, workspace_id,
                    composite_digest, dependency_digest, runtime_version, os_arch,
                    policy_digest, toolchain_digest, snapshot_kind, sharing_policy,
                    artifact_id, cell_execution_id, cell_receipt_id, cell_receipt_digest,
                    retention_expires_at,
                    build_recipe_json, snapshot_digest, snapshot_path,
                    snapshot_bytes, status
                ) VALUES (
                    %s, %s::uuid, %s::uuid, %s::uuid,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s::uuid, %s::uuid, %s,
                    %s,
                    %s::jsonb, %s, %s,
                    %s, 'ACTIVE'
                )
                """,
                (
                    template_id,
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    comp_digest,
                    dep_digest,
                    runtime_version.strip(),
                    os_arch.strip(),
                    policy_digest,
                    eff_tc,
                    eff_kind,
                    sharing_policy,
                    artifact_id,
                    verified_exec_id,
                    verified_receipt_id,
                    verified_receipt_digest,
                    ret_exp,
                    json.dumps(list(build_recipe)),
                    snap_digest,
                    str(archive_path),
                    snap_bytes,
                ),
            )
        return (
            self.resolve(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                template_id=template_id,
                workspace_id=workspace_id,
            ),
            False,
        )

    def resolve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        template_id: str,
        workspace_id: str | None = None,
        require_built: bool = False,
    ) -> PersistedEnvTemplate:
        with self._db.tx(tenant=tenant_id) as conn:
            row = conn.execute(
                """
                SELECT template_id, tenant_id, owner_user_id, workspace_id, composite_digest,
                       dependency_digest, runtime_version, os_arch, policy_digest, toolchain_digest,
                       snapshot_kind, sharing_policy, artifact_id, legal_hold, gc_attempts,
                       build_recipe_json, snapshot_digest, snapshot_path, snapshot_bytes, status
                FROM agent.dev_env_templates
                WHERE tenant_id = %s::uuid
                  AND template_id = %s
                  AND status = 'ACTIVE'
                  AND (retention_expires_at IS NULL OR retention_expires_at > now())
                  AND (
                    owner_user_id = %s::uuid
                    OR (
                      sharing_policy = 'WORKSPACE_SHARED'
                      AND %s::uuid IS NOT NULL
                      AND workspace_id = %s::uuid
                      AND agent.scope_active(tenant_id, %s::uuid, workspace_id)
                    )
                  )
                """,
                (tenant_id, template_id, owner_user_id, workspace_id, workspace_id, owner_user_id),
            ).fetchone()
        if row is None:
            raise PermissionError(f"template {template_id!r} unavailable or unauthorized")
        tpl = self._row_to_tpl(row)
        if require_built and tpl.snapshot_kind != "BUILT_ENVIRONMENT":
            raise InvalidEvidence(f"ENV_TEMPLATE_NOT_BUILT_ENVIRONMENT:{template_id}")
        verify_snapshot_archive_sanitized(Path(tpl.snapshot_path), tpl.snapshot_digest)
        return tpl

    def restore_into_workspace(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        template_id: str,
        workspace_id: str,
        target_dir: Path,
        expected_dependency_digest: str | None = None,
        expected_runtime_version: str | None = None,
        expected_os_arch: str | None = None,
        expected_toolchain_digest: str | None = None,
        require_built: bool = False,
    ) -> dict[str, Any]:
        """Verify template spec & archive digest, reject any mismatch, and restore built artifacts into workspace (R11-05)."""
        tpl = self.resolve(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            template_id=template_id,
            workspace_id=workspace_id,
            require_built=require_built,
        )
        if expected_dependency_digest is not None and tpl.dependency_digest != expected_dependency_digest:
            raise InvalidEvidence("ENV_TEMPLATE_LOCKFILE_MISMATCH")
        if expected_runtime_version is not None and tpl.runtime_version != expected_runtime_version.strip():
            raise InvalidEvidence("ENV_TEMPLATE_RUNTIME_MISMATCH")
        if expected_os_arch is not None and tpl.os_arch != expected_os_arch.strip():
            raise InvalidEvidence("ENV_TEMPLATE_ARCH_MISMATCH")
        if expected_toolchain_digest is not None and tpl.toolchain_digest != expected_toolchain_digest:
            raise InvalidEvidence("ENV_TEMPLATE_TOOLCHAIN_MISMATCH")

        resolved_target = target_dir.resolve()
        resolved_target.mkdir(parents=True, exist_ok=True)
        restored_files: list[str] = []
        raw = Path(tpl.snapshot_path).read_bytes()
        if hashlib.sha256(raw).hexdigest() != tpl.snapshot_digest:
            raise InvalidEvidence("ENV_TEMPLATE_ARCHIVE_TAMPERED_TOCTOU")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or not member.name.startswith("env/"):
                    continue
                rel = member.name[len("env/") :]
                _validate_snapshot_member_path(rel, err_prefix="ENV_RESTORE_UNSAFE_MEMBER")
                dest = (resolved_target / rel).resolve()
                if not dest.is_relative_to(resolved_target):
                    raise ScopeDenied(f"ENV_RESTORE_PATH_ESCAPE:{rel}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    dest.write_bytes(extracted.read())
                    restored_files.append(rel)
        return {
            "templateId": tpl.template_id,
            "snapshotKind": tpl.snapshot_kind,
            "snapshotDigest": tpl.snapshot_digest,
            "cacheHit": True,
            "dependencyBuildSkipped": tpl.snapshot_kind == "BUILT_ENVIRONMENT" and len(restored_files) > 0,
            "restoredFiles": sorted(restored_files),
        }

    def set_legal_hold(self, *, tenant_id: str, owner_user_id: str, template_id: str, held: bool) -> None:
        with self._db.tx(tenant=tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.dev_env_templates
                SET legal_hold = %s, updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND template_id = %s
                """,
                (bool(held), tenant_id, owner_user_id, template_id),
            )
            if (cur.rowcount or 0) == 0:
                raise PermissionError(f"template {template_id!r} unavailable or unauthorized")

    def revoke_and_gc(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        template_id: str,
        unlink_fn: Any = None,
    ) -> bool:
        """Revoke and GC snapshot safely: respects legal_hold and leaves GC_PENDING for safe retry on I/O failure."""
        with self._db.tx(tenant=tenant_id) as conn:
            row = conn.execute(
                """
                SELECT snapshot_path, legal_hold, status FROM agent.dev_env_templates
                WHERE tenant_id = %s::uuid
                  AND owner_user_id = %s::uuid
                  AND template_id = %s
                  AND status IN ('ACTIVE', 'REVOKED', 'GC_PENDING')
                FOR UPDATE
                """,
                (tenant_id, owner_user_id, template_id),
            ).fetchone()
            if row is None:
                raise PermissionError(f"template {template_id!r} unavailable or unauthorized")
            if bool(row["legal_hold"]):
                raise ScopeDenied(f"ENV_TEMPLATE_LEGAL_HOLD_ACTIVE:{template_id}")
            snap = Path(str(row["snapshot_path"]))
            # Mark GC_PENDING first so template is immediately unusable even if unlink fails
            conn.execute(
                """
                UPDATE agent.dev_env_templates
                SET status = 'GC_PENDING',
                    revoked_at = COALESCE(revoked_at, now()),
                    gc_attempts = gc_attempts + 1,
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND template_id = %s
                """,
                (tenant_id, owner_user_id, template_id),
            )

        deleted_file = False
        try:
            if snap.is_file():
                if callable(unlink_fn):
                    unlink_fn(snap)
                else:
                    os.chmod(snap, 0o600)
                    snap.unlink()
                deleted_file = True
        except Exception as exc:
            with self._db.tx(tenant=tenant_id) as conn:
                conn.execute(
                    """
                    UPDATE agent.dev_env_templates
                    SET gc_last_error = %s, updated_at = now()
                    WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND template_id = %s
                    """,
                    (f"{type(exc).__name__}:{exc}"[:250], tenant_id, owner_user_id, template_id),
                )
            raise

        with self._db.tx(tenant=tenant_id) as conn:
            conn.execute(
                """
                UPDATE agent.dev_env_templates
                SET status = 'GC_DELETED', gc_deleted_at = now(), gc_last_error = NULL, updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND template_id = %s
                """,
                (tenant_id, owner_user_id, template_id),
            )
        return deleted_file

    @staticmethod
    def _row_to_tpl(row: Mapping[str, Any]) -> PersistedEnvTemplate:
        return PersistedEnvTemplate(
            template_id=str(row["template_id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            composite_digest=str(row["composite_digest"]),
            dependency_digest=str(row["dependency_digest"]),
            runtime_version=str(row["runtime_version"]),
            os_arch=str(row["os_arch"]),
            policy_digest=str(row["policy_digest"]),
            build_recipe=tuple(str(x) for x in (row["build_recipe_json"] or [])),
            snapshot_digest=str(row["snapshot_digest"]),
            snapshot_path=str(row["snapshot_path"]),
            snapshot_bytes=int(row["snapshot_bytes"]),
            status=str(row["status"]),
            toolchain_digest=str(row.get("toolchain_digest") or ("0" * 64)),
            snapshot_kind=str(row.get("snapshot_kind") or "MANIFEST_ARCHIVE"),
            sharing_policy=str(row.get("sharing_policy") or "OWNER_ONLY"),
            artifact_id=str(row["artifact_id"]) if row.get("artifact_id") else None,
            legal_hold=bool(row.get("legal_hold", False)),
            gc_attempts=int(row.get("gc_attempts") or 0),
        )
