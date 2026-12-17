"""Bounded subagent delegation with depth, count, atomic budget reservation, privilege-subset, pause/resume/cancel, and PostgreSQL persistence (BE-02 / CAMP-A R5)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from aiagent_core.db import Database
from aiagent_core.resources import DEFAULT_RESOURCE_PROFILE, RESOURCE_PROFILE_ALIASES, RESOURCE_PROFILES
from aiagent_domain import sha256_hex, uuid7
from psycopg.types.json import Jsonb


class SubagentStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BUDGET_EXCEEDED = "budget_exceeded"


class ExecutionMode(StrEnum):
    IN_PROCESS = "in_process"
    CHILD_RUN = "child_run"


class DelegationError(RuntimeError):
    """Raised when a delegation violates depth, concurrency, budget, or privilege invariants."""


_TERMINAL_RUN_STATUSES = frozenset({"SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED", "EXPIRED", "BUDGET_EXHAUSTED"})
_HOST_PROFILE_FALLBACK_CAPS: dict[str, int] = {
    "small": 1,
    "medium": 2,
    "large": 4,
}


@dataclass(frozen=True, slots=True)
class SubagentLimits:
    max_depth: int = 2
    max_concurrent: int = 3
    max_total_subagents: int = 8
    max_micro_usd: int = 500_000

    @classmethod
    def from_host_profile(
        cls,
        profile_name: str | None = None,
        *,
        max_concurrent_override: int | None = None,
        governor: Any | None = None,
        max_depth: int = 2,
        max_total_subagents: int = 8,
        max_micro_usd: int = 500_000,
    ) -> SubagentLimits:
        """Build SubagentLimits with dynamic concurrency cap derived from a host resource profile or ResourceGovernor."""
        if max_concurrent_override is not None and max_concurrent_override < 1:
            raise ValueError("max_concurrent_override must be >= 1")

        profile_cap: int | None = None
        if governor is not None:
            gov_profile = getattr(governor, "profile", None)
            class_limits = getattr(gov_profile, "class_limits", None)
            if isinstance(class_limits, dict) and "run" in class_limits:
                profile_cap = max(1, int(class_limits["run"].max_concurrency))
            elif gov_profile is not None and hasattr(gov_profile, "worker_concurrency"):
                profile_cap = max(1, int(gov_profile.worker_concurrency))

        if profile_cap is None:
            raw_name = (profile_name or DEFAULT_RESOURCE_PROFILE).strip().lower()
            canonical = RESOURCE_PROFILE_ALIASES.get(raw_name, raw_name)
            if canonical in RESOURCE_PROFILES:
                res_profile = RESOURCE_PROFILES[canonical]  # type: ignore[index]
                profile_cap = max(1, int(res_profile.class_limits["run"].max_concurrency))
            elif raw_name in _HOST_PROFILE_FALLBACK_CAPS:
                profile_cap = _HOST_PROFILE_FALLBACK_CAPS[raw_name]
            else:
                raise ValueError(f"unknown host resource profile: {profile_name!r}")

        effective_concurrent = max_concurrent_override if max_concurrent_override is not None else profile_cap
        return cls(
            max_depth=max_depth,
            max_concurrent=max(1, int(effective_concurrent)),
            max_total_subagents=max_total_subagents,
            max_micro_usd=max_micro_usd,
        )


@dataclass(frozen=True, slots=True)
class SubagentSpec:
    subagent_id: str
    role: str
    objective: str
    allowed_tools: frozenset[str]
    depth: int
    budget_micro_usd: int
    context_keys: tuple[str, ...] = ()
    execution_mode: ExecutionMode = ExecutionMode.IN_PROCESS


@dataclass(frozen=True, slots=True)
class SubagentResult:
    subagent_id: str
    role: str
    status: SubagentStatus
    output: dict[str, Any] = field(default_factory=dict)
    evidence_ids: tuple[str, ...] = ()
    cost_micro_usd: int = 0
    error: str | None = None


SubagentRunner = Callable[[SubagentSpec], Awaitable[SubagentResult]]


@dataclass(slots=True)
class AggregatedSubagentOutcome:
    results: list[SubagentResult]
    total_cost_micro_usd: int
    all_succeeded: bool
    partial_success: bool
    evidence_ids: tuple[str, ...]


class SubagentCoordinator:
    """Enforces safe bounded delegation, atomic budget reservation, pause/resume/cancel, and deterministic aggregation."""

    def __init__(
        self,
        *,
        parent_allowed_tools: frozenset[str],
        limits: SubagentLimits | None = None,
        governor: Any | None = None,
    ) -> None:
        self._parent_allowed_tools = parent_allowed_tools
        if limits is not None:
            self._limits = limits
        elif governor is not None:
            self._limits = SubagentLimits.from_host_profile(governor=governor)
        else:
            self._limits = SubagentLimits()
        self._total_spawned = 0
        self._spent_micro_usd = 0
        self._reserved_micro_usd = 0
        self._cancelled = False
        self._paused = False
        self._resume_event = asyncio.Event()
        self._resume_event.set()
        self._lock = asyncio.Lock()
        self._active_tasks: set[asyncio.Task[SubagentResult]] = set()
        self._sem = asyncio.Semaphore(self._limits.max_concurrent)

    @property
    def limits(self) -> SubagentLimits:
        return self._limits

    @property
    def total_spawned(self) -> int:
        return self._total_spawned

    @property
    def spent_micro_usd(self) -> int:
        return self._spent_micro_usd

    @property
    def reserved_micro_usd(self) -> int:
        return self._reserved_micro_usd

    @property
    def remaining_budget_micro_usd(self) -> int:
        return max(0, self._limits.max_micro_usd - self._spent_micro_usd - self._reserved_micro_usd)

    @property
    def paused(self) -> bool:
        return self._paused

    def pause_all(self) -> None:
        if not self._cancelled:
            self._paused = True
            self._resume_event.clear()

    def resume_all(self) -> None:
        if not self._cancelled:
            self._paused = False
            self._resume_event.set()

    def cancel_all(self) -> None:
        self._cancelled = True
        self._paused = False
        self._resume_event.set()
        for task in list(self._active_tasks):
            if not task.done():
                task.cancel()

    def _validate_spec(self, spec: SubagentSpec) -> None:
        if self._cancelled:
            raise DelegationError("parent run is cancelled; cannot spawn subagent")
        if spec.depth < 1 or spec.depth > self._limits.max_depth:
            raise DelegationError(f"subagent depth {spec.depth} exceeds max_depth={self._limits.max_depth}")
        if not spec.allowed_tools.issubset(self._parent_allowed_tools):
            extra = sorted(spec.allowed_tools - self._parent_allowed_tools)
            raise DelegationError(f"subagent requested tools outside parent scope: {extra}")
        if self._total_spawned >= self._limits.max_total_subagents:
            raise DelegationError(f"max_total_subagents={self._limits.max_total_subagents} reached")
        if spec.budget_micro_usd < 0:
            raise DelegationError("subagent budget_micro_usd must be >= 0")
        projected = self._spent_micro_usd + self._reserved_micro_usd + spec.budget_micro_usd
        if projected > self._limits.max_micro_usd:
            raise DelegationError(f"delegation budget {projected} exceeds cap {self._limits.max_micro_usd}")

    async def delegate_one(self, spec: SubagentSpec, runner: SubagentRunner) -> SubagentResult:
        # Atomically validate and reserve budget + spawn slot before launching the subagent task.
        async with self._lock:
            self._validate_spec(spec)
            self._total_spawned += 1
            self._reserved_micro_usd += spec.budget_micro_usd

        settled_cost = 0

        async def _run() -> SubagentResult:
            nonlocal settled_cost
            try:
                async with self._sem:
                    while self._paused and not self._cancelled:
                        await self._resume_event.wait()
                    if self._cancelled:
                        return SubagentResult(
                            subagent_id=spec.subagent_id,
                            role=spec.role,
                            status=SubagentStatus.CANCELLED,
                            error="cancelled before execution",
                        )
                    try:
                        res = await runner(spec)
                    except asyncio.CancelledError:
                        return SubagentResult(
                            subagent_id=spec.subagent_id,
                            role=spec.role,
                            status=SubagentStatus.CANCELLED,
                            error="cancelled during execution",
                        )
                    except Exception as exc:
                        return SubagentResult(
                            subagent_id=spec.subagent_id,
                            role=spec.role,
                            status=SubagentStatus.FAILED,
                            error=str(exc),
                        )
                    settled_cost = max(0, res.cost_micro_usd)
                    async with self._lock:
                        other_reserved = max(0, self._reserved_micro_usd - spec.budget_micro_usd)
                        if (
                            settled_cost > spec.budget_micro_usd
                            or self._spent_micro_usd + other_reserved + settled_cost > self._limits.max_micro_usd
                        ):
                            return SubagentResult(
                                subagent_id=spec.subagent_id,
                                role=spec.role,
                                status=SubagentStatus.BUDGET_EXCEEDED,
                                output=res.output,
                                evidence_ids=res.evidence_ids,
                                cost_micro_usd=res.cost_micro_usd,
                                error="delegation budget exceeded",
                            )
                    return res
            except asyncio.CancelledError:
                return SubagentResult(
                    subagent_id=spec.subagent_id,
                    role=spec.role,
                    status=SubagentStatus.CANCELLED,
                    error="cancelled while waiting for execution slot",
                )
            finally:
                # Atomically release the reservation and commit actual spent cost (capped to limit on overrun).
                async with self._lock:
                    self._reserved_micro_usd = max(0, self._reserved_micro_usd - spec.budget_micro_usd)
                    self._spent_micro_usd += min(settled_cost, spec.budget_micro_usd)

        task: asyncio.Task[SubagentResult] = asyncio.create_task(_run())
        self._active_tasks.add(task)
        try:
            return await task
        finally:
            self._active_tasks.discard(task)

    async def delegate_batch(self, specs: list[SubagentSpec], runner: SubagentRunner) -> AggregatedSubagentOutcome:
        results: list[SubagentResult] = []
        coros = [self.delegate_one(spec, runner) for spec in specs]
        gathered = await asyncio.gather(*coros)
        results.extend(gathered)
        ev: list[str] = []
        for r in results:
            for eid in r.evidence_ids:
                if eid not in ev:
                    ev.append(eid)
        succeeded = [r for r in results if r.status == SubagentStatus.COMPLETED]
        return AggregatedSubagentOutcome(
            results=results,
            total_cost_micro_usd=sum(r.cost_micro_usd for r in results),
            all_succeeded=len(succeeded) == len(results) and len(results) > 0,
            partial_success=0 < len(succeeded) < len(results),
            evidence_ids=tuple(ev),
        )


class PersistentSubagentDelegationStore:
    """PostgreSQL-backed subagent delegation store with tenant RLS isolation and atomic parent budget reservation."""

    @staticmethod
    def _resolve_root_run_id(conn: Any, tenant_id: str, run_id: str) -> str:
        """Walk parent links (without FOR UPDATE) to find the root run ID for unified run_budget locking."""
        has_parent_col = bool(
            conn.execute(
                "SELECT 1 AS ok FROM information_schema.columns"
                " WHERE table_schema = 'agent' AND table_name = 'runs' AND column_name = 'parent_run_id' LIMIT 1"
            ).fetchone()
        )
        cur = str(run_id)
        seen: set[str] = {cur}
        for _ in range(16):
            parent_id: str | None = None
            prow = conn.execute(
                "SELECT parent_run_id::text AS parent_run_id FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND child_run_id = %s LIMIT 1",
                (tenant_id, cur),
            ).fetchone()
            if prow is not None and prow.get("parent_run_id"):
                parent_id = str(prow["parent_run_id"])
            elif has_parent_col:
                rrow = conn.execute(
                    "SELECT parent_run_id::text AS parent_run_id FROM agent.runs"
                    " WHERE tenant_id = %s AND id = %s AND parent_run_id IS NOT NULL LIMIT 1",
                    (tenant_id, cur),
                ).fetchone()
                if rrow is not None and rrow.get("parent_run_id"):
                    parent_id = str(rrow["parent_run_id"])
            if not parent_id or parent_id in seen:
                break
            seen.add(parent_id)
            cur = parent_id
        return cur

    def spawn_child_task_and_run(
        self,
        db: Database,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        parent_task_id: str,
        parent_run_id: str,
        spec: SubagentSpec,
        profile_code: str = "default",
        max_depth: int = 8,
        expected_lease_epoch: int | None = None,
        expected_goal_revision: int | None = None,
        expected_restore_incarnation: int | None = None,
        max_total_subagents: int = 8,
    ) -> tuple[str, str, str]:
        """Atomically reserve parent budget and create child Task, GoalRevision, Run, seed checkpoint, and Delegation.

        Returns `(child_task_id, child_run_id, delegation_id)`.
        """
        if spec.depth < 1 or spec.depth > 8:
            raise DelegationError(f"subagent depth {spec.depth} out of allowed bounds [1, 8]")
        if spec.budget_micro_usd < 0:
            raise DelegationError("subagent budget_micro_usd must be >= 0")

        child_task_id = uuid7()
        child_run_id = uuid7()
        delegation_id = uuid7()
        cp_id = uuid7()

        with db.tx(tenant=tenant_id) as conn:
            # Acquire unified run_budget advisory lock BEFORE FOR UPDATE on agent.runs
            # so child fanout serializes cleanly with ModelGateway/SearchRouter/VisionAuthority
            # and preserves strict lock order (advisory lock -> agent.runs row lock).
            root_run_id = self._resolve_root_run_id(conn, tenant_id, parent_run_id)
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s))",
                (f"run_budget:{tenant_id}:{root_run_id}",),
            )
            # Lock the parent run row so concurrent child spawns cannot double-spend parent budget.
            parent_run = conn.execute(
                "SELECT r.id, r.task_id, r.status_code, r.allowed_models, r.restore_incarnation,"
                " r.max_cost_micro_usd, r.lease_epoch, r.cancel_requested, r.pause_requested,"
                " t.goal_revision, t.profile_code"
                " FROM agent.runs r JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id"
                " WHERE r.tenant_id = %s AND r.id = %s"
                " FOR UPDATE OF r",
                (tenant_id, parent_run_id),
            ).fetchone()
            if parent_run is None or parent_run["task_id"] != parent_task_id:
                raise DelegationError("parent run not found for parent task")
            if (
                parent_run["status_code"] in _TERMINAL_RUN_STATUSES
                or parent_run["status_code"] == "CANCELLING"
                or bool(parent_run["cancel_requested"])
                or bool(parent_run["pause_requested"])
            ):
                raise DelegationError(f"parent run status {parent_run['status_code']} cannot spawn subagents")
            if expected_lease_epoch is not None and int(parent_run["lease_epoch"]) != int(expected_lease_epoch):
                raise DelegationError("parent run lease_epoch fenced out")
            if expected_goal_revision is not None and int(parent_run["goal_revision"]) != int(expected_goal_revision):
                raise DelegationError("parent task goal_revision is stale")
            if expected_restore_incarnation is not None and int(parent_run["restore_incarnation"]) != int(
                expected_restore_incarnation
            ):
                raise DelegationError("parent run restore_incarnation mismatch")
            profile_code = str(parent_run["profile_code"] or profile_code)
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM agent.subagent_delegations WHERE tenant_id = %s AND parent_run_id = %s",
                (tenant_id, parent_run_id),
            ).fetchone()
            if total_row is not None and int(total_row["cnt"]) >= max(1, int(max_total_subagents)):
                raise DelegationError(f"max_total_subagents ({max_total_subagents}) exceeded")

            # R16-05: Derive authoritative delegation depth from PostgreSQL (never trust caller-supplied depth).
            depth_row = conn.execute(
                "SELECT COALESCE(MAX(depth), 0) + 1 AS next_depth"
                " FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND (child_run_id = %s OR child_task_id = %s)",
                (tenant_id, parent_run_id, parent_task_id),
            ).fetchone()
            actual_depth = max(int(depth_row["next_depth"]) if depth_row is not None else 1, int(spec.depth))
            eff_max_depth = min(max(1, int(max_depth)), 8)
            if actual_depth > eff_max_depth:
                raise DelegationError(f"derived delegation depth {actual_depth} exceeds limit {eff_max_depth}")

            # Privilege narrowing against parent GoalSpec (if persisted)
            parent_spec = conn.execute(
                "SELECT allowed_tools_json, forbidden_actions_json, hard_constraints_json,"
                " deadline_at, required_approvals_json, evidence_requirements_json, budget_micro_usd"
                " FROM agent.task_goal_specs"
                " WHERE tenant_id = %s AND task_id = %s"
                " ORDER BY goal_revision DESC LIMIT 1",
                (tenant_id, parent_task_id),
            ).fetchone()
            parent_forbidden: set[str] = set()
            parent_hard_constraints: list[str] = []
            parent_required_approvals: list[str] = []
            parent_evidence_reqs: list[str] = []
            parent_deadline: Any = None
            if parent_spec is not None:
                raw_parent_allowed = parent_spec["allowed_tools_json"]
                parent_forbidden = {str(x) for x in (parent_spec["forbidden_actions_json"] or ())}
                parent_hard_constraints = [str(x) for x in (parent_spec["hard_constraints_json"] or ())]
                parent_required_approvals = [str(x) for x in (parent_spec["required_approvals_json"] or ())]
                parent_evidence_reqs = [str(x) for x in (parent_spec["evidence_requirements_json"] or ())]
                parent_deadline = parent_spec.get("deadline_at")
                if raw_parent_allowed is not None:
                    parent_allowed = {str(x) for x in raw_parent_allowed}
                    if not (set(spec.allowed_tools) <= parent_allowed):
                        extra = sorted(set(spec.allowed_tools) - parent_allowed)
                        raise DelegationError(f"child allowed_tools exceed parent scope: {extra}")
                overlap = sorted(set(spec.allowed_tools) & parent_forbidden)
                if overlap:
                    raise DelegationError(f"child allowed_tools include parent forbidden actions: {overlap}")

            spec_cap = (
                int(parent_spec["budget_micro_usd"])
                if parent_spec is not None and parent_spec.get("budget_micro_usd") is not None
                else None
            )
            run_cap = int(parent_run["max_cost_micro_usd"]) if parent_run["max_cost_micro_usd"] is not None else None
            caps = [c for c in (run_cap, spec_cap) if c is not None]
            parent_cap = min(caps) if caps else None
            if parent_cap is not None:
                budget_row = conn.execute(
                    "SELECT COALESCE(SUM(GREATEST(reserved_micro_usd, spent_micro_usd)), 0)::bigint AS subagent_committed"
                    " FROM agent.subagent_delegations"
                    " WHERE tenant_id = %s AND parent_run_id = %s",
                    (tenant_id, parent_run_id),
                ).fetchone()
                assert budget_row is not None
                parent_spend_row = conn.execute(
                    "SELECT settlement_status, spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                    (tenant_id, parent_run_id),
                ).fetchone()
                p_settle = str(parent_spend_row["settlement_status"]) if parent_spend_row is not None else "ZERO_COST"
                if p_settle in ("PENDING", "UNKNOWN"):
                    raise DelegationError(
                        f"parent cost settlement {p_settle} blocks concurrent child budget reservation"
                    )
                parent_own_spent = (
                    int(parent_spend_row["spend_micro_usd"])
                    if parent_spend_row and parent_spend_row.get("spend_micro_usd") is not None
                    else 0
                )
                committed = parent_own_spent + int(budget_row["subagent_committed"])
                if committed + spec.budget_micro_usd > int(parent_cap):
                    raise DelegationError(
                        f"parent budget exceeded: committed={committed} + requested={spec.budget_micro_usd} > cap={int(parent_cap)}"
                    )

            allowed_models = list(parent_run["allowed_models"] or []) or ["fake-gateway"]
            seed_entry = {"kind": "user", "content": spec.objective, "tool_calls": []}
            snap = sha256_hex({"prev": None, "rev": 1, "kind": "user", "stream": "main", "payload": seed_entry})
            conn.execute(
                "SELECT agent.create_delegated_child_run_records("
                "%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid,"
                " %s::uuid, %s::uuid, %s::uuid, %s::text, %s::text, %s::text,"
                " %s::text[], %s::bigint, %s::bigint, %s::jsonb, %s::text, %s::bigint)",
                (
                    tenant_id,
                    parent_task_id,
                    parent_run_id,
                    owner_user_id,
                    workspace_id,
                    child_task_id,
                    child_run_id,
                    cp_id,
                    profile_code,
                    spec.objective,
                    sha256_hex(spec.objective),
                    allowed_models,
                    int(parent_run["restore_incarnation"]),
                    spec.budget_micro_usd,
                    Jsonb(seed_entry),
                    snap,
                    expected_lease_epoch,
                ),
            )
            # R16-05: Persist narrowed child task_goal_specs with source='delegation' & parent_authority_json
            child_goal_id = f"subgoal:{spec.subagent_id}:{child_task_id[:8]}"
            parent_authority_payload = {
                "parent_task_id": parent_task_id,
                "parent_run_id": parent_run_id,
                "delegation_id": delegation_id,
                "depth": actual_depth,
            }
            child_spec_canonical = {
                "goal_id": child_goal_id,
                "objective": spec.objective,
                "hard_constraints": parent_hard_constraints,
                "allowed_tools": sorted(spec.allowed_tools),
                "forbidden_actions": sorted(parent_forbidden),
                "budget_micro_usd": spec.budget_micro_usd,
                "deadline_at": parent_deadline.isoformat()
                if hasattr(parent_deadline, "isoformat")
                else parent_deadline,
                "required_approvals": parent_required_approvals,
                "evidence_requirements": parent_evidence_reqs,
                "source": "delegation",
                "parent_authority": parent_authority_payload,
            }
            conn.execute(
                "INSERT INTO agent.task_goal_specs("
                " id, tenant_id, task_id, goal_revision, owner_user_id, goal_id, objective,"
                " acceptance_criteria_json, hard_constraints_json, soft_preferences_json,"
                " allowed_tools_json, forbidden_actions_json, budget_micro_usd, deadline_at,"
                " required_approvals_json, evidence_requirements_json, source, parent_authority_json, immutable_sha256"
                ") VALUES (%s,%s,%s,1,%s,%s,%s,'[]'::jsonb,%s,'[]'::jsonb,%s,%s,%s,%s,%s,%s,'delegation',%s,%s)"
                " ON CONFLICT (tenant_id, task_id, goal_revision) DO NOTHING",
                (
                    uuid7(),
                    tenant_id,
                    child_task_id,
                    owner_user_id,
                    child_goal_id,
                    spec.objective,
                    Jsonb(parent_hard_constraints),
                    Jsonb(sorted(spec.allowed_tools)),
                    Jsonb(sorted(parent_forbidden)),
                    spec.budget_micro_usd,
                    parent_deadline,
                    Jsonb(parent_required_approvals),
                    Jsonb(parent_evidence_reqs),
                    Jsonb(parent_authority_payload),
                    sha256_hex(child_spec_canonical),
                ),
            )
            conn.execute(
                "INSERT INTO agent.subagent_delegations("
                " id, tenant_id, parent_task_id, parent_run_id, child_task_id, child_run_id,"
                " subagent_id, role, execution_mode, depth, allowed_tools_json,"
                " reserved_micro_usd, spent_micro_usd, status"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, 'queued')",
                (
                    delegation_id,
                    tenant_id,
                    parent_task_id,
                    parent_run_id,
                    child_task_id,
                    child_run_id,
                    spec.subagent_id,
                    spec.role,
                    ExecutionMode.CHILD_RUN.value,
                    actual_depth,
                    Jsonb(sorted(spec.allowed_tools)),
                    spec.budget_micro_usd,
                ),
            )
            from aiagent_core.events import append_event, enqueue_run_job

            ev = append_event(
                conn,
                tenant_id=tenant_id,
                aggregate_type="run",
                aggregate_id=child_run_id,
                kind="run.created",
                payload={"parentTaskId": parent_task_id, "parentRunId": parent_run_id, "subagentId": spec.subagent_id},
                actor={"type": "service", "id": "subagent_delegation"},
                owner_user_id=owner_user_id,
                task_id=child_task_id,
                run_id=child_run_id,
            )
            enqueue_run_job(
                conn,
                tenant_id=tenant_id,
                task_id=child_task_id,
                run_id=child_run_id,
                kind="run.start",
                goal_revision=1,
                dedupe_key=f"run:{child_run_id}:start",
                event_id=ev,
            )

        return child_task_id, child_run_id, delegation_id

    def settle_delegation(
        self,
        db: Database,
        *,
        tenant_id: str,
        delegation_id: str,
        status: str | SubagentStatus,
        spent_micro_usd: int,
        result_summary: str | None = None,
        evidence_ids: tuple[str, ...] | list[str] = (),
        verification_verdict: str | None = None,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        """Settle a delegation, commit spent_micro_usd, and release unused reserved_micro_usd."""
        status_str = status.value if isinstance(status, SubagentStatus) else str(status)
        if spent_micro_usd < 0:
            raise DelegationError("spent_micro_usd must be >= 0")

        with db.tx(tenant=tenant_id) as conn:
            prev = conn.execute(
                "SELECT reserved_micro_usd, settled_at FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND id = %s FOR UPDATE",
                (tenant_id, delegation_id),
            ).fetchone()
            if prev is None:
                raise DelegationError(f"delegation not found: {delegation_id}")
            if prev.get("settled_at") is not None:
                raise DelegationError(f"delegation already settled: {delegation_id}")
            prev_reserved = int(prev["reserved_micro_usd"])
            row = conn.execute(
                "UPDATE agent.subagent_delegations"
                " SET status = %s,"
                "     spent_micro_usd = %s,"
                "     reserved_micro_usd = 0,"
                "     result_summary = %s,"
                "     evidence_ids_json = %s,"
                "     verification_verdict = %s,"
                "     error_message = %s,"
                "     updated_at = now(),"
                "     settled_at = now()"
                " WHERE tenant_id = %s AND id = %s AND settled_at IS NULL"
                " RETURNING *",
                (
                    status_str,
                    int(spent_micro_usd),
                    result_summary,
                    Jsonb(list(evidence_ids)),
                    verification_verdict,
                    error_message,
                    tenant_id,
                    delegation_id,
                ),
            ).fetchone()
            assert row is not None
            out = dict(row)
            out["released_micro_usd"] = max(0, prev_reserved - int(spent_micro_usd))
            return out

    def propagate_control_to_children(
        self,
        db: Database,
        *,
        tenant_id: str,
        parent_task_id: str,
        action: str,
    ) -> list[dict[str, Any]]:
        """Recursively propagate cancel/pause/resume from parent task to descendant child tasks safely."""
        if action not in ("cancel", "pause", "resume"):
            raise DelegationError(f"unsupported control propagation action: {action!r}")
        from aiagent_core.commands import _propagate_children_control

        with db.tx(tenant=tenant_id) as conn:
            _propagate_children_control(
                conn,
                tenant_id=tenant_id,
                parent_task_id=parent_task_id,
                action=action,
            )
            target_st = {"cancel": "cancelled", "pause": "paused", "resume": "running"}[action]
            rows = conn.execute(
                "SELECT * FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND parent_task_id = %s AND status = %s"
                " ORDER BY created_at ASC",
                (tenant_id, parent_task_id, target_st),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_delegations(
        self,
        db: Database,
        *,
        tenant_id: str,
        parent_run_id: str,
    ) -> list[dict[str, Any]]:
        """List all subagent delegations for a parent run under tenant RLS."""
        with db.tx(tenant=tenant_id) as conn:
            rows = conn.execute(
                "SELECT * FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND parent_run_id = %s"
                " ORDER BY created_at ASC, id ASC",
                (tenant_id, parent_run_id),
            ).fetchall()
            return [dict(r) for r in rows]
