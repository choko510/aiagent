"""CAMP-A R13 Product-Path Acceptance Suite (Live PostgreSQL 15/16, zero __new__ bypasses).

Covers all 15 R13 acceptance scenarios across real PostgreSQL tables, RLS policies,
API control endpoints, RuntimeWorker lifecycle, ResultVerifier, MiddlewareChain,
SubagentCoordinator, SandboxToolPipeline, Structured Compaction, and Privacy DSAR.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import admin, commands, control
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_core.resources import ResourceGovernor
from aiagent_domain import uuid7
from aiagent_domain.tool_registry import ToolContractVersion, ToolManifest, ToolProviderIdentity
from aiagent_domain.tools import get_tool_registry
from aiagent_gateways.providers import Capability
from aiagent_gateways.router import Route, is_capability_verified, route_rejection_reason
from aiagent_runtime.adapter import SegmentOutcome
from aiagent_runtime.agent import RunCtx, _format_immutable_runtime_state
from aiagent_runtime.middleware import (
    BudgetGuardMiddleware,
    MiddlewareChain,
    MiddlewareContext,
    MiddlewarePhase,
    PolicyGuardMiddleware,
    ResourceGovernorMiddleware,
    RunFenceMiddleware,
)
from aiagent_runtime.pipelines import (
    DurablePipelineStore,
    PipelineStep,
    SandboxToolPipeline,
)
from aiagent_runtime.planner import (
    ExecutionPlan,
    ExplorationLoopGuard,
    GoalSpec,
    LoopGuardAction,
    PlanStep,
    StepStatus,
    should_use_planner,
)
from aiagent_runtime.planner_store import (
    load_goal_spec,
    load_latest_execution_plan,
    save_execution_plan,
)
from aiagent_runtime.subagent import (
    DelegationError,
    ExecutionMode,
    PersistentSubagentDelegationStore,
    SubagentCoordinator,
    SubagentLimits,
    SubagentResult,
    SubagentSpec,
    SubagentStatus,
)
from aiagent_runtime.worker import RuntimeWorker
from conftest import PgEnv
from fastapi.testclient import TestClient
from helpers import auth


class _DeterministicSegmentRuntime:
    """Minimal real AgentRuntimePort collaborator (no __new__ bypass) for worker lifecycle tests."""

    def __init__(self, outcome: SegmentOutcome) -> None:
        self.outcome = outcome
        self.calls: list[dict[str, Any]] = []

    async def run_segment(
        self,
        claim: control.Claim,
        profile: str,
        *,
        on_delta: Any = None,
        goal_spec: Any = None,
        execution_plan: Any = None,
        middleware_chain: Any = None,
        loop_guard: Any = None,
        subagent_coordinator: Any = None,
        budget_micro_usd: int | None = None,
        spent_micro_usd: int = 0,
    ) -> SegmentOutcome:
        self.calls.append(
            {
                "run_id": claim.run_id,
                "profile": profile,
                "goal_spec": goal_spec,
                "execution_plan": execution_plan,
                "has_middleware": middleware_chain is not None,
                "has_loop_guard": loop_guard is not None,
                "has_subagent_coord": subagent_coordinator is not None,
                "budget_micro_usd": budget_micro_usd,
                "spent_micro_usd": spent_micro_usd,
            }
        )
        return self.outcome


def _create_task_and_claim(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    goal: str,
    *,
    goal_spec: dict[str, Any] | None = None,
) -> tuple[str, str, control.Claim]:
    scope = commands.Scope(tenant["tenantId"], tenant["userId"], tenant["workspaceId"])
    out = commands.submit_task(dbs["api"], scope, goal, goal_spec=goal_spec)
    task_id = str(out["taskId"])
    run_id = str(out["runId"])
    claim = control.claim_run(dbs["runtime"], tenant["tenantId"], run_id, "camp-a-r13-worker")
    return task_id, run_id, claim


def test_r13_01_and_02_goal_plan_persistence_and_hard_constraint_authority(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """R13-01 & R13-02: Structured GoalSpec & ExecutionPlan persist in PG; trivial chat skips planner;
    hard constraints are append-only in PG and cannot be weakened on replan."""
    t = admin.provision_tenant(pg.owner)
    trivial = GoalSpec(goal_id="g-trivial", objective="Hello there")
    assert should_use_planner(trivial) is False

    task_id, run_id, claim = _create_task_and_claim(
        dbs,
        t,
        "Audit billing export and summarize anomalies",
        goal_spec={
            "objective": "Audit billing export and summarize anomalies",
            "hard_constraints": ["never expose customer PII", "stay under 50000 micro-USD"],
            "acceptance_criteria": ["summary includes anomaly count"],
            "forbidden_actions": ["send_message"],
            "budget_micro_usd": 50000,
        },
    )
    loaded = load_goal_spec(dbs["runtime"], t["tenantId"], task_id, 1)
    assert loaded is not None
    assert loaded.hard_constraints == ("never expose customer PII", "stay under 50000 micro-USD")
    assert "send_message" in loaded.forbidden_actions
    assert should_use_planner(loaded) is True

    # Append-only DB trigger forbids mutating or deleting task_goal_specs
    with dbs["owner"].conn() as c, pytest.raises(Exception):
        c.execute(
            "UPDATE agent.task_goal_specs SET hard_constraints_json = '[]'::jsonb WHERE task_id=%s",
            (task_id,),
        )

    plan = ExecutionPlan(
        goal=loaded,
        steps={
            "s1": PlanStep(step_id="s1", description="Read billing export", tool_name="search"),
            "s2": PlanStep(step_id="s2", description="Compute anomaly count", depends_on=("s1",)),
        },
    )
    save_execution_plan(dbs["runtime"], t["tenantId"], task_id, run_id, 1, plan, replan_reason="initial")
    reloaded_plan = load_latest_execution_plan(dbs["runtime"], t["tenantId"], run_id)
    assert reloaded_plan is not None
    assert set(reloaded_plan.steps.keys()) == {"s1", "s2"}

    # LLM attempt to weaken hard constraints during replan is rejected
    weakened_goal = GoalSpec(goal_id=loaded.goal_id, objective=loaded.objective, hard_constraints=())
    with pytest.raises(ValueError):
        loaded.assert_constraints_preserved(weakened_goal)


def test_r13_03_04_05_subagent_parallel_child_run_atomic_budget_and_privilege_narrowing(
    pg: PgEnv, dbs: dict[str, Database]
) -> None:
    """R13-03/04/05: Parallel child runs persist in PG, atomic budget prevents double-spend,
    and privilege escalation outside parent allowlist is rejected."""
    t = admin.provision_tenant(pg.owner)
    parent_task_id, parent_run_id, _claim = _create_task_and_claim(dbs, t, "Parent research task")

    coord = SubagentCoordinator(
        parent_allowed_tools=frozenset({"search", "http_fetch"}),
        limits=SubagentLimits(max_depth=2, max_concurrent=2, max_total_subagents=4, max_micro_usd=1000),
    )

    # R13-05: Privilege escalation rejected
    escalated = SubagentSpec(
        subagent_id="sub-escalate",
        role="mailer",
        objective="Send unauthorized email",
        allowed_tools=frozenset({"send_message"}),
        depth=1,
        budget_micro_usd=200,
    )
    with pytest.raises(DelegationError, match="outside parent scope"):
        asyncio.run(coord.delegate_one(escalated, lambda s: _async_ok(s, 100)))

    # R13-03 & R13-04: Parallel execution + atomic budget reservation (total cap 1000: 600 + 600 cannot both reserve!)
    specs = [
        SubagentSpec(
            subagent_id="sub-a",
            role="researcher",
            objective="Check source A",
            allowed_tools=frozenset({"search"}),
            depth=1,
            budget_micro_usd=600,
            execution_mode=ExecutionMode.CHILD_RUN,
        ),
        SubagentSpec(
            subagent_id="sub-b",
            role="researcher",
            objective="Check source B",
            allowed_tools=frozenset({"http_fetch"}),
            depth=1,
            budget_micro_usd=600,
            execution_mode=ExecutionMode.CHILD_RUN,
        ),
    ]
    # Concurrent 600 + 600 against cap 1000 is atomically rejected before double-spend
    with pytest.raises(DelegationError, match="exceeds cap"):
        asyncio.run(coord.delegate_batch(specs, lambda s: _async_ok(s, 500)))

    # Parallel batch within cap (400 + 400 <= 1000) succeeds concurrently
    coord_ok = SubagentCoordinator(
        parent_allowed_tools=frozenset({"search", "http_fetch"}),
        limits=SubagentLimits(max_depth=2, max_concurrent=2, max_total_subagents=4, max_micro_usd=1000),
    )
    ok_specs = [
        SubagentSpec(
            subagent_id="sub-p1",
            role="researcher",
            objective="Check source A",
            allowed_tools=frozenset({"search"}),
            depth=1,
            budget_micro_usd=400,
            execution_mode=ExecutionMode.CHILD_RUN,
        ),
        SubagentSpec(
            subagent_id="sub-p2",
            role="researcher",
            objective="Check source B",
            allowed_tools=frozenset({"http_fetch"}),
            depth=1,
            budget_micro_usd=400,
            execution_mode=ExecutionMode.CHILD_RUN,
        ),
    ]
    agg = asyncio.run(coord_ok.delegate_batch(ok_specs, lambda s: _async_ok(s, 300)))
    assert all(r.status == SubagentStatus.COMPLETED for r in agg.results)
    assert agg.total_cost_micro_usd == 600

    # Persist real Child Task + Run in PostgreSQL (via aiagent_api least-privilege task writer)
    store = PersistentSubagentDelegationStore()
    child_task_id, child_run_id, deleg_id = store.spawn_child_task_and_run(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        workspace_id=t["workspaceId"],
        parent_task_id=parent_task_id,
        parent_run_id=parent_run_id,
        spec=specs[0],
    )
    assert deleg_id and child_task_id and child_run_id
    listed_pre = store.list_delegations(dbs["runtime"], tenant_id=t["tenantId"], parent_run_id=parent_run_id)
    assert len(listed_pre) == 1
    assert listed_pre[0]["id"] == deleg_id
    assert listed_pre[0]["child_task_id"] == child_task_id
    assert listed_pre[0]["child_run_id"] == child_run_id
    listed = store.list_delegations(dbs["runtime"], tenant_id=t["tenantId"], parent_run_id=parent_run_id)
    assert len(listed) == 1 and listed[0]["subagent_id"] == "sub-a"


async def _async_ok(spec: SubagentSpec, cost: int) -> SubagentResult:
    await asyncio.sleep(0.01)
    return SubagentResult(
        subagent_id=spec.subagent_id,
        role=spec.role,
        status=SubagentStatus.COMPLETED,
        output=f"done:{spec.subagent_id}",
        cost_micro_usd=cost,
        evidence_ids=[f"ev:{spec.subagent_id}"],
    )


def test_r13_06_and_13_sandbox_pipeline_mid_failure_resume_no_duplicate_side_effects(
    pg: PgEnv, dbs: dict[str, Database]
) -> None:
    """R13-06 & R13-13: SandboxToolPipeline persists checkpoints in PG; resume skips completed steps
    and never duplicates external side effects."""
    t = admin.provision_tenant(pg.owner)
    task_id, run_id, _claim = _create_task_and_claim(dbs, t, "Pipeline resume test")

    executions: list[str] = []
    fail_once = {"step2": True}

    async def _exec(step: PipelineStep, _prior: dict[str, dict[str, Any]], idem_key: str) -> dict[str, Any]:
        executions.append(step.step_id)
        if step.step_id == "step2" and fail_once["step2"]:
            fail_once["step2"] = False
            raise RuntimeError("transient sandbox error")
        return {"ok": True, "step": step.step_id, "receipt_id": f"rcpt-{idem_key}"}

    steps = [
        PipelineStep(step_id="step1", tool_name="sandbox_exec", args={"cmd": "build"}, max_retries=0),
        PipelineStep(
            step_id="step2", tool_name="sandbox_exec", args={"cmd": "test"}, depends_on=("step1",), max_retries=0
        ),
    ]
    store = DurablePipelineStore()

    async def _auth_ok(_sid: str, _tool: str, _args: dict[str, Any]) -> bool:
        return True

    async def _save_cp(cp: Any) -> None:
        store.save_checkpoint(dbs["runtime"], t["tenantId"], task_id, run_id, "pipe-r13", steps, cp)

    pipeline1 = SandboxToolPipeline(
        pipeline_id="pipe-r13",
        steps=steps,
        authorize=_auth_ok,
        execute=_exec,
        on_step_checkpoint=_save_cp,
    )
    res1 = asyncio.run(pipeline1.run())
    assert res1.succeeded is False
    assert executions == ["step1", "step2"]

    # Reload checkpoint from PG (simulating restart) and resume
    saved_cp = store.load_checkpoint(dbs["runtime"], t["tenantId"], run_id, "pipe-r13")
    assert saved_cp is not None
    assert "step1" in saved_cp.completed_outputs

    pipeline2 = SandboxToolPipeline(
        pipeline_id="pipe-r13",
        steps=steps,
        authorize=_auth_ok,
        execute=_exec,
        on_step_checkpoint=_save_cp,
    )
    res2 = asyncio.run(pipeline2.run(checkpoint=saved_cp))
    assert res2.succeeded is True
    # step1 was NOT re-executed!
    assert executions == ["step1", "step2", "step2"]


def test_r13_07_verifier_rejects_false_llm_success_in_worker_finish(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """R13-07: RuntimeWorker._finish runs independent ResultVerifier and rejects false LLM success."""
    t = admin.provision_tenant(pg.owner)
    task_id, run_id, claim = _create_task_and_claim(
        dbs,
        t,
        "Produce compliance audit report",
        goal_spec={
            "objective": "Produce compliance audit report",
            "hard_constraints": ["must not include unverified claims"],
            "acceptance_criteria": ["report contains AUDIT_TOKEN_9941"],
        },
    )
    control.mark_running(dbs["runtime"], claim)
    fake_rt = _DeterministicSegmentRuntime(SegmentOutcome("FINAL", text="All done! Everything succeeded!"))
    worker = RuntimeWorker(dbs["runtime"], fake_rt, worker_id="r13-verifier-worker")  # type: ignore[arg-type]

    # LLM falsely claimed success without meeting acceptance criteria
    final_status = worker._finish(claim, SegmentOutcome("FINAL", text="All done! Everything succeeded!"))
    assert final_status in ("FAILED", "PARTIAL")

    with dbs["owner"].conn() as c:
        run_row = c.execute("SELECT status_code, error_code FROM agent.runs WHERE id=%s", (run_id,)).fetchone()
        ver_rows = c.execute(
            "SELECT verdict, verifier_kind FROM agent.run_verifications WHERE run_id=%s", (run_id,)
        ).fetchall()
    assert run_row is not None and run_row["status_code"] != "SUCCEEDED"
    assert len(ver_rows) == 1
    assert ver_rows[0]["verdict"] in ("FAILED", "PARTIALLY_VERIFIED", "INCONCLUSIVE")


def test_r13_08_structured_compaction_retains_immutable_constraints() -> None:
    """R13-08: Default-path structured compaction state block retains objective, hard constraints,
    forbidden actions, budget, active plan steps, and steer notes."""
    gs = GoalSpec(
        goal_id="g-compact",
        objective="Migrate schema safely",
        hard_constraints=("zero downtime", "keep RLS enabled"),
        forbidden_actions=frozenset({"drop_table"}),
        evidence_requirements=("migration test log",),
    )
    plan = ExecutionPlan(
        goal=gs,
        steps={"s1": PlanStep(step_id="s1", description="Run migration", status=StepStatus.PENDING)},
        steer_notes=["prioritize tenant isolation check"],
    )
    dummy_claim = control.Claim(
        tenant_id=uuid7(),
        task_id=uuid7(),
        run_id=uuid7(),
        owner_user_id=uuid7(),
        lease_epoch=1,
        goal_revision=1,
        restore_incarnation=1,
        worker_ref="r13-compact-worker",
    )
    rc = RunCtx(
        claim=dummy_claim,
        gw=None,  # type: ignore[arg-type]
        model="fake-gateway",
        goal_spec=gs,
        execution_plan=plan,
        budget_micro_usd=100000,
        spent_micro_usd=25000,
    )
    block = _format_immutable_runtime_state(rc)
    assert "<immutable_runtime_state>" in block
    assert "zero downtime" in block
    assert "keep RLS enabled" in block
    assert "drop_table" in block
    assert "75000 / 100000" in block
    assert "prioritize tenant isolation check" in block


def test_r13_09_10_11_12_13_control_idempotency_propagation_and_restart_retention(
    pg: PgEnv, dbs: dict[str, Database], api: TestClient
) -> None:
    """R13-09/10/11/12/13: Steer with Idempotency-Key + If-Match creates control receipt,
    rejects stale revision (409), replays idempotently, propagates pause/cancel to child tasks,
    and RunFenceMiddleware rejects stale lease epochs."""
    t = admin.provision_tenant(pg.owner)
    r_sub = api.post(
        "/v1/tasks",
        headers=auth(t),
        json={"schemaVersion": "1.0", "goal": "Initial task for steer and propagation", "profile": "default"},
    )
    assert r_sub.status_code == 201, r_sub.text
    task_id = r_sub.json()["taskId"]
    run_id = r_sub.json()["runId"]

    # Spawn a persistent child task linked via agent.subagent_delegations
    store = PersistentSubagentDelegationStore()
    child_spec = SubagentSpec(
        subagent_id="child-prop-1",
        role="researcher",
        objective="Child task for control propagation",
        allowed_tools=frozenset({"search"}),
        depth=1,
        budget_micro_usd=500,
        execution_mode=ExecutionMode.CHILD_RUN,
    )
    child_task_id, _child_run_id, _deleg_id = store.spawn_child_task_and_run(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        workspace_id=t["workspaceId"],
        parent_task_id=task_id,
        parent_run_id=run_id,
        spec=child_spec,
    )
    child = {"child_task_id": child_task_id}

    # Steer with Idempotency-Key & If-Match="1"
    headers = {**auth(t), "Idempotency-Key": "steer-r13-key-1", "If-Match": '"1"'}
    r1 = api.post(
        f"/v1/tasks/{task_id}/steer",
        headers=headers,
        json={"schemaVersion": "1.0", "goal": "Steered goal v2", "expectedGoalRevision": "1"},
    )
    assert r1.status_code == 200, r1.text
    # Replay same Idempotency-Key -> identical cached receipt (no double revision bump)
    r1_replay = api.post(
        f"/v1/tasks/{task_id}/steer",
        headers=headers,
        json={"schemaVersion": "1.0", "goal": "Steered goal v2", "expectedGoalRevision": "1"},
    )
    assert r1_replay.status_code == 200
    assert r1_replay.json() == r1.json()

    # Reusing Idempotency-Key with mutated payload -> 409 IDEMPOTENCY_KEY_CONFLICT
    r_mismatch = api.post(
        f"/v1/tasks/{task_id}/steer",
        headers={**auth(t), "Idempotency-Key": "steer-r13-key-1"},
        json={"schemaVersion": "1.0", "goal": "Mutated payload", "expectedGoalRevision": "1"},
    )
    assert r_mismatch.status_code == 409

    # Stale If-Match="1" with new key -> 412 Precondition Failed
    r_stale = api.post(
        f"/v1/tasks/{task_id}/steer",
        headers={**auth(t), "Idempotency-Key": "steer-r13-key-2", "If-Match": '"1"'},
        json={"schemaVersion": "1.0", "goal": "Stale steer", "expectedGoalRevision": "1"},
    )
    assert r_stale.status_code == 412

    # Pause & Resume parent via API -> propagates to child task & enqueues child run.resume
    r_pause = api.post(
        f"/v1/tasks/{task_id}/pause",
        headers={**auth(t), "Idempotency-Key": "pause-r13-1"},
        json={"schemaVersion": "1.0"},
    )
    assert r_pause.status_code == 200, r_pause.text
    r_resume = api.post(
        f"/v1/tasks/{task_id}/resume",
        headers={**auth(t), "Idempotency-Key": "resume-r13-1"},
        json={"schemaVersion": "1.0"},
    )
    assert r_resume.status_code == 200, r_resume.text

    # Cancel parent -> propagates to child task
    r_cancel = api.post(
        f"/v1/tasks/{task_id}/cancel",
        headers={**auth(t), "Idempotency-Key": "cancel-r13-1"},
        json={"schemaVersion": "1.0"},
    )
    assert r_cancel.status_code == 200, r_cancel.text
    with dbs["owner"].conn() as c:
        child_row = c.execute("SELECT status_code FROM agent.tasks WHERE id=%s", (child["child_task_id"],)).fetchone()
        receipts = c.execute(
            "SELECT command_kind, idempotency_key FROM agent.control_command_receipts WHERE target_id=%s",
            (task_id,),
        ).fetchall()
    assert child_row is not None and child_row["status_code"] in ("CANCELLING", "CANCELLED")
    assert len(receipts) >= 2

    # R13-11: RunFenceMiddleware rejects stale lease_epoch=0
    chain = MiddlewareChain([RunFenceMiddleware(min_lease_epoch=2), BudgetGuardMiddleware()])
    dec_stale = asyncio.run(
        chain.run(
            MiddlewareContext(
                run_id=run_id,
                tenant_id=t["tenantId"],
                phase=MiddlewarePhase.BEFORE_MODEL,
                lease_epoch=1,
            )
        )
    )
    assert dec_stale.allow is False


def test_r13_14_resource_admission_loop_guard_registry_and_router_capability() -> None:
    """R13-14 + R8 + R10 + R11: Low-memory admission, LoopGuard, ToolRegistry, and Model Router provenance."""
    # ResourceGovernorMiddleware denies under pressure
    chain = MiddlewareChain([ResourceGovernorMiddleware(), PolicyGuardMiddleware()])
    dec = asyncio.run(
        chain.run(
            MiddlewareContext(
                run_id="r-mem",
                tenant_id="t-mem",
                phase=MiddlewarePhase.BEFORE_PLAN,
                resource_pressure_ok=False,
            )
        )
    )
    assert dec.allow is False

    # Host-profile subagent limits scale safely
    gov = ResourceGovernor()
    limits = SubagentLimits.from_host_profile("low", governor=gov, max_concurrent_override=2)
    assert limits.max_concurrent >= 1 and limits.max_concurrent <= 2

    # ExplorationLoopGuard detects repeated identical calls without false-positiving on monitoring
    guard = ExplorationLoopGuard(max_repeats=2)
    assert guard.evaluate_tool_call("search", {"query": "same"}).action == LoopGuardAction.ALLOW
    assert guard.evaluate_tool_call("search", {"query": "same"}).action == LoopGuardAction.ALLOW
    assert guard.evaluate_tool_call("search", {"query": "same"}).action != LoopGuardAction.ALLOW
    # Legitimate monitoring tool is not tripped on identical polling calls
    for _ in range(4):
        assert (
            guard.evaluate_tool_call("monitor_status", {"id": "job-1"}, is_external_wait=True).action
            == LoopGuardAction.ALLOW
        )

    # R10 ToolRegistry integrates TOOLS/PROFILE_TOOLS and supports dynamic CAMP-D/G manifest registration + revocation
    from aiagent_domain.tools import reset_tool_registry

    reset_tool_registry()
    try:
        reg = get_tool_registry()
        assert reg.resolve("search") is not None
        manifest = ToolManifest(
            tool_key="camp_d.live_search",
            contract_version=ToolContractVersion(1, 0, 0),
            description="CAMP-D search contract",
            parameters_schema={"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]},
            risk_class="read",
            approval_required=False,
            executor="search_gateway",
            provider=ToolProviderIdentity(
                provider_id="camp-d", kind="first_party", version="1.0.0", owner_campaign="CAMP-D"
            ),
        )
        reg.register(manifest)
        assert reg.resolve("camp_d.live_search") is not None
        reg.revoke("camp_d.live_search", "policy rotation")
        assert reg.resolve("camp_d.live_search") is None
    finally:
        reset_tool_registry()

    # R11 Model Router refuses unverified capabilities & enforces CAMP-K Cost Guard (PRICE_UNKNOWN)
    unverified_route = Route(
        provider="fake",
        provider_model="fake-1",
        capability_override=Capability(
            tools=True,
            streaming=True,
            max_context_chars=128000,
            provider="fake",
            external_recipient=False,
            max_context_tokens=32000,
            max_output_tokens=4096,
            verified=False,
            source="declared",
        ),
    )
    assert unverified_route.capability_override is not None
    assert is_capability_verified(unverified_route.capability_override) is False
    assert (
        route_rejection_reason(
            unverified_route,
            {"fake": object()},
            set(),
            tenant_id="t-1",
            requires_tools=True,
            context_chars=100,
            require_verified_capability=True,
        )
        == "CAPABILITY_UNVERIFIED"
    )
    ext_verified_route = Route(
        provider="ext",
        provider_model="ext-1",
        capability_override=Capability(
            tools=True,
            streaming=True,
            max_context_chars=128000,
            provider="ext",
            external_recipient=True,
            max_context_tokens=32000,
            max_output_tokens=4096,
            verified=True,
            verification_status="VERIFIED_PROBE",
            observed_at="2026-12-12T00:00:00Z",
            source="probe",
            cost_state="FREE_LOCAL",  # Must NOT bypass PRICE_UNKNOWN on external_recipient=True
        ),
    )
    assert (
        route_rejection_reason(
            ext_verified_route,
            {"ext": object()},
            {("t-1", "ext")},
            tenant_id="t-1",
            requires_tools=True,
            context_chars=100,
            route_rate=None,
            require_known_rates=True,
            require_verified_capability=True,
        )
        == "PRICE_UNKNOWN"
    )


def test_r13_15_privacy_lifecycle_and_rls_on_new_runtime_tables(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """R13-15: All 6 new 0072 runtime tables enforce tenant RLS and are included in DSAR export with scrubbing."""
    from aiagent_runtime.outcome_check import VerificationReport, VerificationVerdict, persist_verification_report
    from aiagent_runtime.pipelines import PipelineCheckpoint, PipelineStep

    ta = admin.provision_tenant(pg.owner)
    tb = admin.provision_tenant(pg.owner)
    secret_tok = "sk-liveSecretKey1234567890abcd"

    task_a, run_a, _ = _create_task_and_claim(
        dbs,
        ta,
        f"Tenant A goal with secret {secret_tok}",
        goal_spec={
            "objective": f"Tenant A goal with secret {secret_tok}",
            "hard_constraints": ["keep confidential"],
            "acceptance_criteria": ["deliver redacted report"],
        },
    )
    # Populate all 5 remaining 0072 tables for Tenant A
    gs_a = load_goal_spec(dbs["runtime"], ta["tenantId"], task_a, 1)
    assert gs_a is not None
    save_execution_plan(
        dbs["runtime"], ta["tenantId"], task_a, run_a, 1, ExecutionPlan.build_initial_plan(gs_a), replan_reason="r15"
    )
    persist_verification_report(
        dbs["runtime"],
        ta["tenantId"],
        task_a,
        run_a,
        1,
        VerificationReport(verdict=VerificationVerdict.VERIFIED, reasons=("verified",)),
    )
    PersistentSubagentDelegationStore().spawn_child_task_and_run(
        dbs["api"],
        tenant_id=ta["tenantId"],
        owner_user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        parent_task_id=task_a,
        parent_run_id=run_a,
        spec=SubagentSpec(
            subagent_id="r15-sub",
            role="researcher",
            objective="sub",
            allowed_tools=frozenset({"search"}),
            depth=1,
            budget_micro_usd=10,
        ),
    )
    DurablePipelineStore().save_checkpoint(
        dbs["runtime"],
        tenant_id=ta["tenantId"],
        task_id=task_a,
        run_id=run_a,
        pipeline_id="r15-pipe",
        steps=[PipelineStep(step_id="s1", tool_name="search", args={"q": "x"})],
        checkpoint=PipelineCheckpoint(pipeline_id="r15-pipe", completed_outputs={"s1": {"ok": True}}),
        status="succeeded",
    )
    commands.pause(
        dbs["api"], Scope(ta["tenantId"], ta["userId"], ta["workspaceId"]), task_a, idempotency_key="r15-pause"
    )

    # Cross-tenant isolation check via least-privilege runtime/api roles on ALL 6 tables
    for tbl in (
        "agent.task_goal_specs",
        "agent.run_execution_plans",
        "agent.run_verifications",
        "agent.subagent_delegations",
        "agent.sandbox_pipeline_runs",
        "agent.control_command_receipts",
    ):
        role_db = dbs["api"] if tbl.endswith("control_command_receipts") else dbs["runtime"]
        with role_db.tx(tenant=tb["tenantId"]) as c:
            row = c.execute(f"SELECT count(*) AS n FROM {tbl}").fetchone()
            assert row is not None and int(row["n"]) == 0, f"Cross-tenant leak on {tbl}"

    # DSAR export for Tenant A includes ALL 6 record_kinds and scrubs raw secret
    svc = PrivacyService(dbs["api"])
    dsar = svc.create_dsar_export(
        ta["tenantId"],
        "user",
        ta["userId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert dsar["status"] == "completed"
    export_files = list(tmp_path.rglob("*.jsonl*")) + list(tmp_path.rglob("*.zip"))
    assert export_files, "Expected DSAR export artifact file"
    found_kinds: set[str] = set()
    raw_texts: list[str] = []

    def _collect_kinds(obj: Any) -> None:
        if isinstance(obj, dict):
            if "record_kind" in obj:
                found_kinds.add(str(obj["record_kind"]))
            for v in obj.values():
                _collect_kinds(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect_kinds(item)

    def _scan_text(data: str) -> None:
        raw_texts.append(data)
        for line in data.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            _collect_kinds(obj)

    for ef in export_files:
        if ef.suffix == ".zip":
            with zipfile.ZipFile(ef) as zf:
                for name in zf.namelist():
                    raw_bytes = zf.read(name)
                    if name.endswith(".gz"):
                        raw_bytes = gzip.decompress(raw_bytes)
                    _scan_text(raw_bytes.decode("utf-8", errors="ignore"))
        elif ef.suffix == ".gz":
            _scan_text(gzip.decompress(ef.read_bytes()).decode("utf-8", errors="ignore"))
        else:
            _scan_text(ef.read_text(encoding="utf-8", errors="ignore"))
    expected_kinds = {
        "task_goal_spec",
        "run_execution_plan",
        "run_verification",
        "subagent_delegation",
        "sandbox_pipeline_run",
        "control_command_receipt",
    }
    assert expected_kinds <= found_kinds, f"Missing DSAR record_kinds: {expected_kinds - found_kinds}"
    assert all(secret_tok not in txt for txt in raw_texts), "Raw secret leaked into DSAR export!"


def test_r13_product_worker_handle_job_budget_guard_and_compaction_anchors(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """End-to-end RuntimeWorker._handle_job (trivial chat 0 plans, real DB BudgetGuardMiddleware, and PG compaction anchors)."""
    from aiagent_core import queue as qmod
    from aiagent_core.relay import OutboxRelay
    from aiagent_gateways.model_gateway import ModelGateway
    from aiagent_gateways.providers import FakeModelProvider
    from aiagent_gateways.router import Route

    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])
    relay = OutboxRelay(dbs["relay"], "r13-relay")
    qport = qmod.QueuePort(dbs["runtime"])

    def _dequeue_for_run(target_run_id: str, worker_id: str) -> Any:
        relay.run_once()
        for _ in range(50):
            j = qport.dequeue("run", worker_id)
            if j is None:
                break
            if j.payload.get("runId") == target_run_id:
                return j
            qport.ack(j, "SKIPPED")
        raise AssertionError(f"Job for run {target_run_id} not found in queue")

    # 1. Trivial chat through RuntimeWorker._handle_job -> 0 run_execution_plans rows (0 extra planner LLM calls)
    trivial = commands.submit_task(dbs["api"], scope, "Hello there")
    fake_rt = _DeterministicSegmentRuntime(SegmentOutcome("FINAL", text="Hi! How can I help?"))
    worker = RuntimeWorker(dbs["runtime"], fake_rt, worker_id="w-r13-e2e")
    job1 = _dequeue_for_run(trivial["runId"], "w-r13-e2e")
    res_status = asyncio.run(worker._handle_job(job1))
    assert res_status == "SUCCEEDED"
    assert len(fake_rt.calls) == 1
    assert fake_rt.calls[0]["execution_plan"] is None
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        plan_cnt = c.execute(
            "SELECT count(*) AS n FROM agent.run_execution_plans WHERE run_id=%s",
            (trivial["runId"],),
        ).fetchone()
    assert plan_cnt is not None and int(plan_cnt["n"]) == 0

    # 2. Real DB BudgetGuardMiddleware blocks run when cost_usage_records >= max_cost_micro_usd
    budgeted = commands.submit_task(
        dbs["api"],
        scope,
        "Run budgeted research",
        goal_spec={"objective": "Run budgeted research", "hard_constraints": ["under budget"], "budget_micro_usd": 100},
    )
    with dbs["owner"].conn() as c:
        c.execute("UPDATE agent.runs SET max_cost_micro_usd = 100 WHERE id = %s", (budgeted["runId"],))
        c.execute(
            "INSERT INTO agent.cost_usage_records(tenant_id, id, task_id, run_id, usage_key, metering_kind_code, usage_kind, provider_key, input_units, output_units, estimated_cost_micro_usd)"
            " VALUES (%s, %s, %s, %s, 'model:r13-spend', 'model', 'MEASURED', 'fake', 100, 100, 150)",
            (t["tenantId"], str(uuid.uuid4()), budgeted["taskId"], budgeted["runId"]),
        )
    fake_rt2 = _DeterministicSegmentRuntime(SegmentOutcome("FINAL", text="Should not run"))
    worker2 = RuntimeWorker(dbs["runtime"], fake_rt2, worker_id="w-r13-budget")
    job2 = _dequeue_for_run(budgeted["runId"], "w-r13-budget")
    res_budget = asyncio.run(worker2._handle_job(job2))
    assert res_budget == "BUDGET_EXHAUSTED"
    assert len(fake_rt2.calls) == 0  # Blocked by real DB BudgetGuardMiddleware BEFORE_PLAN!

    # 3. ModelGateway._build_structured_compaction_anchors_tx emits real PG goal, constraint, and run_cost_budget anchors
    gw = ModelGateway(
        dbs["model_gateway"],
        providers={"fake": FakeModelProvider()},
        routes={"fake-gateway": [Route(provider="fake", provider_model="fake-1")]},
    )
    claim_stub = control.Claim(
        tenant_id=t["tenantId"],
        task_id=budgeted["taskId"],
        run_id=budgeted["runId"],
        goal_revision=1,
        lease_epoch=1,
        worker_ref="w-r13-budget",
        owner_user_id=t["userId"],
        restore_incarnation=0,
    )
    with dbs["model_gateway"].tx(tenant=t["tenantId"]) as c:
        run_row = c.execute("SELECT * FROM agent.runs WHERE id=%s", (budgeted["runId"],)).fetchone()
        assert run_row is not None
        from aiagent_context.models import Anchor, AnchorKind

        anchors = gw._build_structured_compaction_anchors_tx(
            c,
            claim=claim_stub,
            run=dict(run_row),
            goal_text="Run budgeted research",
            Anchor=Anchor,
            AnchorKind=AnchorKind,
        )
    refs = [a.source_ref for a in anchors]
    assert refs[0] == "goal:1"
    assert any(r.startswith("hard_constraint:") for r in refs)
    assert any(r.startswith("run_cost_budget:") for r in refs)
