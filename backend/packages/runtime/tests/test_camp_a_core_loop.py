"""CAMP-A Runtime Core Loop (R1, R2, R3, R4, R8) unit and PostgreSQL persistence tests."""

from __future__ import annotations

import os
import secrets
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest
from aiagent_core import admin, migrate
from aiagent_core.db import Database, connect
from aiagent_runtime.middleware import (
    ApprovalGuardMiddleware,
    BudgetGuardMiddleware,
    HookRegistration,
    MiddlewareChain,
    MiddlewareContext,
    MiddlewareDecision,
    MiddlewarePhase,
    PolicyGuardMiddleware,
    ResourceGovernorMiddleware,
    RunFenceMiddleware,
    RuntimeHookExtension,
)
from aiagent_runtime.outcome_check import (
    EvidenceRecord,
    RecommendedAction,
    VerificationVerdict,
    persist_verification_report,
    to_canonical_verdict,
    verify_run_outcome,
)
from aiagent_runtime.planner import (
    ExecutionPlan,
    ExplorationLoopGuard,
    GoalSpec,
    LoopGuardAction,
    PlanStep,
    PlanValidationError,
    ReplanTrigger,
    RunControlStatus,
    StepStatus,
    should_use_planner,
)
from aiagent_runtime.planner_store import (
    load_goal_spec,
    load_latest_execution_plan,
    save_execution_plan,
    save_goal_spec,
)


def test_r1_goal_spec_authority_extract_and_preservation() -> None:
    spec = GoalSpec(
        goal_id="g-r1",
        objective="Audit dependencies and produce report",
        constraints=("read-only",),
        hard_constraints=("no external uploads", "read-only"),
        soft_preferences=("prefer concise bullets",),
        acceptance_criteria=("report lists all vulnerabilities",),
        allowed_tools=frozenset({"search", "read_file"}),
        forbidden_tools=frozenset({"send_message"}),
        forbidden_actions=frozenset({"delete_repo"}),
        max_micro_usd=250_000,
        deadline_at="2026-12-31T23:59:59+00:00",
        required_approvals=("security_lead",),
        evidence_requirements=("cite sources",),
        source="user",
    )
    assert spec.constraints == ("read-only", "no external uploads")
    assert spec.hard_constraints == spec.constraints
    sha = spec.canonical_sha256()
    assert len(sha) == 64

    roundtrip = GoalSpec.from_dict(spec.to_dict())
    assert roundtrip == spec
    assert roundtrip.canonical_sha256() == sha

    # Deterministic text extraction
    extracted = GoalSpec.extract_from_goal_text(
        "g-ext",
        "Research pricing under $1.50. Must stay read-only. Do not send_email. "
        "Acceptance criteria: include JPY comparison. Require approval before export. Cite sources.",
    )
    assert extracted.max_micro_usd == 1_500_000
    assert any("read-only" in c.lower() for c in extracted.hard_constraints)
    assert "send_email" in extracted.forbidden_actions
    assert any("jpy comparison" in c.lower() for c in extracted.acceptance_criteria)
    assert extracted.required_approvals
    assert extracted.evidence_requirements

    # Constraint preservation check passes when constraints are preserved/tightened
    tightened = GoalSpec(
        goal_id=spec.goal_id,
        objective=spec.objective,
        hard_constraints=(*spec.hard_constraints, "extra constraint"),
        allowed_tools=frozenset({"search"}),
        forbidden_tools=spec.forbidden_tools,
        forbidden_actions=spec.forbidden_actions,
        max_micro_usd=200_000,
        required_approvals=spec.required_approvals,
    )
    spec.assert_constraints_preserved(tightened)

    # Dropping hard constraint raises PlanValidationError
    dropped_hard = GoalSpec(
        goal_id=spec.goal_id,
        objective=spec.objective,
        hard_constraints=("read-only",),
        allowed_tools=spec.allowed_tools,
        forbidden_tools=spec.forbidden_tools,
        forbidden_actions=spec.forbidden_actions,
        max_micro_usd=spec.max_micro_usd,
        required_approvals=spec.required_approvals,
    )
    with pytest.raises(PlanValidationError, match="hard constraints"):
        spec.assert_constraints_preserved(dropped_hard)

    # Weakening budget raises PlanValidationError
    weakened_budget = GoalSpec(
        goal_id=spec.goal_id,
        objective=spec.objective,
        hard_constraints=spec.hard_constraints,
        allowed_tools=spec.allowed_tools,
        forbidden_tools=spec.forbidden_tools,
        forbidden_actions=spec.forbidden_actions,
        max_micro_usd=500_000,
        required_approvals=spec.required_approvals,
    )
    with pytest.raises(PlanValidationError, match="budget"):
        spec.assert_constraints_preserved(weakened_budget)

    # Widening allowed_tools raises PlanValidationError
    widened_tools = GoalSpec(
        goal_id=spec.goal_id,
        objective=spec.objective,
        hard_constraints=spec.hard_constraints,
        allowed_tools=frozenset({"search", "read_file", "shell_exec"}),
        forbidden_tools=spec.forbidden_tools,
        forbidden_actions=spec.forbidden_actions,
        max_micro_usd=spec.max_micro_usd,
        required_approvals=spec.required_approvals,
    )
    with pytest.raises(PlanValidationError, match="allowed_tools"):
        spec.assert_constraints_preserved(widened_tools)


def test_r2_should_use_planner_and_replan_for_trigger() -> None:
    chat_goal = GoalSpec(goal_id="g-chat", objective="Hello, how are you today?")
    assert should_use_planner(chat_goal, message_count=1) is False

    complex_goal = GoalSpec(
        goal_id="g-dag",
        objective="Research cloud GPU pricing and summarize top 3 options",
        acceptance_criteria=("fetch current pricing", "rank top 3 by cost"),
        max_replans=2,
    )
    assert should_use_planner(complex_goal, message_count=1) is True

    plan = ExecutionPlan.build_initial_plan(complex_goal, planner_llm_calls=1, planner_latency_ms=145)
    assert "step_1" in plan.steps and "step_2" in plan.steps and "verify" in plan.steps
    assert plan.planner_llm_calls == 1 and plan.planner_latency_ms == 145

    plan.mark_running("step_1")
    plan.mark_completed("step_1", summary="prices fetched", evidence_ids=["ev-1"])

    # Replan for trigger preserves COMPLETED step_1 and updates tracking
    plan.replan_for_trigger(
        ReplanTrigger.TOOL_FAILURE,
        [
            PlanStep(
                "step_2_fallback",
                "rank using backup provider",
                depends_on=("step_1",),
                expected_result="ranked table",
                budget_reservation_micro_usd=10_000,
                parallel_group="g1",
            )
        ],
        reason="primary pricing API timed out",
        planner_llm_calls=1,
        planner_latency_ms=90,
    )
    assert plan.steps["step_1"].status == StepStatus.COMPLETED
    assert "step_2_fallback" in plan.steps
    assert plan.revision == 2
    assert plan.replan_count == 1
    assert plan.planner_llm_calls == 2
    assert plan.planner_latency_ms == 235
    assert "tool_failure" in plan.last_replan_reason

    # Attempting to overwrite a COMPLETED step must fail
    with pytest.raises(PlanValidationError, match="cannot overwrite completed"):
        plan.replan_for_trigger(
            ReplanTrigger.NEW_EVIDENCE,
            [PlanStep("step_1", "repeat completed step")],
        )

    restored = ExecutionPlan.from_dict(plan.to_dict())
    assert restored.revision == plan.revision
    assert restored.steps["step_1"].status == StepStatus.COMPLETED
    assert restored.steps["step_2_fallback"].parallel_group == "g1"


def test_r8_exploration_loop_guard_plan_hash_evidence_and_external_wait() -> None:
    guard = ExplorationLoopGuard(
        max_repeats=2,
        max_plan_repeats=2,
        max_stalled_steps=2,
        max_stalled_spend_micro_usd=100_000,
        allow_legitimate_wait=True,
    )

    # Legitimate external wait is NOT falsely flagged
    for _ in range(10):
        assert guard.record_and_check("poll_job", {"job_id": "j1"}, is_external_wait=True) is True
        v_wait = guard.record_evidence_progress(0, 0, is_external_wait=True)
        assert v_wait.action == LoopGuardAction.ALLOW

    # Identical plan regeneration blocked after max_plan_repeats
    assert guard.record_plan_hash("plan-sha-1") is True
    assert guard.record_plan_hash("plan-sha-1") is True
    assert guard.record_plan_hash("plan-sha-1") is False

    # Stalled evidence progress escalates ALLOW -> CHANGE_STRATEGY -> REPLAN -> ASK_USER -> SAFE_STOP
    assert guard.record_evidence_progress(0, 10_000).action == LoopGuardAction.ALLOW
    assert guard.record_evidence_progress(0, 10_000).action == LoopGuardAction.CHANGE_STRATEGY
    assert guard.record_evidence_progress(0, 10_000).action == LoopGuardAction.REPLAN
    assert guard.record_evidence_progress(0, 10_000).action == LoopGuardAction.ASK_USER
    assert guard.record_evidence_progress(0, 10_000).action == LoopGuardAction.SAFE_STOP

    # Observing new evidence resets stall counters
    reset_v = guard.record_evidence_progress(2, 5_000)
    assert reset_v.action == LoopGuardAction.ALLOW
    assert reset_v.stalled_steps == 0


def test_r3_verify_run_outcome_all_six_canonical_verdicts() -> None:
    goal = GoalSpec(
        goal_id="g-v3",
        objective="Check prices and write summary",
        hard_constraints=("read-only",),
        acceptance_criteria=("JPY price included", "summary table generated"),
        forbidden_tools=frozenset({"send_message"}),
        evidence_requirements=("cite sources",),
    )
    ev = {"ev-1": EvidenceRecord("ev-1", digest="sha256:1234", verified=True, source="pricing-api")}

    # 1. VERIFIED
    r_ok = verify_run_outcome(
        goal=goal,
        output_text="JPY price included in the summary table generated from API.",
        evidence_store=ev,
    )
    assert r_ok.verdict == VerificationVerdict.VERIFIED
    assert r_ok.canonical_verdict == "VERIFIED"
    assert r_ok.recommended_action == RecommendedAction.COMPLETE

    # 2. PARTIALLY_VERIFIED
    r_part = verify_run_outcome(
        goal=goal,
        output_text="JPY price included.",
        evidence_store=ev,
    )
    assert r_part.verdict == VerificationVerdict.PARTIALLY_VERIFIED
    assert r_part.canonical_verdict == "PARTIALLY_VERIFIED"
    assert r_part.recommended_action == RecommendedAction.REPLAN

    # 3. FAILED (constraint / budget violation)
    r_fail = verify_run_outcome(
        goal=goal,
        output_text="JPY price included in summary table generated.",
        tool_receipts=[{"tool_name": "send_message"}],
        evidence_store=ev,
    )
    assert r_fail.verdict == VerificationVerdict.FAILED
    assert r_fail.canonical_verdict == "FAILED"
    assert r_fail.recommended_action == RecommendedAction.SAFE_STOP

    # 4. INCONCLUSIVE (missing grounding evidence)
    r_inc = verify_run_outcome(
        goal=goal,
        output_text="JPY price included and summary table generated.",
        evidence_store={},
    )
    assert r_inc.verdict == VerificationVerdict.INCONCLUSIVE
    assert r_inc.canonical_verdict == "INCONCLUSIVE"
    assert r_inc.recommended_action == RecommendedAction.REPLAN

    # 5. USER_INPUT_REQUIRED
    r_user = verify_run_outcome(
        goal=goal,
        user_input_needed="Please confirm target currency",
    )
    assert r_user.verdict == VerificationVerdict.USER_INPUT_REQUIRED
    assert r_user.canonical_verdict == "USER_INPUT_REQUIRED"
    assert r_user.recommended_action == RecommendedAction.REQUEST_CONFIRMATION

    # 6. EXTERNAL_GATE_PENDING
    r_gate = verify_run_outcome(
        goal=goal,
        pending_approvals=["approval-req-42"],
    )
    assert r_gate.verdict == VerificationVerdict.EXTERNAL_GATE_PENDING
    assert r_gate.canonical_verdict == "EXTERNAL_GATE_PENDING"
    assert r_gate.recommended_action == RecommendedAction.REQUEST_CONFIRMATION

    # Legacy alias mapping check
    assert to_canonical_verdict(VerificationVerdict.PARTIAL) == "PARTIALLY_VERIFIED"
    assert to_canonical_verdict(VerificationVerdict.REJECTED) == "FAILED"
    assert to_canonical_verdict(VerificationVerdict.UNKNOWN) == "INCONCLUSIVE"


@pytest.mark.asyncio
async def test_r4_middleware_guards_and_hook_extension_contract() -> None:
    # Verify all 11 canonical phases exist
    expected_phases = {
        "before_plan",
        "after_plan",
        "before_model",
        "before_tool",
        "after_tool",
        "before_finalization",
        "before_verify",
        "on_error",
        "on_cancel",
        "on_pause",
        "on_resume",
    }
    assert {p.value for p in MiddlewarePhase} == expected_phases

    chain = MiddlewareChain(
        [
            RunFenceMiddleware(priority=5),
            PolicyGuardMiddleware(priority=10),
            ResourceGovernorMiddleware(priority=15),
            BudgetGuardMiddleware(priority=20),
            ApprovalGuardMiddleware(priority=25),
        ]
    )

    # RunFence blocks lease_epoch == 0
    d_fence = await chain.run(
        MiddlewareContext("r1", "t1", MiddlewarePhase.BEFORE_TOOL, tool_name="search", lease_epoch=0)
    )
    assert d_fence.allow is False and d_fence.middleware_name == "run_fence"

    # Dynamic PolicyGuard blocks forbidden_tools and enforces dynamic allowed_tools
    d_forbid = await chain.run(
        MiddlewareContext(
            "r1",
            "t1",
            MiddlewarePhase.BEFORE_TOOL,
            tool_name="delete_file",
            lease_epoch=1,
            forbidden_tools=frozenset({"delete_file"}),
        )
    )
    assert d_forbid.allow is False and d_forbid.middleware_name == "policy_guard"

    d_not_allowed = await chain.run(
        MiddlewareContext(
            "r1",
            "t1",
            MiddlewarePhase.BEFORE_TOOL,
            tool_name="shell_exec",
            lease_epoch=1,
            allowed_tools=frozenset({"search"}),
        )
    )
    assert d_not_allowed.allow is False and d_not_allowed.middleware_name == "policy_guard"

    # ResourceGovernor blocks when resource_pressure_ok is False
    d_res = await chain.run(
        MiddlewareContext(
            "r1",
            "t1",
            MiddlewarePhase.BEFORE_MODEL,
            lease_epoch=1,
            model_name="gemini-2.5-pro",
            resource_pressure_ok=False,
        )
    )
    assert d_res.allow is False and d_res.middleware_name == "resource_governor"

    # ApprovalGuard blocks BEFORE_TOOL when approval_required and not approval_granted
    d_app = await chain.run(
        MiddlewareContext(
            "r1",
            "t1",
            MiddlewarePhase.BEFORE_TOOL,
            tool_name="search",
            lease_epoch=1,
            allowed_tools=frozenset({"search"}),
            approval_required=True,
            approval_granted=False,
        )
    )
    assert d_app.allow is False and d_app.middleware_name == "approval_guard"

    # CAMP-B RuntimeHookExtension contract
    class _AuditTagHook:
        @property
        def hook_id(self) -> str:
            return "camp_b_tagger"

        @property
        def phases(self) -> frozenset[MiddlewarePhase]:
            return frozenset({MiddlewarePhase.BEFORE_TOOL})

        @property
        def priority(self) -> int:
            return 40

        async def on_phase(self, ctx: MiddlewareContext) -> MiddlewareDecision:
            return MiddlewareDecision(
                allow=True,
                middleware_name="hook:camp_b_tagger",
                mutations={"hook_tagged": True, "goal_rev": ctx.goal_revision},
            )

    hook = _AuditTagHook()
    assert isinstance(hook, RuntimeHookExtension)
    reg = chain.register_hook(HookRegistration(hook_id="camp_b_tagger", extension=hook, priority=40))
    assert reg.hook_id == "camp_b_tagger"
    assert len(chain.list_hooks()) == 1

    ok_ctx = MiddlewareContext(
        "r1",
        "t1",
        MiddlewarePhase.BEFORE_TOOL,
        tool_name="search",
        goal_revision=3,
        lease_epoch=2,
        allowed_tools=frozenset({"search"}),
        approval_required=True,
        approval_granted=True,
    )
    d_ok = await chain.run(ok_ctx)
    assert d_ok.allow is True
    assert ok_ctx.metadata["hook_tagged"] is True
    assert ok_ctx.metadata["goal_rev"] == 3
    assert chain.unregister_hook("camp_b_tagger") is True
    assert chain.list_hooks() == ()


def _with_db(url: str, dbname: str, user: str | None = None, password: str | None = None) -> str:
    p = urlsplit(url)
    netloc = p.netloc
    if user is not None:
        host = netloc.rsplit("@", 1)[-1]
        netloc = f"{user}:{password}@{host}"
    return urlunsplit((p.scheme, netloc, "/" + dbname, p.query, p.fragment))


@pytest.mark.pg
def test_camp_a_pg_persistence_goal_plan_and_verification_ledger() -> None:
    pg_url = os.environ.get("AIAGENT_TEST_PG_URL")
    if not pg_url:
        pytest.skip("AIAGENT_TEST_PG_URL not set")

    dbname = f"aiagent_campa_{secrets.token_hex(4)}"
    role_pw = "test-" + secrets.token_hex(8)
    prefix = f"aiagent_ca_{secrets.token_hex(3)}_"
    with connect(pg_url) as c:
        c.execute(f'CREATE DATABASE "{dbname}"')
    owner_url = _with_db(pg_url, dbname)
    try:
        migrate.up(owner_url)
        logins = admin.create_logins(owner_url, {k: role_pw for k in admin.GROUPS}, prefix=prefix)
        owner_db = Database(owner_url)
        runtime_db = Database(_with_db(pg_url, dbname, logins["runtime"], role_pw))

        t1 = str(uuid.uuid4())
        t2 = str(uuid.uuid4())
        u1 = str(uuid.uuid4())
        ws1 = str(uuid.uuid4())
        task1 = str(uuid.uuid4())
        run1 = str(uuid.uuid4())

        with owner_db.tx() as c:
            c.execute("INSERT INTO agent.tenants(id) VALUES (%s), (%s)", (t1, t2))
            c.execute("INSERT INTO agent.users(id) VALUES (%s)", (u1,))
        with owner_db.tx(tenant=t1) as c:
            c.execute(
                "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s, %s, 'member')",
                (t1, u1),
            )
            c.execute(
                "INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s, %s, %s)",
                (t1, ws1, u1),
            )
            c.execute(
                "INSERT INTO agent.tasks(tenant_id, id, owner_user_id, workspace_id, profile_code, status_code)"
                " VALUES (%s, %s, %s, %s, 'default', 'RUNNING')",
                (t1, task1, u1, ws1),
            )
            c.execute(
                "INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)"
                " VALUES (%s, %s, 1, 'Verify CAMP-A persistence', %s, %s)",
                (t1, task1, "a" * 64, u1),
            )
            c.execute(
                "INSERT INTO agent.runs(tenant_id, id, task_id, attempt_no, input_goal_revision, lease_epoch,"
                " lease_owner_ref, lease_expires_at, restore_incarnation, status_code)"
                " VALUES (%s, %s, %s, 1, 1, 1, 'worker-camp-a', clock_timestamp() + interval '10 minutes',"
                " (SELECT restore_incarnation FROM agent.schema_control WHERE singleton), 'RUNNING')",
                (t1, run1, task1),
            )

        # 1. R1 save_goal_spec (append-only, ON CONFLICT DO NOTHING) & load_goal_spec
        spec = GoalSpec(
            goal_id="goal-pg-1",
            objective="Verify CAMP-A persistence",
            hard_constraints=("read-only", "no external egress"),
            soft_preferences=("concise output",),
            acceptance_criteria=("all checks passed",),
            allowed_tools=frozenset({"search"}),
            forbidden_actions=frozenset({"delete_all"}),
            max_micro_usd=500_000,
            required_approvals=("owner",),
            evidence_requirements=("cite sources",),
            source="user",
        )
        id1 = save_goal_spec(runtime_db, t1, task1, 1, u1, spec)
        id2 = save_goal_spec(runtime_db, t1, task1, 1, u1, spec)
        assert id1 == id2

        loaded_spec = load_goal_spec(runtime_db, t1, task1, goal_revision=1)
        assert loaded_spec is not None
        assert loaded_spec.objective == spec.objective
        assert loaded_spec.hard_constraints == spec.hard_constraints
        assert loaded_spec.allowed_tools == spec.allowed_tools
        assert loaded_spec.forbidden_actions == spec.forbidden_actions
        assert loaded_spec.max_micro_usd == 500_000
        # Cross-tenant RLS isolation
        assert load_goal_spec(runtime_db, t2, task1) is None

        # 2. R2/R8 save_execution_plan (upsert) & load_latest_execution_plan
        plan = ExecutionPlan.build_initial_plan(spec, planner_llm_calls=1, planner_latency_ms=80)
        plan.mark_running("step_1")
        plan.mark_completed("step_1", summary="checked", evidence_ids=["ev-pg-1"])
        plan.steer("prioritize accuracy")
        save_execution_plan(runtime_db, t1, task1, run1, 1, plan, replan_reason="initial")

        # Update same plan_revision (upsert)
        plan.mark_running("verify")
        plan.mark_completed("verify", summary="verified")
        save_execution_plan(runtime_db, t1, task1, run1, 1, plan, replan_reason="initial")

        loaded_plan = load_latest_execution_plan(runtime_db, t1, run1)
        assert loaded_plan is not None
        assert loaded_plan.revision == 1
        assert loaded_plan.steps["step_1"].status == StepStatus.COMPLETED
        assert loaded_plan.steps["verify"].status == StepStatus.COMPLETED
        assert loaded_plan.steer_notes == ["prioritize accuracy"]
        assert loaded_plan.completion_outcome() == RunControlStatus.COMPLETED
        assert load_latest_execution_plan(runtime_db, t2, run1) is None

        # 3. R3 persist_verification_report (append-only auto-incrementing verification_seq)
        rep1 = verify_run_outcome(goal=spec, output_text="not done yet", evidence_store={})
        rep2 = verify_run_outcome(
            goal=spec,
            output_text="all checks passed",
            evidence_store={"ev-pg-1": EvidenceRecord("ev-pg-1", digest="sha256:ok", verified=True)},
        )
        seq1 = persist_verification_report(runtime_db, t1, task1, run1, 1, rep1, verifier_kind="deterministic")
        seq2 = persist_verification_report(runtime_db, t1, task1, run1, 1, rep2, verifier_kind="evidence")
        assert seq1 == 1
        assert seq2 == 2

        with runtime_db.tx(tenant=t1) as c:
            rows = c.execute(
                "SELECT verification_seq, verdict, verifier_kind FROM agent.run_verifications"
                " WHERE tenant_id = %s AND run_id = %s ORDER BY verification_seq ASC",
                (t1, run1),
            ).fetchall()
        assert [(r["verification_seq"], r["verdict"], r["verifier_kind"]) for r in rows] == [
            (1, "FAILED", "deterministic"),
            (2, "VERIFIED", "evidence"),
        ]

        owner_db.close()
        runtime_db.close()
    finally:
        with connect(pg_url) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
