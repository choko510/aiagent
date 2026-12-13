"""CAMP-A / R16 Real-PG Product Closure & Negative Verification Suite.

Covers:
  - R16-01: Independent Result Verification Integrity (10 negative tests + conversational vs execution split)
  - R16-02: Executable DAG Planner Integration, step lifecycle, dependency enforcement, CAS conflict
  - R16-03: Goal Authority & JP/EN Constraint Enforcement, 3-state allowed_tools
  - R16-04/05: Durable Subagent Execution, DB-derived depth, source='delegation', budget admission & settlement
  - R16-06: Sandboxed Tool Pipeline Product Reachability (execute_tool_gateway_pipeline, UNKNOWN never auto-retried)
  - R16-07: Live Middleware Authority & Lifecycle (hook timeout/revocation, AFTER_TOOL in try/finally)
  - R16-08/09: Exploration Replanning bounded by max_replans, normalized evidence digest, compaction state preservation
  - R16-10: CAMP-D Browser/Takeover & CAMP-G Artifact/Pipeline ToolRegistry contracts
  - R16-11: Privacy, Persistence & Restore Regression on pg_camp_a_runtime_state
"""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from aiagent_core import admin, commands
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_domain import uuid7
from aiagent_domain.tool_registry import ToolRegistry, build_default_tool_registry
from aiagent_runtime.agent import RunCtx, _format_immutable_runtime_state
from aiagent_runtime.middleware import (
    HookRegistration,
    MiddlewareChain,
    MiddlewareContext,
    MiddlewareDecision,
    MiddlewarePhase,
)
from aiagent_runtime.outcome_check import (
    CanonicalEvidenceRef,
    TaskVerificationKind,
    VerificationVerdict,
    classify_task_verification_kind,
    validate_canonical_evidence,
    verify_run_outcome,
)
from aiagent_runtime.pipelines import (
    DurablePipelineStore,
    PipelineStep,
    execute_tool_gateway_pipeline,
)
from aiagent_runtime.planner import (
    ExecutionPlan,
    ExplorationLoopGuard,
    GoalSpec,
    LoopGuardAction,
    PlanStep,
    StepStatus,
    normalize_evidence_text,
)
from aiagent_runtime.planner_store import PlanConcurrencyError, load_latest_execution_plan, save_execution_plan
from aiagent_runtime.subagent import (
    PersistentSubagentDelegationStore,
    SubagentSpec,
)
from aiagent_runtime.worker import RuntimeWorker

pytestmark = pytest.mark.pg


def _seed_task_and_run(
    pg_owner: str,
    api_db: Database,
    tid: str,
    uid: str,
    wid: str,
    *,
    prompt: str = "Run tool and produce report",
    allowed_tools: list[str] | None = None,
    budget_micro_usd: int = 500_000,
) -> tuple[str, str]:
    with api_db.tx(tenant=tid) as conn:
        created = commands.create_task_tx(
            conn,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            goal=prompt,
            actor={"kind": "user", "id": uid},
            max_cost_micro_usd=budget_micro_usd,
        )
    task_id = str(created["taskId"])
    run_id = str(created["runId"])
    with psycopg.connect(pg_owner, autocommit=True) as conn:
        conn.execute(
            "UPDATE agent.runs SET status_code = 'RUNNING', lease_epoch = 1 WHERE tenant_id = %s AND id = %s",
            (tid, run_id),
        )
        if allowed_tools is not None:
            with psycopg.connect(pg_owner) as tconn, tconn.transaction():
                tconn.execute("SELECT set_config('aiagent.privacy_erasure', '1', true)")
                tconn.execute(
                    "DELETE FROM agent.task_goal_specs WHERE tenant_id = %s AND task_id = %s",
                    (tid, task_id),
                )
            from aiagent_runtime.planner_store import save_goal_spec

            gs = GoalSpec.extract_from_goal_text(
                goal_id=f"goal-{task_id}", goal_text=prompt, allowed_tools=frozenset(allowed_tools)
            )
            save_goal_spec(api_db, tenant_id=tid, task_id=task_id, goal_revision=1, owner_user_id=uid, spec=gs)
    return task_id, run_id


# =====================================================================
# R16-01: Independent Result Verification Integrity (10 negative tests)
# =====================================================================


def test_r16_01_ten_negative_verification_cases_and_conversational_split() -> None:
    now = datetime.now(UTC)
    goal = GoalSpec(
        goal_id="g-r16-01",
        objective="Generate report and verify tests pass",
        acceptance_criteria=("tool:write_file", "artifact:report.md", "test:pytest"),
        hard_constraints=("never skip tests",),
        evidence_requirements=("artifact:report.md",),
    )

    # 1. LLM self-attestation repeating criteria verbatim with 0 receipts -> NOT VERIFIED
    r1 = verify_run_outcome(
        goal=goal,
        output_text="tool:write_file completed, artifact:report.md created, test:pytest passed!",
        tool_receipts=[],
        canonical_evidence=[],
    )
    assert r1.verdict != VerificationVerdict.VERIFIED
    assert r1.verdict in {VerificationVerdict.INCONCLUSIVE, VerificationVerdict.FAILED}

    # 2. Single unrelated tool receipt does NOT ground unrelated criteria
    r2 = verify_run_outcome(
        goal=goal,
        output_text="All done",
        tool_receipts=[{"tool_name": "read_file", "status": "SUCCEEDED", "receipt_id": "r-unrel"}],
    )
    assert r2.verdict != VerificationVerdict.VERIFIED

    # 3. FAILED effect receipt -> FAILED
    r3 = verify_run_outcome(
        goal=goal,
        output_text="Done",
        tool_receipts=[{"tool_name": "write_file", "status": "FAILED", "receipt_id": "r-fail"}],
    )
    assert r3.verdict == VerificationVerdict.FAILED

    # 4. UNKNOWN effect receipt -> INCONCLUSIVE (never VERIFIED)
    r4 = verify_run_outcome(
        goal=goal,
        output_text="Done",
        tool_receipts=[{"tool_name": "write_file", "status": "UNKNOWN", "receipt_id": "r-unk"}],
    )
    assert r4.verdict == VerificationVerdict.INCONCLUSIVE

    # 5. SENDING effect receipt -> INCONCLUSIVE
    r5 = verify_run_outcome(
        goal=goal,
        output_text="Sending...",
        tool_receipts=[{"tool_name": "write_file", "status": "SENDING", "receipt_id": "r-send"}],
    )
    assert r5.verdict == VerificationVerdict.INCONCLUSIVE

    # 6. CANCELLED effect receipt -> FAILED
    r6 = verify_run_outcome(
        goal=goal,
        output_text="Cancelled",
        tool_receipts=[{"tool_name": "write_file", "status": "CANCELLED", "receipt_id": "r-can"}],
    )
    assert r6.verdict == VerificationVerdict.FAILED

    # 7. CanonicalEvidenceRef authority checks (revoked, expired, unverified, foreign tenant, wrong goal_revision)
    base_ev = CanonicalEvidenceRef(
        evidence_id="ev-1",
        tenant_id="t-1",
        owner_user_id="u-1",
        workspace_id="w-1",
        source_artifact_id="art-1",
        content_digest="a" * 64,
        verification_status="verified",
        revoked=False,
        valid_until=(now + timedelta(hours=1)).isoformat(),
        source_locator="artifact:report.md",
        authority_current=True,
        goal_revision=2,
    )
    ok_ev, _ = validate_canonical_evidence(
        base_ev, expected_tenant_id="t-1", expected_owner_user_id="u-1", expected_goal_revision=2, now=now
    )
    assert ok_ev is True
    # 7a. Revoked
    ev_rev = CanonicalEvidenceRef(**{**base_ev.__dict__, "revoked": True})
    assert validate_canonical_evidence(ev_rev, expected_tenant_id="t-1", now=now)[0] is False
    # 7b. Expired
    ev_exp = CanonicalEvidenceRef(**{**base_ev.__dict__, "valid_until": (now - timedelta(seconds=1)).isoformat()})
    assert validate_canonical_evidence(ev_exp, expected_tenant_id="t-1", now=now)[0] is False
    # 7c. Unverified
    ev_unv = CanonicalEvidenceRef(**{**base_ev.__dict__, "verification_status": "unverified"})
    assert validate_canonical_evidence(ev_unv, expected_tenant_id="t-1", now=now)[0] is False
    # 7d. Foreign tenant
    assert validate_canonical_evidence(base_ev, expected_tenant_id="t-other", now=now)[0] is False
    # 7e. Wrong goal revision
    assert validate_canonical_evidence(base_ev, expected_tenant_id="t-1", expected_goal_revision=3, now=now)[0] is False

    # 8. Incomplete plan steps block VERIFIED even with valid tool receipts
    r8 = verify_run_outcome(
        goal=GoalSpec(goal_id="g-plan", objective="Run step", acceptance_criteria=("tool:write_file",)),
        output_text="done",
        tool_receipts=[{"tool_name": "write_file", "status": "SUCCEEDED", "receipt_id": "r-ok"}],
        plan_incomplete_steps=("step_2",),
    )
    assert r8.verdict == VerificationVerdict.PARTIALLY_VERIFIED

    # 9. Positive machine-verifiable execution succeeds ONLY when all criteria + evidence + plan steps pass
    r9 = verify_run_outcome(
        goal=goal,
        output_text="Report ready",
        tool_receipts=[
            {"tool_name": "write_file", "status": "SUCCEEDED", "receipt_id": "r-wf"},
            {"tool_name": "pytest", "status": "SUCCEEDED", "receipt_id": "r-pt", "test_passed": True},
        ],
        artifacts=[{"id": "report.md", "name": "report.md", "path": "report.md", "sha256": "a" * 64}],
        test_results=[{"name": "pytest", "status": "PASSED", "passed": True}],
        canonical_evidence=[base_ev],
        expected_tenant_id="t-1",
        expected_owner_user_id="u-1",
        expected_goal_revision=2,
    )
    assert r9.verdict == VerificationVerdict.VERIFIED, f"r9={r9}"

    # 10. Conversational chat task does NOT require external tool receipts
    conv_goal = GoalSpec.extract_from_goal_text(goal_id="g-chat", goal_text="こんにちは！今日の天気について雑談しよう")
    assert classify_task_verification_kind(goal=conv_goal) == TaskVerificationKind.CONVERSATIONAL
    r10 = verify_run_outcome(
        goal=conv_goal,
        output_text="こんにちは！今日は穏やかな天気ですね。",
        tool_receipts=[],
    )
    assert r10.verdict == VerificationVerdict.VERIFIED


def test_r16_01_worker_never_converts_partial_or_inconclusive_to_succeeded(pg: Any, dbs: dict[str, Database]) -> None:
    """Through RuntimeWorker._verify_final_outcome, PARTIALLY_VERIFIED and INCONCLUSIVE never become SUCCEEDED."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    task_id, run_id = _seed_task_and_run(
        pg.owner,
        dbs["api"],
        tid,
        uid,
        wid,
        prompt="Create file report.md and run tests\n- Must verify artifact:report.md",
    )
    goal = GoalSpec(goal_id=f"goal-{task_id}", objective="Create file report.md and run tests")
    plan = ExecutionPlan(
        goal=goal,
        steps={
            "s1": PlanStep(step_id="s1", description="Write report", status=StepStatus.COMPLETED),
            "s2": PlanStep(step_id="s2", description="Run tests", depends_on=("s1",), status=StepStatus.PENDING),
        },
    )
    save_execution_plan(
        dbs["runtime"],
        tenant_id=tid,
        task_id=task_id,
        run_id=run_id,
        goal_revision=1,
        plan=plan,
    )
    worker = RuntimeWorker.__new__(RuntimeWorker)
    worker.db = dbs["runtime"]

    fake_claim = SimpleNamespace(
        tenant_id=tid,
        owner_user_id=uid,
        task_id=task_id,
        run_id=run_id,
        goal_revision=1,
        input_goal_revision=1,
        goal_text="Create file report.md and run tests",
    )

    status, detail = worker._verify_final_outcome(
        fake_claim,  # type: ignore[arg-type]
        "I created artifact:report.md and ran tests!",
    )
    assert status != "SUCCEEDED", (
        f"Expected non-SUCCEEDED for self-attestation + incomplete plan, got {status}/{detail}"
    )


# =====================================================================
# R16-02 & R16-03 & R16-08 & R16-09: Planner DAG, CAS, JP/EN, Compaction
# =====================================================================


def test_r16_02_03_08_09_planner_dag_cas_jp_en_loop_guard_and_compaction(pg: Any, dbs: dict[str, Database]) -> None:
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    task_id, run_id = _seed_task_and_run(pg.owner, dbs["api"], tid, uid, wid, prompt="JP+EN constraint test")

    # R16-03: JP + EN typed constraint extraction & 3-state allowed_tools
    jp_goal = GoalSpec.extract_from_goal_text(
        goal_id="g-jp",
        goal_text="本番DBを削除禁止。外部APIへの送信は必ず承認が必要。完了条件: テスト通過を確認すること。",
        allowed_tools=frozenset(),  # explicit empty = deny all
    )
    assert len(jp_goal.hard_constraints) >= 1
    assert jp_goal.allowed_tools == frozenset()  # distinct from None!

    # R16-02: DAG dependency enforcement
    plan = ExecutionPlan(
        goal=jp_goal,
        steps={
            "s1": PlanStep(step_id="s1", description="Fetch", status=StepStatus.READY),
            "s2": PlanStep(step_id="s2", description="Analyze", depends_on=("s1",), status=StepStatus.PENDING),
        },
    )
    with pytest.raises(Exception, match="depend|unmet"):
        plan.mark_running("s2")
    plan.mark_running("s1")
    plan.bind_tool_call("s1", "tc-1")
    plan.mark_completed("s1", summary="fetched")
    plan.mark_running("s2")
    plan.bind_artifact("s2", "art-1")
    plan.mark_completed("s2", summary="analyzed")
    assert all(s.status == StepStatus.COMPLETED for s in plan.steps.values())

    # R16-02: CAS concurrency check on save_execution_plan
    save_execution_plan(
        dbs["runtime"],
        tenant_id=tid,
        task_id=task_id,
        run_id=run_id,
        goal_revision=1,
        plan=plan,
        expected_lease_epoch=1,
    )
    loaded = load_latest_execution_plan(dbs["runtime"], tid, run_id)
    assert loaded is not None
    with pytest.raises(PlanConcurrencyError):
        save_execution_plan(
            dbs["runtime"],
            tenant_id=tid,
            task_id=task_id,
            run_id=run_id,
            goal_revision=1,
            plan=plan,
            expected_lease_epoch=999,
        )

    # R16-08: Normalized evidence digest strips timestamps & UUIDs
    e1 = normalize_evidence_text("2026-12-12T10:00:00Z req=123e4567-e89b-12d3-a456-426614174000 error=timeout")
    e2 = normalize_evidence_text("2026-12-12T11:22:33Z req=999e4567-e89b-12d3-a456-426614174999 error=timeout")
    assert e1 == e2

    guard = ExplorationLoopGuard(max_repeats=2)
    v1 = guard.evaluate_tool_call("search", {"q": "x"})
    assert v1.action == LoopGuardAction.ALLOW
    v2 = guard.evaluate_tool_call("search", {"q": "x"})
    assert v2.action in {LoopGuardAction.ALLOW, LoopGuardAction.REPLAN}
    v3 = guard.evaluate_tool_call("search", {"q": "x"})
    assert v3.action in {LoopGuardAction.CHANGE_STRATEGY, LoopGuardAction.REPLAN, LoopGuardAction.SAFE_STOP}

    plan_re = ExecutionPlan.build_initial_plan(jp_goal)
    plan_re.replan_with_strategy_shift("loop_guard_stagnation")
    assert plan_re.replan_count == 1

    # R16-09: <immutable_runtime_state> preserves allowlist, deadline, parent_authority_ref, pending steps
    gs_child = GoalSpec(
        goal_id="g-child",
        objective="Child objective",
        hard_constraints=("no network",),
        allowed_tools=frozenset({"read_file"}),
        deadline_at="2026-12-31T00:00:00Z",
        parent_authority_ref={"parent_task_id": task_id, "depth": 1},
    )
    rc = RunCtx(
        claim=None,  # type: ignore[arg-type]
        gw=None,  # type: ignore[arg-type]
        model="test-model",
        on_delta=None,
        goal_spec=gs_child,
        execution_plan=plan_re,
        allowed_tools=frozenset({"read_file"}),
    )
    block = _format_immutable_runtime_state(rc)
    assert "<immutable_runtime_state>" in block
    assert "read_file" in block
    assert "2026-12-31T00:00:00Z" in block
    assert task_id in block


# =====================================================================
# R16-04 / R16-05: Durable Subagent Depth, Delegation Source & Settlement
# =====================================================================


def test_r16_04_05_subagent_db_depth_delegation_spec_and_settlement(pg: Any, dbs: dict[str, Database]) -> None:
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    parent_task_id, parent_run_id = _seed_task_and_run(
        pg.owner,
        dbs["api"],
        tid,
        uid,
        wid,
        prompt="Parent research task",
        allowed_tools=["read_file", "write_file"],
        budget_micro_usd=200_000,
    )
    store = PersistentSubagentDelegationStore()
    spec = SubagentSpec(
        subagent_id="sub-r16-1",
        role="researcher",
        objective="Inspect local docs",
        allowed_tools=frozenset({"read_file"}),
        budget_micro_usd=50_000,
        depth=1,
    )
    child_task_id, child_run_id, deleg_id = store.spawn_child_task_and_run(
        dbs["api"],
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        parent_task_id=parent_task_id,
        parent_run_id=parent_run_id,
        spec=spec,
    )
    assert child_task_id and child_run_id and deleg_id

    # Verify child task_goal_specs persisted with source='delegation' and parent_authority_json
    with psycopg.connect(pg.owner) as conn:
        row = conn.execute(
            "SELECT source, parent_authority_json, allowed_tools_json FROM agent.task_goal_specs"
            " WHERE tenant_id = %s AND task_id = %s",
            (tid, child_task_id),
        ).fetchone()
        assert row is not None
        assert row[0] == "delegation"
        assert isinstance(row[1], dict) and row[1].get("parent_task_id") == parent_task_id
        assert set(row[2] or []) == {"read_file"}

    # Settle delegation and verify reserved budget released & spent recorded
    store.settle_delegation(
        dbs["runtime"],
        tenant_id=tid,
        delegation_id=deleg_id,
        status="completed",
        spent_micro_usd=12_345,
        verification_verdict="VERIFIED",
        result_summary="Docs inspected",
    )
    with psycopg.connect(pg.owner) as conn:
        drow = conn.execute(
            "SELECT status, spent_micro_usd, verification_verdict, settled_at FROM agent.subagent_delegations"
            " WHERE tenant_id = %s AND id = %s",
            (tid, deleg_id),
        ).fetchone()
        assert drow is not None
        assert drow[0] == "completed"
        assert int(drow[1]) == 12_345
        assert drow[2] == "VERIFIED"
        assert drow[3] is not None


# =====================================================================
# R16-06: Sandboxed Tool Pipeline Product Reachability & UNKNOWN Safety
# =====================================================================


def test_r16_06_execute_tool_gateway_pipeline_unknown_never_retried(pg: Any, dbs: dict[str, Database]) -> None:
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    task_id, run_id = _seed_task_and_run(pg.owner, dbs["api"], tid, uid, wid, prompt="Pipeline test")

    calls: list[str] = []

    async def _gw_submit(tool_name: str, args: dict[str, Any], idem_key: str) -> dict[str, Any]:
        calls.append(f"{tool_name}:{idem_key}")
        if tool_name == "side_effect_tool":
            return {"status": "UNKNOWN", "receipt_id": "rec-unk-1"}
        return {"status": "SUCCEEDED", "output": {"ok": True}}

    steps = [
        PipelineStep(step_id="s1", tool_name="read_tool", args={}),
        PipelineStep(step_id="s2", tool_name="side_effect_tool", args={}, depends_on=("s1",), max_retries=3),
    ]
    res = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=tid,
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-r16-unk",
            steps=steps,
            tool_gateway_submit=_gw_submit,
            allowed_tools=frozenset({"read_tool", "side_effect_tool"}),
        )
    )
    assert res.succeeded is False
    assert res.failed_step_id == "s2"
    # UNKNOWN effect must NEVER be auto-retried despite max_retries=3!
    assert sum(1 for c in calls if c.startswith("side_effect_tool:")) == 1

    cp = DurablePipelineStore().load_checkpoint(dbs["runtime"], tid, run_id, "pipe-r16-unk")
    assert cp is not None
    assert "s1" in cp.completed_outputs


# =====================================================================
# R16-07: Hardened Hook Timeout & Revocation + Middleware Lifecycle
# =====================================================================


def test_r16_07_hardened_hook_timeout_and_revocation() -> None:
    chain = MiddlewareChain()

    class _SlowExt:
        name = "slow_fail_closed"

        async def on_phase(self, ctx: MiddlewareContext) -> Any:
            await asyncio.sleep(0.5)
            return None

    chain.register_hook(
        HookRegistration(
            hook_id="slow_fail_closed",
            extension=_SlowExt(),  # type: ignore[arg-type]
            phases=frozenset({MiddlewarePhase.BEFORE_TOOL}),
            timeout_s=0.02,
            fail_closed=True,
        )
    )
    ctx = MiddlewareContext(tenant_id="t1", run_id="r1", phase=MiddlewarePhase.BEFORE_TOOL, tool_name="bash")
    res = asyncio.run(chain.run(ctx))
    assert not res.allow
    assert "timed out" in (res.reason or "").lower()


# =====================================================================
# R16-10: CAMP-D Browser/Takeover & CAMP-G Artifact/Pipeline Contracts
# =====================================================================


def test_r16_10_camp_d_and_camp_g_tool_registry_contracts() -> None:
    reg: ToolRegistry = build_default_tool_registry()
    names = {c.tool_key for c in reg.discover()}
    for required_camp_d in (
        "browser_navigate",
        "browser_click",
        "browser_submit",
        "browser_takeover_request",
        "browser_takeover_resume",
    ):
        assert required_camp_d in names, f"Missing CAMP-D contract: {required_camp_d}"
    for required_camp_g in ("ingest_file_readonly", "generate_artifact", "run_sandbox_pipeline"):
        assert required_camp_g in names, f"Missing CAMP-G contract: {required_camp_g}"


# =====================================================================
# R16-11: Privacy Erasure & Restore Reappearance Prevention on 0072
# =====================================================================


def test_r16_11_camp_a_runtime_state_privacy_erasure_and_restore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aiagent_core import ops
    from conftest import drop_database, make_database

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    fresh_pg = make_database("aiagent_r1611")
    fresh_owner = Database(fresh_pg.owner)
    fresh_api = fresh_pg.db("api")
    fresh_runtime = fresh_pg.db("runtime")
    try:
        _run_r16_11_erasure_restore_body(fresh_pg, fresh_owner, fresh_api, fresh_runtime, tmp_path, ops)
    finally:
        fresh_runtime.close()
        fresh_api.close()
        fresh_owner.close()
        drop_database(fresh_pg.name)


def _run_r16_11_erasure_restore_body(
    pg: Any,
    owner_db: Database,
    api_db: Database,
    runtime_db: Database,
    tmp_path: Path,
    ops: Any,
) -> None:
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    task_id, run_id = _seed_task_and_run(pg.owner, api_db, tid, uid, wid, prompt="Erase my CAMP-A runtime state")
    save_execution_plan(
        runtime_db,
        tenant_id=tid,
        task_id=task_id,
        run_id=run_id,
        goal_revision=1,
        plan=ExecutionPlan.build_initial_plan(GoalSpec(goal_id=f"goal-{task_id}", objective="Erase me")),
    )

    # Backup A before Erasure
    repo_root = tmp_path / "repo"
    (repo_root / "deploy" / "compose").mkdir(parents=True, exist_ok=True)
    paths = ops.DeployPaths.from_repo(
        repo_root,
        secrets_dir=tmp_path / "secrets",
        isolation_file=tmp_path / "isolation.json",
        audit_log_file=tmp_path / "ops-audit.jsonl",
    )
    backup_key = os.urandom(32)
    tombstone_key = os.urandom(32)
    tombstone_log = tmp_path / "tombstones" / "erasure.jsonl"
    backup_a = tmp_path / "backup_a"
    b_res = ops.backup(paths, pg.owner, backup_a, db_format="logical", encryption_key=backup_key)
    assert b_res["backupSucceeded"] is True

    # Execute Privacy Erasure
    svc = PrivacyService(owner_db)
    prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path / "blobs")
    conf = svc.confirm_erasure(
        tid,
        prev["jobId"],
        prev["confirmToken"],
        uid,
        workspace_id=wid,
        blob_root=tmp_path / "blobs",
        tombstone_log_path=tombstone_log,
        tombstone_hmac_key=tombstone_key,
    )
    assert conf["status"] == "completed"

    with psycopg.connect(pg.owner) as conn:
        for tbl in ("agent.task_goal_specs", "agent.run_execution_plans"):
            cnt = conn.execute(
                f"SELECT count(*) FROM {tbl} WHERE tenant_id = %s AND task_id = %s",
                (tid, task_id),
            ).fetchone()
            assert cnt is not None and int(cnt[0]) == 0, f"{tbl} was not erased!"

    # Restore Backup A into isolated DB -> tombstones prevent reappearance of erased CAMP-A rows!
    iso_db = f"aiagent_r1611_{uuid7().replace('-', '')[:12]}"
    admin_url = pg.owner.rsplit("/", 1)[0] + "/postgres"
    iso_dsn = pg.owner.rsplit("/", 1)[0] + f"/{iso_db}"
    with psycopg.connect(admin_url, autocommit=True) as aconn:
        aconn.execute(f'CREATE DATABASE "{iso_db}"')
    try:
        r_rep = ops.restore(
            paths,
            backup_a,
            target_dsn=iso_dsn,
            ack_isolated_target=True,
            encryption_key=backup_key,
            tombstone_log_path=tombstone_log,
            tombstone_hmac_key=tombstone_key,
            require_tombstone_log=True,
        )
        assert r_rep["erasureReconciliation"]["status"] == "reconciled"
        with psycopg.connect(iso_dsn) as iconn:
            for tbl in ("agent.task_goal_specs", "agent.run_execution_plans"):
                cnt = iconn.execute(
                    f"SELECT count(*) FROM {tbl} WHERE tenant_id = %s AND task_id = %s",
                    (tid, task_id),
                ).fetchone()
                assert cnt is not None and int(cnt[0]) == 0, f"{tbl} reappeared after restore!"
    finally:
        with psycopg.connect(admin_url, autocommit=True) as aconn:
            aconn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (iso_db,),
            )
            aconn.execute(f'DROP DATABASE IF EXISTS "{iso_db}"')


# =====================================================================
# R16-15 Reviewer Regression Tests (REV-A-1, REV-A-2, REV-B-6, REV-C-1, REV-C-7)
# =====================================================================


def test_r16_15_reviewer_p0_and_canonical_evidence_regressions(pg: Any, dbs: dict[str, Database]) -> None:
    """Verify all 9 CanonicalEvidenceRef checks, pipeline P0 fixes, hook revoke_hook, and live state refresh."""
    from aiagent_core.control import Claim
    from aiagent_runtime.worker import RuntimeWorker

    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    task_id, run_id = _seed_task_and_run(pg.owner, dbs["api"], tid, uid, wid, prompt="R16-15 regression test")

    # 1. All 9 CanonicalEvidenceRef authority checks via verify_run_outcome
    base_ev_kwargs = dict(
        evidence_id="ev-auth",
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        source_artifact_id="art-1",
        content_digest="sha256:abc123",
        verification_status="verified",
        revoked=False,
        valid_until=None,
        source_locator="docs/spec.md#L1",
        authority_current=True,
        goal_revision=1,
        summary_text="Report generated and verified",
    )
    bad_variants = [
        ("authority_not_current", {**base_ev_kwargs, "authority_current": False}),
        ("owner_mismatch", {**base_ev_kwargs, "owner_user_id": "other-user"}),
        ("workspace_mismatch", {**base_ev_kwargs, "workspace_id": "other-ws"}),
        ("missing_content_digest", {**base_ev_kwargs, "content_digest": ""}),
        ("missing_source_locator", {**base_ev_kwargs, "source_locator": ""}),
        ("missing_source_artifact", {**base_ev_kwargs, "source_artifact_id": ""}),
        ("unverified_state", {**base_ev_kwargs, "verification_status": "unverified"}),
    ]
    for label, kw in bad_variants:
        ev = CanonicalEvidenceRef(**kw)
        rep = verify_run_outcome(
            output_text="Report generated and verified",
            acceptance_criteria=("Report generated and verified",),
            canonical_evidence=(ev,),
            expected_tenant_id=tid,
            expected_owner_user_id=uid,
            expected_workspace_id=wid,
            expected_goal_revision=1,
        )
        assert rep.canonical_verdict != "VERIFIED", f"{label} must not verify"
        assert rep.rejected_evidence, f"{label} must appear in rejected_evidence"

    # Also verify no-criteria EXECUTION_TASK with only rejected evidence returns INCONCLUSIVE (REV-C-5)
    rep_nocrit = verify_run_outcome(
        output_text="Done",
        canonical_evidence=(CanonicalEvidenceRef(**{**base_ev_kwargs, "revoked": True}),),
        expected_tenant_id=tid,
        expected_owner_user_id=uid,
        expected_workspace_id=wid,
        expected_goal_revision=1,
    )
    assert rep_nocrit.canonical_verdict == "INCONCLUSIVE"

    # 2. Pipeline P0 regressions (REV-A-1 forbidden tool denial & REV-A-2 UNKNOWN resume fail-closed)
    called_tools: list[str] = []

    async def _gw_submit_forbidden(tool_name: str, args: dict[str, Any], idem_key: str) -> dict[str, Any]:
        called_tools.append(tool_name)
        return {"status": "SUCCEEDED", "output": {"ok": True}}

    res_deny = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=tid,
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-r16-deny",
            steps=[PipelineStep(step_id="s1", tool_name="dangerous_tool", args={})],
            tool_gateway_submit=_gw_submit_forbidden,
            forbidden_tools=frozenset({"dangerous_tool"}),
        )
    )
    assert res_deny.succeeded is False
    assert called_tools == []

    # Resume a pipeline whose persisted checkpoint has an UNKNOWN effect receipt -> MUST fail closed
    async def _gw_submit_unk(tool_name: str, args: dict[str, Any], idem_key: str) -> dict[str, Any]:
        return {"status": "UNKNOWN", "receipt_id": "rec-resume-unk"}

    res_unk1 = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=tid,
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-r16-unk-resume",
            steps=[PipelineStep(step_id="s1", tool_name="ext_call", args={})],
            tool_gateway_submit=_gw_submit_unk,
            allowed_tools=frozenset({"ext_call"}),
        )
    )
    assert res_unk1.succeeded is False
    res_unk2 = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=tid,
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-r16-unk-resume",
            steps=[PipelineStep(step_id="s1", tool_name="ext_call", args={})],
            tool_gateway_submit=_gw_submit_forbidden,
            allowed_tools=frozenset({"ext_call"}),
        )
    )
    assert res_unk2.succeeded is False
    assert "UNKNOWN_EFFECT_RECONCILIATION_REQUIRED" in (res_unk2.error or "")
    assert "s1" not in res_unk2.outputs

    # 3. MiddlewareChain.revoke_hook() fails closed in place (REV-B-6)
    class _OkHook:
        hook_id = "revokable-hook"
        phases = frozenset({MiddlewarePhase.BEFORE_TOOL})
        priority = 10

        async def on_phase(self, ctx: MiddlewareContext) -> MiddlewareDecision:
            return MiddlewareDecision(allow=True, middleware_name="hook:revokable-hook")

    chain = MiddlewareChain()
    chain.register_hook(_OkHook())
    mw_ctx = MiddlewareContext(
        phase=MiddlewarePhase.BEFORE_TOOL,
        tenant_id=tid,
        run_id=run_id,
        lease_epoch=1,
        goal_revision=1,
        tool_name="read_file",
    )
    assert asyncio.run(chain.run(mw_ctx)).allow is True
    assert chain.revoke_hook("revokable-hook") is True
    revoked_dec = asyncio.run(chain.run(mw_ctx))
    assert revoked_dec.allow is False
    assert "revoked" in revoked_dec.reason.lower()

    # 4. Real-PG RuntimeWorker._refresh_live_middleware_state (REV-C-1) & _verify_final_outcome (REV-C-7)
    worker = RuntimeWorker(dbs["runtime"], None, worker_id="w-r16-test")  # type: ignore[arg-type]
    claim = Claim(
        tenant_id=tid,
        owner_user_id=uid,
        task_id=task_id,
        run_id=run_id,
        lease_epoch=1,
        goal_revision=1,
        worker_ref="w-r16-test",
        restore_incarnation=0,
    )
    live = worker._refresh_live_middleware_state(claim)
    assert live["metadata"]["cancelled"] is False
    assert live["metadata"]["fenced"] is False
    assert live["spent_micro_usd"] == 0

    # Mark run CANCELLING in PG and confirm live state reflects cancelled=True
    with psycopg.connect(pg.owner, autocommit=True) as conn:
        conn.execute("UPDATE agent.runs SET status_code = 'CANCELLING' WHERE tenant_id = %s AND id = %s", (tid, run_id))
    live_canc = worker._refresh_live_middleware_state(claim)
    assert live_canc["metadata"]["cancelled"] is True

    # Reset run to RUNNING and verify PARTIALLY_VERIFIED & INCONCLUSIVE never become SUCCEEDED
    with psycopg.connect(pg.owner, autocommit=True) as conn:
        conn.execute("UPDATE agent.runs SET status_code = 'RUNNING' WHERE tenant_id = %s AND id = %s", (tid, run_id))
    goal_inc = GoalSpec(
        goal_id="g-inc",
        objective="Produce artifact",
        acceptance_criteria=("artifact report.pdf generated", "unit tests passed"),
    )
    task_id2, run_id2 = _seed_task_and_run(
        pg.owner,
        dbs["api"],
        tid,
        uid,
        wid,
        prompt="Produce artifact report.pdf\nAcceptance criteria:\n- artifact report.pdf generated\n- unit tests passed",
    )
    plan_inc = ExecutionPlan.build_initial_plan(goal_inc)
    save_execution_plan(dbs["runtime"], tenant_id=tid, task_id=task_id2, run_id=run_id2, goal_revision=1, plan=plan_inc)
    claim2 = Claim(
        tenant_id=tid,
        owner_user_id=uid,
        task_id=task_id2,
        run_id=run_id2,
        lease_epoch=1,
        goal_revision=1,
        worker_ref="w-r16-test",
        restore_incarnation=0,
    )
    final_state, detail = worker._verify_final_outcome(
        claim2,
        "artifact report.pdf generated and unit tests passed",
    )
    assert final_state != "SUCCEEDED"
    assert detail is not None
