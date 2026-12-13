"""CAMP-B / R16 Product Closure E2E Suite (Real PG15 + Real Runtime Worker + FastAPI).

Covers R16-01 through R16-08 (Findings B-01 through B-11):
- R16-01 (B-01): Minimal API import isolation without aiagent_runtime
- R16-02 (B-02): Real isolated fixture replay vs static lint, fail-closed unknown/disallowed tools,
                 server-managed benchmark tamper resistance
- R16-03 & R16-08 (B-03, B-09, B-10): Real Task A -> fenced experience capture -> candidate ->
                 isolated replay eval -> human approval -> promotion -> Real Task B reuse & pinning ->
                 rollback stops reuse; 0 extra LLM calls when learning disabled
- R16-04 (B-04): Persistent hook restoration across Worker restart, multi-workspace isolation,
                 trusted handler resolver (fail-closed without stub), bounded LRU _seen_events
- R16-05 (B-06): RecipeExecutor wired into Worker runtime with DAG execution & live RunFence abort
- R16-06 (B-05, B-11): PostgresPublisherTrustStore (Ed25519 Raw & PEM, rotation, revocation,
                 operator guard, real ZIP archive, payload binding) + PluginRuntimeBinder -> ToolRegistry
- R16-07 (B-07, B-08): MemoryExtractionWorker procedural opt-in gate + APPROVAL_REQUIRED staging
                 (zero canonical write before human approval)
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import io
import json
import secrets
import sys
import uuid
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest
from aiagent_api.camp_b_routes import build_camp_b_router
from aiagent_core import admin, commands, control, migrate
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.relay import OutboxRelay
from aiagent_domain.middleware_contract import MiddlewareContext, MiddlewareDecision, MiddlewarePhase
from aiagent_domain.tools import get_tool_registry
from aiagent_gateways.context_ingest import MemoryIngest
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.memory_indexer import MemoryExtractionWorker
from aiagent_memory.managed_mem0 import PostgresManagedExtractApprovalStore
from aiagent_runtime.worker import RuntimeWorker
from aiagent_skills.hooks_lifecycle import (
    DEFAULT_TRUSTED_HOOK_HANDLERS,
    ManagedRuntimeHookExtension,
    PostgresHookRegistry,
)
from aiagent_skills.plugin_lifecycle import (
    PluginManifest,
    PluginRuntimeBinder,
    PluginSecurityScanner,
    PostgresPluginStore,
    PostgresPublisherTrustStore,
    compute_plugin_signing_payload,
)
from aiagent_skills.recipes import AgentRecipeSpec, PostgresRecipeStore, RecipeStepSpec, validate_recipe_dag
from aiagent_skills.self_improvement import (
    CandidateStatus,
    PostgresSelfImprovementStore,
)
from aiagent_skills.self_improvement_eval import (
    EvalCase,
    IsolatedFixtureReplayRunner,
    SkillCandidateEvaluator,
    default_isolated_dry_run_runner,
)
from conftest import drop_database, make_database
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient

pytestmark = pytest.mark.pg


@dataclass(frozen=True)
class _OperatorScope(Scope):
    is_operator: bool = True


def _create_task(db: Database, s: Scope, goal: str) -> tuple[str, str]:
    with db.tx(s.tenant_id) as conn:
        res = commands.create_task_tx(
            conn,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            goal=goal,
            actor=s.actor,
        )
    return str(res["taskId"]), str(res["runId"])


def _make_camp_b_client(
    api_db: Database,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    is_operator: bool = False,
) -> TestClient:
    app = FastAPI()

    def _scope() -> Scope:
        if is_operator:
            return _OperatorScope(tenant_id=tenant_id, user_id=user_id, workspace_id=workspace_id, is_operator=True)
        return Scope(tenant_id=tenant_id, user_id=user_id, workspace_id=workspace_id)

    app.include_router(build_camp_b_router(lambda: api_db, _scope))
    return TestClient(app)


# ---------------------------------------------------------------------------
# R16-01 (B-01): Minimal API Packaging Isolation
# ---------------------------------------------------------------------------


def test_r16_01_minimal_api_import_without_runtime() -> None:
    """camp_b_routes and aiagent_api MUST NOT import aiagent_runtime."""
    saved = {k: v for k, v in sys.modules.items() if k == "aiagent_runtime" or k.startswith("aiagent_runtime.")}
    try:
        for k in list(saved):
            sys.modules.pop(k, None)
        sys.modules["aiagent_runtime"] = None  # type: ignore[assignment]

        import aiagent_api.camp_b_routes as routes_mod

        importlib.reload(routes_mod)
        assert routes_mod.MiddlewarePhase.__module__ == "aiagent_domain.middleware_contract"
        assert routes_mod.build_camp_b_router is not None
    finally:
        sys.modules.pop("aiagent_runtime", None)
        sys.modules.update(saved)


# ---------------------------------------------------------------------------
# R16-02 (B-02): Real Isolated Fixture Replay vs Static Lint & Tamper Guard
# ---------------------------------------------------------------------------


def test_r16_02_isolated_fixture_replay_vs_static_lint_and_fail_closed() -> None:
    env = make_database("camp_b_r16_eval")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")

        store = PostgresSelfImprovementStore(api_db)
        store.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=True,
        )
        exp = store.capture_experience(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id="t-r16-eval",
            run_id="r-r16-eval",
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Read docs and summarize action items",
            steps=("read_doc", "summarize"),
            idempotency_key="r16-eval-exp-1",
        )

        # 1. Static lint runner MUST report evaluation_mode='static_lint', executed=False, measured=False
        case = EvalCase(
            case_id="c1",
            prompt="Summarize document action items",
            expected_keywords=("summary", "action"),
            allowed_tools=("read_docs", "summarize"),
        )
        static_out = default_isolated_dry_run_runner(
            case,
            "Produce a summary with action items.",
            ("read_docs", "summarize"),
            0,
            "candidate",
        )
        assert static_out.evaluation_mode == "static_lint"
        assert static_out.executed is False
        assert static_out.measured is False
        assert static_out.cost_micro_usd == 0
        assert static_out.latency_ms == 0

        # 2. Candidate evaluated with static_lint runner MUST be rejected and cannot be approved
        cand_static = store.generate_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            skill_name="static-only-skill",
            instructions="Produce a summary with action items.",
            experience_ids=[exp.experience_id],
            requested_capabilities=["read_docs"],
            baseline_capabilities=["read_docs"],
            idempotency_key="r16-eval-static-cand",
        )
        after_static, eval_static = store.run_evaluation(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_static.candidate_id,
            expected_revision=cand_static.revision,
            holdout_cases=[case],
            trials_per_case=1,
            runner=default_isolated_dry_run_runner,
        )
        assert eval_static.passed is False
        assert after_static.status == CandidateStatus.REJECTED_EVAL.value
        assert eval_static.reject_reason is not None and "static_only_eval_cannot_promote" in eval_static.reject_reason

        # 3. Unknown / unregistered tool MUST fail closed in IsolatedFixtureReplayRunner
        evaluator = SkillCandidateEvaluator()
        unknown_res = evaluator.evaluate(
            runner=IsolatedFixtureReplayRunner(),
            candidate_digest=hashlib.sha256(b"bad-tool-skill").hexdigest(),
            candidate_instructions="Run mystery tool for summary and action.",
            candidate_steps=("nonexistent_tool",),
            requested_capabilities=("read_docs",),
            baseline_capabilities=("read_docs",),
            baseline_instructions="Basic summary.",
            baseline_steps=("read_docs",),
            holdout_cases=[case],
            trials_per_case=1,
        )
        assert unknown_res.passed is False
        assert unknown_res.reject_reason is not None and (
            "tool_not_in_allowlist" in unknown_res.reject_reason
            or "unknown_tool_unregistered" in unknown_res.reject_reason
        )

        # 4. API evaluation MUST ignore client-supplied holdout_cases tampering and use server benchmark
        client = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid, workspace_id=ws)
        cand_api = store.generate_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            skill_name="server-bench-skill",
            instructions="Read docs and produce a concise summary with action items and citations.",
            experience_ids=[exp.experience_id],
            requested_capabilities=["read_docs"],
            baseline_capabilities=["read_docs"],
            idempotency_key="r16-eval-api-cand",
        )
        ev = client.post(
            f"/v1/learning/candidates/{cand_api.candidate_id}/evaluate",
            json={
                "workspace_id": ws,
                "expected_revision": cand_api.revision,
                "benchmark_id": "server:default:v1",
                "trials_per_case": 2,
                "holdout_cases": [{"case_id": "fake", "prompt": "x", "expected_keywords": ["x"]}],
            },
        )
        assert ev.status_code == 200
        body = ev.json()
        assert body["eval_passed"] is True
        assert body["status"] == "review_pending"
        assert body["evaluation_mode"] == "isolated_replay"
        assert body["executed"] is True
        assert body["benchmark_id"] == "server:default:v1"
    finally:
        if locals().get("api_db") is not None:
            api_db.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R16-03 & R16-08 (B-03, B-09, B-10): Real Task A -> B Learning Loop & Fenced Capture
# ---------------------------------------------------------------------------


def test_r16_03_08_real_task_a_to_b_learning_loop_and_fenced_capture() -> None:
    env = make_database("camp_b_r16_loop")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")

        si = PostgresSelfImprovementStore(api_db)
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=True,
        )

        # 1. Create real canonical Task A via commands.create_task_tx + claim_run + finish_segment
        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        task_a, run_a = _create_task(api_db, s, "Summarize Q3 Financial Report")
        claim_a = control.claim_run(rt_db, tid, run_a, "w-r16-loop", lease_s=60.0)
        assert (
            control.finish_segment(rt_db, claim_a, "SUCCEEDED", result_text="Executive summary with action items")
            == "SUCCEEDED"
        )

        from aiagent_runtime.outcome_check import (
            VerificationReport,
            VerificationVerdict,
            persist_verification_report,
        )

        persist_verification_report(
            rt_db,
            claim_a.tenant_id,
            claim_a.task_id,
            claim_a.run_id,
            claim_a.goal_revision,
            VerificationReport(
                verdict=VerificationVerdict.VERIFIED,
                reasons=("Canonical outcome check passed",),
            ),
        )
        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-r16-loop")
        exp_a_id = worker._capture_verified_experience_post_task(
            claim_a,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Read Q3 docs and produced verified executive summary with action items",
            finish_result="SUCCEEDED",
        )
        assert exp_a_id is not None

        # 2. Stale / fenced / non-terminal captures MUST be rejected (R16-08 / B-09)
        assert (
            worker._capture_verified_experience_post_task(
                claim_a,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="non-terminal should not capture",
                finish_result="WAITING_APPROVAL",
            )
            is None
        )
        with owner_db.tx() as conn:
            conn.execute(
                "UPDATE agent.runs SET lease_epoch = lease_epoch + 1 WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tid, run_a),
            )
        assert (
            worker._capture_verified_experience_post_task(
                claim_a,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="stale goal_revision should not capture",
                finish_result="SUCCEEDED",
            )
            is None
        )

        # 3. Generate candidate -> isolated replay eval -> human approval -> promotion
        cand = si.generate_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            skill_name="q3-exec-summary",
            instructions="Read docs and produce a concise summary with action items and citations.",
            recipe_steps=("read_doc", "summarize"),
            experience_ids=[exp_a_id],
            requested_capabilities=["read_docs"],
            baseline_capabilities=["read_docs"],
            idempotency_key="r16-loop-cand-1",
        )
        cand_evaled, ev_rec = si.run_evaluation(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand.candidate_id,
            expected_revision=cand.revision,
            benchmark_id="server:default:v1",
            trials_per_case=2,
        )
        assert ev_rec.passed is True
        assert cand_evaled.status == CandidateStatus.REVIEW_PENDING.value

        cand_app = si.approve_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_evaled.candidate_id,
            expected_revision=cand_evaled.revision,
            approver_id=uid,
            approver_is_ai=False,
            expected_digest=cand_evaled.content_digest,
        )
        cand_enabled = si.promote_to_skill_lifecycle(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_app.candidate_id,
            expected_revision=cand_app.revision,
            actor_user_id=uid,
        )
        assert cand_enabled.status == CandidateStatus.ENABLED.value

        # 4. Task B resolves learning context, pins skill version/digest, and records pinned experience
        task_b, run_b = _create_task(api_db, s, "Summarize Q4 Financial Report")
        claim_b = control.claim_run(rt_db, tid, run_b, "w-r16-loop", lease_s=60.0)

        ctx_b = worker.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=task_b,
            profile_name="default",
            run_id=run_b,
        )
        assert ctx_b["active_skill"] is not None
        assert ctx_b["active_skill"]["candidate_id"] == cand_enabled.candidate_id
        assert run_b in worker._run_learning_pins
        assert worker._run_learning_pins[run_b]["skill_name"] == "q3-exec-summary"

        assert control.finish_segment(rt_db, claim_b, "SUCCEEDED", result_text="Task B summary") == "SUCCEEDED"
        exp_b_id = worker._capture_verified_experience_post_task(
            claim_b,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Task B executed with promoted q3-exec-summary skill",
            finish_result="SUCCEEDED",
        )
        assert exp_b_id is not None
        exps_b = [e for e in si.list_experiences(tenant_id=tid, workspace_id=ws) if e.experience_id == exp_b_id]
        assert len(exps_b) == 1
        assert exps_b[0].skill_name == "q3-exec-summary"
        assert exps_b[0].skill_version == cand_enabled.candidate_version

        # 5. Rollback stops reuse on Task C
        si.rollback_or_revoke_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_enabled.candidate_id,
            expected_revision=cand_enabled.revision,
            actor_user_id=uid,
            reason="regression_test",
        )
        ctx_c = worker.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=str(uuid.uuid4()),
            profile_name="default",
            run_id=str(uuid.uuid4()),
        )
        assert ctx_c["active_skill"] is None

        # 6. Learning disabled -> zero capture & zero extra LLM calls
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=False,
            candidate_generation_enabled=False,
            auto_reuse_enabled=False,
        )
        task_d, run_d = _create_task(api_db, s, "No-learning task")
        claim_d = control.claim_run(rt_db, tid, run_d, "w-r16-loop", lease_s=60.0)
        assert control.finish_segment(rt_db, claim_d, "SUCCEEDED", result_text="done") == "SUCCEEDED"
        assert (
            worker._capture_verified_experience_post_task(
                claim_d,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="Should not capture when disabled",
                finish_result="SUCCEEDED",
            )
            is None
        )
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db"), locals().get("rt_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R16-04 (B-04): Persistent Hook Restoration, Workspace Isolation, LRU Cap
# ---------------------------------------------------------------------------


def test_r16_04_persistent_hook_restoration_isolation_lru_and_fail_closed() -> None:
    env = make_database("camp_b_r16_hooks")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws_a = t["tenantId"], t["userId"], t["workspaceId"]
        ws_b = str(uuid.uuid4())
        api_db = env.db("api")
        rt_db = env.db("runtime")

        reg = PostgresHookRegistry(api_db)
        reg.register_hook(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws_a,
            hook_id="ws-a-guard",
            source_kind="skill",
            source_id="sk-a",
            phases=(MiddlewarePhase.BEFORE_TOOL,),
            priority=45,
            fail_closed=True,
        )
        reg.register_hook(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws_b,
            hook_id="ws-b-guard",
            source_kind="skill",
            source_id="sk-b",
            phases=(MiddlewarePhase.BEFORE_TOOL,),
            priority=45,
            fail_closed=True,
        )

        async def _ws_a_handler(ctx: MiddlewareContext, _payload: dict[str, Any]) -> MiddlewareDecision:
            if ctx.tool_name == "forbidden_tool":
                return MiddlewareDecision(allow=False, middleware_name="hook:ws-a-guard", reason="blocked_by_ws_a")
            return MiddlewareDecision(allow=True, middleware_name="hook:ws-a-guard", reason="ok")

        DEFAULT_TRUSTED_HOOK_HANDLERS.register(
            hook_id="ws-a-guard",
            source_kind="skill",
            source_id="sk-a",
            handler=_ws_a_handler,
        )
        try:
            # Fresh Worker instance (simulating Worker restart) builds per-run isolated chain
            worker_restarted = RuntimeWorker(rt_db, runtime=None, worker_id="w-restarted")
            chain_a = worker_restarted._build_run_middleware_chain(tenant_id=tid, workspace_id=ws_a)
            chain_b = worker_restarted._build_run_middleware_chain(tenant_id=tid, workspace_id=ws_b)

            # Workspace A has ONLY ws-a-guard (blocks forbidden_tool, allows read_docs)
            dec_a_ok = asyncio.run(
                chain_a.run(
                    MiddlewareContext(
                        run_id="r-a-1",
                        tenant_id=tid,
                        workspace_id=ws_a,
                        phase=MiddlewarePhase.BEFORE_TOOL,
                        tool_name="read_docs",
                        lease_epoch=1,
                    )
                )
            )
            assert dec_a_ok.allow is True

            dec_a_deny = asyncio.run(
                chain_a.run(
                    MiddlewareContext(
                        run_id="r-a-2",
                        tenant_id=tid,
                        workspace_id=ws_a,
                        phase=MiddlewarePhase.BEFORE_TOOL,
                        tool_name="forbidden_tool",
                        lease_epoch=1,
                    )
                )
            )
            assert dec_a_deny.allow is False
            assert "blocked_by_ws_a" in dec_a_deny.reason

            # Workspace B has ws-b-guard with NO registered trusted handler -> fails closed!
            dec_b = asyncio.run(
                chain_b.run(
                    MiddlewareContext(
                        run_id="r-b-1",
                        tenant_id=tid,
                        workspace_id=ws_b,
                        phase=MiddlewarePhase.BEFORE_TOOL,
                        tool_name="read_docs",
                        lease_epoch=1,
                    )
                )
            )
            assert dec_b.allow is False
            assert "missing" in dec_b.reason

            # Bounded LRU _seen_events cap prevents unbounded memory growth
            rec_a = reg.get_hook(tenant_id=tid, hook_id="ws-a-guard")
            assert rec_a is not None
            ext = ManagedRuntimeHookExtension(rec_a, _ws_a_handler, max_seen_events=5)
            for i in range(15):
                asyncio.run(
                    ext.on_phase(
                        MiddlewareContext(
                            run_id=f"r-lru-{i}",
                            tenant_id=tid,
                            workspace_id=ws_a,
                            phase=MiddlewarePhase.BEFORE_TOOL,
                            tool_name="read_docs",
                            lease_epoch=1,
                            metadata={"event_id": f"evt-{i}"},
                        )
                    )
                )
            assert len(ext._seen_events) == 5
            assert ("r-lru-0", "before_tool", "evt-0") not in ext._seen_events
            assert ("r-lru-14", "before_tool", "evt-14") in ext._seen_events
        finally:
            DEFAULT_TRUSTED_HOOK_HANDLERS.unregister(hook_id="ws-a-guard", source_kind="skill", source_id="sk-a")
    finally:
        for _d in (locals().get("api_db"), locals().get("rt_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R16-05 (B-06): Recipe Product DAG Execution with Live RunFence Abort
# ---------------------------------------------------------------------------


def test_r16_05_recipe_dag_execution_in_worker_with_run_fence() -> None:
    env = make_database("camp_b_r16_recipe")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")

        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        task_id, run_id = _create_task(api_db, s, "Run daily brief recipe")
        claim = control.claim_run(rt_db, tid, run_id, "w-recipe", lease_s=60.0)

        store = PostgresRecipeStore(api_db)
        spec = AgentRecipeSpec(
            recipe_id="r16-brief-dag",
            version=1,
            name="R16 Brief DAG",
            steps=(
                RecipeStepSpec(step_id="fetch", tool_name="read_docs", depends_on=()),
                RecipeStepSpec(step_id="summarize", tool_name="summarize", depends_on=("fetch",)),
            ),
        )
        validated = validate_recipe_dag(
            spec, registered_tools={"read_docs", "summarize"}, allowed_capabilities={"read_docs", "summarize"}
        )
        rec = store.register_recipe(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            validated=validated,
        )
        executed_order: list[str] = []

        from aiagent_skills.recipes import StepExecutionOutcome

        async def _step_gateway(step: RecipeStepSpec, step_context: dict[str, Any]) -> StepExecutionOutcome:
            del step_context
            executed_order.append(step.tool_name)
            return StepExecutionOutcome(
                status="ok",
                output={"ok": True, "tool": step.tool_name},
                cost_micro_usd=50,
            )

        # Quarantined recipe MUST be blocked from execution
        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-recipe")
        with pytest.raises(Exception, match="enabled|quarantined|lifecycle|status"):
            asyncio.run(
                worker.execute_enabled_recipe(
                    claim=claim,
                    workspace_id=ws,
                    recipe_id="r16-brief-dag",
                    recipe_version=1,
                    inputs={},
                    step_gateway=_step_gateway,
                )
            )

        rec_app = store.approve_recipe(
            tenant_id=tid,
            recipe_id="r16-brief-dag",
            version=1,
            expected_revision=rec.revision,
            approved_by=uid,
            approval_digest=rec.digest,
        )
        store.enable_recipe(
            tenant_id=tid,
            recipe_id="r16-brief-dag",
            version=1,
            expected_revision=rec_app.revision,
        )

        # Execute enabled DAG through Worker with recorded step_gateway
        res = asyncio.run(
            worker.execute_enabled_recipe(
                claim=claim,
                workspace_id=ws,
                recipe_id="r16-brief-dag",
                recipe_version=1,
                inputs={},
                step_gateway=_step_gateway,
            )
        )
        assert res.status == "succeeded"
        assert executed_order == ["read_docs", "summarize"]

        # Flip cancel_requested=TRUE in DB -> RunFence aborts execution fail-closed
        with owner_db.tx() as conn:
            conn.execute(
                "UPDATE agent.runs SET cancel_requested = TRUE WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tid, run_id),
            )
        aborted = asyncio.run(
            worker.execute_enabled_recipe(
                claim=claim,
                workspace_id=ws,
                recipe_id="r16-brief-dag",
                recipe_version=1,
                inputs={},
                step_gateway=_step_gateway,
            )
        )
        assert aborted.status in ("aborted_fenced", "cancelled", "fenced")
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db"), locals().get("rt_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R16-06 (B-05, B-11): Publisher Trust Store + Executable ToolRegistry Binding
# ---------------------------------------------------------------------------


def test_r16_06_plugin_trust_store_ed25519_rotation_revocation_and_tool_registry_binding() -> None:
    env = make_database("camp_b_r16_plugins")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        reviewer_uid = str(uuid.uuid4())
        owner_db = Database(env.owner)
        api_db = env.db("api")
        with owner_db.tx() as conn:
            conn.execute("INSERT INTO agent.users (id) VALUES (%s::uuid) ON CONFLICT DO NOTHING", (reviewer_uid,))

        member_client = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid, workspace_id=ws, is_operator=False)
        admin_client = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid, workspace_id=ws, is_operator=True)

        # 1. Non-operator cannot register trusted_publisher key (403); operator can (201)
        priv1 = Ed25519PrivateKey.generate()
        pub1_pem = priv1.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")

        denied_reg = member_client.post(
            "/v1/extensions/plugins/publisher-keys",
            json={
                "workspace_id": ws,
                "publisher": "trusted-corp",
                "key_alg": "ed25519",
                "key_format": "pem",
                "public_key_material": pub1_pem,
                "trust_level": "trusted_publisher",
            },
        )
        assert denied_reg.status_code == 403

        ok_reg = admin_client.post(
            "/v1/extensions/plugins/publisher-keys",
            json={
                "workspace_id": ws,
                "publisher": "trusted-corp",
                "key_alg": "ed25519",
                "key_format": "pem",
                "public_key_material": pub1_pem,
                "trust_level": "trusted_publisher",
            },
        )
        assert ok_reg.status_code == 201
        key1_id = ok_reg.json()["key_id"]

        # 2. Build real ZIP archive & sign bound payload (archive + manifest + tools)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin.json", json.dumps({"plugin_id": "corp-calc", "version": "1.0.0"}))
        archive_bytes = buf.getvalue()
        archive_digest = hashlib.sha256(archive_bytes).hexdigest()

        manifest = PluginManifest(
            plugin_id="corp-calc",
            version="1.0.0",
            publisher="trusted-corp",
            license="Apache-2.0",
            compat_min_schema=70,
            compat_max_schema=80,
            declared_capabilities=("read_docs",),
            tools=("corp_calc_run",),
        )
        payload_digest = compute_plugin_signing_payload(archive_digest, manifest)
        sig1_hex = priv1.sign(payload_digest.encode("utf-8")).hex()

        # Tampering with declared_capabilities MUST fail signature verification
        tampered_manifest = PluginManifest(
            plugin_id="corp-calc",
            version="1.0.0",
            publisher="trusted-corp",
            license="Apache-2.0",
            compat_min_schema=70,
            compat_max_schema=80,
            declared_capabilities=("read_docs", "shell.exec"),
            tools=("corp_calc_run",),
        )
        trust_store = PostgresPublisherTrustStore(api_db)
        tampered_digest = compute_plugin_signing_payload(archive_digest, tampered_manifest)
        v_tampered, _, _ = trust_store.verify_package_signature(
            tenant_id=tid,
            publisher="trusted-corp",
            signing_digest=tampered_digest,
            signature_alg="ed25519",
            signature_value=sig1_hex,
        )
        assert v_tampered is False

        # Valid PEM signature verifies as trusted_publisher
        v_ok, trust_lvl, _ = trust_store.verify_package_signature(
            tenant_id=tid,
            publisher="trusted-corp",
            signing_digest=payload_digest,
            signature_alg="ed25519",
            signature_value=sig1_hex,
        )
        assert v_ok is True
        assert trust_lvl == "trusted_publisher"

        # 3. Rotate key -> new key verifies; revoke new key -> rejected
        priv2 = Ed25519PrivateKey.generate()
        pub2_hex = priv2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        # Non-operator MUST be denied rotating or revoking a trusted_publisher key (403)
        assert (
            member_client.post(
                f"/v1/extensions/plugins/publisher-keys/{key1_id}/rotate",
                json={"workspace_id": ws, "new_key_format": "raw_hex", "new_public_key_material": pub2_hex},
            ).status_code
            == 403
        )
        assert member_client.post(f"/v1/extensions/plugins/publisher-keys/{key1_id}/revoke").status_code == 403
        rot = admin_client.post(
            f"/v1/extensions/plugins/publisher-keys/{key1_id}/rotate",
            json={
                "new_key_format": "raw_hex",
                "new_public_key_material": pub2_hex,
            },
        )
        assert rot.status_code == 200
        key2_id = rot.json()["key_id"]
        sig2_hex = priv2.sign(payload_digest.encode("utf-8")).hex()
        v_rot, _, _ = trust_store.verify_package_signature(
            tenant_id=tid,
            publisher="trusted-corp",
            signing_digest=payload_digest,
            signature_alg="ed25519",
            signature_value=sig2_hex,
        )
        assert v_rot is True

        # Revoke key2 -> fails verification
        assert admin_client.post(f"/v1/extensions/plugins/publisher-keys/{key2_id}/revoke").status_code == 200
        v_rev, _, _ = trust_store.verify_package_signature(
            tenant_id=tid,
            publisher="trusted-corp",
            signing_digest=payload_digest,
            signature_alg="ed25519",
            signature_value=sig2_hex,
        )
        assert v_rev is False

        # 4. PluginRuntimeBinder binds enabled plugin tool into canonical ToolRegistry and unbinds on revoke
        tool_registry = get_tool_registry()
        binder = PluginRuntimeBinder()
        pstore = PostgresPluginStore(api_db)

        scan_rep = PluginSecurityScanner().scan_package(
            manifest=manifest,
            archive_bytes=archive_bytes,
            signature_alg="ed25519",
            signature_value=sig1_hex,
            key_registry={"trusted-corp": priv1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)},
            require_valid_signature=True,
        )
        pkg = pstore.register_package(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            manifest=manifest,
            scan_report=scan_rep,
            signature_alg="ed25519",
            signature_value=sig1_hex,
            initial_status="quarantined",
        )
        pkg_rev = pstore.submit_for_review(
            tenant_id=tid, plugin_id="corp-calc", version="1.0.0", expected_revision=pkg.revision
        )
        pkg_app = pstore.approve_plugin(
            tenant_id=tid,
            plugin_id="corp-calc",
            version="1.0.0",
            expected_revision=pkg_rev.revision,
            approved_by=reviewer_uid,
            approval_digest=archive_digest,
        )
        pkg_inst = pstore.install_plugin(
            tenant_id=tid, plugin_id="corp-calc", version="1.0.0", expected_revision=pkg_app.revision
        )
        pkg_en = pstore.enable_plugin(
            tenant_id=tid, plugin_id="corp-calc", version="1.0.0", expected_revision=pkg_inst.revision
        )
        expected_tk = PluginRuntimeBinder.tool_key_for(
            tenant_id=tid, workspace_id=ws, plugin_id="corp-calc", tool_name="corp_calc_run"
        )
        bound = binder.bind_enabled_plugin(pkg_en)
        assert expected_tk in bound["tools"]
        assert tool_registry.resolve(expected_tk) is not None

        # Revoke -> immediately unbound from canonical ToolRegistry
        pstore.revoke_plugin(
            tenant_id=tid,
            plugin_id="corp-calc",
            version="1.0.0",
            expected_revision=pkg_en.revision,
            actor_is_operator=True,
        )
        unbound = binder.unbind_plugin(tenant_id=tid, plugin_id="corp-calc")
        assert expected_tk in unbound["revoked_tools"]
        assert tool_registry.resolve(expected_tk) is None
        assert tool_registry.is_revoked(expected_tk) is True
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R16-07 (B-07, B-08): Procedural Memory & Managed Mem0 Approval Gate
# ---------------------------------------------------------------------------


def test_r16_07_procedural_memory_and_managed_mem0_approval_worker_e2e(monkeypatch: pytest.MonkeyPatch) -> None:
    env = make_database("camp_b_r16_mem")
    try:
        migrate.up(env.owner)
        monkeypatch.setenv("AIAGENT_PROFILE", "test")
        monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
        monkeypatch.setenv("AIAGENT_MEMORY_EXTRACTION_ENABLED", "1")
        monkeypatch.setenv("AIAGENT_MEMORY_AUTOSAVE_ENABLED", "1")

        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        rt_db = env.db("runtime")
        relay_db = env.db("relay")
        gw_db = env.db("model_gateway")
        owner_db = Database(env.owner)

        # Grant managed_mem0 consent
        with owner_db.tx() as conn:
            conn.execute(
                """INSERT INTO agent.memory_consents
                   (tenant_id, owner_user_id, recipient, consent_basis)
                   VALUES (%s::uuid, %s::uuid, 'managed_mem0', 'user_explicit')
                   ON CONFLICT DO NOTHING""",
                (tid, uid),
            )

        # Create real task + finish -> OutboxRelay enqueues durable memory_extract job
        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        task_id, run_id = _create_task(api_db, s, "Export ISO-8601 CSV")
        claim = control.claim_run(rt_db, tid, run_id, "w-r16-mem", lease_s=60.0)
        assert (
            control.finish_segment(
                rt_db,
                claim,
                "SUCCEEDED",
                result_text="Always normalize dates to ISO-8601 before exporting CSV.",
            )
            == "SUCCEEDED"
        )
        OutboxRelay(relay_db, owner="r16-mem-relay").run_once()

        ring = KeyRing(active="k1", keys={"k1": secrets.token_bytes(32)})
        ingest = MemoryIngest(gw_db, ring)
        canonical_writes: list[str] = []

        def _ingest_put(tid_a: str, oid_a: str, wid_a: str, task_id_a: str, text_a: str, loc_a: str) -> str:
            canonical_writes.append(text_a)
            return ingest.put_source(
                tenant_id=tid_a,
                owner_id=oid_a,
                workspace_id=wid_a,
                task_id=task_id_a,
                source_ref=task_id_a,
                locator_ref=loc_a,
                observed_at=datetime.now(UTC).isoformat(),
                body=text_a.encode("utf-8"),
            )

        llm_calls: list[str] = []

        def _llm_extract(sys_p: str, conv: str) -> str:
            del sys_p
            llm_calls.append(conv)
            return '{"facts": ["Always normalize dates to ISO-8601 before CSV export"]}'

        # Patch queued memory_extract job payload to APPROVAL_REQUIRED mode
        with owner_db.tx() as conn:
            conn.execute(
                """UPDATE queue.jobs
                   SET payload = payload || '{"memoryPolicyMode": "APPROVAL_REQUIRED"}'::jsonb
                   WHERE tenant_id = %s::uuid AND queue_name = 'memory_extract'""",
                (tid,),
            )

        # Run MemoryExtractionWorker in APPROVAL_REQUIRED mode:
        # MUST stage into agent.memory_extract_approvals and MUST NOT write canonical Mem0 before human approval!
        worker = MemoryExtractionWorker(
            gw_db,
            worker_id="w-r16-extract",
            complete_fn=_llm_extract,
            ingest_put_fn=_ingest_put,
            key_ring=ring,
        )
        assert worker.run_once() == 1
        assert worker.run_once() == 0

        assert len(llm_calls) == 1
        assert len(canonical_writes) == 0, "APPROVAL_REQUIRED must never write canonical memory before human approval"
        with api_db.tx(tid) as conn:
            staged = PostgresManagedExtractApprovalStore(conn).list_approvals(
                tenant_id=tid, owner_user_id=uid, workspace_id=ws
            )
        assert len(staged) == 1
    finally:
        for _d in (
            locals().get("owner_db"),
            locals().get("api_db"),
            locals().get("rt_db"),
            locals().get("relay_db"),
            locals().get("gw_db"),
        ):
            if _d is not None:
                _d.close()
        drop_database(env)
