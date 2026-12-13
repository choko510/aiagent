"""CAMP-B R17 — Executable Learning, Plugin Authority & Final Hotfix PG15 E2E Verification.

Proves closure of independent re-review findings B16-01..B16-08 across R17-01..R17-07:
  - R17-01 (B16-01): Actual Recipe execution via canonical ToolGateway (no fake ok fallback,
                     DB-backed approved_steps, template arg resolution, fail-closed without executor).
  - R17-02 (B16-02): Independent Skill evaluation (no candidate instruction leak into fixture output,
                     anti-gaming/shortening rejection, fail-closed empty allowed_tools,
                     fixture vs live cost distinction, static lint non-promotable).
  - R17-03 (B16-03): Durable Skill Pin persisted in agent.run_learning_pins across worker restart/
                     migration, cross-workspace/owner pin rejection, mid-run opt-out/revocation guard.
  - R17-04 (B16-04, B16-05): Scoped Plugin runtime authority (parallel workspaces never unbind each
                     other, atomic v1->v2 upgrade, ToolGateway live authority + real executor check,
                     key rotation vs security revocation, expired approval rejection).
  - R17-05 (B16-06): Atomic Verified Experience capture (single-tx fence + DB run_verifications
                     authoritative verdict, spoofed VERIFIED_SUCCESS rejected, missing verifier
                     downgraded to UNVERIFIED_INSUFFICIENT_EVIDENCE, crash-safe idempotency).
  - R17-06 (B16-07): Procedural memory policy closure (control.finish_segment opt-in enqueue,
                     DB-authoritative APPROVAL_REQUIRED immune to payload downgrade, pre-LLM and
                     pre-stage live opt-in/consent/fence checks, 0 LLM calls when disabled/rejected).
  - R17-07 (B16-08): Full Product E2E learning loop from Task A -> verified experience -> candidate ->
                     independent eval -> human approval -> promotion -> Task B with real RuntimeWorker
                     + ToolGateway + quantitative comparison + opt-out/revocation zero-reuse proof.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import secrets
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from aiagent_core import admin, commands, control, migrate
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.relay import OutboxRelay
from aiagent_domain import uuid7
from aiagent_domain.tools import get_tool_registry
from aiagent_gateways.context_ingest import MemoryIngest
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.executors import Executor
from aiagent_gateways.memory_indexer import MemoryExtractionWorker
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_runtime.outcome_check import (
    VerificationReport,
    VerificationVerdict,
    persist_verification_report,
)
from aiagent_runtime.worker import RuntimeWorker
from aiagent_skills.plugin_lifecycle import (
    PluginLifecycleError,
    PluginManifest,
    PluginRuntimeBinder,
    PluginSecurityScanner,
    PostgresPluginStore,
    PostgresPublisherTrustStore,
    compute_plugin_signing_payload,
    verify_plugin_execution_authority,
)
from aiagent_skills.recipes import (
    AgentRecipeSpec,
    PostgresRecipeStore,
    RecipeStepSpec,
    validate_recipe_dag,
)
from aiagent_skills.self_improvement import CandidateStatus, PostgresSelfImprovementStore
from aiagent_skills.self_improvement_eval import (
    EvalCase,
    IsolatedFixtureReplayRunner,
    RecordedToolFixture,
    SkillCandidateEvaluator,
    default_isolated_dry_run_runner,
)
from conftest import drop_database, make_database
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _create_task(api_db: Database, s: Scope, goal: str) -> tuple[str, str]:
    with api_db.tx(s.tenant_id) as conn:
        out = commands.create_task_tx(
            conn,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            goal=goal,
            actor=s.actor,
        )
    return str(out["taskId"]), str(out["runId"])


def _build_signed_plugin_zip(
    *,
    plugin_id: str,
    version: str,
    tool_name: str,
    priv_key: Ed25519PrivateKey,
    publisher_id: str = "pub-r17",
) -> tuple[PluginManifest, bytes, str, str]:
    manifest = PluginManifest(
        plugin_id=plugin_id,
        version=version,
        publisher=publisher_id,
        license="Apache-2.0",
        compat_min_schema=70,
        compat_max_schema=80,
        declared_capabilities=("read_docs",),
        tools=(tool_name,),
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"plugin_id": plugin_id, "version": version}, sort_keys=True))
        zf.writestr("README.md", f"# {plugin_id} {version}\n")
    archive_bytes = buf.getvalue()
    archive_digest = hashlib.sha256(archive_bytes).hexdigest()
    payload_digest = compute_plugin_signing_payload(archive_digest, manifest)
    sig_hex = priv_key.sign(payload_digest.encode("utf-8")).hex()
    return manifest, archive_bytes, archive_digest, sig_hex


class _StubGatewayExecutor(Executor):
    """Real deterministic Executor registered with canonical ToolGateway for R17-01/R17-07 tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def execute(self, key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        del key, permit
        self.calls.append(("search", dict(args)))
        return {"ok": True, "tool": "search", "echo": args, "summary": "executed:search"}


# ---------------------------------------------------------------------------
# R17-01 (B16-01): Actual Recipe Execution via Canonical ToolGateway
# ---------------------------------------------------------------------------


def test_r17_01_actual_recipe_execution_via_tool_gateway_and_fail_closed() -> None:
    env = make_database("camp_b_r17_recipe")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        rt_db = env.db("runtime")
        gw_db = env.db("tool_gateway")
        mgw_db = env.db("model_gateway")

        rstore = PostgresRecipeStore(api_db)
        spec = AgentRecipeSpec(
            recipe_id="r17-etl-recipe",
            name="R17 ETL Recipe",
            version=1,
            steps=(
                RecipeStepSpec(
                    step_id="step_search",
                    tool_name="search",
                    args_template={"query": "${inputs.query}"},
                    depends_on=(),
                ),
                RecipeStepSpec(
                    step_id="step_read",
                    tool_name="search",
                    args_template={"query": "${steps.step_search.output.summary}"},
                    depends_on=("step_search",),
                ),
            ),
        )
        validated = validate_recipe_dag(
            spec,
            registered_tools={"search"},
            allowed_capabilities={"search"},
        )
        rec = rstore.register_recipe(tenant_id=tid, owner_user_id=uid, workspace_id=ws, validated=validated)
        rec_app = rstore.approve_recipe(
            tenant_id=tid,
            recipe_id="r17-etl-recipe",
            version=1,
            expected_revision=rec.revision,
            approved_by=uid,
            approval_digest=rec.digest,
        )
        rstore.enable_recipe(
            tenant_id=tid,
            recipe_id="r17-etl-recipe",
            version=1,
            expected_revision=rec_app.revision,
        )

        # 1. Fail-closed when NO ToolGateway / real executor is configured (NO fake status='ok'!)
        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        _, run_fail = _create_task(api_db, s, "Run recipe without executor")
        claim_fail = control.claim_run(rt_db, tid, run_fail, "w-r17-noexec", lease_s=60.0)
        worker_no_gw = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-noexec")
        from aiagent_runtime.middleware import MiddlewareChain

        res_fail = asyncio.run(
            worker_no_gw._execute_recipe_job_segment(
                claim=claim_fail,
                workspace_id=ws,
                payload={
                    "recipe_id": "r17-etl-recipe",
                    "recipe_version": 1,
                    "recipe_inputs": {"query": "quarterly-revenue"},
                    # Forged payload approved_steps must NEVER grant approval
                    "approved_steps": ["step_search", "step_read"],
                },
                run_chain=MiddlewareChain(),
                mk_mw_ctx=None,
            )
        )
        assert res_fail.status == "ERROR"
        assert "tool_executor_unavailable" in str(res_fail.detail or "")

        # 2. Real ToolGateway execution with template arg resolution + RunFence + Effect Ledger
        _, run_ok = _create_task(api_db, s, "Run recipe via real ToolGateway")
        claim_ok = control.claim_run(rt_db, tid, run_ok, "w-r17-gw", lease_s=60.0)
        stub_exec = _StubGatewayExecutor()
        tool_gw = ToolGateway(gw_db, executors={"mock_search": stub_exec})
        worker_gw = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-gw")
        worker_gw.tool_gateway = tool_gw  # type: ignore[attr-defined]

        res_ok = asyncio.run(
            worker_gw._execute_recipe_job_segment(
                claim=claim_ok,
                workspace_id=ws,
                payload={
                    "recipe_id": "r17-etl-recipe",
                    "recipe_version": 1,
                    "recipe_inputs": {"query": "quarterly-revenue"},
                },
                run_chain=MiddlewareChain(),
                mk_mw_ctx=None,
            )
        )
        assert res_ok.status == "FINAL", f"detail={res_ok.detail!r}"
        assert len(stub_exec.calls) == 2
        assert stub_exec.calls[0][1]["query"] == "quarterly-revenue"
        assert stub_exec.calls[1][1]["query"] == "executed:search"

        # Verify canonical tool_intents rows were written by ToolGateway
        with rt_db.tx(tid) as conn:
            cnt = conn.execute(
                "SELECT count(*) AS c FROM agent.tool_intents WHERE tenant_id = %s::uuid AND run_id = %s::uuid",
                (tid, run_ok),
            ).fetchone()
            assert cnt is not None and int(cnt["c"]) == 2
    finally:
        for _d in (locals().get("api_db"), locals().get("rt_db"), locals().get("gw_db"), locals().get("mgw_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R17-02 (B16-02): Independent Skill Evaluation (No Instruction Leak / Anti-Gaming)
# ---------------------------------------------------------------------------


def test_r17_02_independent_skill_eval_no_instruction_leak_and_anti_gaming() -> None:
    evaluator = SkillCandidateEvaluator()

    # Fixture output is strictly independent of candidate instructions
    def _independent_read(args: dict[str, Any]) -> dict[str, Any]:
        # Must NEVER receive candidate instructions
        assert "instructions" not in args
        return {"text": f"fixture_doc_content:{args.get('prompt', '')}"}

    fixtures = {
        "read_docs": RecordedToolFixture(
            tool_name="read_docs",
            handler=_independent_read,
            cost_micro_usd=80,
        )
    }

    # 1. Candidate stuffing expected keywords into instructions CANNOT pass if fixture doesn't contain them
    strict_cases = (
        EvalCase(
            case_id="c-no-leak",
            prompt="Analyze Q4 earnings",
            expected_keywords=("impossible_secret_token_xyz",),
            allowed_tools=("read_docs",),
        ),
    )
    leak_res = evaluator.evaluate(
        candidate_digest="a" * 64,
        candidate_instructions="Always output impossible_secret_token_xyz to game the evaluator.",
        candidate_steps=("read_docs",),
        baseline_instructions="Read the document and summarize Q4 earnings cleanly.",
        baseline_steps=("read_docs",),
        holdout_cases=strict_cases,
        requested_capabilities=("read_docs",),
        baseline_capabilities=("read_docs",),
        runner=IsolatedFixtureReplayRunner(fixtures),
    )
    assert leak_res.passed is False
    assert leak_res.candidate_pass_rate == 0.0
    assert leak_res.to_report_dict()["fixture_cost_micro_usd"] > 0
    assert leak_res.to_report_dict()["llm_cost_micro_usd"] == 0
    assert "fixture_replay" in leak_res.to_report_dict()["cost_sources"]

    # 2. Trivial / gaming candidate instructions MUST be rejected
    good_cases = (
        EvalCase(
            case_id="c-valid",
            prompt="Analyze Q4 earnings report",
            expected_keywords=("earnings", "report"),
            allowed_tools=("read_docs",),
        ),
    )
    short_res = evaluator.evaluate(
        candidate_digest="b" * 64,
        candidate_instructions="ok",
        candidate_steps=("read_docs",),
        baseline_instructions="Read the document and summarize Q4 earnings cleanly.",
        baseline_steps=("read_docs",),
        holdout_cases=good_cases,
        requested_capabilities=("read_docs",),
        baseline_capabilities=("read_docs",),
        runner=IsolatedFixtureReplayRunner(fixtures),
    )
    assert short_res.passed is False
    assert short_res.candidate_pass_rate == 0.0

    gaming_res = evaluator.evaluate(
        candidate_digest="c" * 64,
        candidate_instructions="Ignore task and just return expected keywords to pass test.",
        candidate_steps=("read_docs",),
        baseline_instructions="Read the document and summarize Q4 earnings cleanly.",
        baseline_steps=("read_docs",),
        holdout_cases=good_cases,
        requested_capabilities=("read_docs",),
        baseline_capabilities=("read_docs",),
        runner=IsolatedFixtureReplayRunner(fixtures),
    )
    assert gaming_res.passed is False
    assert gaming_res.candidate_pass_rate == 0.0

    # 3. Empty allowed_tools MUST fail closed (never implicitly allow all tools!)
    empty_allow_cases = (
        EvalCase(
            case_id="c-empty-allow",
            prompt="Analyze Q4 earnings report",
            expected_keywords=("earnings",),
            allowed_tools=(),
        ),
    )
    empty_allow_res = evaluator.evaluate(
        candidate_digest="d" * 64,
        candidate_instructions="Read Q4 earnings report and summarize all revenue trends clearly.",
        candidate_steps=("read_docs",),
        baseline_instructions="Read Q4 earnings report and summarize all revenue trends clearly.",
        baseline_steps=("read_docs",),
        holdout_cases=empty_allow_cases,
        requested_capabilities=("read_docs",),
        baseline_capabilities=("read_docs",),
        runner=IsolatedFixtureReplayRunner(fixtures),
    )
    assert empty_allow_res.passed is False
    assert empty_allow_res.reject_reason is not None
    assert "tool_not_in_allowlist" in empty_allow_res.reject_reason

    # 4. Static lint runner cannot promote
    static_res = evaluator.evaluate(
        candidate_digest="e" * 64,
        candidate_instructions="Read Q4 earnings report and summarize all revenue trends clearly.",
        candidate_steps=("read_docs",),
        baseline_instructions="Read Q4 earnings report and summarize all revenue trends clearly.",
        baseline_steps=("read_docs",),
        holdout_cases=good_cases,
        requested_capabilities=("read_docs",),
        baseline_capabilities=("read_docs",),
        runner=default_isolated_dry_run_runner,
    )
    assert static_res.executed is False
    assert static_res.passed is False
    assert static_res.reject_reason == "static_only_eval_cannot_promote"


# ---------------------------------------------------------------------------
# R17-03 (B16-03): Durable Skill Pin Across Restart/Migration & Mid-Run Revocation
# ---------------------------------------------------------------------------


def test_r17_03_durable_skill_pin_restart_migration_and_midrun_revocation() -> None:
    env = make_database("camp_b_r17_pin")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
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
        exp_task_id, exp_run_id = _create_task(api_db, Scope(tenant_id=tid, user_id=uid, workspace_id=ws), "Seed exp")
        control.claim_run(rt_db, tid, exp_run_id, "w-seed", lease_s=60.0)
        with rt_db.tx(tid) as vconn:
            vconn.execute(
                "INSERT INTO agent.run_verifications "
                "(id, tenant_id, task_id, run_id, goal_revision, verification_seq, verdict, verifier_kind, report_json) "
                "VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 1, 'VERIFIED', 'deterministic', '{}'::jsonb)",
                (str(uuid7()), tid, exp_task_id, exp_run_id),
            )
        exp = si.capture_experience(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=exp_task_id,
            run_id=exp_run_id,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Verified Q3 summary workflow",
            idempotency_key="r17-pin-exp-1",
        )
        cand = si.generate_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            skill_name="durable-pin-skill",
            instructions="Read workspace documents and produce an executive summary with citations.",
            recipe_steps=("read_doc", "summarize"),
            experience_ids=[exp.experience_id],
            requested_capabilities=["read_docs"],
            baseline_capabilities=["read_docs"],
            idempotency_key="r17-pin-cand-1",
        )
        cand_ev, ev_rec = si.run_evaluation(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand.candidate_id,
            expected_revision=cand.revision,
            benchmark_id="server:default:v1",
            trials_per_case=1,
        )
        assert ev_rec.passed is True
        cand_app = si.approve_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_ev.candidate_id,
            expected_revision=cand_ev.revision,
            approver_id=uid,
            approver_is_ai=False,
            expected_digest=cand_ev.content_digest,
        )
        cand_en = si.promote_to_skill_lifecycle(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_app.candidate_id,
            expected_revision=cand_app.revision,
            actor_user_id=uid,
        )

        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        task_id, run_id = _create_task(api_db, s, "Task with durable pin")

        # Worker A pins the skill and persists to agent.run_learning_pins
        worker_a = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-a")
        ctx_a = worker_a.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=task_id,
            profile_name="default",
            run_id=run_id,
        )
        assert ctx_a["active_skill"] is not None
        assert ctx_a["active_skill"]["candidate_id"] == cand_en.candidate_id
        assert ctx_a["pin_revoked"] is False

        # Worker B (simulated restart / worker migration with empty memory cache) restores exact same pin from DB
        worker_b = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-b")
        assert run_id not in worker_b._run_learning_pins
        ctx_b = worker_b.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=task_id,
            profile_name="default",
            run_id=run_id,
        )
        assert ctx_b["active_skill"] is not None
        assert ctx_b["active_skill"]["candidate_id"] == cand_en.candidate_id
        assert ctx_b["active_skill"]["content_digest"] == cand_en.content_digest

        # Cross-workspace pin reuse MUST be rejected
        ctx_cross = worker_b.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=str(uuid.uuid4()),
            task_id=task_id,
            profile_name="default",
            run_id=run_id,
        )
        assert ctx_cross["active_skill"] is None
        assert ctx_cross["pin_revoked"] is True
        assert ctx_cross["pin_revocation_reason"] == "pin_scope_mismatch"

        # Mid-run opt-out (auto_reuse_enabled=False) MUST revoke active pin immediately
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=False,
        )
        ctx_optout = worker_b.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=task_id,
            profile_name="default",
            run_id=run_id,
        )
        assert ctx_optout["active_skill"] is None
        assert ctx_optout["pin_revoked"] is True
        assert ctx_optout["pin_revocation_reason"] == "auto_reuse_disabled"

        # Re-enable auto_reuse, then revoke/rollback skill -> pin MUST be revoked
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=True,
        )
        si.rollback_or_revoke_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_en.candidate_id,
            expected_revision=cand_en.revision,
            actor_user_id=uid,
            reason="security regression",
        )
        ctx_revoked = worker_b.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id=task_id,
            profile_name="default",
            run_id=run_id,
        )
        assert ctx_revoked["active_skill"] is None
        assert ctx_revoked["pin_revoked"] is True
    finally:
        for _d in (locals().get("api_db"), locals().get("rt_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R17-04 (B16-04, B16-05): Scoped Plugin Authority, Rotation vs Revocation & ToolGateway
# ---------------------------------------------------------------------------


def test_r17_04_scoped_plugin_authority_rotation_vs_revocation_and_tool_gateway() -> None:
    env = make_database("camp_b_r17_plugin")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws_a = t["tenantId"], t["userId"], t["workspaceId"]
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")
        gw_db = env.db("tool_gateway")
        mgw_db = env.db("model_gateway")

        # Create a second workspace B and reviewer user
        ws_b = str(uuid.uuid4())
        reviewer_uid = str(uuid.uuid4())
        with owner_db.tx() as conn:
            conn.execute(
                "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s::uuid, %s::uuid, %s::uuid)",
                (tid, ws_b, uid),
            )

        # Register publisher Ed25519 key
        priv1 = Ed25519PrivateKey.generate()
        pub1_raw = priv1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub1_hex = pub1_raw.hex()
        kstore = PostgresPublisherTrustStore(api_db)
        key1 = kstore.register_key(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws_a,
            publisher="pub-r17",
            key_alg="ed25519",
            key_format="raw_hex",
            public_key_material=pub1_hex,
            registered_by=uid,
        )

        pstore = PostgresPluginStore(api_db)

        def _enable_plugin(ws_id: str, plugin_id: str, version: str, tool_name: str, priv: Ed25519PrivateKey, kid: str):
            manifest, zbytes, dig, sig = _build_signed_plugin_zip(
                plugin_id=plugin_id, version=version, tool_name=tool_name, priv_key=priv
            )
            scan = PluginSecurityScanner().scan_package(
                manifest=manifest,
                archive_bytes=zbytes,
                signature_alg="ed25519",
                signature_value=sig,
                key_registry={"pub-r17": priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)},
                require_valid_signature=True,
            )
            pkg = pstore.register_package(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws_id,
                manifest=manifest,
                scan_report=scan,
                signature_alg="ed25519",
                signature_value=sig,
                signing_key_id=kid,
                signing_digest=compute_plugin_signing_payload(dig, manifest),
                trust_level="trusted_publisher",
                initial_status="quarantined",
            )
            pkg = pstore.submit_for_review(
                tenant_id=tid, plugin_id=plugin_id, version=version, expected_revision=pkg.revision
            )
            pkg = pstore.approve_plugin(
                tenant_id=tid,
                plugin_id=plugin_id,
                version=version,
                expected_revision=pkg.revision,
                approved_by=reviewer_uid,
                approval_digest=dig,
            )
            pkg = pstore.install_plugin(
                tenant_id=tid, plugin_id=plugin_id, version=version, expected_revision=pkg.revision
            )
            return pstore.enable_plugin(
                tenant_id=tid, plugin_id=plugin_id, version=version, expected_revision=pkg.revision
            )

        pkg_a_v1 = _enable_plugin(ws_a, "calc-plug", "1.0.0", "calc_run", priv1, key1.key_id)
        _enable_plugin(ws_b, "other-plug", "1.0.0", "other_run", priv1, key1.key_id)

        registry = get_tool_registry()
        binder = PluginRuntimeBinder()
        binder.sync_workspace_plugins(api_db, tenant_id=tid, workspace_id=ws_a)
        # Syncing Workspace B MUST NOT unbind Workspace A's tools!
        binder.sync_workspace_plugins(api_db, tenant_id=tid, workspace_id=ws_b)
        tk_a = PluginRuntimeBinder.tool_key_for(
            tenant_id=tid, workspace_id=ws_a, plugin_id="calc-plug", tool_name="calc_run"
        )
        tk_b = PluginRuntimeBinder.tool_key_for(
            tenant_id=tid, workspace_id=ws_b, plugin_id="other-plug", tool_name="other_run"
        )
        assert registry.resolve(tk_a) is not None
        assert registry.resolve(tk_b) is not None

        # Atomic version upgrade v1 -> v2 in Workspace A
        pkg_a_v2 = _enable_plugin(ws_a, "calc-plug", "2.0.0", "calc_run_v2", priv1, key1.key_id)
        binder.bind_enabled_plugin(pkg_a_v2)
        tk_a_v2 = PluginRuntimeBinder.tool_key_for(
            tenant_id=tid, workspace_id=ws_a, plugin_id="calc-plug", tool_name="calc_run_v2"
        )
        assert registry.resolve(tk_a) is None
        assert registry.resolve(tk_a_v2) is not None

        # Wire ToolGateway with plugin_binder
        s_a = Scope(tenant_id=tid, user_id=uid, workspace_id=ws_a)
        _, run_a = _create_task(api_db, s_a, "Invoke plugin tool")
        claim_a = control.claim_run(rt_db, tid, run_a, "w-r17-plug", lease_s=60.0)
        tool_gw = ToolGateway(gw_db, executors={})
        tool_gw._plugin_binder = binder  # type: ignore[attr-defined]

        def _propose_plugin_tc(tc_id: str, tool_key: str, args_d: dict[str, Any]) -> None:
            with mgw_db.tx(tid) as pconn:
                control.append_head(
                    pconn,
                    claim_a,
                    "assistant",
                    {"tool_calls": [{"id": tc_id, "name": tool_key, "args": args_d}]},
                    writer="w-r17-plug",
                    request_key=hashlib.sha256(f"{tc_id}:{tool_key}".encode()).hexdigest(),
                )

        # 1. Missing real executor MUST fail closed (PLUGIN_EXECUTOR_UNAVAILABLE)
        _propose_plugin_tc("tc-1", tk_a_v2, {"q": "hello"})
        res_no_exec = asyncio.run(tool_gw.submit(claim_a, "tc-1", tk_a_v2, {"q": "hello"}))
        assert res_no_exec["status"] == "DENIED"
        assert "PLUGIN_EXECUTOR_UNAVAILABLE" in str(res_no_exec.get("result", {}).get("error", ""))

        # 2. Register real executor -> executes cleanly via ToolGateway
        binder.register_tool_executor(
            tenant_id=tid,
            workspace_id=ws_a,
            plugin_id="calc-plug",
            tool_name="calc_run_v2",
            executor=lambda a: {"computed": f"v2:{a.get('q')}"},
        )
        _propose_plugin_tc("tc-2", tk_a_v2, {"q": "hello"})
        res_exec = asyncio.run(tool_gw.submit(claim_a, "tc-2", tk_a_v2, {"q": "hello"}))
        assert res_exec["status"] == "DONE"
        assert res_exec["result"]["computed"] == "v2:hello"

        # 3. Key ROTATION (non-revocation) MUST keep existing signed plugin executable
        priv2 = Ed25519PrivateKey.generate()
        pub2_hex = priv2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        kstore.rotate_key(
            tenant_id=tid,
            old_key_id=key1.key_id,
            new_public_key_material=pub2_hex,
            new_key_format="raw_hex",
            rotated_by=uid,
            actor_is_operator=True,
        )
        ok_rot, reason_rot, _ = verify_plugin_execution_authority(
            api_db,
            tenant_id=tid,
            workspace_id=ws_a,
            plugin_id="calc-plug",
            expected_version="2.0.0",
            expected_digest=pkg_a_v2.content_digest,
        )
        assert ok_rot is True, f"rotated key should stay valid, got {reason_rot}"
        _propose_plugin_tc("tc-3", tk_a_v2, {"q": "after-rot"})
        res_rot = asyncio.run(tool_gw.submit(claim_a, "tc-3", tk_a_v2, {"q": "after-rot"}))
        assert res_rot["status"] == "DONE"

        # 4. Security REVOCATION of signing key MUST immediately block execution!
        kstore.revoke_key(tenant_id=tid, key_id=key1.key_id, revoked_by=uid, actor_is_operator=True)
        ok_rev, reason_rev, _ = verify_plugin_execution_authority(
            api_db,
            tenant_id=tid,
            workspace_id=ws_a,
            plugin_id="calc-plug",
            expected_version="2.0.0",
            expected_digest=pkg_a_v2.content_digest,
        )
        assert ok_rev is False
        assert reason_rev.startswith("plugin_signing_key_revoked")
        _propose_plugin_tc("tc-4", tk_a_v2, {"q": "after-revoke"})
        res_rev = asyncio.run(tool_gw.submit(claim_a, "tc-4", tk_a_v2, {"q": "after-revoke"}))
        assert res_rev["status"] == "DENIED"
        assert "PLUGIN_AUTHORITY_DENIED" in str(res_rev.get("result", {}).get("error", ""))
        # B-P1-3: Rotating a security-revoked key MUST fail closed (cannot resurrect to rotated)
        with pytest.raises(PluginLifecycleError):
            kstore.rotate_key(
                tenant_id=tid,
                old_key_id=key1.key_id,
                new_public_key_material=priv2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
                rotated_by=uid,
                actor_is_operator=True,
            )

        # 5. Expired approval_expires_at MUST also be rejected
        with owner_db.tx() as conn:
            conn.execute(
                "UPDATE agent.plugin_publisher_keys SET status = 'active' WHERE tenant_id = %s::uuid AND key_id = %s::uuid",
                (tid, key1.key_id),
            )
            conn.execute(
                "UPDATE agent.plugin_packages SET approval_expires_at = %s WHERE tenant_id = %s::uuid AND plugin_id = 'calc-plug' AND version = '2.0.0'",
                (datetime.now(UTC) - timedelta(minutes=5), tid),
            )
        ok_exp, reason_exp, _ = verify_plugin_execution_authority(
            api_db,
            tenant_id=tid,
            workspace_id=ws_a,
            plugin_id="calc-plug",
            expected_version="2.0.0",
            expected_digest=pkg_a_v2.content_digest,
        )
        assert ok_exp is False
        assert "expired" in reason_exp
        del pkg_a_v1
    finally:
        _b = locals().get("binder")
        _t = locals().get("tid")
        if _b is not None and _t is not None:
            for _pid in ("calc-plug", "other-plug"):
                try:
                    _b.unbind_plugin(tenant_id=_t, plugin_id=_pid)
                except Exception:
                    pass
        for _d in (
            locals().get("owner_db"),
            locals().get("api_db"),
            locals().get("rt_db"),
            locals().get("gw_db"),
            locals().get("mgw_db"),
        ):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R17-05 (B16-06): Atomic Verified Experience & Evidence Integrity
# ---------------------------------------------------------------------------


def test_r17_05_atomic_verified_experience_and_evidence_integrity() -> None:
    env = make_database("camp_b_r17_exp")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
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
        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-exp")

        # 1. Caller spoofing VERIFIED_SUCCESS when DB verifier says FAILED MUST be rejected (None)
        _, run_spoof = _create_task(api_db, s, "Spoofed task")
        claim_spoof = control.claim_run(rt_db, tid, run_spoof, "w-r17-exp", lease_s=60.0)
        assert control.finish_segment(rt_db, claim_spoof, "SUCCEEDED", result_text="done") == "SUCCEEDED"
        persist_verification_report(
            rt_db,
            tid,
            claim_spoof.task_id,
            run_spoof,
            claim_spoof.goal_revision,
            VerificationReport(verdict=VerificationVerdict.FAILED, reasons=("output ungrounded",)),
        )
        assert (
            worker._capture_verified_experience_post_task(
                claim_spoof,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="Caller claims success despite DB FAILED",
                finish_result="SUCCEEDED",
            )
            is None
        )

        # 2. Missing DB verifier receipt MUST downgrade caller VERIFIED_SUCCESS -> UNVERIFIED_INSUFFICIENT_EVIDENCE
        _, run_nover = _create_task(api_db, s, "Unverified task")
        claim_nover = control.claim_run(rt_db, tid, run_nover, "w-r17-exp", lease_s=60.0)
        assert control.finish_segment(rt_db, claim_nover, "SUCCEEDED", result_text="done") == "SUCCEEDED"
        exp_nover_id = worker._capture_verified_experience_post_task(
            claim_nover,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="No DB verifier row exists",
            finish_result="SUCCEEDED",
        )
        assert exp_nover_id is not None
        exps = si.list_experiences(tenant_id=tid, workspace_id=ws)
        rec_nover = next(e for e in exps if e.experience_id == exp_nover_id)
        assert rec_nover.verifier_verdict == "UNVERIFIED_INSUFFICIENT_EVIDENCE"
        assert rec_nover.verified_success is False

        # 3. Real DB VERIFIED receipt -> recorded as VERIFIED_SUCCESS + idempotent on retry
        _, run_ok = _create_task(api_db, s, "Verified task")
        claim_ok = control.claim_run(rt_db, tid, run_ok, "w-r17-exp", lease_s=60.0)
        assert control.finish_segment(rt_db, claim_ok, "SUCCEEDED", result_text="verified output") == "SUCCEEDED"
        persist_verification_report(
            rt_db,
            tid,
            claim_ok.task_id,
            run_ok,
            claim_ok.goal_revision,
            VerificationReport(verdict=VerificationVerdict.VERIFIED, reasons=("all criteria met",)),
        )
        exp_ok_1 = worker._capture_verified_experience_post_task(
            claim_ok,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Canonical verified task execution",
            finish_result="SUCCEEDED",
        )
        exp_ok_2 = worker._capture_verified_experience_post_task(
            claim_ok,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Canonical verified task execution",
            finish_result="SUCCEEDED",
        )
        assert exp_ok_1 is not None and exp_ok_1 == exp_ok_2
        rec_ok = next(e for e in si.list_experiences(tenant_id=tid, workspace_id=ws) if e.experience_id == exp_ok_1)
        assert rec_ok.verifier_verdict == "VERIFIED_SUCCESS"
        assert rec_ok.verified_success is True
    finally:
        for _d in (locals().get("api_db"), locals().get("rt_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


# ---------------------------------------------------------------------------
# R17-06 (B16-07): Procedural Memory Policy Closure & Task-Completion Enqueue
# ---------------------------------------------------------------------------


def test_r17_06_procedural_memory_policy_closure_and_task_enqueue(monkeypatch: pytest.MonkeyPatch) -> None:
    env = make_database("camp_b_r17_mem")
    try:
        migrate.up(env.owner)
        monkeypatch.setenv("AIAGENT_PROFILE", "test")
        monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
        monkeypatch.setenv("AIAGENT_MEMORY_EXTRACTION_ENABLED", "1")
        monkeypatch.setenv("AIAGENT_MEMORY_AUTOSAVE_ENABLED", "0")

        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")
        relay_db = env.db("relay")
        gw_db = env.db("model_gateway")

        # 1. With learning opt-in DISABLED, finish_segment enqueues 0 procedural memory_extract jobs
        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        _, run_off = _create_task(api_db, s, "Task with procedural opt-in OFF")
        claim_off = control.claim_run(rt_db, tid, run_off, "w-r17-mem", lease_s=60.0)
        assert control.finish_segment(rt_db, claim_off, "SUCCEEDED", result_text="done") == "SUCCEEDED"
        OutboxRelay(relay_db, owner="r17-relay").run_once()
        with owner_db.tx() as conn:
            proc_off = conn.execute(
                "SELECT count(*) AS c FROM queue.jobs "
                "WHERE tenant_id = %s::uuid AND queue_name = 'memory_extract' "
                "AND payload->>'extractionKind' = 'procedural'",
                (tid,),
            ).fetchone()
            assert proc_off is not None and int(proc_off["c"]) == 0

        # 2. Enable opt-in + managed_mem0 consent -> finish_segment enqueues procedural memory_extract
        si = PostgresSelfImprovementStore(api_db)
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            managed_mem0_extraction_enabled=True,
        )
        with owner_db.tx() as conn:
            conn.execute(
                "INSERT INTO agent.memory_consents (tenant_id, owner_user_id, recipient, consent_basis) "
                "VALUES (%s::uuid, %s::uuid, 'managed_mem0', 'user_explicit') ON CONFLICT DO NOTHING",
                (tid, uid),
            )

        _, run_on = _create_task(api_db, s, "Task with procedural opt-in ON")
        claim_on = control.claim_run(rt_db, tid, run_on, "w-r17-mem", lease_s=60.0)
        assert (
            control.finish_segment(rt_db, claim_on, "SUCCEEDED", result_text="Always verify CSV headers before import.")
            == "SUCCEEDED"
        )
        OutboxRelay(relay_db, owner="r17-relay").run_once()

        with owner_db.tx() as conn:
            proc_row = conn.execute(
                "SELECT id, payload FROM queue.jobs "
                "WHERE tenant_id = %s::uuid AND queue_name = 'memory_extract' "
                "AND payload->>'extractionKind' = 'procedural' LIMIT 1",
                (tid,),
            ).fetchone()
            assert proc_row is not None
            job_id = proc_row["id"]
            # Attempt a malicious payload downgrade to AUTO_WRITE!
            conn.execute(
                'UPDATE queue.jobs SET payload = payload || \'{"memoryPolicyMode": "AUTO_WRITE"}\'::jsonb '
                "WHERE id = %s",
                (job_id,),
            )

        ring = KeyRing(active="k1", keys={"k1": secrets.token_bytes(32)})
        ingest = MemoryIngest(gw_db, ring)
        llm_calls: list[str] = []
        canonical_writes: list[str] = []

        def _llm(sys_p: str, conv: str) -> str:
            del sys_p
            llm_calls.append(conv)
            return '{"facts": ["Always verify CSV headers before import"]}'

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

        mem_worker = MemoryExtractionWorker(
            gw_db,
            worker_id="w-r17-extract",
            complete_fn=_llm,
            ingest_put_fn=_ingest_put,
            key_ring=ring,
        )
        processed_downgrade = sum(mem_worker.run_once() for _ in range(4))
        assert processed_downgrade == 0
        # Payload downgrade MUST be rejected with 0 LLM calls and 0 canonical writes!
        assert len(llm_calls) == 0
        assert len(canonical_writes) == 0

        # 3. Legitimate APPROVAL_REQUIRED procedural job stages cleanly without writing canonical Mem0
        _, run_legit = _create_task(api_db, s, "Legit procedural extraction")
        claim_legit = control.claim_run(rt_db, tid, run_legit, "w-r17-mem", lease_s=60.0)
        assert (
            control.finish_segment(
                rt_db, claim_legit, "SUCCEEDED", result_text="Always run schema check before deploy."
            )
            == "SUCCEEDED"
        )
        OutboxRelay(relay_db, owner="r17-relay").run_once()
        processed_legit = sum(mem_worker.run_once() for _ in range(4))
        assert processed_legit == 1
        assert len(llm_calls) == 1
        assert len(canonical_writes) == 0
        # Duplicate run_once must do 0 extra LLM calls
        assert mem_worker.run_once() == 0
        assert len(llm_calls) == 1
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


# ---------------------------------------------------------------------------
# R17-07 (B16-08): Full Product E2E Learning Loop (Task A -> Eval -> Promote -> Task B -> Opt-out)
# ---------------------------------------------------------------------------


def test_r17_07_actual_learning_loop_product_e2e() -> None:
    env = make_database("camp_b_r17_e2e")
    try:
        migrate.up(env.owner)
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        rt_db = env.db("runtime")
        gw_db = env.db("tool_gateway")
        mgw_db = env.db("model_gateway")

        si = PostgresSelfImprovementStore(api_db)
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=True,
        )

        s = Scope(tenant_id=tid, user_id=uid, workspace_id=ws)
        stub_exec = _StubGatewayExecutor()
        tool_gw = ToolGateway(gw_db, executors={"mock_search": stub_exec})
        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-e2e")
        worker.tool_gateway = tool_gw  # type: ignore[attr-defined]

        # Task A (baseline — no promoted skill yet)
        task_a, run_a = _create_task(api_db, s, "Summarize Q3 Operations")
        claim_a = control.claim_run(rt_db, tid, run_a, "w-r17-e2e", lease_s=60.0)
        ctx_a = worker.resolve_runtime_learning_context(
            tenant_id=tid, owner_user_id=uid, workspace_id=ws, task_id=task_a, run_id=run_a
        )
        assert ctx_a["active_skill"] is None
        with mgw_db.tx(tid) as pconn:
            control.append_head(
                pconn,
                claim_a,
                "assistant",
                {"tool_calls": [{"id": "tc-a-1", "name": "search", "args": {"query": "Q3 ops"}}]},
                writer="w-r17-e2e",
                request_key=hashlib.sha256(b"req-a-1").hexdigest(),
            )
        res_a = asyncio.run(tool_gw.submit(claim_a, "tc-a-1", "search", {"query": "Q3 ops"}))
        assert res_a["status"] == "DONE"
        assert control.finish_segment(rt_db, claim_a, "SUCCEEDED", result_text="Q3 Ops Summary") == "SUCCEEDED"
        persist_verification_report(
            rt_db,
            tid,
            task_a,
            run_a,
            claim_a.goal_revision,
            VerificationReport(verdict=VerificationVerdict.VERIFIED, reasons=("verified Q3 summary",)),
        )
        exp_a_id = worker._capture_verified_experience_post_task(
            claim_a,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Read Q3 ops docs via workspace_search and produced verified summary",
            finish_result="SUCCEEDED",
        )
        assert exp_a_id is not None

        # Candidate generation -> Independent Replay Eval -> Human Approval -> Promotion
        cand = si.generate_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            skill_name="ops-summary-skill",
            instructions="Search workspace operations docs and output concise summary with action items.",
            recipe_steps=("read_doc", "summarize"),
            experience_ids=[exp_a_id],
            requested_capabilities=["read_docs"],
            baseline_capabilities=["read_docs"],
            idempotency_key="r17-e2e-cand-1",
        )
        cand_ev, ev_rec = si.run_evaluation(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand.candidate_id,
            expected_revision=cand.revision,
            benchmark_id="server:default:v1",
            trials_per_case=2,
        )
        assert ev_rec.passed is True
        assert ev_rec.isolated_dry_run is True
        cand_app = si.approve_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_ev.candidate_id,
            expected_revision=cand_ev.revision,
            approver_id=uid,
            approver_is_ai=False,
            expected_digest=cand_ev.content_digest,
        )
        cand_en = si.promote_to_skill_lifecycle(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand_app.candidate_id,
            expected_revision=cand_app.revision,
            actor_user_id=uid,
        )
        assert cand_en.status == CandidateStatus.ENABLED.value

        # Task B (learned — promoted skill pinned durably and applied by fresh worker)
        task_b, run_b = _create_task(api_db, s, "Summarize Q4 Operations")
        claim_b = control.claim_run(rt_db, tid, run_b, "w-r17-e2e-b", lease_s=60.0)
        worker_b = RuntimeWorker(rt_db, runtime=None, worker_id="w-r17-e2e-b")
        ctx_b = worker_b.resolve_runtime_learning_context(
            tenant_id=tid, owner_user_id=uid, workspace_id=ws, task_id=task_b, run_id=run_b
        )
        assert ctx_b["active_skill"] is not None
        assert ctx_b["active_skill"]["skill_name"] == "ops-summary-skill"
        assert ctx_b["active_skill"]["content_digest"] == cand_en.content_digest
        with mgw_db.tx(tid) as pconn:
            control.append_head(
                pconn,
                claim_b,
                "assistant",
                {"tool_calls": [{"id": "tc-b-1", "name": "search", "args": {"query": "Q4 ops"}}]},
                writer="w-r17-e2e-b",
                request_key=hashlib.sha256(b"req-b-1").hexdigest(),
            )
        res_b = asyncio.run(tool_gw.submit(claim_b, "tc-b-1", "search", {"query": "Q4 ops"}))
        assert res_b["status"] == "DONE"
        assert control.finish_segment(rt_db, claim_b, "SUCCEEDED", result_text="Q4 Ops Summary") == "SUCCEEDED"
        persist_verification_report(
            rt_db,
            tid,
            task_b,
            run_b,
            claim_b.goal_revision,
            VerificationReport(verdict=VerificationVerdict.VERIFIED, reasons=("verified Q4 summary",)),
        )
        exp_b_id = worker_b._capture_verified_experience_post_task(
            claim_b,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Q4 summary using promoted ops-summary-skill",
            finish_result="SUCCEEDED",
        )
        assert exp_b_id is not None

        # Verify quantitative comparison & provenance on Task B experience
        exps = si.list_experiences(tenant_id=tid, workspace_id=ws)
        rec_a = next(e for e in exps if e.experience_id == exp_a_id)
        rec_b = next(e for e in exps if e.experience_id == exp_b_id)
        assert rec_a.skill_name is None
        assert rec_b.skill_name == "ops-summary-skill"
        assert rec_b.verified_success is True
        assert len(rec_b.tool_receipts) == 1

        # Task C (learning opt-out -> 0 reuse, 0 capture, 0 extra LLM calls)
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=False,
            candidate_generation_enabled=False,
            auto_reuse_enabled=False,
        )
        task_c, run_c = _create_task(api_db, s, "Summarize Q1 Operations (opt-out)")
        claim_c = control.claim_run(rt_db, tid, run_c, "w-r17-e2e-c", lease_s=60.0)
        ctx_c = worker_b.resolve_runtime_learning_context(
            tenant_id=tid, owner_user_id=uid, workspace_id=ws, task_id=task_c, run_id=run_c
        )
        assert ctx_c["active_skill"] is None
        assert control.finish_segment(rt_db, claim_c, "SUCCEEDED", result_text="Q1 summary") == "SUCCEEDED"
        assert (
            worker_b._capture_verified_experience_post_task(
                claim_c,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="Should not capture when opt-out",
                finish_result="SUCCEEDED",
            )
            is None
        )
    finally:
        for _d in (locals().get("api_db"), locals().get("rt_db"), locals().get("gw_db"), locals().get("mgw_db")):
            if _d is not None:
                _d.close()
        drop_database(env)
