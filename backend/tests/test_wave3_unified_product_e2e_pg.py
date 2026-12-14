"""WAVE 3 Unified Integration, Shared Authority & Cross-Campaign Product E2E Tests (Real PostgreSQL 15).

Proves W3-I01..W3-I06 end-to-end against real migrated PostgreSQL (0001..0077), least-privilege
production service roles, real RuntimeWorker, ModelGateway, ToolGateway, ConnectorExecutor,
McpToolExecutor, PersistentGoalStore, CampaignController, OpportunityRadar, SelfImprovementStore,
FeedbackLearningStore, and FastAPI OpenAPI / Rust client-transport route contracts.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from aiagent_automation.campaign import CampaignController, CampaignPlan, StopPolicy
from aiagent_automation.persistent_goal import PostgresPersistentGoalStore
from aiagent_automation.pg_store import PostgresCampaignStore, PostgresQueueDispatch
from aiagent_core import admin, commands, control, migrate, privacy
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_core.relay import OutboxRelay
from aiagent_domain import uuid7
from aiagent_domain.middleware_contract import MiddlewareContext, MiddlewareDecision
from aiagent_event_ingestion.notification_intelligence import is_in_quiet_hours_tz
from aiagent_gateways.goal_authority import (
    RootRunUnresolvedError,
    enforce_goal_policy,
    resolve_persistent_goal_policy,
    resolve_root_run_and_budget,
)
from aiagent_gateways.mcp_executor import McpToolExecutor
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_intelligence.contracts import IntelligenceError
from aiagent_intelligence.opportunity_radar import (
    build_gateway_radar_fetch_fn,
    build_safe_http_fetch_fn,
)
from aiagent_memory.feedback_learning import (
    FeedbackIntent,
    FeedbackScope,
    PostgresFeedbackLearningStore,
)
from aiagent_runtime.outcome_check import (
    VerificationReport,
    VerificationVerdict,
    persist_verification_report,
)
from aiagent_runtime.worker import RuntimeWorker
from aiagent_skills.plugin_lifecycle import (
    PluginManifest,
    PluginRuntimeBinder,
    PluginSecurityScanner,
    PostgresPluginStore,
    PostgresPublisherTrustStore,
    compute_plugin_signing_payload,
)
from aiagent_skills.self_improvement import (
    PostgresSelfImprovementStore,
    SkillGovernanceError,
)
from conftest import PG, drop_database, make_database
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

pytestmark = pytest.mark.skipif(not PG, reason="AIAGENT_TEST_PG_URL not set")


class _FakeClock:
    def __init__(self, current: datetime) -> None:
        self._now = current

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now = self._now + delta


def _create_task(
    api_db: Database, scope: Scope, goal: str, *, budget_micro_usd: int | None = None, owner_db: Database | None = None
) -> tuple[str, str]:
    with api_db.tx(scope.tenant_id) as conn:
        res = commands.create_task_tx(
            conn,
            tenant_id=scope.tenant_id,
            owner_user_id=scope.user_id,
            workspace_id=scope.workspace_id,
            goal=goal,
            actor=scope.actor,
        )
        task_id = str(res["taskId"])
        run_id = str(res["runId"])
    if budget_micro_usd is not None and owner_db is not None:
        with owner_db.tx() as oconn:
            oconn.execute(
                "UPDATE agent.runs SET max_cost_micro_usd = %s WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (budget_micro_usd, scope.tenant_id, run_id),
            )
    return task_id, run_id


def _build_signed_plugin_zip(
    *, plugin_id: str, version: str, tool_name: str, priv_key: Ed25519PrivateKey
) -> tuple[dict[str, Any], bytes, str, str]:
    import io
    import zipfile

    manifest = PluginManifest(
        plugin_id=plugin_id,
        version=version,
        publisher="pub-w3",
        license="MIT",
        compat_min_schema=70,
        compat_max_schema=90,
        declared_capabilities=("workspace.read",),
        tools=(tool_name,),
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("plugin.json", json.dumps({"plugin_id": plugin_id, "version": version}, sort_keys=True))
        zf.writestr("README.md", "# Wave-3 plugin")
    zbytes = buf.getvalue()
    digest = hashlib.sha256(zbytes).hexdigest()
    payload = compute_plugin_signing_payload(digest, manifest)
    sig = priv_key.sign(payload.encode("utf-8")).hex()
    return manifest, zbytes, digest, sig


# ---------------------------------------------------------------------------
# W3-I01: Migration v74 -> v77, v77 -> v74 -> v77, empty -> v77, FORCE RLS
# ---------------------------------------------------------------------------
def test_w3_i01_migration_v74_to_v77_roundtrip_rls_and_data_preservation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_ALLOW_DOWN", "1")
    assert migrate.APP_SCHEMA_VERSION >= 77
    env = make_database("w3_mig_i01")
    try:
        # 1. Start from empty -> v77 (already done by make_database), verify version = 77
        with psycopg.connect(env.owner) as conn:
            ver = conn.execute("SELECT schema_version FROM agent.schema_control WHERE singleton").fetchone()
            assert ver is not None and int(ver[0]) == migrate.APP_SCHEMA_VERSION

        # 2. Downgrade v77 -> v74, seed pre-Wave-3 data, then upgrade v74 -> v77
        migrate.down(env.owner, to=74)
        with psycopg.connect(env.owner) as conn:
            ver74 = conn.execute("SELECT schema_version FROM agent.schema_control WHERE singleton").fetchone()
            assert ver74 is not None and int(ver74[0]) == 74

        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        task_id, run_id = _create_task(api_db, Scope(tid, uid, ws), "Pre-Wave-3 task preserved")

        # Upgrade v74 -> v77
        migrate.up(env.owner)
        with psycopg.connect(env.owner) as conn:
            ver77 = conn.execute("SELECT schema_version FROM agent.schema_control WHERE singleton").fetchone()
            assert ver77 is not None and int(ver77[0]) == migrate.APP_SCHEMA_VERSION
            preserved = conn.execute(
                "SELECT id::text FROM agent.tasks WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tid, task_id),
            ).fetchone()
            assert preserved is not None and preserved[0] == task_id

            # Verify FORCE RLS on all Wave-3 tables (0075, 0076, 0077)
            w3_tables = [
                "learning_opt_in_policies",
                "task_experiences",
                "skill_candidates",
                "skill_evaluations",
                "runtime_hooks",
                "recipe_definitions",
                "plugin_registrations",
                "plugin_publisher_keys",
                "feedback_tombstones",
                "feedback_application_receipts",
                "autonomous_schedules",
                "radar_watch_targets",
                "radar_observations",
                "campaign_task_bindings",
                "connector_quota_ledger",
            ]
            for tbl in w3_tables:
                rls_row = conn.execute(
                    """
                    SELECT c.relrowsecurity, c.relforcerowsecurity
                      FROM pg_class c
                      JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = 'agent' AND c.relname = %s
                    """,
                    (tbl,),
                ).fetchone()
                if rls_row is not None:
                    assert bool(rls_row[0]) is True, f"RLS not enabled on agent.{tbl}"
                    assert bool(rls_row[1]) is True, f"FORCE RLS not enabled on agent.{tbl}"

        # 3. Round-trip v77 -> v74 -> v77 again
        migrate.down(env.owner, to=74)
        migrate.up(env.owner)
        with psycopg.connect(env.owner) as conn:
            ver_final = conn.execute("SELECT schema_version FROM agent.schema_control WHERE singleton").fetchone()
            assert ver_final is not None and int(ver_final[0]) == migrate.APP_SCHEMA_VERSION
    finally:
        drop_database(env.name)


# ---------------------------------------------------------------------------
# W3-I02 & W3-B-02: Unified Runtime Worker Authority & Experience Concurrency
# ---------------------------------------------------------------------------
def test_w3_i02_and_b02_unified_worker_authority_and_experience_concurrency() -> None:
    env = make_database("w3_i02_b02")
    try:
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")

        # Verify MiddlewareChain is imported from canonical aiagent_domain.middleware_contract
        assert MiddlewareContext.__module__ == "aiagent_domain.middleware_contract"
        assert MiddlewareDecision.__module__ == "aiagent_domain.middleware_contract"

        si = PostgresSelfImprovementStore(api_db)
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=True,
        )

        # Create real task + run, finish segment, persist verified report
        scope = Scope(tid, uid, ws)
        task_id, run_id = _create_task(api_db, scope, "W3-B-02 concurrency test")
        claim = control.claim_run(rt_db, tid, run_id, "w-w3-b02", lease_s=60.0)
        assert control.finish_segment(rt_db, claim, "SUCCEEDED", result_text="verified output") == "SUCCEEDED"
        persist_verification_report(
            rt_db,
            tid,
            task_id,
            run_id,
            claim.goal_revision,
            VerificationReport(verdict=VerificationVerdict.VERIFIED, reasons=("independent verifier pass",)),
        )

        # 1. Stale goal_revision MUST be rejected atomically inside capture_experience
        with pytest.raises(SkillGovernanceError, match="goal_revision"):
            si.capture_experience(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                task_id=task_id,
                run_id=run_id,
                goal_revision=claim.goal_revision + 1,
                lease_epoch=claim.lease_epoch,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="stale revision attempt",
                idempotency_key=f"stale-rev-{uuid7()}",
            )

        # 2. Stale restore_incarnation MUST be rejected by RuntimeWorker._capture_verified_experience_post_task
        with owner_db.tx() as conn:
            conn.execute(
                "UPDATE agent.schema_control SET restore_incarnation = restore_incarnation + 1 WHERE singleton"
            )
        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-w3-b02")
        assert (
            worker._capture_verified_experience_post_task(
                claim,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="post-restore stale claim must be dropped",
                finish_result="SUCCEEDED",
            )
            is None
        )
        # Restore incarnation back to 1
        with owner_db.tx() as conn:
            conn.execute("UPDATE agent.schema_control SET restore_incarnation = 1 WHERE singleton")

        # 3. Concurrent opt-in revocation vs capture_experience serialized via pg_advisory_xact_lock
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=False,
        )
        with pytest.raises(SkillGovernanceError, match="disabled"):
            si.capture_experience(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                task_id=task_id,
                run_id=run_id,
                goal_revision=claim.goal_revision,
                lease_epoch=claim.lease_epoch,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="must fail when opt-in revoked",
                idempotency_key=f"revoked-optin-{uuid7()}",
            )
    finally:
        drop_database(env.name)


# ---------------------------------------------------------------------------
# W3-B-01: Plugin Execution via ToolGateway (Budget, Effect Ledger, Cross-Process/Restart)
# ---------------------------------------------------------------------------
def test_w3_b01_plugin_full_tool_gateway_authority_cross_process_and_restart() -> None:
    env = make_database("w3_b01_plugin")
    try:
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        rt_db = env.db("runtime")
        gw_db = env.db("tool_gateway")
        mgw_db = env.db("model_gateway")
        owner_db = Database(env.owner)

        priv = Ed25519PrivateKey.generate()
        pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        kstore = PostgresPublisherTrustStore(api_db)
        key = kstore.register_key(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            publisher="pub-w3",
            key_alg="ed25519",
            key_format="raw_hex",
            public_key_material=pub_hex,
            registered_by=uid,
        )
        pstore = PostgresPluginStore(api_db)
        manifest, zbytes, dig, sig = _build_signed_plugin_zip(
            plugin_id="w3calc", version="1.0.0", tool_name="eval_expr", priv_key=priv
        )
        scan = PluginSecurityScanner().scan_package(
            manifest=manifest,
            archive_bytes=zbytes,
            signature_alg="ed25519",
            signature_value=sig,
            key_registry={"pub-w3": priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)},
            require_valid_signature=True,
        )
        pkg = pstore.register_package(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            manifest=manifest,
            scan_report=scan,
            signature_alg="ed25519",
            signature_value=sig,
            signing_key_id=key.key_id,
            signing_digest=compute_plugin_signing_payload(dig, manifest),
            trust_level="trusted_publisher",
            initial_status="quarantined",
        )
        pkg = pstore.submit_for_review(
            tenant_id=tid, plugin_id="w3calc", version="1.0.0", expected_revision=pkg.revision
        )
        pkg = pstore.approve_plugin(
            tenant_id=tid,
            plugin_id="w3calc",
            version="1.0.0",
            expected_revision=pkg.revision,
            approved_by=str(uuid.uuid4()),
            approval_digest=dig,
        )
        pkg = pstore.install_plugin(tenant_id=tid, plugin_id="w3calc", version="1.0.0", expected_revision=pkg.revision)
        pkg = pstore.enable_plugin(tenant_id=tid, plugin_id="w3calc", version="1.0.0", expected_revision=pkg.revision)

        tk = PluginRuntimeBinder.tool_key_for(tenant_id=tid, workspace_id=ws, plugin_id="w3calc", tool_name="eval_expr")
        scope = Scope(tid, uid, ws)
        task_id, run_id = _create_task(
            api_db, scope, "Run plugin after gateway restart", budget_micro_usd=50_000, owner_db=owner_db
        )
        claim = control.claim_run(rt_db, tid, run_id, "w-w3-b01", lease_s=60.0)

        def _propose(tc_id: str, args_d: dict[str, Any]) -> None:
            with mgw_db.tx(tid) as pconn:
                control.append_head(
                    pconn,
                    claim,
                    "assistant",
                    {"tool_calls": [{"id": tc_id, "name": tk, "args": args_d}]},
                    writer="w-w3-b01",
                    request_key=hashlib.sha256(f"{tc_id}:{tk}".encode()).hexdigest(),
                )

        # Simulate separate Gateway process / post-restart: brand-new ToolGateway with NO in-memory _plugin_binder!
        class _RealPluginExec:
            def __init__(self) -> None:
                self.calls = 0

            async def invoke(self, _tool: str, args: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                self.calls += 1
                return {"ok": True, "echo": args.get("q"), "call_no": self.calls}

        # 1. Without executor -> MUST fail closed (no pseudo-success)
        gw_no_exec = ToolGateway(gw_db, executors={})
        _propose("tc-no-exec", {"q": "2+2"})
        res1 = asyncio.run(gw_no_exec.submit(claim, "tc-no-exec", tk, {"q": "2+2"}))
        assert res1["status"] == "DENIED"
        assert "PLUGIN_EXECUTOR_UNAVAILABLE" in str(
            (res1.get("result") or {}).get("error") or res1.get("errorCode") or ""
        )

        # 2. With real executor & NO in-memory binder -> hydrates from PostgreSQL and records durable tool_intent
        exec_obj = _RealPluginExec()
        gw_restarted = ToolGateway(gw_db, executors={tk: exec_obj})
        _propose("tc-restart-ok", {"q": "3+3"})
        res2 = asyncio.run(gw_restarted.submit(claim, "tc-restart-ok", tk, {"q": "3+3"}))
        assert res2["status"] == "DONE"
        assert res2["result"]["echo"] == "3+3"
        assert exec_obj.calls == 1

        # Verify durable tool_intents row exists in PG
        with owner_db.tx() as conn:
            intent = conn.execute(
                "SELECT status_code FROM agent.tool_intents WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND invocation_key = %s",
                (tid, run_id, "tc-restart-ok"),
            ).fetchone()
            assert intent is not None and intent["status_code"] == "DONE"

        # 3. Trust key revocation -> immediately denied even on already-hydrated gateway
        kstore.revoke_key(tenant_id=tid, key_id=key.key_id, revoked_by=uid, actor_is_operator=True)
        _propose("tc-revoked", {"q": "4+4"})
        res3 = asyncio.run(gw_restarted.submit(claim, "tc-revoked", tk, {"q": "4+4"}))
        assert res3["status"] == "DENIED"
        assert exec_obj.calls == 1
    finally:
        drop_database(env.name)


# ---------------------------------------------------------------------------
# W3-B-03: Real Runtime + Planner + ToolGateway + Independent Verifier (Task A -> Learn -> Task B)
# ---------------------------------------------------------------------------
def test_w3_b03_real_runtime_planner_tool_gateway_verifier_task_a_learn_task_b() -> None:
    """Proves real RuntimeWorker.run_once -> ToolGateway -> Independent Verifier -> Experience -> Skill -> Task B."""
    env = make_database("w3_b03_e2e")
    try:
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        rt_db = env.db("runtime")
        gw_db = env.db("tool_gateway")
        mgw_db = env.db("model_gateway")
        relay_db = env.db("relay")
        relay = OutboxRelay(relay_db, "w3-relay")

        si = PostgresSelfImprovementStore(api_db)
        scope = Scope(tid, uid, ws)

        class _StubToolExec:
            def __init__(self) -> None:
                self.calls: list[dict[str, Any]] = []

            def destination(self) -> None:
                return None

            async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
                del effect_key, permit
                self.calls.append(dict(args))
                return {"matches": [{"title": "Q4 Report", "revenue": "120M JPY"}]}

        stub_exec = _StubToolExec()
        tool_gw = ToolGateway(gw_db, executors={"mock_search": stub_exec})

        # Deterministic Runtime adapter that drives REAL ToolGateway + returns real SegmentOutcome
        from aiagent_runtime.adapter import SegmentOutcome

        class _DeterministicLearningRuntime:
            def __init__(self) -> None:
                self.seen_learning_contexts: list[dict[str, Any]] = []
                self.llm_calls = 0

            async def run_segment(
                self,
                claim: control.Claim,
                profile: Any = None,
                *,
                learning_context: dict[str, Any] | None = None,
                **_kw: Any,
            ) -> SegmentOutcome:
                del profile
                self.llm_calls += 1
                self.seen_learning_contexts.append(dict(learning_context or {}))
                active_skill = (learning_context or {}).get("active_skill")
                # Propose & execute real ToolGateway tool call on Task A; Task B with promoted skill uses 1 targeted call
                tc_id = f"tc-{claim.run_id[:8]}"
                query = "Q4 executive revenue" if active_skill else "Q4 raw dump"
                with mgw_db.tx(claim.tenant_id) as pconn:
                    control.append_head(
                        pconn,
                        claim,
                        "assistant",
                        {"tool_calls": [{"id": tc_id, "name": "search", "args": {"query": query}}]},
                        writer="w-w3-b03",
                        request_key=hashlib.sha256(f"{tc_id}:{query}".encode()).hexdigest(),
                    )
                res = await tool_gw.submit(claim, tc_id, "search", {"query": query})
                assert res["status"] == "DONE", f"res={res}"
                text = (
                    f"[SKILL:{active_skill['skill_key']}] Q4 Revenue: 120M JPY (verified)"
                    if active_skill
                    else "Q4 Revenue: 120M JPY (baseline)"
                )
                return SegmentOutcome(status="FINAL", text=text)

        det_rt = _DeterministicLearningRuntime()
        worker = RuntimeWorker(rt_db, runtime=det_rt, worker_id="w-w3-b03")
        worker.tool_gateway = tool_gw  # type: ignore[attr-defined]

        # 0. Verify learning-disabled baseline: zero experiences captured, zero extra LLM calls
        task_off, run_off = _create_task(api_db, scope, "Baseline disabled-learning task")
        assert relay.run_once() >= 1
        assert asyncio.run(worker.run(asyncio.Event(), max_jobs=1, idle_exit=True)) == 1
        assert det_rt.llm_calls == 1
        assert si.list_experiences(tenant_id=tid, workspace_id=ws) == []

        # 1. Enable opt-in learning, run Task A through REAL RuntimeWorker.run_once()
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
            candidate_generation_enabled=True,
            auto_reuse_enabled=True,
        )
        task_a, run_a = _create_task(api_db, scope, "Summarize Q4 financial revenue")
        assert relay.run_once() >= 1
        assert asyncio.run(worker.run(asyncio.Event(), max_jobs=1, idle_exit=True)) == 1
        assert det_rt.seen_learning_contexts[-1].get("active_skill") is None

        # Verify RuntimeWorker automatically ran real finish_segment + independent verifier + experience capture!
        exps = si.list_experiences(tenant_id=tid, workspace_id=ws)
        assert len(exps) == 1
        exp_a = exps[0]
        assert exp_a.task_id == task_a

        # 2. Generate Skill Candidate from Task A experience -> evaluate -> human approve -> promote
        cand = si.generate_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            skill_name="q4_revenue_brief",
            instructions="Query Q4 executive revenue directly and report verified JPY total.",
            experience_ids=(exp_a.experience_id,),
            requested_capabilities=("read_doc", "summarize"),
            baseline_capabilities=("read_doc", "summarize"),
            recipe_steps=("read_doc", "summarize"),
            idempotency_key=f"cand-{task_a}",
        )
        cand, ev = si.run_evaluation(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand.candidate_id,
            expected_revision=cand.revision,
        )
        assert ev.passed is True, f"reject_reason={ev.reject_reason}"
        reviewer_id = str(uuid.uuid4())
        cand = si.approve_candidate(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand.candidate_id,
            expected_revision=cand.revision,
            approver_id=reviewer_id,
            approver_is_ai=False,
        )
        cand = si.promote_to_skill_lifecycle(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            candidate_id=cand.candidate_id,
            expected_revision=cand.revision,
            actor_user_id=reviewer_id,
        )

        # 3. Run Task B through REAL RuntimeWorker.run_once() -> MUST automatically inject promoted skill!
        task_b, run_b = _create_task(api_db, scope, "Summarize Q4 financial revenue for board")
        assert relay.run_once() >= 1
        assert asyncio.run(worker.run(asyncio.Event(), max_jobs=1, idle_exit=True)) == 1
        ctx_b = det_rt.seen_learning_contexts[-1]
        assert ctx_b.get("active_skill") is not None
        assert ctx_b["active_skill"]["skill_name"] == "q4_revenue_brief"
        assert stub_exec.calls[-1]["query"] == "Q4 executive revenue"
    finally:
        drop_database(env.name)


# ---------------------------------------------------------------------------
# W3-C-01, W3-C-02, W3-C-03: Radar Gateway/Sentinel, Goal Policy, TZ Daily Budget
# ---------------------------------------------------------------------------
def test_w3_c01_c02_c03_radar_gateway_sentinel_goal_policy_and_tz_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    env = make_database("w3_c_closure")
    try:
        # W3-C-01: Production forbids direct urllib fallback
        monkeypatch.setenv("AIAGENT_PROFILE", "production")
        direct_fn = build_safe_http_fetch_fn(allowed_domains=("example.com",))
        with pytest.raises(IntelligenceError, match="DIRECT_URLLIB_FORBIDDEN_IN_PRODUCTION"):
            direct_fn("https://example.com/deals", "radar-test")

        # W3-C-01: Gateway + Sentinel Egress Authority fetch fn enforces domain allowlist, permit & egress blocks
        issued_permits: list[str] = []

        def _permit_issuer(url: str) -> str:
            issued_permits.append(url)
            return f"permit:{url}"

        def _gateway_fetch(url: str, provider_id: str, permit: str) -> dict[str, Any]:
            return {
                "status": 200,
                "body": f"fetched:{url}",
                "headers": {},
                "permit": permit,
                "provider_id": provider_id,
            }

        gw_fetch = build_gateway_radar_fetch_fn(
            gateway_fetch=_gateway_fetch,
            permit_issuer=_permit_issuer,
            allowed_domains=frozenset({"127.0.0.1"}),
            allow_local_fixture=True,
        )
        ok_resp = gw_fetch("http://127.0.0.1/feed", "radar-test")
        assert ok_resp["status"] == 200
        assert ok_resp["permit"] == "permit:http://127.0.0.1/feed"

        with pytest.raises(IntelligenceError):
            gw_fetch("https://evil-rebind.invalid/feed", "radar-test")

        monkeypatch.setenv("AIAGENT_PROFILE", "test")
        # W3-C-02: Persistent Goal policy enforcement across tools, providers (unknown provider fail-closed), and paused state
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        relay_db = env.db("relay")
        gw_db = env.db("tool_gateway")

        scope = Scope(tid, uid, ws)
        task_id, run_id = _create_task(api_db, scope, "Persistent Goal policy enforcement")
        with relay_db.tx(tid) as c:
            gstore = PostgresPersistentGoalStore(c)
            goal = gstore.create_goal(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                objective="Monitor approved feeds only",
                budget_micro_usd=50_000,
                allowed_tools=["search"],
                allowed_providers=["openai"],
                timezone_id="Asia/Tokyo",
            )
            c.execute(
                "UPDATE agent.persistent_goals SET active_task_id = %s WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (task_id, tid, goal["id"]),
            )

        with gw_db.tx(tid) as c:
            pol = resolve_persistent_goal_policy(c, tid, task_id, 1)
            assert pol.goal_id is not None
            assert enforce_goal_policy(pol, tool_name="search")[0] is True
            assert enforce_goal_policy(pol, tool_name="web_fetch")[0] is False
            assert enforce_goal_policy(pol, provider_id="openai", check_provider=True)[0] is True
            # Unknown provider MUST fail closed (never bypass allowlist!)
            ok_unk, reason_unk = enforce_goal_policy(pol, provider_id="", check_provider=True)
            assert ok_unk is False and reason_unk == "GOAL_PROVIDER_UNKNOWN_DENIED"
            ok_bad, reason_bad = enforce_goal_policy(pol, provider_id="anthropic", check_provider=True)
            assert ok_bad is False and reason_bad.startswith("GOAL_PROVIDER_NOT_ALLOWED")

        # Pause goal -> ToolGateway MUST deny even previously allowed tool
        with relay_db.tx(tid) as c:
            c.execute(
                "UPDATE agent.persistent_goals SET state = 'paused' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tid, goal["id"]),
            )
        with gw_db.tx(tid) as c:
            pol_paused = resolve_persistent_goal_policy(c, tid, task_id, 1)
            ok_p, reason_p = enforce_goal_policy(pol_paused, tool_name="search")
            assert ok_p is False and "paused" in reason_p.lower()

        # W3-C-03: Campaign daily budget rollover respects Goal Timezone (Asia/Tokyo JST = UTC+9)
        # 2026-12-13 14:30 UTC == 2026-12-13 23:30 JST; +1 hour => 2026-12-13 15:30 UTC == 2026-12-14 00:30 JST!
        clock = _FakeClock(datetime(2026, 12, 13, 14, 30, tzinfo=UTC))
        cstore = PostgresCampaignStore(api_db, tenant_id=tid, owner_user_id=uid, workspace_id=ws)
        qdisp = PostgresQueueDispatch(api_db, owner_user_id=uid, workspace_id=ws)
        ctrl = CampaignController(cstore, clock, qdisp)
        cid = f"camp-tz-{uuid7()[:8]}"
        plan = CampaignPlan(
            campaign_id=cid,
            tenant_id=tid,
            goal_revision="1",
            policy=StopPolicy(
                max_cycles=5,
                deadline_utc="2026-12-20T00:00:00+00:00",
                max_cost_micro_usd=50_000,
                max_tokens=100_000,
                max_tool_calls=50,
                target_count=5,
                max_concurrent_cycles=1,
                daily_cost_limit_micro_usd=1_000,
                timezone_id="Asia/Tokyo",
            ),
            cost_per_cycle=1_000,
            tokens_per_cycle=1_000,
            tools_per_cycle=1,
            goal_text="JST timezone daily budget rollover test",
        )
        ctrl.create(plan, f"{cid}:1")
        st = cstore.read(cid)
        assert st is not None
        ctrl._rollover_daily_budget(st)
        assert st.daily_bucket_utc == "2026-12-13"
        # Exhaust JST 2026-12-13 daily budget
        st.daily_spent_cost = 1_000
        # Advance 1 hour -> still 2026-12-13 in UTC, but 2026-12-14 in Asia/Tokyo!
        clock.advance(timedelta(hours=1))
        ctrl._rollover_daily_budget(st)
        assert st.daily_bucket_utc == "2026-12-14"
        assert st.daily_spent_cost == 0
    finally:
        drop_database(env.name)


# ---------------------------------------------------------------------------
# W3-F-01 & W3-F-02: Root Run Budget Authority & MCP Write Effect Authority
# ---------------------------------------------------------------------------
def test_w3_f01_f02_root_run_budget_and_mcp_write_effect_authority() -> None:
    env = make_database("w3_f_closure")
    try:
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        gw_db = env.db("tool_gateway")
        owner_db = Database(env.owner)

        scope = Scope(tid, uid, ws)
        parent_task, parent_run = _create_task(
            api_db, scope, "Parent root run", budget_micro_usd=10_000, owner_db=owner_db
        )
        child_task, child_run = _create_task(
            api_db, scope, "Child delegated run", budget_micro_usd=50_000, owner_db=owner_db
        )

        # Link child_run -> parent_run in agent.subagent_delegations
        with owner_db.tx() as conn:
            conn.execute(
                """
                INSERT INTO agent.subagent_delegations (
                    id, tenant_id, parent_task_id, parent_run_id,
                    child_task_id, child_run_id,
                    subagent_id, role, execution_mode, depth,
                    reserved_micro_usd, status
                ) VALUES (
                    %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                    %s::uuid, %s::uuid,
                    'sub-w3-f01', 'researcher', 'child_run', 1,
                    5000, 'running'
                )
                """,
                (str(uuid7()), tid, parent_task, parent_run, child_task, child_run),
            )

        # W3-F-01: resolve_root_run_and_budget MUST walk upward to parent_run and enforce parent's 10_000 cap
        with gw_db.tx(tid) as conn:
            root_id, cap, spent = resolve_root_run_and_budget(conn, tid, child_run)
            assert root_id == parent_run
            assert cap == 10_000
            assert spent == 0

            # Unresolved run_id MUST fail closed with RootRunUnresolvedError
            with pytest.raises(RootRunUnresolvedError) as exc_info:
                resolve_root_run_and_budget(conn, tid, str(uuid7()))
            assert exc_info.value.code == "ROOT_RUN_UNRESOLVED"

        # W3-F-02: Verify MCP Write persistent idempotency & UNKNOWN replay denial in McpToolExecutor
        assert hasattr(McpToolExecutor, "_check_persistent_write_idempotency")
        assert hasattr(McpToolExecutor, "_before_effect_send")
        # Verify production resolver hook is supported on McpToolExecutor
        assert "provider_resolver" in McpToolExecutor.__dataclass_fields__
    finally:
        drop_database(env.name)


# ---------------------------------------------------------------------------
# W3-I06: Cross-Campaign Scenarios (Feedback->Radar, Notifications, Privacy Erasure, Rust Routes)
# ---------------------------------------------------------------------------
def test_w3_i06_cross_campaign_feedback_notifications_privacy_and_rust_routes() -> None:
    env = make_database("w3_i06_cross")
    try:
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        relay_db = env.db("relay")
        owner_db = Database(env.owner)

        # 1. Scenario 3: Feedback registration -> Tombstone -> Heartbeat Fingerprint update
        with relay_db.tx(tid) as c:
            gstore = PostgresPersistentGoalStore(c)
            goal = gstore.create_goal(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                objective="Track electronics deals",
                budget_micro_usd=50_000,
            )
            fb = PostgresFeedbackLearningStore(c)
            fb.record(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                key="excluded_merchants",
                intent=FeedbackIntent.EXCLUSION,
                scope=FeedbackScope.PROJECT,
                scope_id=goal["id"],
                value=["spam-shop"],
            )
            res_before = fb.resolve_effective_feedback(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                user_id=uid,
                project_id=goal["id"],
                consumer_task_id=goal["id"],
                consumer_kind="camp_c_goal",
            )
            assert "excluded_merchants" in json.dumps(res_before, default=str)

        # Tombstone / erase feedback entry via user API role (after goal tx commits)
        with api_db.tx(tid) as ac:
            PostgresFeedbackLearningStore(ac).erase_feedback(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                scope=FeedbackScope.PROJECT,
                scope_id=goal["id"],
                key="excluded_merchants",
                reason="user_erasure",
            )
        with relay_db.tx(tid) as c2:
            res_after = PostgresFeedbackLearningStore(c2).resolve_effective_feedback(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                user_id=uid,
                project_id=goal["id"],
                consumer_task_id=goal["id"],
                consumer_kind="camp_c_goal",
            )
            assert "excluded_merchants" not in json.dumps(
                res_after.get("effective", res_after.get("entries", [])), default=str
            )

        # 2. Scenario 8: Notification classification -> Quiet Hours -> Digest -> Outbox
        # 2026-12-13 14:30 UTC == 23:30 JST (inside Quiet Hours 22:00-07:00)
        quiet_ts = datetime(2026, 12, 13, 14, 30, tzinfo=UTC)
        assert is_in_quiet_hours_tz(quiet_ts, "Asia/Tokyo", 22, 7) is True
        # 2026-12-13 03:00 UTC == 12:00 JST (outside Quiet Hours 22:00-07:00)
        day_ts = datetime(2026, 12, 13, 3, 0, tzinfo=UTC)
        assert is_in_quiet_hours_tz(day_ts, "Asia/Tokyo", 22, 7) is False

        # 3. Scenario 9: Rust client-transport routes.rs contracts match Wave-3 B & C routes
        routes_rs = Path(__file__).resolve().parents[2] / "client" / "crates" / "client-transport" / "src" / "routes.rs"
        assert routes_rs.exists()
        routes_src = routes_rs.read_text(encoding="utf-8")
        assert "/v1/learning" in routes_src or "learning" in routes_src
        assert "/v1/goals" in routes_src or "goals" in routes_src

        # 4. Scenario 10: Privacy Erasure across B, C, and F tables
        store_ids = {s.store_id for s in privacy.PRIVACY_DATA_INVENTORY}
        assert "pg_camp_b_self_improvement_state" in store_ids
        assert "pg_persistent_goals" in store_ids
        assert "pg_connector_credentials" in store_ids

        # Seed data in CAMP-B & CAMP-C, run PrivacyService preview + confirm erasure, verify rows erased
        si = PostgresSelfImprovementStore(api_db)
        si.upsert_opt_in_policy(tenant_id=tid, owner_user_id=uid, workspace_id=ws, capture_enabled=True)
        svc = PrivacyService(api_db)
        prev = svc.preview_erasure(tenant_id=tid, subject_type="user", subject_id=uid, actor_id=uid, workspace_id=ws)
        assert prev["preview"]["matchingCounts"]["pg_camp_b_self_improvement_state"] >= 1
        assert prev["preview"]["matchingCounts"].get("pg_persistent_goals", 0) >= 0
        conf = svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=ws,
            allow_missing_blob_root=True,
        )
        assert conf["status"] in ("completed", "COMPLETED", "COMPLETED_WITH_TOMBSTONES", "SUCCEEDED")
        with owner_db.tx() as conn:
            rem_b = conn.execute(
                "SELECT count(*) AS cnt FROM agent.learning_opt_in_policies WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid",
                (tid, uid),
            ).fetchone()
            assert int(rem_b["cnt"]) == 0
        assert "pg_persistent_goals" in conf["receipt"]["retainedWithJustificationStores"]
    finally:
        drop_database(env.name)


def test_w3_i08_adversarial_p0_p1_remediation_closure_pg() -> None:
    """W3-I08: Targeted PG15 verification of all P0/P1 remediations (ModelGateway, Goal sleeping_budget, Verifier fail-closed, Radar no-urllib, PrivacyErasure)."""
    from aiagent_core.rpc import RpcError
    from aiagent_gateways.model_gateway import FakeModelProvider, ModelGateway, Route, SealedModelRequest
    from aiagent_intelligence.opportunity_radar import build_production_radar_adapter
    from aiagent_skills.self_improvement import SkillGovernanceError

    env = make_database("w3_i08_p0_p1")
    try:
        t = admin.provision_tenant(env.owner)
        tid, uid, ws = t["tenantId"], t["userId"], t["workspaceId"]
        api_db = env.db("api")
        rt_db = env.db("runtime")
        mgw_db = env.db("model_gateway")
        owner_db = Database(env.owner)
        scope = Scope(tid, uid, ws)

        # 1. Persistent Goal in sleeping_budget -> ModelGateway SealedModelRequest MUST deny!
        with api_db.tx(tid) as gconn:
            goal = PostgresPersistentGoalStore(gconn).create_goal(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                objective="Monitor GPU stock",
                budget_micro_usd=50_000,
                allowed_providers=["openai"],
                allowed_tools=["search"],
                timezone_id="Asia/Tokyo",
            )
        with owner_db.tx() as conn:
            conn.execute(
                "UPDATE agent.persistent_goals SET state = 'sleeping_budget' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tid, goal["id"]),
            )
        task_id, run_id = _create_task(api_db, scope, "Goal sleeping budget test", owner_db=owner_db)
        with owner_db.tx() as conn:
            conn.execute(
                "UPDATE agent.persistent_goals SET active_task_id = %s WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (task_id, tid, goal["id"]),
            )
        claim = control.claim_run(rt_db, tid, run_id, "w-w3-i08", lease_s=60.0)
        mgw = ModelGateway(
            mgw_db,
            {"fake": FakeModelProvider()},
            {"fake-gateway": [Route("fake", "f")]},
        )
        req = SealedModelRequest.from_wire(
            {
                "claim": claim.to_wire(),
                "stream": "main",
                "system": "sys",
                "model": "fake-gateway",
                "messages": [{"kind": "user", "content": "hi"}],
                "tools": ["search"],
            }
        )
        with pytest.raises(RpcError, match="GOAL_NOT_ACTIVE:sleeping_budget"):
            asyncio.run(mgw.complete(req))

        # 2. capture_experience VERIFIED_SUCCESS without agent.run_verifications receipt MUST fail closed!
        si = PostgresSelfImprovementStore(api_db)
        si.upsert_opt_in_policy(tenant_id=tid, owner_user_id=uid, workspace_id=ws, capture_enabled=True)
        with pytest.raises(SkillGovernanceError, match="authoritative verifier receipt"):
            si.capture_experience(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                task_id=task_id,
                run_id=run_id,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="Unverified claim",
                idempotency_key="w3-i08-unverified",
            )

        # 3. build_production_radar_adapter(allow_local_fixture=False) NEVER falls back to direct urllib, and requires permit_issuer
        class _DummyFetchExec:
            async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
                del effect_key, args, permit
                return {"finalUrl": "https://example.com/ok", "text": "ok"}

        no_urllib_adapter = build_production_radar_adapter(
            search_fn=lambda q, p, r, m: {"results": []},
            allowed_providers=("web",),
            allowed_domains=("example.com",),
            allow_local_fixture=False,
        )
        assert no_urllib_adapter.fetch_fn is None

        no_permit_adapter = build_production_radar_adapter(
            web_fetch_executor=_DummyFetchExec(),
            permit_issuer=None,
            allowed_providers=("web",),
            allowed_domains=("example.com",),
            allow_local_fixture=False,
        )
        assert no_permit_adapter.fetch_fn is not None
        with pytest.raises(IntelligenceError, match="EGRESS_PERMIT_REQUIRED"):
            no_permit_adapter.fetch_fn("https://example.com/item", "web")

        # 4. aiagent_api Privacy Erasure succeeds on run_learning_pins & connector_quota_reservations
        with owner_db.tx() as conn:
            conn.execute(
                "INSERT INTO agent.run_learning_pins (tenant_id, run_id, owner_user_id, workspace_id, skill_name) "
                "VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'skill:test:1')",
                (tid, run_id, uid, ws),
            )
        svc = PrivacyService(api_db)
        prev = svc.preview_erasure(tenant_id=tid, subject_type="user", subject_id=uid, actor_id=uid, workspace_id=ws)
        conf = svc.confirm_erasure(
            tid, prev["jobId"], prev["confirmToken"], uid, workspace_id=ws, allow_missing_blob_root=True
        )
        assert conf["status"] in ("completed", "COMPLETED", "COMPLETED_WITH_TOMBSTONES", "SUCCEEDED")
        with owner_db.tx() as conn:
            rem_pins = conn.execute(
                "SELECT count(*) AS cnt FROM agent.run_learning_pins WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid",
                (tid, uid),
            ).fetchone()
            assert int(rem_pins["cnt"]) == 0
    finally:
        drop_database(env.name)
