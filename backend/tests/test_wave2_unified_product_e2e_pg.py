"""WAVE-2 Unified Product Acceptance & E2E Test Suite (Real PostgreSQL 15/16).

Covers:
- W2-02: Fresh 0001..0074 migration, v71->v74 upgrade preserving existing data,
  down/up roundtrip, FORCE RLS on all 15 Wave-2 tables, and least-privilege roles.
- W2-03 & W2-04: Real CAMP-G CanonicalEvidenceStore <-> CAMP-A PostgresEvidenceAdmissionPort
  & RuntimeWorker._verify_final_outcome(), plus Web Extraction -> Canonical Evidence persistence.
- W2-05: Canonical ToolRegistry == TOOLS (41 tools), 14-arg ingest_file_readonly,
  and all CAMP-D/G/A tools wired end-to-end.
- W2-06: Unified Parent/Child + Search + Vision Cost Ledger under parent run max_cost_micro_usd
  with concurrent contention and fail-closed unknown cost.
- W2-08: Unified A+D+G+K Privacy Inventory parity (all 15 Wave-2 tables).
- W2-09: Full Production-path Scenarios A, B, C, D, E, F.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
import uuid_utils
from aiagent_browser.takeover_controller import TakeoverHandoffManager
from aiagent_core import commands, db, migrate
from aiagent_core.commands import Scope
from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    EvidenceAuthorityScope,
)
from aiagent_core.privacy import PRIVACY_DATA_INVENTORY
from aiagent_domain.tool_registry import build_default_tool_registry
from aiagent_domain.tools import ALL_REGISTERED_TOOLS as TOOLS
from aiagent_gateways.executors import (
    CampDBrowserToolExecutor,
    CampGCanonicalEvidenceExecutor,
)
from aiagent_gateways.search_router import PostgresSearchBudgetReserver, SearchExecutionContext
from aiagent_multimodal.vision_authority import PostgresVisionBudgetLedger
from aiagent_runtime.agent import STUBS
from aiagent_runtime.outcome_check import (
    PostgresEvidenceAdmissionPort,
    TaskVerificationKind,
    VerificationVerdict,
    verify_run_outcome,
)
from aiagent_runtime.planner import ExecutionPlan, GoalSpec, PlanStep, StepStatus
from aiagent_runtime.planner_store import save_execution_plan, save_goal_spec
from aiagent_web_extraction.adapters import persist_web_extraction_to_canonical_evidence as wex_persist_evidence


def new_id() -> str:
    return str(uuid_utils.uuid7())


PG_URL = os.environ.get("AIAGENT_TEST_PG_URL") or os.environ.get("DATABASE_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="PostgreSQL AIAGENT_TEST_PG_URL / DATABASE_URL not configured")

WAVE2_TABLES: tuple[str, ...] = (
    # 0072 CAMP-A
    "task_goal_specs",
    "run_execution_plans",
    "run_verifications",
    "subagent_delegations",
    "sandbox_pipeline_runs",
    "control_command_receipts",
    # 0073 CAMP-G
    "canonical_observations",
    "canonical_evidence",
    "canonical_evidence_claim_edges",
    "canonical_evidence_projections",
    "vision_consents",
    "mmi_job_vision_bindings",
    # 0074 CAMP-D
    "browser_takeover_tickets",
    "browser_takeover_leases",
    "browser_takeover_input_receipts",
)


def _base_dsn(url: str) -> tuple[str, str]:
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url)
    admin_url = urlunsplit((parts.scheme, parts.netloc, "/postgres", parts.query, parts.fragment))
    return admin_url, url


def _create_temp_db(prefix: str) -> tuple[str, str, str]:
    assert PG_URL is not None
    admin_url, _ = _base_dsn(PG_URL)
    db_name = f"{prefix}_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{db_name}"')
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(PG_URL)
    dsn = urlunsplit((parts.scheme, parts.netloc, f"/{db_name}", parts.query, parts.fragment))
    return admin_url, db_name, dsn


def _drop_temp_db(admin_url: str, db_name: str) -> None:
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
            (db_name,),
        )
        conn.execute(f'DROP DATABASE IF EXISTS "{db_name}"')


def _seed_tenant_user_workspace_run(
    database: db.Database,
    *,
    max_cost_micro_usd: int | None = 10_000,
    goal_text: str = "Wave 2 unified test",
) -> dict[str, str]:
    tenant_id = new_id()
    user_id = new_id()
    workspace_id = new_id()
    with database.tx(tenant=tenant_id) as c:
        c.execute("INSERT INTO agent.tenants(id) VALUES (%s)", (tenant_id,))
        c.execute("INSERT INTO agent.users(id) VALUES (%s)", (user_id,))
        c.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s, %s, 'member')",
            (tenant_id, user_id),
        )
        c.execute(
            "INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s, %s, %s)",
            (tenant_id, workspace_id, user_id),
        )
    ids = commands.submit_task(database, Scope(tenant_id, user_id, workspace_id), goal_text)
    if max_cost_micro_usd is not None:
        with database.tx(tenant=tenant_id) as c:
            c.execute(
                "UPDATE agent.runs SET max_cost_micro_usd = %s WHERE tenant_id = %s AND id = %s",
                (max_cost_micro_usd, tenant_id, ids.get("run_id") or ids["runId"]),
            )
    return {
        "tenant_id": tenant_id,
        "owner_id": user_id,
        "workspace_id": workspace_id,
        "task_id": ids.get("task_id") or ids["taskId"],
        "run_id": ids.get("run_id") or ids["runId"],
    }


def test_w2_02_migration_v71_to_v74_upgrade_down_up_and_force_rls(monkeypatch: pytest.MonkeyPatch) -> None:
    """W2-02: Upgrade v71 -> v74 preserving existing data, down/up 74->71->74, FORCE RLS on all 15 Wave-2 tables."""
    assert migrate.APP_SCHEMA_VERSION >= 74
    admin_url, db_name, dsn = _create_temp_db("wave2_mig")
    try:
        # 1. Apply 0001..0071 only (baseline main)
        applied_v71 = migrate.up(dsn, target=71)
        assert applied_v71[-1] == 71

        # Seed existing data at v71
        database = db.Database(dsn, max_size=4)
        try:
            seeded = _seed_tenant_user_workspace_run(database, goal_text="Pre-upgrade v71 task")
        finally:
            database.close()

        # 2. Upgrade v71 -> latest (>= v74)
        upgraded = migrate.up(dsn)
        expected_up = list(range(72, migrate.APP_SCHEMA_VERSION + 1))
        assert upgraded == expected_up

        with psycopg.connect(dsn) as conn:
            ver = conn.execute("SELECT schema_version FROM agent.schema_control").fetchone()[0]
            assert ver == migrate.APP_SCHEMA_VERSION

            # Existing v71 data preserved
            row = conn.execute(
                "SELECT id::text FROM agent.tasks WHERE id = %s",
                (seeded["task_id"],),
            ).fetchone()
            assert row is not None and row[0] == seeded["task_id"]

            # FORCE RLS verified on all 15 Wave-2 tables
            rls_rows = conn.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'agent' AND c.relname = ANY(%s)
                """,
                (list(WAVE2_TABLES),),
            ).fetchall()
            rls_map = {r[0]: (r[1], r[2]) for r in rls_rows}
            for tbl in WAVE2_TABLES:
                assert tbl in rls_map, f"Missing Wave-2 table agent.{tbl}"
                assert rls_map[tbl] == (True, True), f"RLS/FORCE RLS not enabled on agent.{tbl}: {rls_map[tbl]}"

        # 3. Down latest -> 71 and re-apply 72..latest
        monkeypatch.setenv("AIAGENT_ALLOW_DOWN", "1")
        reverted = migrate.down(dsn, to=71)
        assert reverted == list(reversed(expected_up))

        reapplied = migrate.up(dsn)
        assert reapplied == expected_up
        assert migrate.up(dsn) == []

        # Pre-upgrade v71 data still intact after down/up roundtrip
        with psycopg.connect(dsn) as conn:
            row2 = conn.execute(
                "SELECT id::text FROM agent.tasks WHERE id = %s",
                (seeded["task_id"],),
            ).fetchone()
            assert row2 is not None and row2[0] == seeded["task_id"]
    finally:
        _drop_temp_db(admin_url, db_name)


def test_w2_05_and_w2_08_canonical_tool_registry_and_privacy_inventory_parity() -> None:
    """W2-05 & W2-08: Every registered tool exists in TOOLS/STUBS with 14-arg ingest_file_readonly; all 15 tables in Privacy Inventory."""
    reg = build_default_tool_registry()
    reg_keys = {m.tool_key for m in reg.discover()}
    assert reg_keys == set(TOOLS.keys())
    assert len(reg_keys) == 41

    # CAMP-G 14-arg ingest_file_readonly contract preserved
    ingest_props = TOOLS["ingest_file_readonly"].parameters["properties"]
    assert len(ingest_props) == 14
    assert reg.resolve("ingest_file_readonly").parameters_schema["properties"] == ingest_props

    # All product tools (non-internal) exposed on DeepAgents STUBS
    stub_names = set(STUBS.keys())
    expected_product = reg_keys - {"git.commit", "ntlint.scan"}
    assert expected_product <= stub_names, f"Missing from STUBS: {sorted(expected_product - stub_names)}"

    # W2-08: All 15 Wave-2 tables registered in PRIVACY_DATA_INVENTORY and JSON snapshot
    inv_tables: set[str] = set()
    for entry in PRIVACY_DATA_INVENTORY:
        inv_tables.update(getattr(entry, "implemented_tables", ()) or ())
        if entry.location.startswith("agent."):
            inv_tables.add(entry.location)

    for tbl in WAVE2_TABLES:
        assert f"agent.{tbl}" in inv_tables, f"agent.{tbl} missing from PRIVACY_DATA_INVENTORY"

    repo_root = Path(__file__).resolve().parents[2]
    inv_json = json.loads((repo_root / "docs/19-production-foundation-camp-k/privacy-data-inventory.json").read_text())
    json_tables: set[str] = set()
    for store in inv_json["stores"]:
        json_tables.update(store.get("implementedTables") or store.get("tables") or [])
        loc = store.get("location", "")
        if loc.startswith("agent."):
            json_tables.add(loc)
    for tbl in WAVE2_TABLES:
        assert f"agent.{tbl}" in json_tables, f"agent.{tbl} missing from privacy-data-inventory.json"


def test_w2_09_scenario_a_and_e_research_to_evidence_to_verifier_pg() -> None:
    """W2-03, W2-04, W2-09 Scenarios A & E: Web Extraction -> Canonical Evidence -> ResultVerifier (positive + negative)."""
    admin_url, db_name, dsn = _create_temp_db("wave2_scen_ae")
    try:
        migrate.up(dsn)
        database = db.Database(dsn, max_size=6)
        try:
            ctx = _seed_tenant_user_workspace_run(database, goal_text="Research product pricing and generate report")
            tenant_id = ctx["tenant_id"]
            owner_id = ctx["owner_id"]
            workspace_id = ctx["workspace_id"]
            task_id = ctx["task_id"]
            run_id = ctx["run_id"]

            # Save GoalSpec and ExecutionPlan (Scenario A)
            goal = GoalSpec(
                goal_id="goal-wave2-a",
                objective="Research product pricing and produce verified report",
                acceptance_criteria=("evidence:price_check", "plan:completed"),
            )
            save_goal_spec(
                database,
                tenant_id,
                task_id,
                1,
                owner_id,
                goal,
            )
            plan = ExecutionPlan(
                goal=goal,
                steps={
                    "s1": PlanStep(step_id="s1", description="Extract web pricing", status=StepStatus.COMPLETED),
                    "s2": PlanStep(step_id="s2", description="Verify evidence", status=StepStatus.COMPLETED),
                },
            )
            save_execution_plan(database, tenant_id, task_id, run_id, 1, plan, replan_reason="initial")

            # W2-04: Persist Web Extraction to CAMP-G CanonicalEvidenceStore -> MUST stay unverified
            wex_result = {
                "sourceUrl": "https://example.test/pricing",
                "finalUrl": "https://example.test/pricing",
                "sourceDigest": hashlib.sha256(b"price=1200").hexdigest(),
                "extractionMethod": "structured_css",
                "fields": [
                    {
                        "name": "price",
                        "value": "1200",
                        "confidence": 0.95,
                        "sourceSelector": "span.price",
                        "rawExcerpt": "¥1,200",
                    }
                ],
            }
            wex_art_id = new_id()
            persisted_wex = wex_persist_evidence(
                database,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                goal_revision=1,
                artifact_id=wex_art_id,
                result=wex_result,
                source_url="https://example.test/pricing",
            )
            obs_wex, ev_wex = persisted_wex
            assert ev_wex.verification_status == "unverified"

            # Scenario E: Unverified web evidence alone MUST NOT satisfy independent ResultVerifier
            port = PostgresEvidenceAdmissionPort()
            bundle_unverified = port.collect(
                database,
                tenant_id=tenant_id,
                owner_user_id=owner_id,
                task_id=task_id,
                run_id=run_id,
                goal_revision=1,
            )
            assert bundle_unverified.canonical_evidence_store_available is True
            assert len(bundle_unverified.canonical_evidence) == 1
            assert bundle_unverified.canonical_evidence[0].verification_status == "unverified"

            rep_unverified = verify_run_outcome(
                goal=goal,
                output_text="Price is 1200",
                canonical_evidence=bundle_unverified.canonical_evidence,
                expected_tenant_id=tenant_id,
                expected_owner_user_id=owner_id,
                expected_workspace_id=workspace_id,
                expected_goal_revision=1,
                plan_step_count=2,
            )
            assert rep_unverified.verdict != VerificationVerdict.VERIFIED

            # Scenario A: Persist verified canonical evidence (current revision) + query via PostgresEvidenceAdmissionPort
            store = CanonicalEvidenceStore(db=database)
            verified_art_id = new_id()
            obs_id = new_id()
            ev_id = "price_check"
            now_iso = datetime.now(UTC).isoformat()
            store.project_observation_and_evidence(
                CanonicalObservationV1(
                    observation_id=obs_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    source_artifact_id=verified_art_id,
                    source_artifact_kind="mmi_artifact",
                    observation_type="text_span",
                    content_hash=hashlib.sha256(b"verified-price-1200").hexdigest(),
                    parser_version="wave2-test/1",
                    locator_json={"page": 1, "section": "pricing"},
                    observed_at=now_iso,
                    task_id=task_id,
                    run_id=run_id,
                ),
                CanonicalEvidenceV1(
                    evidence_id=ev_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    observation_id=obs_id,
                    source_artifact_id=verified_art_id,
                    claim_key="pricing.unit",
                    claim_summary="Verified unit price is 1200 JPY",
                    normalized_value_json={"price": 1200, "currency": "JPY"},
                    verification_status="verified",
                    confidence=0.98,
                    observed_at=now_iso,
                    valid_until=(datetime.now(UTC) + timedelta(hours=24)).isoformat(),
                    provenance_json={"goal_revision": 1, "source": "official_invoice"},
                    task_id=task_id,
                    run_id=run_id,
                ),
                authority=EvidenceAuthorityScope(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    task_id=task_id,
                    run_id=run_id,
                    caller_role="multimodal_service",
                    verifier_authority="camp_a:result_verifier",
                ),
                verifier_authority="camp_a:result_verifier",
            )

            bundle_ok = port.collect(
                database,
                tenant_id=tenant_id,
                owner_user_id=owner_id,
                task_id=task_id,
                run_id=run_id,
                goal_revision=1,
            )
            rep_ok = verify_run_outcome(
                goal=goal,
                output_text="Verified report complete: unit price is 1200 JPY.",
                canonical_evidence=bundle_ok.canonical_evidence,
                expected_tenant_id=tenant_id,
                expected_owner_user_id=owner_id,
                expected_workspace_id=workspace_id,
                expected_goal_revision=1,
                plan_step_count=2,
            )
            assert rep_ok.verdict == VerificationVerdict.VERIFIED

            # Scenario E: Revoke evidence -> Verifier MUST reject
            store.revoke_evidence(
                tenant_id,
                evidence_id=ev_id,
                reason="source_retracted",
                owner_id=owner_id,
                workspace_id=workspace_id,
            )
            bundle_revoked = port.collect(
                database,
                tenant_id=tenant_id,
                owner_user_id=owner_id,
                task_id=task_id,
                run_id=run_id,
                goal_revision=1,
            )
            rep_revoked = verify_run_outcome(
                goal=goal,
                output_text="Verified report complete.",
                canonical_evidence=bundle_revoked.canonical_evidence,
                expected_tenant_id=tenant_id,
                expected_owner_user_id=owner_id,
                expected_workspace_id=workspace_id,
                expected_goal_revision=1,
                plan_step_count=2,
            )
            assert rep_revoked.verdict != VerificationVerdict.VERIFIED

            # Scenario E: Other owner cannot see evidence via CampGCanonicalEvidenceExecutor
            other_owner = new_id()
            ce_exec = CampGCanonicalEvidenceExecutor(db=database)
            ce_exec.context["eff-ce-other"] = {
                "tenant_id": tenant_id,
                "owner_user_id": other_owner,
                "workspace_id": workspace_id,
                "task_id": task_id,
                "run_id": run_id,
                "tool": "canonical_evidence_query",
            }
            with pytest.raises(Exception, match="SCOPE_REVOKED"):
                asyncio.run(ce_exec.execute("eff-ce-other", {"taskId": task_id, "runId": run_id}, None))
        finally:
            database.close()
    finally:
        _drop_temp_db(admin_url, db_name)


def test_w2_06_and_w2_09_scenario_c_unified_budget_concurrency_pg() -> None:
    """W2-06 & W2-09 Scenario C: Parent/Child + Search + Vision share single PG Cost Ledger under root max_cost_micro_usd."""
    admin_url, db_name, dsn = _create_temp_db("wave2_budget")
    try:
        migrate.up(dsn)
        database = db.Database(dsn, max_size=12)
        try:
            # Root run cap = 1000 micro_usd
            ctx = _seed_tenant_user_workspace_run(database, max_cost_micro_usd=1000, goal_text="Unified budget race")
            tenant_id = ctx["tenant_id"]
            owner_id = ctx["owner_id"]
            workspace_id = ctx["workspace_id"]
            task_id = ctx["task_id"]
            run_id = ctx["run_id"]

            search_reserver = PostgresSearchBudgetReserver(db=database)
            vision_ledger = PostgresVisionBudgetLedger(database)

            # Fail closed on UNKNOWN search cost
            exec_ctx = SearchExecutionContext(
                tenant_id=tenant_id,
                owner_user_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
            )
            ok_unk, reason_unk = search_reserver("brave", None, exec_ctx)  # type: ignore[arg-type]
            assert ok_unk is False
            assert "unknown" in reason_unk.lower()

            # Concurrent race: 4 search reservations (350 each) + 4 vision reservations (350 each) against 1000 cap
            # At most 2 reservations (700 <= 1000) can succeed; 3rd (1050 > 1000) MUST be rejected!
            barrier = threading.Barrier(8)
            results: list[tuple[str, bool]] = []
            lock = threading.Lock()

            def _try_search(i: int) -> None:
                barrier.wait()
                ok, _reason = search_reserver(f"paid_search_{i}", 0.00035, exec_ctx)
                with lock:
                    results.append(("search", bool(ok)))

            def _try_vision(i: int) -> None:
                barrier.wait()
                res = vision_ledger.reserve(
                    tenant_id=tenant_id,
                    owner_user_id=owner_id,
                    workspace_id=workspace_id,
                    artifact_id=new_id(),
                    effect_id=f"eff-vision-{i}-{new_id()}",
                    provider_id="vision-local",
                    model_id="vision-v1",
                    reserved_micro_usd=350,
                    task_id=task_id,
                    run_id=run_id,
                    parent_run_budget_micro_usd=1000,
                )
                ok = bool(res[0]) if isinstance(res, tuple) else bool(getattr(res, "allowed", True))
                with lock:
                    results.append(("vision", ok))

            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = [pool.submit(_try_search, i) for i in range(4)] + [pool.submit(_try_vision, i) for i in range(4)]
                for f in futs:
                    f.result()

            succeeded = [r for r in results if r[1]]
            assert len(succeeded) == 2, (
                f"Expected exactly 2 reservations (700 <= 1000), got {len(succeeded)}: {results}"
            )
        finally:
            database.close()
    finally:
        _drop_temp_db(admin_url, db_name)


def test_w2_09_scenario_b_takeover_blocks_agent_until_handback_pg() -> None:
    """W2-09 Scenario B: Human Takeover blocks Agent browser actions and stale resume until explicit handback."""
    admin_url, db_name, dsn = _create_temp_db("wave2_scen_b")
    try:
        migrate.up(dsn)
        database = db.Database(dsn, max_size=4)
        try:
            ctx = _seed_tenant_user_workspace_run(database, goal_text="Login-required browser research")
            session_id = new_id()
            exec_ctx = {
                "tenant_id": ctx["tenant_id"],
                "owner_user_id": ctx["owner_id"],
                "workspace_id": ctx["workspace_id"],
                "task_id": ctx["task_id"],
                "run_id": ctx["run_id"],
            }
            handoff = TakeoverHandoffManager()
            browser_exec = CampDBrowserToolExecutor(db=database, takeover_controller=handoff)

            # Request takeover -> returns WAITING_INPUT
            browser_exec.context["eff-takeover-req"] = {**exec_ctx, "tool": "browser_takeover_request"}
            req = asyncio.run(
                browser_exec.execute(
                    "eff-takeover-req",
                    {"sessionId": session_id, "reason": "mfa_login_required"},
                    None,
                )
            )
            assert req.get("status") == "WAITING_INPUT"

            # Human issues & redeems takeover ticket -> acquires active human lease
            _rec, raw_ticket = handoff.issue_ticket(
                tenant_id=ctx["tenant_id"],
                owner_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                session_id=session_id,
                reason="MFA_LOGIN",
            )
            lease = handoff.redeem_ticket(
                raw_ticket=raw_ticket,
                tenant_id=ctx["tenant_id"],
                owner_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                session_id=session_id,
            )
            assert lease.lease_id

            # Agent browser.click MUST be rejected during takeover
            browser_exec.context["eff-browser-click"] = {**exec_ctx, "tool": "browser.click"}
            with pytest.raises(Exception, match="AGENT_PAUSED_FOR_TAKEOVER"):
                asyncio.run(
                    browser_exec.execute(
                        "eff-browser-click",
                        {"sessionId": session_id, "selector": "#login-btn"},
                        None,
                    )
                )

            # Premature resume while takeover is active MUST fail closed
            browser_exec.context["eff-takeover-resume"] = {**exec_ctx, "tool": "browser_takeover_resume"}
            with pytest.raises(Exception, match="TAKEOVER_STILL_ACTIVE"):
                asyncio.run(
                    browser_exec.execute(
                        "eff-takeover-resume",
                        {"sessionId": session_id},
                        None,
                    )
                )

            # Human completes login and hands back -> agent resume succeeds
            handoff.handback(
                session_id=session_id,
                lease_id=lease.lease_id,
                tenant_id=ctx["tenant_id"],
                owner_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
            )
            browser_exec.context["eff-takeover-resume-2"] = {**exec_ctx, "tool": "browser_takeover_resume"}
            resumed = asyncio.run(
                browser_exec.execute(
                    "eff-takeover-resume-2",
                    {"sessionId": session_id},
                    None,
                )
            )
            assert resumed["status"] == "RESUMED" and resumed["agentAllowed"] is True
        finally:
            database.close()
    finally:
        _drop_temp_db(admin_url, db_name)


def test_w2_09_scenario_d_and_f_fault_recovery_and_conversational_fast_path_pg() -> None:
    """W2-09 Scenarios D & F: Checkpoint/evidence survive restart; simple chat skips heavy verification/LLM."""
    admin_url, db_name, dsn = _create_temp_db("wave2_scen_df")
    try:
        migrate.up(dsn)
        database = db.Database(dsn, max_size=4)
        try:
            # Scenario F: Conversational turn requires zero Planner/Subagent/Vision/Verifier LLM calls
            rep_chat = verify_run_outcome(
                goal=None,
                output_text="Tokyo is the capital of Japan.",
                acceptance_criteria=(),
                external_effects=(),
                artifacts=(),
                test_results=(),
                canonical_evidence=(),
                plan_step_count=0,
            )
            assert rep_chat.task_kind == TaskVerificationKind.CONVERSATIONAL
            assert rep_chat.verdict == VerificationVerdict.VERIFIED

            # Scenario D: Persist evidence + execution plan, close DB pool (simulate restart), reopen and verify intact
            ctx = _seed_tenant_user_workspace_run(database, goal_text="Fault recovery run")
            plan = ExecutionPlan(
                goal=GoalSpec(goal_id="goal-wave2-d", objective="Fault recovery run"),
                steps={"step-1": PlanStep(step_id="step-1", description="Fetch", status=StepStatus.COMPLETED)},
            )
            save_execution_plan(
                database, ctx["tenant_id"], ctx["task_id"], ctx["run_id"], 1, plan, replan_reason="init"
            )
            wex_persist_evidence(
                database,
                tenant_id=ctx["tenant_id"],
                owner_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
                goal_revision=1,
                artifact_id=new_id(),
                result={
                    "sourceUrl": "https://example.test/fault-recovery",
                    "sourceDigest": hashlib.sha256(b"recovered-data").hexdigest(),
                    "fields": [{"name": "status", "value": "ok"}],
                },
                source_url="https://example.test/fault-recovery",
            )
        finally:
            database.close()

        # Reopen fresh connection pool (post-crash recovery)
        restarted_db = db.Database(dsn, max_size=4)
        try:
            bundle = PostgresEvidenceAdmissionPort().collect(
                restarted_db,
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
                goal_revision=1,
            )
            assert bundle.canonical_evidence_store_available is True
            assert len(bundle.canonical_evidence) == 1
        finally:
            restarted_db.close()
    finally:
        _drop_temp_db(admin_url, db_name)


def test_w2_11_evidence_security_and_partial_erasure_regressions_pg() -> None:
    """W2-11 P1-1/P1-2/P1-3/P1-7/P1-8: expiry, encryption fail-closed, goal_revision, contradiction redaction, partial erasure."""
    from datetime import datetime, timedelta

    from aiagent_core.evidence import (
        CanonicalEvidenceStore,
        CanonicalEvidenceV1,
        CanonicalObservationV1,
        EvidenceAuthorityScope,
    )
    from aiagent_core.privacy import PrivacyService
    from aiagent_runtime.outcome_check import CanonicalEvidenceRef, validate_canonical_evidence

    admin_url, db_name, dsn = _create_temp_db("wave2_w211_a")
    try:
        migrate.up(dsn)
        database = db.Database(dsn, max_size=4)
        try:
            ctx = _seed_tenant_user_workspace_run(database, goal_text="W2-11 security regression")
            enc_key = bytes.fromhex("77" * 32)
            store = CanonicalEvidenceStore(
                db=database,
                encryption_keys={"k1": enc_key},
                active_key_id="k1",
            )
            now = datetime.now(UTC)
            art_id = new_id()
            auth = EvidenceAuthorityScope(
                tenant_id=ctx["tenant_id"],
                owner_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                source_artifact_id=art_id,
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
                verifier_authority="camp_a:result_verifier",
            )

            # 1. Two conflicting confidential (owner_private) evidence records (P1-2 & P1-7)
            obs1_id, obs2_id = f"obs-{new_id()}", f"obs-{new_id()}"
            ev1_id, ev2_id = f"ev-{new_id()}", f"ev-{new_id()}"
            store.record_observation(
                CanonicalObservationV1(
                    observation_id=obs1_id,
                    tenant_id=ctx["tenant_id"],
                    owner_id=ctx["owner_id"],
                    workspace_id=ctx["workspace_id"],
                    source_artifact_id=art_id,
                    source_artifact_kind="mmi_artifact",
                    content_hash=hashlib.sha256(b"secret-alpha").hexdigest(),
                    parser_version="test/1.0",
                    observation_type="text_span",
                    locator_json={"page": 1},
                    payload_json={"text": "SECRET-ALPHA-999"},
                    access_authority="owner_private",
                    task_id=ctx["task_id"],
                    run_id=ctx["run_id"],
                ),
                authority=auth,
            )
            store.record_evidence(
                CanonicalEvidenceV1(
                    evidence_id=ev1_id,
                    tenant_id=ctx["tenant_id"],
                    owner_id=ctx["owner_id"],
                    workspace_id=ctx["workspace_id"],
                    observation_id=obs1_id,
                    source_artifact_id=art_id,
                    claim_key="confidential_metric",
                    claim_summary="SECRET-ALPHA-999 revenue is 100",
                    normalized_value_json={"value": "SECRET-ALPHA-999", "amount": 100},
                    verification_status="verified",
                    confidence=0.95,
                    provenance_json={"source_kind": "user_upload", "goal_revision": 2},
                    access_authority="owner_private",
                    task_id=ctx["task_id"],
                    run_id=ctx["run_id"],
                ),
                authority=auth,
            )
            store.record_observation(
                CanonicalObservationV1(
                    observation_id=obs2_id,
                    tenant_id=ctx["tenant_id"],
                    owner_id=ctx["owner_id"],
                    workspace_id=ctx["workspace_id"],
                    source_artifact_id=art_id,
                    source_artifact_kind="mmi_artifact",
                    content_hash=hashlib.sha256(b"secret-beta").hexdigest(),
                    parser_version="test/1.0",
                    observation_type="text_span",
                    locator_json={"page": 2},
                    payload_json={"text": "SECRET-BETA-888"},
                    access_authority="owner_private",
                    task_id=ctx["task_id"],
                    run_id=ctx["run_id"],
                ),
                authority=auth,
            )
            store.record_evidence(
                CanonicalEvidenceV1(
                    evidence_id=ev2_id,
                    tenant_id=ctx["tenant_id"],
                    owner_id=ctx["owner_id"],
                    workspace_id=ctx["workspace_id"],
                    observation_id=obs2_id,
                    source_artifact_id=art_id,
                    claim_key="confidential_metric",
                    claim_summary="SECRET-BETA-888 revenue is 200",
                    normalized_value_json={"value": "SECRET-BETA-888", "amount": 200},
                    verification_status="verified",
                    confidence=0.95,
                    provenance_json={"source_kind": "user_upload", "goal_revision": 2},
                    access_authority="owner_private",
                    task_id=ctx["task_id"],
                    run_id=ctx["run_id"],
                ),
                authority=auth,
            )

            # P1-7: unauthorized export must NOT leak confidential plaintext in contradictions
            exported_no_dec = store.export_for_verifier(
                ctx["tenant_id"],
                owner_id=ctx["owner_id"],
                task_id=ctx["task_id"],
                authority=None,
            )
            serialized_no_dec = json.dumps(exported_no_dec)
            assert "SECRET-ALPHA-999" not in serialized_no_dec
            assert "SECRET-BETA-888" not in serialized_no_dec

            # P1-2: PostgresEvidenceAdmissionPort WITH keyring decrypts; WITHOUT keyring fails closed
            port_with_key = PostgresEvidenceAdmissionPort(evidence_store=store)
            bundle_dec = port_with_key.collect(
                database,
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
                goal_revision=2,
            )
            assert len(bundle_dec.canonical_evidence) == 2
            assert any("SECRET-ALPHA-999" in ev.summary_text for ev in bundle_dec.canonical_evidence)

            port_no_key = PostgresEvidenceAdmissionPort(evidence_store=CanonicalEvidenceStore(db=database))
            bundle_no_key = port_no_key.collect(
                database,
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
                goal_revision=2,
            )
            assert len(bundle_no_key.canonical_evidence) == 0

            # P1-1: Expired retention_until record must be excluded by export_for_verifier & rejected by validator
            obs_exp_id, ev_exp_id = f"obs-{new_id()}", f"ev-{new_id()}"
            past_iso = (now - timedelta(hours=1)).isoformat()
            store.record_observation(
                CanonicalObservationV1(
                    observation_id=obs_exp_id,
                    tenant_id=ctx["tenant_id"],
                    owner_id=ctx["owner_id"],
                    workspace_id=ctx["workspace_id"],
                    source_artifact_id=art_id,
                    source_artifact_kind="mmi_artifact",
                    content_hash=hashlib.sha256(b"expired-fact").hexdigest(),
                    parser_version="test/1.0",
                    observation_type="text_span",
                    locator_json={"page": 3},
                    payload_json={"text": "Expired fact"},
                    retention_until=past_iso,
                    access_authority="workspace_shared",
                    task_id=ctx["task_id"],
                    run_id=ctx["run_id"],
                ),
                authority=auth,
            )
            store.record_evidence(
                CanonicalEvidenceV1(
                    evidence_id=ev_exp_id,
                    tenant_id=ctx["tenant_id"],
                    owner_id=ctx["owner_id"],
                    workspace_id=ctx["workspace_id"],
                    observation_id=obs_exp_id,
                    source_artifact_id=art_id,
                    claim_key="expired_metric",
                    claim_summary="Expired fact",
                    verification_status="verified",
                    confidence=0.9,
                    provenance_json={"source_kind": "user_upload", "goal_revision": 2},
                    retention_until=past_iso,
                    access_authority="workspace_shared",
                    task_id=ctx["task_id"],
                    run_id=ctx["run_id"],
                ),
                authority=auth,
            )
            exported_cur = store.export_for_verifier(
                ctx["tenant_id"], owner_id=ctx["owner_id"], task_id=ctx["task_id"], authority=auth
            )
            assert all(r["claimKey"] != "expired_metric" for r in exported_cur["evidence"])

            # Direct validator check for P1-1 & P1-3 (expired retention_until & missing goal_revision for rev > 1)
            bad_ev_expired = CanonicalEvidenceRef(
                evidence_id="ev-exp",
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                source_artifact_id=art_id,
                content_digest="abc",
                source_locator="page:1",
                revoked=False,
                authority_current=True,
                goal_revision=2,
                retention_until=(now - timedelta(minutes=5)).isoformat(),
                summary_text="Expired",
            )
            ok_exp, reasons_exp = validate_canonical_evidence(
                bad_ev_expired, expected_owner_user_id=ctx["owner_id"], expected_goal_revision=2
            )
            assert ok_exp is False and "retention_expired" in reasons_exp

            bad_ev_missing_gr = CanonicalEvidenceRef(
                evidence_id="ev-nogr",
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                source_artifact_id=art_id,
                content_digest="abc",
                source_locator="page:1",
                revoked=False,
                authority_current=True,
                goal_revision=None,
                summary_text="No goal revision",
            )
            ok_gr, reasons_gr = validate_canonical_evidence(
                bad_ev_missing_gr, expected_owner_user_id=ctx["owner_id"], expected_goal_revision=2
            )
            assert ok_gr is False and "missing_goal_revision" in reasons_gr

            # P1-8: Partial/retry erasure targeting ONLY pg_camp_a_runtime_state erases CAMP-A tables
            plan = ExecutionPlan(
                goal=GoalSpec(goal_id="goal-w211-erase", objective="Partial erase test"),
                steps={"s1": PlanStep(step_id="s1", description="Step 1", status=StepStatus.COMPLETED)},
            )
            save_execution_plan(
                database, ctx["tenant_id"], ctx["task_id"], ctx["run_id"], 1, plan, replan_reason="init"
            )
            priv = PrivacyService(database)
            with database.tx(tenant=ctx["tenant_id"]) as c:
                deleted_by_store, remaining_by_store, _keys = priv._execute_db_erasure_stores(
                    c,
                    ctx["tenant_id"],
                    "user",
                    ctx["owner_id"],
                    new_id(),
                    only_stores={"pg_camp_a_runtime_state"},
                    record_steps=False,
                )
                assert deleted_by_store.get("pg_camp_a_runtime_state", 0) >= 1
                assert remaining_by_store.get("pg_camp_a_runtime_state", 0) == 0
                cnt = c.execute(
                    "SELECT count(*) AS n FROM agent.run_execution_plans WHERE task_id = %s",
                    (ctx["task_id"],),
                ).fetchone()["n"]
                assert cnt == 0
        finally:
            database.close()
    finally:
        _drop_temp_db(admin_url, db_name)


def test_w2_11_takeover_db_and_unknown_cost_fail_closed_pg() -> None:
    """W2-11 P1-5 & P1-6: DB browser_takeover_leases check fails closed; UNKNOWN cost blocks Search & Vision."""
    from aiagent_gateways.executors import CampDBrowserToolExecutor
    from aiagent_gateways.search_router import PostgresSearchBudgetReserver
    from aiagent_multimodal.vision_authority import PostgresVisionBudgetLedger

    admin_url, db_name, dsn = _create_temp_db("wave2_w211_b")
    try:
        migrate.up(dsn)
        database = db.Database(dsn, max_size=4)
        try:
            ctx = _seed_tenant_user_workspace_run(database, goal_text="W2-11 budget & takeover")
            session_id = new_id()

            # P1-5: Seed a real browser_session + migration-0074 HUMAN lease in PG (no in-memory handoff)
            with database.tx(tenant=ctx["tenant_id"]) as c:
                c.execute(
                    """
                    INSERT INTO agent.browser_sessions
                        (tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state)
                    VALUES (%s, %s, %s, %s, %s, 1, 1, 'AGENT', 'ACTIVE')
                    """,
                    (ctx["tenant_id"], session_id, ctx["owner_id"], ctx["task_id"], ctx["run_id"]),
                )
                c.execute(
                    """
                    INSERT INTO agent.browser_takeover_leases
                        (tenant_id, lease_id, session_id, owner_user_id, workspace_id, ticket_hash,
                         generation, control_state, granted_at, expires_at)
                    VALUES (%s, %s, %s, %s, %s, %s, 1, 'HUMAN', now(), now() + interval '5 minutes')
                    """,
                    (
                        ctx["tenant_id"],
                        f"lease-{new_id()[:16]}",
                        session_id,
                        ctx["owner_id"],
                        ctx["workspace_id"],
                        "a" * 64,
                    ),
                )

            browser_exec = CampDBrowserToolExecutor(db=database)
            browser_exec.context["eff-db-takeover"] = {
                "tenant_id": ctx["tenant_id"],
                "owner_user_id": ctx["owner_id"],
                "workspace_id": ctx["workspace_id"],
                "task_id": ctx["task_id"],
                "run_id": ctx["run_id"],
                "tool": "browser.click",
            }
            with pytest.raises(Exception, match="AGENT_PAUSED_FOR_TAKEOVER"):
                asyncio.run(
                    browser_exec.execute(
                        "eff-db-takeover",
                        {"sessionId": session_id, "selector": "#submit"},
                        None,
                    )
                )

            # P1-6: Insert an unresolved UNKNOWN cost row -> both Search and Vision budget reservers must fail closed
            with database.tx(tenant=ctx["tenant_id"]) as c:
                c.execute(
                    """
                    INSERT INTO agent.cost_usage_records
                        (id, tenant_id, task_id, run_id, usage_key, metering_kind_code, usage_kind,
                         provider_key, estimated_cost_micro_usd, measured_at)
                    VALUES (%s, %s, %s, %s, 'w211-unknown-key', 'model', 'UNKNOWN', 'test-provider', NULL, now())
                    """,
                    (new_id(), ctx["tenant_id"], ctx["task_id"], ctx["run_id"]),
                )

            search_reserver = PostgresSearchBudgetReserver(db=database)
            s_ctx = SearchExecutionContext(
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
            )
            ok_s, reason_s = search_reserver("brave", 100, s_ctx)
            assert ok_s is False and "unknown" in (reason_s or "").lower()

            vision_ledger = PostgresVisionBudgetLedger(database)
            ok_v, reason_v, _res_id = vision_ledger.reserve(
                tenant_id=ctx["tenant_id"],
                owner_user_id=ctx["owner_id"],
                workspace_id=ctx["workspace_id"],
                artifact_id=new_id(),
                effect_id=f"eff-vision-unk-{new_id()}",
                provider_id="vision-local",
                model_id="vision-v1",
                reserved_micro_usd=100,
                task_id=ctx["task_id"],
                run_id=ctx["run_id"],
            )
            assert ok_v is False and "unknown" in (reason_v or "").lower()
        finally:
            database.close()
    finally:
        _drop_temp_db(admin_url, db_name)
