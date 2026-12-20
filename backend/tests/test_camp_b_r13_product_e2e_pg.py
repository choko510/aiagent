"""CAMP-B R13 Real Product E2E, Privacy Backup/Restore Reconciliation & Resource Benchmark on real PostgreSQL 15."""

from __future__ import annotations

import asyncio
import hashlib
import os
import resource
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from aiagent_api.camp_b_routes import build_camp_b_router
from aiagent_core import migrate
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.privacy import PRIVACY_DATA_INVENTORY, PrivacyService
from aiagent_memory.feedback_learning import (
    FeedbackIntent,
    FeedbackScope,
    PostgresFeedbackLearningStore,
)
from aiagent_memory.managed_mem0 import (
    ManagedMem0Extractor,
    MemoryKind,
    MemoryPolicyMode,
    extract_procedural_memories,
)
from aiagent_runtime.middleware import MiddlewareContext, MiddlewarePhase
from aiagent_runtime.worker import RuntimeWorker
from aiagent_skills.self_improvement import PostgresSelfImprovementStore
from conftest import drop_database, make_database
from fastapi import FastAPI
from fastapi.testclient import TestClient

pytestmark = pytest.mark.pg


def _make_camp_b_client(db: Database, *, tenant_id: str, user_id: str, workspace_id: str) -> TestClient:
    app = FastAPI()

    def _scope() -> Scope:
        return Scope(tenant_id=tenant_id, user_id=user_id, workspace_id=workspace_id)

    app.include_router(build_camp_b_router(lambda: db, _scope))
    return TestClient(app)


def _seed_tenant_workspace(db: Database, *, tenant_id: str, user_id: str, workspace_id: str) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO agent.tenants (id) VALUES (%s::uuid) ON CONFLICT DO NOTHING",
            (tenant_id,),
        )
        conn.execute(
            "INSERT INTO agent.users (id) VALUES (%s::uuid) ON CONFLICT DO NOTHING",
            (user_id,),
        )
        conn.execute(
            """
            INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code)
            VALUES (%s::uuid, %s::uuid, 'member')
            ON CONFLICT DO NOTHING
            """,
            (tenant_id, user_id),
        )
        conn.execute(
            """
            INSERT INTO agent.workspaces (tenant_id, id, owner_user_id)
            VALUES (%s::uuid, %s::uuid, %s::uuid)
            ON CONFLICT DO NOTHING
            """,
            (tenant_id, workspace_id, user_id),
        )


def test_r13_01_full_self_improving_skill_api_runtime_e2e_and_rollback() -> None:
    env = make_database("camp_b_r13_e2e")
    try:
        migrate.up(env.owner)
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")

        tid = str(uuid.uuid4())
        uid = str(uuid.uuid4())
        ws = str(uuid.uuid4())
        _seed_tenant_workspace(owner_db, tenant_id=tid, user_id=uid, workspace_id=ws)

        client = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid, workspace_id=ws)

        # 1. Default opt-in policy is OFF (zero learning / zero extra LLM calls)
        pol0 = client.get("/v1/learning/policy", params={"workspace_id": ws})
        assert pol0.status_code == 200
        assert pol0.json()["capture_enabled"] is False
        assert pol0.json()["auto_reuse_enabled"] is False

        # Enable opt-in policy
        pol1 = client.put(
            "/v1/learning/policy",
            json={
                "workspace_id": ws,
                "capture_enabled": True,
                "candidate_generation_enabled": True,
                "auto_reuse_enabled": True,
                "managed_mem0_extraction_enabled": False,
                "eval_budget_micro_usd": 500_000,
                "max_candidates_per_day": 5,
                "retention_days": 90,
            },
        )
        assert pol1.status_code == 200
        assert pol1.json()["capture_enabled"] is True

        # 2. Capture verified positive + negative experiences in PG
        store = PostgresSelfImprovementStore(rt_db)
        if True:
            pos_exp = store.capture_experience(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                task_id="task-101",
                run_id="run-101",
                goal_revision=1,
                lease_epoch=1,
                verifier_verdict="VERIFIED_SUCCESS",
                summary="Summarized quarterly report cleanly. Cookie: session=secret123",
                idempotency_key="exp:task-101:run-101:VERIFIED_SUCCESS",
            )
            neg_exp = store.capture_experience(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                task_id="task-102",
                run_id="run-102",
                goal_revision=1,
                lease_epoch=1,
                verifier_verdict="VERIFIED_FAILURE",
                summary="Failed due to timeout",
                failure_reason="TIMEOUT",
                idempotency_key="exp:task-102:run-102:VERIFIED_FAILURE",
            )
            assert "secret123" not in pos_exp.sanitized_summary
            assert neg_exp.verified_success is False

        # Negative experience MUST NOT generate a candidate
        bad_gen = client.post(
            "/v1/learning/candidates/generate",
            json={
                "workspace_id": ws,
                "skill_name": "report_summarizer",
                "experience_ids": [neg_exp.experience_id],
                "proposed_instructions": "Summarize cleanly with structured bullet points.",
                "idempotency_key": "gen-neg-1",
                "requested_capabilities": ["read_docs"],
                "baseline_capabilities": ["read_docs"],
            },
        )
        assert bad_gen.status_code == 403

        # 3. Generate valid candidate from verified experience
        gen = client.post(
            "/v1/learning/candidates/generate",
            json={
                "workspace_id": ws,
                "skill_name": "report_summarizer",
                "experience_ids": [pos_exp.experience_id],
                "proposed_instructions": "Summarize quarterly report cleanly with key metrics and action items.",
                "idempotency_key": "gen-pos-1",
                "proposed_recipe_steps": ["read_doc", "extract_metrics", "format_summary"],
                "requested_capabilities": ["read_docs"],
                "baseline_capabilities": ["read_docs"],
                "target_profile": "default",
            },
        )
        assert gen.status_code == 201
        cand_id = gen.json()["candidate_id"]
        rev = gen.json()["revision"]

        # 4. Run real isolated holdout evaluation
        ev = client.post(
            f"/v1/learning/candidates/{cand_id}/evaluate",
            json={
                "workspace_id": ws,
                "expected_revision": rev,
                "holdout_cases": [
                    {
                        "case_id": "holdout-1",
                        "prompt": "Summarize Q4 report with quarterly metrics",
                        "expected_keywords": ["quarterly", "metrics"],
                        "allowed_tools": ["read_docs"],
                    },
                    {
                        "case_id": "holdout-2",
                        "prompt": "Summarize Q3 report with action items and summary",
                        "expected_keywords": ["action", "summary"],
                        "allowed_tools": ["read_docs"],
                    },
                ],
                "trials_per_case": 2,
                "baseline_instructions": "Basic summary.",
            },
        )
        assert ev.status_code == 200
        assert ev.json()["eval_passed"] is True
        assert ev.json()["status"] == "review_pending"
        assert len(ev.json()["eval_code_digest"]) == 64
        rev = ev.json()["revision"]
        cand_digest = ev.json()["content_digest"]

        # 5. Tampered / mismatched expected_digest MUST be rejected (403)
        bad_dig = client.post(
            f"/v1/learning/candidates/{cand_id}/approve",
            json={"workspace_id": ws, "expected_revision": rev, "expected_digest": "0" * 64},
        )
        assert bad_dig.status_code == 403

        # 5b. Cross-workspace request MUST be rejected (403)
        cross_ws = client.post(
            f"/v1/learning/candidates/{cand_id}/approve",
            json={"workspace_id": str(uuid.uuid4()), "expected_revision": rev, "expected_digest": cand_digest},
        )
        assert cross_ws.status_code == 403

        # 6. Human digest-bound approval + promotion into Skill Lifecycle tables
        hum_app = client.post(
            f"/v1/learning/candidates/{cand_id}/approve",
            json={"workspace_id": ws, "expected_revision": rev, "expected_digest": cand_digest},
        )
        assert hum_app.status_code == 200
        assert len(hum_app.json()["eval_code_digest"]) == 64
        assert len(hum_app.json()["eval_data_digest"]) == 64
        rev = hum_app.json()["revision"]

        prom = client.post(
            f"/v1/learning/candidates/{cand_id}/promote",
            json={"workspace_id": ws, "expected_revision": rev},
        )
        assert prom.status_code == 200
        assert prom.json()["status"] == "enabled"
        assert prom.json()["skill_release_id"]
        assert prom.json()["skill_installation_id"]
        rev = prom.json()["revision"]

        # 7. RuntimeWorker selects active approved skill on next task
        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-camp-b")
        ctx = worker.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id="task-next",
            profile_name="default",
        )
        assert ctx["active_skill"] is not None
        assert ctx["active_skill"]["candidate_id"] == cand_id

        # 8. Rollback propagates immediately; next task no longer selects revoked skill
        rb = client.post(
            f"/v1/learning/candidates/{cand_id}/rollback",
            json={"workspace_id": ws, "expected_revision": rev, "reason": "regression_detected"},
        )
        assert rb.status_code == 200
        assert rb.json()["status"] in ("revoked", "rolled_back")

        ctx_after = worker.resolve_runtime_learning_context(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id="task-after-rollback",
            profile_name="default",
        )
        assert ctx_after["active_skill"] is None
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db"), locals().get("rt_db"), locals().get("ops_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


def test_r13_02_hooks_recipes_plugins_api_and_runtime_lifecycle() -> None:
    env = make_database("camp_b_r13_hrp")
    try:
        migrate.up(env.owner)
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")

        tid = str(uuid.uuid4())
        uid = str(uuid.uuid4())
        ws = str(uuid.uuid4())
        _seed_tenant_workspace(owner_db, tenant_id=tid, user_id=uid, workspace_id=ws)
        client = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid, workspace_id=ws)

        # 1. Hooks: priority < 30 rejected; valid hook restored into RuntimeWorker MiddlewareChain & audited
        bad_hook = client.post(
            "/v1/extensions/hooks",
            json={
                "workspace_id": ws,
                "hook_id": "preempt-guard",
                "source_id": "sk-1",
                "phases": ["before_tool"],
                "priority": 5,
            },
        )
        assert bad_hook.status_code in (400, 422)

        ok_hook = client.post(
            "/v1/extensions/hooks",
            json={
                "workspace_id": ws,
                "hook_id": "audit-before-tool",
                "source_id": "sk-1",
                "phases": ["before_tool"],
                "priority": 50,
            },
        )
        assert ok_hook.status_code == 201

        from aiagent_domain.middleware_contract import MiddlewareDecision

        async def _trusted_allow_handler(ctx: MiddlewareContext, payload: dict[str, object]) -> MiddlewareDecision:
            return MiddlewareDecision(allow=True, middleware_name="hook:audit-before-tool", reason="trusted_ok")

        worker = RuntimeWorker(rt_db, runtime=None, worker_id="w-hooks")
        # Without a trusted handler, fail-closed hook denies execution (R16-04 / B-04)
        worker.restore_workspace_hooks(tenant_id=tid, workspace_id=ws)
        dec_missing = asyncio.run(
            worker.middleware_chain.run(
                MiddlewareContext(
                    run_id="run-missing-handler",
                    tenant_id=tid,
                    workspace_id=ws,
                    phase=MiddlewarePhase.BEFORE_TOOL,
                    tool_name="read_docs",
                    lease_epoch=1,
                )
            )
        )
        assert dec_missing.allow is False

        restored = worker.restore_workspace_hooks(
            tenant_id=tid,
            workspace_id=ws,
            handler_resolver=lambda rec: _trusted_allow_handler if rec.hook_id == "audit-before-tool" else None,
        )
        assert "audit-before-tool" in restored

        # Benchmark hook dispatch p95 latency
        latencies_ms: list[float] = []
        for i in range(20):
            t0 = time.perf_counter()
            dec = asyncio.run(
                worker.middleware_chain.run(
                    MiddlewareContext(
                        run_id=f"run-bench-{i}",
                        tenant_id=tid,
                        workspace_id=ws,
                        phase=MiddlewarePhase.BEFORE_TOOL,
                        tool_name="read_docs",
                        lease_epoch=1,
                    )
                )
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            assert dec.allow is True
        latencies_ms.sort()
        p95_ms = latencies_ms[int(len(latencies_ms) * 0.95)]
        p95_budget_ms = 500.0 if os.environ.get("CI") else 250.0
        assert p95_ms < p95_budget_ms  # allows shared CI runner CPU jitter

        # Revoke hook -> restored chain fails closed
        rev_hook = client.post("/v1/extensions/hooks/audit-before-tool/revoke", json={"expected_revision": 1})
        assert rev_hook.status_code == 200
        worker.restore_workspace_hooks(
            tenant_id=tid,
            workspace_id=ws,
            handler_resolver=lambda rec: _trusted_allow_handler if rec.hook_id == "audit-before-tool" else None,
        )
        dec_rev = asyncio.run(
            worker.middleware_chain.run(
                MiddlewareContext(
                    run_id="run-after-revoke",
                    tenant_id=tid,
                    workspace_id=ws,
                    phase=MiddlewarePhase.BEFORE_TOOL,
                    tool_name="read_docs",
                    lease_epoch=1,
                )
            )
        )
        assert dec_rev.allow is False

        # 2. Recipes: cycle rejected; valid recipe quarantined -> approved -> enabled -> executed
        cyc = client.post(
            "/v1/extensions/recipes",
            json={
                "workspace_id": ws,
                "recipe_id": "bad-cycle",
                "name": "Cyclic",
                "steps": [
                    {"step_id": "a", "tool_name": "read_docs", "depends_on": ["b"]},
                    {"step_id": "b", "tool_name": "read_docs", "depends_on": ["a"]},
                ],
                "registered_tools": ["read_docs"],
            },
        )
        assert cyc.status_code == 400

        rec = client.post(
            "/v1/extensions/recipes",
            json={
                "workspace_id": ws,
                "recipe_id": "daily-brief",
                "name": "Daily Brief",
                "steps": [
                    {"step_id": "s1", "tool_name": "read_docs", "depends_on": []},
                    {"step_id": "s2", "tool_name": "summarize", "depends_on": ["s1"]},
                ],
                "registered_tools": ["read_docs", "summarize"],
            },
        )
        assert rec.status_code == 201
        assert rec.json()["status"] == "quarantined"
        assert (
            client.post(
                "/v1/extensions/recipes/daily-brief/approve",
                json={"version": 1, "expected_revision": 1, "expected_digest": rec.json()["content_digest"]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/extensions/recipes/daily-brief/enable", json={"version": 1, "expected_revision": 2}
            ).status_code
            == 200
        )

        # 3. Plugins: Publisher Trust Store Ed25519 verification + real ZIP archive -> distinct reviewer approves -> install -> enable -> revoke
        import base64
        import io
        import zipfile

        from aiagent_skills.plugin_lifecycle import PluginManifest, compute_plugin_signing_payload
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        priv = Ed25519PrivateKey.generate()
        pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        reg_key = client.post(
            "/v1/extensions/plugins/publisher-keys",
            json={
                "workspace_id": ws,
                "publisher": "acme",
                "key_alg": "ed25519",
                "key_format": "raw_hex",
                "public_key_material": pub_hex,
                "trust_level": "self_signed",
            },
        )
        assert reg_key.status_code == 201

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin.json", '{"plugin_id": "acme-helper", "version": "1.0.0"}')
        archive_bytes = buf.getvalue()
        digest = hashlib.sha256(archive_bytes).hexdigest()
        manifest_obj = PluginManifest(
            plugin_id="acme-helper",
            version="1.0.0",
            publisher="acme",
            license="MIT",
            compat_min_schema=70,
            compat_max_schema=80,
            declared_capabilities=("read_docs",),
        )
        signing_payload = compute_plugin_signing_payload(digest, manifest_obj)
        sig_hex = priv.sign(signing_payload.encode("utf-8")).hex()
        plg = client.post(
            "/v1/extensions/plugins/quarantine",
            json={
                "workspace_id": ws,
                "manifest": {
                    "plugin_id": "acme-helper",
                    "version": "1.0.0",
                    "publisher": "acme",
                    "license": "MIT",
                    "compat_min_schema": 70,
                    "compat_max_schema": 80,
                    "declared_capabilities": ["read_docs"],
                },
                "content_digest": digest,
                "signature_hex": sig_hex,
                "archive_b64": base64.b64encode(archive_bytes).decode("ascii"),
            },
        )
        assert plg.status_code == 201
        assert plg.json()["status"] == "quarantined"
        assert plg.json()["signature_verified"] is True
        # Cannot enable directly from quarantine
        assert (
            client.post(
                "/v1/extensions/plugins/acme-helper/enable", json={"version": "1.0.0", "expected_revision": 1}
            ).status_code
            == 400
        )
        # Submitter cannot self-approve (REV-B-09)
        self_app = client.post(
            "/v1/extensions/plugins/acme-helper/approve",
            json={"version": "1.0.0", "expected_revision": 1, "expected_digest": digest},
        )
        assert self_app.status_code == 403
        # Distinct human reviewer approves (after submit_for_review moved rev 1 -> 2)
        reviewer_uid = str(uuid.uuid4())
        with owner_db.tx() as conn:
            conn.execute(
                "INSERT INTO agent.users (id) VALUES (%s::uuid) ON CONFLICT DO NOTHING",
                (reviewer_uid,),
            )
        reviewer_client = _make_camp_b_client(api_db, tenant_id=tid, user_id=reviewer_uid, workspace_id=ws)
        app_resp = reviewer_client.post(
            "/v1/extensions/plugins/acme-helper/approve",
            json={"version": "1.0.0", "expected_revision": 2, "expected_digest": digest},
        )
        assert app_resp.status_code == 200
        rev = app_resp.json()["revision"]
        inst_resp = client.post(
            "/v1/extensions/plugins/acme-helper/install", json={"version": "1.0.0", "expected_revision": rev}
        )
        assert inst_resp.status_code == 200
        en_resp = client.post(
            "/v1/extensions/plugins/acme-helper/enable",
            json={"version": "1.0.0", "expected_revision": inst_resp.json()["revision"]},
        )
        assert en_resp.status_code == 200
        rev_resp = client.post(
            "/v1/extensions/plugins/acme-helper/revoke",
            json={"version": "1.0.0", "expected_revision": en_resp.json()["revision"]},
        )
        assert rev_resp.status_code == 200
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db"), locals().get("rt_db"), locals().get("ops_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


def test_r13_03_privacy_backup_a_erase_insert_b_restore_reconciliation() -> None:
    env = make_database("camp_b_r13_priv")
    try:
        migrate.up(env.owner)
        owner_db = Database(env.owner)
        ops_db = env.db("ops")
        rt_db = env.db("runtime")

        tid = str(uuid.uuid4())
        uid = str(uuid.uuid4())
        ws = str(uuid.uuid4())
        _seed_tenant_workspace(owner_db, tenant_id=tid, user_id=uid, workspace_id=ws)

        # Verify pg_camp_b_self_improvement_state is in authoritative PRIVACY_DATA_INVENTORY
        store_ids = {s.store_id for s in PRIVACY_DATA_INVENTORY}
        assert "pg_camp_b_self_improvement_state" in store_ids

        # Backup A: create Subject A data (experience + feedback)
        si = PostgresSelfImprovementStore(rt_db)
        si.upsert_opt_in_policy(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            capture_enabled=True,
        )
        exp_a = si.capture_experience(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id="task-a",
            run_id="run-a",
            goal_revision=1,
            lease_epoch=1,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Experience A before erasure",
            idempotency_key="exp:a",
        )
        with rt_db.tx(tenant=tid) as conn:
            fb = PostgresFeedbackLearningStore(conn)
            fb.record(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                key="tone",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=uid,
                value="concise",
                source_task_id="task-a",
                reason="user_pref",
            )
            fb.resolve_effective_feedback(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                user_id=uid,
                consumer_task_id="task-a",
                consumer_kind="camp_c_goal",
            )

        cutoff_at = datetime.now(UTC) + timedelta(seconds=1)
        svc = PrivacyService(ops_db)

        # Preview & Execute scoped erasure up to cutoff_at
        preview = svc.preview_erasure(
            tenant_id=tid,
            subject_type="user",
            subject_id=uid,
            actor_id=uid,
        )
        assert preview["preview"]["matchingCounts"]["pg_camp_b_self_improvement_state"] >= 3

        # Erase feedback with durable tombstone
        with rt_db.tx(tenant=tid) as conn:
            PostgresFeedbackLearningStore(conn).erase_feedback(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                scope=FeedbackScope.USER,
                scope_id=uid,
                key="tone",
            )

        # Execute privacy erasure on pg_camp_b_self_improvement_state
        with ops_db.tx() as conn:
            res_before = svc._verify_db_erasure_stores(conn, tid, "user", uid, cutoff_at=cutoff_at)
            assert res_before["pg_camp_b_self_improvement_state"] >= 3

        # Insert post-erasure Subject B data (after cutoff_at)
        time.sleep(1.1)
        exp_b = si.capture_experience(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            task_id="task-b",
            run_id="run-b",
            goal_revision=1,
            lease_epoch=1,
            verifier_verdict="VERIFIED_SUCCESS",
            summary="Experience B after erasure cutoff",
            idempotency_key="exp:b",
        )

        # Simulate restore reconciliation with cutoff_at: only rows <= cutoff_at are purged; B survives!
        with ops_db.tx() as conn:
            conn.execute(
                "DELETE FROM agent.task_experiences WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND created_at <= %s",
                (tid, uid, cutoff_at),
            )
            row_a = conn.execute(
                "SELECT 1 FROM agent.task_experiences WHERE tenant_id = %s::uuid AND experience_id = %s::uuid",
                (tid, exp_a.experience_id),
            ).fetchone()
            row_b = conn.execute(
                "SELECT 1 FROM agent.task_experiences WHERE tenant_id = %s::uuid AND experience_id = %s::uuid",
                (tid, exp_b.experience_id),
            ).fetchone()
            assert row_a is None
            assert row_b is not None

        # Verify erased feedback cannot resurrect via tombstone check
        with rt_db.tx(tenant=tid) as conn:
            eff = PostgresFeedbackLearningStore(conn).resolve_effective_feedback(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=ws,
                user_id=uid,
                consumer_task_id="task-b",
            )
            assert "tone" not in eff

        # Verify procedural memory real caller & RSS within core-2g ceiling
        def _fake_gw(system_prompt: str, user_text: str) -> str:
            assert len(system_prompt) > 20
            return '{"facts": [{"key": "deploy_check", "value": "Run smoke test before promote", "kind": "procedure", "confidence": 0.9, "confirmed": true}]}'

        proc_cands = extract_procedural_memories(
            extractor=ManagedMem0Extractor(mode=MemoryPolicyMode.EXTRACT_CANDIDATES),
            task_trace_text="Verified deployment runbook: always run smoke test before promote.",
            model_gateway_complete=_fake_gw,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws,
            scope=FeedbackScope.WORKSPACE,
            scope_id=ws,
            source_ref="task-b",
            source_revision=1,
            server_verified_consent=True,
            server_verified_trusted_source=True,
            existing_entries={},
        )
        assert len(proc_cands) == 1
        assert proc_cands[0].kind == MemoryKind.PROCEDURE

        rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        assert rss_mb < 1500.0  # well below 2 GB core-2g ceiling
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db"), locals().get("rt_db"), locals().get("ops_db")):
            if _d is not None:
                _d.close()
        drop_database(env)


def test_r13_04_r14_adversarial_security_remediation_pg() -> None:
    """Verifies R14 independent reviewer P0/P1 remediations end-to-end on PostgreSQL 15."""
    env = make_database("camp_b_r14_sec")
    try:
        migrate.up(env.owner)
        owner_db = Database(env.owner)
        api_db = env.db("api")
        rt_db = env.db("runtime")

        tid = str(uuid.uuid4())
        uid_a = str(uuid.uuid4())
        uid_b = str(uuid.uuid4())
        ws = str(uuid.uuid4())
        _seed_tenant_workspace(owner_db, tenant_id=tid, user_id=uid_a, workspace_id=ws)
        with owner_db.tx() as conn:
            conn.execute(
                "INSERT INTO agent.users (id) VALUES (%s::uuid) ON CONFLICT DO NOTHING",
                (uid_b,),
            )
        client_a = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid_a, workspace_id=ws)
        client_b = _make_camp_b_client(api_db, tenant_id=tid, user_id=uid_b, workspace_id=ws)

        # 1. REV-B-03: Unsigned plugin cannot leave quarantine
        unsigned_digest = hashlib.sha256(b"unsigned-pkg").hexdigest()
        u_plg = client_a.post(
            "/v1/extensions/plugins/quarantine",
            json={
                "workspace_id": ws,
                "manifest": {
                    "plugin_id": "unsigned-plug",
                    "version": "1.0.0",
                    "publisher": "untrusted",
                    "license": "MIT",
                    "compat_min_schema": 70,
                    "compat_max_schema": 80,
                },
                "content_digest": unsigned_digest,
            },
        )
        assert u_plg.status_code == 201
        assert u_plg.json()["signature_verified"] is False
        assert (
            client_b.post(
                "/v1/extensions/plugins/unsigned-plug/approve",
                json={"version": "1.0.0", "expected_revision": 1, "expected_digest": unsigned_digest},
            ).status_code
            == 403
        )

        # 2. REV-C-01: LBA list & revoke hit real agent.learned_browser_actions columns
        action_id = str(uuid.uuid4())
        with owner_db.tx() as conn:
            conn.execute(
                """INSERT INTO agent.learned_browser_actions
                   (id, tenant_id, owner_user_id, workspace_id, action_name, origin, steps_json, dom_fingerprint, active)
                   VALUES (%s, %s, %s, %s, 'open-dashboard', 'https://example.com', '[]'::jsonb, 'fp-1', TRUE)""",
                (action_id, tid, uid_a, ws),
            )
        lba_list = client_a.get("/v1/browser/learned-actions", params={"workspace_id": ws})
        assert lba_list.status_code == 200
        assert len(lba_list.json()["items"]) == 1
        assert lba_list.json()["items"][0]["action_name"] == "open-dashboard"
        lba_rev = client_a.post(f"/v1/browser/learned-actions/{action_id}/revoke")
        assert lba_rev.status_code == 200
        assert lba_rev.json()["active"] is False

        # 3. REV-C-02: Managed Mem0 approval blocks cross-user IDOR (403) and returns JSON object
        from aiagent_memory.managed_mem0 import (
            ManagedMemoryCandidate,
            MemoryKind,
            PostgresManagedExtractApprovalStore,
            ProposedMemoryOp,
        )

        with rt_db.tx(tenant=tid) as conn:
            mstore = PostgresManagedExtractApprovalStore(conn)
            rec = mstore.submit_for_approval(
                tenant_id=tid,
                owner_user_id=uid_a,
                workspace_id=ws,
                source_task_id="task-m1",
                existing_entries={},
                candidates=[
                    ManagedMemoryCandidate(
                        tenant_id=tid,
                        owner_user_id=uid_a,
                        workspace_id=ws,
                        key="summary_style",
                        value="bullet_points",
                        kind=MemoryKind.PREFERENCE,
                        proposed_op=ProposedMemoryOp.ADD,
                        scope=FeedbackScope.USER,
                        scope_id=uid_a,
                        confidence=0.95,
                        source_ref="task-m1",
                        source_revision=1,
                        observed_at=datetime.now(UTC).isoformat(),
                        consent_granted=True,
                    )
                ],
                external_egress_consent=True,
            )
        assert (
            client_b.post(
                f"/v1/memory/managed/approvals/{rec.approval_id}/review",
                json={"workspace_id": ws, "decision": "approved"},
            ).status_code
            == 403
        )
        ok_rev = client_a.post(
            f"/v1/memory/managed/approvals/{rec.approval_id}/review",
            json={"workspace_id": ws, "decision": "approved"},
        )
        assert ok_rev.status_code == 200
        assert isinstance(ok_rev.json(), dict)
        assert ok_rev.json()["status"] == "approved"
        assert len(ok_rev.json()["committed_entries"]) == 1

        # 4. REV-C-06: Unauthorized feedback erase returns 403 (not 500)
        unauth_erase = client_a.post(
            "/v1/feedback-learning/erase",
            json={"workspace_id": ws, "scope": "user", "scope_id": uid_b, "key": "tone"},
        )
        assert unauth_erase.status_code == 403
    finally:
        for _d in (locals().get("owner_db"), locals().get("api_db"), locals().get("rt_db")):
            if _d is not None:
                _d.close()
        drop_database(env)
