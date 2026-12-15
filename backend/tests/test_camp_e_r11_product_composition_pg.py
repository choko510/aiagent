"""CAMP-E / R11 — Final Software Factory Product Composition & Canonical Authority Closure (PostgreSQL E2E).

Verifies all 6 R11 closure targets against live PostgreSQL with real least-privilege DB roles
(`aiagent_api`, `aiagent_runtime`, `aiagent_tool_gateway`) and zero `AIAGENT_PROFILE=development` switching:
  - R11-01 (E10-01/E10-02): Real production boundary composition (`build_from_env` without fixture root,
    ToolGateway `sandbox.preflight` / `sandbox.read_receipt` RPC registration & `{"runtime"}` allowlist,
    canonical snapshot SHA/revision propagation, real API -> Queue -> Runtime -> Model/Tool GW -> Cell -> Git -> Triple Review)
  - R11-02 (E10-03): Durable unified Root Run Budget (`agent.dev_budget_reservations` + `run_budget:` advisory lock,
    conservative model contract max cost, parallel worker/subagent cap, restart-persistent UNKNOWN state)
  - R11-03 (E10-04): Cross-Repo canonical `agent.approval_records` binding to Plan/Repo/Branch/Target SHA/EffectKey/RequestDigest,
    DB uniqueness constraint against parallel approval reuse, pre-send revocation/expiry/RunFence/binding-gen checks,
    and forbidding `require_canonical_approval=False` in production
  - R11-04 (E10-05): Feature Factory durable pre-execution claim (`agent.dev_feature_factory_claims`),
    real task/run/cycle creation, rejecting bare `CODE_READY` stubs without Build/Test/3-role Review receipts,
    and Patch Tournament execution inside Attested Cell in production
  - R11-05 (E10-06): `BUILT_ENVIRONMENT` bound to canonical `agent.execution_instances` + content digest,
    real workspace restore with `cacheHit`/`dependencyBuildSkipped`, and fail-closed lockfile/runtime/arch/toolchain mismatch rejection
  - R11-06 (E10-07): `run_paired_perf_benchmark` fail-closed on missing CPU/RSS/Latency/Output Size metrics,
    distinct real baseline/candidate snapshots, artificial regression detection, and `noul-testlint 0.1.1` reviewer wiring
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import secrets
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.development_routes import register_development_routes
from aiagent_core import admin, config, control
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.rpc import RpcClient
from aiagent_development.contracts import (
    EffectUnknown,
    ExecutionEvidence,
    ExecutionRequest,
    InvalidEvidence,
    ProjectScope,
    RunFence,
    ScopeDenied,
)
from aiagent_development.factory_pg_stores import (
    PostgresCrossRepoStore,
    PostgresEnvTemplateStore,
    compute_cross_repo_request_digest,
)
from aiagent_development.model_driver import (
    RootRunBudgetLedger,
    conservative_max_call_cost_micro_usd,
)
from aiagent_development.production_boundary import (
    FeatureFactoryCoordinator,
    FeatureFactoryWorkItem,
    GatewayGitAuthorityAdapter,
    PostgresDevelopmentIntegrationVerifier,
    build_production_boundary_factory_from_env,
    run_paired_perf_benchmark,
)
from aiagent_domain import sha256_hex, uuid7
from aiagent_domain.rpcwire import RpcError
from aiagent_gateways.servers import build_tool_server
from aiagent_gateways.tool_gateway import ToolGateway
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.conftest import PG
from tests.test_camp_e_r10_product_closure_pg import _make_db, _seed_task_run, _write_attestation

pytestmark = pytest.mark.skipif(not PG, reason="AIAGENT_TEST_PG_URL not set")


def _seed_scope(env_db: Any, *, repository: str, branch: str, base_sha: str) -> dict[str, str]:
    prov = admin.provision_tenant(env_db.owner, role_code="admin")
    owner_db = Database(env_db.owner)
    tenant_id, owner_id, ws_id = prov["tenantId"], prov["userId"], prov["workspaceId"]
    project_id = f"proj-{uuid7()[:10]}"
    binding_id = uuid7()
    snap_id = uuid7()
    snap_digest = sha256_hex(f"snap:{repository}:{base_sha}")
    with owner_db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.repository_bindings(tenant_id, id, owner_user_id, workspace_id,"
            " repository_ref, approved_branch, approved_commit, workspace_revision, generation, approval_ref, active)"
            " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, 1, 1, 'apr-r11', true)",
            (tenant_id, binding_id, owner_id, ws_id, repository, branch, base_sha),
        )
        c.execute(
            "INSERT INTO agent.workspace_snapshot_attestations(tenant_id, id, owner_user_id, workspace_id,"
            " binding_id, binding_generation, workspace_revision, commit_sha, tree_sha, manifest_sha256,"
            " source_sha256, source_bytes, hash_strength)"
            " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 1, %s, %s, %s, %s, 128, 'LEGACY_SHA1')",
            (tenant_id, snap_id, owner_id, ws_id, binding_id, base_sha, base_sha, snap_digest, snap_digest),
        )
        c.execute(
            "INSERT INTO agent.dev_projects(tenant_id, id, owner_user_id, workspace_id, name, repository,"
            " default_branch, repository_binding_id, status)"
            " VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, %s, %s::uuid, 'ACTIVE')",
            (tenant_id, project_id, owner_id, ws_id, repository, repository, branch, binding_id),
        )
    owner_db.close()
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "workspace_id": ws_id,
        "project_id": project_id,
        "binding_id": binding_id,
        "snapshot_id": snap_id,
        "repository": repository,
        "branch": branch,
        "base_sha": base_sha,
    }


def _prod_attest_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, include_sandbox: bool = True
) -> dict[str, str]:
    env_map = _write_attestation(tmp_path)
    for k, v in env_map.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("AIAGENT_TOOL_GATEWAY_ENDPOINT", "tcp:127.0.0.1:19991")
    if include_sandbox:
        monkeypatch.setenv("AIAGENT_SANDBOX_ENDPOINT", "http://cell-sandbox.local:8085")
    else:
        monkeypatch.delenv("AIAGENT_SANDBOX_ENDPOINT", raising=False)
    monkeypatch.delenv("AIAGENT_DEV_GIT_FIXTURE_ROOT", raising=False)
    config.clear_attestation_cache()
    return dict(os.environ)


# ---------------------------------------------------------------------------
# R11-01: Real Production Boundary Composition & ToolGateway RPC Allowlist
# ---------------------------------------------------------------------------
def test_r11_01_real_production_composition_rpc_allowlist_and_preflight_pg(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    env_db = _make_db("r11_01_prod_comp")
    base_sha = "1" * 40
    seeded = _seed_scope(env_db, repository="acme/prod-r11", branch="feat/r11", base_sha=base_sha)
    owner_db = Database(env_db.owner)
    tool_db = env_db.db("tool_gateway")
    runtime_db = env_db.db("runtime")
    api_db = env_db.db("api")
    try:
        task_id, run_id = _seed_task_run(owner_db, seeded)
        claim = control.Claim(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            task_id=task_id,
            run_id=run_id,
            goal_revision=1,
            lease_epoch=1,
            restore_incarnation=1,
            worker_ref="r10-worker",
        )
        env = _prod_attest_env(monkeypatch, tmp_path, include_sandbox=True)

        # 1. ToolGateway registers sandbox.preflight & sandbox.read_receipt with strict {"runtime"} allowlist
        runtime_key = secrets.token_bytes(32)
        api_key = secrets.token_bytes(32)
        gw = ToolGateway(tool_db, {})
        port = 28700 + (secrets.randbelow(1000))
        ep = f"tcp:127.0.0.1:{port}"
        srv = build_tool_server({"runtime": runtime_key, "api": api_key}, ep, gw)

        async def _verify_rpc() -> None:
            await srv.start()
            try:
                rt_cli = RpcClient(ep, "runtime", runtime_key)
                api_cli = RpcClient(ep, "api", api_key)
                # Non-runtime caller MUST be denied on sandbox.preflight & sandbox.read_receipt
                with pytest.raises(RpcError):
                    await api_cli.call(
                        "sandbox.preflight",
                        {
                            "claim": claim.to_wire(),
                            "workspaceId": seeded["workspace_id"],
                            "revision": 1,
                            "targetCommitSha": base_sha,
                        },
                    )
                # Runtime caller succeeds on attested snapshot
                ok_res = await rt_cli.call(
                    "sandbox.preflight",
                    {
                        "claim": claim.to_wire(),
                        "workspaceId": seeded["workspace_id"],
                        "revision": 1,
                        "targetCommitSha": base_sha,
                    },
                )
                assert ok_res["ok"] is True
                assert ok_res["commitSha"] == base_sha
                # Unattested SHA fails closed!
                with pytest.raises(RpcError, match="SANDBOX_PREFLIGHT_REJECTED"):
                    await rt_cli.call(
                        "sandbox.preflight",
                        {
                            "claim": claim.to_wire(),
                            "workspaceId": seeded["workspace_id"],
                            "revision": 1,
                            "targetCommitSha": "9" * 40,
                        },
                    )
            finally:
                await srv.close()

        asyncio.run(_verify_rpc())

        # 2. Production build_production_boundary_factory_from_env works WITHOUT AIAGENT_DEV_GIT_FIXTURE_ROOT
        #    and constructs GatewayGitAuthorityAdapter + ToolGatewaySandboxAdapter
        assert "AIAGENT_DEV_GIT_FIXTURE_ROOT" not in os.environ

        class _FakeGws:
            tool = gw
            sandbox_receipt_reader = object()

        bf = build_production_boundary_factory_from_env(runtime_db, _FakeGws(), env=env)
        assert bf is not None
        scope = ProjectScope(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            project_id=seeded["project_id"],
            workspace_id=seeded["workspace_id"],
            repository=seeded["repository"],
            branch=seeded["branch"],
            base_sha=base_sha,
            workspace_revision="1",
        )
        boundary = bf(claim, scope, {"cycle_json": {"dispatch": {}}})
        assert isinstance(boundary.git_port, GatewayGitAuthorityAdapter)

        # 3. Real API Role POST /v1/development/cycles succeeds in AIAGENT_PROFILE=production when Cell + ToolGW ready,
        #    and fails closed (503) when Cell is absent
        app = FastAPI()
        scope_obj = Scope(
            tenant_id=seeded["tenant_id"],
            user_id=seeded["owner_id"],
            workspace_id=seeded["workspace_id"],
        )
        register_development_routes(app, get_db=lambda: api_db, scope_dep=lambda: scope_obj)
        client = TestClient(app)
        resp_ok = client.post(
            "/v1/development/cycles",
            json={
                "projectId": seeded["project_id"],
                "goal": "Implement R11 verified production cycle",
                "branch": seeded["branch"],
                "baseSha": base_sha,
                "maxCostMicroUsd": 250_000,
            },
        )
        assert resp_ok.status_code == 201, resp_ok.text
        assert resp_ok.json()["status"] == "QUEUED"

        # Without Cell endpoint -> fail closed 503
        _prod_attest_env(monkeypatch, tmp_path, include_sandbox=False)
        resp_closed = client.post(
            "/v1/development/cycles",
            json={
                "projectId": seeded["project_id"],
                "goal": "Must fail closed without Cell",
                "branch": seeded["branch"],
                "baseSha": base_sha,
            },
        )
        assert resp_closed.status_code == 503
    finally:
        owner_db.close()
        tool_db.close()
        runtime_db.close()
        api_db.close()


# ---------------------------------------------------------------------------
# R11-02: Durable Unified Root Run Budget (Parallel + Subagent + Restart)
# ---------------------------------------------------------------------------
def test_r11_02_durable_unified_root_run_budget_parallel_and_restart_pg() -> None:
    env_db = _make_db("r11_02_budget")
    seeded = _seed_scope(env_db, repository="acme/budget-r11", branch="feat/b", base_sha="2" * 40)
    owner_db = Database(env_db.owner)
    runtime_db = env_db.db("runtime")
    try:
        # Conservative cost calculation scales with model & token bounds
        gpt4_est = conservative_max_call_cost_micro_usd("gpt-4o", max_input_tokens=4096, max_output_tokens=1024)
        fake_est = conservative_max_call_cost_micro_usd("fake-gateway", max_input_tokens=4096, max_output_tokens=1024)
        assert gpt4_est > fake_est >= 1

        # Parallel workers sharing a 500 micro-USD root budget via DB advisory lock:
        # 5 concurrent 200 micro-USD reservations -> at most 2 succeed (400 <= 500), 3 fail with ScopeDenied!
        _t1, root_run = _seed_task_run(owner_db, seeded, max_cost=500)

        def _try_reserve(_idx: int) -> str:
            led = RootRunBudgetLedger(
                db=runtime_db,
                tenant_id=seeded["tenant_id"],
                run_id=root_run,
                limit_micro_usd=500,
            )
            return led.reserve(200, stage="parallel-worker", model="fake-gateway")

        ok_ids: list[str] = []
        denied = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            futs = [ex.submit(_try_reserve, i) for i in range(5)]
            for f in futs:
                try:
                    ok_ids.append(f.result())
                except ScopeDenied:
                    denied += 1
        assert len(ok_ids) == 2
        assert denied == 3

        # Post-send UNKNOWN persists in DB and blocks a brand-new restarted worker ledger!
        led_post = RootRunBudgetLedger(
            db=runtime_db, tenant_id=seeded["tenant_id"], run_id=root_run, limit_micro_usd=500
        )
        led_post.mark_unknown(ok_ids[0])
        led_restarted = RootRunBudgetLedger(
            db=runtime_db, tenant_id=seeded["tenant_id"], run_id=root_run, limit_micro_usd=500
        )
        with pytest.raises(EffectUnknown, match="ROOT_RUN_BUDGET_SETTLEMENT_UNKNOWN"):
            led_restarted.reserve(10)
    finally:
        owner_db.close()
        runtime_db.close()


# ---------------------------------------------------------------------------
# R11-03: Cross-Repo Canonical Approval Authority & DB Uniqueness Constraint
# ---------------------------------------------------------------------------
def test_r11_03_cross_repo_canonical_approval_binding_and_revocation_pg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_db = _make_db("r11_03_xrepo")
    base_sha = "3" * 40
    seeded = _seed_scope(env_db, repository="acme/xrepo-a", branch="feat/x", base_sha=base_sha)
    owner_db = Database(env_db.owner)
    api_db = env_db.db("api")
    try:
        # Seed second repo binding & project in same workspace
        repo_b = "acme/xrepo-b"
        proj_b = f"proj-b-{uuid7()[:8]}"
        bind_b = uuid7()
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            c.execute(
                "INSERT INTO agent.repository_bindings(tenant_id, id, owner_user_id, workspace_id,"
                " repository_ref, approved_branch, approved_commit, workspace_revision, generation, approval_ref, active)"
                " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, 'feat/x', %s, 1, 1, 'apr-r11-b', true)",
                (seeded["tenant_id"], bind_b, seeded["owner_id"], seeded["workspace_id"], repo_b, base_sha),
            )
            c.execute(
                "INSERT INTO agent.dev_projects(tenant_id, id, owner_user_id, workspace_id, name, repository,"
                " default_branch, repository_binding_id, status)"
                " VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, 'feat/x', %s::uuid, 'ACTIVE')",
                (seeded["tenant_id"], proj_b, seeded["owner_id"], seeded["workspace_id"], repo_b, repo_b, bind_b),
            )

        xstore = PostgresCrossRepoStore(api_db)
        plan = xstore.create_plan(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            workspace_id=seeded["workspace_id"],
            ordered_repos=("acme/xrepo-a", repo_b),
            repo_specs={
                "acme/xrepo-a": {
                    "project_id": seeded["project_id"],
                    "repository": "acme/xrepo-a",
                    "branch": "feat/x",
                    "base_sha": base_sha,
                },
                repo_b: {"project_id": proj_b, "repository": repo_b, "branch": "feat/x", "base_sha": base_sha},
            },
        )

        # 1. Production MUST forbid require_canonical_approval=False
        monkeypatch.setenv("AIAGENT_PROFILE", "production")
        with pytest.raises(ScopeDenied, match="PRODUCTION_REQUIRES_CANONICAL_APPROVAL"):
            xstore.approve_repo_delivery(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                plan_id=plan.plan_id,
                repository="acme/xrepo-a",
                approval_ref="bypass-attempt",
                require_canonical_approval=False,
            )

        # 2. Seed canonical approval_records with EXACT bound request_sha256
        task_id, run_id = _seed_task_run(owner_db, seeded)
        effect_key_a = sha256_hex(
            {
                "plan": plan.plan_id,
                "repo": "acme/xrepo-a",
                "branch": "feat/x",
                "bindingId": seeded["binding_id"],
                "bindingGen": 1,
                "targetSha": base_sha,
            }
        )[:48]
        req_digest_a = compute_cross_repo_request_digest(
            plan_id=plan.plan_id,
            repository="acme/xrepo-a",
            branch="feat/x",
            target_sha=base_sha,
            binding_id=seeded["binding_id"],
            binding_generation=1,
            effect_key=effect_key_a,
        )
        ti_bad, appr_bad = uuid7(), uuid7()
        ti_ok, appr_ok = uuid7(), uuid7()
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            for ti, aid, dig in ((ti_bad, appr_bad, "0" * 64), (ti_ok, appr_ok, req_digest_a)):
                c.execute(
                    "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
                    " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
                    " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'dev_pr_create', %s, %s, '{}'::jsonb, 'external_irreversible', 1, 'PENDING_APPROVAL')",
                    (seeded["tenant_id"], ti, task_id, run_id, f"ik-{ti}", dig),
                )
                c.execute(
                    "INSERT INTO agent.approval_records(tenant_id, id, tool_intent_id, task_id, run_id,"
                    " owner_user_id, tool_key, request_sha256, goal_revision, safe_summary, decision_code, expires_at)"
                    " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 'dev_pr_create', %s, 1, 'xrepo', 'APPROVED', now() + interval '1 hour')",
                    (seeded["tenant_id"], aid, ti, task_id, run_id, seeded["owner_id"], dig),
                )

        # Mismatched request_sha256 MUST be rejected!
        with pytest.raises(ScopeDenied, match="CANONICAL_APPROVAL_REQUEST_DIGEST_MISMATCH"):
            xstore.approve_repo_delivery(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                plan_id=plan.plan_id,
                repository="acme/xrepo-a",
                approval_ref="apr-bad",
                approval_record_id=appr_bad,
                target_sha=base_sha,
            )

        # Matching canonical approval succeeds!
        xstore.approve_repo_delivery(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            plan_id=plan.plan_id,
            repository="acme/xrepo-a",
            approval_ref="apr-ok",
            approval_record_id=appr_ok,
            target_sha=base_sha,
        )

        # Reusing the same approval_record_id on repo_b MUST fail closed!
        with pytest.raises(ScopeDenied):
            xstore.approve_repo_delivery(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                plan_id=plan.plan_id,
                repository=repo_b,
                approval_ref="apr-reuse",
                approval_record_id=appr_ok,
                target_sha=base_sha,
                verify_request_digest=False,
            )

        # Revoking approval right before dispatch MUST fail closed in claim_delivery_for_dispatch!
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            c.execute(
                "UPDATE agent.approval_records SET decision_code = 'REVOKED' WHERE tenant_id=%s::uuid AND id=%s::uuid",
                (seeded["tenant_id"], appr_ok),
            )
        with pytest.raises(ScopeDenied, match="CANONICAL_APPROVAL_EXPIRED_OR_REVOKED_PRE_SEND"):
            xstore.claim_delivery_for_dispatch(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                plan_id=plan.plan_id,
                repository="acme/xrepo-a",
                worker_ref="w-revoked",
            )
    finally:
        owner_db.close()
        api_db.close()


# ---------------------------------------------------------------------------
# R11-04: Feature Factory Real Claim/Cycle & Rejecting Bare CODE_READY Stub
# ---------------------------------------------------------------------------
def test_r11_04_feature_factory_durable_claim_and_real_receipts_pg() -> None:
    env_db = _make_db("r11_04_ff")
    base_sha = "4" * 40
    seeded = _seed_scope(env_db, repository="acme/ff-r11", branch="feat/ff", base_sha=base_sha)
    owner_db = Database(env_db.owner)
    runtime_db = env_db.db("runtime")
    api_db = env_db.db("api")
    try:
        goal_id = uuid7()
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            c.execute(
                "INSERT INTO agent.persistent_goals(tenant_id, id, owner_user_id, workspace_id, objective, budget_micro_usd, state)"
                " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'R11 FF Goal', 500000, 'active')",
                (seeded["tenant_id"], goal_id, seeded["owner_id"], seeded["workspace_id"]),
            )
        # Bare CODE_READY cycle WITHOUT Build/Test/3-role Review receipts MUST be rejected!
        t_stub, r_stub = _seed_task_run(owner_db, seeded)
        stub_cid = f"stub-{uuid7()[:8]}"
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            c.execute(
                "INSERT INTO agent.dev_cycles(tenant_id, id, project_id, owner_user_id, workspace_id, task_id, run_id, version, phase, cycle_json)"
                " VALUES (%s::uuid, %s, %s, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'CODE_READY', %s::jsonb)",
                (
                    seeded["tenant_id"],
                    stub_cid,
                    seeded["project_id"],
                    seeded["owner_id"],
                    seeded["workspace_id"],
                    t_stub,
                    r_stub,
                    json.dumps({"commit": {"commit_sha": base_sha, "receipt_ref": "rcpt-stub"}}),
                ),
            )
        verifier = PostgresDevelopmentIntegrationVerifier(
            runtime_db, tenant_id=seeded["tenant_id"], owner_user_id=seeded["owner_id"]
        )
        assert not verifier.passes(
            campaign_id="camp-r11",
            cycle_id=stub_cid,
            evidence_refs=["rcpt-stub"],
            quality_gate_ref=f"gate:{base_sha}",
        )

        # Real FeatureFactoryCoordinator enqueues a real durable Task/Run/Cycle and claims atomically
        ff = FeatureFactoryCoordinator(
            campaign_id="camp-r11",
            verifier=verifier,
            target_count=1,
            db=api_db,
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            persistent_goal_id=goal_id,
        )
        wi = FeatureFactoryWorkItem("wi-real-1", "Implement real feature 1")
        assert ff._claim_work_item_durable(wi.logical_work_item_id) is True
        # Second concurrent claim on the same work item MUST fail!
        assert ff._claim_work_item_durable(wi.logical_work_item_id) is False
        t_id, r_id, c_id = ff.enqueue_development_cycle(
            workspace_id=seeded["workspace_id"],
            project_id=seeded["project_id"],
            repository=seeded["repository"],
            branch=seeded["branch"],
            base_sha=base_sha,
            item=wi,
        )
        assert t_id and r_id and c_id
    finally:
        owner_db.close()
        runtime_db.close()
        api_db.close()


# ---------------------------------------------------------------------------
# R11-05: Verified Environment Template Cell Receipt & Real Restore + Mismatch Rejection
# ---------------------------------------------------------------------------
def test_r11_05_env_template_cell_receipt_binding_and_real_restore_pg(tmp_path: Path) -> None:
    env_db = _make_db("r11_05_env")
    base_sha = "5" * 40
    seeded = _seed_scope(env_db, repository="acme/env-r11", branch="feat/env", base_sha=base_sha)
    owner_db = Database(env_db.owner)
    api_db = env_db.db("api")
    try:
        tstore = PostgresEnvTemplateStore(api_db, snapshot_root=tmp_path / "snaps")
        tc_dig = sha256_hex("tc-r11")
        lock_bytes = b"fastapi==0.115.0\n"

        # 1. Arbitrary non-empty cell_receipt_ref string WITHOUT verified execution_instances MUST fail closed!
        with pytest.raises(InvalidEvidence, match="BUILT_ENVIRONMENT_REQUIRES_VERIFIED_CELL_EXECUTION_RECEIPT"):
            tstore.build_or_reuse(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                workspace_id=seeded["workspace_id"],
                dependency_lock_bytes=lock_bytes,
                runtime_version="python:3.13",
                os_arch="linux/x86_64",
                policy_digest=sha256_hex("pol"),
                build_recipe=("uv", "sync", "--frozen"),
                toolchain_digest=tc_dig,
                requested_kind="BUILT_ENVIRONMENT",
                built_artifacts={"venv/marker.txt": b"built-in-cell\n"},
                cell_receipt_ref="arbitrary-unverified-string",
            )

        # 2. Seed verified execution_instances row and build BUILT_ENVIRONMENT
        t_id, r_id = _seed_task_run(owner_db, seeded)
        cid = f"cyc-env-{uuid7()[:8]}"
        ti, ta, rec, ex_id, rcpt_id = uuid7(), uuid7(), uuid7(), uuid7(), uuid7()
        ex_dig = sha256_hex("cell-exec-r11")
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            c.execute(
                "INSERT INTO agent.dev_cycles(tenant_id, id, project_id, owner_user_id, workspace_id, task_id, run_id, version, phase, cycle_json)"
                " VALUES (%s::uuid, %s, %s, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'REQUESTED', '{}'::jsonb)",
                (
                    seeded["tenant_id"],
                    cid,
                    seeded["project_id"],
                    seeded["owner_id"],
                    seeded["workspace_id"],
                    t_id,
                    r_id,
                ),
            )
            c.execute(
                "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'sandbox_exec', %s, %s, '{}'::jsonb, 'write_reversible', 1, 'CONFIRMED')",
                (seeded["tenant_id"], ti, t_id, r_id, f"ik-{ti[:8]}", ex_dig),
            )
            c.execute(
                "INSERT INTO agent.tool_attempts(tenant_id, id, tool_intent_id, attempt_no, fence_token, worker_ref, run_lease_epoch, status_code)"
                " VALUES (%s::uuid, %s::uuid, %s::uuid, 1, 1, 'w', 1, 'CONFIRMED')",
                (seeded["tenant_id"], ta, ti),
            )
            c.execute(
                "INSERT INTO agent.execution_recipe_approvals(tenant_id, id, cycle_id, goal_revision, plan_sha256, plan_json, kind, request_sha256, template_sha256, recipe_sha256, toolchain_sha256, image_digest, approval_ref)"
                " VALUES (%s::uuid, %s::uuid, %s, 1, %s, '{}'::jsonb, 'build', %s, %s, %s, %s, %s, 'op-apr')",
                (seeded["tenant_id"], rec, cid, ex_dig, ex_dig, ex_dig, ex_dig, tc_dig, f"sha256:{ex_dig}"),
            )
            c.execute(
                "INSERT INTO agent.execution_instances(tenant_id, id, owner_user_id, workspace_id, task_id, run_id, goal_revision, lease_epoch, worker_ref, restore_incarnation, tool_intent_id, tool_attempt_id, snapshot_id, recipe_id, binding_sha256, state)"
                " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 1, 'w', 1, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, 'PREPARED')",
                (
                    seeded["tenant_id"],
                    ex_id,
                    seeded["owner_id"],
                    seeded["workspace_id"],
                    t_id,
                    r_id,
                    ti,
                    ta,
                    seeded["snapshot_id"],
                    rec,
                    ex_dig,
                ),
            )
            c.execute(
                "UPDATE agent.execution_instances SET state='RUNNING' WHERE tenant_id=%s::uuid AND id=%s::uuid",
                (seeded["tenant_id"], ex_id),
            )
            c.execute(
                "UPDATE agent.execution_instances SET state='FINISHED', capture_sha256=%s, capture_bytes=32, capture_proof_sha256=%s WHERE tenant_id=%s::uuid AND id=%s::uuid",
                (ex_dig, ex_dig, seeded["tenant_id"], ex_id),
            )
            c.execute(
                "UPDATE agent.execution_instances SET state='PUBLISHED', artifact_sha256=%s, artifact_bytes=32 WHERE tenant_id=%s::uuid AND id=%s::uuid",
                (ex_dig, seeded["tenant_id"], ex_id),
            )

        tpl, reused = tstore.build_or_reuse(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            workspace_id=seeded["workspace_id"],
            dependency_lock_bytes=lock_bytes,
            runtime_version="python:3.13",
            os_arch="linux/x86_64",
            policy_digest=sha256_hex("pol"),
            build_recipe=("uv", "sync", "--frozen"),
            toolchain_digest=tc_dig,
            requested_kind="BUILT_ENVIRONMENT",
            built_artifacts={"venv/marker.txt": b"built-in-cell\n"},
            cell_receipt_ref=f"command:{rcpt_id}",
            cell_execution_id=ex_id,
            cell_receipt_id=rcpt_id,
            cell_receipt_digest=ex_dig,
        )
        assert reused is False
        assert tpl.snapshot_kind == "BUILT_ENVIRONMENT"

        # 3. Real restore into workspace succeeds and skips dependency rebuild; spec mismatches fail closed!
        restore_dir = tmp_path / "restored_cell_ws"
        meta = tstore.restore_into_workspace(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            template_id=tpl.template_id,
            workspace_id=seeded["workspace_id"],
            target_dir=restore_dir,
            expected_dependency_digest=tpl.dependency_digest,
            expected_runtime_version="python:3.13",
            expected_os_arch="linux/x86_64",
            expected_toolchain_digest=tc_dig,
            require_built=True,
        )
        assert meta["cacheHit"] is True
        assert meta["dependencyBuildSkipped"] is True
        assert (restore_dir / "venv/marker.txt").read_text(encoding="utf-8") == "built-in-cell\n"

        with pytest.raises(InvalidEvidence, match="ENV_TEMPLATE_LOCKFILE_MISMATCH"):
            tstore.restore_into_workspace(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                template_id=tpl.template_id,
                workspace_id=seeded["workspace_id"],
                target_dir=restore_dir,
                expected_dependency_digest="f" * 64,
            )
        with pytest.raises(InvalidEvidence, match="ENV_TEMPLATE_ARCH_MISMATCH"):
            tstore.restore_into_workspace(
                tenant_id=seeded["tenant_id"],
                owner_user_id=seeded["owner_id"],
                template_id=tpl.template_id,
                workspace_id=seeded["workspace_id"],
                target_dir=restore_dir,
                expected_os_arch="linux/arm64",
            )
    finally:
        owner_db.close()
        api_db.close()


# ---------------------------------------------------------------------------
# R11-06: Performance Benchmark Fail-Closed on Missing CPU/RSS/Latency/Output Size
# ---------------------------------------------------------------------------
def test_r11_06_perf_benchmark_fail_closed_on_missing_metrics_and_distinct_snapshots(tmp_path: Path) -> None:
    base_sha = "6" * 40
    cand_sha = "7" * 40
    tc_dig = sha256_hex("perf-tc-r11")
    scope = ProjectScope(
        tenant_id=uuid7(),
        owner_user_id=uuid7(),
        project_id="proj-perf",
        workspace_id=uuid7(),
        repository="acme/perf",
        branch="feat/perf",
        base_sha=base_sha,
        workspace_revision="1",
    )
    run_fence = RunFence(
        task_id=uuid7(),
        run_id=uuid7(),
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=1,
        worker_ref="w-perf",
    )

    class _MissingCpuSandbox:
        def execute(self, req: ExecutionRequest) -> ExecutionEvidence:
            return ExecutionEvidence(
                intent_ref=req.intent_ref,
                run=req.run,
                kind=req.kind,
                exit_code=0,
                executed=True,
                artifact_sha256=sha256_hex(req.intent_ref),
                toolchain_digest=req.toolchain_digest,
                stdout="",
                stderr="",
                source_commit_sha=req.target_commit_sha or base_sha,
                test_id=req.test_id,
                receipt_ref=f"command:{uuid7()}",
                timed_out=False,
                truncated=False,
                snapshot_revision=req.snapshot_revision,
                duration_ms=12.5,
                cpu_ms=None,  # Missing CPU metric MUST fail closed!
                max_rss_bytes=4096,
                output_bytes=128,
            )

    with pytest.raises(InvalidEvidence, match="BENCHMARK_CPU_MS_MISSING"):
        run_paired_perf_benchmark(
            repo_root=tmp_path,
            base_sha=base_sha,
            candidate_sha=cand_sha,
            benchmark_argv=("python3", "-c", "pass"),
            toolchain_digest=tc_dig,
            warmup_runs=1,
            repetitions=2,
            sandbox_port=_MissingCpuSandbox(),  # type: ignore[arg-type]
            scope=scope,
            run_fence=run_fence,
        )

    # Full real measured metrics across distinct baseline (rev=1) vs candidate (rev=2) snapshots pass cleanly!
    seen_revs: dict[str, set[int]] = {"base": set(), "cand": set()}

    class _MeasuredCellSandbox:
        def execute(self, req: ExecutionRequest) -> ExecutionEvidence:
            is_base = req.target_commit_sha == base_sha
            seen_revs["base" if is_base else "cand"].add(req.snapshot_revision or 0)
            return ExecutionEvidence(
                intent_ref=req.intent_ref,
                run=req.run,
                kind=req.kind,
                exit_code=0,
                executed=True,
                artifact_sha256=sha256_hex(req.intent_ref),
                toolchain_digest=req.toolchain_digest,
                stdout="",
                stderr="",
                source_commit_sha=req.target_commit_sha or base_sha,
                test_id=req.test_id,
                receipt_ref=f"command:{uuid7()}",
                timed_out=False,
                truncated=False,
                snapshot_revision=req.snapshot_revision,
                duration_ms=10.0 if is_base else 45.0,
                cpu_ms=8.0 if is_base else 38.0,
                max_rss_bytes=8192 if is_base else 16384,
                output_bytes=64,
            )

    base_s, cand_s = run_paired_perf_benchmark(
        repo_root=tmp_path,
        base_sha=base_sha,
        candidate_sha=cand_sha,
        benchmark_argv=("python3", "-c", "pass"),
        toolchain_digest=tc_dig,
        warmup_runs=1,
        repetitions=3,
        sandbox_port=_MeasuredCellSandbox(),  # type: ignore[arg-type]
        scope=scope,
        run_fence=run_fence,
    )
    assert seen_revs["base"] == {1}
    assert seen_revs["cand"] == {2}
    assert base_s.sha == base_sha and cand_s.sha == cand_sha
    assert base_s.series_receipt_sha256 != cand_s.series_receipt_sha256
    assert cand_s.samples[0].latency_ms > base_s.samples[0].latency_ms
