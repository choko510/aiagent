"""CAMP-E Software Factory Core Pipeline & DEV-13..19 Real Product E2E & Negative Suite (PG15/16).

Covers:
  - R1 (SPEC-GAP-0074): Real dev cycle, production opt-in + signed attestation, local Git fixture, negative security tests
  - R2 (SPEC-GAP-0073): DEV-19 paired baseline vs candidate perf guard, real slowdown blocked before PUSH_PREFLIGHT_READY
  - R3 (SPEC-GAP-0008, SPEC-GAP-0079): Optional dev-cell packaging, multi-language SCIP recipes, bounded cache & stale rejection
  - R4 (SPEC-GAP-0009, SPEC-GAP-0080): Advisory ntlint offline scan + MultiReviewerRunner wiring + consent/budget negative tests
  - R5 (SPEC-GAP-0075): DEV-15 RealPatchTournamentRunner (isolated git worktrees, CAS integration, crash/all-fail cleanup)
  - R6 (SPEC-GAP-0076): DEV-16 Cross-Repo DAG on PG15, per-repo binding auth, PARTIALLY_DELIVERED & restart PR reconciliation
  - R7 (SPEC-GAP-0077, SPEC-GAP-0078): DEV-17 Review Preferences + DEV-18 Cloud Env Templates (identical lockfile isolation, GC)
  - R8 (SPEC-GAP-0081, SPEC-GAP-0082): ReproductionProof, AdaptiveTesting, Expert Advisor consent, Feature Factory coordinator
  - R9: Privacy DSAR export + erasure verification for Migration 0078 tables
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import admin, config, control
from aiagent_core.db import Database
from aiagent_core.docker_attestation import (
    REQUIRED_DOCKER_ATTESTATION,
    AttestationPhase,
    sign_docker_attestation,
)
from aiagent_core.privacy import PrivacyService
from aiagent_development.advanced_factory import (
    CrossRepoExecutionEngine,
    PerformanceRegressionGuard,
    RealPatchTournamentRunner,
    RepoChangePlan,
)
from aiagent_development.code_intelligence import scip_pb2
from aiagent_development.code_intelligence.git_reader import GitSnapshot
from aiagent_development.code_intelligence.indexer_recipe import scip_recipe_digest, supported_scip_indexers
from aiagent_development.code_intelligence.models import AuthorizedSnapshot, Identity
from aiagent_development.code_intelligence.scip_navigation import SourceProvenance
from aiagent_development.code_intelligence.scip_service import BoundedScipIndexCache, run_advisory_ntlint_scan
from aiagent_development.contracts import (
    ExecutionRequest,
    InvalidEvidence,
    Phase,
    ProjectScope,
    ReviewVerdict,
    RunFence,
    ScopeDenied,
    StaleReference,
)
from aiagent_development.factory import ReviewerCheckSpec
from aiagent_development.factory_pg_stores import (
    PostgresCrossRepoStore,
    PostgresEnvTemplateStore,
    PostgresPerfBenchmarkStore,
    PostgresReviewPreferenceStore,
    validate_review_preference_rule,
)
from aiagent_development.model_driver import (
    build_development_runner_from_env,
    invoke_expert_advisor_via_model_gateway,
)
from aiagent_development.orchestrator import (
    AutonomousDevelopmentOrchestrator,
    DevelopmentRunConfig,
    ProposalRecord,
    assert_adaptive_tests_do_not_replace_required,
)
from aiagent_development.pg_store import PostgresCycleStore, PostgresRunAuthority, PostgresWorkspacePort
from aiagent_development.production_boundary import (
    FeatureFactoryCoordinator,
    FeatureFactoryWorkItem,
    IsolatedCellCommandExecutor,
    LocalGitFixtureWorker,
    PostgresDevelopmentIntegrationVerifier,
    PostgresGatewayAuthorization,
    PostgresReviewAttestation,
    build_production_boundary_factory_from_env,
    run_paired_perf_benchmark,
)
from aiagent_development.workflow import DevelopmentWorkflow
from aiagent_domain import sha256_hex, uuid7
from conftest import PG, drop_database, make_database

pytestmark = pytest.mark.skipif(PG is None, reason="AIAGENT_TEST_PG_URL not set")

_created_dbs: list[str] = []


@pytest.fixture(autouse=True)
def _cleanup_camp_e_dbs() -> Any:
    yield
    while _created_dbs:
        drop_database(_created_dbs.pop())


def _make_tracked_db(prefix: str) -> Any:
    env_db = make_database(prefix)
    _created_dbs.append(env_db.name)
    return env_db


def _init_git_fixture(tmp_path: Path, *, slow_candidate: bool = False) -> tuple[Path, str]:
    repo = tmp_path / "fixture_repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\nfrom src.calc import add\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self) -> None:\n"
        "        self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
    )
    (repo / "bench.py").write_text(
        "from src.calc import add\nfor _ in range(2000):\n    add(1, 2)\n",
        encoding="utf-8",
    )
    for cmd in (
        ["git", "init", "-b", "feat/camp-e"],
        ["git", "config", "user.name", "fixture"],
        ["git", "config", "user.email", "fixture@local"],
        ["git", "add", "-A"],
        ["git", "commit", "-m", "initial fixture"],
    ):
        subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo), text=True).strip()
    return repo, sha


def _seed_tenant_workspace_project_run(
    env_db: Any,
    db: Database,
    *,
    repository: str = "acme/calc-service",
    branch: str = "feat/camp-e",
    base_sha: str = "a" * 40,
) -> dict[str, str]:
    prov = admin.provision_tenant(env_db.owner, role_code="admin")
    tenant_id = prov["tenantId"]
    owner_id = prov["userId"]
    workspace_id = prov["workspaceId"]
    task_id = uuid7()
    run_id = uuid7()
    project_id = f"proj-{uuid7()}"
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            """
            INSERT INTO agent.tasks(tenant_id, id, owner_user_id, workspace_id, status_code, profile_code)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'RUNNING', 'development')
            """,
            (tenant_id, task_id, owner_id, workspace_id),
        )
        goal_text = "Implement CAMP-E feature"
        goal_sha = hashlib.sha256(goal_text.encode("utf-8")).hexdigest()
        c.execute(
            """
            INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)
            VALUES (%s::uuid, %s::uuid, 1, %s, %s, %s::uuid)
            """,
            (tenant_id, task_id, goal_text, goal_sha, owner_id),
        )
        c.execute(
            """
            INSERT INTO agent.runs(
                tenant_id, id, task_id, attempt_no, input_goal_revision, lease_epoch,
                lease_owner_ref, lease_expires_at, status_code, restore_incarnation
            )
            VALUES (%s::uuid, %s::uuid, %s::uuid, 1, 1, 1, 'worker-1', now() + interval '10 minutes', 'RUNNING', 1)
            """,
            (tenant_id, run_id, task_id),
        )
        c.execute(
            "UPDATE agent.tasks SET active_run_id = %s::uuid WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (run_id, tenant_id, task_id),
        )

        c.execute(
            """
            INSERT INTO agent.dev_projects(
                tenant_id, id, owner_user_id, workspace_id, name, repository, default_branch
            ) VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, 'main')
            """,
            (tenant_id, project_id, owner_id, workspace_id, repository, repository),
        )
    owner_db_seed = Database(env_db.owner)
    with owner_db_seed.tx(tenant=tenant_id) as oc:
        oc.execute(
            """
            INSERT INTO agent.repository_bindings (
                tenant_id, id, owner_user_id, workspace_id,
                repository_ref, approved_branch, approved_commit, workspace_revision,
                generation, approval_ref, active
            ) VALUES (
                %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                %s, %s, %s, 1, 1, 'apr-seed-canonical', true
            )
            """,
            (tenant_id, uuid7(), owner_id, workspace_id, repository, branch, base_sha),
        )
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "workspace_id": workspace_id,
        "task_id": task_id,
        "run_id": run_id,
        "project_id": project_id,
        "repository": repository,
        "branch": branch,
    }


def _write_signed_attestation(tmp_path: Path) -> dict[str, str]:
    att_dir = tmp_path / "att"
    att_dir.mkdir(parents=True, exist_ok=True)
    att_file = att_dir / "isolation.json"
    key_file = att_dir / "hmac.key"
    hmac_key = b"camp-e-test-attestation-hmac-key-0123456789abcdef"
    key_file.write_bytes(hmac_key)
    now_dt = datetime.now(UTC)
    compose_sha = "a" * 64
    att: dict[str, Any] = {
        "mode": "docker",
        "schemaVersion": "2.1",
        "attestationPhase": AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        "verifier": "camp-e-docker-verifier",
        "verifiedAt": now_dt.isoformat(),
        "expiresAt": (now_dt + timedelta(hours=12)).isoformat(),
        "deploymentIdentity": "camp-e-prod-1",
        "composeProject": "aiagent",
        "effectiveComposeSha256": compose_sha,
        "engineIdentity": "docker-27.0",
        "networkSecurityConfigSha256": "b" * 64,
        "attestationGeneration": 1,
        "containerIds": {"cell": "cid-cell-1", "api": "cid-api-1"},
        "containerDigests": {"cell": "sha256:" + "c" * 64},
        "imageDigests": {"cell": "sha256:" + "d" * 64},
        "revoked": False,
        **{k: True for k in REQUIRED_DOCKER_ATTESTATION},
    }
    signed = sign_docker_attestation(att, hmac_key)
    att_file.write_text(json.dumps(signed), encoding="utf-8")
    config.clear_attestation_cache()
    return {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ISOLATION_ATTESTATION_FILE": str(att_file),
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE": str(key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "camp-e-prod-1",
        "AIAGENT_COMPOSE_PROJECT": "aiagent",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": compose_sha,
        "AIAGENT_ENGINE_IDENTITY": "docker-27.0",
        "AIAGENT_DEVELOPMENT_PRODUCTION_OPT_IN": "1",
        "AIAGENT_DEVELOPMENT_MODEL_GATEWAY_ENABLED": "1",
        "AIAGENT_DEVELOPMENT_RUNNER_ENABLED": "1",
    }


class _DeterministicModelGateway:
    """Deterministic local test model gateway (explicitly NOT live cloud LLM credentials)."""

    def __init__(self, *, patch_files: dict[str, str]) -> None:
        self.patch_files = patch_files
        self.calls: list[dict[str, Any]] = []

    @property
    def call_count(self) -> int:
        return len(self.calls)

    def complete(self, req: Any) -> dict[str, Any]:
        system = str(getattr(req, "system", "") or (req.get("system", "") if isinstance(req, dict) else ""))
        msgs = getattr(req, "messages", None) or (req.get("messages", []) if isinstance(req, dict) else [])
        parts = [system]
        for m in msgs:
            if isinstance(m, dict):
                parts.append(str(m.get("content", "")))
            else:
                parts.append(str(getattr(m, "content", m)))
        prompt = " ".join(parts)
        self.calls.append({"system": system, "prompt": prompt})
        low = prompt.lower()
        if "proposer" in low or '"stage": "proposal"' in low:
            return {
                "text": json.dumps(
                    {
                        "summary": "Implement subtract cleanly with unit tests",
                        "approach": "Add subtract(a, b) to src/calc.py and unit tests in tests/test_calc.py",
                        "risks": ["Keep existing add() behavior unchanged"],
                    }
                ),
                "usage": {"inputTokens": 150, "outputTokens": 60, "costMicroUsd": 120},
            }
        if "verdict" in low or "reviewer" in low:
            return {
                "text": json.dumps({"verdict": "PASS", "summary": "Deterministic reviewer pass", "findings": []}),
                "usage": {"inputTokens": 120, "outputTokens": 40, "costMicroUsd": 150},
            }
        if "expert" in low or "advisor" in low:
            return {
                "text": "Deterministic expert advice: add unit tests for boundary values.",
                "usage": {"inputTokens": 90, "outputTokens": 30, "costMicroUsd": 100},
            }
        return {
            "text": json.dumps({"files": self.patch_files, "summary": "Deterministic patch"}),
            "usage": {"inputTokens": 200, "outputTokens": 80, "costMicroUsd": 250},
        }


def test_r1_production_opt_in_and_real_dev_cycle_e2e_pg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R1 (SPEC-GAP-0074): Opt-in attested production gate + real API/PG/Git/Cell dev cycle."""
    env_db = _make_tracked_db("camp_e_r1")
    db = env_db.db("api")
    repo, base_sha = _init_git_fixture(tmp_path)
    seeded = _seed_tenant_workspace_project_run(env_db, db, base_sha=base_sha)

    # 1. Default production without opt-in/attestation MUST fail closed (0 overhead)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.delenv("AIAGENT_DEV_PRODUCTION_OPT_IN", raising=False)
    monkeypatch.delenv("AIAGENT_DEV_GIT_FIXTURE_ROOT", raising=False)
    config.clear_attestation_cache()
    assert config.development_production_allowed() is False
    assert build_development_runner_from_env(db, object()) is None
    assert build_production_boundary_factory_from_env(db, object()) is None

    # 2a. Fixture root alone WITHOUT Attested Cell + Tool Gateway MUST fail closed in production (R10-01)
    att_env = _write_signed_attestation(tmp_path)
    for k, v in att_env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("AIAGENT_DEV_PRODUCTION_OPT_IN", "1")
    monkeypatch.setenv("AIAGENT_DEV_GIT_FIXTURE_ROOT", str(repo))
    monkeypatch.delenv("AIAGENT_SANDBOX_ENDPOINT", raising=False)
    monkeypatch.delenv("AIAGENT_TOOL_GATEWAY_ENDPOINT", raising=False)
    config.clear_attestation_cache()
    ok_no_cell, reasons_no_cell = config.verify_development_production_preconditions()
    assert ok_no_cell is False
    assert "ATTESTED_CELL_ENDPOINT_REQUIRED" in reasons_no_cell
    assert "TOOL_GATEWAY_ENDPOINT_REQUIRED" in reasons_no_cell
    assert build_production_boundary_factory_from_env(db, object()) is None

    # 2b. Full production authority: Attested Cell + Tool Gateway + Receipt Reader + canonical repo binding
    monkeypatch.setenv("AIAGENT_SANDBOX_ENDPOINT", "http://cell-sandbox.local:8085")
    monkeypatch.setenv("AIAGENT_TOOL_GATEWAY_ENDPOINT", "http://tool-gateway.local:8084")
    (repo / ".aiagent-repo-id").write_text(seeded["repository"], encoding="utf-8")
    (repo / ".git" / "info" / "exclude").write_text(".aiagent-repo-id\n", encoding="utf-8")
    owner_db = Database(env_db.owner)
    config.clear_attestation_cache()
    ok, reasons = config.verify_development_production_preconditions()
    assert ok is True, f"expected valid attested production preconditions, got {reasons}"
    assert config.development_production_allowed() is True

    # 3. Build DevelopmentCycleRunner from env with real ToolGateway + ReceiptReader (NO subprocess fallback!)
    from aiagent_development.contracts import ExecutionRequest, RunFence
    from aiagent_development.production_boundary import DevFixtureCommandExecutor

    class _AttestedCellToolGateway:
        def __init__(self, workdir: Path) -> None:
            self._exec = DevFixtureCommandExecutor(workdir)
            self.receipts: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}
            self.last_commit: str = base_sha
            self.last_revision: int = 1

        def preflight(self, workspace_id: str, revision: int, target_commit_sha: str) -> None:
            assert workspace_id == seeded["workspace_id"]
            assert revision >= 1
            self.last_commit = target_commit_sha
            self.last_revision = revision

        async def submit(
            self, claim_arg: control.Claim, call_id: str, tool_name: str, args: dict[str, Any]
        ) -> dict[str, Any]:
            assert tool_name == "sandbox_exec"
            argv = tuple(str(a) for a in args["argv"])
            is_test = any("unittest" in a or "pytest" in a for a in argv)
            kind = "test" if is_test else "build"
            test_id = "unit-tests" if is_test else None
            dummy_run = RunFence(
                run_id=claim_arg.run_id,
                task_id=claim_arg.task_id,
                goal_revision=claim_arg.goal_revision,
                lease_epoch=claim_arg.lease_epoch,
                restore_incarnation=claim_arg.restore_incarnation,
                worker_ref=claim_arg.worker_ref,
            )
            toolchain_digest = sha256_hex(
                {
                    "build": ["python3", "-m", "py_compile", "src/calc.py"],
                    "test": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests"],
                }
            )
            dummy_scope = ProjectScope(
                tenant_id=claim_arg.tenant_id,
                owner_user_id=claim_arg.owner_user_id,
                project_id=seeded["project_id"],
                workspace_id=seeded["workspace_id"],
                repository=seeded["repository"],
                branch="feat/camp-e",
                base_sha=base_sha,
                workspace_revision="1",
            )
            req = ExecutionRequest(
                project=dummy_scope,
                run=dummy_run,
                plan_ref="plan:r1",
                kind=kind,
                argv=argv,
                toolchain_digest=toolchain_digest,
                intent_ref=f"cell:{call_id}",
                test_id=test_id,
                target_commit_sha=self.last_commit,
                snapshot_revision=self.last_revision,
            )
            # Execute inside the mock Cell service (Runtime itself NEVER runs subprocess!)
            prev_prof = os.environ.get("AIAGENT_PROFILE")
            os.environ["AIAGENT_PROFILE"] = "development"
            try:
                ev = self._exec.execute(req)
            finally:
                if prev_prof is not None:
                    os.environ["AIAGENT_PROFILE"] = prev_prof
            eid = f"cell-exec-{uuid7()[:12]}"
            rid = f"rcpt-{uuid7()[:12]}"
            att_id = f"att-{uuid7()[:8]}"
            payload = {
                "tenant": claim_arg.tenant_id,
                "owner": claim_arg.owner_user_id,
                "task": claim_arg.task_id,
                "run": claim_arg.run_id,
                "goal": claim_arg.goal_revision,
                "lease": claim_arg.lease_epoch,
                "workspace": seeded["workspace_id"],
                "workspace_revision": self.last_revision,
                "execution": eid,
                "attempt": att_id,
                "kind": kind,
                "test_id": test_id,
                "toolchain_sha256": toolchain_digest,
                "source_commit": self.last_commit,
                "exit_code": ev.exit_code,
                "timed_out": ev.timed_out,
                "truncated": ev.truncated,
                "duration_ms": ev.duration_ms or 12.5,
                "cpu_ms": ev.cpu_ms or 8.0,
                "max_rss_bytes": ev.max_rss_bytes or 16_777_216,
                "output_bytes": ev.output_bytes or 64,
            }
            digest = sha256_hex(payload)
            self.receipts[(eid, rid)] = (payload, digest)
            return {
                "status": "CONFIRMED",
                "result": {
                    "executionId": eid,
                    "receiptId": rid,
                    "toolAttemptId": att_id,
                    "bodySha256": digest,
                },
            }

        def __call__(self, execution_id: str, receipt_id: str) -> tuple[dict[str, Any], str]:
            return self.receipts[(execution_id, receipt_id)]

    cell_tool_gw = _AttestedCellToolGateway(repo)
    gw = _DeterministicModelGateway(
        patch_files={
            "src/calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
            "tests/test_calc.py": (
                "import unittest\nfrom src.calc import add, mul\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_add(self) -> None:\n"
                "        self.assertEqual(add(2, 3), 5)\n"
                "    def test_mul(self) -> None:\n"
                "        self.assertEqual(mul(3, 4), 12)\n"
            ),
        }
    )
    gw.tool = cell_tool_gw
    gw.sandbox_receipt_reader = cell_tool_gw
    boundary_factory = build_production_boundary_factory_from_env(
        owner_db,
        gw,
        git_provider_factory=lambda repo_dir, scope: LocalGitFixtureWorker(
            repo_dir, db=owner_db, expected_repository=scope.repository, auto_bind_fixture=False
        ),
    )
    runner = build_development_runner_from_env(
        owner_db, gw, model="deterministic-test", boundary_factory=boundary_factory
    )
    assert runner is not None

    claim = control.Claim(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        task_id=seeded["task_id"],
        run_id=seeded["run_id"],
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=1,
        worker_ref="worker-1",
    )
    cycle_id = f"cyc-{uuid7()[:12]}"
    dev_cycle = {
        "id": cycle_id,
        "project_id": seeded["project_id"],
        "workspace_id": seeded["workspace_id"],
        "cycle_json": {
            "scope": {"repository": seeded["repository"], "branch": "feat/camp-e", "base_sha": base_sha},
            "dispatch": {
                "goal": "Add mul(a, b) with unit tests",
                "required_tests": ["unit-tests"],
                "build_argv": ["python3", "-m", "py_compile", "src/calc.py"],
                "test_argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests"],
                "expert_advisor_enabled": False,
            },
        },
    }
    outcome = runner._execute_sync(claim, dev_cycle)
    assert outcome.cycle.phase == Phase.CODE_READY, f"cycle={outcome.cycle}"
    assert outcome.final_status == "AWAITING_PUSH_APPROVAL"
    assert outcome.preflight is not None
    assert outcome.preflight.approval_required is True
    assert outcome.preflight.credential_mode == "LOCAL_FIXTURE"
    assert outcome.cycle.commit is not None
    assert outcome.cycle.commit.commit_sha != base_sha
    # Real telemetry captured in ExecutionEvidence
    assert all(t.duration_ms is not None and t.duration_ms > 0 for t in outcome.cycle.tests)
    # Expert advisor disabled -> exactly 3 proposals + 1 build + 3 reviews = 7 LLM calls (0 extra expert calls)
    assert gw.call_count == 7

    # Negative: protected branch 'main' MUST be refused
    bad_cycle = {
        **dev_cycle,
        "id": f"cyc-{uuid7()[:12]}",
        "cycle_json": {
            **dev_cycle["cycle_json"],
            "scope": {
                "repository": seeded["repository"],
                "branch": "main",
                "base_sha": outcome.cycle.commit.commit_sha,
            },
        },
    }
    with pytest.raises(ScopeDenied):
        runner._execute_sync(claim, bad_cycle)


def test_r2_dev19_perf_guard_blocks_real_slowdown_and_persists_receipt_pg(tmp_path: Path) -> None:
    """R2 (SPEC-GAP-0073): Real slow candidate blocked before PUSH_PREFLIGHT_READY; missing/same series rejected."""
    env_db = _make_tracked_db("camp_e_r2")
    db = env_db.db("api")
    owner_db = Database(env_db.owner)
    repo, base_sha = _init_git_fixture(tmp_path)
    seeded = _seed_tenant_workspace_project_run(env_db, db, base_sha=base_sha)

    scope = ProjectScope(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        project_id=seeded["project_id"],
        workspace_id=seeded["workspace_id"],
        repository=seeded["repository"],
        branch="feat/camp-e",
        base_sha=base_sha,
        workspace_revision="1",
    )
    run_fence = RunFence(
        task_id=seeded["task_id"],
        run_id=seeded["run_id"],
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=1,
        worker_ref="worker-1",
    )
    git_worker = LocalGitFixtureWorker(repo, db=owner_db)
    sandbox = IsolatedCellCommandExecutor(repo)
    workflow = DevelopmentWorkflow(
        runs=PostgresRunAuthority(db),
        reviewers=PostgresReviewAttestation(db),
        workspaces=PostgresWorkspacePort(db),
        gateway=PostgresGatewayAuthorization(db),
        sandbox=sandbox,
        git=git_worker,
        store=PostgresCycleStore(owner_db),
    )

    def _pass_reviewer(role: str) -> ReviewerCheckSpec:
        return ReviewerCheckSpec(
            role=role,
            reviewer_task_id=f"rev-{role}-task",
            evaluator=lambda c: ReviewVerdict(
                reviewer_task_id=f"rev-{role}-task",
                reviewer_role=role,
                target_sha=c.commit.commit_sha if c.commit else base_sha,
                passed=True,
                evidence_ref=f"rev:{role}:ok",
            ),
        )

    perf_store = PostgresPerfBenchmarkStore(db)
    orch = AutonomousDevelopmentOrchestrator(
        workflow=workflow,
        reviewer_specs=(_pass_reviewer("functional"), _pass_reviewer("security"), _pass_reviewer("ui-e2e")),
        perf_store=perf_store,
    )
    proposals = (
        ProposalRecord("p1", "architect", "arch", "clean"),
        ProposalRecord("p2", "pragmatist", "prag", "simple"),
        ProposalRecord("p3", "security", "sec", "safe"),
    )
    tc_digest = sha256_hex({"python": "3.13", "bench": "bench.py"})
    cycle_id = f"cyc-slow-{uuid7()[:10]}"
    cfg = DevelopmentRunConfig(
        project_id=scope.project_id,
        workspace_id=scope.workspace_id,
        repository=scope.repository,
        branch=scope.branch,
        base_sha=base_sha,
        goal="Introduce artificial slowdown to verify DEV-19 blocks it",
    )

    # Candidate adds a deterministic 60ms sleep to bench.py -> clear latency regression
    outcome = orch.run_cycle(
        cycle_id=cycle_id,
        config_spec=cfg,
        scope=scope,
        run=run_fence,
        change_request_ref="cr-slow",
        proposals=proposals,
        selected_strategy="p1+p2",
        required_tests=("unit-tests",),
        repo_root=repo,
        build_requests=lambda c: (
            ExecutionRequest(
                project=scope,
                run=run_fence,
                plan_ref=c.plan.plan_ref if c.plan else "p",
                kind="build",
                argv=("python3", "-m", "py_compile", "bench.py"),
                toolchain_digest=tc_digest,
                intent_ref=f"b:{cycle_id}:r{c.round_number}",
            ),
        ),
        build_patch=lambda c: git_worker.prepare_patch(
            scope,
            run_fence,
            base_sha,
            {"bench.py": "import time\ntime.sleep(0.06)\nfrom src.calc import add\nadd(1, 2)\n"},
        ),
        test_requests=lambda c: (
            ExecutionRequest(
                project=scope,
                run=run_fence,
                plan_ref=c.plan.plan_ref if c.plan else "p",
                kind="test",
                argv=("python3", "-m", "unittest", "discover", "-s", "tests"),
                toolchain_digest=tc_digest,
                intent_ref=f"t:{cycle_id}:r{c.round_number}",
                test_id="unit-tests",
                target_commit_sha=c.commit.commit_sha if c.commit else base_sha,
            ),
        ),
        perf_benchmark_runner=lambda _sc, b_sha, c_sha: run_paired_perf_benchmark(
            repo_root=repo,
            base_sha=b_sha,
            candidate_sha=c_sha,
            benchmark_argv=("python3", "bench.py"),
            toolchain_digest=tc_digest,
            warmup_runs=1,
            repetitions=3,
        ),
        require_perf_guard=True,
    )
    assert outcome.cycle.phase == Phase.BLOCKED
    assert outcome.final_status == "BLOCKED"
    assert outcome.preflight is None
    assert not any(ev.kind == "PUSH_PREFLIGHT_READY" for ev in outcome.events)
    assert any(ev.kind == "PERF_GATE_CHECKED" and "passed=False" in ev.detail for ev in outcome.events)

    # Receipt persisted in PG15
    persisted = perf_store.list_for_cycle(
        tenant_id=scope.tenant_id, owner_user_id=scope.owner_user_id, cycle_id=cycle_id
    )
    assert len(persisted) == 1
    assert persisted[0].passed is False
    assert persisted[0].comparison["delta_pct"] > 10.0

    # Negative: same series on both sides rejected
    guard = PerformanceRegressionGuard()
    same = [10.0, 10.1, 10.2]
    with pytest.raises(InvalidEvidence, match="SAME_MEASUREMENT_SERIES_FORBIDDEN"):
        guard.evaluate(baseline_ms=same, candidate_ms=same, quality_tests_passed=True, require_distinct_series=True)


def test_r3_r4_scip_packaging_cache_and_advisory_ntlint(tmp_path: Path) -> None:
    """R3 (0008, 0079) & R4 (0009, 0080): Optional dev-cell packaging, multi-lang SCIP cache, advisory ntlint."""
    # Verify Dockerfile.cell keeps core cell image lean (zero Node/SCIP bloat) and optional Dockerfile.cell-dev-toolchain pins read-only tools
    docker_dir = Path(__file__).resolve().parents[2] / "deploy" / "docker"
    core_df = (docker_dir / "Dockerfile.cell").read_text(encoding="utf-8")
    assert "nodejs" not in core_df and "scip-python" not in core_df and "noul-testlint" not in core_df
    dev_df = (docker_dir / "Dockerfile.cell-dev-toolchain").read_text(encoding="utf-8")
    assert "SCIP_PYTHON_VERSION=0.6.8" in dev_df
    assert "SCIP_TYPESCRIPT_VERSION=0.4.0" in dev_df
    assert "NTLINT_VERSION=0.1.1" in dev_df
    assert "RUST_ANALYZER_VERSION=2025-02-03" in dev_df
    assert "--ignore-scripts" in dev_df
    assert 'npm_config_offline="true"' in dev_df
    assert "chmod -R a-w" in dev_df

    # Multi-language SCIP recipes
    specs = supported_scip_indexers()
    assert set(specs.keys()) == {"python", "typescript", "rust"}
    assert len({scip_recipe_digest("python"), scip_recipe_digest("typescript"), scip_recipe_digest("rust")}) == 3

    # Build a real local git repo + minimal SCIP protobuf index & test BoundedScipIndexCache + stale/scope rejection
    scip_repo = tmp_path / "scip_repo"
    scip_repo.mkdir()
    src_bytes = b"def greet():\n    return 'hi'\n"
    (scip_repo / "app.py").write_bytes(src_bytes)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=scip_repo, check=True)
    subprocess.run(["git", "config", "user.email", "ci@example.test"], cwd=scip_repo, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=scip_repo, check=True)
    subprocess.run(["git", "add", "app.py"], cwd=scip_repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=scip_repo, check=True)
    commit_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=scip_repo, text=True).strip()
    blob_id = subprocess.check_output(["git", "rev-parse", "HEAD:app.py"], cwd=scip_repo, text=True).strip()
    src_sha = hashlib.sha256(src_bytes).hexdigest()
    tc_digest = scip_recipe_digest("python")
    ident = Identity(
        tenant_id="tenant-a",
        owner_id="owner-a",
        binding_id="ws-a",
        revision="1",
        commit=commit_sha,
    )
    snap = GitSnapshot(
        AuthorizedSnapshot(identity=ident, repository=scip_repo),
        Path(subprocess.check_output(["which", "git"], text=True).strip()),
    )
    assert snap.tree
    idx = scip_pb2.Index()
    idx.metadata.tool_info.name = "scip-python"
    idx.metadata.tool_info.version = "0.6.8"
    idx.metadata.text_document_encoding = 1
    doc = idx.documents.add()
    doc.relative_path = "app.py"
    occ_def = doc.occurrences.add()
    occ_def.range.extend([0, 4, 9])
    occ_def.symbol = "scip-python python acme 1.0 app/greet()."
    occ_def.symbol_roles = 1  # Definition
    occ_ref = doc.occurrences.add()
    occ_ref.range.extend([1, 4, 9])
    occ_ref.symbol = "scip-python python acme 1.0 app/greet()."
    occ_ref.symbol_roles = 0  # Reference
    scip_bytes = idx.SerializeToString()

    cache = BoundedScipIndexCache(max_entries=2, max_bytes=1024 * 1024)
    cache.load_and_cache(
        tenant_id="tenant-a",
        owner_id="owner-a",
        workspace_id="ws-a",
        repository="acme/demo",
        language="python",
        snapshot=snap,
        scip_bytes=scip_bytes,
        toolchain_digest=tc_digest,
        source_files=(SourceProvenance("app.py", blob_id, src_sha),),
    )
    res = cache.query_symbol(
        tenant_id="tenant-a",
        owner_id="owner-a",
        workspace_id="ws-a",
        repository="acme/demo",
        expected_commit_sha=commit_sha,
        symbol="scip-python python acme 1.0 app/greet().",
    )
    assert len(res["definitions"]) == 1 and res["definitions"][0]["path"] == "app.py"
    assert len(res["references"]) == 1

    # Negative: stale commit SHA rejected; cross-tenant rejected
    with pytest.raises(StaleReference, match="SCIP_INDEX_STALE_COMMIT"):
        cache.query_symbol(
            tenant_id="tenant-a",
            owner_id="owner-a",
            workspace_id="ws-a",
            repository="acme/demo",
            expected_commit_sha="f" * 40,
            symbol="scip-python python acme 1.0 app/greet().",
        )
    with pytest.raises(ScopeDenied, match="SCIP_INDEX_NOT_FOUND_FOR_SCOPE"):
        cache.query_symbol(
            tenant_id="tenant-b",
            owner_id="owner-b",
            workspace_id="ws-b",
            repository="acme/demo",
            expected_commit_sha=commit_sha,
            symbol="scip-python python acme 1.0 app/greet().",
        )

    # R4: Offline advisory ntlint scan + negative consent/budget gates
    nt_out = run_advisory_ntlint_scan(
        source_sha=commit_sha,
        test_files={"tests/test_sample.py": "def test_x():\n    assert True\n    time.sleep(1)\n"},
        offline_only=True,
    )
    assert nt_out.offline_mode is True and nt_out.llm_calls_made == 0
    assert len(nt_out.report.findings) == 2
    with pytest.raises(ScopeDenied, match="NTLINT_LLM_CONSENT_REQUIRED"):
        run_advisory_ntlint_scan(
            source_sha=commit_sha,
            test_files={"tests/test_sample.py": "def test_x(): pass\n"},
            offline_only=False,
            llm_consent_granted=False,
        )


def test_r5_r6_r7_r8_r9_tournament_cross_repo_prefs_templates_feature_factory_and_privacy_pg(tmp_path: Path) -> None:
    """R5..R9: Real Patch Tournament, Cross-Repo DAG partial delivery, Prefs, Env Templates, Feature Factory & Privacy."""
    env_db = _make_tracked_db("camp_e_r5_r9")
    db = env_db.db("api")
    repo, base_sha = _init_git_fixture(tmp_path)

    # --- R5: DEV-15 Real Patch Tournament (3 isolated worktrees, security oracle rejects eval(), winner integrated) ---
    wt_parent = tmp_path / "worktrees"
    tournament = RealPatchTournamentRunner(max_candidates=3)
    t_out = tournament.execute(
        repo_root=repo,
        worktree_parent=wt_parent,
        base_sha=base_sha,
        candidate_ids=("cand-eval", "cand-good", "cand-failtest"),
        shared_budget_micro_usd=100_000,
        generate_candidate_files=lambda cid, _wt: (
            {
                "src/calc.py": (
                    "def add(a, b): return eval(f'{a}+{b}')\n"
                    if cid == "cand-eval"
                    else "def add(a: int, b: int) -> int:\n    return a + b\n# optimized\n"
                    if cid == "cand-good"
                    else "def add(a: int, b: int) -> int:\n    return a - b\n"
                )
            },
            10_000,
        ),
        run_test_oracle=lambda wt: (
            subprocess.run(
                ["python3", "-B", "-m", "unittest", "discover", "-s", "tests"], cwd=str(wt), capture_output=True
            ).returncode
            == 0,
            0.9,
        ),
        run_security_oracle=lambda _wt, diff: ("eval(" not in diff, 0.9),
        run_post_integration_tests=lambda r: (
            subprocess.run(
                ["python3", "-B", "-m", "unittest", "discover", "-s", "tests"], cwd=str(r), capture_output=True
            ).returncode
            == 0
        ),
        run_post_integration_triple_review=lambda _r, _sha: True,
    )
    assert t_out.all_failed is False
    assert t_out.winner_id == "cand-good"
    assert t_out.integrated_sha is not None and t_out.integrated_sha != base_sha
    assert t_out.post_integration_tests_passed is True and t_out.post_integration_reviews_passed is True
    # All worktrees cleaned up on disk & zero branch pollution
    assert not any(wt_parent.iterdir())
    branches = subprocess.check_output(["git", "branch", "--list"], cwd=str(repo), text=True).splitlines()
    assert len(branches) == 1

    # Negative: stale integration HEAD fails closed
    with pytest.raises(StaleReference, match="TOURNAMENT_STALE_INTEGRATION_HEAD"):
        tournament.execute(
            repo_root=repo,
            worktree_parent=wt_parent,
            base_sha=base_sha,
            candidate_ids=("c1", "c2"),
            shared_budget_micro_usd=50_000,
            generate_candidate_files=lambda cid, _wt: ({"src/calc.py": f"# {cid}\ndef add(a,b): return a+b\n"}, 5_000),
            run_test_oracle=lambda _wt: (True, 0.8),
            run_security_oracle=lambda _wt, _d: (True, 0.8),
            run_post_integration_tests=lambda _r: True,
            run_post_integration_triple_review=lambda _r, _s: True,
            expected_integration_head=base_sha,  # HEAD moved to t_out.integrated_sha!
        )

    # --- R6: DEV-16 Cross-Repo DAG & Partial Delivery / Restart Reconciliation on PG15 ---
    seeded_a = _seed_tenant_workspace_project_run(env_db, db, repository="acme/core-lib", base_sha=base_sha)
    proj_b_id = f"proj-{uuid7()}"
    with db.tx(tenant=seeded_a["tenant_id"]) as c:
        c.execute(
            """
            INSERT INTO agent.dev_projects(
                tenant_id, id, owner_user_id, workspace_id, name, repository, default_branch
            ) VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, 'main')
            """,
            (
                seeded_a["tenant_id"],
                proj_b_id,
                seeded_a["owner_id"],
                seeded_a["workspace_id"],
                "acme/api-svc",
                "acme/api-svc",
            ),
        )
    with Database(env_db.owner).tx(tenant=seeded_a["tenant_id"]) as c_own:
        c_own.execute(
            """
            INSERT INTO agent.repository_bindings(
                tenant_id, id, owner_user_id, workspace_id,
                repository_ref, approved_branch, approved_commit, workspace_revision,
                generation, approval_ref, active
            ) VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'acme/api-svc', 'feat/camp-e', %s, 1, 1, 'apr-b', true)
            """,
            (seeded_a["tenant_id"], uuid7(), seeded_a["owner_id"], seeded_a["workspace_id"], base_sha),
        )
    xstore = PostgresCrossRepoStore(db)
    xengine = CrossRepoExecutionEngine(xstore)

    # Negative: unauthorized repo fails closed
    with pytest.raises(ScopeDenied, match="CROSS_REPO_UNAUTHORIZED_BINDING"):
        xengine.plan_and_persist(
            tenant_id=seeded_a["tenant_id"],
            owner_user_id=seeded_a["owner_id"],
            workspace_id=seeded_a["workspace_id"],
            changes=[RepoChangePlan("acme/unauthorized", "1.0")],
            repo_specs={
                "acme/unauthorized": {
                    "project_id": "proj-missing",
                    "repository": "acme/unauthorized",
                    "base_sha": base_sha,
                }
            },
        )

    plan = xengine.plan_and_persist(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        changes=[
            RepoChangePlan("acme/api-svc", "2.0", depends_on_repos=("acme/core-lib",), approved=True),
            RepoChangePlan("acme/core-lib", "2.0", approved=True),
        ],
        repo_specs={
            "acme/core-lib": {
                "project_id": seeded_a["project_id"],
                "repository": "acme/core-lib",
                "base_sha": base_sha,
                "approved": True,
                "approval_ref": "apr-1",
            },
            "acme/api-svc": {
                "project_id": proj_b_id,
                "repository": "acme/api-svc",
                "base_sha": base_sha,
                "approved": True,
                "approval_ref": "apr-2",
            },
        },
    )
    assert plan.ordered_repos == ("acme/core-lib", "acme/api-svc")
    xstore.approve_repo_delivery(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        plan_id=plan.plan_id,
        repository="acme/core-lib",
        approval_ref="apr-1",
        require_canonical_approval=False,
    )
    xstore.approve_repo_delivery(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        plan_id=plan.plan_id,
        repository="acme/api-svc",
        approval_ref="apr-2",
        require_canonical_approval=False,
    )

    pr_calls: list[str] = []

    def _deliver_first_attempt(repo_name: str, _idem: str, _sha: str) -> tuple[str, str, str]:
        pr_calls.append(repo_name)
        if repo_name == "acme/core-lib":
            return ("DELIVERED", "PR-101", "https://fixture.local/acme/core-lib/pull/101")
        raise RuntimeError("DOWNSTREAM_TRANSIENT_FAILURE")

    partial = xengine.execute_deliveries(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        plan_id=plan.plan_id,
        run_compatibility_tests=lambda _p: sha256_hex("compat-ok"),
        deliver_repo_pr=_deliver_first_attempt,
    )
    assert partial.status == "PARTIALLY_DELIVERED"
    assert pr_calls == ["acme/core-lib", "acme/api-svc"]

    # Restart BEFORE reconciliation: UNKNOWN delivery MUST fail closed (never blindly duplicate!)
    def _deliver_resume(repo_name: str, _idem: str, _sha: str) -> tuple[str, str, str]:
        pr_calls.append(repo_name)
        return ("DELIVERED", "PR-202", "https://fixture.local/acme/api-svc/pull/202")

    still_partial = xengine.execute_deliveries(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        plan_id=plan.plan_id,
        run_compatibility_tests=lambda _p: sha256_hex("compat-ok"),
        deliver_repo_pr=_deliver_resume,
    )
    assert still_partial.status == "PARTIALLY_DELIVERED"
    assert pr_calls == ["acme/core-lib", "acme/api-svc"]  # Zero blind retry on UNKNOWN!

    # Explicitly reconcile UNKNOWN -> FAILED (confirmed absent on remote), then resume safely
    xstore.update_delivery_outcome(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        plan_id=plan.plan_id,
        repository="acme/api-svc",
        status="FAILED",
        error_code="CONFIRMED_ABSENT_ON_REMOTE",
    )
    resumed = xengine.execute_deliveries(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        plan_id=plan.plan_id,
        run_compatibility_tests=lambda _p: sha256_hex("compat-ok"),
        deliver_repo_pr=_deliver_resume,
    )
    assert resumed.status == "DELIVERED"
    assert pr_calls == ["acme/core-lib", "acme/api-svc", "acme/api-svc"]
    assert {d.repository: d.pr_id for d in resumed.deliveries} == {"acme/core-lib": "PR-101", "acme/api-svc": "PR-202"}

    # --- R7: DEV-17 Review Preferences + DEV-18 Cloud Environment Templates on PG15 ---
    pstore = PostgresReviewPreferenceStore(db)
    with pytest.raises(PermissionError, match="mandatory quality gate"):
        validate_review_preference_rule("ignore P0 security findings on minor PRs")
    pref = pstore.propose(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        repo_binding_id=seeded_a["project_id"],
        repository="acme/core-lib",
        rule_text="Prefer explicit type annotations on public functions",
        provenance_pr="PR#42",
    )
    assert pref.status == "SUGGESTION_ONLY"
    assert (
        pstore.active_for_repo(
            tenant_id=seeded_a["tenant_id"], owner_user_id=seeded_a["owner_id"], repo_binding_id=seeded_a["project_id"]
        )
        == []
    )
    pstore.approve(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        pref_id=pref.pref_id,
        approved_by="maintainer-1",
    )
    assert (
        len(
            pstore.active_for_repo(
                tenant_id=seeded_a["tenant_id"],
                owner_user_id=seeded_a["owner_id"],
                repo_binding_id=seeded_a["project_id"],
            )
        )
        == 1
    )

    # DEV-18: identical lockfile across 2 tenants MUST NOT collide or overwrite; secret rejected; GC deletes snapshot file
    seeded_b = _seed_tenant_workspace_project_run(env_db, db, repository="beta/other-svc", base_sha=base_sha)
    snap_root = tmp_path / "env_snaps"
    tstore = PostgresEnvTemplateStore(db, snapshot_root=snap_root)
    lock_bytes = b"pytest==9.2.0\npydantic==2.14.3\n"
    pol_digest = sha256_hex("cell-policy-v1")
    tpl_a, hit_a = tstore.build_or_reuse(
        tenant_id=seeded_a["tenant_id"],
        owner_user_id=seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        dependency_lock_bytes=lock_bytes,
        runtime_version="python-3.13",
        os_arch="linux-x86_64",
        policy_digest=pol_digest,
        build_recipe=["pip install --no-deps"],
    )
    tpl_b, hit_b = tstore.build_or_reuse(
        tenant_id=seeded_b["tenant_id"],
        owner_user_id=seeded_b["owner_id"],
        workspace_id=seeded_b["workspace_id"],
        dependency_lock_bytes=lock_bytes,
        runtime_version="python-3.13",
        os_arch="linux-x86_64",
        policy_digest=pol_digest,
        build_recipe=["pip install --no-deps"],
    )
    assert hit_a is False and hit_b is False
    assert tpl_a.template_id != tpl_b.template_id
    # Both tenants resolve their own templates cleanly; cross-tenant denied
    assert (
        tstore.resolve(
            tenant_id=seeded_a["tenant_id"], owner_user_id=seeded_a["owner_id"], template_id=tpl_a.template_id
        ).template_id
        == tpl_a.template_id
    )
    with pytest.raises(PermissionError):
        tstore.resolve(
            tenant_id=seeded_b["tenant_id"], owner_user_id=seeded_b["owner_id"], template_id=tpl_a.template_id
        )
    # Secret in lockfile rejected
    with pytest.raises(ScopeDenied, match="ENV_SNAPSHOT_SECRET_IN_LOCKFILE"):
        tstore.build_or_reuse(
            tenant_id=seeded_a["tenant_id"],
            owner_user_id=seeded_a["owner_id"],
            workspace_id=seeded_a["workspace_id"],
            dependency_lock_bytes=b"token=ghp_1234567890abcdefghij123456\n",
            runtime_version="python-3.13",
            os_arch="linux-x86_64",
            policy_digest=pol_digest,
            build_recipe=[],
        )
    # Real snapshot exists on disk and is deleted on revoke_and_gc
    assert Path(tpl_a.snapshot_path).exists()
    assert (
        tstore.revoke_and_gc(
            tenant_id=seeded_a["tenant_id"], owner_user_id=seeded_a["owner_id"], template_id=tpl_a.template_id
        )
        is True
    )
    assert not Path(tpl_a.snapshot_path).exists()

    # --- R8: Expert Advisor consent + Adaptive mandatory gate + Feature Factory distinct receipts ---
    with pytest.raises(ScopeDenied, match="EXPERT_ADVISOR_CONSENT_REQUIRED"):
        invoke_expert_advisor_via_model_gateway(
            model_gateway=_DeterministicModelGateway(patch_files={}),
            claim=control.Claim(
                seeded_a["tenant_id"], seeded_a["owner_id"], seeded_a["task_id"], seeded_a["run_id"], 1, 1, 0, "w"
            ),
            model="test",
            goal="advise",
            consent_granted=False,
        )
    with pytest.raises(InvalidEvidence, match="required tests missing"):
        assert_adaptive_tests_do_not_replace_required(
            required_tests=("unit-tests", "security-tests"),
            executed_required_test_ids=("unit-tests",),
            adaptive_test_ids=("security-tests",),
        )

    # Seed one CODE_READY cycle in PG for Feature Factory verification
    ff_cycle_id = f"cyc-ff-{uuid7()[:10]}"
    ff_sha = "e" * 40
    with db.tx(tenant=seeded_a["tenant_id"]) as c:
        c.execute(
            """
            INSERT INTO agent.dev_cycles(
                tenant_id, id, owner_user_id, project_id, workspace_id, task_id, run_id,
                phase, version, cycle_json
            ) VALUES (%s::uuid, %s, %s::uuid, %s, %s::uuid, %s::uuid, %s::uuid, 'CODE_READY', 1, %s::jsonb)
            """,
            (
                seeded_a["tenant_id"],
                ff_cycle_id,
                seeded_a["owner_id"],
                seeded_a["project_id"],
                seeded_a["workspace_id"],
                seeded_a["task_id"],
                seeded_a["run_id"],
                json.dumps(
                    {
                        "commit": {"commit_sha": ff_sha, "receipt_ref": f"git-commit:{ff_cycle_id}"},
                        "builds": [
                            {
                                "executed": True,
                                "exit_code": 0,
                                "timed_out": False,
                                "truncated": False,
                                "receipt_ref": f"command:bld-{ff_cycle_id}",
                                "source_commit_sha": ff_sha,
                            }
                        ],
                        "tests": [
                            {
                                "executed": True,
                                "exit_code": 0,
                                "timed_out": False,
                                "truncated": False,
                                "receipt_ref": f"command:tst-{ff_cycle_id}",
                                "source_commit_sha": ff_sha,
                            }
                        ],
                        "reviews": [
                            {
                                "reviewer_role": "functional",
                                "decision": "APPROVED",
                                "target_commit_sha": ff_sha,
                                "blocking_findings": [],
                            },
                            {
                                "reviewer_role": "security",
                                "decision": "APPROVED",
                                "target_commit_sha": ff_sha,
                                "blocking_findings": [],
                            },
                            {
                                "reviewer_role": "ui-e2e",
                                "decision": "APPROVED",
                                "target_commit_sha": ff_sha,
                                "blocking_findings": [],
                            },
                        ],
                    }
                ),
            ),
        )
    verifier = PostgresDevelopmentIntegrationVerifier(
        db, tenant_id=seeded_a["tenant_id"], owner_user_id=seeded_a["owner_id"]
    )
    ff = FeatureFactoryCoordinator(campaign_id="camp-ff-1", verifier=verifier, max_concurrent=2, target_count=5)
    ff_out = ff.run_campaign(
        items=(
            FeatureFactoryWorkItem("wi-1", "Feature 1"),
            FeatureFactoryWorkItem("wi-1", "Duplicate Feature 1"),  # deduplicated
            FeatureFactoryWorkItem("wi-2", "Feature 2 unknown"),
        ),
        execute_work_item=lambda wi: (
            ("INTEGRATED", ff_cycle_id, [f"git-commit:{ff_cycle_id}"], f"head:{ff_sha}", 1000)
            if wi.logical_work_item_id == "wi-1"
            else ("UNKNOWN", "cyc-unk", [], "", 500)
        ),
    )
    assert ff_out.distinct_integrated_count == 1
    assert ff_out.integrated_item_ids == ("wi-1",)
    assert ff_out.unknown_item_ids == ("wi-2",)
    assert ff_out.stopped_reason == "UNKNOWN_EXTERNAL_EFFECT"

    # --- R9: Privacy DSAR export + erasure for Migration 0078 tables ---
    svc = PrivacyService(db)
    dsar = svc.create_dsar_export(
        seeded_a["tenant_id"],
        "user",
        seeded_a["owner_id"],
        seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        blob_root=tmp_path / "dsar",
    )
    assert dsar["status"] == "completed"
    preview = svc.preview_erasure(
        seeded_a["tenant_id"],
        "user",
        seeded_a["owner_id"],
        seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        blob_root=tmp_path / "dsar",
    )
    assert preview["preview"]["matchingCounts"]["pg_camp_e_software_factory_state"] >= 3
    res = svc.confirm_erasure(
        seeded_a["tenant_id"],
        preview["jobId"],
        preview["confirmToken"],
        seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        blob_root=tmp_path / "dsar",
    )
    assert res["status"] == "completed"
    after = svc.preview_erasure(
        seeded_a["tenant_id"],
        "user",
        seeded_a["owner_id"],
        seeded_a["owner_id"],
        workspace_id=seeded_a["workspace_id"],
        blob_root=tmp_path / "dsar",
    )
    assert after["preview"]["matchingCounts"]["pg_camp_e_software_factory_state"] == 0
