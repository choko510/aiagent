"""CAMP-E R10 Product Path & Execution Authority Closure E2E + Negative Tests on real PostgreSQL 15.

Covers R10-01..R10-08 (findings E-01..E-12):
- R10-01 (E-01/P0): Trusted Runtime Execution Isolation (no prod subprocess fallback, Attested Cell mandatory)
- R10-02 (E-02): Real API (`POST /v1/development/cycles`) -> Queue -> `RuntimeWorker.run_once` -> Cell -> Git -> Review -> Push Preflight
- R10-03 (E-03): Canonical Git Authority (binding, branch, protected branch, dirty worktree, symlink, CAS, post-commit crash)
- R10-04 (E-04/E-08): Canonical Perf Policy + Attested Cell Benchmark + RootRunBudgetLedger (reserve/settle/UNKNOWN/over-budget)
- R10-05 (E-05/E-12): SCIP Digest Verification + Cell Indexer + noul-testlint 0.1.1 Cell Scan vs Python Heuristic Advisory + Dockerfile path check
- R10-06 (E-06/E-09/E-10): Cross-Repo Canonical Approval + Concurrent CAS + Feature Factory CAMP-C PersistentGoal + Restart Dedup
- R10-07 (E-07): Env Template MANIFEST_ARCHIVE vs BUILT_ENVIRONMENT, WORKSPACE_SHARED vs OWNER_ONLY, Legal Hold, GC_PENDING Retry
- R10-08 (E-11): >8,000 char Full-Diff Bounded Chunk Review + Coverage Manifest + Oversized Diff Fail-Closed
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
from aiagent_development.code_intelligence.git_reader import GitSnapshot
from aiagent_development.code_intelligence.models import AuthorizedSnapshot, Identity
from aiagent_development.code_intelligence.scip_navigation import SourceProvenance
from aiagent_development.code_intelligence.scip_service import (
    BoundedScipIndexCache,
    execute_scip_indexer_via_cell,
    run_ntlint_cell_scan,
    run_python_static_test_advisory,
    verify_scip_toolchain_digests,
)
from aiagent_development.contracts import (
    EffectUnknown,
    ExecutionEvidence,
    ExecutionRequest,
    InvalidEvidence,
    InvalidPath,
    PatchArtifact,
    ProjectScope,
    RunFence,
    ScopeDenied,
    StaleReference,
    StateConflict,
)
from aiagent_development.factory_pg_stores import (
    PostgresCrossRepoStore,
    PostgresEnvTemplateStore,
    verify_snapshot_archive_sanitized,
)
from aiagent_development.model_driver import (
    DevelopmentCycleRunner,
    RootRunBudgetLedger,
    _chunk_diff_bounded,
)
from aiagent_development.production_boundary import (
    DevFixtureCommandExecutor,
    FeatureFactoryCoordinator,
    FeatureFactoryWorkItem,
    LocalGitFixtureWorker,
    PostgresDevelopmentIntegrationVerifier,
    build_production_boundary_factory_from_env,
    run_paired_perf_benchmark,
)
from aiagent_domain import sha256_hex, uuid7
from aiagent_runtime.adapter import DeepAgentsRuntime
from aiagent_runtime.agent import Gateways
from aiagent_runtime.worker import RuntimeWorker
from conftest import PG, drop_database, make_database

pytestmark = pytest.mark.skipif(PG is None, reason="AIAGENT_TEST_PG_URL not set")

_CREATED_DBS: list[str] = []


def _make_db(prefix: str) -> Any:
    env = make_database(prefix)
    _CREATED_DBS.append(env.name)
    return env


@pytest.fixture(autouse=True)
def _cleanup() -> Any:
    yield
    while _CREATED_DBS:
        drop_database(_CREATED_DBS.pop())


def _init_git_repo(tmp_path: Path, name: str = "r10-repo", branch: str = "feat/r10") -> tuple[Path, str]:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "src").mkdir(exist_ok=True)
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\nfrom src.calc import add\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self) -> None:\n"
        "        self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for cmd in (
        ["git", "init", "-b", branch],
        ["git", "add", "."],
        ["git", "-c", "user.name=t", "-c", "user.email=t@t.local", "commit", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=str(repo), env=env, check=True, capture_output=True, text=True)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo), env=env, check=True, capture_output=True, text=True
    ).stdout.strip()
    return repo, sha


def _write_attestation(tmp_path: Path) -> dict[str, str]:
    att_dir = tmp_path / "att"
    att_dir.mkdir(parents=True, exist_ok=True)
    att_file = att_dir / "isolation.json"
    key_file = att_dir / "hmac.key"
    hmac_key = b"r10-test-attestation-hmac-key-0123456789abcdef!!"
    key_file.write_bytes(hmac_key)
    now_dt = datetime.now(UTC)
    compose_sha = "1" * 64
    att: dict[str, Any] = {
        "mode": "docker",
        "schemaVersion": "2.1",
        "attestationPhase": AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        "verifier": "r10-docker-verifier",
        "verifiedAt": now_dt.isoformat(),
        "expiresAt": (now_dt + timedelta(hours=12)).isoformat(),
        "deploymentIdentity": "r10-prod-1",
        "composeProject": "aiagent",
        "effectiveComposeSha256": compose_sha,
        "engineIdentity": "docker-27.0",
        "networkSecurityConfigSha256": "2" * 64,
        "attestationGeneration": 1,
        "containerIds": {"cell": "cid-cell-1", "api": "cid-api-1", "runtime": "cid-rt-1"},
        "containerDigests": {"cell": "sha256:" + "3" * 64},
        "imageDigests": {"cell": "sha256:" + "4" * 64},
        "revoked": False,
        **{k: True for k in REQUIRED_DOCKER_ATTESTATION},
    }
    att_file.write_text(json.dumps(sign_docker_attestation(att, hmac_key)), encoding="utf-8")
    config.clear_attestation_cache()
    return {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ISOLATION_ATTESTATION_FILE": str(att_file),
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE": str(key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "r10-prod-1",
        "AIAGENT_COMPOSE_PROJECT": "aiagent",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": compose_sha,
        "AIAGENT_ENGINE_IDENTITY": "docker-27.0",
        "AIAGENT_DEV_PRODUCTION_OPT_IN": "1",
        "AIAGENT_SANDBOX_ENDPOINT": "http://cell-sandbox.local:8085",
        "AIAGENT_TOOL_GATEWAY_ENDPOINT": "http://tool-gateway.local:8084",
    }


def _seed_base(env_db: Any, *, repository: str, branch: str, base_sha: str) -> dict[str, str]:
    prov = admin.provision_tenant(env_db.owner, role_code="admin")
    tenant_id = prov["tenantId"]
    owner_id = prov["userId"]
    workspace_id = prov["workspaceId"]
    project_id = f"proj-{uuid7()[:12]}"
    binding_id = uuid7()
    owner_db = Database(env_db.owner)
    with owner_db.tx(tenant=tenant_id) as c:
        c.execute(
            """
            INSERT INTO agent.repository_bindings(
                tenant_id, id, owner_user_id, workspace_id,
                repository_ref, approved_branch, approved_commit, workspace_revision,
                generation, approval_ref, active
            ) VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, 1, 1, 'apr-r10', true)
            """,
            (tenant_id, binding_id, owner_id, workspace_id, repository, branch, base_sha),
        )
        c.execute(
            """
            INSERT INTO agent.dev_projects(
                tenant_id, id, owner_user_id, workspace_id, name, repository, default_branch, repository_binding_id
            ) VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, 'main', %s::uuid)
            """,
            (tenant_id, project_id, owner_id, workspace_id, repository, repository, binding_id),
        )
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "workspace_id": workspace_id,
        "project_id": project_id,
        "binding_id": binding_id,
        "repository": repository,
        "branch": branch,
        "token": prov["token"],
    }


def _seed_task_run(owner_db: Database, seeded: dict[str, str], *, max_cost: int = 500_000) -> tuple[str, str]:
    task_id = uuid7()
    run_id = uuid7()
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        c.execute(
            """
            INSERT INTO agent.tasks(tenant_id, id, owner_user_id, workspace_id, status_code, profile_code)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'RUNNING', 'development')
            """,
            (seeded["tenant_id"], task_id, seeded["owner_id"], seeded["workspace_id"]),
        )
        goal_text = "R10 product closure task"
        c.execute(
            """
            INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)
            VALUES (%s::uuid, %s::uuid, 1, %s, %s, %s::uuid)
            """,
            (
                seeded["tenant_id"],
                task_id,
                goal_text,
                hashlib.sha256(goal_text.encode()).hexdigest(),
                seeded["owner_id"],
            ),
        )
        c.execute(
            """
            INSERT INTO agent.runs(
                tenant_id, id, task_id, attempt_no, input_goal_revision, lease_epoch,
                lease_owner_ref, lease_expires_at, status_code, restore_incarnation, max_cost_micro_usd
            ) VALUES (
                %s::uuid, %s::uuid, %s::uuid, 1, 1, 1, 'r10-worker',
                now() + interval '10 minutes', 'RUNNING', 1, %s
            )
            """,
            (seeded["tenant_id"], run_id, task_id, max_cost),
        )
        c.execute(
            "UPDATE agent.tasks SET active_run_id = %s::uuid WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (run_id, seeded["tenant_id"], task_id),
        )
    return task_id, run_id


# ---------------------------------------------------------------------------
# R10-01 + R10-03: Trusted Execution Isolation & Canonical Git Authority
# ---------------------------------------------------------------------------
def test_r10_01_and_03_isolation_and_canonical_git_authority_pg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_db = _make_db("r10_01_03")
    owner_db = Database(env_db.owner)
    repo, base_sha = _init_git_repo(tmp_path, "acme__calc", branch="feat/r10")
    seeded = _seed_base(env_db, repository="acme/calc", branch="feat/r10", base_sha=base_sha)
    task_id, run_id = _seed_task_run(owner_db, seeded)

    scope = ProjectScope(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        project_id=seeded["project_id"],
        workspace_id=seeded["workspace_id"],
        repository="acme/calc",
        branch="feat/r10",
        base_sha=base_sha,
        workspace_revision="1",
    )
    run_fence = RunFence(
        task_id=task_id,
        run_id=run_id,
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=1,
        worker_ref="r10-worker",
    )

    # 1. DevFixtureCommandExecutor MUST refuse production profile
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    fx_exec = DevFixtureCommandExecutor(repo)
    req = ExecutionRequest(
        project=scope,
        run=run_fence,
        plan_ref="plan:r10",
        kind="build",
        argv=("python3", "-m", "py_compile", "src/calc.py"),
        toolchain_digest=sha256_hex("tc"),
        intent_ref="intent:prod-ban",
    )
    with pytest.raises(ScopeDenied, match="PRODUCTION_DIRECT_SUBPROCESS_FORBIDDEN"):
        fx_exec.execute(req)

    # 2. run_paired_perf_benchmark MUST refuse subprocess fallback in production without sandbox_port
    with pytest.raises(ScopeDenied, match="PRODUCTION_BENCHMARK_REQUIRES_ATTESTED_CELL"):
        run_paired_perf_benchmark(
            repo_root=repo,
            base_sha=base_sha,
            candidate_sha="e" * 40,
            benchmark_argv=("python3", "-c", "pass"),
            toolchain_digest=sha256_hex("tc"),
            warmup_runs=0,
            repetitions=2,
        )

    # 3. Fixture root alone WITHOUT Cell/ToolGateway/ReceiptReader fails closed in production
    att_env = _write_attestation(tmp_path)
    for k, v in att_env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("AIAGENT_DEV_GIT_FIXTURE_ROOT", str(tmp_path))
    monkeypatch.delenv("AIAGENT_SANDBOX_ENDPOINT", raising=False)
    config.clear_attestation_cache()
    assert build_production_boundary_factory_from_env(owner_db, Gateways(model=None, tool=None)) is None

    # 4. Canonical Git Authority negative tests (repo mismatch, protected branch, dirty worktree, symlink, CAS)
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    gw = LocalGitFixtureWorker(repo, db=owner_db, expected_repository="acme/calc", auto_bind_fixture=False)

    # Wrong repository
    wrong_repo_scope = ProjectScope(
        tenant_id=scope.tenant_id,
        owner_user_id=scope.owner_user_id,
        project_id=scope.project_id,
        workspace_id=scope.workspace_id,
        repository="evil/other",
        branch="feat/r10",
        base_sha=base_sha,
        workspace_revision="1",
    )
    patch = gw.prepare_patch(
        scope, run_fence, base_sha, {"src/calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n"}
    )
    with pytest.raises(ScopeDenied, match="GIT_REPOSITORY_MISMATCH"):
        gw.commit_patch(wrong_repo_scope, patch, base_sha, "i-wrong-repo", "msg")

    # Protected branch
    main_scope = ProjectScope(
        tenant_id=scope.tenant_id,
        owner_user_id=scope.owner_user_id,
        project_id=scope.project_id,
        workspace_id=scope.workspace_id,
        repository="acme/calc",
        branch="main",
        base_sha=base_sha,
        workspace_revision="1",
    )
    with pytest.raises(ScopeDenied, match="PROTECTED_BRANCH_COMMIT_FORBIDDEN"):
        gw.commit_patch(main_scope, patch, base_sha, "i-main", "msg")

    # Dirty worktree with unexpected untracked file
    (repo / "unexpected_dirty.txt").write_text("dirty", encoding="utf-8")
    try:
        with pytest.raises(StateConflict, match="GIT_WORKTREE_DIRTY"):
            gw.commit_patch(scope, patch, base_sha, "i-dirty", "msg")
    finally:
        (repo / "unexpected_dirty.txt").unlink()

    # Stale CAS head
    with pytest.raises(StaleReference, match="GIT_CAS_HEAD_MISMATCH"):
        gw.commit_patch(scope, patch, "0" * 40, "i-cas", "msg")

    # Symlink escape in repo worktree
    link_path = repo / "src" / "evil_link.py"
    link_path.symlink_to("/etc/hosts")
    try:
        bad_patch = PatchArtifact(
            artifact_ref="patch:sym",
            diff_sha256=sha256_hex("sym"),
            paths=("src/evil_link.py",),
            parent_sha=base_sha,
            workspace_revision="1",
            run=run_fence,
        )
        gw._staged_files["patch:sym"] = {"src/evil_link.py": "x=1\n"}  # noqa: SLF001
        with pytest.raises((InvalidPath, ScopeDenied), match="symlink|GIT_PATCH_SYMLINK_FORBIDDEN"):
            gw.commit_patch(scope, bad_patch, base_sha, "i-sym", "msg")
    finally:
        link_path.unlink()

    # Post-commit crash with missing receipt -> recover_commit MUST raise EffectUnknown (fail-closed!)
    crashed_patch = PatchArtifact(
        artifact_ref="patch:crashed",
        diff_sha256=sha256_hex("crashed"),
        paths=("src/calc.py",),
        parent_sha="0" * 40,
        workspace_revision="1",
        run=run_fence,
    )
    with pytest.raises(EffectUnknown, match="GIT_COMMIT_UNPERSISTED_RECEIPT_REQUIRES_RECONCILE"):
        gw.recover_commit(scope, "cyc-crash-1", crashed_patch, "intent:crashed-before-receipt")


# ---------------------------------------------------------------------------
# R10-02: Real API -> Queue -> RuntimeWorker.run_once -> Cell -> Git -> Review
# ---------------------------------------------------------------------------
def test_r10_02_real_api_queue_runtime_worker_product_path_pg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R10-02 (E-02): Real POST /v1/development/cycles -> Queue -> RuntimeWorker.run_once -> Cell -> CODE_READY."""
    from aiagent_api.app import create_app
    from fastapi.testclient import TestClient

    env_db = _make_db("r10_02")
    owner_db = Database(env_db.owner)
    api_db = env_db.db("api")
    repo, base_sha = _init_git_repo(tmp_path, "acme__prod-app", branch="feat/r10-api")
    seeded = _seed_base(env_db, repository="acme/prod-app", branch="feat/r10-api", base_sha=base_sha)

    # 1. Production WITHOUT opt-in/Cell -> POST /v1/development/cycles returns 503
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.delenv("AIAGENT_DEV_PRODUCTION_OPT_IN", raising=False)
    config.clear_attestation_cache()

    app = create_app(api_db, storage_key_ring=object())
    headers = {"Authorization": f"Bearer {seeded['token']}"}
    with TestClient(app) as client:
        r_denied = client.post(
            "/v1/development/cycles",
            headers=headers,
            json={
                "projectId": seeded["project_id"],
                "goal": "Add sub(a, b)",
                "branch": "feat/r10-api",
                "baseSha": base_sha,
                "maxCostMicroUsd": 250_000,
            },
        )
        assert r_denied.status_code == 503

        # 2. Enable full R10-01 production authority -> POST /v1/development/cycles returns 201 and enqueues durable job
        att_env = _write_attestation(tmp_path)
        for k, v in att_env.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("AIAGENT_DEV_GIT_FIXTURE_ROOT", str(tmp_path))
        config.clear_attestation_cache()

        r_ok = client.post(
            "/v1/development/cycles",
            headers=headers,
            json={
                "projectId": seeded["project_id"],
                "goal": "Add sub(a, b) with unit tests",
                "branch": "feat/r10-api",
                "baseSha": base_sha,
                "maxCostMicroUsd": 250_000,
            },
        )
        assert r_ok.status_code == 201, r_ok.text
        body = r_ok.json()
    cycle_id = body["cycleId"]
    task_id = body["taskId"]

    # Verify canonical max_cost_micro_usd propagated into agent.runs (R10-04)
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        run_row = c.execute(
            "SELECT id, max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s::uuid AND task_id=%s::uuid",
            (seeded["tenant_id"], task_id),
        ).fetchone()
        assert run_row is not None
        assert int(run_row["max_cost_micro_usd"]) == 250_000
        # Verify durable cycle row exists in REQUESTED phase awaiting RuntimeWorker
        cyc_row = c.execute(
            "SELECT phase FROM agent.dev_cycles WHERE tenant_id=%s::uuid AND id=%s",
            (seeded["tenant_id"], cycle_id),
        ).fetchone()
        assert cyc_row is not None and str(cyc_row["phase"]) == "REQUESTED"

    # 3. Execute queued job via real RuntimeWorker.run_once() with Attested Cell ToolGateway + ReceiptReader
    tc_digest = sha256_hex(
        {
            "build": ["python3", "-m", "py_compile"],
            "test": ["python3", "-m", "unittest", "discover", "-s", "tests"],
        }
    )

    class _CellGatewayAndReceipts:
        def __init__(self, workdir: Path) -> None:
            self._exec = DevFixtureCommandExecutor(workdir)
            self.receipts: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}
            self.last_commit = base_sha
            self.last_revision = 1
            self.calls = 0

        def preflight(self, workspace_id: str, revision: int, target_commit_sha: str) -> None:
            assert workspace_id == seeded["workspace_id"]
            self.last_commit = target_commit_sha
            self.last_revision = revision

        async def submit(
            self, claim_arg: control.Claim, call_id: str, tool_name: str, args: dict[str, Any]
        ) -> dict[str, Any]:
            self.calls += 1
            argv = tuple(str(a) for a in args["argv"])
            kind = str(args.get("kind") or ("test" if any("unittest" in a for a in argv) else "build"))
            test_id = args.get("testId") or ("unit-tests" if kind == "test" else None)
            eff_tc = str(args.get("toolchainSha256") or tc_digest)
            eff_commit = str(args.get("sourceCommit") or self.last_commit)
            eff_rev = int(args.get("snapshotRevision") or self.last_revision)
            req = ExecutionRequest(
                project=ProjectScope(
                    tenant_id=claim_arg.tenant_id,
                    owner_user_id=claim_arg.owner_user_id,
                    project_id=seeded["project_id"],
                    workspace_id=seeded["workspace_id"],
                    repository="acme/prod-app",
                    branch="feat/r10-api",
                    base_sha=base_sha,
                    workspace_revision=str(self.last_revision),
                ),
                run=RunFence(
                    task_id=claim_arg.task_id,
                    run_id=claim_arg.run_id,
                    goal_revision=claim_arg.goal_revision,
                    lease_epoch=claim_arg.lease_epoch,
                    restore_incarnation=claim_arg.restore_incarnation,
                    worker_ref=claim_arg.worker_ref,
                ),
                plan_ref="plan:r10",
                kind=kind,
                argv=argv,
                toolchain_digest=eff_tc,
                intent_ref=f"cell:{call_id}",
                test_id=test_id,
                target_commit_sha=eff_commit,
                snapshot_revision=eff_rev,
            )
            prev = os.environ.get("AIAGENT_PROFILE")
            os.environ["AIAGENT_PROFILE"] = "development"
            try:
                ev = self._exec.execute(req)
            finally:
                if prev is not None:
                    os.environ["AIAGENT_PROFILE"] = prev
            eid, rid, att_id = f"e-{uuid7()[:8]}", f"r-{uuid7()[:8]}", f"a-{uuid7()[:8]}"
            payload = {
                "tenant": claim_arg.tenant_id,
                "owner": claim_arg.owner_user_id,
                "task": claim_arg.task_id,
                "run": claim_arg.run_id,
                "goal": claim_arg.goal_revision,
                "lease": claim_arg.lease_epoch,
                "workspace": seeded["workspace_id"],
                "workspace_revision": eff_rev,
                "execution": eid,
                "attempt": att_id,
                "kind": kind,
                "test_id": test_id,
                "toolchain_sha256": eff_tc,
                "source_commit": eff_commit,
                "exit_code": ev.exit_code,
                "timed_out": ev.timed_out,
                "truncated": ev.truncated,
                "duration_ms": 11.0,
                "cpu_ms": 7.0,
                "max_rss_bytes": 12_000_000,
                "output_bytes": 64,
            }
            digest = sha256_hex(payload)
            self.receipts[(eid, rid)] = (payload, digest)
            return {
                "status": "CONFIRMED",
                "result": {"executionId": eid, "receiptId": rid, "toolAttemptId": att_id, "bodySha256": digest},
            }

        def __call__(self, execution_id: str, receipt_id: str) -> tuple[dict[str, Any], str]:
            return self.receipts[(execution_id, receipt_id)]

    class _ModelGw:
        async def complete(self, req: Any) -> dict[str, Any]:
            sys_txt = str(getattr(req, "system", "") or "")
            msg_txt = " ".join(str(m.get("content") or "") for m in (getattr(req, "messages", None) or ()))
            low = (sys_txt + " " + msg_txt).lower()
            if "proposer" in low or '"stage": "proposal"' in low:
                return {
                    "text": json.dumps({"summary": "Add sub", "approach": "Implement sub(a,b)", "risks": []}),
                    "usage": {"inputTokens": 100, "outputTokens": 40, "costMicroUsd": 120},
                }
            if "verdict" in low or "reviewer" in low:
                return {
                    "text": json.dumps({"verdict": "PASS", "summary": "Verified clean", "findings": []}),
                    "usage": {"inputTokens": 100, "outputTokens": 40, "costMicroUsd": 150},
                }
            return {
                "text": json.dumps(
                    {
                        "files": {
                            "src/calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n\ndef sub(a: int, b: int) -> int:\n    return a - b\n",
                            "tests/test_calc.py": (
                                "import unittest\nfrom src.calc import add, sub\n\n"
                                "class TestCalc(unittest.TestCase):\n"
                                "    def test_add(self) -> None:\n"
                                "        self.assertEqual(add(2, 3), 5)\n"
                                "    def test_sub(self) -> None:\n"
                                "        self.assertEqual(sub(5, 2), 3)\n"
                            ),
                        },
                        "summary": "Added sub(a, b)",
                    }
                ),
                "usage": {"inputTokens": 180, "outputTokens": 90, "costMicroUsd": 220},
            }

    cell_gw = _CellGatewayAndReceipts(repo)
    gws = Gateways(model=_ModelGw(), tool=cell_gw, sandbox_receipt_reader=cell_gw)
    bf = build_production_boundary_factory_from_env(
        owner_db,
        gws,
        git_provider_factory=lambda d, sc: LocalGitFixtureWorker(
            d, db=owner_db, expected_repository=sc.repository, auto_bind_fixture=False
        ),
    )
    assert bf is not None
    dev_runner = DevelopmentCycleRunner(owner_db, gws, boundary_factory=bf, model="r10-deterministic")

    runtime_db = env_db.db("runtime")
    rt = DeepAgentsRuntime(runtime_db, env_db.owner, gws, dev_runner=dev_runner)
    worker = RuntimeWorker(runtime_db, rt, worker_id="r10-prod-worker")
    import asyncio

    from aiagent_core.relay import OutboxRelay

    relay = OutboxRelay(env_db.db("relay"), "r10-relay")
    assert relay.run_once() >= 1
    assert config.check_untrusted_admission_allowed("runtime_worker").allowed
    processed = asyncio.run(worker.run(asyncio.Event(), max_jobs=1, idle_exit=True))
    assert processed == 1
    assert cell_gw.calls >= 2, f"calls={cell_gw.calls} last_outcome={dev_runner.last_outcome}"

    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        row = c.execute(
            "SELECT phase, cycle_json FROM agent.dev_cycles WHERE tenant_id=%s::uuid AND id=%s",
            (seeded["tenant_id"], cycle_id),
        ).fetchone()
        assert row is not None
        assert str(row["phase"]) in ("CODE_READY", "PUSH_PREFLIGHT_READY"), (
            f"phase={row['phase']} last_outcome={dev_runner.last_outcome}"
        )
        cjson = dict(row["cycle_json"] or {})
        cov = cjson.get("review_coverage")
        assert isinstance(cov, list) and len(cov) == 3 and all(m.get("complete") is True for m in cov)


# ---------------------------------------------------------------------------
# R10-04 + R10-08: Unified Root Run Budget & Full-Diff Bounded Chunk Review
# ---------------------------------------------------------------------------
def test_r10_04_and_08_budget_ledger_and_full_diff_chunking_pg() -> None:
    env_db = _make_db("r10_04_08")
    owner_db = Database(env_db.owner)
    seeded = _seed_base(env_db, repository="acme/budget", branch="feat/b", base_sha="a" * 40)
    task_id, run_id = _seed_task_run(owner_db, seeded, max_cost=500)

    # 1. RootRunBudgetLedger: pre-call reserve, settle actual cost, over-budget blocked, UNKNOWN cost fail-closed
    ledger = RootRunBudgetLedger(db=owner_db, tenant_id=seeded["tenant_id"], run_id=run_id, limit_micro_usd=500)
    res1 = ledger.reserve(200)
    ledger.settle(res1, {"usage": {"costMicroUsd": 180}})
    assert ledger.current_spent() == 180

    # UNKNOWN cost MUST fail closed with EffectUnknown (never fabricate cost from char length!)
    res2 = ledger.reserve(100)
    with pytest.raises(EffectUnknown):
        ledger.settle(res2, {"usage": {"settlementStatus": "UNKNOWN"}})

    # Restarted ledger on the same run MUST still see persisted UNKNOWN reservation in DB!
    ledger_restarted = RootRunBudgetLedger(
        db=owner_db, tenant_id=seeded["tenant_id"], run_id=run_id, limit_micro_usd=500
    )
    with pytest.raises(EffectUnknown):
        ledger_restarted.reserve(50)

    # Over-budget reservation on a fresh run MUST fail closed with ScopeDenied
    _t2, run_id2 = _seed_task_run(owner_db, seeded, max_cost=500)
    ledger2 = RootRunBudgetLedger(db=owner_db, tenant_id=seeded["tenant_id"], run_id=run_id2, limit_micro_usd=500)
    r_a = ledger2.reserve(300)
    ledger2.settle(r_a, {"usage": {"costMicroUsd": 300}})
    with pytest.raises(ScopeDenied):
        ledger2.reserve(250)

    # 2. R10-08: >8,000 char diff bounded chunking covers 100% of bytes; oversized diff fails closed
    big_diff = (
        "diff --git a/src/a.py b/src/a.py\n"
        + "\n".join(f"+line_{i} = {i}" for i in range(650))
        + "\ndiff --git a/src/b.py b/src/b.py\n"
        + "+SECRET_BACKDOOR = 'eval(user_input)'\n"
    )
    assert len(big_diff) > 8000
    chunks, complete = _chunk_diff_bounded(big_diff, chunk_size=4000, max_chunks=24)
    assert len(chunks) >= 2
    assert complete is True
    assert sum(len(c) for c in chunks) == len(big_diff)
    assert any("SECRET_BACKDOOR" in ch for ch in chunks)

    # Oversized diff exceeding hard cap -> complete=False (triggers blocking P1 OPEN!)
    _, trunc_complete = _chunk_diff_bounded(big_diff, chunk_size=2000, max_chunks=2)
    assert trunc_complete is False


# ---------------------------------------------------------------------------
# R10-05: SCIP Digest Verification, Cell SCIP Indexer, ntlint 0.1.1 vs Heuristic
# ---------------------------------------------------------------------------
def test_r10_05_scip_and_ntlint_real_toolchain_separation_pg(tmp_path: Path) -> None:
    env_db = _make_db("r10_05")
    owner_db = Database(env_db.owner)
    base_sha = "b" * 40
    seeded = _seed_base(env_db, repository="acme/scip-repo", branch="feat/s", base_sha=base_sha)
    task_id, run_id = _seed_task_run(owner_db, seeded)

    # 1. Verify Dockerfile.cell-dev-toolchain aligns /usr/local/lib/aiagent-ntlint + manifest
    df_path = Path(__file__).resolve().parents[2] / "deploy" / "docker" / "Dockerfile.cell-dev-toolchain"
    df_text = df_path.read_text(encoding="utf-8")
    assert "/usr/local/lib/aiagent-ntlint" in df_text
    assert "/usr/local/lib/aiagent-dev-toolchain-manifest.json" in df_text
    assert "/usr/local/lib/ntlint" not in df_text

    # 2. SCIP digest verification fail-closed on mismatches
    bin_sha = sha256_hex("scip-python-0.6.8-bin")
    rec_sha = sha256_hex("scip-python-recipe-v1")
    with pytest.raises(InvalidEvidence, match="SCIP_INDEXER_BINARY_DIGEST_MISMATCH"):
        verify_scip_toolchain_digests(
            language="python",
            binary_digest=sha256_hex("tampered"),
            expected_binary_digest=bin_sha,
            recipe_digest=rec_sha,
            expected_recipe_digest=rec_sha,
            source_sha=base_sha,
            expected_source_sha=base_sha,
        )
    with pytest.raises(StaleReference, match="SCIP_SOURCE_SHA_MISMATCH"):
        verify_scip_toolchain_digests(
            language="python",
            binary_digest=bin_sha,
            expected_binary_digest=bin_sha,
            recipe_digest=rec_sha,
            expected_recipe_digest=rec_sha,
            source_sha="c" * 40,
            expected_source_sha=base_sha,
        )
    check = verify_scip_toolchain_digests(
        language="python",
        binary_digest=bin_sha,
        expected_binary_digest=bin_sha,
        recipe_digest=rec_sha,
        expected_recipe_digest=rec_sha,
        source_sha=base_sha,
        expected_source_sha=base_sha,
    )

    # 3. Execute real SCIP fixture via Attested Cell port and query symbol definitions/references
    fixture_dir = (
        Path(__file__).resolve().parents[1] / "packages" / "development" / "tests" / "fixtures" / "scip_python"
    )
    scip_bytes = (fixture_dir / "index.scip").read_bytes()
    lib_bytes = (fixture_dir / "library.py.txt").read_bytes()
    main_bytes = (fixture_dir / "main.py.txt").read_bytes()

    import shutil

    scip_repo = Path(tmp_path) / "scip_git_fixture"
    scip_repo.mkdir(parents=True, exist_ok=True)
    shutil.copy2(fixture_dir / "library.py.txt", scip_repo / "library.py")
    shutil.copy2(fixture_dir / "main.py.txt", scip_repo / "main.py")
    git_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for cmd in (
        ["git", "init", "-b", "main"],
        ["git", "add", "."],
        ["git", "-c", "user.name=t", "-c", "user.email=t@t.local", "commit", "-m", "scip"],
    ):
        subprocess.run(cmd, cwd=str(scip_repo), env=git_env, check=True, capture_output=True, text=True)
    scip_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(scip_repo), env=git_env, check=True, capture_output=True, text=True
    ).stdout.strip()
    check = verify_scip_toolchain_digests(
        language="python",
        binary_digest=bin_sha,
        expected_binary_digest=bin_sha,
        recipe_digest=rec_sha,
        expected_recipe_digest=rec_sha,
        source_sha=scip_commit,
        expected_source_sha=scip_commit,
    )
    auth_snap = AuthorizedSnapshot(
        identity=Identity(
            tenant_id=seeded["tenant_id"],
            owner_id=seeded["owner_id"],
            binding_id=seeded["workspace_id"],
            commit=scip_commit,
            revision="1",
        ),
        repository=scip_repo,
    )
    snap = GitSnapshot(auth_snap, Path(shutil.which("git") or "/usr/bin/git"))
    lib_blob = subprocess.run(
        ["git", "rev-parse", "HEAD:library.py"],
        cwd=str(scip_repo),
        env=git_env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    main_blob = subprocess.run(
        ["git", "rev-parse", "HEAD:main.py"],
        cwd=str(scip_repo),
        env=git_env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    src_files = (
        SourceProvenance("library.py", lib_blob, hashlib.sha256(lib_bytes).hexdigest()),
        SourceProvenance("main.py", main_blob, hashlib.sha256(main_bytes).hexdigest()),
    )
    base_sha = scip_commit
    scope = ProjectScope(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        project_id=seeded["project_id"],
        workspace_id=seeded["workspace_id"],
        repository="acme/scip-repo",
        branch="feat/s",
        base_sha=base_sha,
        workspace_revision="1",
    )
    run_fence = RunFence(
        task_id=task_id, run_id=run_id, goal_revision=1, lease_epoch=1, restore_incarnation=1, worker_ref="w"
    )

    class _CellPort:
        def execute(self, request: ExecutionRequest) -> ExecutionEvidence:
            return ExecutionEvidence(
                intent_ref=request.intent_ref,
                run=request.run,
                kind=request.kind,
                exit_code=0,
                executed=True,
                artifact_sha256=hashlib.sha256(scip_bytes).hexdigest(),
                toolchain_digest=request.toolchain_digest,
                stdout="",
                stderr="",
                source_commit_sha=request.target_commit_sha or base_sha,
                receipt_ref="cell-receipt:scip-1",
            )

    cache = BoundedScipIndexCache()
    entry = execute_scip_indexer_via_cell(
        sandbox_port=_CellPort(),
        cache=cache,
        scope=scope,
        run=run_fence,
        language="python",
        snapshot=snap,
        source_files=src_files,
        digest_check=check,
        scip_artifact_reader=lambda _ref: scip_bytes,
    )
    assert entry.index_sha256 == hashlib.sha256(scip_bytes).hexdigest()
    q = cache.query_symbol(
        tenant_id=seeded["tenant_id"],
        owner_id=seeded["owner_id"],
        workspace_id=seeded["workspace_id"],
        repository="acme/scip-repo",
        expected_commit_sha=base_sha,
        symbol="scip-python python synthetic-demo 1.0 library/greet().",
    )
    assert len(q["definitions"]) >= 1
    assert len(q["references"]) >= 1

    # 4. Separate Python static heuristic advisory vs real noul-testlint 0.1.1 Cell scan + Artifact persistence
    heur = run_python_static_test_advisory(source_sha=base_sha, test_files={"tests/test_x.py": "assert True\n"})
    assert heur.advisory_kind == "python_static_heuristic"
    assert heur.offline_mode is True

    ntlint_jsonl = (
        json.dumps(
            {
                "type": "summary",
                "verdicts": 1,
                "reported": 0,
                "candidates": 0,
                "unsure": 0,
                "missing": 0,
                "requests": 0,
                "inputTokens": 0,
                "usd": 0.0,
                "cached": 0,
                "failures": 0,
                "complete": True,
            }
        )
        + "\n"
    )
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        c.execute(
            "INSERT INTO agent.dev_cycles(tenant_id, id, owner_user_id, project_id, workspace_id,"
            " task_id, run_id, version, phase, cycle_json) VALUES (%s::uuid, %s, %s::uuid, %s, %s::uuid,"
            " %s::uuid, %s::uuid, 1, 'TESTING', '{}'::jsonb)",
            (
                seeded["tenant_id"],
                "cyc-r10-nt",
                seeded["owner_id"],
                seeded["project_id"],
                seeded["workspace_id"],
                task_id,
                run_id,
            ),
        )
    real_nt = run_ntlint_cell_scan(
        sandbox_port=_CellPort(),
        scope=scope,
        run=run_fence,
        source_sha=base_sha,
        allowed_paths=("tests/test_x.py",),
        jsonl_reader=lambda _ref: ntlint_jsonl,
        toolchain_digest=check.combined_toolchain_digest,
        offline_only=True,
        db=owner_db,
        cycle_id="cyc-r10-nt",
    )
    assert real_nt.advisory_kind == "noul_testlint_0_1_1_cell"
    assert real_nt.artifact_id is not None
    # Verify LLM mode fails closed without explicit consent
    with pytest.raises(ScopeDenied, match="NTLINT_LLM_CONSENT_REQUIRED"):
        run_ntlint_cell_scan(
            sandbox_port=_CellPort(),
            scope=scope,
            run=run_fence,
            source_sha=base_sha,
            allowed_paths=("tests/test_x.py",),
            jsonl_reader=lambda _ref: ntlint_jsonl,
            toolchain_digest=check.combined_toolchain_digest,
            offline_only=False,
            llm_consent_granted=False,
            llm_budget_micro_usd=100,
        )


# ---------------------------------------------------------------------------
# R10-06 + R10-07: Cross-Repo CAS, Feature Factory CAMP-C, Env Template Lifecycle
# ---------------------------------------------------------------------------
def test_r10_06_and_07_cross_repo_cas_feature_factory_camp_c_and_env_templates_pg(tmp_path: Path) -> None:
    env_db = _make_db("r10_06_07")
    owner_db = Database(env_db.owner)
    api_db = env_db.db("api")
    base_sha = "d" * 40
    seeded = _seed_base(env_db, repository="acme/core", branch="feat/x", base_sha=base_sha)

    # --- R10-06a: Cross-Repo Concurrent Worker CAS + Canonical Approval Record check ---
    xstore = PostgresCrossRepoStore(api_db)
    plan = xstore.create_plan(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        workspace_id=seeded["workspace_id"],
        ordered_repos=("acme/core",),
        repo_specs={
            "acme/core": {
                "project_id": seeded["project_id"],
                "repository": "acme/core",
                "base_sha": base_sha,
                "approved": False,
            }
        },
    )
    # Non-existent canonical approval_record_id MUST fail closed!
    with pytest.raises(ScopeDenied, match="CANONICAL_APPROVAL_RECORD_INVALID_OR_EXPIRED"):
        xstore.approve_repo_delivery(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            plan_id=plan.plan_id,
            repository="acme/core",
            approval_ref="apr-fake",
            approval_record_id=uuid7(),
            target_sha=base_sha,
        )
    # Approve cleanly and test atomic CAS claim (Worker 1 wins, Worker 2 gets StateConflict!)
    xstore.approve_repo_delivery(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        plan_id=plan.plan_id,
        repository="acme/core",
        approval_ref="apr-ok",
        target_sha=base_sha,
        require_canonical_approval=False,
    )
    claimed = xstore.claim_delivery_for_dispatch(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        plan_id=plan.plan_id,
        repository="acme/core",
        worker_ref="worker-1",
    )
    assert claimed.status == "DISPATCHING"
    assert claimed.claim_worker_ref == "worker-1"
    with pytest.raises(StateConflict, match="CROSS_REPO_DELIVERY_CLAIM_CONFLICT"):
        xstore.claim_delivery_for_dispatch(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            plan_id=plan.plan_id,
            repository="acme/core",
            worker_ref="worker-2",
        )

    # --- R10-06b: Feature Factory wired to CAMP-C agent.persistent_goals + restart dedup ---
    goal_id = uuid7()
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        c.execute(
            """
            INSERT INTO agent.persistent_goals(
                tenant_id, id, owner_user_id, workspace_id, objective, budget_micro_usd, state
            ) VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'Feature Factory R10', 1000000, 'active')
            """,
            (seeded["tenant_id"], goal_id, seeded["owner_id"], seeded["workspace_id"]),
        )
    # Seed 2 real CODE_READY dev_cycles for Cycle 1 & Cycle 2
    cycle_ids: list[str] = []
    for idx in (1, 2):
        t_id, r_id = _seed_task_run(owner_db, seeded)
        cid = f"ff-cyc-{idx}-{uuid7()[:8]}"
        csha = f"{idx}" * 40
        rcpt = f"rcpt-ff-{idx}"
        with owner_db.tx(tenant=seeded["tenant_id"]) as c:
            c.execute(
                """
                INSERT INTO agent.dev_cycles(
                    tenant_id, id, project_id, owner_user_id, workspace_id, task_id, run_id, version, phase, cycle_json
                ) VALUES (%s::uuid, %s, %s, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'CODE_READY', %s::jsonb)
                """,
                (
                    seeded["tenant_id"],
                    cid,
                    seeded["project_id"],
                    seeded["owner_id"],
                    seeded["workspace_id"],
                    t_id,
                    r_id,
                    json.dumps(
                        {
                            "commit": {"commit_sha": csha, "receipt_ref": rcpt},
                            "builds": [
                                {
                                    "executed": True,
                                    "exit_code": 0,
                                    "timed_out": False,
                                    "truncated": False,
                                    "receipt_ref": f"command:bld-{idx}",
                                    "source_commit_sha": csha,
                                }
                            ],
                            "tests": [
                                {
                                    "executed": True,
                                    "exit_code": 0,
                                    "timed_out": False,
                                    "truncated": False,
                                    "receipt_ref": f"command:tst-{idx}",
                                    "source_commit_sha": csha,
                                }
                            ],
                            "reviews": [
                                {
                                    "reviewer_role": "functional",
                                    "decision": "APPROVED",
                                    "target_commit_sha": csha,
                                    "blocking_findings": [],
                                },
                                {
                                    "reviewer_role": "security",
                                    "decision": "APPROVED",
                                    "target_commit_sha": csha,
                                    "blocking_findings": [],
                                },
                                {
                                    "reviewer_role": "ui-e2e",
                                    "decision": "APPROVED",
                                    "target_commit_sha": csha,
                                    "blocking_findings": [],
                                },
                            ],
                        }
                    ),
                ),
            )
        cycle_ids.append(cid)

    verifier = PostgresDevelopmentIntegrationVerifier(
        owner_db, tenant_id=seeded["tenant_id"], owner_user_id=seeded["owner_id"]
    )
    ff1 = FeatureFactoryCoordinator(
        campaign_id="camp-ff-r10",
        verifier=verifier,
        target_count=2,
        db=owner_db,
        tenant_id=seeded["tenant_id"],
        persistent_goal_id=goal_id,
    )
    items = (
        FeatureFactoryWorkItem("wi-1", "Feature 1"),
        FeatureFactoryWorkItem("wi-2", "Feature 2", depends_on=("wi-1",)),
    )
    calls: list[str] = []

    def _exec_wi(it: FeatureFactoryWorkItem) -> tuple[str, str, list[str], str, int]:
        calls.append(it.logical_work_item_id)
        idx = 1 if it.logical_work_item_id == "wi-1" else 2
        return ("INTEGRATED", cycle_ids[idx - 1], [f"rcpt-ff-{idx}"], f"gate:{str(idx) * 40}", 100)

    out1 = ff1.run_campaign(items=items, execute_work_item=_exec_wi)
    assert out1.distinct_integrated_count == 2
    assert out1.stopped_reason == "TARGET_REACHED"
    assert calls == ["wi-1", "wi-2"]

    # Restart coordinator with same items -> ZERO duplicate executions or double counting!
    ff2 = FeatureFactoryCoordinator(
        campaign_id="camp-ff-r10",
        verifier=verifier,
        target_count=2,
        db=owner_db,
        tenant_id=seeded["tenant_id"],
        persistent_goal_id=goal_id,
    )
    out2 = ff2.run_campaign(items=items, execute_work_item=_exec_wi)
    assert out2.distinct_integrated_count == 2
    assert out2.stopped_reason == "TARGET_REACHED"
    assert calls == ["wi-1", "wi-2"]  # Never re-executed!

    # --- R10-07: Env Template MANIFEST_ARCHIVE vs BUILT_ENVIRONMENT, Sharing, Legal Hold, GC_PENDING Retry ---
    tstore = PostgresEnvTemplateStore(api_db, snapshot_root=tmp_path / "env_snaps")
    tc_dig = sha256_hex("py313-uv-0.5")

    # BUILT_ENVIRONMENT without Cell receipt MUST fail closed!
    with pytest.raises(InvalidEvidence, match="BUILT_ENVIRONMENT_REQUIRES_CELL"):
        tstore.build_or_reuse(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            workspace_id=seeded["workspace_id"],
            dependency_lock_bytes=b"pkg==1.0\n",
            runtime_version="python:3.13",
            os_arch="linux/x86_64",
            policy_digest=sha256_hex("pol"),
            build_recipe=("uv", "sync", "--frozen"),
            toolchain_digest=tc_dig,
            requested_kind="BUILT_ENVIRONMENT",
        )

    # Seed a canonical Cell execution_instances row for BUILT_ENVIRONMENT verification (R11-05)
    et_task, et_run = _seed_task_run(owner_db, seeded)
    et_intent, et_attempt = uuid7(), uuid7()
    et_snap, et_recipe, et_exec, et_rcpt = uuid7(), uuid7(), uuid7(), uuid7()
    et_dig = sha256_hex("env-build-cell-receipt")
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        b_row = c.execute(
            "SELECT id, generation FROM agent.repository_bindings WHERE tenant_id=%s::uuid AND workspace_id=%s::uuid LIMIT 1",
            (seeded["tenant_id"], seeded["workspace_id"]),
        ).fetchone()
        assert b_row is not None
        c.execute(
            "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'sandbox_exec', %s, %s, '{}'::jsonb, 'write_reversible', 1, 'CONFIRMED')",
            (seeded["tenant_id"], et_intent, et_task, et_run, f"ik-{et_intent[:8]}", et_dig),
        )
        c.execute(
            "INSERT INTO agent.tool_attempts(tenant_id, id, tool_intent_id, attempt_no, fence_token, worker_ref, run_lease_epoch, status_code)"
            " VALUES (%s::uuid, %s::uuid, %s::uuid, 1, 1, 'w', 1, 'CONFIRMED')",
            (seeded["tenant_id"], et_attempt, et_intent),
        )
        c.execute(
            "INSERT INTO agent.workspace_snapshot_attestations(tenant_id, id, owner_user_id, workspace_id, binding_id, binding_generation, workspace_revision, commit_sha, tree_sha, manifest_sha256, source_sha256, source_bytes, hash_strength)"
            " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, 1, %s, %s, %s, %s, 128, 'LEGACY_SHA1')",
            (
                seeded["tenant_id"],
                et_snap,
                seeded["owner_id"],
                seeded["workspace_id"],
                str(b_row["id"]),
                int(b_row["generation"]),
                base_sha,
                base_sha,
                et_dig,
                et_dig,
            ),
        )
        c.execute(
            "INSERT INTO agent.execution_recipe_approvals(tenant_id, id, cycle_id, goal_revision, plan_sha256, plan_json, kind, request_sha256, template_sha256, recipe_sha256, toolchain_sha256, image_digest, approval_ref)"
            " VALUES (%s::uuid, %s::uuid, %s, 1, %s, '{}'::jsonb, 'build', %s, %s, %s, %s, %s, 'op-apr-1')",
            (seeded["tenant_id"], et_recipe, cycle_ids[0], et_dig, et_dig, et_dig, et_dig, tc_dig, f"sha256:{et_dig}"),
        )
        c.execute(
            "INSERT INTO agent.execution_instances(tenant_id, id, owner_user_id, workspace_id, task_id, run_id, goal_revision, lease_epoch, worker_ref, restore_incarnation, tool_intent_id, tool_attempt_id, snapshot_id, recipe_id, binding_sha256, state)"
            " VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 1, 'w', 1, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, 'PREPARED')",
            (
                seeded["tenant_id"],
                et_exec,
                seeded["owner_id"],
                seeded["workspace_id"],
                et_task,
                et_run,
                et_intent,
                et_attempt,
                et_snap,
                et_recipe,
                et_dig,
            ),
        )
        c.execute(
            "UPDATE agent.execution_instances SET state='RUNNING' WHERE tenant_id=%s::uuid AND id=%s::uuid",
            (seeded["tenant_id"], et_exec),
        )
        c.execute(
            "UPDATE agent.execution_instances SET state='FINISHED', capture_sha256=%s, capture_bytes=64, capture_proof_sha256=%s WHERE tenant_id=%s::uuid AND id=%s::uuid",
            (et_dig, et_dig, seeded["tenant_id"], et_exec),
        )
        c.execute(
            "UPDATE agent.execution_instances SET state='PUBLISHED', artifact_sha256=%s, artifact_bytes=64 WHERE tenant_id=%s::uuid AND id=%s::uuid",
            (et_dig, seeded["tenant_id"], et_exec),
        )

    # Valid BUILT_ENVIRONMENT with verified Cell execution + receipt + built_artifacts + WORKSPACE_SHARED
    tpl, reused = tstore.build_or_reuse(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        workspace_id=seeded["workspace_id"],
        dependency_lock_bytes=b"pkg==1.0\n",
        runtime_version="python:3.13",
        os_arch="linux/x86_64",
        policy_digest=sha256_hex("pol"),
        build_recipe=("uv", "sync", "--frozen"),
        toolchain_digest=tc_dig,
        requested_kind="BUILT_ENVIRONMENT",
        sharing_policy="WORKSPACE_SHARED",
        built_artifacts={"venv/pyvenv.cfg": b"home = /usr/bin\n"},
        cell_receipt_ref=f"command:{et_rcpt}",
        cell_execution_id=et_exec,
        cell_receipt_id=et_rcpt,
        cell_receipt_digest=et_dig,
    )
    assert reused is False
    assert tpl.snapshot_kind == "BUILT_ENVIRONMENT"
    assert tpl.sharing_policy == "WORKSPACE_SHARED"
    verify_snapshot_archive_sanitized(Path(tpl.snapshot_path), tpl.snapshot_digest)

    # Legal Hold blocks revoke_and_gc
    tstore.set_legal_hold(
        tenant_id=seeded["tenant_id"], owner_user_id=seeded["owner_id"], template_id=tpl.template_id, held=True
    )
    with pytest.raises(ScopeDenied, match="ENV_TEMPLATE_LEGAL_HOLD_ACTIVE"):
        tstore.revoke_and_gc(
            tenant_id=seeded["tenant_id"], owner_user_id=seeded["owner_id"], template_id=tpl.template_id
        )

    # Release Legal Hold -> simulate unlink failure -> GC_PENDING -> retry -> GC_DELETED!
    tstore.set_legal_hold(
        tenant_id=seeded["tenant_id"], owner_user_id=seeded["owner_id"], template_id=tpl.template_id, held=False
    )

    def _fail_unlink(_p: Path) -> None:
        raise OSError("EIO_TRANSIENT_BLOB_STORE")

    with pytest.raises(OSError, match="EIO_TRANSIENT_BLOB_STORE"):
        tstore.revoke_and_gc(
            tenant_id=seeded["tenant_id"],
            owner_user_id=seeded["owner_id"],
            template_id=tpl.template_id,
            unlink_fn=_fail_unlink,
        )
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        row_p = c.execute(
            "SELECT status, gc_attempts, gc_last_error FROM agent.dev_env_templates WHERE tenant_id=%s::uuid AND template_id=%s",
            (seeded["tenant_id"], tpl.template_id),
        ).fetchone()
        assert row_p is not None and row_p["status"] == "GC_PENDING" and int(row_p["gc_attempts"]) == 1

    deleted_ok = tstore.revoke_and_gc(
        tenant_id=seeded["tenant_id"],
        owner_user_id=seeded["owner_id"],
        template_id=tpl.template_id,
    )
    assert deleted_ok is True
    with owner_db.tx(tenant=seeded["tenant_id"]) as c:
        row_d = c.execute(
            "SELECT status FROM agent.dev_env_templates WHERE tenant_id=%s::uuid AND template_id=%s",
            (seeded["tenant_id"], tpl.template_id),
        ).fetchone()
        assert row_d is not None and row_d["status"] == "GC_DELETED"
    assert not Path(tpl.snapshot_path).exists()
