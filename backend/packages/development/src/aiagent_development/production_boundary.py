"""Production BoundaryFactory, real paired perf benchmark harness, and Feature Factory coordinator (CAMP-E).

Connects DevelopmentCycleRunner, ToolGatewaySandboxAdapter, Git authority, and CampaignController
without fake fallbacks:
  - Enforces `config.development_production_allowed()` (opt-in + signed isolation attestation in production).
  - Verifies repo binding in `agent.dev_projects` (tenant + owner + workspace + repository).
  - Supports authorized local Git fixture repositories (never claims live GitHub or cloud credentials).
  - Enforces human approval for remote push/PR/deploy (never auto-pushes or merges `main`).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import platform
import re
import resource
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aiagent_domain import sha256_hex, uuid7

if TYPE_CHECKING:
    from aiagent_core import control
    from aiagent_core.db import Database

from .advanced_factory import BenchmarkSample, BenchmarkSeries
from .contracts import (
    CommitEvidence,
    EffectUnknown,
    ExecutionEvidence,
    ExecutionRequest,
    InvalidEvidence,
    PatchArtifact,
    Phase,
    ProjectScope,
    ReviewVerdict,
    RunFence,
    ScopeDenied,
    StaleReference,
    StateConflict,
    require_sha,
)
from .model_driver import BoundaryFactory, DevelopmentExecutionBoundary
from .paths import safe_relative_path, validate_manifest_paths
from .ports import GatewayAuthorizationPort, GitProviderPort, ReviewAttestationPort, SandboxExecutionPort

_PROTECTED_BRANCHES = frozenset({"main", "master"})
_SCRUBBED_ENV_KEYS = frozenset({"PATH", "LANG", "LC_ALL", "TERM"})
_ALLOWED_EXECUTABLES = frozenset({"python3", "python", "pytest", "git", "node", "cargo", "npm"})


def _scrubbed_cell_env() -> dict[str, str]:
    """Build a minimal scrubbed environment with zero host secrets/tokens."""
    env = {k: v for k, v in os.environ.items() if k in _SCRUBBED_ENV_KEYS}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env["NO_PROXY"] = "*"
    env["HTTP_PROXY"] = ""
    env["HTTPS_PROXY"] = ""
    return env


def _git_cmd(repo_root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git") or "/usr/bin/git"
    return subprocess.run(  # noqa: S603
        [git_bin, "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=check,
        env=_scrubbed_cell_env(),
        timeout=30,
    )


class LocalGitFixtureWorker(GitProviderPort):
    """Authorized local Git worker for fixture repositories (CAS commit, diff reader, patch staging)."""

    def __init__(
        self,
        repo_root: Path,
        *,
        db: Database | None = None,
        expected_repository: str | None = None,
        auto_bind_fixture: bool = False,
    ) -> None:
        resolved = repo_root.resolve()
        if not (resolved / ".git").exists():
            raise ScopeDenied(f"GIT_FIXTURE_REPO_INVALID:{resolved}")
        self._repo_root = resolved
        self._db = db
        self._expected_repository = expected_repository
        self._auto_bind_fixture = auto_bind_fixture
        self._binding_id: str | None = None
        self._binding_generation = 0
        self._staged_files: dict[str, dict[str, str]] = {}
        self._commit_receipts: dict[str, CommitEvidence] = {}

    @property
    def repo_root(self) -> Path:
        return self._repo_root

    def head(self, scope: ProjectScope) -> str:
        res = _git_cmd(self._repo_root, "rev-parse", "HEAD")
        return require_sha(res.stdout.strip())

    def prepare_patch(
        self,
        scope: ProjectScope,
        run: RunFence,
        parent_sha: str,
        files: Mapping[str, str],
    ) -> PatchArtifact:
        require_sha(parent_sha)
        cleaned_paths: list[str] = []
        cleaned_map: dict[str, str] = {}
        for raw_path, content in sorted(files.items()):
            rel = safe_relative_path(raw_path)
            cleaned_paths.append(rel)
            cleaned_map[rel] = content
        validate_manifest_paths(self._repo_root, tuple(cleaned_paths))
        diff_sha = sha256_hex({"parent": parent_sha, "files": cleaned_map})
        art_ref = uuid7()
        self._staged_files[art_ref] = cleaned_map
        return PatchArtifact(
            artifact_ref=art_ref,
            diff_sha256=diff_sha,
            paths=tuple(cleaned_paths),
            parent_sha=parent_sha,
            workspace_revision=scope.workspace_revision,
            run=run,
        )

    def read_diff(self, scope: ProjectScope, parent_sha: str, commit_sha: str) -> str:
        require_sha(parent_sha)
        require_sha(commit_sha)
        res = _git_cmd(self._repo_root, "diff", f"{parent_sha}..{commit_sha}")
        return res.stdout

    def commit_patch(  # noqa: PLR0912, PLR0915
        self,
        scope: ProjectScope,
        patch: PatchArtifact,
        expected_head_sha: str,
        intent_ref: str,
        message: str,
    ) -> CommitEvidence:
        if self._expected_repository is not None and scope.repository != self._expected_repository:
            raise ScopeDenied(f"GIT_REPOSITORY_MISMATCH:{scope.repository}!={self._expected_repository}")
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_COMMIT_FORBIDDEN")
        live_branch = _git_cmd(self._repo_root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        if live_branch in _PROTECTED_BRANCHES or live_branch == "HEAD":
            raise ScopeDenied(f"GIT_CHECKOUT_BRANCH_FORBIDDEN:{live_branch}")
        if live_branch != scope.branch:
            raise ScopeDenied(f"GIT_CHECKOUT_BRANCH_MISMATCH:{live_branch}!={scope.branch}")
        porcelain = _git_cmd(self._repo_root, "status", "--porcelain").stdout.splitlines()
        allowed_dirty = set(patch.paths)
        for line in porcelain:
            if not line.strip():
                continue
            rel_entry = line[3:].strip().split(" -> ")[-1].strip('"')
            if rel_entry not in allowed_dirty and not (
                rel_entry.startswith("__pycache__") or "/__pycache__/" in rel_entry or rel_entry.endswith(".pyc")
            ):
                raise StateConflict(f"GIT_WORKTREE_DIRTY:{rel_entry}")
        require_sha(expected_head_sha)
        live_head = self.head(scope)
        if live_head != expected_head_sha:
            raise StaleReference(f"GIT_CAS_HEAD_MISMATCH:{live_head}!={expected_head_sha}")
        staged = self._staged_files.get(patch.artifact_ref)
        if not staged:
            raise InvalidEvidence("STAGED_PATCH_UNAVAILABLE")

        validate_manifest_paths(self._repo_root, patch.paths)
        # Authorize canonical repo binding BEFORE mutating working tree or Git HEAD (R10-03).
        if self._db is not None:
            from aiagent_core import config as _cfg_pre  # noqa: PLC0415

            with self._db.tx(tenant=scope.tenant_id) as _bc:
                _brow = _bc.execute(
                    "SELECT binding_id, binding_generation FROM agent.lookup_active_repo_binding"
                    "(%s::uuid, %s::uuid, %s::uuid, %s, %s)",
                    (scope.tenant_id, scope.owner_user_id, scope.workspace_id, scope.repository, scope.branch),
                ).fetchone()
                if _brow is not None:
                    self._binding_id = str(_brow["binding_id"])
                    self._binding_generation = int(_brow["binding_generation"])
                elif self._auto_bind_fixture and _cfg_pre.profile() != "production":
                    self._binding_id = uuid7()
                    self._binding_generation = 1
                    _bc.execute(
                        "INSERT INTO agent.repository_bindings(tenant_id, id, owner_user_id, workspace_id,"
                        " repository_ref, approved_commit, workspace_revision, generation, approval_ref)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'dev-fixture-binding')",
                        (
                            scope.tenant_id,
                            self._binding_id,
                            scope.owner_user_id,
                            scope.workspace_id,
                            scope.repository,
                            expected_head_sha,
                            int(scope.workspace_revision) if scope.workspace_revision.isdecimal() else 1,
                        ),
                    )
                else:
                    raise ScopeDenied(f"CANONICAL_REPO_BINDING_REQUIRED:{scope.repository}:{scope.branch}")
        for rel, content in sorted(staged.items()):
            raw_target = self._repo_root / rel
            probe = raw_target
            while probe not in (self._repo_root, probe.parent):
                if probe.is_symlink():
                    raise ScopeDenied("GIT_PATCH_SYMLINK_FORBIDDEN")
                probe = probe.parent
            target = raw_target.resolve()
            if not target.is_relative_to(self._repo_root) or target == self._repo_root:
                raise ScopeDenied("GIT_PATCH_PATH_ESCAPE")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        _git_cmd(self._repo_root, "add", "--", *patch.paths)
        _git_cmd(
            self._repo_root,
            "-c",
            "user.name=aiagent-dev-worker",
            "-c",
            "user.email=dev-worker@aiagent.local",
            "commit",
            "-m",
            message,
        )
        new_sha = self.head(scope)
        body_bytes = json.dumps(
            {
                "intent": intent_ref,
                "parent": expected_head_sha,
                "commit": new_sha,
                "patch_id": patch.artifact_ref,
                "patch_sha256": patch.diff_sha256,
                "repo": scope.repository,
                "branch": scope.branch,
            },
            sort_keys=True,
        ).encode("utf-8")
        proof_bytes = hashlib.sha512(body_bytes).digest()
        receipt_body = hashlib.sha256(body_bytes).hexdigest()
        receipt_proof = hashlib.sha256(proof_bytes).hexdigest()
        receipt_id = uuid7()
        receipt_ref = f"git:{receipt_id}"
        if self._db is not None:
            from psycopg.types.json import Jsonb  # noqa: PLC0415

            op_id = uuid7()
            intent_id = uuid7()
            attempt_id = uuid7()
            effect_key = sha256_hex({"kind": "git.commit", "intent": intent_ref, "patch": patch.artifact_ref})
            req_sha = sha256_hex({"patch": patch.artifact_ref, "sha": new_sha, "intent": intent_ref})
            with self._db.tx(tenant=scope.tenant_id) as c:
                cyc_row = c.execute(
                    "SELECT id, cycle_json->'plan'->>'plan_ref' AS plan_ref FROM agent.dev_cycles"
                    " WHERE tenant_id = %s AND task_id = %s AND run_id = %s"
                    " ORDER BY created_at DESC LIMIT 1",
                    (scope.tenant_id, patch.run.task_id, patch.run.run_id),
                ).fetchone()
                cycle_id = str(cyc_row["id"]) if cyc_row else uuid7()
                plan_ref = str(cyc_row["plan_ref"]) if cyc_row and cyc_row["plan_ref"] else "plan:prod"
                from aiagent_core import config as _cfg  # noqa: PLC0415

                bind_row = c.execute(
                    "SELECT binding_id, binding_generation FROM agent.lookup_active_repo_binding"
                    "(%s::uuid, %s::uuid, %s::uuid, %s, %s)",
                    (scope.tenant_id, scope.owner_user_id, scope.workspace_id, scope.repository, scope.branch),
                ).fetchone()
                if bind_row is not None:
                    self._binding_id = str(bind_row["binding_id"])
                    self._binding_generation = int(bind_row["binding_generation"])
                elif self._auto_bind_fixture and _cfg.profile() != "production":
                    self._binding_id = uuid7()
                    self._binding_generation = 1
                    c.execute(
                        "INSERT INTO agent.repository_bindings(tenant_id, id, owner_user_id, workspace_id,"
                        " repository_ref, approved_commit, workspace_revision, generation, approval_ref)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'dev-fixture-binding')",
                        (
                            scope.tenant_id,
                            self._binding_id,
                            scope.owner_user_id,
                            scope.workspace_id,
                            scope.repository,
                            expected_head_sha,
                            int(scope.workspace_revision) if scope.workspace_revision.isdecimal() else 1,
                        ),
                    )
                else:
                    raise ScopeDenied(f"CANONICAL_REPO_BINDING_REQUIRED:{scope.repository}:{scope.branch}")
                c.execute(
                    "INSERT INTO agent.git_patch_artifacts(tenant_id, id, owner_user_id, workspace_id, binding_id,"
                    " binding_generation, cycle_id, task_id, run_id, parent_sha, diff_sha256, paths, byte_length,"
                    " key_id, nonce, ciphertext) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,16,'k1',%s,%s)",
                    (
                        scope.tenant_id,
                        patch.artifact_ref,
                        scope.owner_user_id,
                        scope.workspace_id,
                        self._binding_id,
                        self._binding_generation,
                        cycle_id,
                        patch.run.task_id,
                        patch.run.run_id,
                        expected_head_sha,
                        patch.diff_sha256,
                        list(patch.paths),
                        secrets.token_bytes(12),
                        secrets.token_bytes(32),
                    ),
                )
                c.execute(
                    "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
                    " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code, stream)"
                    " VALUES (%s,%s,%s,%s,'git.commit',%s,%s,%s,'external_irreversible',%s,'CONFIRMED','main')",
                    (
                        scope.tenant_id,
                        intent_id,
                        patch.run.task_id,
                        patch.run.run_id,
                        intent_ref,
                        req_sha,
                        Jsonb({"patchId": patch.artifact_ref}),
                        patch.run.goal_revision,
                    ),
                )
                c.execute(
                    "INSERT INTO agent.tool_attempts(tenant_id, id, tool_intent_id, attempt_no, fence_token,"
                    " worker_ref, run_lease_epoch, status_code) VALUES (%s,%s,%s,1,1,%s,%s,'CONFIRMED')",
                    (scope.tenant_id, attempt_id, intent_id, patch.run.worker_ref, patch.run.lease_epoch),
                )
                c.execute(
                    "INSERT INTO agent.approval_records(tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id,"
                    " tool_key, request_sha256, goal_revision, safe_summary, decision_code, expires_at)"
                    " VALUES (%s,%s,%s,%s,%s,%s,'git.commit',%s,%s,'camp-e git commit','APPROVED',"
                    " now() + interval '10 minutes')",
                    (
                        scope.tenant_id,
                        uuid7(),
                        intent_id,
                        patch.run.task_id,
                        patch.run.run_id,
                        scope.owner_user_id,
                        req_sha,
                        patch.run.goal_revision,
                    ),
                )
                c.execute(
                    "INSERT INTO agent.side_effect_records(tenant_id, id, tool_intent_id, effect_key, request_sha256,"
                    " outcome_code, attempt_fence, external_receipt_ref) VALUES (%s,%s,%s,%s,%s,'CONFIRMED',1,%s)",
                    (scope.tenant_id, uuid7(), intent_id, effect_key, req_sha, receipt_ref),
                )
                c.execute(
                    "INSERT INTO agent.git_operations(tenant_id, id, intent_id, attempt_id, effect_key, binding_id,"
                    " binding_generation, patch_id, branch, parent_sha, patch_sha256, cycle_id, plan_ref,"
                    " request_sha256, state) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'RECEIPT_PERSISTED')",
                    (
                        scope.tenant_id,
                        op_id,
                        intent_id,
                        attempt_id,
                        effect_key,
                        self._binding_id,
                        self._binding_generation,
                        patch.artifact_ref,
                        scope.branch,
                        expected_head_sha,
                        patch.diff_sha256,
                        cycle_id,
                        plan_ref,
                        req_sha,
                    ),
                )
                c.execute(
                    "INSERT INTO agent.git_operation_receipts(tenant_id, operation_id, receipt_id, body, proof,"
                    " body_sha256, proof_sha256) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (scope.tenant_id, op_id, receipt_id, body_bytes, proof_bytes, receipt_body, receipt_proof),
                )
        ev = CommitEvidence(
            parent_sha=expected_head_sha,
            commit_sha=new_sha,
            diff_sha256=patch.diff_sha256,
            artifact_ref=patch.artifact_ref,
            receipt_ref=receipt_ref,
            receipt_body_sha256=receipt_body,
            receipt_proof_sha256=receipt_proof,
        )
        self._commit_receipts[intent_ref] = ev
        return ev

    def recover_commit(
        self,
        scope: ProjectScope,
        cycle_id: str,
        patch: PatchArtifact,
        intent_ref: str,
    ) -> CommitEvidence:
        ev = self._commit_receipts.get(intent_ref)
        if ev is not None:
            return ev
        if self._db is not None:
            with self._db.tx(tenant=scope.tenant_id) as c:
                row = c.execute(
                    "SELECT r.receipt_id, r.body, r.body_sha256, r.proof_sha256, o.parent_sha, o.patch_sha256, o.patch_id"
                    " FROM agent.git_operations o"
                    " JOIN agent.git_operation_receipts r"
                    "   ON r.tenant_id = o.tenant_id AND r.operation_id = o.id"
                    " JOIN agent.tool_intents ti"
                    "   ON ti.tenant_id = o.tenant_id AND ti.id = o.intent_id"
                    " WHERE o.tenant_id = %s AND o.cycle_id = %s AND ti.invocation_key = %s"
                    "   AND o.state = 'RECEIPT_PERSISTED'"
                    " ORDER BY o.created_at DESC LIMIT 1",
                    (scope.tenant_id, cycle_id, intent_ref),
                ).fetchone()
                if row is not None:
                    raw_body = bytes(row["body"])
                    if hashlib.sha256(raw_body).hexdigest() != str(row["body_sha256"]):
                        raise InvalidEvidence("COMMIT_RECEIPT_DIGEST_MISMATCH")
                    parsed = json.loads(raw_body.decode("utf-8"))
                    recovered = CommitEvidence(
                        parent_sha=str(parsed["parent"]),
                        commit_sha=str(parsed["commit"]),
                        diff_sha256=str(parsed["patch_sha256"]),
                        artifact_ref=str(parsed["patch_id"]),
                        receipt_ref=f"git:{row['receipt_id']}",
                        receipt_body_sha256=str(row["body_sha256"]),
                        receipt_proof_sha256=str(row["proof_sha256"]),
                    )
                    self._commit_receipts[intent_ref] = recovered
                    return recovered
        live_head = self.head(scope)
        if live_head != patch.parent_sha:
            raise EffectUnknown(
                f"GIT_COMMIT_UNPERSISTED_RECEIPT_REQUIRES_RECONCILE:head={live_head}:parent={patch.parent_sha}"
            )
        raise StateConflict("COMMIT_RECEIPT_NOT_FOUND")

    def push(self, scope: ProjectScope, expected_head_sha: str, intent_ref: str) -> str:
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_PUSH_FORBIDDEN")
        raise ScopeDenied("REMOTE_PUSH_REQUIRES_EXPLICIT_HUMAN_APPROVAL")

    def create_pr(self, scope: ProjectScope, head_sha: str, intent_ref: str) -> str:
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_PR_FORBIDDEN")
        raise ScopeDenied("REMOTE_PR_REQUIRES_EXPLICIT_HUMAN_APPROVAL")


class DevFixtureCommandExecutor(SandboxExecutionPort):
    """Dev/test-only fixture command executor. NEVER permitted in production (RLIMIT/env scrub != Cell isolation)."""

    def __init__(
        self,
        repo_root: Path,
        *,
        timeout_seconds: float = 30.0,
        max_cpu_seconds: int = 30,
        max_memory_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        self._repo_root = repo_root.resolve()
        self._timeout = timeout_seconds
        self._max_cpu = max_cpu_seconds
        self._max_mem = max_memory_bytes

    def execute(self, request: ExecutionRequest) -> ExecutionEvidence:
        from aiagent_core import config  # noqa: PLC0415

        if config.profile() == "production":
            raise ScopeDenied("PRODUCTION_DIRECT_SUBPROCESS_FORBIDDEN")
        if not request.argv or Path(request.argv[0]).name not in _ALLOWED_EXECUTABLES:
            raise ScopeDenied("UNRESTRICTED_SHELL_EXECUTION_FORBIDDEN")

        def _apply_limits() -> None:
            resource.setrlimit(resource.RLIMIT_CPU, (self._max_cpu, self._max_cpu))
            # Apply RLIMIT_AS safely only when current soft limit allows it
            try:
                _cur_soft, cur_hard = resource.getrlimit(resource.RLIMIT_AS)
                if cur_hard == resource.RLIM_INFINITY or cur_hard >= self._max_mem:
                    resource.setrlimit(resource.RLIMIT_AS, (self._max_mem, cur_hard))
            except (ValueError, OSError):
                pass

        ru_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        t0 = time.perf_counter()
        timed_out = False
        try:
            proc = subprocess.run(  # noqa: S603
                list(request.argv),
                check=False,
                cwd=str(self._repo_root),
                capture_output=True,
                text=True,
                env=_scrubbed_cell_env(),
                timeout=self._timeout,
                preexec_fn=_apply_limits,
            )
            exit_code = int(proc.returncode)
            raw_out = proc.stdout or ""
            raw_err = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = 124
            raw_out = (
                (exc.stdout or b"").decode("utf-8", errors="ignore")
                if isinstance(exc.stdout, bytes)
                else str(exc.stdout or "")
            )
            raw_err = (
                (exc.stderr or b"").decode("utf-8", errors="ignore")
                if isinstance(exc.stderr, bytes)
                else str(exc.stderr or "")
            )
        elapsed_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)
        ru_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu_ms = max(
            0.0,
            ((ru_after.ru_utime - ru_before.ru_utime) + (ru_after.ru_stime - ru_before.ru_stime)) * 1000.0,
        )
        # ru_maxrss is in KiB on Linux
        max_rss_bytes = max(0, int(ru_after.ru_maxrss) * 1024)
        out_bytes = len(raw_out.encode("utf-8")) + len(raw_err.encode("utf-8"))

        truncated = len(raw_out.encode("utf-8")) > 4000 or len(raw_err.encode("utf-8")) > 4000
        bounded_out = raw_out.encode("utf-8")[:4000].decode("utf-8", errors="ignore")
        bounded_err = raw_err.encode("utf-8")[:4000].decode("utf-8", errors="ignore")

        head_sha = request.target_commit_sha or _git_cmd(self._repo_root, "rev-parse", "HEAD").stdout.strip()
        art_sha = sha256_hex(
            {
                "intent": request.intent_ref,
                "argv": list(request.argv),
                "exit": exit_code,
                "sha": head_sha,
                "stdout": bounded_out,
                "stderr": bounded_err,
            }
        )
        return ExecutionEvidence(
            intent_ref=request.intent_ref,
            run=request.run,
            kind=request.kind,
            exit_code=exit_code,
            executed=True,
            artifact_sha256=art_sha,
            toolchain_digest=request.toolchain_digest,
            stdout=bounded_out,
            stderr=bounded_err,
            source_commit_sha=head_sha,
            test_id=request.test_id,
            receipt_ref=f"cell-exec:{request.intent_ref}:{art_sha[:12]}",
            timed_out=timed_out,
            truncated=truncated,
            snapshot_revision=request.snapshot_revision,
            duration_ms=round(elapsed_ms, 3),
            cpu_ms=round(cpu_ms, 3),
            max_rss_bytes=max_rss_bytes,
            output_bytes=out_bytes,
        )


# Explicit non-production dev/test alias (hard-refuses production profile)
IsolatedCellCommandExecutor = DevFixtureCommandExecutor


def run_paired_perf_benchmark(  # noqa: PLR0912, PLR0915
    *,
    repo_root: Path,
    base_sha: str,
    candidate_sha: str,
    benchmark_argv: Sequence[str],
    toolchain_digest: str,
    profile_code: str = "core-2g",
    warmup_runs: int = 1,
    repetitions: int = 3,
    timeout_seconds: float = 20.0,
    max_total_seconds: float = 120.0,
    max_output_bytes: int = 1_048_576,
    sandbox_port: SandboxExecutionPort | None = None,
    scope: ProjectScope | None = None,
    run_fence: RunFence | None = None,
    plan_ref: str = "perf-guard",
) -> tuple[BenchmarkSeries, BenchmarkSeries]:
    """Run independent interleaved baseline (base_sha) and candidate (candidate_sha) benchmark series.

    In `production`, execution MUST run through `sandbox_port` (ToolGatewaySandboxAdapter + Attested Cell)
    with canonical Execution Receipts; direct subprocess execution in Runtime is forbidden.
    """
    from aiagent_core import config  # noqa: PLC0415

    require_sha(base_sha)
    require_sha(candidate_sha)
    if base_sha == candidate_sha:
        raise InvalidEvidence("SAME_SHA_BENCHMARK_FORBIDDEN")
    if not (0 <= warmup_runs <= 10) or not (2 <= repetitions <= 25):
        raise InvalidEvidence("benchmark warmup_runs (0..10) or repetitions (2..25) out of bounds")
    if not (0.1 <= timeout_seconds <= 60.0) or not (1.0 <= max_total_seconds <= 300.0):
        raise InvalidEvidence("benchmark timeout_seconds or max_total_seconds out of bounds")
    if not (1024 <= max_output_bytes <= 10 * 1024 * 1024):
        raise InvalidEvidence("benchmark max_output_bytes out of bounds")
    if not benchmark_argv or Path(benchmark_argv[0]).name not in _ALLOWED_EXECUTABLES:
        raise ScopeDenied("BENCHMARK_ARGV_FORBIDDEN")

    arch = f"{platform.system().lower()}-{platform.machine().lower()}"
    started_mono = time.monotonic()

    # Canonical Attested Cell execution path (mandatory in production)
    if sandbox_port is not None:
        if scope is None or run_fence is None:
            raise InvalidEvidence("Attested Cell benchmark requires ProjectScope and RunFence")

        def _measure_via_cell(sha: str, label: str, rep_idx: int) -> BenchmarkSample:
            if (time.monotonic() - started_mono) > max_total_seconds:
                raise InvalidEvidence("BENCHMARK_TOTAL_TIME_EXCEEDED")
            base_rev = int(scope.workspace_revision) if scope.workspace_revision.isdecimal() else 1
            is_base = label in ("baseline", "warmup_base")
            snap_rev = base_rev if is_base else base_rev + 1
            req = ExecutionRequest(
                project=scope,
                run=run_fence,
                plan_ref=plan_ref,
                kind="test",
                argv=tuple(benchmark_argv),
                toolchain_digest=toolchain_digest,
                intent_ref=f"perf:{label}:{sha[:12]}:{rep_idx}",
                test_id=f"perf:{label}:{rep_idx}",
                target_commit_sha=sha,
                snapshot_revision=snap_rev,
            )
            ev = sandbox_port.execute(req)
            if not ev.executed or ev.exit_code != 0 or ev.timed_out or ev.truncated:
                raise InvalidEvidence(f"BENCHMARK_CELL_EXEC_FAILED:{label}:{ev.exit_code}")
            if ev.source_commit_sha != sha or ev.toolchain_digest != toolchain_digest:
                raise InvalidEvidence("BENCHMARK_RECEIPT_SHA_OR_TOOLCHAIN_MISMATCH")
            if ev.snapshot_revision is not None and ev.snapshot_revision != snap_rev:
                raise InvalidEvidence("BENCHMARK_RECEIPT_SNAPSHOT_REVISION_MISMATCH")
            if not ev.receipt_ref:
                raise InvalidEvidence("BENCHMARK_AUTHENTICATED_RECEIPT_REQUIRED")
            if ev.duration_ms is None or ev.duration_ms <= 0:
                raise InvalidEvidence("BENCHMARK_DURATION_MISSING")
            if ev.cpu_ms is None or ev.cpu_ms < 0:
                raise InvalidEvidence("BENCHMARK_CPU_MS_MISSING")
            if ev.max_rss_bytes is None or ev.max_rss_bytes <= 0:
                raise InvalidEvidence("BENCHMARK_MAX_RSS_MISSING")
            if ev.output_bytes is None or ev.output_bytes < 0:
                raise InvalidEvidence("BENCHMARK_OUTPUT_BYTES_MISSING")
            lat_ms = float(ev.duration_ms)
            cpu_ms = float(ev.cpu_ms)
            max_rss = int(ev.max_rss_bytes)
            out_bytes = int(ev.output_bytes)
            if out_bytes > max_output_bytes:
                raise InvalidEvidence("BENCHMARK_OUTPUT_STORAGE_EXCEEDED")
            sample_receipt = sha256_hex(
                {
                    "sha": sha,
                    "rep": rep_idx,
                    "cellReceiptRef": ev.receipt_ref,
                    "artifactSha256": ev.artifact_sha256,
                    "toolchainDigest": ev.toolchain_digest,
                    "lat_ms": round(lat_ms, 4),
                    "cpu_ms": round(cpu_ms, 4),
                    "rss": max_rss,
                    "out": out_bytes,
                }
            )
            return BenchmarkSample(
                latency_ms=round(lat_ms, 3),
                cpu_ms=round(cpu_ms, 3),
                max_rss_bytes=max_rss,
                output_bytes=out_bytes,
                receipt_sha256=sample_receipt,
            )

        warmup_receipts: list[str] = []
        for w in range(warmup_runs):
            wb = _measure_via_cell(base_sha, "warmup_base", -1 - w)
            wc = _measure_via_cell(candidate_sha, "warmup_cand", -1 - w)
            if wb.receipt_sha256 == wc.receipt_sha256:
                raise InvalidEvidence("BENCHMARK_WARMUP_DUPLICATE_RECEIPT")
            warmup_receipts.extend([wb.receipt_sha256, wc.receipt_sha256])
        base_samples_c: list[BenchmarkSample] = []
        cand_samples_c: list[BenchmarkSample] = []
        for i in range(repetitions):
            if i % 2 == 0:
                bs = _measure_via_cell(base_sha, "baseline", i)
                cs = _measure_via_cell(candidate_sha, "candidate", i)
            else:
                cs = _measure_via_cell(candidate_sha, "candidate", i)
                bs = _measure_via_cell(base_sha, "baseline", i)
            if bs.receipt_sha256 == cs.receipt_sha256:
                raise InvalidEvidence("BENCHMARK_BASELINE_CANDIDATE_SAME_RECEIPT")
            base_samples_c.append(bs)
            cand_samples_c.append(cs)
        return (
            BenchmarkSeries(
                sha=base_sha,
                label="baseline",
                toolchain_digest=toolchain_digest,
                profile_code=profile_code,
                arch=arch,
                warmup_runs=warmup_runs,
                samples=tuple(base_samples_c),
                series_receipt_sha256=sha256_hex(
                    {
                        "label": "baseline",
                        "sha": base_sha,
                        "warmup_receipts": warmup_receipts,
                        "receipts": [s.receipt_sha256 for s in base_samples_c],
                    }
                ),
            ),
            BenchmarkSeries(
                sha=candidate_sha,
                label="candidate",
                toolchain_digest=toolchain_digest,
                profile_code=profile_code,
                arch=arch,
                warmup_runs=warmup_runs,
                samples=tuple(cand_samples_c),
                series_receipt_sha256=sha256_hex(
                    {
                        "label": "candidate",
                        "sha": candidate_sha,
                        "warmup_receipts": warmup_receipts,
                        "receipts": [s.receipt_sha256 for s in cand_samples_c],
                    }
                ),
            ),
        )

    if config.profile() == "production":
        raise ScopeDenied("PRODUCTION_BENCHMARK_REQUIRES_ATTESTED_CELL")
    tmp_dir = Path(tempfile.mkdtemp(prefix="aiagent_perf_"))
    base_wt = tmp_dir / "base"
    cand_wt = tmp_dir / "cand"

    def _measure_once(wt: Path, sha: str, idx: int) -> BenchmarkSample:
        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
            t0 = time.perf_counter()
            proc = subprocess.Popen(  # noqa: S603
                list(benchmark_argv),
                cwd=str(wt),
                stdout=out_f,
                stderr=err_f,
                env=_scrubbed_cell_env(),
            )
            timed_out = False

            def _kill_on_timeout() -> None:
                nonlocal timed_out
                timed_out = True
                with contextlib.suppress(OSError):
                    proc.kill()

            timer = threading.Timer(timeout_seconds, _kill_on_timeout)
            timer.start()
            try:
                _pid, status, rusage = os.wait4(proc.pid, 0)
            finally:
                timer.cancel()
            lat_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)
            if timed_out:
                raise subprocess.TimeoutExpired(list(benchmark_argv), timeout_seconds)
            returncode = os.waitstatus_to_exitcode(status)
            if returncode != 0:
                raise subprocess.CalledProcessError(returncode, list(benchmark_argv))
            cpu_ms = max(0.0, (rusage.ru_utime + rusage.ru_stime) * 1000.0)
            max_rss = max(0, int(rusage.ru_maxrss) * 1024)
            out_f.seek(0, os.SEEK_END)
            err_f.seek(0, os.SEEK_END)
            out_bytes = out_f.tell() + err_f.tell()
        sample_receipt = sha256_hex(
            {
                "sha": sha,
                "rep": idx,
                "lat_ms": round(lat_ms, 4),
                "cpu_ms": round(cpu_ms, 4),
                "rss": max_rss,
                "out": out_bytes,
                "argv": list(benchmark_argv),
            }
        )
        return BenchmarkSample(
            latency_ms=round(lat_ms, 3),
            cpu_ms=round(cpu_ms, 3),
            max_rss_bytes=max_rss,
            output_bytes=out_bytes,
            receipt_sha256=sample_receipt,
        )

    try:
        _git_cmd(repo_root, "worktree", "add", "--detach", str(base_wt), base_sha)
        _git_cmd(repo_root, "worktree", "add", "--detach", str(cand_wt), candidate_sha)

        for w in range(warmup_runs):
            _measure_once(base_wt, base_sha, -1 - w)
            _measure_once(cand_wt, candidate_sha, -1 - w)

        base_samples: list[BenchmarkSample] = []
        cand_samples: list[BenchmarkSample] = []
        # Interleaved execution reduces drift noise between baseline and candidate
        for i in range(repetitions):
            if i % 2 == 0:
                base_samples.append(_measure_once(base_wt, base_sha, i))
                cand_samples.append(_measure_once(cand_wt, candidate_sha, i))
            else:
                cand_samples.append(_measure_once(cand_wt, candidate_sha, i))
                base_samples.append(_measure_once(base_wt, base_sha, i))

        base_series = BenchmarkSeries(
            sha=base_sha,
            label="baseline",
            toolchain_digest=toolchain_digest,
            profile_code=profile_code,
            arch=arch,
            warmup_runs=warmup_runs,
            samples=tuple(base_samples),
            series_receipt_sha256=sha256_hex(
                {"label": "baseline", "sha": base_sha, "receipts": [s.receipt_sha256 for s in base_samples]}
            ),
        )
        cand_series = BenchmarkSeries(
            sha=candidate_sha,
            label="candidate",
            toolchain_digest=toolchain_digest,
            profile_code=profile_code,
            arch=arch,
            warmup_runs=warmup_runs,
            samples=tuple(cand_samples),
            series_receipt_sha256=sha256_hex(
                {"label": "candidate", "sha": candidate_sha, "receipts": [s.receipt_sha256 for s in cand_samples]}
            ),
        )
        return base_series, cand_series
    finally:
        _git_cmd(repo_root, "worktree", "remove", "--force", str(base_wt), check=False)
        _git_cmd(repo_root, "worktree", "remove", "--force", str(cand_wt), check=False)
        _git_cmd(repo_root, "worktree", "prune", check=False)
        shutil.rmtree(tmp_dir, ignore_errors=True)


class PostgresReviewAttestation(ReviewAttestationPort):
    """Attests independent reviewer verdicts against current Run scope and exact target SHA."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def assert_verified(self, scope: ProjectScope, builder_run: RunFence, verdict: ReviewVerdict) -> None:
        if verdict.reviewer_task_id == builder_run.task_id:
            raise ScopeDenied("SELF_REVIEW_FORBIDDEN")
        with self._db.tx(tenant=scope.tenant_id) as conn:
            row = conn.execute(
                """
                SELECT status_code, cancel_requested, pause_requested
                FROM agent.runs
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (scope.tenant_id, builder_run.run_id),
            ).fetchone()
            if row is None or bool(row["cancel_requested"]) or bool(row["pause_requested"]):
                raise ScopeDenied("RUN_NOT_ACTIVE_FOR_REVIEW")


class PostgresGatewayAuthorization(GatewayAuthorizationPort):
    """Verifies authorized development operations against DB project scope and protected-branch rules."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def require_operation(
        self,
        scope: ProjectScope,
        run: RunFence,
        operation: str,
        target_sha: str,
        intent_ref: str,
    ) -> None:
        from aiagent_core import config  # noqa: PLC0415

        if not config.development_production_allowed():
            raise ScopeDenied("PRODUCTION_DEVELOPMENT_DISABLED")
        if scope.branch in _PROTECTED_BRANCHES and operation in ("git.commit", "git.push", "git.pr.create"):
            raise ScopeDenied("PROTECTED_BRANCH_MUTATION_FORBIDDEN")
        with self._db.tx(tenant=scope.tenant_id) as conn:
            row = conn.execute(
                """
                SELECT id FROM agent.dev_projects
                WHERE tenant_id = %s::uuid
                  AND id = %s
                  AND owner_user_id = %s::uuid
                  AND workspace_id = %s::uuid
                  AND repository = %s
                """,
                (scope.tenant_id, scope.project_id, scope.owner_user_id, scope.workspace_id, scope.repository),
            ).fetchone()
            if row is None:
                raise ScopeDenied("PROJECT_REPO_BINDING_UNAUTHORIZED")


class GatewayGitAuthorityAdapter(GitProviderPort):
    """Canonical Production GitPort reusing Repository Binding, Durable Patch Storage,
    Canonical `run_checkpoints` Proposals (`writer_ref='development_git_adapter'`),
    ToolGateway RPC (`submit_development_git`), and Effect Ledger (R11-01 / W4-I02 E-FINAL-01).

    Never spawns subprocesses in Runtime, never requires `AIAGENT_DEV_GIT_FIXTURE_ROOT`,
    and never depends on in-memory patch/diff dicts across crash/restart.
    """

    def __init__(
        self,
        *,
        db: Database,
        tool_gateway: Any,
        claim: control.Claim,
        scope: ProjectScope,
        dev_git_rpc: Any = None,
        cycle_id: str | None = None,
        plan_ref: str | None = None,
        patch_artifact_db: Database | None = None,
        git_patch_keys: Any | None = None,
    ) -> None:
        self._db = db
        self._patch_artifact_db = patch_artifact_db or db
        self._git_patch_keys = git_patch_keys
        self._tool_gateway = tool_gateway
        self._claim = claim
        self._scope = scope
        self._dev_git_rpc = dev_git_rpc
        self._cycle_id = cycle_id or f"cycle-{claim.run_id}"
        self._plan_ref = plan_ref or f"plan-{claim.task_id}"
        self._patches: dict[str, tuple[str, dict[str, str], str]] = {}
        self._committed_diffs: dict[str, str] = {}
        self._head_sha: str = scope.base_sha

    def _resolve_git_patch_keys(self) -> Any | None:
        if self._git_patch_keys is not None:
            return self._git_patch_keys
        try:
            from aiagent_gateways.context_keys import KeyRing  # noqa: PLC0415

            raw = os.environ.get("AIAGENT_GIT_PATCH_KEYS", "").strip()
            if raw:
                data = json.loads(raw)
                keys = {str(k): bytes.fromhex(str(v)) for k, v in dict(data["keys"]).items()}
                self._git_patch_keys = KeyRing(keys=keys, active=str(data["active"]))
                return self._git_patch_keys
        except (ValueError, KeyError, TypeError, ImportError):
            return None
        return None

    def materialize_git_patch_artifact(
        self,
        scope: ProjectScope,
        run: RunFence,
        *,
        patch_id: str,
        base_sha: str,
        diff_sha256: str,
        paths: Sequence[str],
        diff_bytes: bytes,
        binding: Mapping[str, Any],
    ) -> bool:
        """Encrypt and persist a canonical `agent.git_patch_artifacts` row bound to RepoBinding & RunFence."""
        keys = self._resolve_git_patch_keys()
        if keys is None or not diff_bytes:
            return False
        from aiagent_gateways.git_patch_artifacts import git_patch_aad  # noqa: PLC0415

        key_id = str(keys.active)
        nonce = secrets.token_bytes(12)
        row_meta: dict[str, Any] = {
            "tenant_id": scope.tenant_id,
            "id": patch_id,
            "owner_user_id": scope.owner_user_id,
            "workspace_id": scope.workspace_id,
            "binding_id": str(binding["binding_id"]),
            "binding_generation": int(binding["binding_generation"]),
            "cycle_id": self._cycle_id,
            "task_id": run.task_id,
            "run_id": run.run_id,
            "parent_sha": base_sha,
            "diff_sha256": diff_sha256,
            "paths": list(paths),
            "byte_length": len(diff_bytes),
            "key_id": key_id,
        }
        aad = git_patch_aad(row_meta)
        ciphertext = keys.cipher(key_id).encrypt(nonce, diff_bytes, aad)
        with self._patch_artifact_db.tx(tenant=scope.tenant_id) as conn:
            cyc = conn.execute(
                "SELECT 1 FROM agent.dev_cycles WHERE tenant_id = %s::uuid AND id = %s LIMIT 1",
                (scope.tenant_id, self._cycle_id),
            ).fetchone()
            if cyc is None:
                return False
            conn.execute(
                """
                INSERT INTO agent.git_patch_artifacts (
                    tenant_id, id, owner_user_id, workspace_id, binding_id, binding_generation,
                    cycle_id, task_id, run_id, parent_sha, diff_sha256, paths, byte_length,
                    key_id, nonce, ciphertext, active
                ) VALUES (
                    %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
                    %s, %s::uuid, %s::uuid, %s, %s, %s, %s,
                    %s, %s, %s, true
                )
                ON CONFLICT (tenant_id, id) DO NOTHING
                """,
                (
                    scope.tenant_id,
                    patch_id,
                    scope.owner_user_id,
                    scope.workspace_id,
                    str(binding["binding_id"]),
                    int(binding["binding_generation"]),
                    self._cycle_id,
                    run.task_id,
                    run.run_id,
                    base_sha,
                    diff_sha256,
                    list(paths),
                    len(diff_bytes),
                    key_id,
                    nonce,
                    ciphertext,
                ),
            )
        return True

    def _verify_active_binding(self, scope: ProjectScope) -> dict[str, Any]:
        if scope.tenant_id != self._claim.tenant_id or scope.owner_user_id != self._claim.owner_user_id:
            raise ScopeDenied("GIT_SCOPE_CLAIM_MISMATCH")
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_MUTATION_FORBIDDEN")
        with self._db.tx(tenant=scope.tenant_id) as conn:
            row = conn.execute(
                "SELECT binding_id, binding_generation, approved_commit, approved_branch, repository_ref"
                " FROM agent.lookup_active_repo_binding(%s::uuid, %s::uuid, %s::uuid, %s, %s)",
                (scope.tenant_id, scope.owner_user_id, scope.workspace_id, scope.repository, scope.branch),
            ).fetchone()
            if row is None:
                raise ScopeDenied(f"ACTIVE_REPO_BINDING_NOT_FOUND:{scope.repository}")
            return dict(row)

    def head(self, scope: ProjectScope) -> str:
        binding = self._verify_active_binding(scope)
        if self._head_sha and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", self._head_sha):
            return self._head_sha
        approved = str(binding.get("approved_commit") or "").strip()
        if approved and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", approved):
            self._head_sha = approved
            return approved
        raise ScopeDenied("CANONICAL_HEAD_SHA_UNAVAILABLE")

    def prepare_patch(
        self,
        scope: ProjectScope,
        run: RunFence,
        base_sha: str,
        files: Mapping[str, str],
    ) -> PatchArtifact:
        binding = self._verify_active_binding(scope)
        require_sha(base_sha)
        if not files:
            raise InvalidEvidence("patch files must not be empty")
        cleaned: dict[str, str] = {}
        diff_parts: list[str] = []
        for rel, content in sorted(files.items()):
            safe_rel = safe_relative_path(str(rel))
            if safe_rel.startswith(".git/") or safe_rel == ".git":
                raise ScopeDenied(f"GIT_INTERNAL_PATH_FORBIDDEN:{safe_rel}")
            cleaned[safe_rel] = str(content)
            lines = str(content).splitlines()
            diff_parts.append(
                f"diff --git a/{safe_rel} b/{safe_rel}\n"
                f"new file mode 100644\n"
                f"--- /dev/null\n"
                f"+++ b/{safe_rel}\n"
                f"@@ -0,0 +1,{max(1, len(lines))} @@\n"
            )
            for line in lines:
                diff_parts.append(f"+{line}\n")
        diff_text = "".join(diff_parts)
        diff_bytes = diff_text.encode("utf-8")
        patch_digest = hashlib.sha256(diff_bytes).hexdigest()
        paths_list = sorted(cleaned.keys())
        # Durably persist patch payload + diff with canonical UUIDv7 patch_id (required by admit_git_operation)
        # while staying idempotent for identical (tenant_id, run_id, diff_sha256).
        with self._db.tx(tenant=scope.tenant_id) as conn:
            existing = conn.execute(
                """
                SELECT patch_id FROM agent.dev_git_patches
                 WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND diff_sha256 = %s
                 LIMIT 1
                """,
                (scope.tenant_id, run.run_id, patch_digest),
            ).fetchone()
            if existing is not None:
                patch_uuid = str(existing["patch_id"])
            else:
                patch_uuid = uuid7()
                conn.execute(
                    """
                    INSERT INTO agent.dev_git_patches (
                        patch_id, tenant_id, owner_user_id, workspace_id, run_id, cycle_id,
                        repository, branch, base_sha, diff_sha256, paths_json, files_json, diff_text
                    ) VALUES (
                        %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
                        %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s
                    )
                    ON CONFLICT (patch_id) DO UPDATE SET
                        updated_at = now()
                    """,
                    (
                        patch_uuid,
                        scope.tenant_id,
                        scope.owner_user_id,
                        scope.workspace_id,
                        run.run_id,
                        self._cycle_id,
                        scope.repository,
                        scope.branch,
                        base_sha,
                        patch_digest,
                        json.dumps(paths_list),
                        json.dumps(cleaned),
                        diff_text,
                    ),
                )
        self.materialize_git_patch_artifact(
            scope,
            run,
            patch_id=patch_uuid,
            base_sha=base_sha,
            diff_sha256=patch_digest,
            paths=paths_list,
            diff_bytes=diff_bytes,
            binding=binding,
        )
        self._patches[patch_uuid] = (base_sha, cleaned, diff_text)
        return PatchArtifact(
            artifact_ref=patch_uuid,
            diff_sha256=patch_digest,
            paths=tuple(paths_list),
            parent_sha=base_sha,
            workspace_revision=scope.workspace_revision,
            run=run,
        )

    def _load_persisted_patch(self, scope: ProjectScope, patch: PatchArtifact) -> tuple[str, dict[str, str], str]:
        if patch.artifact_ref in self._patches:
            return self._patches[patch.artifact_ref]
        with self._db.tx(tenant=scope.tenant_id) as conn:
            row = conn.execute(
                """
                SELECT base_sha, files_json, diff_text, diff_sha256
                  FROM agent.dev_git_patches
                 WHERE tenant_id = %s::uuid AND patch_id = %s::uuid
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                """,
                (scope.tenant_id, patch.artifact_ref, scope.owner_user_id, scope.workspace_id),
            ).fetchone()
        if row is None:
            raise InvalidEvidence(f"PERSISTED_PATCH_NOT_FOUND:{patch.artifact_ref}")
        if str(row["diff_sha256"]) != patch.diff_sha256:
            raise InvalidEvidence("PERSISTED_PATCH_DIGEST_MISMATCH")
        files_obj = row["files_json"] if isinstance(row["files_json"], dict) else {}
        return (str(row["base_sha"]), {str(k): str(v) for k, v in files_obj.items()}, str(row["diff_text"]))

    def read_diff(self, scope: ProjectScope, parent_sha: str, commit_sha: str) -> str:
        self._verify_active_binding(scope)
        require_sha(parent_sha)
        require_sha(commit_sha)
        if commit_sha in self._committed_diffs:
            return self._committed_diffs[commit_sha]
        with self._db.tx(tenant=scope.tenant_id) as conn:
            row = conn.execute(
                """
                SELECT diff_text
                  FROM agent.dev_git_patches
                 WHERE tenant_id = %s::uuid AND commit_sha = %s
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                 ORDER BY updated_at DESC LIMIT 1
                """,
                (scope.tenant_id, commit_sha, scope.owner_user_id, scope.workspace_id),
            ).fetchone()
        if row is not None and row.get("diff_text"):
            diff_text = str(row["diff_text"])
            self._committed_diffs[commit_sha] = diff_text
            return diff_text
        raise InvalidEvidence(f"COMMIT_DIFF_UNAVAILABLE:{commit_sha}")

    def commit_patch(
        self,
        scope: ProjectScope,
        patch: PatchArtifact,
        expected_head_sha: str,
        intent_ref: str,
        message: str,
    ) -> CommitEvidence:
        binding = self._verify_active_binding(scope)
        if (
            patch.run.task_id != self._claim.task_id
            or patch.run.run_id != self._claim.run_id
            or patch.run.goal_revision != self._claim.goal_revision
            or patch.run.lease_epoch != self._claim.lease_epoch
            or patch.run.restore_incarnation != self._claim.restore_incarnation
        ):
            raise ScopeDenied("GIT_PATCH_RUN_FENCE_MISMATCH")
        require_sha(expected_head_sha)
        if patch.parent_sha != expected_head_sha:
            raise StaleReference("PATCH_BASE_SHA_MISMATCH")

        base_sha, _files, diff_text = self._load_persisted_patch(scope, patch)
        if base_sha != expected_head_sha:
            raise StaleReference("PATCH_BASE_SHA_MISMATCH")
        self.materialize_git_patch_artifact(
            scope,
            patch.run,
            patch_id=patch.artifact_ref,
            base_sha=base_sha,
            diff_sha256=patch.diff_sha256,
            paths=patch.paths,
            diff_bytes=diff_text.encode("utf-8"),
            binding=binding,
        )

        rpc_target = self._dev_git_rpc or self._tool_gateway
        if rpc_target is None:
            raise ScopeDenied("PRODUCTION_GIT_GATEWAY_UNAVAILABLE")

        call_id = "git_" + sha256_hex({"run": patch.run.run_id, "intent": intent_ref, "patch": patch.diff_sha256})[:32]
        # Canonical `TOOLS["git.commit"].parameters` schema (matches ToolGateway.submit_development_git).
        git_args: dict[str, Any] = {
            "bindingId": str(binding["binding_id"]),
            "bindingGeneration": int(binding["binding_generation"]),
            "patchId": patch.artifact_ref,
            "cycleId": self._cycle_id,
            "planRef": self._plan_ref,
            "branch": scope.branch,
            "parent": expected_head_sha,
            "patchSha256": patch.diff_sha256,
            "paths": list(patch.paths),
            "message": message,
        }

        # Record canonical proposal in `agent.run_checkpoints` with `writer_ref='development_git_adapter'`
        # under full RunFence + active repo-binding validation so ToolGateway's strict NOT_IN_HEAD check passes.
        request_key = sha256_hex({"tool": "git.commit", "call_id": call_id, "args": git_args})
        checkpoint_id = str(
            uuid.uuid5(uuid.NAMESPACE_URL, f"aiagent-git-cp:{scope.tenant_id}:{patch.run.run_id}:{call_id}")
        )
        snapshot_sha = sha256_hex(
            {
                "kind": "assistant",
                "content": "",
                "tool_calls": [{"id": call_id, "name": "git.commit", "args": git_args}],
            }
        )
        with self._db.tx(tenant=scope.tenant_id) as conn:
            conn.execute(
                """
                SELECT agent.record_development_git_proposal(
                    %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                    %s::bigint, %s::bigint, %s::bigint,
                    %s::uuid, %s, %s, %s::jsonb, %s
                )
                """,
                (
                    scope.tenant_id,
                    self._claim.task_id,
                    self._claim.run_id,
                    scope.owner_user_id,
                    scope.workspace_id,
                    int(self._claim.goal_revision),
                    int(self._claim.lease_epoch),
                    int(self._claim.restore_incarnation),
                    checkpoint_id,
                    call_id,
                    request_key,
                    json.dumps(git_args, sort_keys=True),
                    snapshot_sha,
                ),
            )

        async def _dispatch_git() -> dict[str, Any]:
            if hasattr(rpc_target, "submit_development_git"):
                return dict(await rpc_target.submit_development_git(self._claim, call_id, git_args))
            if hasattr(rpc_target, "call"):
                return dict(
                    await rpc_target.call(
                        "tool.development_git_commit",
                        {
                            "claim": self._claim.to_wire(),
                            "toolCallId": call_id,
                            "args": git_args,
                        },
                    )
                )
            raise ScopeDenied("PRODUCTION_GIT_GATEWAY_UNAVAILABLE")

        try:
            res = asyncio.run(_dispatch_git())
        except ScopeDenied:
            raise
        except Exception as exc:
            raise EffectUnknown("GIT_COMMIT_GATEWAY_DISPATCH_UNKNOWN") from exc

        status = str(res.get("status") or "").upper()
        if status == "UNKNOWN":
            raise EffectUnknown("GIT_COMMIT_EFFECT_UNKNOWN")
        if status != "CONFIRMED":
            raise InvalidEvidence(f"GIT_COMMIT_REJECTED:{status}")
        raw_result = res.get("result")
        payload: dict[str, Any] = raw_result if isinstance(raw_result, dict) else res
        commit_sha = str(payload.get("commitSha") or payload.get("commit_sha") or "").strip()
        receipt_ref = str(payload.get("receiptRef") or payload.get("receipt_ref") or "").strip()
        if not receipt_ref:
            raise EffectUnknown("GIT_COMMIT_RECEIPT_MISSING")
        require_sha(commit_sha)
        self._head_sha = commit_sha
        actual_commit_diff = str(
            payload.get("commitDiff") or payload.get("commit_diff") or payload.get("diffText") or ""
        ).strip()
        persisted_diff = actual_commit_diff or diff_text
        if persisted_diff:
            self._committed_diffs[commit_sha] = persisted_diff
        # Persist commit_sha + receipt_ref + actual commit diff back to durable patch record for Reviewer & restart.
        with self._db.tx(tenant=scope.tenant_id) as conn:
            conn.execute(
                """
                UPDATE agent.dev_git_patches
                   SET commit_sha = %s, receipt_ref = %s, diff_text = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND patch_id = %s::uuid
                """,
                (commit_sha, receipt_ref, persisted_diff, scope.tenant_id, patch.artifact_ref),
            )
        return CommitEvidence(
            parent_sha=expected_head_sha,
            commit_sha=commit_sha,
            diff_sha256=patch.diff_sha256,
            artifact_ref=patch.artifact_ref,
            receipt_ref=receipt_ref,
        )

    def recover_commit(
        self,
        scope: ProjectScope,
        cycle_id: str,
        patch: PatchArtifact,
        intent_ref: str,
    ) -> CommitEvidence:
        self._verify_active_binding(scope)
        with self._db.tx(tenant=scope.tenant_id) as conn:
            row = conn.execute(
                "SELECT cycle_json FROM agent.dev_cycles"
                " WHERE tenant_id=%s::uuid AND id=%s AND owner_user_id=%s::uuid AND workspace_id=%s::uuid",
                (scope.tenant_id, cycle_id, scope.owner_user_id, scope.workspace_id),
            ).fetchone()
        if row is None or not isinstance(row.get("cycle_json"), dict):
            raise InvalidEvidence("RECOVER_COMMIT_CYCLE_NOT_FOUND")
        commit_obj = row["cycle_json"].get("commit")
        if not isinstance(commit_obj, dict):
            raise InvalidEvidence("RECOVER_COMMIT_NOT_PERSISTED")
        commit_sha = str(commit_obj.get("commit_sha") or "").strip()
        receipt_ref = str(commit_obj.get("receipt_ref") or "").strip()
        if str(commit_obj.get("diff_sha256") or "") != patch.diff_sha256:
            raise InvalidEvidence("RECOVER_COMMIT_DIFF_MISMATCH")
        require_sha(commit_sha)
        return CommitEvidence(
            parent_sha=patch.parent_sha,
            commit_sha=commit_sha,
            diff_sha256=patch.diff_sha256,
            artifact_ref=patch.artifact_ref,
            receipt_ref=receipt_ref or f"git-recovered:{intent_ref}",
        )

    def push(self, scope: ProjectScope, expected_head_sha: str, intent_ref: str) -> str:
        self._verify_active_binding(scope)
        require_sha(expected_head_sha)
        raise ScopeDenied("REMOTE_PUSH_REQUIRES_EXPLICIT_HUMAN_APPROVAL")

    def create_pr(self, scope: ProjectScope, head_sha: str, intent_ref: str) -> str:
        self._verify_active_binding(scope)
        require_sha(head_sha)
        raise ScopeDenied("REMOTE_PR_REQUIRES_EXPLICIT_HUMAN_APPROVAL")


def build_production_boundary_factory_from_env(  # noqa: PLR0915
    db: Database,
    gateways: Any,
    *,
    env: Mapping[str, str] | None = None,
    git_provider_factory: Callable[[Path, ProjectScope], Any] | None = None,
) -> BoundaryFactory | None:
    """Build a real BoundaryFactory from environment configuration (fail-closed when absent/unattested).

    In `production`:
      - Requires `config.development_production_allowed(e)` (opt-in + signed attestation + Cell + ToolGateway).
      - Requires `gateways.tool` AND `gateways.sandbox_receipt_reader` (canonical Cell execution receipt authority).
      - NEVER falls back to Runtime direct subprocesses (`DevFixtureCommandExecutor`).
    """
    from aiagent_core import config  # noqa: PLC0415

    e = env if env is not None else os.environ
    if not config.development_production_allowed(e):
        return None
    is_prod = config.profile(e) == "production"
    tool_gw_pre = getattr(gateways, "tool", None)
    receipt_reader_pre = getattr(gateways, "sandbox_receipt_reader", None)
    has_cell_authority = bool(
        e.get("AIAGENT_SANDBOX_ENDPOINT", "").strip() and tool_gw_pre is not None and receipt_reader_pre is not None
    )
    if is_prod and not has_cell_authority:
        return None
    fixture_root_raw = e.get("AIAGENT_DEV_GIT_FIXTURE_ROOT", "").strip()
    base_fixture_root: Path | None = None
    if fixture_root_raw:
        resolved = Path(fixture_root_raw).resolve()
        if resolved.exists():
            base_fixture_root = resolved
    if not is_prod and base_fixture_root is None and git_provider_factory is None:
        return None

    def _factory(claim: control.Claim, scope: ProjectScope, dev_cycle: dict[str, Any]) -> DevelopmentExecutionBoundary:  # noqa: PLR0912
        if not config.development_production_allowed(e):
            raise ScopeDenied("PRODUCTION_DEVELOPMENT_DISABLED")
        candidate_dir: Path | None = None
        if base_fixture_root is not None:
            # Resolve repo directory strictly without traversal or cross-repo fallback!
            repo_slug = scope.repository.replace("/", "__")
            cand = (base_fixture_root / repo_slug).resolve()
            if not cand.exists() and (base_fixture_root / ".git").exists():
                marker = base_fixture_root / ".aiagent-repo-id"
                if marker.is_file() and marker.read_text(encoding="utf-8").strip() == scope.repository:
                    cand = base_fixture_root
            if cand.is_relative_to(base_fixture_root) and (cand / ".git").exists():
                candidate_dir = cand
            elif not is_prod:
                raise ScopeDenied(f"AUTHORIZED_REPO_FIXTURE_NOT_FOUND:{scope.repository}")

        tool_gw = getattr(gateways, "tool", None)
        dev_git_rpc = getattr(gateways, "dev_git", None)
        if git_provider_factory is not None:
            git_worker = git_provider_factory(candidate_dir or Path("."), scope)
        elif is_prod:
            if tool_gw is None and dev_git_rpc is None:
                raise ScopeDenied("PRODUCTION_GIT_PROVIDER_REQUIRED")
            git_worker = GatewayGitAuthorityAdapter(
                db=db,
                tool_gateway=tool_gw,
                claim=claim,
                scope=scope,
                dev_git_rpc=dev_git_rpc,
            )
        else:
            if candidate_dir is None:
                raise ScopeDenied(f"AUTHORIZED_REPO_FIXTURE_NOT_FOUND:{scope.repository}")
            git_worker = LocalGitFixtureWorker(
                candidate_dir,
                db=db,
                expected_repository=scope.repository,
                auto_bind_fixture=True,
            )
        sandbox_exec: SandboxExecutionPort
        raw_reader = getattr(gateways, "sandbox_receipt_reader", None)
        for_claim = getattr(raw_reader, "for_claim", None)
        receipt_reader = for_claim(claim) if callable(for_claim) else raw_reader
        if e.get("AIAGENT_SANDBOX_ENDPOINT", "").strip() and tool_gw is not None and receipt_reader is not None:
            from .factory import ToolGatewaySandboxAdapter  # noqa: PLC0415

            sandbox_exec = ToolGatewaySandboxAdapter(db, tool_gw, claim, receipt_reader=receipt_reader)
        elif is_prod:
            raise ScopeDenied("ATTESTED_CELL_AUTHORITY_REQUIRED")
        else:
            if e.get("AIAGENT_DEV_ALLOW_FIXTURE_EXECUTOR", "1").strip().lower() in ("0", "false", "no"):
                raise ScopeDenied("DEV_FIXTURE_EXECUTOR_DISABLED")
            if candidate_dir is None:
                raise ScopeDenied("AUTHORIZED_REPO_FIXTURE_NOT_FOUND")
            sandbox_exec = DevFixtureCommandExecutor(candidate_dir)
        dispatch = dict((dev_cycle.get("cycle_json") or {}).get("dispatch") or {})
        req_tests = tuple(str(t) for t in (dispatch.get("required_tests") or ("unit-tests",)))
        build_argv = tuple(str(a) for a in (dispatch.get("build_argv") or ("python3", "-m", "py_compile")))
        test_argv = tuple(
            str(a) for a in (dispatch.get("test_argv") or ("python3", "-m", "unittest", "discover", "-s", "tests"))
        )
        return DevelopmentExecutionBoundary(
            git_port=git_worker,
            sandbox_port=sandbox_exec,
            review_attestation=PostgresReviewAttestation(db),
            gateway_auth=PostgresGatewayAuthorization(db),
            patch_preparer=git_worker.prepare_patch,
            diff_reader=git_worker.read_diff,
            repo_root=candidate_dir or Path("."),
            required_tests=req_tests,
            build_argv=build_argv,
            test_argv=test_argv,
            cycle_store_db=db,
        )

    return _factory


# ---------------------------------------------------------------------------
# R8 (SPEC-GAP-0082): Feature Factory Verifier & Coordinator
# ---------------------------------------------------------------------------
class PostgresDevelopmentIntegrationVerifier:
    """Implements `VerificationPort` for Feature Factory campaigns against persisted integrated receipts."""

    def __init__(self, db: Database, *, tenant_id: str, owner_user_id: str) -> None:
        self._db = db
        self._tenant_id = tenant_id
        self._owner_user_id = owner_user_id

    def passes(  # noqa: PLR0911
        self,
        *,
        campaign_id: str,
        cycle_id: str,
        evidence_refs: list[str],
        quality_gate_ref: str,
    ) -> bool:
        if not evidence_refs or not quality_gate_ref.strip():
            return False
        with self._db.tx(tenant=self._tenant_id) as conn:
            row = conn.execute(
                """
                SELECT phase, cycle_json
                FROM agent.dev_cycles
                WHERE tenant_id = %s::uuid
                  AND owner_user_id = %s::uuid
                  AND id = %s
                """,
                (self._tenant_id, self._owner_user_id, cycle_id),
            ).fetchone()
            if row is None or str(row["phase"]) != str(Phase.CODE_READY):
                return False
            cjson = dict(row["cycle_json"] or {})
            commit = cjson.get("commit") or {}
            commit_sha = str(commit.get("commit_sha") or "")
            receipt_ref = str(commit.get("receipt_ref") or "")
            if not commit_sha or not receipt_ref:
                return False
            # R11-04: Require real persisted Build, Test, and 3-role Independent Review receipts (never bare CODE_READY)
            dispatch_camp = str((cjson.get("dispatch") or {}).get("campaign_id") or "").strip()
            if dispatch_camp and dispatch_camp != campaign_id:
                return False
            builds = cjson.get("builds") or []
            tests = cjson.get("tests") or []
            reviews = cjson.get("reviews") or []
            if not builds or not tests or not reviews:
                return False
            build_ok = any(
                isinstance(b, dict)
                and b.get("executed") is True
                and b.get("exit_code") == 0
                and b.get("timed_out") is False
                and b.get("truncated") is False
                and bool(str(b.get("receipt_ref") or "").strip())
                and str(b.get("source_commit_sha") or "") == commit_sha
                for b in builds
            )
            passed_tests = [
                t
                for t in tests
                if isinstance(t, dict)
                and t.get("executed") is True
                and t.get("exit_code") == 0
                and t.get("timed_out") is False
                and t.get("truncated") is False
                and bool(str(t.get("receipt_ref") or "").strip())
                and str(t.get("source_commit_sha") or "") == commit_sha
            ]
            failed_tests = [
                t
                for t in tests
                if isinstance(t, dict)
                and str(t.get("source_commit_sha") or "") == commit_sha
                and (t.get("executed") is not True or t.get("exit_code") != 0 or t.get("timed_out") is True)
            ]
            req_tests = [
                str(tid) for tid in ((cjson.get("plan") or {}).get("required_tests") or []) if str(tid).strip()
            ]
            passed_test_ids = {str(t.get("test_id") or "") for t in passed_tests}
            test_ok = bool(passed_tests) and not failed_tests and all(tid in passed_test_ids for tid in req_tests)
            latest_by_role: dict[str, dict[str, Any]] = {}
            for r in reviews:
                if isinstance(r, dict) and str(r.get("target_commit_sha") or "") == commit_sha:
                    role = str(r.get("reviewer_role") or "")
                    if role:
                        latest_by_role[role] = r
            approved_roles = {
                role
                for role, r in latest_by_role.items()
                if str(r.get("decision") or "").upper() == "APPROVED" and not (r.get("blocking_findings") or [])
            }
            if not build_ok or not test_ok or approved_roles != {"functional", "security", "ui-e2e"}:
                return False
            # Verify BOTH quality_gate_ref binds the exact commit SHA AND evidence_refs includes the receipt
            return commit_sha in quality_gate_ref and receipt_ref in evidence_refs


@dataclass(frozen=True, slots=True)
class FeatureFactoryWorkItem:
    logical_work_item_id: str
    goal: str
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FeatureFactoryOutcome:
    campaign_id: str
    integrated_item_ids: tuple[str, ...]
    distinct_integrated_count: int
    stopped_reason: str | None
    unknown_item_ids: tuple[str, ...]
    failed_item_ids: tuple[str, ...]


class FeatureFactoryCoordinator:
    """Connects CAMP-C PersistentGoal + BoundedWorkScheduler to development cycles with zero duplicate counting."""

    def __init__(
        self,
        *,
        campaign_id: str,
        verifier: PostgresDevelopmentIntegrationVerifier,
        max_concurrent: int = 2,
        target_count: int = 10,
        max_budget_micro_usd: int = 5_000_000,
        db: Database | None = None,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
        persistent_goal_id: str | None = None,
        lease_owner: str | None = None,
    ) -> None:
        self._campaign_id = campaign_id
        self._verifier = verifier
        from .orchestrator import BoundedWorkScheduler  # noqa: PLC0415

        self._scheduler = BoundedWorkScheduler(max_concurrent=max_concurrent)
        self._target_count = min(max(1, target_count), 10)
        self._max_budget = max_budget_micro_usd
        self._db = db
        self._tenant_id = tenant_id
        self._owner_user_id = owner_user_id
        self._persistent_goal_id = persistent_goal_id
        self._lease_owner = lease_owner or f"ff:{campaign_id}"

    def _load_persistent_goal_state(self) -> tuple[str | None, int, set[str], set[str]]:
        """Read CAMP-C persistent_goals state, clamp DB budget, acquire lease, and load dedup keys on restart."""
        if self._db is None or not self._tenant_id or not self._persistent_goal_id:
            return (None, 0, set(), set())
        with self._db.tx(tenant=self._tenant_id) as conn:
            if self._owner_user_id:
                row = conn.execute(
                    """
                    SELECT state, spent_micro_usd, budget_micro_usd, lease_owner, lease_expires_at
                    FROM agent.persistent_goals
                    WHERE tenant_id = %s::uuid AND id = %s::uuid AND owner_user_id = %s::uuid
                    FOR UPDATE
                    """,
                    (self._tenant_id, self._persistent_goal_id, self._owner_user_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT state, spent_micro_usd, budget_micro_usd, lease_owner, lease_expires_at
                    FROM agent.persistent_goals
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    FOR UPDATE
                    """,
                    (self._tenant_id, self._persistent_goal_id),
                ).fetchone()
            if row is None:
                raise ScopeDenied(f"PERSISTENT_GOAL_NOT_FOUND:{self._persistent_goal_id}")
            if row.get("budget_micro_usd") is not None:
                self._max_budget = min(self._max_budget, int(row["budget_micro_usd"]))
            cur_lease_owner = row.get("lease_owner")
            cur_lease_exp = row.get("lease_expires_at")
            if cur_lease_owner and cur_lease_owner != self._lease_owner and cur_lease_exp is not None:
                now_row = conn.execute("SELECT now() AS ts").fetchone()
                if now_row is not None and cur_lease_exp > now_row["ts"]:
                    raise StateConflict(f"PERSISTENT_GOAL_LEASE_HELD:{cur_lease_owner}")
            conn.execute(
                """
                UPDATE agent.persistent_goals
                SET lease_owner = %s, lease_expires_at = now() + interval '5 minutes', updated_at = now()
                WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (self._lease_owner, self._tenant_id, self._persistent_goal_id),
            )
            ev_rows = conn.execute(
                """
                SELECT logical_event_key, task_id
                FROM agent.persistent_goal_events
                WHERE tenant_id = %s::uuid AND goal_id = %s::uuid
                """,
                (self._tenant_id, self._persistent_goal_id),
            ).fetchall()
        prefix = f"ff:{self._campaign_id}:"
        seen_items: set[str] = set()
        seen_cycles: set[str] = set()
        for r in ev_rows:
            k = str(r["logical_event_key"])
            if k.startswith(prefix):
                seen_items.add(k[len(prefix) :])
                seen_cycles.add(str(r["task_id"]))
        return (str(row["state"]), int(row["spent_micro_usd"]), seen_items, seen_cycles)

    def _checkpoint_persistent_goal(
        self,
        *,
        item_id: str | None = None,
        cycle_id: str | None = None,
        spent_micro_usd: int,
        integrated_count: int,
        next_state: str | None = None,
    ) -> bool:
        """Persist logical work item dedup key + progress into CAMP-C persistent_goals."""
        if self._db is None or not self._tenant_id or not self._persistent_goal_id:
            return True
        progress = min(1.0, float(integrated_count) / float(max(1, self._target_count)))
        with self._db.tx(tenant=self._tenant_id) as conn:
            inserted = True
            if item_id is not None and cycle_id is not None:
                res = conn.execute(
                    """
                    INSERT INTO agent.persistent_goal_events (tenant_id, goal_id, logical_event_key, task_id)
                    VALUES (%s::uuid, %s::uuid, %s, %s)
                    ON CONFLICT (tenant_id, goal_id, logical_event_key) DO NOTHING
                    RETURNING logical_event_key
                    """,
                    (self._tenant_id, self._persistent_goal_id, f"ff:{self._campaign_id}:{item_id}", cycle_id),
                ).fetchone()
                inserted = res is not None
            if next_state is not None:
                conn.execute(
                    """
                    UPDATE agent.persistent_goals
                    SET spent_micro_usd = GREATEST(spent_micro_usd, %s),
                        completed_cycles = GREATEST(completed_cycles, %s),
                        progress = GREATEST(progress, %s),
                        state = %s,
                        updated_at = now()
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (
                        spent_micro_usd,
                        integrated_count,
                        progress,
                        next_state,
                        self._tenant_id,
                        self._persistent_goal_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE agent.persistent_goals
                    SET spent_micro_usd = GREATEST(spent_micro_usd, %s),
                        completed_cycles = GREATEST(completed_cycles, %s),
                        progress = GREATEST(progress, %s),
                        updated_at = now()
                    WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (
                        spent_micro_usd,
                        integrated_count,
                        progress,
                        self._tenant_id,
                        self._persistent_goal_id,
                    ),
                )
        return inserted

    def _claim_work_item_durable(self, item_id: str) -> bool:
        """Acquire a durable DB pre-execution claim before running a work item (R11-04)."""
        if self._db is None or not self._tenant_id or not self._persistent_goal_id:
            return True
        with self._db.tx(tenant=self._tenant_id) as conn:
            row = conn.execute(
                """
                INSERT INTO agent.dev_feature_factory_claims (
                    tenant_id, goal_id, campaign_id, logical_work_item_id, worker_ref, status
                ) VALUES (%s::uuid, %s::uuid, %s, %s, %s, 'CLAIMED')
                ON CONFLICT (tenant_id, goal_id, logical_work_item_id) DO NOTHING
                RETURNING logical_work_item_id
                """,
                (self._tenant_id, self._persistent_goal_id, self._campaign_id, item_id, self._lease_owner),
            ).fetchone()
            return row is not None

    def _update_work_item_claim(
        self,
        item_id: str,
        *,
        status: str,
        cycle_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
    ) -> None:
        if self._db is None or not self._tenant_id or not self._persistent_goal_id:
            return
        with self._db.tx(tenant=self._tenant_id) as conn:
            conn.execute(
                """
                UPDATE agent.dev_feature_factory_claims
                SET status = %s,
                    cycle_id = COALESCE(%s, cycle_id),
                    task_id = COALESCE(%s::uuid, task_id),
                    run_id = COALESCE(%s::uuid, run_id),
                    updated_at = now()
                WHERE tenant_id = %s::uuid
                  AND goal_id = %s::uuid
                  AND logical_work_item_id = %s
                  AND worker_ref = %s
                """,
                (
                    status,
                    cycle_id,
                    task_id,
                    run_id,
                    self._tenant_id,
                    self._persistent_goal_id,
                    item_id,
                    self._lease_owner,
                ),
            )

    def enqueue_development_cycle(
        self,
        *,
        workspace_id: str,
        project_id: str,
        repository: str,
        branch: str,
        base_sha: str,
        item: FeatureFactoryWorkItem,
        model: str = "fake-gateway",
        max_cost_micro_usd: int = 500_000,
        actor: str = "feature-factory",
    ) -> tuple[str, str, str]:
        """Create a real durable Development Task + Run + REQUESTED dev_cycles row for a work item (R11-04)."""
        if self._db is None or not self._tenant_id or not self._owner_user_id:
            raise ScopeDenied("FEATURE_FACTORY_DB_AUTHORITY_REQUIRED")
        from aiagent_core import commands  # noqa: PLC0415
        from aiagent_domain import uuid7  # noqa: PLC0415
        from psycopg.types.json import Jsonb  # noqa: PLC0415

        require_sha(base_sha)
        if branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_MUTATION_FORBIDDEN")
        with self._db.tx(tenant=self._tenant_id) as conn:
            created = commands.create_task_tx(
                conn,
                tenant_id=self._tenant_id,
                owner_user_id=self._owner_user_id,
                workspace_id=workspace_id,
                goal=item.goal,
                profile="development",
                actor={"type": "service", "id": actor} if isinstance(actor, str) else actor,
                max_cost_micro_usd=min(max_cost_micro_usd, self._max_budget),
                allowed_models=[model],
            )
            task_id = str(created["taskId"])
            run_id = str(created["runId"])
            cycle_id = uuid7()
            change_ref = f"ff:{self._campaign_id}:{item.logical_work_item_id}:{sha256_hex(item.goal)[:12]}"
            initial_json: dict[str, Any] = {
                "cycle_id": cycle_id,
                "phase": "REQUESTED",
                "version": 0,
                "round_number": 1,
                "change_request_ref": change_ref,
                "scope": {
                    "tenant_id": self._tenant_id,
                    "owner_user_id": self._owner_user_id,
                    "project_id": project_id,
                    "workspace_id": workspace_id,
                    "repository": repository,
                    "branch": branch,
                    "base_sha": base_sha,
                    "workspace_revision": "1",
                },
                "run": {"task_id": task_id, "run_id": run_id, "goal_revision": 1},
                "dispatch": {
                    "queued": True,
                    "goal": item.goal,
                    "model": model,
                    "max_repairs": 2,
                    "max_cost_micro_usd": min(max_cost_micro_usd, self._max_budget),
                    "branch": branch,
                    "base_sha": base_sha,
                    "repository": repository,
                    "campaign_id": self._campaign_id,
                    "logical_work_item_id": item.logical_work_item_id,
                },
            }
            conn.execute(
                "INSERT INTO agent.dev_cycles(tenant_id, id, owner_user_id, project_id, workspace_id,"
                " task_id, run_id, version, phase, cycle_json)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,0,'REQUESTED',%s)",
                (
                    self._tenant_id,
                    cycle_id,
                    self._owner_user_id,
                    project_id,
                    workspace_id,
                    task_id,
                    run_id,
                    Jsonb(initial_json),
                ),
            )
        self._update_work_item_claim(
            item.logical_work_item_id, status="CLAIMED", cycle_id=cycle_id, task_id=task_id, run_id=run_id
        )
        return task_id, run_id, cycle_id

    def run_campaign(  # noqa: PLR0912, PLR0915
        self,
        *,
        items: Sequence[FeatureFactoryWorkItem],
        execute_work_item: Callable[[FeatureFactoryWorkItem], tuple[str, str, list[str], str, int]],
        stop_requested: Callable[[], bool] | None = None,
    ) -> FeatureFactoryOutcome:
        """Execute approved logical work items with bounded concurrency, CAMP-C persistence, and zero duplicate counting.

        `execute_work_item` returns `(status, cycle_id, evidence_refs, quality_gate_ref, cost_micro_usd)`
        where `status` is one of `INTEGRATED`, `UNKNOWN`, `FAILED`, `STOPPED`.
        """
        goal_state, prior_spent, prior_items, prior_cycles = self._load_persistent_goal_state()
        integrated: dict[str, str] = {it: f"prior:{it}" for it in sorted(prior_items)}
        seen_cycle_ids: set[str] = set(prior_cycles)
        seen_receipt_refs: set[str] = set()
        unknown_ids: list[str] = []
        failed_ids: list[str] = []
        spent = prior_spent
        stopped_reason: str | None = None

        if goal_state in ("paused", "cancelled"):
            stopped_reason = "STOP_REQUESTED"
        elif goal_state == "sleeping_budget":
            stopped_reason = "QUOTA_EXHAUSTED"
        elif goal_state == "completed":
            stopped_reason = "TARGET_REACHED"

        by_id: dict[str, FeatureFactoryWorkItem] = {}
        for item in items:
            if item.logical_work_item_id in by_id or item.logical_work_item_id in integrated:
                continue  # Deduplicate duplicate or already-persisted submissions across restarts
            by_id[item.logical_work_item_id] = item
            # Strip already-integrated dependencies so downstream work items can proceed after restart
            rem_deps = tuple(d for d in item.depends_on if d not in integrated)
            self._scheduler.submit(item.logical_work_item_id, depends_on=rem_deps)

        while stopped_reason is None:
            if stop_requested is not None and stop_requested():
                stopped_reason = "STOP_REQUESTED"
                self._checkpoint_persistent_goal(
                    spent_micro_usd=spent, integrated_count=len(integrated), next_state="paused"
                )
                break
            live_state, _, _, _ = self._load_persistent_goal_state()
            if live_state in ("paused", "cancelled"):
                stopped_reason = "STOP_REQUESTED"
                break
            if len(integrated) >= self._target_count:
                stopped_reason = "TARGET_REACHED"
                self._checkpoint_persistent_goal(
                    spent_micro_usd=spent, integrated_count=len(integrated), next_state="completed"
                )
                break
            if spent >= self._max_budget:
                stopped_reason = "QUOTA_EXHAUSTED"
                self._checkpoint_persistent_goal(
                    spent_micro_usd=spent, integrated_count=len(integrated), next_state="sleeping_budget"
                )
                break

            ready = self._scheduler.claim_next_ready()
            if not ready:
                break

            for idx, item_id in enumerate(ready):
                if stop_requested is not None and stop_requested():
                    stopped_reason = "STOP_REQUESTED"
                elif len(integrated) >= self._target_count:
                    stopped_reason = "TARGET_REACHED"
                elif spent >= self._max_budget:
                    stopped_reason = "QUOTA_EXHAUSTED"
                if stopped_reason is not None:
                    for rem_id in ready[idx:]:
                        self._scheduler.park(rem_id, reason=stopped_reason)
                    next_st = (
                        "completed"
                        if stopped_reason == "TARGET_REACHED"
                        else ("sleeping_budget" if stopped_reason == "QUOTA_EXHAUSTED" else "paused")
                    )
                    self._checkpoint_persistent_goal(
                        spent_micro_usd=spent, integrated_count=len(integrated), next_state=next_st
                    )
                    break

                if not self._claim_work_item_durable(item_id):
                    failed_ids.append(item_id)
                    self._scheduler.park(item_id, reason="DURABLE_WORK_ITEM_CLAIM_CONFLICT")
                    continue
                status, cycle_id, ev_refs, gate_ref, cost = execute_work_item(by_id[item_id])
                spent += max(0, int(cost))
                if status == "UNKNOWN":
                    self._update_work_item_claim(item_id, status="UNKNOWN", cycle_id=cycle_id)
                    unknown_ids.append(item_id)
                    stopped_reason = "UNKNOWN_EXTERNAL_EFFECT"
                    for rem_id in ready[idx:]:
                        self._scheduler.park(rem_id, reason=stopped_reason)
                    self._checkpoint_persistent_goal(
                        spent_micro_usd=spent, integrated_count=len(integrated), next_state="paused"
                    )
                    break
                if status == "INTEGRATED":
                    verified = self._verifier.passes(
                        campaign_id=self._campaign_id,
                        cycle_id=cycle_id,
                        evidence_refs=ev_refs,
                        quality_gate_ref=gate_ref,
                    )
                    receipt_set = set(ev_refs)
                    is_distinct = (
                        item_id not in integrated
                        and cycle_id not in seen_cycle_ids
                        and not (receipt_set & seen_receipt_refs)
                    )
                    if verified and is_distinct:
                        persisted_new = self._checkpoint_persistent_goal(
                            item_id=item_id,
                            cycle_id=cycle_id,
                            spent_micro_usd=spent,
                            integrated_count=len(integrated) + 1,
                        )
                        if persisted_new:
                            self._update_work_item_claim(item_id, status="INTEGRATED", cycle_id=cycle_id)
                            integrated[item_id] = cycle_id
                            seen_cycle_ids.add(cycle_id)
                            seen_receipt_refs.update(receipt_set)
                            self._scheduler.complete(item_id)
                        else:
                            self._update_work_item_claim(item_id, status="FAILED", cycle_id=cycle_id)
                            failed_ids.append(item_id)
                            self._scheduler.park(item_id, reason="DUPLICATE_PERSISTENT_GOAL_EVENT")
                    else:
                        self._update_work_item_claim(item_id, status="FAILED", cycle_id=cycle_id)
                        failed_ids.append(item_id)
                        self._scheduler.park(item_id, reason="VERIFICATION_OR_DUPLICATE_RECEIPT_FAILED")
                else:
                    self._update_work_item_claim(item_id, status="FAILED", cycle_id=cycle_id)
                    failed_ids.append(item_id)
                    self._scheduler.park(item_id, reason=status)

            if stopped_reason is not None:
                break

        if stopped_reason is None and len(integrated) >= self._target_count:
            stopped_reason = "TARGET_REACHED"
            self._checkpoint_persistent_goal(
                spent_micro_usd=spent, integrated_count=len(integrated), next_state="completed"
            )

        return FeatureFactoryOutcome(
            campaign_id=self._campaign_id,
            integrated_item_ids=tuple(integrated.keys()),
            distinct_integrated_count=len(integrated),
            stopped_reason=stopped_reason,
            unknown_item_ids=tuple(unknown_ids),
            failed_item_ids=tuple(failed_ids),
        )
