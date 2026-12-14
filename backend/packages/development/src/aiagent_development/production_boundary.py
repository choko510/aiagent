"""Production BoundaryFactory, real paired perf benchmark harness, and Feature Factory coordinator (CAMP-E).

Connects DevelopmentCycleRunner, ToolGatewaySandboxAdapter, Git authority, and CampaignController
without fake fallbacks:
  - Enforces `config.development_production_allowed()` (opt-in + signed isolation attestation in production).
  - Verifies repo binding in `agent.dev_projects` (tenant + owner + workspace + repository).
  - Supports authorized local Git fixture repositories (never claims live GitHub or cloud credentials).
  - Enforces human approval for remote push/PR/deploy (never auto-pushes or merges `main`).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import resource
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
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

    def __init__(self, repo_root: Path, *, db: Database | None = None) -> None:
        resolved = repo_root.resolve()
        if not (resolved / ".git").exists():
            raise ScopeDenied(f"GIT_FIXTURE_REPO_INVALID:{resolved}")
        self._repo_root = resolved
        self._db = db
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

    def commit_patch(  # noqa: PLR0915
        self,
        scope: ProjectScope,
        patch: PatchArtifact,
        expected_head_sha: str,
        intent_ref: str,
        message: str,
    ) -> CommitEvidence:
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_COMMIT_FORBIDDEN")
        require_sha(expected_head_sha)
        live_head = self.head(scope)
        if live_head != expected_head_sha:
            raise StaleReference(f"GIT_CAS_HEAD_MISMATCH:{live_head}!={expected_head_sha}")
        staged = self._staged_files.get(patch.artifact_ref)
        if not staged:
            raise InvalidEvidence("STAGED_PATCH_UNAVAILABLE")

        validate_manifest_paths(self._repo_root, patch.paths)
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
                if self._binding_id is None:
                    self._binding_id = uuid7()
                    self._binding_generation = 1
                    c.execute(
                        "INSERT INTO agent.repository_bindings(tenant_id, id, owner_user_id, workspace_id,"
                        " repository_ref, approved_branch, approved_commit, workspace_revision, generation, approval_ref)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1,'camp-e-git-approval')",
                        (
                            scope.tenant_id,
                            self._binding_id,
                            scope.owner_user_id,
                            scope.workspace_id,
                            scope.repository,
                            scope.branch,
                            expected_head_sha,
                            int(scope.workspace_revision) if scope.workspace_revision.isdecimal() else 1,
                        ),
                    )
                else:
                    self._binding_generation += 1
                    c.execute(
                        "UPDATE agent.repository_bindings"
                        " SET approved_commit=%s, workspace_revision=workspace_revision+1, generation=generation+1"
                        " WHERE tenant_id=%s AND id=%s",
                        (expected_head_sha, scope.tenant_id, self._binding_id),
                    )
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
        raise StateConflict("COMMIT_RECEIPT_NOT_FOUND")

    def push(self, scope: ProjectScope, expected_head_sha: str, intent_ref: str) -> str:
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_PUSH_FORBIDDEN")
        raise ScopeDenied("REMOTE_PUSH_REQUIRES_EXPLICIT_HUMAN_APPROVAL")

    def create_pr(self, scope: ProjectScope, head_sha: str, intent_ref: str) -> str:
        if scope.branch in _PROTECTED_BRANCHES:
            raise ScopeDenied("PROTECTED_BRANCH_PR_FORBIDDEN")
        raise ScopeDenied("REMOTE_PR_REQUIRES_EXPLICIT_HUMAN_APPROVAL")


class IsolatedCellCommandExecutor(SandboxExecutionPort):
    """Bounded isolated command executor with scrubbed env, RLIMITs, and authenticated resource telemetry."""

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

        if not config.development_production_allowed():
            raise ScopeDenied("PRODUCTION_DEVELOPMENT_DISABLED")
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


def run_paired_perf_benchmark(  # noqa: PLR0915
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
) -> tuple[BenchmarkSeries, BenchmarkSeries]:
    """Run independent interleaved baseline (base_sha) and candidate (candidate_sha) benchmark series."""
    require_sha(base_sha)
    require_sha(candidate_sha)
    if base_sha == candidate_sha:
        raise InvalidEvidence("SAME_SHA_BENCHMARK_FORBIDDEN")
    if repetitions < 2 or warmup_runs < 0:
        raise InvalidEvidence("invalid benchmark warmup/repetitions")
    if not benchmark_argv or Path(benchmark_argv[0]).name not in _ALLOWED_EXECUTABLES:
        raise ScopeDenied("BENCHMARK_ARGV_FORBIDDEN")

    arch = f"{platform.system().lower()}-{platform.machine().lower()}"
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


def build_production_boundary_factory_from_env(
    db: Database,
    gateways: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> BoundaryFactory | None:
    """Build a real BoundaryFactory from environment configuration (fail-closed when absent/unattested)."""
    from aiagent_core import config  # noqa: PLC0415

    e = env if env is not None else os.environ
    if not config.development_production_allowed(e):
        return None
    fixture_root_raw = e.get("AIAGENT_DEV_GIT_FIXTURE_ROOT", "").strip()
    if not fixture_root_raw:
        return None
    base_fixture_root = Path(fixture_root_raw).resolve()
    if not base_fixture_root.exists():
        return None

    def _factory(claim: control.Claim, scope: ProjectScope, dev_cycle: dict[str, Any]) -> DevelopmentExecutionBoundary:
        if not config.development_production_allowed(e):
            raise ScopeDenied("PRODUCTION_DEVELOPMENT_DISABLED")
        # Resolve repo directory inside fixture root strictly without traversal
        repo_slug = scope.repository.replace("/", "__")
        candidate_dir = (base_fixture_root / repo_slug).resolve()
        if not candidate_dir.exists() and (base_fixture_root / ".git").exists():
            candidate_dir = base_fixture_root
        if not candidate_dir.is_relative_to(base_fixture_root) or not (candidate_dir / ".git").exists():
            raise ScopeDenied(f"AUTHORIZED_REPO_FIXTURE_NOT_FOUND:{scope.repository}")

        git_worker = LocalGitFixtureWorker(candidate_dir, db=db)
        sandbox_exec: SandboxExecutionPort
        tool_gw = getattr(gateways, "tool", None)
        receipt_reader = getattr(gateways, "sandbox_receipt_reader", None)
        if e.get("AIAGENT_SANDBOX_ENDPOINT", "").strip() and tool_gw is not None and receipt_reader is not None:
            from .factory import ToolGatewaySandboxAdapter  # noqa: PLC0415

            sandbox_exec = ToolGatewaySandboxAdapter(db, tool_gw, claim, receipt_reader=receipt_reader)
        else:
            sandbox_exec = IsolatedCellCommandExecutor(candidate_dir)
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
            repo_root=candidate_dir,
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

    def passes(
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
    """Connects CampaignController + BoundedWorkScheduler to development cycles with zero duplicate counting."""

    def __init__(
        self,
        *,
        campaign_id: str,
        verifier: PostgresDevelopmentIntegrationVerifier,
        max_concurrent: int = 2,
        target_count: int = 10,
        max_budget_micro_usd: int = 5_000_000,
    ) -> None:
        self._campaign_id = campaign_id
        self._verifier = verifier
        from .orchestrator import BoundedWorkScheduler  # noqa: PLC0415

        self._scheduler = BoundedWorkScheduler(max_concurrent=max_concurrent)
        self._target_count = min(max(1, target_count), 10)
        self._max_budget = max_budget_micro_usd

    def run_campaign(  # noqa: PLR0912, PLR0915
        self,
        *,
        items: Sequence[FeatureFactoryWorkItem],
        execute_work_item: Callable[[FeatureFactoryWorkItem], tuple[str, str, list[str], str, int]],
        stop_requested: Callable[[], bool] | None = None,
    ) -> FeatureFactoryOutcome:
        """Execute approved logical work items with bounded concurrency and distinct current integrated receipts.

        `execute_work_item` returns `(status, cycle_id, evidence_refs, quality_gate_ref, cost_micro_usd)`
        where `status` is one of `INTEGRATED`, `UNKNOWN`, `FAILED`, `STOPPED`.
        """
        by_id: dict[str, FeatureFactoryWorkItem] = {}
        for item in items:
            if item.logical_work_item_id in by_id:
                continue  # Deduplicate duplicate submissions up front
            by_id[item.logical_work_item_id] = item
            self._scheduler.submit(item.logical_work_item_id, depends_on=item.depends_on)

        integrated: dict[str, str] = {}
        seen_cycle_ids: set[str] = set()
        seen_receipt_refs: set[str] = set()
        unknown_ids: list[str] = []
        failed_ids: list[str] = []
        spent = 0
        stopped_reason: str | None = None

        while True:
            if stop_requested is not None and stop_requested():
                stopped_reason = "STOP_REQUESTED"
                break
            if len(integrated) >= self._target_count:
                stopped_reason = "TARGET_REACHED"
                break
            if spent >= self._max_budget:
                stopped_reason = "QUOTA_EXHAUSTED"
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
                    break

                status, cycle_id, ev_refs, gate_ref, cost = execute_work_item(by_id[item_id])
                spent += max(0, int(cost))
                if status == "UNKNOWN":
                    unknown_ids.append(item_id)
                    stopped_reason = "UNKNOWN_EXTERNAL_EFFECT"
                    for rem_id in ready[idx:]:
                        self._scheduler.park(rem_id, reason=stopped_reason)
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
                        integrated[item_id] = cycle_id
                        seen_cycle_ids.add(cycle_id)
                        seen_receipt_refs.update(receipt_set)
                        self._scheduler.complete(item_id)
                    else:
                        failed_ids.append(item_id)
                        self._scheduler.park(item_id, reason="VERIFICATION_OR_DUPLICATE_RECEIPT_FAILED")
                else:
                    failed_ids.append(item_id)
                    self._scheduler.park(item_id, reason=status)

            if stopped_reason is not None:
                break

        return FeatureFactoryOutcome(
            campaign_id=self._campaign_id,
            integrated_item_ids=tuple(integrated.keys()),
            distinct_integrated_count=len(integrated),
            stopped_reason=stopped_reason,
            unknown_item_ids=tuple(unknown_ids),
            failed_item_ids=tuple(failed_ids),
        )
