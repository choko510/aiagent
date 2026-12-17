"""Advanced Software Factory capabilities DEV-15..DEV-19 (BE-45..BE-49)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import statistics
import subprocess
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiagent_domain import sha256_hex

from .contracts import (
    ExecutionRequest,
    InvalidEvidence,
    PatchArtifact,
    ProjectScope,
    RunFence,
    ScopeDenied,
    StaleReference,
    StateConflict,
    require_digest,
    require_sha,
)
from .factory_pg_stores import (
    CrossRepoPlanRecord,
    PostgresCrossRepoStore,
    compute_env_composite_digest,
    validate_review_preference_rule,
)
from .paths import safe_relative_path


# ---------------------------------------------------------------------------
# DEV-15 (BE-45): Parallel Patch Tournament
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class PatchCandidate:
    candidate_id: str
    base_sha: str
    worktree_path: str
    tests_passed: bool
    security_passed: bool
    performance_score: float
    maintainability_score: float
    patch_diff: str = ""
    commit_sha: str | None = None
    cost_micro_usd: int = 0


@dataclass(frozen=True, slots=True)
class TournamentOutcome:
    base_sha: str
    winner_id: str | None
    all_failed: bool
    cleaned_worktrees: tuple[str, ...]
    scores: dict[str, float]
    integrated_sha: str | None = None
    post_integration_tests_passed: bool = False
    post_integration_reviews_passed: bool = False
    total_cost_micro_usd: int = 0


class ParallelPatchTournament:
    """Evaluates isolated patch candidates from an identical base SHA using a common oracle."""

    def run(
        self,
        *,
        base_sha: str,
        candidates: list[PatchCandidate],
        cleanup_worktree: Callable[[str], None] | None = None,
    ) -> TournamentOutcome:
        seen_paths: set[str] = set()
        eligible: list[tuple[float, PatchCandidate]] = []
        scores: dict[str, float] = {}

        for cand in candidates:
            if cand.base_sha != base_sha:
                raise ValueError(f"candidate {cand.candidate_id!r} base_sha mismatch: {cand.base_sha} != {base_sha}")
            if cand.worktree_path in seen_paths:
                raise ValueError(f"worktree isolation violated: duplicate path {cand.worktree_path!r}")
            seen_paths.add(cand.worktree_path)

            if not cand.tests_passed or not cand.security_passed:
                scores[cand.candidate_id] = 0.0
                continue
            composite = round(0.5 * cand.performance_score + 0.5 * cand.maintainability_score, 6)
            scores[cand.candidate_id] = composite
            eligible.append((composite, cand))

        cleaned: list[str] = []
        if not eligible:
            for cand in candidates:
                if cleanup_worktree is not None:
                    cleanup_worktree(cand.worktree_path)
                cleaned.append(cand.worktree_path)
            return TournamentOutcome(
                base_sha=base_sha,
                winner_id=None,
                all_failed=True,
                cleaned_worktrees=tuple(cleaned),
                scores=scores,
            )

        eligible.sort(key=lambda item: (-item[0], item[1].candidate_id))
        winner = eligible[0][1]
        for cand in candidates:
            if cand.candidate_id != winner.candidate_id:
                if cleanup_worktree is not None:
                    cleanup_worktree(cand.worktree_path)
                cleaned.append(cand.worktree_path)

        return TournamentOutcome(
            base_sha=base_sha,
            winner_id=winner.candidate_id,
            all_failed=False,
            cleaned_worktrees=tuple(cleaned),
            scores=scores,
        )


_CANDIDATE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_PROTECTED_TOURNAMENT_BRANCHES = frozenset({"main", "master"})
_SCRUBBED_GIT_ENV_KEYS = frozenset({"PATH", "LANG", "LC_ALL", "TERM"})


def _scrubbed_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _SCRUBBED_GIT_ENV_KEYS}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _git(repo_root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git") or "/usr/bin/git"
    return subprocess.run(  # noqa: S603
        [git_bin, "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=check,
        env=_scrubbed_git_env(),
        timeout=30,
    )


class RealPatchTournamentRunner:
    """Real DEV-15 Parallel Patch Tournament using isolated git worktrees, CAS integration, and crash cleanup.

    Guarantees:
      - Creates 2-3 detached git worktrees from the exact same pinned `base_sha` (zero branch pollution).
      - Enforces a capped shared budget across all candidates.
      - Runs independent candidate patch generation, real test oracle, and independent security review.
      - Rejects all-fail safely with zero integration.
      - Applies winner diff onto current integration HEAD with CAS (`HEAD == expected_integration_head`),
        failing closed with `StaleReference` if HEAD moved.
      - Re-runs mandatory test suite and triple independent review on the integrated SHA.
      - Always removes losing (or all on failure/crash) worktrees via `git worktree remove --force` + prune.
    """

    def __init__(self, *, max_candidates: int = 3) -> None:
        if not 2 <= max_candidates <= 3:
            raise ValueError("tournament requires 2..3 candidates")
        self._max_candidates = max_candidates
        self._scorer = ParallelPatchTournament()

    def execute(  # noqa: PLR0912, PLR0915
        self,
        *,
        repo_root: Path,
        worktree_parent: Path,
        base_sha: str,
        candidate_ids: Sequence[str],
        shared_budget_micro_usd: int,
        generate_candidate_files: Callable[[str, Path], tuple[Mapping[str, str], int]],
        run_test_oracle: Callable[[Path], tuple[bool, float]],
        run_security_oracle: Callable[[Path, str], tuple[bool, float]],
        run_post_integration_tests: Callable[[Path], bool],
        run_post_integration_triple_review: Callable[[Path, str], bool],
        expected_integration_head: str | None = None,
    ) -> TournamentOutcome:
        from aiagent_core import config as _cfg_t  # noqa: PLC0415

        if _cfg_t.profile() == "production":
            raise ScopeDenied("PRODUCTION_TOURNAMENT_DIRECT_COMMIT_FORBIDDEN")
        require_sha(base_sha)
        if not 2 <= len(candidate_ids) <= self._max_candidates:
            raise InvalidEvidence(f"tournament requires 2..{self._max_candidates} candidates")
        seen_cids: set[str] = set()
        for cid in candidate_ids:
            if not isinstance(cid, str) or not _CANDIDATE_ID_RE.fullmatch(cid) or cid in seen_cids:
                raise InvalidEvidence(f"invalid or duplicate candidate_id: {cid!r}")
            seen_cids.add(cid)
        if shared_budget_micro_usd < 1:
            raise InvalidEvidence("shared_budget_micro_usd must be positive")

        worktree_parent.mkdir(parents=True, exist_ok=True)
        parent_resolved = worktree_parent.resolve()
        created_worktrees: list[Path] = []
        candidates: list[PatchCandidate] = []
        spent = 0

        def _remove_worktree(wt_path_str: str) -> None:
            wt = Path(wt_path_str)
            _git(repo_root, "worktree", "remove", "--force", str(wt), check=False)
            if wt.exists():
                shutil.rmtree(wt, ignore_errors=True)
            _git(repo_root, "worktree", "prune", check=False)

        try:
            for cid in candidate_ids:
                if spent >= shared_budget_micro_usd:
                    raise ScopeDenied("TOURNAMENT_BUDGET_EXHAUSTED")
                wt_path = worktree_parent / f"wt-{cid}-{base_sha[:8]}"
                if not wt_path.resolve().is_relative_to(parent_resolved):
                    raise ScopeDenied("TOURNAMENT_WORKTREE_PATH_ESCAPE")
                if wt_path.exists():
                    _remove_worktree(str(wt_path))
                # Detached worktree from exact base_sha: zero branch pollution!
                _git(repo_root, "worktree", "add", "--detach", str(wt_path), base_sha)
                created_worktrees.append(wt_path)

                files, cand_cost = generate_candidate_files(cid, wt_path)
                if cand_cost < 0:
                    raise InvalidEvidence("negative candidate cost")
                spent += cand_cost
                if spent > shared_budget_micro_usd:
                    raise ScopeDenied("TOURNAMENT_BUDGET_EXHAUSTED")

                wt_root_resolved = wt_path.resolve()
                for raw_rel, content in sorted(files.items()):
                    clean_rel = safe_relative_path(raw_rel)
                    raw_target = wt_path / clean_rel
                    # Check symlink on target and every intermediate parent BEFORE resolving
                    probe = raw_target
                    while probe not in (wt_path, probe.parent):
                        if probe.is_symlink():
                            raise ScopeDenied("TOURNAMENT_SYMLINK_FORBIDDEN")
                        probe = probe.parent
                    target = raw_target.resolve()
                    if not target.is_relative_to(wt_root_resolved) or target == wt_root_resolved:
                        raise ScopeDenied("TOURNAMENT_PATH_ESCAPE")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")

                _git(wt_path, "add", "-A")
                diff_res = _git(wt_path, "diff", "--cached")
                diff_text = diff_res.stdout

                tests_ok, perf_score = run_test_oracle(wt_path)
                sec_ok, maint_score = run_security_oracle(wt_path, diff_text)
                candidates.append(
                    PatchCandidate(
                        candidate_id=cid,
                        base_sha=base_sha,
                        worktree_path=str(wt_path),
                        tests_passed=bool(tests_ok),
                        security_passed=bool(sec_ok),
                        performance_score=float(perf_score),
                        maintainability_score=float(maint_score),
                        patch_diff=diff_text,
                        cost_micro_usd=cand_cost,
                    )
                )

            outcome = self._scorer.run(
                base_sha=base_sha,
                candidates=candidates,
                cleanup_worktree=_remove_worktree,
            )
            if outcome.all_failed or outcome.winner_id is None:
                return TournamentOutcome(
                    base_sha=outcome.base_sha,
                    winner_id=None,
                    all_failed=True,
                    cleaned_worktrees=outcome.cleaned_worktrees,
                    scores=outcome.scores,
                    integrated_sha=None,
                    post_integration_tests_passed=False,
                    post_integration_reviews_passed=False,
                    total_cost_micro_usd=spent,
                )

            winner = next(c for c in candidates if c.candidate_id == outcome.winner_id)
            # Refuse integration on protected branches or dirty worktree
            live_branch = _git(repo_root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
            if live_branch in _PROTECTED_TOURNAMENT_BRANCHES:
                _remove_worktree(winner.worktree_path)
                raise ScopeDenied(f"TOURNAMENT_PROTECTED_BRANCH_FORBIDDEN:{live_branch}")
            # CAS stale-head check on integration repo before applying winner diff
            live_head = _git(repo_root, "rev-parse", "HEAD").stdout.strip()
            expected = expected_integration_head or base_sha
            if live_head != expected:
                _remove_worktree(winner.worktree_path)
                raise StaleReference(f"TOURNAMENT_STALE_INTEGRATION_HEAD:{live_head}!={expected}")
            if _git(repo_root, "status", "--porcelain").stdout.strip():
                _remove_worktree(winner.worktree_path)
                raise StateConflict("TOURNAMENT_INTEGRATION_WORKTREE_DIRTY")

            # Apply winner diff cleanly to integration HEAD and commit
            git_bin = shutil.which("git") or "/usr/bin/git"
            apply_proc = subprocess.run(  # noqa: S603
                [git_bin, "-c", "core.hooksPath=/dev/null", "apply", "--index", "--whitespace=nowarn"],
                check=False,
                cwd=str(repo_root),
                input=winner.patch_diff,
                capture_output=True,
                text=True,
                env=_scrubbed_git_env(),
                timeout=30,
            )
            if apply_proc.returncode != 0:
                _git(repo_root, "reset", "--hard", live_head, check=False)
                _remove_worktree(winner.worktree_path)
                raise StateConflict(f"TOURNAMENT_WINNER_APPLY_FAILED:{apply_proc.stderr.strip()[:200]}")

            _git(
                repo_root,
                "-c",
                "user.name=aiagent-tournament",
                "-c",
                "user.email=tournament@aiagent.local",
                "commit",
                "-m",
                f"tournament winner {winner.candidate_id} on {base_sha[:12]}",
            )
            integrated_sha = _git(repo_root, "rev-parse", "HEAD").stdout.strip()

            # Mandatory post-integration re-test and triple independent review
            post_tests_ok = bool(run_post_integration_tests(repo_root))
            post_reviews_ok = (
                bool(run_post_integration_triple_review(repo_root, integrated_sha)) if post_tests_ok else False
            )

            if not (post_tests_ok and post_reviews_ok):
                _git(repo_root, "reset", "--hard", live_head, check=False)
                _remove_worktree(winner.worktree_path)
                cleaned_all = (*outcome.cleaned_worktrees, winner.worktree_path)
                return TournamentOutcome(
                    base_sha=base_sha,
                    winner_id=None,
                    all_failed=True,
                    cleaned_worktrees=cleaned_all,
                    scores=outcome.scores,
                    integrated_sha=None,
                    post_integration_tests_passed=post_tests_ok,
                    post_integration_reviews_passed=post_reviews_ok,
                    total_cost_micro_usd=spent,
                )

            # Winner worktree is no longer needed once integrated and verified
            _remove_worktree(winner.worktree_path)
            cleaned_all = (*outcome.cleaned_worktrees, winner.worktree_path)
            return TournamentOutcome(
                base_sha=base_sha,
                winner_id=winner.candidate_id,
                all_failed=False,
                cleaned_worktrees=cleaned_all,
                scores=outcome.scores,
                integrated_sha=integrated_sha,
                post_integration_tests_passed=True,
                post_integration_reviews_passed=True,
                total_cost_micro_usd=spent,
            )
        except Exception:
            # Crash cleanup: never leave orphaned worktrees on disk
            for wt in created_worktrees:
                _remove_worktree(str(wt))
            raise

    def evaluate_candidates_only(  # noqa: PLR0912, PLR0915
        self,
        *,
        repo_root: Path,
        worktree_parent: Path,
        base_sha: str,
        candidate_ids: Sequence[str],
        shared_budget_micro_usd: int,
        generate_candidate_files: Callable[[str, Path], tuple[Mapping[str, str], int]],
        run_test_oracle: Callable[[Path], tuple[bool, float]],
        run_security_oracle: Callable[[Path, str], tuple[bool, float]],
    ) -> TournamentOutcome:
        """Evaluate 2-3 isolated worktree candidates and dispose all worktrees (winner integrated by DevelopmentWorkflow)."""
        from aiagent_core import config as _cfg_te  # noqa: PLC0415

        if _cfg_te.profile() == "production":
            raise ScopeDenied("PRODUCTION_TOURNAMENT_REQUIRES_ATTESTED_CELL")
        require_sha(base_sha)
        if not 2 <= len(candidate_ids) <= self._max_candidates:
            raise InvalidEvidence(f"tournament requires 2..{self._max_candidates} candidates")
        seen_cids: set[str] = set()
        for cid in candidate_ids:
            if not isinstance(cid, str) or not _CANDIDATE_ID_RE.fullmatch(cid) or cid in seen_cids:
                raise InvalidEvidence(f"invalid or duplicate candidate_id: {cid!r}")
            seen_cids.add(cid)
        if shared_budget_micro_usd < 1:
            raise InvalidEvidence("shared_budget_micro_usd must be positive")
        worktree_parent.mkdir(parents=True, exist_ok=True)
        parent_resolved = worktree_parent.resolve()
        created_worktrees: list[Path] = []
        candidates: list[PatchCandidate] = []
        spent = 0

        def _remove_worktree(wt_path_str: str) -> None:
            wt = Path(wt_path_str)
            _git(repo_root, "worktree", "remove", "--force", str(wt), check=False)
            if wt.exists():
                shutil.rmtree(wt, ignore_errors=True)
            _git(repo_root, "worktree", "prune", check=False)

        try:
            for cid in candidate_ids:
                if spent >= shared_budget_micro_usd:
                    raise ScopeDenied("TOURNAMENT_BUDGET_EXHAUSTED")
                wt_path = worktree_parent / f"wt-{cid}-{base_sha[:8]}"
                if not wt_path.resolve().is_relative_to(parent_resolved):
                    raise ScopeDenied("TOURNAMENT_WORKTREE_PATH_ESCAPE")
                if wt_path.exists():
                    _remove_worktree(str(wt_path))
                _git(repo_root, "worktree", "add", "--detach", str(wt_path), base_sha)
                created_worktrees.append(wt_path)
                files, cand_cost = generate_candidate_files(cid, wt_path)
                if int(cand_cost) < 0:
                    raise InvalidEvidence("negative candidate cost")
                spent += int(cand_cost)
                if spent > shared_budget_micro_usd:
                    raise ScopeDenied("TOURNAMENT_BUDGET_EXHAUSTED")
                wt_root_resolved = wt_path.resolve()
                for raw_rel, content in sorted(files.items()):
                    clean_rel = safe_relative_path(raw_rel)
                    raw_target = wt_path / clean_rel
                    probe = raw_target
                    while probe not in (wt_path, probe.parent):
                        if probe.is_symlink():
                            raise ScopeDenied("TOURNAMENT_SYMLINK_FORBIDDEN")
                        probe = probe.parent
                    target = raw_target.resolve()
                    if not target.is_relative_to(wt_root_resolved) or target == wt_root_resolved:
                        raise ScopeDenied("TOURNAMENT_PATH_ESCAPE")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                _git(wt_path, "add", "-A")
                diff_text = _git(wt_path, "diff", "--cached").stdout
                tests_ok, perf_score = run_test_oracle(wt_path)
                sec_ok, maint_score = run_security_oracle(wt_path, diff_text)
                candidates.append(
                    PatchCandidate(
                        candidate_id=cid,
                        base_sha=base_sha,
                        worktree_path=str(wt_path),
                        tests_passed=bool(tests_ok),
                        security_passed=bool(sec_ok),
                        performance_score=float(perf_score),
                        maintainability_score=float(maint_score),
                        patch_diff=diff_text,
                        cost_micro_usd=cand_cost,
                    )
                )
            outcome = self._scorer.run(base_sha=base_sha, candidates=candidates, cleanup_worktree=_remove_worktree)
            for wt in created_worktrees:
                _remove_worktree(str(wt))
            return TournamentOutcome(
                base_sha=outcome.base_sha,
                winner_id=outcome.winner_id,
                all_failed=outcome.all_failed,
                cleaned_worktrees=tuple(str(w) for w in created_worktrees),
                scores=outcome.scores,
                total_cost_micro_usd=spent,
            )
        except Exception:
            for wt in created_worktrees:
                _remove_worktree(str(wt))
            raise


# ---------------------------------------------------------------------------
# DEV-16 (BE-46): Cross-Repo Development
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RepoChangePlan:
    repo_id: str
    target_version: str
    depends_on_repos: tuple[str, ...] = ()
    approved: bool = False


@dataclass(frozen=True, slots=True)
class CrossRepoIntegrationPlan:
    ordered_repos: tuple[str, ...]
    unapproved_repos: tuple[str, ...]
    ready_to_integrate: bool


class CrossRepoCoordinator:
    """Enforces per-repo ACL, dependency DAG ordering, and per-repo approval before integration."""

    def __init__(self, *, allowed_repos: frozenset[str]) -> None:
        self._allowed = allowed_repos

    def plan_integration(self, changes: list[RepoChangePlan]) -> CrossRepoIntegrationPlan:
        by_repo = {c.repo_id: c for c in changes}
        for repo_id in by_repo:
            if repo_id not in self._allowed:
                raise PermissionError(f"repo {repo_id!r} outside project ACL")

        in_deg: dict[str, int] = {r: 0 for r in by_repo}
        adj: dict[str, list[str]] = {r: [] for r in by_repo}
        for r, ch in by_repo.items():
            for dep in ch.depends_on_repos:
                if dep not in by_repo:
                    raise ValueError(f"repo {r!r} depends on missing repo {dep!r}")
                adj[dep].append(r)
                in_deg[r] += 1

        q = deque(sorted(r for r, d in in_deg.items() if d == 0))
        order: list[str] = []
        while q:
            cur = q.popleft()
            order.append(cur)
            for nxt in sorted(adj[cur]):
                in_deg[nxt] -= 1
                if in_deg[nxt] == 0:
                    q.append(nxt)
        if len(order) != len(by_repo):
            raise ValueError("cross-repo dependency graph contains a cycle")

        unapproved = tuple(r for r in order if not by_repo[r].approved)
        return CrossRepoIntegrationPlan(
            ordered_repos=tuple(order),
            unapproved_repos=unapproved,
            ready_to_integrate=len(unapproved) == 0,
        )


class CrossRepoExecutionEngine:
    """Durable DAG executor for DEV-16 with per-repo authorization, compatibility tests, and restart-safe PR delivery."""

    def __init__(self, store: PostgresCrossRepoStore) -> None:
        self._store = store

    def plan_and_persist(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        changes: Sequence[RepoChangePlan],
        repo_specs: Mapping[str, Mapping[str, Any]],
    ) -> CrossRepoPlanRecord:
        authorized = self._store.verify_repo_bindings(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            repo_entries=[repo_specs[c.repo_id] for c in changes if c.repo_id in repo_specs],
        )
        coord = CrossRepoCoordinator(allowed_repos=frozenset(authorized.keys()))
        dag = coord.plan_integration(list(changes))
        return self._store.create_plan(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            ordered_repos=dag.ordered_repos,
            repo_specs=repo_specs,
        )

    def execute_deliveries(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        plan_id: str,
        run_compatibility_tests: Callable[[CrossRepoPlanRecord], str],
        deliver_repo_pr: Callable[[str, str, str], tuple[str, str, str]],
        is_cancelled: Callable[[], bool] | None = None,
        is_revoked: Callable[[str], bool] | None = None,
        workspace_id: str | None = None,
        worker_ref: str = "dev-worker-1",
    ) -> CrossRepoPlanRecord:
        """Execute DAG deliveries in topological order with durable CAS claims and zero duplicate PRs."""
        plan = self._store.get_plan(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            plan_id=plan_id,
            workspace_id=workspace_id,
        )
        # Fail closed if any delivery is in an unresolved DISPATCHING / UNKNOWN / REVOKED / CANCELLED state
        for existing in plan.deliveries:
            if existing.status in ("DISPATCHING", "UNKNOWN", "REVOKED", "CANCELLED"):
                return plan
        if plan.compatibility_receipt_sha256 is None:
            compat_sha = run_compatibility_tests(plan)
            plan = self._store.record_compatibility_receipt(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                plan_id=plan_id,
                receipt_sha256=compat_sha,
            )

        for delivery in plan.deliveries:
            # Restart reconciliation: NEVER duplicate an already-delivered PR!
            if delivery.status == "DELIVERED" and delivery.pr_id:
                continue
            # Re-verify repo binding authority right before every delivery
            try:
                self._store.verify_repo_bindings(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=plan.workspace_id,
                    repo_entries=[{"project_id": delivery.project_id, "repository": delivery.repository}],
                )
            except ScopeDenied:
                plan = self._store.update_delivery_outcome(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    status="REVOKED",
                    error_code="REPO_BINDING_REVOKED",
                )
                break
            if is_cancelled is not None and is_cancelled():
                plan = self._store.update_delivery_outcome(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    status="CANCELLED",
                    error_code="CANCEL_REQUESTED",
                )
                break
            if is_revoked is not None and is_revoked(delivery.repository):
                plan = self._store.update_delivery_outcome(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    status="REVOKED",
                    error_code="REPO_AUTHORITY_REVOKED",
                )
                break
            if not delivery.approved:
                plan = self._store.update_delivery_outcome(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    status="PENDING",
                    error_code="PER_REPO_APPROVAL_REQUIRED",
                )
                break
            try:
                claimed = self._store.claim_delivery_for_dispatch(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    worker_ref=worker_ref,
                )
            except StateConflict:
                # Another concurrent worker already claimed or delivered this repo!
                plan = self._store.get_plan(
                    tenant_id=tenant_id, owner_user_id=owner_user_id, plan_id=plan_id, workspace_id=workspace_id
                )
                break
            try:
                status_out, pr_id, pr_url = deliver_repo_pr(
                    claimed.repository,
                    claimed.effect_key or claimed.idempotency_key,
                    claimed.target_sha or claimed.base_sha,
                )
                if status_out != "DELIVERED" or not (pr_id and str(pr_id).strip()):
                    plan = self._store.update_delivery_outcome(
                        tenant_id=tenant_id,
                        owner_user_id=owner_user_id,
                        plan_id=plan_id,
                        repository=delivery.repository,
                        status="UNKNOWN",
                        error_code=f"UNKNOWN_EXTERNAL_DELIVERY:{status_out}",
                    )
                    break
                plan = self._store.update_delivery_outcome(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    status="DELIVERED",
                    pr_id=str(pr_id).strip(),
                    pr_url=pr_url,
                )
            except Exception as exc:  # noqa: BLE001
                plan = self._store.update_delivery_outcome(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    repository=delivery.repository,
                    status="UNKNOWN",
                    error_code=f"UNKNOWN_EXCEPTION:{type(exc).__name__}"[:120],
                )
                break
        return plan


# ---------------------------------------------------------------------------
# DEV-17 (BE-47): Review Preference Learning
# ---------------------------------------------------------------------------
MANDATORY_QUALITY_GATES: frozenset[str] = frozenset(
    {"unit_tests", "security_scan", "mypy", "ruff", "independent_review"}
)


@dataclass(frozen=True, slots=True)
class ReviewPreference:
    pref_id: str
    repo_id: str
    rule: str
    provenance_pr: str
    active: bool = True
    approved: bool = True


class ReviewPreferenceLearner:
    """Learns repo-scoped review preferences without ever weakening mandatory quality gates."""

    def __init__(self) -> None:
        self._prefs: dict[str, ReviewPreference] = {}

    def record_preference(
        self,
        *,
        pref_id: str,
        repo_id: str,
        rule: str,
        provenance_pr: str,
        approved: bool = True,
    ) -> ReviewPreference:
        cleaned = validate_review_preference_rule(rule)
        pref = ReviewPreference(
            pref_id=pref_id,
            repo_id=repo_id,
            rule=cleaned,
            provenance_pr=provenance_pr,
            active=True,
            approved=approved,
        )
        self._prefs[pref_id] = pref
        return pref

    def revoke(self, pref_id: str) -> None:
        if pref_id in self._prefs:
            cur = self._prefs[pref_id]
            self._prefs[pref_id] = ReviewPreference(
                cur.pref_id, cur.repo_id, cur.rule, cur.provenance_pr, active=False, approved=cur.approved
            )

    def active_for_repo(self, repo_id: str) -> list[ReviewPreference]:
        return [p for p in self._prefs.values() if p.repo_id == repo_id and p.active and p.approved]


# ---------------------------------------------------------------------------
# DEV-18 (BE-48): Cloud Environment Templates
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CloudEnvTemplate:
    template_id: str
    tenant_id: str
    owner_id: str
    dependency_digest: str
    build_recipe: tuple[str, ...]
    revoked: bool = False
    composite_digest: str = ""
    runtime_version: str = "python-3.13"
    os_arch: str = "linux-x86_64"
    policy_digest: str = ""


class CloudEnvironmentTemplateRegistry:
    """Immutable, digest-pinned environment template registry with tenant+owner ACL, quota, and GC."""

    def __init__(self, *, max_templates_per_tenant: int = 10) -> None:
        self._max_per_tenant = max_templates_per_tenant
        self._templates: dict[str, CloudEnvTemplate] = {}
        self._cache_by_digest: dict[tuple[str, str, str], str] = {}

    def register(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        dependency_lock_bytes: bytes,
        build_recipe: list[str],
        runtime_version: str = "python-3.13",
        os_arch: str = "linux-x86_64",
        policy_digest: str | None = None,
    ) -> CloudEnvTemplate:
        eff_policy = policy_digest or hashlib.sha256(b"default-cell-policy-v1").hexdigest()
        dep_digest, comp_digest = compute_env_composite_digest(
            dependency_lock_bytes=dependency_lock_bytes,
            runtime_version=runtime_version,
            os_arch=os_arch,
            policy_digest=eff_policy,
        )
        cache_key = (tenant_id, owner_id, comp_digest)
        cached_id = self._cache_by_digest.get(cache_key)
        if cached_id and not self._templates[cached_id].revoked:
            return self._templates[cached_id]

        active_count = sum(1 for t in self._templates.values() if t.tenant_id == tenant_id and not t.revoked)
        if active_count >= self._max_per_tenant:
            raise ValueError(f"tenant {tenant_id!r} template quota exceeded ({self._max_per_tenant})")

        # Tenant+owner-scoped ID prevents cross-tenant overwrite when lockfiles are identical!
        scoped_id_hash = sha256_hex({"tenant": tenant_id, "owner": owner_id, "composite": comp_digest})
        tid = f"envtpl-{scoped_id_hash[:16]}"
        tpl = CloudEnvTemplate(
            template_id=tid,
            tenant_id=tenant_id,
            owner_id=owner_id,
            dependency_digest=dep_digest,
            build_recipe=tuple(build_recipe),
            revoked=False,
            composite_digest=comp_digest,
            runtime_version=runtime_version,
            os_arch=os_arch,
            policy_digest=eff_policy,
        )
        self._templates[tid] = tpl
        self._cache_by_digest[cache_key] = tid
        return tpl

    def resolve(self, *, template_id: str, tenant_id: str, owner_id: str | None = None) -> CloudEnvTemplate:
        tpl = self._templates.get(template_id)
        if (
            tpl is None
            or tpl.tenant_id != tenant_id
            or (owner_id is not None and tpl.owner_id != owner_id)
            or tpl.revoked
        ):
            raise PermissionError(f"template {template_id!r} unavailable or unauthorized")
        return tpl

    def revoke_and_gc(self, *, template_id: str, tenant_id: str, owner_id: str | None = None) -> None:
        tpl = self.resolve(template_id=template_id, tenant_id=tenant_id, owner_id=owner_id)
        self._templates[template_id] = CloudEnvTemplate(
            tpl.template_id,
            tpl.tenant_id,
            tpl.owner_id,
            tpl.dependency_digest,
            tpl.build_recipe,
            revoked=True,
            composite_digest=tpl.composite_digest,
            runtime_version=tpl.runtime_version,
            os_arch=tpl.os_arch,
            policy_digest=tpl.policy_digest,
        )
        self._cache_by_digest.pop((tenant_id, tpl.owner_id, tpl.composite_digest), None)


# ---------------------------------------------------------------------------
# DEV-19 (BE-49): Performance Regression Guard
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class BenchmarkSample:
    """Single authenticated execution measurement inside a paired benchmark series."""

    latency_ms: float
    cpu_ms: float
    max_rss_bytes: int
    output_bytes: int
    receipt_sha256: str

    def __post_init__(self) -> None:
        require_digest(self.receipt_sha256)
        if (
            not math.isfinite(self.latency_ms)
            or self.latency_ms <= 0
            or not math.isfinite(self.cpu_ms)
            or self.cpu_ms < 0
            or self.max_rss_bytes < 0
            or self.output_bytes < 0
        ):
            raise InvalidEvidence("invalid benchmark sample metrics")


@dataclass(frozen=True, slots=True)
class BenchmarkSeries:
    """Independent measurement series bound to a specific SHA, toolchain, architecture, and profile."""

    sha: str
    label: str  # baseline | candidate
    toolchain_digest: str
    profile_code: str
    arch: str
    warmup_runs: int
    samples: tuple[BenchmarkSample, ...]
    series_receipt_sha256: str

    def __post_init__(self) -> None:
        require_sha(self.sha)
        require_digest(self.toolchain_digest)
        require_digest(self.series_receipt_sha256)
        if self.label not in ("baseline", "candidate"):
            raise InvalidEvidence("benchmark series label must be baseline or candidate")
        if self.warmup_runs < 0 or len(self.samples) < 2:
            raise InvalidEvidence("benchmark series requires warmup_runs >= 0 and >= 2 samples")


def _percentile(values: Sequence[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return float(ordered[idx])


@dataclass(frozen=True, slots=True)
class BenchmarkComparison:
    passed: bool
    baseline_mean_ms: float
    candidate_mean_ms: float
    delta_pct: float
    quality_preserved: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)
    baseline_p50_ms: float = 0.0
    candidate_p50_ms: float = 0.0
    baseline_p95_ms: float = 0.0
    candidate_p95_ms: float = 0.0
    cpu_delta_pct: float = 0.0
    rss_delta_pct: float = 0.0
    output_delta_pct: float = 0.0
    warmup_runs: int = 0
    repetitions: int = 0
    receipt_sha256: str = ""


class PerformanceRegressionGuard:
    """Variance-aware paired benchmark regression guard that never trades quality for speed."""

    def __init__(
        self,
        *,
        max_regression_pct: float = 10.0,
        z_threshold: float = 2.0,
        max_cpu_regression_pct: float = 15.0,
        max_rss_regression_pct: float = 15.0,
        max_output_regression_pct: float = 15.0,
    ) -> None:
        self._max_reg_pct = max_regression_pct
        self._z = z_threshold
        self._max_cpu_pct = max_cpu_regression_pct
        self._max_rss_pct = max_rss_regression_pct
        self._max_out_pct = max_output_regression_pct

    def evaluate(
        self,
        *,
        baseline_ms: list[float],
        candidate_ms: list[float],
        quality_tests_passed: bool,
        require_distinct_series: bool = False,
    ) -> BenchmarkComparison:
        if len(baseline_ms) < 2 or len(candidate_ms) < 2:
            raise ValueError("at least 2 samples required for variance-aware comparison")
        if require_distinct_series and baseline_ms is candidate_ms:
            raise InvalidEvidence("SAME_MEASUREMENT_SERIES_FORBIDDEN")

        b_mean = statistics.fmean(baseline_ms)
        c_mean = statistics.fmean(candidate_ms)
        b_std = statistics.stdev(baseline_ms)
        delta_pct = ((c_mean - b_mean) / b_mean) * 100.0 if b_mean > 0 else 0.0

        reasons: list[str] = []
        if not quality_tests_passed:
            reasons.append("quality/correctness tests failed; speed improvement rejected")

        statistically_slower = (c_mean - b_mean) > (self._z * max(b_std, 1e-6))
        if delta_pct > self._max_reg_pct and statistically_slower:
            reasons.append(f"statistically significant latency regression: +{delta_pct:.2f}%")

        return BenchmarkComparison(
            passed=len(reasons) == 0,
            baseline_mean_ms=round(b_mean, 3),
            candidate_mean_ms=round(c_mean, 3),
            delta_pct=round(delta_pct, 2),
            quality_preserved=quality_tests_passed,
            reasons=tuple(reasons),
            baseline_p50_ms=round(_percentile(baseline_ms, 50.0), 3),
            candidate_p50_ms=round(_percentile(candidate_ms, 50.0), 3),
            baseline_p95_ms=round(_percentile(baseline_ms, 95.0), 3),
            candidate_p95_ms=round(_percentile(candidate_ms, 95.0), 3),
            repetitions=min(len(baseline_ms), len(candidate_ms)),
        )

    def evaluate_paired_series(
        self,
        *,
        baseline: BenchmarkSeries,
        candidate: BenchmarkSeries,
        quality_tests_passed: bool,
    ) -> BenchmarkComparison:
        """Compare independent baseline (base_sha) and candidate (commit_sha) benchmark series."""
        if baseline.label != "baseline" or candidate.label != "candidate":
            raise InvalidEvidence("paired evaluation requires baseline and candidate labels")
        if baseline.sha == candidate.sha:
            raise InvalidEvidence("SAME_SHA_BENCHMARK_FORBIDDEN")
        if baseline.series_receipt_sha256 == candidate.series_receipt_sha256:
            raise InvalidEvidence("SAME_MEASUREMENT_RECEIPT_FORBIDDEN")
        b_receipts = {s.receipt_sha256 for s in baseline.samples}
        c_receipts = {s.receipt_sha256 for s in candidate.samples}
        if b_receipts & c_receipts:
            raise InvalidEvidence("REUSED_SAMPLE_RECEIPT_FORBIDDEN")
        expected_base_series_sha = sha256_hex(
            {"label": "baseline", "sha": baseline.sha, "receipts": [s.receipt_sha256 for s in baseline.samples]}
        )
        expected_cand_series_sha = sha256_hex(
            {"label": "candidate", "sha": candidate.sha, "receipts": [s.receipt_sha256 for s in candidate.samples]}
        )
        if (
            baseline.series_receipt_sha256 != expected_base_series_sha
            or candidate.series_receipt_sha256 != expected_cand_series_sha
        ):
            raise InvalidEvidence("SERIES_RECEIPT_DIGEST_MISMATCH")
        if (
            baseline.toolchain_digest != candidate.toolchain_digest
            or baseline.profile_code != candidate.profile_code
            or baseline.arch != candidate.arch
            or baseline.warmup_runs != candidate.warmup_runs
        ):
            raise InvalidEvidence("BENCHMARK_ENVIRONMENT_MISMATCH")

        b_lat = [s.latency_ms for s in baseline.samples]
        c_lat = [s.latency_ms for s in candidate.samples]
        base_cmp = self.evaluate(
            baseline_ms=b_lat,
            candidate_ms=c_lat,
            quality_tests_passed=quality_tests_passed,
            require_distinct_series=True,
        )
        reasons = list(base_cmp.reasons)

        def _delta(b_vals: list[float], c_vals: list[float]) -> float:
            bm = statistics.fmean(b_vals)
            cm = statistics.fmean(c_vals)
            if bm > 0:
                return ((cm - bm) / bm) * 100.0
            return 100.0 if cm > 0 else 0.0

        cpu_delta = _delta([s.cpu_ms for s in baseline.samples], [s.cpu_ms for s in candidate.samples])
        rss_delta = _delta(
            [float(s.max_rss_bytes) for s in baseline.samples],
            [float(s.max_rss_bytes) for s in candidate.samples],
        )
        out_delta = _delta(
            [float(s.output_bytes) for s in baseline.samples],
            [float(s.output_bytes) for s in candidate.samples],
        )

        if cpu_delta > self._max_cpu_pct:
            reasons.append(f"CPU regression: +{cpu_delta:.2f}% > {self._max_cpu_pct:.1f}%")
        if rss_delta > self._max_rss_pct:
            reasons.append(f"RSS memory regression: +{rss_delta:.2f}% > {self._max_rss_pct:.1f}%")
        if out_delta > self._max_out_pct:
            reasons.append(f"output/build size regression: +{out_delta:.2f}% > {self._max_out_pct:.1f}%")

        receipt_sha = sha256_hex(
            {
                "version": "dev19-perf-guard-v1",
                "baseSha": baseline.sha,
                "candidateSha": candidate.sha,
                "baselineReceipt": baseline.series_receipt_sha256,
                "candidateReceipt": candidate.series_receipt_sha256,
                "toolchain": baseline.toolchain_digest,
                "profile": baseline.profile_code,
                "arch": baseline.arch,
                "passed": len(reasons) == 0,
            }
        )
        return BenchmarkComparison(
            passed=len(reasons) == 0,
            baseline_mean_ms=base_cmp.baseline_mean_ms,
            candidate_mean_ms=base_cmp.candidate_mean_ms,
            delta_pct=base_cmp.delta_pct,
            quality_preserved=quality_tests_passed,
            reasons=tuple(reasons),
            baseline_p50_ms=base_cmp.baseline_p50_ms,
            candidate_p50_ms=base_cmp.candidate_p50_ms,
            baseline_p95_ms=base_cmp.baseline_p95_ms,
            candidate_p95_ms=base_cmp.candidate_p95_ms,
            cpu_delta_pct=round(cpu_delta, 2),
            rss_delta_pct=round(rss_delta, 2),
            output_delta_pct=round(out_delta, 2),
            warmup_runs=baseline.warmup_runs,
            repetitions=min(len(baseline.samples), len(candidate.samples)),
            receipt_sha256=receipt_sha,
        )


class CellCandidateTournamentExecutor:
    """Attested-Cell Production Patch Tournament (W4-I02 / E-FINAL-03).

    Materializes 2..3 candidate patches into isolated Cell snapshots via `SandboxExecutionPort`,
    executes deterministic tests & reviews inside the Attested Cell, scores via
    `ParallelPatchTournament`, and integrates ONLY the winning candidate through
    `GitProviderPort` (`GatewayGitAuthorityAdapter` -> canonical `run_checkpoints` proposal
    + `ToolGateway.submit_development_git`). Never spawns host git subprocesses.
    """

    def __init__(self, *, max_candidates: int = 3) -> None:
        if not 2 <= max_candidates <= 3:
            raise ValueError("tournament requires 2..3 candidates")
        self._max_candidates = max_candidates
        self._scorer = ParallelPatchTournament()

    def evaluate_candidates_only(
        self,
        *,
        scope: ProjectScope,
        run: RunFence,
        base_sha: str,
        candidate_files: Mapping[str, Mapping[str, str]],
        sandbox: Any,
        git_provider: Any,
        test_command: Sequence[str],
        reviewer_fn: Callable[[str, Mapping[str, str], Any], tuple[int, int, int, int, int]],
        max_budget_micro_usd: int = 500_000,
        per_candidate_cost_micro_usd: int = 50_000,
    ) -> tuple[TournamentOutcome, dict[str, PatchArtifact]]:
        require_sha(base_sha)
        candidate_ids = list(candidate_files.keys())
        if not 2 <= len(candidate_ids) <= self._max_candidates:
            raise InvalidEvidence(f"tournament requires 2..{self._max_candidates} candidates")
        candidates: list[PatchCandidate] = []
        cand_patches: dict[str, PatchArtifact] = {}
        cleaned: list[str] = []
        spent = 0
        for cid in candidate_ids:
            if not _CANDIDATE_ID_RE.fullmatch(cid):
                raise InvalidEvidence(f"invalid candidate id: {cid!r}")
            files = dict(candidate_files[cid])
            if not files:
                raise InvalidEvidence(f"candidate {cid} has no files")
            if spent + per_candidate_cost_micro_usd > max_budget_micro_usd:
                raise ScopeDenied("TOURNAMENT_BUDGET_EXCEEDED")
            spent += per_candidate_cost_micro_usd
            cand_patch = git_provider.prepare_patch(scope, run, base_sha, files)
            cand_patches[cid] = cand_patch
            cell_res = sandbox.execute(
                ExecutionRequest(
                    project=scope,
                    run=run,
                    plan_ref=f"tournament:{cid}",
                    kind="test",
                    argv=tuple(test_command),
                    toolchain_digest=cand_patch.diff_sha256.removeprefix("sha256:"),
                    intent_ref=f"tournament:{run.run_id}:{cid}",
                    test_id=f"tournament-{cid}",
                    target_commit_sha=base_sha,
                )
            )
            tests_ok = bool(getattr(cell_res, "exit_code", 1) == 0)
            passed, failed, blockers, high, diff_lines = reviewer_fn(cid, files, cell_res)
            perf_score = max(0.0, min(1.0, float(passed) / float(max(1, passed + failed))))
            maint_score = max(0.0, min(1.0, 1.0 - 0.1 * float(high) - 0.001 * float(max(0, diff_lines))))
            candidates.append(
                PatchCandidate(
                    candidate_id=cid,
                    base_sha=base_sha,
                    worktree_path=f"cell-snapshot:{cand_patch.artifact_ref}",
                    tests_passed=bool(tests_ok and failed == 0),
                    security_passed=bool(blockers == 0),
                    performance_score=perf_score,
                    maintainability_score=maint_score,
                    patch_diff=cand_patch.diff_sha256,
                    cost_micro_usd=per_candidate_cost_micro_usd,
                )
            )

        def _cleanup_snapshot(path: str) -> None:
            cleaned.append(path)

        outcome = self._scorer.run(
            base_sha=base_sha,
            candidates=candidates,
            cleanup_worktree=_cleanup_snapshot,
        )
        return (
            TournamentOutcome(
                base_sha=base_sha,
                winner_id=outcome.winner_id,
                all_failed=outcome.all_failed,
                cleaned_worktrees=tuple(cleaned),
                scores=outcome.scores,
                integrated_sha=None,
                post_integration_tests_passed=False,
                post_integration_reviews_passed=False,
                total_cost_micro_usd=spent,
            ),
            cand_patches,
        )

    def execute(
        self,
        *,
        scope: ProjectScope,
        run: RunFence,
        base_sha: str,
        candidate_files: Mapping[str, Mapping[str, str]],
        sandbox: Any,
        git_provider: Any,
        test_command: Sequence[str],
        reviewer_fn: Callable[[str, Mapping[str, str], Any], tuple[int, int, int, int, int]],
        max_budget_micro_usd: int = 500_000,
        per_candidate_cost_micro_usd: int = 50_000,
    ) -> TournamentOutcome:
        require_sha(base_sha)
        candidate_ids = list(candidate_files.keys())
        if not 2 <= len(candidate_ids) <= self._max_candidates:
            raise InvalidEvidence(f"tournament requires 2..{self._max_candidates} candidates")
        candidates: list[PatchCandidate] = []
        cleaned: list[str] = []
        spent = 0
        for cid in candidate_ids:
            if not _CANDIDATE_ID_RE.fullmatch(cid):
                raise InvalidEvidence(f"invalid candidate id: {cid!r}")
            files = dict(candidate_files[cid])
            if not files:
                raise InvalidEvidence(f"candidate {cid} has no files")
            if spent + per_candidate_cost_micro_usd > max_budget_micro_usd:
                raise ScopeDenied("TOURNAMENT_BUDGET_EXCEEDED")
            spent += per_candidate_cost_micro_usd
            # Materialize candidate snapshot into Attested Cell and execute test command via SandboxExecutionPort
            cand_patch = git_provider.prepare_patch(scope, run, base_sha, files)
            cell_res = sandbox.execute(
                ExecutionRequest(
                    project=scope,
                    run=run,
                    plan_ref=f"tournament:{cid}",
                    kind="test",
                    argv=tuple(test_command),
                    toolchain_digest=cand_patch.diff_sha256.removeprefix("sha256:"),
                    intent_ref=f"tournament:{run.run_id}:{cid}",
                    test_id=f"tournament-{cid}",
                    target_commit_sha=base_sha,
                )
            )
            tests_ok = bool(getattr(cell_res, "exit_code", 1) == 0)
            passed, failed, blockers, high, diff_lines = reviewer_fn(cid, files, cell_res)
            perf_score = max(0.0, min(1.0, float(passed) / float(max(1, passed + failed))))
            maint_score = max(0.0, min(1.0, 1.0 - 0.1 * float(high) - 0.001 * float(max(0, diff_lines))))
            candidates.append(
                PatchCandidate(
                    candidate_id=cid,
                    base_sha=base_sha,
                    worktree_path=f"cell-snapshot:{cand_patch.artifact_ref}",
                    tests_passed=bool(tests_ok and failed == 0),
                    security_passed=bool(blockers == 0),
                    performance_score=perf_score,
                    maintainability_score=maint_score,
                    patch_diff=cand_patch.diff_sha256,
                    cost_micro_usd=per_candidate_cost_micro_usd,
                )
            )

        def _cleanup_snapshot(path: str) -> None:
            cleaned.append(path)

        outcome = self._scorer.run(
            base_sha=base_sha,
            candidates=candidates,
            cleanup_worktree=_cleanup_snapshot,
        )
        if outcome.all_failed or outcome.winner_id is None:
            return TournamentOutcome(
                base_sha=base_sha,
                winner_id=None,
                all_failed=True,
                cleaned_worktrees=tuple(cleaned),
                scores=outcome.scores,
                integrated_sha=None,
                post_integration_tests_passed=False,
                post_integration_reviews_passed=False,
                total_cost_micro_usd=spent,
            )

        winner_files = dict(candidate_files[outcome.winner_id])
        winner_patch = git_provider.prepare_patch(scope, run, base_sha, winner_files)
        commit_ev = git_provider.commit_patch(
            scope,
            winner_patch,
            base_sha,
            f"tournament-winner:{run.run_id}:{outcome.winner_id}",
            f"tournament: integrate winning candidate {outcome.winner_id}",
        )
        post_cell_res = sandbox.execute(
            ExecutionRequest(
                project=scope,
                run=run,
                plan_ref=f"tournament-post:{outcome.winner_id}",
                kind="test",
                argv=tuple(test_command),
                toolchain_digest=winner_patch.diff_sha256.removeprefix("sha256:"),
                intent_ref=f"tournament-post:{run.run_id}:{outcome.winner_id}",
                test_id=f"tournament-post-{outcome.winner_id}",
                target_commit_sha=commit_ev.commit_sha,
            )
        )
        post_tests_ok = bool(getattr(post_cell_res, "exit_code", 1) == 0)
        _p, post_failed, post_blockers, _h, _d = reviewer_fn(outcome.winner_id, winner_files, post_cell_res)
        post_reviews_ok = post_failed == 0 and post_blockers == 0
        return TournamentOutcome(
            base_sha=base_sha,
            winner_id=outcome.winner_id,
            all_failed=False,
            cleaned_worktrees=tuple(cleaned),
            scores=outcome.scores,
            integrated_sha=commit_ev.commit_sha,
            post_integration_tests_passed=post_tests_ok,
            post_integration_reviews_passed=post_reviews_ok,
            total_cost_micro_usd=spent,
        )
