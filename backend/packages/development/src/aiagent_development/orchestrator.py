"""Wave 4 Autonomous Development Orchestrator (DEV-01..DEV-08).

Reuses canonical DevelopmentWorkflow, MultiReviewerRunner, CampaignController,
ResourceGovernor, PreviewBroker/BrowserDebugger contracts, and Git/Sandbox
receipts without introducing a parallel Task/Run authority or coding harness.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiagent_core import config
from aiagent_domain import sha256_hex

from .advanced_factory import (
    BenchmarkSeries,
    CloudEnvironmentTemplateRegistry,
    CrossRepoCoordinator,
    ParallelPatchTournament,
    PatchCandidate,
    PerformanceRegressionGuard,
    ReviewPreferenceLearner,
    TournamentOutcome,
)
from .browser_debugger import DebugReport
from .contracts import (
    Cycle,
    ExecutionRequest,
    InvalidEvidence,
    PatchArtifact,
    Phase,
    ProjectScope,
    RunFence,
    ScopeDenied,
    StaleReference,
    StateConflict,
    TaskPlan,
    require_digest,
    require_sha,
)
from .design_demo import redact_dev_text
from .factory import MultiReviewerRunner, ReviewerCheckSpec
from .workflow import DevelopmentWorkflow

_PROTECTED_BRANCHES = frozenset({"main", "master"})
_VALID_RELEASE_POLICIES = frozenset({"LOCAL_ONLY", "PR_AFTER_APPROVED_SCOPE", "REQUIRE_PER_ACTION_APPROVAL"})
_MAX_USER_CONCURRENCY = 8


@dataclass(frozen=True, slots=True)
class DevelopmentRunConfig:
    """Bounded configuration for an autonomous development Task/Run (DEV-01 / DEV-02)."""

    project_id: str
    workspace_id: str
    repository: str
    branch: str
    base_sha: str
    goal: str
    constraints: tuple[str, ...] = ()
    max_cost_micro_usd: int = 5_000_000
    deadline_utc: str = "2099-12-31T23:59:59+00:00"
    max_repairs: int = 2
    max_concurrent_tasks: int = 3
    release_policy: str = "PR_AFTER_APPROVED_SCOPE"

    def __post_init__(self) -> None:
        if not self.project_id or not self.workspace_id or not self.repository or not self.branch:
            raise ScopeDenied("project/workspace/repository/branch identity required")
        if not self.goal.strip():
            raise InvalidEvidence("development goal is required")
        require_sha(self.base_sha)
        if (
            not isinstance(self.max_cost_micro_usd, int)
            or isinstance(self.max_cost_micro_usd, bool)
            or self.max_cost_micro_usd < 1
        ):
            raise InvalidEvidence("max_cost_micro_usd must be a positive integer")
        if not isinstance(self.max_repairs, int) or isinstance(self.max_repairs, bool) or self.max_repairs < 0:
            raise InvalidEvidence("max_repairs must be a non-negative integer")
        if (
            not isinstance(self.max_concurrent_tasks, int)
            or isinstance(self.max_concurrent_tasks, bool)
            or not (1 <= self.max_concurrent_tasks <= _MAX_USER_CONCURRENCY)
        ):
            raise InvalidEvidence(f"max_concurrent_tasks must be bounded between 1 and {_MAX_USER_CONCURRENCY}")
        if self.release_policy not in _VALID_RELEASE_POLICIES:
            raise InvalidEvidence(f"invalid release_policy: {self.release_policy}")
        try:
            dt = datetime.fromisoformat(self.deadline_utc.replace("Z", "+00:00"))
        except ValueError as exc:
            raise InvalidEvidence("invalid deadline_utc") from exc
        if dt.tzinfo is None:
            raise InvalidEvidence("deadline_utc must include timezone")


@dataclass(frozen=True, slots=True)
class ProposalRecord:
    """One of 3 independent design/implementation proposals (DEV-02)."""

    proposal_id: str
    author_role: str
    summary: str
    approach: str
    risks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            not self.proposal_id.strip()
            or not self.author_role.strip()
            or not self.summary.strip()
            or not self.approach.strip()
        ):
            raise InvalidEvidence("proposal requires id, author_role, summary, and approach")


@dataclass(frozen=True, slots=True)
class ExpertAdvisorAdvice:
    """Advisory constraints/risks from Expert Advisor; never grants execution or push authority."""

    advisor_id: str
    domain: str
    recommendations: tuple[str, ...]
    warnings: tuple[str, ...] = ()
    grants_authority: bool = False

    def __post_init__(self) -> None:
        if not self.advisor_id.strip() or not self.domain.strip() or not self.recommendations:
            raise InvalidEvidence("expert advisor requires id, domain, and recommendations")
        if self.grants_authority:
            raise ScopeDenied("expert advisor cannot grant execution or approval authority")


@dataclass(frozen=True, slots=True)
class ProposalSynthesis:
    """Synthesized plan derived from exactly 3 independent proposals (DEV-02)."""

    proposals: tuple[ProposalRecord, ...]
    selected_strategy: str
    required_tests: tuple[str, ...]
    advisor: ExpertAdvisorAdvice | None
    synthesis_sha256: str


def synthesize_proposals(
    proposals: Sequence[ProposalRecord],
    *,
    selected_strategy: str,
    required_tests: Sequence[str],
    advisor: ExpertAdvisorAdvice | None = None,
) -> ProposalSynthesis:
    """Validate 3 independent proposals and synthesize a deterministic plan digest."""
    if len(proposals) != 3:
        raise InvalidEvidence("exactly 3 independent proposals are required")
    ids = {p.proposal_id for p in proposals}
    roles = {p.author_role for p in proposals}
    if len(ids) != 3 or len(roles) != 3:
        raise InvalidEvidence("all 3 proposals must have distinct proposal_id and author_role")
    if not selected_strategy.strip():
        raise InvalidEvidence("selected_strategy is required")
    req_tests = tuple(t.strip() for t in required_tests if t.strip())
    if not req_tests or len(set(req_tests)) != len(req_tests):
        raise InvalidEvidence("required_tests must be non-empty and unique")
    digest = sha256_hex(
        {
            "proposals": [
                {
                    "id": p.proposal_id,
                    "role": p.author_role,
                    "summary": redact_dev_text(p.summary, limit=240),
                    "approach": redact_dev_text(p.approach, limit=400),
                }
                for p in proposals
            ],
            "strategy": redact_dev_text(selected_strategy.strip(), limit=400),
            "requiredTests": list(req_tests),
            "advisorId": advisor.advisor_id if advisor else None,
        }
    )
    return ProposalSynthesis(
        proposals=tuple(proposals),
        selected_strategy=redact_dev_text(selected_strategy.strip(), limit=400),
        required_tests=req_tests,
        advisor=advisor,
        synthesis_sha256=digest,
    )


def assert_adaptive_tests_do_not_replace_required(
    *,
    required_tests: Sequence[str],
    executed_required_test_ids: Sequence[str],
    adaptive_test_ids: Sequence[str] = (),
) -> None:
    """Enforce DEV-03: adaptive tests supplement but never substitute required tests."""
    req = set(required_tests)
    executed = set(executed_required_test_ids)
    _ = adaptive_test_ids  # adaptive tests are fast feedback only; required_tests must all pass
    if not req:
        raise InvalidEvidence("required_tests cannot be empty")
    missing = req - executed
    if missing:
        raise InvalidEvidence(f"required tests missing (adaptive tests cannot substitute): {sorted(missing)}")


@dataclass(frozen=True, slots=True)
class PreviewVerificationRecord:
    """Verified preview observation bound to commit SHA, owner, and demo digest (DEV-04)."""

    cycle_id: str
    commit_sha: str
    owner_user_id: str
    attested_port: int
    source_url_redacted: str
    demo_snapshot_digest: str
    report: DebugReport
    passed: bool


def verify_preview_observation(
    *,
    cycle_id: str,
    expected_commit_sha: str,
    expected_owner_user_id: str,
    actual_owner_user_id: str,
    attested_port: int,
    expected_demo_digest: str,
    approved_demo_digest: str,
    report: DebugReport,
) -> PreviewVerificationRecord:
    """Verify Browser Worker observation against attested loopback preview and demo version/hash."""
    if actual_owner_user_id != expected_owner_user_id:
        raise ScopeDenied("PREVIEW_OWNER_MISMATCH")
    require_sha(expected_commit_sha)
    require_digest(expected_demo_digest)
    require_digest(approved_demo_digest)
    if approved_demo_digest != expected_demo_digest:
        raise StaleReference("DEMO_VERSION_DIGEST_MISMATCH")
    if report.commit_sha != expected_commit_sha:
        raise StaleReference("PREVIEW_COMMIT_SHA_MISMATCH")
    expected_prefix = f"http://127.0.0.1:{attested_port}"
    if not report.source_url_redacted.startswith(expected_prefix):
        raise ScopeDenied("PREVIEW_PRIVATE_NETWORK_FORBIDDEN")
    passed = (
        report.status == "VERIFIED"
        and len(report.console_errors) == 0
        and len(report.network_errors) == 0
        and len(report.layout_issues) == 0
    )
    return PreviewVerificationRecord(
        cycle_id=cycle_id,
        commit_sha=expected_commit_sha,
        owner_user_id=expected_owner_user_id,
        attested_port=attested_port,
        source_url_redacted=report.source_url_redacted,
        demo_snapshot_digest=approved_demo_digest,
        report=report,
        passed=passed,
    )


def assert_demo_approval_not_push_authority(
    *,
    approval_kind: str,
    target_operation: str,
) -> None:
    """Enforce DEV-04: Demo approval binds UI specification only, never Git push/PR/deploy."""
    if approval_kind == "DEMO_APPROVAL" and target_operation in ("git.push", "git.pull_request.create", "deploy"):
        raise ScopeDenied("DEMO_APPROVAL_CANNOT_AUTHORIZE_EXTERNAL_PUSH_OR_DEPLOY")


@dataclass(frozen=True, slots=True)
class GitPushPreflight:
    """Explicit pre-push summary required before user approval & Gateway dispatch (DEV-06)."""

    repository: str
    branch: str
    base_sha: str
    head_sha: str
    diff_sha256: str
    changed_paths: tuple[str, ...]
    credential_mode: str  # LOCAL_FIXTURE | LIVE_USER_APPROVED
    pr_verified_live: bool
    approval_required: bool
    summary_digest: str


def prepare_push_preflight(
    *,
    scope: ProjectScope,
    cycle: Cycle,
    has_live_github_credential: bool = False,
    user_approved_disposable_target: bool = False,
    allow_production_git: bool = False,
) -> GitPushPreflight:
    """Build an auditable preflight summary and block protected branches / production hard-off."""
    if config.profile() == "production" and not (allow_production_git or config.development_production_allowed()):
        raise ScopeDenied("PRODUCTION_GIT_HARD_OFF")
    if scope.branch in _PROTECTED_BRANCHES:
        raise ScopeDenied("PROTECTED_BRANCH_PUSH_FORBIDDEN")
    if cycle.phase != Phase.CODE_READY or cycle.commit is None or cycle.patch is None:
        raise StateConflict("CYCLE_NOT_CODE_READY_FOR_PUSH")
    require_sha(cycle.commit.commit_sha)
    require_digest(cycle.commit.diff_sha256)
    live_mode = bool(has_live_github_credential and user_approved_disposable_target)
    credential_mode = "LIVE_USER_APPROVED" if live_mode else "LOCAL_FIXTURE"
    summary_digest = sha256_hex(
        {
            "repository": scope.repository,
            "branch": scope.branch,
            "baseSha": scope.base_sha,
            "headSha": cycle.commit.commit_sha,
            "diffSha256": cycle.commit.diff_sha256,
            "changedPaths": list(cycle.patch.paths),
            "credentialMode": credential_mode,
        }
    )
    return GitPushPreflight(
        repository=scope.repository,
        branch=scope.branch,
        base_sha=scope.base_sha,
        head_sha=cycle.commit.commit_sha,
        diff_sha256=cycle.commit.diff_sha256,
        changed_paths=cycle.patch.paths,
        credential_mode=credential_mode,
        pr_verified_live=False,
        approval_required=True,
        summary_digest=summary_digest,
    )


@dataclass(frozen=True, slots=True)
class DevelopmentEvent:
    """Real redacted lifecycle event for UI/API display (DEV-08)."""

    seq: int
    at_utc: str
    kind: str
    cycle_id: str
    phase: str
    detail: str


class DevelopmentEventLog:
    """Append-only secret-redacted event stream for a development run."""

    def __init__(self, *, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))
        self._events: list[DevelopmentEvent] = []

    def emit(self, *, kind: str, cycle_id: str, phase: str, detail: str = "") -> DevelopmentEvent:
        ev = DevelopmentEvent(
            seq=len(self._events) + 1,
            at_utc=self._clock().isoformat(),
            kind=kind,
            cycle_id=cycle_id,
            phase=phase,
            detail=redact_dev_text(detail, limit=300),
        )
        self._events.append(ev)
        return ev

    def all(self) -> tuple[DevelopmentEvent, ...]:
        return tuple(self._events)

    def to_dicts(self) -> list[dict[str, Any]]:
        return [
            {
                "seq": e.seq,
                "atUtc": e.at_utc,
                "kind": e.kind,
                "cycleId": e.cycle_id,
                "phase": e.phase,
                "detail": e.detail,
            }
            for e in self._events
        ]


@dataclass(slots=True)
class ScheduledWorkItem:
    item_id: str
    depends_on: tuple[str, ...] = ()
    status: str = "QUEUED"  # QUEUED | RUNNING | PARKED | DONE | BLOCKED
    park_reason: str | None = None


class BoundedWorkScheduler:
    """Finite-concurrency scheduler (default 3) that parks blocked items without halting independent work."""

    def __init__(
        self,
        *,
        max_concurrent: int = 3,
        resource_governor: Any | None = None,
    ) -> None:
        if (
            not isinstance(max_concurrent, int)
            or isinstance(max_concurrent, bool)
            or not (1 <= max_concurrent <= _MAX_USER_CONCURRENCY)
        ):
            raise InvalidEvidence(f"max_concurrent must be between 1 and {_MAX_USER_CONCURRENCY}")
        self._max_concurrent = max_concurrent
        self._resource_governor = resource_governor
        self.patch_tournament = ParallelPatchTournament()
        self.cross_repo = CrossRepoCoordinator(allowed_repos=frozenset())
        self.review_preferences = ReviewPreferenceLearner()
        self.env_templates = CloudEnvironmentTemplateRegistry()
        self.perf_guard = PerformanceRegressionGuard()
        self._items: dict[str, ScheduledWorkItem] = {}

    def submit(self, item_id: str, *, depends_on: Sequence[str] = ()) -> ScheduledWorkItem:
        if not item_id or item_id in self._items:
            raise StateConflict("duplicate or empty work item")
        item = ScheduledWorkItem(item_id=item_id, depends_on=tuple(depends_on))
        self._items[item_id] = item
        return item

    def park(self, item_id: str, *, reason: str) -> None:
        item = self._items[item_id]
        if item.status == "DONE":
            raise StateConflict("cannot park completed work item")
        item.status = "PARKED"
        item.park_reason = redact_dev_text(reason, limit=120)

    def unpark(self, item_id: str) -> None:
        item = self._items[item_id]
        if item.status == "PARKED":
            item.status = "QUEUED"
            item.park_reason = None

    def complete(self, item_id: str) -> None:
        self._items[item_id].status = "DONE"

    def claim_next_ready(self) -> list[str]:
        """Claim up to remaining concurrency slots for ready independent items."""
        if self._resource_governor is not None:
            can_claim = getattr(self._resource_governor, "can_claim", None)
            if callable(can_claim):
                allowed, _reason = can_claim()
                if not allowed:
                    return []
        running = sum(1 for item in self._items.values() if item.status == "RUNNING")
        available = self._max_concurrent - running
        if available <= 0:
            return []
        claimed: list[str] = []
        for item in self._items.values():
            if len(claimed) >= available:
                break
            if item.status != "QUEUED":
                continue
            if all(self._items[dep].status == "DONE" for dep in item.depends_on if dep in self._items):
                item.status = "RUNNING"
                claimed.append(item.item_id)
        return claimed

    def snapshot(self) -> dict[str, str]:
        return {k: v.status for k, v in self._items.items()}


@dataclass(frozen=True, slots=True)
class DevelopmentRunOutcome:
    """Final state projection of an orchestrated development cycle (DEV-08)."""

    cycle: Cycle
    synthesis: ProposalSynthesis
    preflight: GitPushPreflight | None
    preview: PreviewVerificationRecord | None
    spent_cost_micro_usd: int
    events: tuple[DevelopmentEvent, ...]
    final_status: str  # AWAITING_PUSH_APPROVAL | BLOCKED | UNKNOWN_EXTERNAL_EFFECT | REVIEWING


class AutonomousDevelopmentOrchestrator:
    """Orchestrates DEV-01..DEV-08 over canonical DevelopmentWorkflow and MultiReviewerRunner."""

    def __init__(
        self,
        *,
        workflow: DevelopmentWorkflow,
        reviewer_specs: tuple[ReviewerCheckSpec, ...],
        resource_governor: Any | None = None,
        ntlint_loader: Callable[[ProjectScope, RunFence, str], Any] | None = None,
        perf_store: Any | None = None,
    ) -> None:
        self._workflow = workflow
        self._runner = MultiReviewerRunner(workflow, reviewer_specs, ntlint_loader=ntlint_loader)
        self._resource_governor = resource_governor
        self._perf_store = perf_store
        self.patch_tournament = ParallelPatchTournament()
        self.cross_repo = CrossRepoCoordinator(allowed_repos=frozenset())
        self.review_preferences = ReviewPreferenceLearner()
        self.env_templates = CloudEnvironmentTemplateRegistry()
        self.perf_guard = PerformanceRegressionGuard()

    def run_cycle(  # noqa: PLR0912, PLR0915
        self,
        *,
        cycle_id: str,
        config_spec: DevelopmentRunConfig,
        scope: ProjectScope,
        run: RunFence,
        change_request_ref: str,
        proposals: Sequence[ProposalRecord],
        selected_strategy: str,
        required_tests: Sequence[str],
        repo_root: Path,
        build_requests: Callable[[Cycle], tuple[ExecutionRequest, ...]],
        build_patch: Callable[[Cycle], PatchArtifact],
        test_requests: Callable[[Cycle], tuple[ExecutionRequest, ...]],
        repair_patch: Callable[[Cycle], PatchArtifact] | None = None,
        advisor: ExpertAdvisorAdvice | None = None,
        cost_tracker: Callable[[], int] | None = None,
        stop_requested: Callable[[], bool] | None = None,
        deadline_monotonic: float | None = None,
        preview_observer: Callable[[Cycle], PreviewVerificationRecord] | None = None,
        has_live_github_credential: bool = False,
        user_approved_disposable_target: bool = False,
        perf_benchmark_runner: Callable[[ProjectScope, str, str], tuple[BenchmarkSeries, BenchmarkSeries]]
        | None = None,
        require_perf_guard: bool = False,
        adaptive_gate: Any | None = None,
        adaptive_plan_builder: Callable[[Cycle], Any] | None = None,
        adaptive_toolchain_digest: str | None = None,
        cycle_kind: str = "feature",
        reproduction_verifier: Callable[[Cycle], Any] | None = None,
    ) -> DevelopmentRunOutcome:
        if (
            config_spec.project_id != scope.project_id
            or config_spec.workspace_id != scope.workspace_id
            or config_spec.repository != scope.repository
            or config_spec.branch != scope.branch
            or config_spec.base_sha != scope.base_sha
        ):
            raise ScopeDenied("run config does not match canonical project scope")

        log = DevelopmentEventLog()
        synthesis = synthesize_proposals(
            proposals,
            selected_strategy=selected_strategy,
            required_tests=required_tests,
            advisor=advisor,
        )
        log.emit(
            kind="PROPOSALS_SYNTHESIZED",
            cycle_id=cycle_id,
            phase=str(Phase.REQUESTED),
            detail=f"3 proposals synthesized ({synthesis.synthesis_sha256[:12]})",
        )
        plan = TaskPlan(
            plan_ref=f"plan:{cycle_id}:{synthesis.synthesis_sha256[:12]}",
            change_request_ref=change_request_ref,
            required_tests=synthesis.required_tests,
            goal_revision=run.goal_revision,
        )

        # Compute monotonic deadline if not explicitly passed
        eff_deadline = deadline_monotonic
        if eff_deadline is None:
            dt = datetime.fromisoformat(config_spec.deadline_utc.replace("Z", "+00:00"))
            remaining = (dt - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                raise StateConflict("DEADLINE_ALREADY_EXCEEDED")
            eff_deadline = time.monotonic() + min(remaining, 86_400.0)

        cycle = self._runner.run_bounded_factory(
            cycle_id=cycle_id,
            scope=scope,
            run=run,
            change_request_ref=change_request_ref,
            plan=plan,
            repo_root=repo_root,
            build_requests=build_requests,
            build_patch=build_patch,
            test_requests=test_requests,
            adaptive_gate=adaptive_gate,
            adaptive_plan_builder=adaptive_plan_builder,
            adaptive_toolchain_digest=adaptive_toolchain_digest,
            repair_patch=repair_patch,
            max_repairs=config_spec.max_repairs,
            max_cost_micro_usd=config_spec.max_cost_micro_usd,
            cost_tracker=cost_tracker,
            deadline_monotonic=eff_deadline,
            stop_requested=stop_requested,
            resource_governor=self._resource_governor,
            block_on_exhausted=True,
        )

        spent = cost_tracker() if cost_tracker is not None else 0
        if cycle.commit is not None:
            log.emit(
                kind="PATCH_COMMITTED",
                cycle_id=cycle_id,
                phase=str(cycle.phase),
                detail=f"commit={cycle.commit.commit_sha[:12]} round={cycle.round_number}",
            )
        if cycle.tests:
            log.emit(
                kind="TESTS_VERIFIED",
                cycle_id=cycle_id,
                phase=str(cycle.phase),
                detail=f"tests={len(cycle.tests)}",
            )
        if cycle.reviews:
            pref_count = len(getattr(self.review_preferences, "_prefs", ()))
            log.emit(
                kind="REVIEWS_RECORDED",
                cycle_id=cycle_id,
                phase=str(cycle.phase),
                detail=f"reviews={len(cycle.reviews)} prefs={pref_count}",
            )

        preview_rec: PreviewVerificationRecord | None = None
        if cycle.phase == Phase.CODE_READY and preview_observer is not None:
            preview_rec = preview_observer(cycle)
            log.emit(
                kind="PREVIEW_OBSERVED",
                cycle_id=cycle_id,
                phase=str(cycle.phase),
                detail=f"passed={preview_rec.passed} url={preview_rec.source_url_redacted}",
            )
            if not preview_rec.passed:
                cycle = self._workflow.block(scope, cycle_id, reason="PREVIEW_VERIFICATION_FAILED")

        if cycle.phase == Phase.CODE_READY and cycle_kind == "bugfix":
            if reproduction_verifier is None:
                cycle = self._workflow.block(scope, cycle_id, reason="REPRODUCTION_PROOF_REQUIRED")
                log.emit(
                    kind="REPRODUCTION_PROOF_MISSING",
                    cycle_id=cycle_id,
                    phase=str(cycle.phase),
                    detail="bugfix cycle requires verified pre-fix FAIL / post-fix PASS proof",
                )
            else:
                repro_proof = reproduction_verifier(cycle)
                commit_sha = cycle.commit.commit_sha if cycle.commit is not None else ""
                pre_evs = tuple(getattr(repro_proof, "pre_evidences", ()) or ()) if repro_proof is not None else ()
                post_evs = tuple(getattr(repro_proof, "post_evidences", ()) or ()) if repro_proof is not None else ()
                repro_valid = (
                    repro_proof is not None
                    and getattr(repro_proof, "verified", False) is True
                    and getattr(repro_proof, "flaky", True) is False
                    and getattr(repro_proof, "pre_fix_commit", None) == scope.base_sha
                    and getattr(repro_proof, "post_fix_commit", None) == commit_sha
                    and len(pre_evs) >= 1
                    and len(post_evs) >= 1
                    and all(
                        getattr(ev, "executed", False) and getattr(ev, "exit_code", 0) not in (None, 0)
                        for ev in pre_evs
                    )
                    and all(getattr(ev, "executed", False) and getattr(ev, "exit_code", 1) == 0 for ev in post_evs)
                )
                if not repro_valid:
                    cycle = self._workflow.block(scope, cycle_id, reason="REPRODUCTION_PROOF_FAILED")
                    log.emit(
                        kind="REPRODUCTION_PROOF_FAILED",
                        cycle_id=cycle_id,
                        phase=str(cycle.phase),
                        detail="reproduction proof did not verify pre-fix FAIL and post-fix PASS on exact SHAs",
                    )
                else:
                    log.emit(
                        kind="REPRODUCTION_PROOF_VERIFIED",
                        cycle_id=cycle_id,
                        phase=str(cycle.phase),
                        detail=f"test_id={getattr(repro_proof, 'test_id', 'verified')}",
                    )

        preflight: GitPushPreflight | None = None
        if cycle.phase == Phase.CODE_READY:
            cycle = self._apply_perf_guard(
                scope=scope,
                cycle=cycle,
                cycle_id=cycle_id,
                log=log,
                perf_benchmark_runner=perf_benchmark_runner,
                require_perf_guard=require_perf_guard,
            )
        if cycle.phase == Phase.CODE_READY:
            # Verify required tests were genuinely executed (not skipped or substituted)
            assert_adaptive_tests_do_not_replace_required(
                required_tests=synthesis.required_tests,
                executed_required_test_ids=[
                    t.test_id for t in cycle.tests if t.test_id and t.executed and t.exit_code == 0
                ],
            )
            preflight = prepare_push_preflight(
                scope=scope,
                cycle=cycle,
                has_live_github_credential=has_live_github_credential
                or bool(os.environ.get("AIAGENT_LIVE_GITHUB_TOKEN")),
                user_approved_disposable_target=user_approved_disposable_target,
            )
            log.emit(
                kind="PUSH_PREFLIGHT_READY",
                cycle_id=cycle_id,
                phase=str(cycle.phase),
                detail=f"branch={preflight.branch} head={preflight.head_sha[:12]} mode={preflight.credential_mode}",
            )
            final_status = "AWAITING_PUSH_APPROVAL"
        elif cycle.phase == Phase.UNKNOWN_EXTERNAL_EFFECT:
            log.emit(kind="EFFECT_UNKNOWN", cycle_id=cycle_id, phase=str(cycle.phase), detail="reconciliation required")
            final_status = "UNKNOWN_EXTERNAL_EFFECT"
        else:
            log.emit(kind="CYCLE_BLOCKED", cycle_id=cycle_id, phase=str(cycle.phase), detail="unresolved or stopped")
            final_status = "BLOCKED" if cycle.phase == Phase.BLOCKED else str(cycle.phase)

        return DevelopmentRunOutcome(
            cycle=cycle,
            synthesis=synthesis,
            preflight=preflight,
            preview=preview_rec,
            spent_cost_micro_usd=spent,
            events=log.all(),
            final_status=final_status,
        )

    def _apply_perf_guard(  # noqa: PLR0911
        self,
        *,
        scope: ProjectScope,
        cycle: Any,
        cycle_id: str,
        log: Any,
        perf_benchmark_runner: Callable[[ProjectScope, str, str], tuple[BenchmarkSeries, BenchmarkSeries]]
        | None = None,
        require_perf_guard: bool = False,
    ) -> Any:
        perf_guard = getattr(self, "perf_guard", None)
        if perf_guard is None:
            if require_perf_guard:
                return self._workflow.block(scope, cycle_id, reason="PERF_GUARD_UNAVAILABLE")
            return cycle
        if perf_benchmark_runner is None:
            if require_perf_guard:
                log.emit(
                    kind="PERF_GATE_BLOCKED",
                    cycle_id=cycle_id,
                    phase=str(cycle.phase),
                    detail="missing paired benchmark evidence cannot count as pass",
                )
                return self._workflow.block(scope, cycle_id, reason="PERF_BENCHMARK_EVIDENCE_MISSING")
            return cycle
        if cycle.commit is None:
            return self._workflow.block(scope, cycle_id, reason="PERF_COMMIT_MISSING")
        try:
            baseline_series, candidate_series = perf_benchmark_runner(scope, scope.base_sha, cycle.commit.commit_sha)
            cmp = perf_guard.evaluate_paired_series(
                baseline=baseline_series,
                candidate=candidate_series,
                quality_tests_passed=all(t.exit_code == 0 for t in cycle.tests if t.executed),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on invalid/missing benchmark evidence
            log.emit(
                kind="PERF_GATE_ERROR",
                cycle_id=cycle_id,
                phase=str(cycle.phase),
                detail=f"perf_guard_error={type(exc).__name__}:{exc}",
            )
            return self._workflow.block(scope, cycle_id, reason="PERF_BENCHMARK_INVALID")

        if self._perf_store is not None:
            self._perf_store.record(
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                workspace_id=scope.workspace_id,
                project_id=scope.project_id,
                cycle_id=cycle_id,
                base_sha=baseline_series.sha,
                candidate_sha=candidate_series.sha,
                toolchain_digest=baseline_series.toolchain_digest,
                profile_code=baseline_series.profile_code,
                arch=baseline_series.arch,
                warmup_runs=baseline_series.warmup_runs,
                repetitions=cmp.repetitions,
                baseline_series={
                    "sha": baseline_series.sha,
                    "receipt": baseline_series.series_receipt_sha256,
                    "samples": [s.latency_ms for s in baseline_series.samples],
                },
                candidate_series={
                    "sha": candidate_series.sha,
                    "receipt": candidate_series.series_receipt_sha256,
                    "samples": [s.latency_ms for s in candidate_series.samples],
                },
                comparison={
                    "passed": cmp.passed,
                    "delta_pct": cmp.delta_pct,
                    "baseline_mean_ms": cmp.baseline_mean_ms,
                    "candidate_mean_ms": cmp.candidate_mean_ms,
                    "baseline_p50_ms": cmp.baseline_p50_ms,
                    "candidate_p50_ms": cmp.candidate_p50_ms,
                    "baseline_p95_ms": cmp.baseline_p95_ms,
                    "candidate_p95_ms": cmp.candidate_p95_ms,
                    "cpu_delta_pct": cmp.cpu_delta_pct,
                    "rss_delta_pct": cmp.rss_delta_pct,
                    "output_delta_pct": cmp.output_delta_pct,
                    "reasons": list(cmp.reasons),
                },
                receipt_sha256=cmp.receipt_sha256,
                passed=cmp.passed,
            )

        log.emit(
            kind="PERF_GATE_CHECKED",
            cycle_id=cycle_id,
            phase=str(cycle.phase),
            detail=f"passed={cmp.passed} delta_pct={cmp.delta_pct:.2f} cpu_pct={cmp.cpu_delta_pct:.2f} rss_pct={cmp.rss_delta_pct:.2f}",
        )
        if not cmp.passed:
            return self._workflow.block(scope, cycle_id, reason="PERF_REGRESSION_BLOCKED")
        return cycle

    def execute_patch_tournament(
        self,
        *,
        base_sha: str,
        candidates: list[PatchCandidate],
        cleanup_worktree: Callable[[str], None] | None = None,
    ) -> TournamentOutcome:
        """Runs DEV-15 ParallelPatchTournament delegating worktree removal to the authorized Git worker callback."""
        return self.patch_tournament.run(base_sha=base_sha, candidates=candidates, cleanup_worktree=cleanup_worktree)
