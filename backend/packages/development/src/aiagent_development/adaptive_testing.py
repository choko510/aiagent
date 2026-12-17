"""DEV-14 Adaptive Testing Gate: separates fast impacted feedback from mandatory security/regression gates.

Hardens P2-12:
- Conservative fallback on any non-COMPLETE coverage (including TEXT_ONLY by default), analysis issues,
  manifest/lock/SQL/UI/deleted changes, or empty impacted candidates.
- Separate command builders for test targets (`pytest -q`) vs static-check targets (`ruff check`).
- Authoritatively reads mandatory tests from TaskPlan.required_tests.
- Strictly verifies returned ExecutionEvidence (intent_ref, toolchain_digest, test_id, source_commit_sha,
  executed=True, timed_out=False, truncated=False, exit_code=0).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from .code_intelligence.git_reader import GitSnapshot
from .code_intelligence.impact import impact
from .code_intelligence.inventory import LOCKS, MANIFESTS, RepositoryInventory
from .code_intelligence.models import Coverage
from .contracts import ExecutionEvidence, ExecutionRequest, ProjectScope, RunFence, TaskPlan
from .ntlint_report import NtlintReport
from .ports import SandboxExecutionPort

_MANDATORY_FALLBACK_SUFFIXES = frozenset({".sql", ".yml", ".yaml", ".toml", ".json", ".ts", ".tsx"})
_ALLOWED_TOOLCHAIN_BINARIES = frozenset({"pytest", "python", "python3", "ruff", "mypy"})
ReceiptVerifier = Callable[[ExecutionRequest, ExecutionEvidence], bool]


@dataclass(frozen=True, slots=True)
class AdaptiveTestPlan:
    changed_paths: tuple[str, ...]
    impacted_tests: tuple[str, ...]
    mandatory_tests: tuple[str, ...]
    fallback_to_full: bool
    fallback_reasons: tuple[str, ...]
    target_commit_sha: str = ""
    snapshot_digest: str = ""
    selection_digest: str = ""


def compute_adaptive_selection_digest(
    *,
    changed_paths: tuple[str, ...],
    impacted_tests: tuple[str, ...],
    fallback_to_full: bool,
    fallback_reasons: tuple[str, ...],
    target_commit_sha: str = "",
    snapshot_digest: str = "",
) -> str:
    payload = "\n".join(
        [
            "adaptive-plan-v1",
            target_commit_sha,
            snapshot_digest,
            "1" if fallback_to_full else "0",
            ",".join(changed_paths),
            ",".join(impacted_tests),
            ",".join(fallback_reasons),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _is_trusted_command_prefix(cmd: Sequence[str], *, allow_static: bool = False) -> bool:
    if not cmd:
        return False
    head = PurePosixPath(str(cmd[0])).name
    if head not in _ALLOWED_TOOLCHAIN_BINARIES:
        return False
    if head in ("python", "python3"):
        return (
            len(cmd) >= 3 and cmd[1] == "-m" and cmd[2] in (("pytest", "ruff", "mypy") if allow_static else ("pytest",))
        )
    return allow_static or head not in ("ruff", "mypy")


def _adaptive_plan_valid(
    *,
    adaptive_plan: AdaptiveTestPlan,
    target_commit_sha: str | None,
    expected_changed_paths: Sequence[str] | None,
    expected_snapshot_digest: str | None,
    expected_full_suite: Sequence[str] | None,
) -> bool:
    ok = True
    if adaptive_plan.selection_digest:
        expected_digest = compute_adaptive_selection_digest(
            changed_paths=adaptive_plan.changed_paths,
            impacted_tests=adaptive_plan.impacted_tests,
            fallback_to_full=adaptive_plan.fallback_to_full,
            fallback_reasons=adaptive_plan.fallback_reasons,
            target_commit_sha=adaptive_plan.target_commit_sha,
            snapshot_digest=adaptive_plan.snapshot_digest,
        )
        ok = ok and adaptive_plan.selection_digest == expected_digest
    if (
        adaptive_plan.target_commit_sha
        and target_commit_sha is not None
        and adaptive_plan.target_commit_sha != target_commit_sha
    ):
        ok = False
    if expected_snapshot_digest is not None and adaptive_plan.snapshot_digest != expected_snapshot_digest:
        ok = False
    if expected_changed_paths is not None and tuple(adaptive_plan.changed_paths) != tuple(expected_changed_paths):
        ok = False
    if adaptive_plan.fallback_to_full:
        ok = ok and bool(adaptive_plan.impacted_tests)
        if expected_full_suite is not None:
            ok = ok and set(expected_full_suite).issubset(set(adaptive_plan.impacted_tests))
    return ok


@dataclass(frozen=True, slots=True)
class AdaptiveGateResult:
    plan: AdaptiveTestPlan
    impacted_status: str  # PASSED | FAILED
    mandatory_status: str  # PASSED | FAILED | SKIPPED
    overall_passed: bool
    impacted_evidence: tuple[ExecutionEvidence, ...]
    mandatory_evidence: tuple[ExecutionEvidence, ...]
    semantic_status: Literal["NOT_RUN", "UNAVAILABLE", "INCOMPLETE", "COMPLETE"] = "NOT_RUN"
    semantic_report: NtlintReport | None = None


def _evidence_matches_and_passed(
    req: ExecutionRequest,
    ev: ExecutionEvidence,
    *,
    expected_commit_sha: str | None,
    receipt_verifier: ReceiptVerifier | None = None,
    allow_unverified_receipts_for_test: bool = False,
) -> bool:
    basic_ok = (
        ev.executed
        and ev.exit_code == 0
        and ev.timed_out is False
        and ev.truncated is False
        and ev.run == req.run
        and ev.intent_ref == req.intent_ref
        and ev.toolchain_digest == req.toolchain_digest
        and ev.kind == req.kind
        and ev.test_id == req.test_id
        and (expected_commit_sha is None or ev.source_commit_sha == expected_commit_sha)
        and bool(ev.receipt_ref and ev.receipt_ref.strip())
    )
    if not basic_ok:
        return False
    if receipt_verifier is None:
        return allow_unverified_receipts_for_test
    return bool(receipt_verifier(req, ev))


def plan_adaptive_tests(
    reader: GitSnapshot,
    inv: RepositoryInventory,
    changed: tuple[str, ...],
    task_plan: TaskPlan,
    *,
    full_suite_tests: Sequence[str] | None = None,
    allow_text_only_narrowing: bool = False,
    target_commit_sha: str = "",
    snapshot_digest: str = "",
) -> AdaptiveTestPlan:
    res = impact(reader, inv, changed)
    inv_map = {item.entry.path: item for item in inv.files}
    discovered_tests = tuple(sorted(item.entry.path for item in inv.files if item.classification == "TEST"))
    fallback_suite = tuple(
        dict.fromkeys(full_suite_tests if full_suite_tests else discovered_tests or task_plan.required_tests)
    )

    allowed_cov = (Coverage.COMPLETE, Coverage.TEXT_ONLY) if allow_text_only_narrowing else (Coverage.COMPLETE,)
    reasons: list[str] = []
    if res.coverage not in allowed_cov:
        reasons.append(f"coverage:{res.coverage.value}")
    if res.issues:
        reasons.append("analysis_issues:" + ";".join(res.issues[:3]))

    for path in res.changed:
        p = PurePosixPath(path)
        if path not in inv_map:
            reasons.append(f"deleted_or_missing:{path}")
        if p.name in MANIFESTS or p.name in LOCKS or p.suffix.lower() in _MANDATORY_FALLBACK_SUFFIXES:
            reasons.append(f"high_impact_file:{path}")

    impacted_test_files = tuple(
        sorted(c.path for c in res.candidates if c.path in inv_map and inv_map[c.path].classification == "TEST")
    )
    if not impacted_test_files:
        reasons.append("no_specific_impacted_tests")

    fallback_to_full = bool(reasons)
    selected_impacted = fallback_suite if fallback_to_full else impacted_test_files
    fb_reasons = tuple(dict.fromkeys(reasons))
    sel_digest = compute_adaptive_selection_digest(
        changed_paths=res.changed,
        impacted_tests=selected_impacted,
        fallback_to_full=fallback_to_full,
        fallback_reasons=fb_reasons,
        target_commit_sha=target_commit_sha,
        snapshot_digest=snapshot_digest,
    )
    return AdaptiveTestPlan(
        changed_paths=res.changed,
        impacted_tests=selected_impacted,
        mandatory_tests=task_plan.required_tests,
        fallback_to_full=fallback_to_full,
        fallback_reasons=fb_reasons,
        target_commit_sha=target_commit_sha,
        snapshot_digest=snapshot_digest,
        selection_digest=sel_digest,
    )


class AdaptiveTestingGate:
    """Runs fast impacted checks and mandatory checks separately inside an isolated Sandbox Cell."""

    def __init__(
        self,
        sandbox: SandboxExecutionPort,
        *,
        receipt_verifier: ReceiptVerifier | None = None,
        allow_unverified_receipts_for_test: bool = False,
        semantic_diagnostic: Callable[[ProjectScope, RunFence, str], NtlintReport | None] | None = None,
    ) -> None:
        self._sandbox = sandbox
        self._receipt_verifier = receipt_verifier
        self._allow_unverified_for_test = allow_unverified_receipts_for_test
        # Trusted integration must enforce approval, scope and budget or load
        # an already authenticated Artifact. This callback grants no authority.
        self._semantic_diagnostic = semantic_diagnostic

    def _run_semantic_diagnostic(
        self, scope: ProjectScope, run: RunFence, target_commit_sha: str | None
    ) -> tuple[Literal["NOT_RUN", "UNAVAILABLE", "INCOMPLETE", "COMPLETE"], NtlintReport | None]:
        if self._semantic_diagnostic is None:
            return "NOT_RUN", None
        if target_commit_sha is None:
            return "UNAVAILABLE", None
        try:
            candidate = self._semantic_diagnostic(scope, run, target_commit_sha)
            if candidate is None:
                return "UNAVAILABLE", None
            if (
                isinstance(candidate, NtlintReport)
                and candidate.source_sha == target_commit_sha
                and candidate.status in ("REVIEW_REQUIRED", "NO_CANDIDATES")
            ):
                return "COMPLETE", candidate
            return "INCOMPLETE", None
        except Exception:  # noqa: BLE001 - optional diagnostic cannot suppress required checks
            return "UNAVAILABLE", None

    def run_gate(
        self,
        *,
        scope: ProjectScope,
        run: RunFence,
        plan: TaskPlan,
        adaptive_plan: AdaptiveTestPlan,
        toolchain_digest: str,
        intent_prefix: str,
        target_commit_sha: str | None = None,
        snapshot_revision: int | None = None,
        expected_changed_paths: Sequence[str] | None = None,
        expected_snapshot_digest: str | None = None,
        expected_full_suite: Sequence[str] | None = None,
        test_command: Sequence[str] | None = None,
        static_command: Sequence[str] | None = None,
        run_mandatory: bool = True,
    ) -> AdaptiveGateResult:
        def _fail() -> AdaptiveGateResult:
            return AdaptiveGateResult(
                plan=adaptive_plan,
                impacted_status="FAILED",
                mandatory_status="FAILED" if run_mandatory else "SKIPPED",
                overall_passed=False,
                impacted_evidence=(),
                mandatory_evidence=(),
            )

        test_base = tuple(test_command or ("pytest", "-q"))
        static_base = tuple(static_command or ("ruff", "check"))
        authoritative_mandatory = plan.required_tests
        if (
            (self._receipt_verifier is None and not self._allow_unverified_for_test)
            or not _is_trusted_command_prefix(test_base, allow_static=False)
            or not _is_trusted_command_prefix(static_base, allow_static=True)
            or not _adaptive_plan_valid(
                adaptive_plan=adaptive_plan,
                target_commit_sha=target_commit_sha,
                expected_changed_paths=expected_changed_paths,
                expected_snapshot_digest=expected_snapshot_digest,
                expected_full_suite=expected_full_suite,
            )
            or not authoritative_mandatory
        ):
            return _fail()
        impacted_ev: list[ExecutionEvidence] = []
        mandatory_ev: list[ExecutionEvidence] = []

        impacted_ok = True
        for idx, target in enumerate(adaptive_plan.impacted_tests):
            digest = hashlib.sha256(f"{intent_prefix}:impacted:{idx}:{target}".encode()).hexdigest()
            req = ExecutionRequest(
                project=scope,
                run=run,
                plan_ref=plan.plan_ref,
                kind="test",
                argv=(*test_base, target),
                toolchain_digest=toolchain_digest,
                intent_ref=f"{intent_prefix}:imp:{idx}:{digest[:16]}",
                test_id=target,
                target_commit_sha=target_commit_sha,
                snapshot_revision=snapshot_revision,
            )
            ev = self._sandbox.execute(req)
            impacted_ev.append(ev)
            if not _evidence_matches_and_passed(
                req,
                ev,
                expected_commit_sha=target_commit_sha,
                receipt_verifier=self._receipt_verifier,
                allow_unverified_receipts_for_test=self._allow_unverified_for_test,
            ):
                impacted_ok = False

        impacted_status = "PASSED" if (impacted_ev and impacted_ok) else "FAILED"

        semantic_status: Literal["NOT_RUN", "UNAVAILABLE", "INCOMPLETE", "COMPLETE"] = "NOT_RUN"
        semantic_report: NtlintReport | None = None
        if impacted_status == "PASSED":
            semantic_status, semantic_report = self._run_semantic_diagnostic(scope, run, target_commit_sha)

        mandatory_ok = True
        if run_mandatory:
            for idx, m_target in enumerate(authoritative_mandatory):
                digest = hashlib.sha256(f"{intent_prefix}:mandatory:{idx}:{m_target}".encode()).hexdigest()
                is_static = m_target.startswith("static:")
                static_arg = m_target.removeprefix("static:") or "."
                req = ExecutionRequest(
                    project=scope,
                    run=run,
                    plan_ref=plan.plan_ref,
                    kind="static-check" if is_static else "test",
                    argv=(*static_base, static_arg) if is_static else (*test_base, m_target),
                    toolchain_digest=toolchain_digest,
                    intent_ref=f"{intent_prefix}:man:{idx}:{digest[:16]}",
                    test_id=None if is_static else m_target,
                    target_commit_sha=target_commit_sha,
                    snapshot_revision=snapshot_revision,
                )
                ev = self._sandbox.execute(req)
                mandatory_ev.append(ev)
                if not _evidence_matches_and_passed(
                    req,
                    ev,
                    expected_commit_sha=target_commit_sha,
                    receipt_verifier=self._receipt_verifier,
                    allow_unverified_receipts_for_test=self._allow_unverified_for_test,
                ):
                    mandatory_ok = False
            mandatory_status = "PASSED" if (mandatory_ev and mandatory_ok) else "FAILED"
        else:
            mandatory_status = "SKIPPED"

        overall_passed = impacted_status == "PASSED" and mandatory_status == "PASSED"
        resolved_plan = AdaptiveTestPlan(
            changed_paths=adaptive_plan.changed_paths,
            impacted_tests=adaptive_plan.impacted_tests,
            mandatory_tests=authoritative_mandatory,
            fallback_to_full=adaptive_plan.fallback_to_full,
            fallback_reasons=adaptive_plan.fallback_reasons,
        )
        return AdaptiveGateResult(
            plan=resolved_plan,
            impacted_status=impacted_status,
            mandatory_status=mandatory_status,
            overall_passed=overall_passed,
            impacted_evidence=tuple(impacted_ev),
            mandatory_evidence=tuple(mandatory_ev),
            semantic_status=semantic_status,
            semantic_report=semantic_report,
        )
