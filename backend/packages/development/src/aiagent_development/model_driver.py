"""Canonical ModelGateway + RuntimeWorker + AutonomousDevelopmentOrchestrator execution driver.

Security boundaries enforced here:
  - Trusted API / Runtime NEVER executes model-generated code (no subprocess).
  - Trusted API / Runtime NEVER writes model-specified paths to the trusted filesystem.
  - All candidate patch paths are validated via `safe_relative_path` and `validate_manifest_paths`
    (rejecting traversal, absolute paths, symlinks, `.git`, and nested collisions) before staging
    inside the isolated Git Provider / Cell boundary.
  - Reviewers inspect canonical diffs through an authorized `diff_reader` port (never raw git
    subprocess in Trusted Runtime) and fail closed on diff-fetch errors, empty diffs, or malformed
    model responses.
  - `production` profile is hard-off at every entry point.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aiagent_domain.canonical import sha256_hex

if TYPE_CHECKING:
    from aiagent_core import control
    from aiagent_core.db import Database

    from .factory import ReviewerCheckSpec
    from .orchestrator import DevelopmentRunOutcome, ProposalRecord

from .contracts import (
    Cycle,
    EffectUnknown,
    ExecutionRequest,
    InvalidPath,
    PatchArtifact,
    Phase,
    ProjectScope,
    ReviewFinding,
    ReviewVerdict,
    RunFence,
    ScopeDenied,
    StaleReference,
)
from .paths import safe_relative_path, validate_manifest_paths
from .ports import (
    GatewayAuthorizationPort,
    GitProviderPort,
    ReviewAttestationPort,
    SandboxExecutionPort,
)
from .workflow import DevelopmentWorkflow

_UNSAFE_SECURITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe_eval", re.compile(r"\beval\s*\(")),
    ("unsafe_exec", re.compile(r"\bexec\s*\(")),
    ("unsafe_shell_true", re.compile(r"shell\s*=\s*True")),
    ("unsafe_os_system", re.compile(r"\bos\.system\s*\(")),
)

_MODEL_CALL_PROPOSAL_ROLES: tuple[tuple[str, str], ...] = (
    ("architect", "Focus on clean modular interfaces, clear error handling, and minimal blast radius."),
    ("pragmatist", "Focus on small, testable, maintainable changes that fit the existing codebase."),
    ("security", "Focus on input validation, fail-closed boundaries, and zero unsafe dynamic execution."),
)

_REVIEW_ROLES: tuple[str, ...] = ("functional", "security", "ui-e2e")

PatchPreparer = Callable[[ProjectScope, RunFence, str, Mapping[str, str]], PatchArtifact]
DiffReader = Callable[[ProjectScope, str, str], str]


@dataclass(frozen=True, slots=True)
class DevelopmentExecutionBoundary:
    """Authorized Execution Cell + Isolated Git Provider boundary for a single claimed Run."""

    git_port: GitProviderPort
    sandbox_port: SandboxExecutionPort
    review_attestation: ReviewAttestationPort
    gateway_auth: GatewayAuthorizationPort
    patch_preparer: PatchPreparer
    diff_reader: DiffReader
    repo_root: Path
    required_tests: tuple[str, ...] = ("unit-tests",)
    build_argv: tuple[str, ...] = ("python3", "-m", "py_compile")
    test_argv: tuple[str, ...] = ("python3", "-m", "unittest", "discover", "-s", "tests")
    toolchain_digest: str | None = None
    cycle_store_db: Database | None = None


BoundaryFactory = Callable[["control.Claim", ProjectScope, dict[str, Any]], DevelopmentExecutionBoundary]


def _invoke_model_gateway_sync(
    model_gateway: Any,
    claim: control.Claim,
    *,
    model: str,
    system: str,
    user_prompt: str,
    stream: str = "main",
    cost_ledger: dict[str, int] | None = None,
) -> str:
    if cost_ledger is not None:
        limit = cost_ledger.get("limit")
        if limit is not None and cost_ledger.get("spent", 0) >= limit:
            raise ScopeDenied("RUN_BUDGET_EXCEEDED")
    """Invoke ModelGateway via authenticated RPC (`model.complete` stream) or in-process `complete`."""
    wire_payload: dict[str, Any] = {
        "claim": claim.to_wire(),
        "stream": stream,
        "system": system,
        "model": model,
        "messages": [{"kind": "user", "content": user_prompt}],
        "tools": [],
        "streamDeltas": False,
    }

    async def _call() -> dict[str, Any]:
        if hasattr(model_gateway, "stream"):
            final_result: dict[str, Any] | None = None
            async for kind, data in model_gateway.stream("model.complete", wire_payload):
                if kind == "result" and isinstance(data, dict):
                    final_result = data
            if final_result is None:
                raise RuntimeError("MODEL_GATEWAY_EMPTY_STREAM")
            return dict(final_result)
        if hasattr(model_gateway, "complete"):
            from aiagent_gateways.model_gateway import SealedModelRequest  # noqa: PLC0415

            req = SealedModelRequest.from_wire(wire_payload)
            res = model_gateway.complete(req)
            if asyncio.iscoroutine(res):
                return dict(await res)
            return dict(res)
        raise RuntimeError("MODEL_GATEWAY_UNWIRED")

    result = asyncio.run(_call())
    msg = result.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("content"), str):
        out_text = str(msg["content"])
    elif isinstance(result.get("text"), str):
        out_text = str(result["text"])
    elif isinstance(result.get("content"), str):
        out_text = str(result["content"])
    else:
        out_text = json.dumps(result, ensure_ascii=False)
    if cost_ledger is not None:
        raw_usage = result.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        raw_cost = result.get("costMicroUsd", usage.get("cost_micro_usd"))
        if isinstance(raw_cost, int) and not isinstance(raw_cost, bool) and raw_cost >= 0:
            call_cost = raw_cost
        else:
            call_cost = max(100, (len(user_prompt) + len(out_text)) // 4)
        cost_ledger["spent"] = cost_ledger.get("spent", 0) + call_cost
        limit = cost_ledger.get("limit")
        if limit is not None and cost_ledger["spent"] > limit:
            raise ScopeDenied("RUN_BUDGET_EXCEEDED")
    return out_text


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    """Strict JSON object extraction from a model response."""
    stripped = raw.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped).strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(stripped[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _added_lines_from_diff(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, approx_line_no, line_text) for added lines in a unified diff."""
    out: list[tuple[str, int, str]] = []
    cur_file = ""
    cur_line = 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
        elif raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            cur_line = int(m.group(1)) if m else 1
        elif raw.startswith("+") and not raw.startswith("+++"):
            out.append((cur_file, cur_line, raw[1:]))
            cur_line += 1
        elif not raw.startswith("-"):
            cur_line += 1
    return out


def generate_proposals_via_model_gateway(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    goal: str,
    repository: str,
    branch: str,
    cost_ledger: dict[str, int] | None = None,
) -> tuple[ProposalRecord, ProposalRecord, ProposalRecord]:
    """Generate 3 independent development proposals through ModelGateway."""
    from .orchestrator import ProposalRecord  # noqa: PLC0415

    records: list[ProposalRecord] = []
    for idx, (role, guidance) in enumerate(_MODEL_CALL_PROPOSAL_ROLES, start=1):
        raw = _invoke_model_gateway_sync(
            model_gateway,
            claim,
            model=model,
            system=f"You are an independent {role} proposer. {guidance} Return JSON with summary, approach, risks.",
            user_prompt=json.dumps(
                {"stage": "proposal", "role": role, "repository": repository, "branch": branch, "goal": goal},
                ensure_ascii=False,
            ),
            cost_ledger=cost_ledger,
        )
        obj = _extract_json_object(raw)
        if obj is None:
            raise ValueError(f"PROPOSAL_MALFORMED_JSON:{role}")
        summary = str(obj.get("summary") or "").strip()
        approach = str(obj.get("approach") or "").strip()
        if not summary or not approach:
            raise ValueError(f"PROPOSAL_INCOMPLETE:{role}")
        raw_risks = obj.get("risks")
        risks = (
            tuple(str(r) for r in raw_risks if str(r).strip()) if isinstance(raw_risks, list) else ("review_required",)
        )
        records.append(
            ProposalRecord(
                proposal_id=f"proposal-{idx}-{role}",
                author_role=role,
                summary=summary[:240],
                approach=approach[:512],
                risks=risks or ("review_required",),
            )
        )
    return (records[0], records[1], records[2])


def generate_patch_via_model_gateway(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    goal: str,
    repo_root: Path,
    cycle: Cycle,
    is_repair: bool,
    patch_preparer: PatchPreparer,
    cost_ledger: dict[str, int] | None = None,
) -> PatchArtifact:
    """Invoke ModelGateway as Builder/Repairer and stage the patch ONLY through `patch_preparer`.

    Never writes model-specified paths directly to the Trusted filesystem.
    """
    open_findings: list[dict[str, Any]] = []
    if is_repair and cycle.commit is not None:
        for rev in cycle.reviews:
            if rev.target_sha != cycle.commit.commit_sha:
                continue
            for f in rev.findings:
                if f.severity in ("P0", "P1") and f.status in ("OPEN", "UNVERIFIED"):
                    open_findings.append(
                        {
                            "role": rev.reviewer_role,
                            "finding_id": f.finding_id,
                            "severity": f.severity,
                            "status": f.status,
                        }
                    )

    payload = {
        "stage": "repair" if is_repair else "build",
        "round": cycle.round_number,
        "goal": goal,
        "openFindings": open_findings,
    }
    raw = _invoke_model_gateway_sync(
        model_gateway,
        claim,
        model=model,
        system=(
            "You are the Builder in an isolated development workflow. "
            'Return JSON: {"files": {"relative/path.py": "file content"}, "summary": "..."}.'
        ),
        user_prompt=json.dumps(payload, ensure_ascii=False),
        cost_ledger=cost_ledger,
    )
    obj = _extract_json_object(raw)
    if obj is None or not isinstance(obj.get("files"), dict) or not obj["files"]:
        raise ValueError("BUILDER_PATCH_EMPTY_OR_INVALID_JSON")

    validated_files: dict[str, str] = {}
    candidate_paths: list[str] = []
    for raw_path, content in sorted(obj["files"].items()):
        if not isinstance(raw_path, str) or not isinstance(content, str):
            raise InvalidPath("patch file path and content must be strings")
        # Fail closed on traversal, absolute paths, backslashes, NUL/control chars, or `.git` segments.
        clean_path = safe_relative_path(raw_path)
        candidate_paths.append(clean_path)
        validated_files[clean_path] = content

    # Preflight manifest check against repo_root (rejects symlinks, nested file/dir collisions, etc.).
    validate_manifest_paths(repo_root, tuple(candidate_paths))

    parent_sha = cycle.commit.commit_sha if cycle.commit is not None else cycle.scope.base_sha
    return patch_preparer(cycle.scope, cycle.run, parent_sha, validated_files)


def invoke_expert_advisor_via_model_gateway(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    goal: str,
    domain: str = "software_engineering",
    consent_granted: bool = False,
    cost_ledger: dict[str, int] | None = None,
) -> Any:
    """Optional bounded Expert Advisor route under root budget & explicit consent (0 LLM calls when disabled)."""
    from .orchestrator import ExpertAdvisorAdvice  # noqa: PLC0415

    if not consent_granted:
        raise ScopeDenied("EXPERT_ADVISOR_CONSENT_REQUIRED")
    raw = _invoke_model_gateway_sync(
        model_gateway,
        claim,
        model=model,
        system=(
            "You are a bounded Expert Advisor. Provide concise architectural/risk advice only. "
            'Return JSON: {"recommendations": ["..."], "warnings": ["..."]}.'
        ),
        user_prompt=json.dumps({"stage": "expert_advisor", "domain": domain, "goal": goal}, ensure_ascii=False),
        cost_ledger=cost_ledger,
    )
    obj = _extract_json_object(raw) or {}
    recs = tuple(str(x).strip() for x in (obj.get("recommendations") or []) if str(x).strip())
    warns = tuple(str(x).strip() for x in (obj.get("warnings") or []) if str(x).strip())
    return ExpertAdvisorAdvice(
        advisor_id=f"expert-{claim.task_id[:12]}",
        domain=domain,
        recommendations=recs or ("Verify edge cases and preserve mandatory quality gates.",),
        warnings=warns,
        grants_authority=False,
    )


def build_model_gateway_reviewers(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    diff_reader: DiffReader,
    required_tests: Sequence[str],
    review_preferences: Sequence[str] = (),
) -> tuple[ReviewerCheckSpec, ...]:
    """Build 3 independent Reviewers backed by ModelGateway + authorized diff_reader + test evidence.

    Fail-closed guarantees:
      - Missing commit, diff_reader error, or empty diff -> P0 OPEN finding (`passed=False`).
      - Malformed or non-JSON model response (or missing `findings` list) -> P1 OPEN finding (`passed=False`).
      - Missing/failed/timed-out/truncated required tests -> P1 OPEN finding (`passed=False`).
      - Unsafe dynamic execution patterns in added diff lines -> P1 OPEN finding (`passed=False`).
    """
    from .factory import ReviewerCheckSpec  # noqa: PLC0415

    specs: list[ReviewerCheckSpec] = []
    req_set = set(required_tests)

    for role in _REVIEW_ROLES:
        reviewer_task_id = f"rev-{role}-{claim.task_id[:12]}"

        def _make_evaluator(
            rev_role: str, rev_tid: str
        ) -> tuple[Callable[[Cycle], ReviewVerdict], Callable[[Cycle, Any], ReviewVerdict]]:
            def _evaluate_impl(cycle: Cycle, ntlint_report: Any = None) -> ReviewVerdict:  # noqa: PLR0912
                commit_sha = cycle.commit.commit_sha if cycle.commit is not None else cycle.scope.base_sha
                if cycle.commit is None:
                    return ReviewVerdict(
                        reviewer_task_id=rev_tid,
                        reviewer_role=rev_role,
                        target_sha=commit_sha,
                        passed=False,
                        evidence_ref=f"review:{rev_role}:no-commit",
                        findings=(
                            ReviewFinding(
                                finding_id=f"{rev_role}-no-commit",
                                severity="P0",
                                status="OPEN",
                            ),
                        ),
                    )
                try:
                    diff_text = diff_reader(cycle.scope, cycle.commit.parent_sha, commit_sha)
                except Exception:  # noqa: BLE001
                    diff_text = ""
                if not isinstance(diff_text, str) or not diff_text.strip():
                    return ReviewVerdict(
                        reviewer_task_id=rev_tid,
                        reviewer_role=rev_role,
                        target_sha=commit_sha,
                        passed=False,
                        evidence_ref=f"review:{rev_role}:diff-unavailable",
                        findings=(
                            ReviewFinding(
                                finding_id=f"{rev_role}-diff-unavailable-{commit_sha[:8]}",
                                severity="P0",
                                status="OPEN",
                            ),
                        ),
                    )

                tests_for_sha = [t for t in cycle.tests if t.source_commit_sha == commit_sha]
                findings: list[ReviewFinding] = []

                # Deterministic non-bypassable ground-truth checks per role:
                if rev_role == "functional":
                    passed_ids = {
                        t.test_id
                        for t in tests_for_sha
                        if t.exit_code == 0 and not t.timed_out and not t.truncated and t.test_id
                    }
                    missing = sorted(req_set - passed_ids)
                    failed = [t for t in tests_for_sha if t.exit_code != 0 or t.timed_out or t.truncated]
                    if missing:
                        findings.append(
                            ReviewFinding(
                                finding_id=f"func-missing-tests-{commit_sha[:8]}",
                                severity="P1",
                                status="OPEN",
                            )
                        )
                    for ft in failed:
                        findings.append(
                            ReviewFinding(
                                finding_id=f"func-failed-{ft.test_id or ft.intent_ref}",
                                severity="P1",
                                status="OPEN",
                            )
                        )
                elif rev_role == "security":
                    for _fpath, line_no, line_txt in _added_lines_from_diff(diff_text):
                        for pat_name, pat in _UNSAFE_SECURITY_PATTERNS:
                            if pat.search(line_txt):
                                findings.append(
                                    ReviewFinding(
                                        finding_id=f"sec-{pat_name}-{commit_sha[:8]}-{line_no}",
                                        severity="P1",
                                        status="OPEN",
                                    )
                                )

                # Independent ModelGateway review grounded in the actual diff & test results:
                raw = _invoke_model_gateway_sync(
                    model_gateway,
                    claim,
                    model=model,
                    system=(
                        f"You are an independent {rev_role} code reviewer. "
                        "Inspect the actual git diff and test evidence. "
                        'Return JSON: {"findings": [{"finding_id": "...", "severity": "P0|P1|P2"}]} '
                        'or {"findings": []}.'
                    ),
                    user_prompt=json.dumps(
                        {
                            "stage": "review",
                            "role": rev_role,
                            "commitSha": commit_sha,
                            "round": cycle.round_number,
                            "diff": diff_text[:8000],
                            "tests": [
                                {"id": t.test_id, "exitCode": t.exit_code, "sha": t.source_commit_sha}
                                for t in tests_for_sha
                            ],
                            "advisoryStylePreferences": [str(p).strip() for p in review_preferences if str(p).strip()],
                            "advisoryNtlintSummary": (
                                {
                                    "totalFindings": len(getattr(ntlint_report, "findings", ())),
                                    "complete": bool(getattr(ntlint_report, "complete", False)),
                                }
                                if ntlint_report is not None
                                else None
                            ),
                        },
                        ensure_ascii=False,
                    ),
                )
                obj = _extract_json_object(raw)
                if obj is None or not isinstance(obj.get("findings"), list):
                    findings.append(
                        ReviewFinding(
                            finding_id=f"{rev_role}-malformed-review-{commit_sha[:8]}",
                            severity="P1",
                            status="OPEN",
                        )
                    )
                else:
                    existing_ids = {f.finding_id for f in findings}
                    for idx, item in enumerate(obj["findings"]):
                        if not isinstance(item, dict):
                            findings.append(
                                ReviewFinding(
                                    finding_id=f"{rev_role}-malformed-finding-{commit_sha[:8]}-{idx}",
                                    severity="P1",
                                    status="OPEN",
                                )
                            )
                            continue
                        sev = str(item.get("severity") or "P2").upper()
                        if sev not in ("P0", "P1", "P2", "P3"):
                            sev = "P2"
                        fid = str(item.get("finding_id") or f"{rev_role}-mgw-{commit_sha[:8]}-{idx}")
                        if fid in existing_ids:
                            continue
                        existing_ids.add(fid)
                        findings.append(ReviewFinding(finding_id=fid, severity=sev, status="OPEN"))

                has_blocking = any(f.severity in ("P0", "P1") and f.status in ("OPEN", "UNVERIFIED") for f in findings)
                return ReviewVerdict(
                    reviewer_task_id=rev_tid,
                    reviewer_role=rev_role,
                    target_sha=commit_sha,
                    passed=not has_blocking,
                    evidence_ref=f"review:{rev_role}:{commit_sha[:12]}:r{cycle.round_number}",
                    findings=tuple(findings),
                )

            def _evaluate(cycle: Cycle) -> ReviewVerdict:
                return _evaluate_impl(cycle, None)

            def _evaluate_with_ntlint(cycle: Cycle, report: Any) -> ReviewVerdict:
                return _evaluate_impl(cycle, report)

            return _evaluate, _evaluate_with_ntlint

        ev_fn, ev_ntlint_fn = _make_evaluator(role, reviewer_task_id)
        specs.append(
            ReviewerCheckSpec(
                role=role,
                reviewer_task_id=reviewer_task_id,
                evaluator=ev_fn,
                evaluator_with_ntlint=ev_ntlint_fn,
            )
        )
    return tuple(specs)


def _run_stop_requested(db: Database, claim: control.Claim, cycle_id: str) -> bool:
    """Check canonical Run cancel/pause flags and dev_cycles BLOCKED state."""
    from aiagent_core import control  # noqa: PLC0415

    with db.tx(tenant=claim.tenant_id) as c:
        run_row = c.execute(
            "SELECT cancel_requested, pause_requested, status_code FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (claim.tenant_id, claim.run_id),
        ).fetchone()
        if run_row is None:
            return True
        if (
            bool(run_row["cancel_requested"])
            or bool(run_row["pause_requested"])
            or str(run_row["status_code"]) in control.TERMINAL
        ):
            return True
        cyc_row = c.execute(
            "SELECT phase FROM agent.dev_cycles WHERE tenant_id=%s AND id=%s",
            (claim.tenant_id, cycle_id),
        ).fetchone()
        if cyc_row is not None and str(cyc_row["phase"]) == str(Phase.BLOCKED):
            return True
    return False


class DevelopmentCycleRunner:
    """RuntimeWorker-owned executor for `profile_code='development'` queued cycles.

    Runs inside `RuntimeWorker.handle(job)` -> `DeepAgentsRuntime.run_segment(claim, 'development')`,
    reusing Runtime's single-owner Claim, lease, heartbeat, ResourceGovernor, cancel/pause, and
    settlement pipeline without duplicating Run execution or exposing Runtime/Owner DB credentials
    to the API process.
    """

    def __init__(
        self,
        db: Database,
        gateways: Any,
        *,
        model: str = "fake-gateway",
        governor: Any | None = None,
        boundary_factory: BoundaryFactory | None = None,
    ) -> None:
        self._db = db
        self._gateways = gateways
        self._model = model
        self._governor = governor
        self._boundary_factory = boundary_factory
        self.last_outcome: Any = None

    def _execute_sync(self, claim: control.Claim, dev_cycle: dict[str, Any]) -> DevelopmentRunOutcome:  # noqa: PLR0915
        from aiagent_core import config  # noqa: PLC0415

        from .orchestrator import AutonomousDevelopmentOrchestrator, DevelopmentRunConfig  # noqa: PLC0415
        from .pg_store import PostgresCycleStore, PostgresRunAuthority, PostgresWorkspacePort  # noqa: PLC0415

        if not config.development_production_allowed():
            raise ScopeDenied("PRODUCTION_DEVELOPMENT_DISABLED")
        if self._boundary_factory is None:
            raise ScopeDenied("DEVELOPMENT_EXECUTION_BOUNDARY_UNAVAILABLE")

        cycle_id = str(dev_cycle["id"])
        cycle_json = dict(dev_cycle.get("cycle_json") or {})
        dispatch = dict(cycle_json.get("dispatch") or {})
        raw_scope = dict(cycle_json.get("scope") or {})

        project_id = str(dev_cycle["project_id"])
        workspace_id = str(dev_cycle["workspace_id"])
        repository = str(raw_scope.get("repository") or dispatch.get("repository") or "")
        branch = str(raw_scope.get("branch") or dispatch.get("branch") or "feat/autonomous")
        goal = str(dispatch.get("goal") or "").strip()
        model = str(dispatch.get("model") or self._model).strip() or self._model
        max_repairs = int(dispatch.get("max_repairs", 2))
        max_cost_micro_usd = int(dispatch.get("max_cost_micro_usd", 500_000))
        deadline_seconds = int(dispatch.get("deadline_seconds", 900))
        requested_base_sha = str(raw_scope.get("base_sha") or dispatch.get("base_sha") or "").strip()

        if not goal or not repository:
            raise ScopeDenied("DEVELOPMENT_CYCLE_METADATA_INCOMPLETE")

        prelim_scope = ProjectScope(
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            project_id=project_id,
            workspace_id=workspace_id,
            repository=repository,
            branch=branch,
            base_sha=requested_base_sha or ("0" * 40),
            workspace_revision="1",
        )
        boundary = self._boundary_factory(claim, prelim_scope, dev_cycle)
        live_base_sha = boundary.git_port.head(prelim_scope)
        if requested_base_sha and requested_base_sha != live_base_sha:
            raise StaleReference("branch HEAD moved before cycle start")

        scope = ProjectScope(
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            project_id=project_id,
            workspace_id=workspace_id,
            repository=repository,
            branch=branch,
            base_sha=live_base_sha,
            workspace_revision="1",
        )
        run_fence = RunFence(
            task_id=claim.task_id,
            run_id=claim.run_id,
            goal_revision=claim.goal_revision,
            lease_epoch=claim.lease_epoch,
            restore_incarnation=claim.restore_incarnation,
            worker_ref=claim.worker_ref,
        )

        store_db = boundary.cycle_store_db or self._db
        workflow = DevelopmentWorkflow(
            runs=PostgresRunAuthority(store_db),
            reviewers=boundary.review_attestation,
            workspaces=PostgresWorkspacePort(store_db),
            gateway=boundary.gateway_auth,
            sandbox=boundary.sandbox_port,
            git=boundary.git_port,
            store=PostgresCycleStore(store_db),
        )
        model_gw = getattr(self._gateways, "model", self._gateways)
        from .factory_pg_stores import PostgresPerfBenchmarkStore, PostgresReviewPreferenceStore  # noqa: PLC0415

        active_pref_rules: list[str] = []
        try:
            pref_store = PostgresReviewPreferenceStore(store_db)
            active_pref_rules = [
                p.rule_text
                for p in pref_store.active_for_repo(
                    tenant_id=scope.tenant_id,
                    owner_user_id=scope.owner_user_id,
                    repo_binding_id=scope.project_id,
                )
            ]
        except Exception:  # noqa: BLE001 - optional style preferences never block mandatory review
            active_pref_rules = []

        cost_ledger: dict[str, int] = {"spent": 0, "limit": max_cost_micro_usd}
        reviewers = build_model_gateway_reviewers(
            model_gateway=model_gw,
            claim=claim,
            model=model,
            diff_reader=boundary.diff_reader,
            required_tests=boundary.required_tests,
            review_preferences=active_pref_rules,
        )
        orchestrator = AutonomousDevelopmentOrchestrator(
            workflow=workflow,
            reviewer_specs=reviewers,
            resource_governor=self._governor,
            perf_store=PostgresPerfBenchmarkStore(store_db),
        )
        proposals = generate_proposals_via_model_gateway(
            model_gateway=model_gw,
            claim=claim,
            model=model,
            goal=goal,
            repository=scope.repository,
            branch=scope.branch,
            cost_ledger=cost_ledger,
        )

        deadline_utc = (
            (datetime.now(UTC) + timedelta(seconds=max(30, deadline_seconds))).isoformat().replace("+00:00", "Z")
        )
        run_cfg = DevelopmentRunConfig(
            project_id=scope.project_id,
            workspace_id=scope.workspace_id,
            repository=scope.repository,
            branch=scope.branch,
            base_sha=scope.base_sha,
            goal=goal,
            max_cost_micro_usd=max_cost_micro_usd,
            deadline_utc=deadline_utc,
            max_repairs=max_repairs,
        )
        req_tests = tuple(boundary.required_tests)
        build_cmd = tuple(boundary.build_argv)
        test_cmd = tuple(boundary.test_argv)
        tc_digest = boundary.toolchain_digest or sha256_hex({"build": list(build_cmd), "test": list(test_cmd)})

        def _build_requests(c: Cycle) -> tuple[ExecutionRequest, ...]:
            sha = c.commit.commit_sha if c.commit is not None else scope.base_sha
            plan_ref = c.plan.plan_ref if c.plan is not None else f"plan:{c.cycle_id}"
            return (
                ExecutionRequest(
                    project=scope,
                    run=run_fence,
                    plan_ref=plan_ref,
                    kind="build",
                    argv=build_cmd,
                    toolchain_digest=tc_digest,
                    intent_ref=f"build:{c.cycle_id}:r{c.round_number}",
                    target_commit_sha=sha,
                    snapshot_revision=1 + max(0, c.round_number - 1),
                ),
            )

        def _test_requests(c: Cycle) -> tuple[ExecutionRequest, ...]:
            sha = c.commit.commit_sha if c.commit is not None else scope.base_sha
            plan_ref = c.plan.plan_ref if c.plan is not None else f"plan:{c.cycle_id}"
            return tuple(
                ExecutionRequest(
                    project=scope,
                    run=run_fence,
                    plan_ref=plan_ref,
                    kind="test",
                    argv=test_cmd,
                    toolchain_digest=tc_digest,
                    intent_ref=f"test:{c.cycle_id}:r{c.round_number}:{tid}",
                    test_id=tid,
                    target_commit_sha=sha,
                    snapshot_revision=1 + max(1, c.round_number),
                )
                for tid in req_tests
            )

        expert_advice = None
        if bool(dispatch.get("expert_advisor_enabled", False)):
            expert_advice = invoke_expert_advisor_via_model_gateway(
                model_gateway=model_gw,
                claim=claim,
                model=str(dispatch.get("expert_advisor_model") or model),
                goal=goal,
                consent_granted=bool(dispatch.get("expert_advisor_consent", False)),
                cost_ledger=cost_ledger,
            )

        perf_runner = None
        require_perf_guard = bool(dispatch.get("require_perf_guard", False))
        raw_bench_argv = dispatch.get("benchmark_argv")
        if isinstance(raw_bench_argv, list) and raw_bench_argv:
            from .production_boundary import run_paired_perf_benchmark  # noqa: PLC0415

            bench_argv = tuple(str(x) for x in raw_bench_argv)
            perf_runner = lambda _sc, b_sha, c_sha: run_paired_perf_benchmark(  # noqa: E731
                repo_root=boundary.repo_root,
                base_sha=b_sha,
                candidate_sha=c_sha,
                benchmark_argv=bench_argv,
                toolchain_digest=tc_digest,
                warmup_runs=int(dispatch.get("perf_warmup_runs", 1)),
                repetitions=int(dispatch.get("perf_repetitions", 3)),
            )

        return orchestrator.run_cycle(
            cycle_id=cycle_id,
            config_spec=run_cfg,
            scope=scope,
            run=run_fence,
            change_request_ref=str(
                cycle_json.get("change_request_ref") or f"task:{claim.task_id}:{sha256_hex(goal)[:12]}"
            ),
            proposals=proposals,
            selected_strategy=f"synthesized:{proposals[0].author_role}+{proposals[2].author_role}",
            required_tests=req_tests,
            repo_root=boundary.repo_root,
            build_requests=_build_requests,
            build_patch=lambda c: generate_patch_via_model_gateway(
                model_gateway=model_gw,
                claim=claim,
                model=model,
                goal=goal,
                repo_root=boundary.repo_root,
                cycle=c,
                is_repair=False,
                patch_preparer=boundary.patch_preparer,
                cost_ledger=cost_ledger,
            ),
            test_requests=_test_requests,
            repair_patch=lambda c: generate_patch_via_model_gateway(
                model_gateway=model_gw,
                claim=claim,
                model=model,
                goal=goal,
                repo_root=boundary.repo_root,
                cycle=c,
                is_repair=True,
                patch_preparer=boundary.patch_preparer,
                cost_ledger=cost_ledger,
            ),
            advisor=expert_advice,
            cost_tracker=lambda: cost_ledger["spent"],
            stop_requested=lambda: _run_stop_requested(self._db, claim, cycle_id),
            perf_benchmark_runner=perf_runner,
            require_perf_guard=require_perf_guard,
            cycle_kind=str(dispatch.get("cycle_kind") or "feature"),
        )

    async def run_cycle_segment(self, claim: control.Claim, dev_cycle: dict[str, Any]) -> Any:  # noqa: PLR0911, PLR0912
        """Execute a claimed development cycle inside RuntimeWorker and return a SegmentOutcome."""
        from aiagent_core import config, control  # noqa: PLC0415
        from aiagent_runtime.adapter import SegmentOutcome  # noqa: PLC0415

        if not config.development_production_allowed():
            return SegmentOutcome("CANCELLED", detail="PRODUCTION_DEVELOPMENT_DISABLED")
        try:
            outcome = await asyncio.to_thread(self._execute_sync, claim, dev_cycle)
        except EffectUnknown as exc:
            self.last_outcome = SegmentOutcome("UNKNOWN_EFFECT", detail=str(exc)[:60] or "DEVELOPMENT_EFFECT_UNKNOWN")
            return self.last_outcome
        except StaleReference as exc:
            self.last_outcome = SegmentOutcome("STALEGOAL", detail=str(exc)[:60] or "STALE_REFERENCE")
            return self.last_outcome
        except ScopeDenied as exc:
            self.last_outcome = SegmentOutcome("REVOKED", detail=str(exc)[:60] or "SCOPE_DENIED")
            return self.last_outcome
        except control.Cancelled:
            self.last_outcome = SegmentOutcome("CANCELLED", detail="CANCELLED")
            return self.last_outcome
        except control.Paused:
            self.last_outcome = SegmentOutcome("PAUSED", detail="PAUSED")
            return self.last_outcome
        except control.FencedOut:
            self.last_outcome = SegmentOutcome("FENCEDOUT", detail="FENCED")
            return self.last_outcome
        except control.StaleGoal:
            self.last_outcome = SegmentOutcome("STALEGOAL", detail="STALE_GOAL")
            return self.last_outcome
        except Exception as exc:  # noqa: BLE001
            self.last_outcome = SegmentOutcome("ERROR", detail=f"{type(exc).__name__}:{exc}")
            return self.last_outcome

        if outcome.cycle.phase == Phase.CODE_READY:
            sha = outcome.cycle.commit.commit_sha if outcome.cycle.commit is not None else ""
            return SegmentOutcome("AWAITING_APPROVAL", text=f"CODE_READY:{sha}")
        if outcome.final_status == "STOPPED":
            return SegmentOutcome("CANCELLED", detail="STOP_REQUESTED")
        if outcome.final_status == "BUDGET_EXHAUSTED":
            return SegmentOutcome("BUDGET", detail="BUDGET_EXHAUSTED")
        if outcome.cycle.phase == Phase.UNKNOWN_EXTERNAL_EFFECT:
            return SegmentOutcome("UNKNOWN_EFFECT", detail="UNKNOWN_EXTERNAL_EFFECT")
        if outcome.cycle.phase == Phase.BLOCKED or outcome.final_status == "BLOCKED":
            event_kinds = {ev.kind for ev in outcome.events}
            if "PERF_GATE_BLOCKED" in event_kinds or "PERF_GATE_ERROR" in event_kinds:
                return SegmentOutcome("ERROR", detail="PERF_GATE_BLOCKED")
            if "REPRODUCTION_PROOF_MISSING" in event_kinds or "REPRODUCTION_PROOF_FAILED" in event_kinds:
                return SegmentOutcome("ERROR", detail="REPRODUCTION_PROOF_REQUIRED")
            return SegmentOutcome("ERROR", detail=f"{outcome.cycle.phase}:{outcome.final_status}")
        return SegmentOutcome("FINAL", text=f"{outcome.cycle.phase}:{outcome.final_status}")


def build_development_runner_from_env(
    db: Database,
    gateways: Any,
    *,
    model: str = "fake-gateway",
    governor: Any | None = None,
    boundary_factory: BoundaryFactory | None = None,
) -> DevelopmentCycleRunner | None:
    """Normal startup factory for RuntimeWorker's DevelopmentCycleRunner.

    Returns None in `production` (hard-off). Never falls back to untrusted subprocesses or
    fixture credentials when an authorized Execution Cell / Git Provider boundary is absent.
    """
    from aiagent_core import config  # noqa: PLC0415

    if not config.development_production_allowed():
        return None
    eff_boundary_factory = boundary_factory
    if eff_boundary_factory is None:
        from .production_boundary import build_production_boundary_factory_from_env  # noqa: PLC0415

        eff_boundary_factory = build_production_boundary_factory_from_env(db, gateways)
    return DevelopmentCycleRunner(
        db,
        gateways,
        model=model,
        governor=governor,
        boundary_factory=eff_boundary_factory,
    )
