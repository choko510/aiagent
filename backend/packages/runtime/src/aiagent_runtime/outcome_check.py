"""Outcome checking and independent verification ledger for Agent Runtime (BE-03 / CAMP-A R3 & R16-01)."""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol

from psycopg.types.json import Jsonb

if TYPE_CHECKING:
    from aiagent_core.db import Database

    from aiagent_runtime.planner import GoalSpec


class VerificationVerdict(StrEnum):
    VERIFIED = "verified"
    PARTIAL = "partial"
    PARTIALLY_VERIFIED = "partially_verified"
    UNKNOWN = "unknown"
    INCONCLUSIVE = "inconclusive"
    REJECTED = "rejected"
    FAILED = "failed"
    USER_INPUT_REQUIRED = "user_input_required"
    EXTERNAL_GATE_PENDING = "external_gate_pending"


class RecommendedAction(StrEnum):
    COMPLETE = "COMPLETE"
    REPLAN = "REPLAN"
    REQUEST_CONFIRMATION = "REQUEST_CONFIRMATION"
    SAFE_STOP = "SAFE_STOP"


class TaskVerificationKind(StrEnum):
    CONVERSATIONAL = "conversational"
    EXECUTION_TASK = "execution_task"


_CANONICAL_VERDICT_MAP: dict[VerificationVerdict, str] = {
    VerificationVerdict.VERIFIED: "VERIFIED",
    VerificationVerdict.PARTIAL: "PARTIALLY_VERIFIED",
    VerificationVerdict.PARTIALLY_VERIFIED: "PARTIALLY_VERIFIED",
    VerificationVerdict.REJECTED: "FAILED",
    VerificationVerdict.FAILED: "FAILED",
    VerificationVerdict.UNKNOWN: "INCONCLUSIVE",
    VerificationVerdict.INCONCLUSIVE: "INCONCLUSIVE",
    VerificationVerdict.USER_INPUT_REQUIRED: "USER_INPUT_REQUIRED",
    VerificationVerdict.EXTERNAL_GATE_PENDING: "EXTERNAL_GATE_PENDING",
}

_DEFAULT_ACTION_MAP: dict[str, RecommendedAction] = {
    "VERIFIED": RecommendedAction.COMPLETE,
    "PARTIALLY_VERIFIED": RecommendedAction.REPLAN,
    "FAILED": RecommendedAction.SAFE_STOP,
    "INCONCLUSIVE": RecommendedAction.REPLAN,
    "USER_INPUT_REQUIRED": RecommendedAction.REQUEST_CONFIRMATION,
    "EXTERNAL_GATE_PENDING": RecommendedAction.REQUEST_CONFIRMATION,
}

_VALID_VERIFIER_KINDS = frozenset({"deterministic", "evidence", "independent", "composite"})
_SUCCESS_RECEIPT_STATUSES = frozenset({"done", "confirmed", "succeeded", "completed", "ok"})
_FAILED_RECEIPT_STATUSES = frozenset(
    {"failed", "error", "cancelled", "denied", "rejected", "expired", "stale_goal", "revoked", "budget_exhausted"}
)
_UNSETTLED_RECEIPT_STATUSES = frozenset(
    {"unknown", "sending", "pending", "pending_approval", "queued", "running", "waiting_approval"}
)
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "must",
        "have",
        "are",
        "was",
        "were",
        "all",
        "into",
        "using",
        "should",
        "verify",
        "ensure",
        "include",
        "check",
    }
)


def to_canonical_verdict(verdict: VerificationVerdict) -> str:
    """Map any VerificationVerdict (including legacy aliases) to the 6 canonical DB verdict strings."""
    return _CANONICAL_VERDICT_MAP[verdict]


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    evidence_id: str
    digest: str
    verified: bool = True
    source: str = ""
    tenant_id: str | None = None
    owner_user_id: str | None = None
    workspace_id: str | None = None
    source_artifact_id: str | None = None
    source_locator: str | None = None
    verification_status: str = "verified"
    revoked: bool = False
    valid_until: str | None = None
    retention_until: str | None = None
    authority_current: bool = True
    goal_revision: int | None = None
    summary_text: str = ""


@dataclass(frozen=True)
class CanonicalEvidenceRef:
    """CAMP-G CanonicalEvidenceV1-compatible reference validated by ResultVerifier (R16-01)."""

    evidence_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    source_artifact_id: str
    content_digest: str
    verification_status: str = "verified"
    revoked: bool = False
    valid_until: str | None = None
    retention_until: str | None = None
    source_locator: str = ""
    authority_current: bool = True
    goal_revision: int | None = None
    source_artifact_kind: str = "tool_output"
    summary_text: str = ""


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def validate_canonical_evidence(
    ev: CanonicalEvidenceRef | EvidenceRecord,
    *,
    expected_tenant_id: str | None = None,
    expected_owner_user_id: str | None = None,
    expected_workspace_id: str | None = None,
    expected_goal_revision: int | None = None,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """Validate CAMP-G CanonicalEvidence authority, tenant/owner/workspace scope, digest, revocation, validity, and goal revision."""
    if isinstance(ev, CanonicalEvidenceRef):
        if not ev.evidence_id.strip():
            return False, "missing_evidence_id"
        if not ev.source_artifact_id.strip():
            return False, "missing_source_artifact_id"
        if not ev.content_digest.strip():
            return False, "missing_content_digest"
        if not ev.source_locator.strip():
            return False, "missing_source_locator"
        if ev.revoked:
            return False, "evidence_revoked"
        if not ev.authority_current:
            return False, "evidence_authority_superseded"
        if ev.verification_status.strip().lower() != "verified":
            return False, f"evidence_unverified:{ev.verification_status}"
        if ev.summary_text.strip() == "[ENCRYPTED]":
            return False, "evidence_encrypted_unreadable"
        if expected_tenant_id and ev.tenant_id != expected_tenant_id:
            return False, "evidence_tenant_mismatch"
        if expected_owner_user_id and ev.owner_user_id != expected_owner_user_id:
            return False, "evidence_owner_mismatch"
        if expected_workspace_id and ev.workspace_id != expected_workspace_id:
            return False, "evidence_workspace_mismatch"
        if expected_goal_revision is not None:
            if ev.goal_revision is None:
                if expected_goal_revision > 1:
                    return False, "evidence_missing_goal_revision"
            elif ev.goal_revision != expected_goal_revision:
                return False, "evidence_goal_revision_mismatch"
        if ev.valid_until is not None:
            exp_dt = _parse_iso_dt(ev.valid_until)
            cur_dt = now or datetime.now(UTC)
            if exp_dt is None or exp_dt < cur_dt:
                return False, "evidence_expired"
        if ev.retention_until is not None:
            ret_dt = _parse_iso_dt(ev.retention_until)
            cur_dt = now or datetime.now(UTC)
            if ret_dt is None or ret_dt < cur_dt:
                return False, "evidence_retention_expired"
        return True, "ok"

    # Legacy EvidenceRecord with optional extended authority attributes
    if not ev.verified or not ev.digest.strip():
        return False, "evidence_unverified_or_missing_digest"
    if ev.revoked or ev.verification_status.strip().lower() != "verified":
        return False, f"evidence_invalid_status:{ev.verification_status}"
    if ev.summary_text.strip() == "[ENCRYPTED]":
        return False, "evidence_encrypted_unreadable"
    if not ev.authority_current:
        return False, "evidence_authority_superseded"
    if expected_tenant_id and ev.tenant_id is not None and ev.tenant_id != expected_tenant_id:
        return False, "evidence_tenant_mismatch"
    if expected_owner_user_id and ev.owner_user_id is not None and ev.owner_user_id != expected_owner_user_id:
        return False, "evidence_owner_mismatch"
    if expected_workspace_id and ev.workspace_id is not None and ev.workspace_id != expected_workspace_id:
        return False, "evidence_workspace_mismatch"
    if expected_goal_revision is not None:
        if ev.goal_revision is None:
            if expected_goal_revision > 1:
                return False, "evidence_missing_goal_revision"
        elif ev.goal_revision != expected_goal_revision:
            return False, "evidence_goal_revision_mismatch"
    if ev.valid_until is not None:
        exp_dt = _parse_iso_dt(ev.valid_until)
        cur_dt = now or datetime.now(UTC)
        if exp_dt is None or exp_dt < cur_dt:
            return False, "evidence_expired"
    if ev.retention_until is not None:
        ret_dt = _parse_iso_dt(ev.retention_until)
        cur_dt = now or datetime.now(UTC)
        if ret_dt is None or ret_dt < cur_dt:
            return False, "evidence_retention_expired"
    return True, "ok"


@dataclass(frozen=True, slots=True)
class VerificationCriterion:
    criterion_id: str
    description: str
    required: bool = True
    requires_evidence: bool = True


@dataclass(frozen=True, slots=True)
class CriterionClaim:
    criterion_id: str
    satisfied: bool
    evidence_ids: tuple[str, ...] = ()
    notes: str = ""


@dataclass(frozen=True, slots=True)
class VerificationReport:
    verdict: VerificationVerdict
    satisfied_required: tuple[str, ...] = ()
    missing_required: tuple[str, ...] = ()
    ungrounded_criteria: tuple[str, ...] = ()
    constraint_violations: tuple[str, ...] = ()
    reasons: tuple[str, ...] = field(default_factory=tuple)
    canonical_verdict: str = ""
    recommended_action: RecommendedAction | None = None
    task_kind: TaskVerificationKind = TaskVerificationKind.CONVERSATIONAL
    rejected_evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        canonical = self.canonical_verdict or to_canonical_verdict(self.verdict)
        object.__setattr__(self, "canonical_verdict", canonical)
        if self.recommended_action is None:
            object.__setattr__(self, "recommended_action", _DEFAULT_ACTION_MAP[canonical])

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "canonical_verdict": self.canonical_verdict,
            "recommended_action": self.recommended_action.value if self.recommended_action else "SAFE_STOP",
            "task_kind": self.task_kind.value,
            "satisfied_required": list(self.satisfied_required),
            "missing_required": list(self.missing_required),
            "ungrounded_criteria": list(self.ungrounded_criteria),
            "constraint_violations": list(self.constraint_violations),
            "rejected_evidence": list(self.rejected_evidence),
            "reasons": list(self.reasons),
        }


class ResultVerifier:
    """Checks task claims against stored records."""

    def verify(
        self,
        *,
        criteria: list[VerificationCriterion],
        claims: list[CriterionClaim],
        evidence_store: dict[str, EvidenceRecord],
        constraint_violations: list[str] | None = None,
    ) -> VerificationReport:
        bad = tuple(item for item in (constraint_violations or []) if item.strip())
        if bad:
            return VerificationReport(
                verdict=VerificationVerdict.REJECTED,
                constraint_violations=bad,
                reasons=tuple(f"violation: {item}" for item in bad),
                canonical_verdict="FAILED",
                recommended_action=RecommendedAction.SAFE_STOP,
                task_kind=TaskVerificationKind.EXECUTION_TASK,
            )
        if not criteria:
            return VerificationReport(
                verdict=VerificationVerdict.UNKNOWN,
                reasons=("no criteria",),
                canonical_verdict="INCONCLUSIVE",
                recommended_action=RecommendedAction.REPLAN,
                task_kind=TaskVerificationKind.EXECUTION_TASK,
            )
        by_id = {c.criterion_id: c for c in claims}
        ok_req: list[str] = []
        miss_req: list[str] = []
        no_proof: list[str] = []
        notes: list[str] = []
        for crit in criteria:
            claim = by_id.get(crit.criterion_id)
            if claim is None or not claim.satisfied:
                if crit.required:
                    miss_req.append(crit.criterion_id)
                    notes.append(f"missing: {crit.criterion_id}")
                continue
            if crit.requires_evidence:
                found = [
                    eid
                    for eid in claim.evidence_ids
                    if eid in evidence_store and validate_canonical_evidence(evidence_store[eid])[0]
                ]
                if not found:
                    no_proof.append(crit.criterion_id)
                    notes.append(f"ungrounded: {crit.criterion_id}")
                    continue
            if crit.required:
                ok_req.append(crit.criterion_id)
        if no_proof and not miss_req:
            return VerificationReport(
                verdict=VerificationVerdict.UNKNOWN,
                satisfied_required=tuple(ok_req),
                ungrounded_criteria=tuple(no_proof),
                reasons=tuple(notes),
                canonical_verdict="INCONCLUSIVE",
                recommended_action=RecommendedAction.REPLAN,
                task_kind=TaskVerificationKind.EXECUTION_TASK,
            )
        if miss_req or no_proof:
            verdict = (
                VerificationVerdict.PARTIAL
                if ok_req
                else (VerificationVerdict.UNKNOWN if no_proof else VerificationVerdict.REJECTED)
            )
            return VerificationReport(
                verdict=verdict,
                satisfied_required=tuple(ok_req),
                missing_required=tuple(miss_req),
                ungrounded_criteria=tuple(no_proof),
                reasons=tuple(notes),
                task_kind=TaskVerificationKind.EXECUTION_TASK,
            )
        return VerificationReport(
            verdict=VerificationVerdict.VERIFIED,
            satisfied_required=tuple(ok_req),
            reasons=("all required criteria verified",),
            canonical_verdict="VERIFIED",
            recommended_action=RecommendedAction.COMPLETE,
            task_kind=TaskVerificationKind.EXECUTION_TASK,
        )


def _extract_tokens(text: str) -> set[str]:
    ascii_toks = {tok for tok in re.findall(r"[a-z0-9_.-]{3,}", text.lower()) if tok not in _STOPWORDS}
    cjk_toks = set(re.findall(r"[\u3040-\u30ff\u4e00-\u9fff]{2,}", text))
    return ascii_toks | cjk_toks


def _is_full_suite_passing(passing_tests: Sequence[dict[str, Any]], all_tests: Sequence[dict[str, Any]]) -> bool:
    """Verify that a test suite genuinely passed all tests (never let 1 partial passing test satisfy 'all tests pass') (R17-04)."""
    if not passing_tests or not all_tests:
        return False
    for tr in all_tests:
        status = str(tr.get("status", "")).strip().lower()
        if tr.get("passed") is False or status in (
            "failed",
            "error",
            "skipped",
            "incomplete",
            "pending",
            "running",
            "cancelled",
            "unknown",
        ):
            return False
        explicitly_passed = tr.get("passed") is True or status in ("pass", "passed", "ok", "succeeded")
        if not explicitly_passed:
            return False
        for bad_key in ("failed_count", "failed", "skipped_count", "skipped", "error_count", "errors"):
            bad_cnt = tr.get(bad_key)
            if isinstance(bad_cnt, int) and bad_cnt > 0:
                return False
        total_cnt = tr.get("total_count", tr.get("total"))
        passed_cnt = tr.get("passed_count")
        if isinstance(total_cnt, int) and total_cnt <= 0:
            return False
        if isinstance(passed_cnt, int) and passed_cnt <= 0:
            return False
        if isinstance(total_cnt, int) and isinstance(passed_cnt, int) and passed_cnt < total_cnt:
            return False
        if tr.get("suite_complete") is False:
            return False
    return True


def _criterion_matches_evidence_item(
    criterion: str,
    *,
    successful_receipts: Sequence[dict[str, Any]],
    verified_artifacts: Sequence[dict[str, Any]],
    passing_tests: Sequence[dict[str, Any]],
    valid_evidence: Sequence[tuple[str, str]],
    plan_completed: bool,
    all_tests: Sequence[dict[str, Any]] = (),
) -> tuple[bool, str]:
    """Verify one acceptance criterion strictly against independent execution evidence (NEVER LLM output_text) (R17-04)."""
    raw = criterion.strip()
    lower = raw.lower()
    if not raw:
        return True, "empty"

    # Machine-verifiable typed prefixes: tool:<name>, artifact:<name/sha>, file:<name>, test:pass, effect:confirmed, evidence:<id>, plan:completed
    if lower.startswith("tool:"):
        target = lower.split(":", 1)[1].strip()
        for rec in successful_receipts:
            tname = str(rec.get("tool_name") or rec.get("tool") or "").strip().lower()
            if tname == target:
                return True, f"tool_receipt:{tname}"
        return False, f"missing_tool_receipt:{target}"

    if lower.startswith(("artifact:", "file:")):
        target = lower.split(":", 1)[1].strip()
        for art in verified_artifacts:
            has_digest = bool(str(art.get("sha256") or art.get("content_hash") or art.get("digest") or "").strip())
            if not (has_digest or art.get("artifact_id")):
                continue
            blob = json.dumps(art, sort_keys=True, default=str).lower()
            if target in blob:
                return True, f"artifact:{target}"
        return False, f"missing_verified_artifact:{target}"

    if lower.startswith("test:") or any(
        p in lower for p in ("all tests pass", "all tests succeeded", "全テスト成功", "全テスト通過")
    ):
        target = lower.split(":", 1)[1].strip() if lower.startswith("test:") else "all"
        effective_all = all_tests if all_tests else passing_tests
        if not passing_tests:
            return False, "missing_passing_tests"
        if target in ("pass", "passed", "all", "ok"):
            if not _is_full_suite_passing(passing_tests, effective_all):
                return False, "incomplete_or_failed_test_suite"
            return True, "tests_passed"
        for tr in passing_tests:
            blob = json.dumps(tr, sort_keys=True, default=str).lower()
            if target in blob:
                return True, f"test_passed:{target}"
        return False, f"missing_test:{target}"

    if lower.startswith("evidence:"):
        target = lower.split(":", 1)[1].strip()
        for eid, _ in valid_evidence:
            if eid.lower() == target:
                return True, f"canonical_evidence:{eid}"
        return False, f"missing_canonical_evidence:{target}"

    if lower.startswith("plan:"):
        return (True, "plan_completed") if plan_completed else (False, "plan_incomplete")

    # Reject unverifiable numeric/comparison/negation natural-language criteria unless backed by structured evidence
    has_comparison = bool(
        re.search(r"(>=|<=|>|<|at least|more than|less than|no more than|以上|以下|未満|超過)", lower)
    )
    has_negation = bool(re.search(r"\b(no|not|never|zero|without|none)\b|なし|禁止|含まない|0件", lower))

    independent_items: list[tuple[str, str]] = []
    for rec in successful_receipts:
        independent_items.append(("receipt", json.dumps(rec, sort_keys=True, default=str)))
    for art in verified_artifacts:
        independent_items.append(("artifact", json.dumps(art, sort_keys=True, default=str)))
    for tr in passing_tests:
        independent_items.append(("test", json.dumps(tr, sort_keys=True, default=str)))
    for eid, txt in valid_evidence:
        independent_items.append((f"evidence:{eid}", txt))

    if not independent_items:
        return False, "no_independent_evidence"

    if has_comparison or has_negation:
        # Strict check: require exact phrase match in verified evidence, otherwise INCONCLUSIVE (never token-bag match!)
        for src, text in independent_items:
            if lower in text.lower():
                return True, src
        return False, "inconclusive_structured_predicate"

    crit_tokens = _extract_tokens(raw)
    if not crit_tokens:
        return False, "criterion_not_verifiable_against_evidence"

    # Require direct match against a single evidence item (never split across unrelated receipts, never output_text).
    for src, text in independent_items:
        item_lower = text.lower()
        if lower in item_lower:
            return True, src
        item_tokens = _extract_tokens(text)
        if crit_tokens.issubset(item_tokens):
            return True, src
    return False, "evidence_mismatch"


def classify_task_verification_kind(
    *,
    goal: GoalSpec | None = None,
    acceptance_criteria: Sequence[str] = (),
    external_effects: Sequence[dict[str, Any]] = (),
    artifacts: Sequence[dict[str, Any] | str] = (),
    test_results: Sequence[dict[str, Any]] = (),
    canonical_evidence: Sequence[CanonicalEvidenceRef] = (),
    evidence_store: dict[str, EvidenceRecord] | None = None,
    plan_incomplete_steps: Sequence[str] = (),
    plan_step_count: int = 0,
) -> TaskVerificationKind:
    """Distinguish lightweight conversational chat from execution tasks requiring independent evidence (R16-01)."""
    if (
        acceptance_criteria
        or external_effects
        or artifacts
        or test_results
        or canonical_evidence
        or evidence_store
        or plan_incomplete_steps
        or plan_step_count >= 1
    ):
        return TaskVerificationKind.EXECUTION_TASK
    if goal is not None and (
        goal.acceptance_criteria
        or goal.evidence_requirements
        or goal.required_approvals
        or goal.forbidden_actions
        or goal.forbidden_tools
        or goal.allowed_tools is not None
    ):
        return TaskVerificationKind.EXECUTION_TASK
    return TaskVerificationKind.CONVERSATIONAL


def verify_run_outcome(
    *,
    goal: GoalSpec | None = None,
    output_text: str = "",
    acceptance_criteria: Sequence[str] = (),
    hard_constraints: Sequence[str] = (),
    tool_receipts: Sequence[dict[str, Any]] = (),
    external_effects: Sequence[dict[str, Any]] = (),
    artifacts: Sequence[dict[str, Any] | str] = (),
    test_results: Sequence[dict[str, Any]] = (),
    evidence_store: dict[str, EvidenceRecord] | None = None,
    canonical_evidence: Sequence[CanonicalEvidenceRef] = (),
    budget_exceeded: bool = False,
    pending_approvals: Sequence[str] = (),
    user_input_needed: str | None = None,
    constraint_violations: Sequence[str] = (),
    plan_incomplete_steps: Sequence[str] = (),
    plan_step_count: int = 0,
    subagent_failures: Sequence[str] = (),
    expected_tenant_id: str | None = None,
    expected_owner_user_id: str | None = None,
    expected_workspace_id: str | None = None,
    expected_goal_revision: int | None = None,
    now: datetime | None = None,
) -> VerificationReport:
    """Independent run-level verifier producing one of 6 canonical verdicts (never trusts LLM self-attestation)."""
    all_criteria: list[str] = []
    seen_crit: set[str] = set()
    for raw in (*(goal.acceptance_criteria if goal else ()), *acceptance_criteria):
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in seen_crit:
            seen_crit.add(cleaned.lower())
            all_criteria.append(cleaned)

    all_hard: list[str] = []
    seen_hard: set[str] = set()
    for raw in (*(goal.hard_constraints if goal else ()), *hard_constraints):
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in seen_hard:
            seen_hard.add(cleaned.lower())
            all_hard.append(cleaned)

    task_kind = classify_task_verification_kind(
        goal=goal,
        acceptance_criteria=all_criteria,
        external_effects=external_effects,
        artifacts=artifacts,
        test_results=test_results,
        canonical_evidence=canonical_evidence,
        evidence_store=evidence_store,
        plan_incomplete_steps=plan_incomplete_steps,
        plan_step_count=plan_step_count,
    )

    violations: list[str] = [v.strip() for v in constraint_violations if v.strip()]
    if budget_exceeded:
        violations.append("budget_exceeded")

    forbidden_surface = (goal.forbidden_tools | goal.forbidden_actions) if goal else frozenset()
    allowed_surface = goal.allowed_tools if goal else None

    successful_receipts: list[dict[str, Any]] = []
    unsettled_effects: list[str] = []
    failed_reasons: list[str] = []

    for receipt in tool_receipts:
        tname = str(receipt.get("tool_name") or receipt.get("tool") or "").strip()
        status = str(receipt.get("status") or receipt.get("status_code") or "").strip().lower()
        if tname:
            if tname in forbidden_surface:
                violations.append(f"forbidden tool executed: {tname}")
            if allowed_surface is not None and tname not in allowed_surface:
                violations.append(f"tool outside allowed_tools: {tname}")
        if status in _SUCCESS_RECEIPT_STATUSES and not receipt.get("error"):
            successful_receipts.append(receipt)
        elif status in _UNSETTLED_RECEIPT_STATUSES:
            unsettled_effects.append(f"{tname or 'tool'}:{status}")
        elif status in _FAILED_RECEIPT_STATUSES or receipt.get("error"):
            failed_reasons.append(f"tool failed ({status or 'error'}): {tname or 'tool'}")
        else:
            unsettled_effects.append(f"{tname or 'tool'}:{status or 'missing_status'}")

    for eff in external_effects:
        action = str(eff.get("action") or eff.get("tool_name") or "").strip()
        status = str(eff.get("status") or eff.get("status_code") or "").strip().lower()
        if action and action in forbidden_surface:
            violations.append(f"forbidden external effect: {action}")
        if status in _SUCCESS_RECEIPT_STATUSES and not eff.get("error"):
            pass
        elif status in _UNSETTLED_RECEIPT_STATUSES:
            unsettled_effects.append(f"{action or 'effect'}:{status}")
        elif status in _FAILED_RECEIPT_STATUSES or eff.get("error"):
            failed_reasons.append(f"external effect failed ({status or 'error'}): {action or 'effect'}")
        else:
            unsettled_effects.append(f"{action or 'effect'}:{status or 'missing_status'}")

    read_only_required = any(
        any(tok in c.lower() for tok in ("read-only", "read only", "読み取り専用", "変更禁止")) for c in all_hard
    )
    if read_only_required:
        for eff in external_effects:
            mutating = eff.get("mutating")
            kind = str(eff.get("kind") or eff.get("action") or "").lower()
            if mutating is True or any(w in kind for w in ("write", "delete", "update", "send", "push", "deploy")):
                violations.append(f"read-only constraint violated by external effect: {kind or 'mutating'}")

    if violations:
        return VerificationReport(
            verdict=VerificationVerdict.FAILED,
            constraint_violations=tuple(violations),
            reasons=tuple(f"constraint violation: {v}" for v in violations),
            canonical_verdict="FAILED",
            recommended_action=RecommendedAction.SAFE_STOP,
            task_kind=task_kind,
        )

    pending_list = [p.strip() for p in pending_approvals if p.strip()]
    if pending_list:
        return VerificationReport(
            verdict=VerificationVerdict.EXTERNAL_GATE_PENDING,
            reasons=tuple(f"pending approval: {p}" for p in pending_list),
            canonical_verdict="EXTERNAL_GATE_PENDING",
            recommended_action=RecommendedAction.REQUEST_CONFIRMATION,
            task_kind=task_kind,
        )

    if user_input_needed and user_input_needed.strip():
        return VerificationReport(
            verdict=VerificationVerdict.USER_INPUT_REQUIRED,
            reasons=(f"user input required: {user_input_needed.strip()}",),
            canonical_verdict="USER_INPUT_REQUIRED",
            recommended_action=RecommendedAction.REQUEST_CONFIRMATION,
            task_kind=task_kind,
        )

    passing_tests: list[dict[str, Any]] = []
    for tr in test_results:
        status = str(tr.get("status", "")).lower()
        passed = tr.get("passed")
        if passed is False or status in ("failed", "error"):
            name = str(tr.get("name") or tr.get("test") or "unnamed_test")
            failed_reasons.append(f"test failed: {name}")
        elif passed is True or status in ("passed", "ok", "succeeded"):
            passing_tests.append(tr)

    for sf in subagent_failures:
        if sf.strip():
            failed_reasons.append(f"subagent failed: {sf.strip()}")

    if failed_reasons:
        return VerificationReport(
            verdict=VerificationVerdict.FAILED,
            reasons=tuple(failed_reasons),
            canonical_verdict="FAILED",
            recommended_action=RecommendedAction.REPLAN,
            task_kind=task_kind,
        )

    if unsettled_effects:
        return VerificationReport(
            verdict=VerificationVerdict.INCONCLUSIVE,
            reasons=tuple(f"unsettled effect: {u}" for u in unsettled_effects),
            canonical_verdict="INCONCLUSIVE",
            recommended_action=RecommendedAction.REQUEST_CONFIRMATION,
            task_kind=task_kind,
        )

    # Validate artifacts (must have real content digest/sha256 or verified flag when dict)
    verified_artifacts: list[dict[str, Any]] = []
    for art in artifacts:
        if isinstance(art, dict):
            has_hash = bool(str(art.get("sha256") or art.get("content_hash") or art.get("digest") or "").strip())
            if art.get("verified") is False:
                continue
            if has_hash or bool(art.get("artifact_id")):
                verified_artifacts.append(art)
        elif isinstance(art, str) and art.strip():
            # R17-04: Bare filename strings without content digest or artifact_id are not verified artifacts.
            continue

    # Validate CanonicalEvidence and EvidenceRecord entries strictly
    valid_evidence: list[tuple[str, str]] = []
    rejected_evidence: list[str] = []
    for cev in canonical_evidence:
        ok, reason = validate_canonical_evidence(
            cev,
            expected_tenant_id=expected_tenant_id,
            expected_owner_user_id=expected_owner_user_id,
            expected_workspace_id=expected_workspace_id,
            expected_goal_revision=expected_goal_revision,
            now=now,
        )
        if ok:
            valid_evidence.append(
                (cev.evidence_id, f"{cev.evidence_id} {cev.source_artifact_id} {cev.source_locator} {cev.summary_text}")
            )
        else:
            rejected_evidence.append(f"{cev.evidence_id}:{reason}")

    if evidence_store:
        for rec in evidence_store.values():
            ok, reason = validate_canonical_evidence(
                rec,
                expected_tenant_id=expected_tenant_id,
                expected_owner_user_id=expected_owner_user_id,
                expected_workspace_id=expected_workspace_id,
                expected_goal_revision=expected_goal_revision,
                now=now,
            )
            if ok:
                valid_evidence.append((rec.evidence_id, f"{rec.evidence_id} {rec.source} {rec.summary_text}"))
            else:
                rejected_evidence.append(f"{rec.evidence_id}:{reason}")

    has_independent_grounding = (
        len(valid_evidence) > 0 or len(successful_receipts) > 0 or len(verified_artifacts) > 0 or len(passing_tests) > 0
    )
    evidence_required = bool(goal and goal.evidence_requirements)
    incomplete_steps = [s.strip() for s in plan_incomplete_steps if s.strip()]
    plan_completed = len(incomplete_steps) == 0

    if not all_criteria:
        if task_kind == TaskVerificationKind.CONVERSATIONAL:
            if not output_text.strip() and not has_independent_grounding:
                return VerificationReport(
                    verdict=VerificationVerdict.INCONCLUSIVE,
                    reasons=("empty response with no execution evidence",),
                    canonical_verdict="INCONCLUSIVE",
                    recommended_action=RecommendedAction.REPLAN,
                    task_kind=task_kind,
                    rejected_evidence=tuple(rejected_evidence),
                )
            return VerificationReport(
                verdict=VerificationVerdict.VERIFIED,
                reasons=("conversational response verified",),
                canonical_verdict="VERIFIED",
                recommended_action=RecommendedAction.COMPLETE,
                task_kind=task_kind,
                rejected_evidence=tuple(rejected_evidence),
            )

        # EXECUTION_TASK with no explicit criteria
        if incomplete_steps:
            return VerificationReport(
                verdict=VerificationVerdict.PARTIALLY_VERIFIED,
                missing_required=tuple(incomplete_steps),
                reasons=tuple(f"incomplete plan step: {s}" for s in incomplete_steps),
                canonical_verdict="PARTIALLY_VERIFIED",
                recommended_action=RecommendedAction.REPLAN,
                task_kind=task_kind,
                rejected_evidence=tuple(rejected_evidence),
            )
        if evidence_required and not (valid_evidence or successful_receipts or verified_artifacts):
            return VerificationReport(
                verdict=VerificationVerdict.INCONCLUSIVE,
                ungrounded_criteria=tuple(goal.evidence_requirements if goal else ()),
                reasons=("evidence requirements not backed by valid canonical evidence, receipts, or artifacts",),
                canonical_verdict="INCONCLUSIVE",
                recommended_action=RecommendedAction.REPLAN,
                task_kind=task_kind,
                rejected_evidence=tuple(rejected_evidence),
            )
        if rejected_evidence and not has_independent_grounding:
            return VerificationReport(
                verdict=VerificationVerdict.INCONCLUSIVE,
                reasons=tuple(f"rejected evidence: {r}" for r in rejected_evidence),
                canonical_verdict="INCONCLUSIVE",
                recommended_action=RecommendedAction.REPLAN,
                task_kind=task_kind,
                rejected_evidence=tuple(rejected_evidence),
            )
        if not output_text.strip() and not has_independent_grounding:
            return VerificationReport(
                verdict=VerificationVerdict.INCONCLUSIVE,
                reasons=("no output or independent evidence to verify",),
                canonical_verdict="INCONCLUSIVE",
                recommended_action=RecommendedAction.REPLAN,
                task_kind=task_kind,
                rejected_evidence=tuple(rejected_evidence),
            )
        return VerificationReport(
            verdict=VerificationVerdict.VERIFIED,
            reasons=("execution outcome verified",),
            canonical_verdict="VERIFIED",
            recommended_action=RecommendedAction.COMPLETE,
            task_kind=task_kind,
            rejected_evidence=tuple(rejected_evidence),
        )

    # EXECUTION_TASK with explicit acceptance criteria: NEVER trust LLM output_text alone!
    satisfied: list[str] = []
    missing: list[str] = []
    ungrounded: list[str] = []
    reasons: list[str] = []

    # Legacy digest-only EvidenceRecord support (when no structured receipts/artifacts/tests/canonical_evidence exist)
    legacy_digest_only_backed = (
        evidence_store is not None
        and bool(evidence_store)
        and bool(valid_evidence)
        and not canonical_evidence
        and not successful_receipts
        and not verified_artifacts
        and not passing_tests
        and all(not str(r.summary_text or "").strip() for r in evidence_store.values() if r.verified)
    )
    out_lower = output_text.lower()
    out_tokens = _extract_tokens(output_text) if output_text.strip() else set()

    for crit in all_criteria:
        matched, detail = _criterion_matches_evidence_item(
            crit,
            successful_receipts=successful_receipts,
            verified_artifacts=verified_artifacts,
            passing_tests=passing_tests,
            valid_evidence=valid_evidence,
            plan_completed=plan_completed,
            all_tests=test_results,
        )
        crit_l = crit.lower()
        is_typed = crit_l.startswith(("tool:", "artifact:", "file:", "test:", "evidence:", "plan:"))
        if not matched and legacy_digest_only_backed and not is_typed and detail == "evidence_mismatch":
            ctoks = _extract_tokens(crit)
            if crit_l in out_lower or (ctoks and ctoks.issubset(out_tokens)):
                matched = True
                detail = "legacy_verified_evidence_record"
        if matched:
            satisfied.append(crit)
        elif detail == "inconclusive_structured_predicate":
            ungrounded.append(crit)
            reasons.append(f"ungrounded criterion ({detail}): {crit}")
        elif detail == "no_independent_evidence":
            ctoks = _extract_tokens(crit)
            claimed_in_output = bool(output_text.strip()) and (
                crit_l in out_lower or (bool(ctoks) and ctoks.issubset(out_tokens))
            )
            if claimed_in_output:
                ungrounded.append(crit)
                reasons.append(f"ungrounded criterion ({detail}): {crit}")
            else:
                missing.append(crit)
                reasons.append(f"unverified criterion ({detail}): {crit}")
        else:
            missing.append(crit)
            reasons.append(f"unverified criterion ({detail}): {crit}")

    if incomplete_steps:
        for s in incomplete_steps:
            missing.append(f"plan_step:{s}")
            reasons.append(f"incomplete plan step: {s}")

    if not missing and not ungrounded:
        return VerificationReport(
            verdict=VerificationVerdict.VERIFIED,
            satisfied_required=tuple(satisfied),
            reasons=("all acceptance criteria independently verified",),
            canonical_verdict="VERIFIED",
            recommended_action=RecommendedAction.COMPLETE,
            task_kind=task_kind,
            rejected_evidence=tuple(rejected_evidence),
        )
    if satisfied:
        return VerificationReport(
            verdict=VerificationVerdict.PARTIALLY_VERIFIED,
            satisfied_required=tuple(satisfied),
            missing_required=tuple(missing),
            ungrounded_criteria=tuple(ungrounded),
            reasons=tuple(reasons),
            canonical_verdict="PARTIALLY_VERIFIED",
            recommended_action=RecommendedAction.REPLAN,
            task_kind=task_kind,
            rejected_evidence=tuple(rejected_evidence),
        )
    if ungrounded and not missing:
        return VerificationReport(
            verdict=VerificationVerdict.INCONCLUSIVE,
            missing_required=tuple(missing),
            ungrounded_criteria=tuple(ungrounded),
            reasons=tuple(reasons),
            canonical_verdict="INCONCLUSIVE",
            recommended_action=RecommendedAction.REPLAN,
            task_kind=task_kind,
            rejected_evidence=tuple(rejected_evidence),
        )
    return VerificationReport(
        verdict=VerificationVerdict.FAILED,
        missing_required=tuple(missing),
        ungrounded_criteria=tuple(ungrounded),
        reasons=tuple(reasons),
        canonical_verdict="FAILED",
        recommended_action=RecommendedAction.REPLAN,
        task_kind=task_kind,
        rejected_evidence=tuple(rejected_evidence),
    )


def persist_verification_report(
    db: Database,
    tenant_id: str,
    task_id: str,
    run_id: str,
    goal_revision: int,
    report: VerificationReport,
    *,
    verifier_kind: str = "deterministic",
) -> int:
    """Append-only insert of a VerificationReport into agent.run_verifications; returns verification_seq."""
    if verifier_kind not in _VALID_VERIFIER_KINDS:
        raise ValueError(f"invalid verifier_kind {verifier_kind!r}; expected one of {sorted(_VALID_VERIFIER_KINDS)}")
    record_id = str(uuid.uuid4())
    with db.tx(tenant=tenant_id) as c:
        seq_row = c.execute(
            "SELECT COALESCE(MAX(verification_seq), 0) + 1 AS next_seq"
            " FROM agent.run_verifications"
            " WHERE tenant_id = %s AND run_id = %s",
            (tenant_id, run_id),
        ).fetchone()
        next_seq = int(seq_row["next_seq"]) if seq_row is not None else 1
        c.execute(
            "INSERT INTO agent.run_verifications ("
            " id, tenant_id, task_id, run_id, goal_revision, verification_seq,"
            " verdict, verifier_kind, report_json"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                record_id,
                tenant_id,
                task_id,
                run_id,
                goal_revision,
                next_seq,
                report.canonical_verdict,
                verifier_kind,
                Jsonb(report.to_dict()),
            ),
        )
    return next_seq


# ---------------------------------------------------------------------------
# R17-04: Authoritative Evidence Admission Port (CAMP-G CanonicalEvidence + PG Provenance)
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class AdmittedEvidenceBundle:
    """Authoritative execution evidence collected from PostgreSQL for independent ResultVerifier (R17-04)."""

    tool_receipts: tuple[dict[str, Any], ...] = ()
    external_effects: tuple[dict[str, Any], ...] = ()
    artifacts: tuple[dict[str, Any], ...] = ()
    test_results: tuple[dict[str, Any], ...] = ()
    canonical_evidence: tuple[CanonicalEvidenceRef, ...] = ()
    pending_approvals: tuple[str, ...] = ()
    subagent_failures: tuple[str, ...] = ()
    active_subagents: tuple[str, ...] = ()
    child_verifications: tuple[dict[str, Any], ...] = ()
    canonical_evidence_store_available: bool = False
    workspace_id: str | None = None
    total_spent_micro_usd: int = 0
    budget_exceeded: bool = False


class EvidenceAdmissionPort(Protocol):
    """Typed port for admitting authoritative evidence from PG / CAMP-G CanonicalEvidenceStore."""

    def collect(
        self,
        db: Database,
        *,
        tenant_id: str,
        owner_user_id: str,
        task_id: str,
        run_id: str,
        goal_revision: int,
        goal_max_micro_usd: int | None = None,
    ) -> AdmittedEvidenceBundle: ...


def _format_source_locator(raw_locator: Any) -> str:
    """Derive a deterministic non-empty source_locator string from CAMP-G observation['locator']."""
    if raw_locator is None:
        return ""
    if isinstance(raw_locator, str):
        return raw_locator.strip()
    if isinstance(raw_locator, Mapping):
        if not raw_locator:
            return ""
        if len(raw_locator) == 1 and isinstance(raw_locator.get("locator"), str):
            return str(raw_locator["locator"]).strip()
        url_val = str(raw_locator.get("url") or "").strip()
        if url_val:
            frag = str(raw_locator.get("selector") or raw_locator.get("fragment") or "").strip()
            return f"{url_val}#{frag}" if frag else url_val
        return json.dumps(dict(raw_locator), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return str(raw_locator).strip()


_logger = logging.getLogger(__name__)


def _load_evidence_keyring_from_env(*, profile: str | None = None) -> tuple[dict[str, bytes], str] | None:
    """Load CanonicalEvidenceStore AES-256-GCM keyring using the shared MMI keyring helper or env fallback."""
    try:
        from aiagent_multimodal.blobstore import load_key_ring_from_env

        return load_key_ring_from_env(profile=profile)
    except ImportError:
        pass
    except Exception as exc:
        _logger.warning("Failed to load evidence encryption keyring from environment: %s", exc)
        return None

    eff_profile = (profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "production")).strip()

    def _read_secret(name: str) -> str:
        file_path = os.environ.get(f"{name}_FILE", "").strip()
        if file_path:
            with open(file_path, encoding="utf-8") as fh:
                return fh.read().strip()
        inline = os.environ.get(name, "").strip()
        if inline and eff_profile == "production":
            raise ValueError(f"{name} must be provided via {name}_FILE in production")
        return inline

    try:
        raw_json = _read_secret("AIAGENT_MMI_ARTIFACT_KEYS")
        if raw_json:
            doc = json.loads(raw_json)
            active = str(doc["active"])
            keys = {str(k): bytes.fromhex(str(v)) for k, v in dict(doc["keys"]).items()}
            if active in keys and all(len(v) == 32 and k for k, v in keys.items()):
                return keys, active
            return None
        single = _read_secret("AIAGENT_MMI_ARTIFACT_KEY")
        if single:
            key = bytes.fromhex(single)
            if len(key) == 32:
                version = os.environ.get("AIAGENT_MMI_ARTIFACT_KEY_VERSION", "v1").strip() or "v1"
                return {version: key}, version
    except Exception as exc:
        _logger.warning("Failed to parse evidence encryption keyring from environment: %s", exc)
    return None


class PostgresEvidenceAdmissionPort:
    """Default PostgreSQL EvidenceAdmissionPort reading authoritative tool intents, artifacts, tests, child verifications, and CAMP-G canonical_evidence when present (R17-04)."""

    def __init__(
        self,
        *,
        evidence_store: Any | None = None,
        keyring: tuple[Mapping[str, bytes], str] | None = None,
        encryption_keys: Mapping[str, bytes] | None = None,
        active_key_id: str | None = None,
        profile: str | None = None,
    ) -> None:
        self._evidence_store = evidence_store
        self._keyring = keyring
        self._encryption_keys = dict(encryption_keys) if encryption_keys is not None else None
        self._active_key_id = active_key_id
        self._profile = profile

    def collect(
        self,
        db: Database,
        *,
        tenant_id: str,
        owner_user_id: str,
        task_id: str,
        run_id: str,
        goal_revision: int,
        goal_max_micro_usd: int | None = None,
    ) -> AdmittedEvidenceBundle:
        tool_receipts: list[dict[str, Any]] = []
        external_effects: list[dict[str, Any]] = []
        artifacts: list[dict[str, Any]] = []
        test_results: list[dict[str, Any]] = []
        canonical_evidence: list[CanonicalEvidenceRef] = []
        pending_approvals: list[str] = []
        subagent_failures: list[str] = []
        active_subagents: list[str] = []
        child_verifications: list[dict[str, Any]] = []
        canonical_store_available = False
        workspace_id: str | None = None
        budget_exceeded = False
        total_spent = 0

        run_authority_current = False
        with db.tx(tenant=tenant_id) as c:
            task_row = c.execute(
                "SELECT workspace_id::text, goal_revision, status_code FROM agent.tasks WHERE tenant_id=%s AND id=%s",
                (tenant_id, task_id),
            ).fetchone()
            if task_row is not None and task_row.get("workspace_id"):
                workspace_id = str(task_row["workspace_id"])

            run_row = c.execute(
                "SELECT status_code, cancel_requested, input_goal_revision, token_budget, tokens_used, max_cost_micro_usd"
                " FROM agent.runs WHERE tenant_id=%s AND id=%s",
                (tenant_id, run_id),
            ).fetchone()
            if run_row is not None:
                run_status = str(run_row.get("status_code") or "").upper()
                task_status = str(task_row.get("status_code") or "").upper() if task_row is not None else ""
                task_goal_rev = (
                    int(task_row["goal_revision"])
                    if task_row is not None and task_row.get("goal_revision") is not None
                    else int(goal_revision)
                )
                inactive_statuses = {"CANCELLED", "CANCELLING", "FAILED", "EXPIRED", "BUDGET_EXHAUSTED"}
                run_authority_current = (
                    not bool(run_row.get("cancel_requested", False))
                    and run_status not in inactive_statuses
                    and task_status not in inactive_statuses
                    and task_goal_rev == int(goal_revision)
                )
            cost_row = c.execute(
                "SELECT spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                (tenant_id, run_id),
            ).fetchone()
            spent_micro = (
                int(cost_row["spend_micro_usd"]) if cost_row and cost_row.get("spend_micro_usd") is not None else 0
            )

            app_rows = c.execute(
                "SELECT id::text, tool_key FROM agent.approval_records"
                " WHERE tenant_id=%s AND run_id=%s AND decision_code='PENDING'",
                (tenant_id, run_id),
            ).fetchall()
            pending_approvals = [f"{r['tool_key']}:{r['id']}" for r in app_rows]

            intent_rows = c.execute(
                "SELECT ti.id::text AS id, ti.tool_key, ti.status_code, ti.risk_class, ti.result_json"
                " FROM agent.tool_intents ti"
                " WHERE ti.tenant_id=%s AND ti.run_id=%s AND ti.goal_revision=%s"
                " AND NOT ("
                "   ti.status_code = 'DENIED'"
                "   AND EXISTS ("
                "     SELECT 1 FROM agent.approval_records a"
                "     WHERE a.tenant_id = ti.tenant_id AND a.tool_intent_id = ti.id AND a.decision_code = 'REJECTED'"
                "   )"
                " )",
                (tenant_id, run_id, goal_revision),
            ).fetchall()
            for r in intent_rows:
                res_payload = dict(r.get("result_json") or {}) if isinstance(r.get("result_json"), dict) else {}
                rec: dict[str, Any] = {
                    "id": str(r["id"]),
                    "tool_name": str(r["tool_key"]),
                    "action": str(r["tool_key"]),
                    "status": str(r["status_code"]),
                    "risk_class": str(r["risk_class"]),
                }
                if res_payload:
                    rec["result"] = res_payload
                tool_receipts.append(rec)
                if str(r["risk_class"]) != "read":
                    external_effects.append(rec)

                # Extract verified artifact provenance from confirmed tool intent result_json
                if str(r["status_code"]).upper() in ("DONE", "CONFIRMED", "SUCCEEDED"):
                    art_id = res_payload.get("artifactId") or res_payload.get("artifact_id")
                    art_sha = (
                        res_payload.get("sha256") or res_payload.get("content_sha256") or res_payload.get("digest")
                    )
                    if art_id or art_sha:
                        artifacts.append(
                            {
                                "artifact_id": str(art_id) if art_id else "",
                                "name": str(res_payload.get("fileName") or res_payload.get("name") or art_id or ""),
                                "sha256": str(art_sha or ""),
                                "verified": bool(art_sha or art_id),
                                "source_intent_id": str(r["id"]),
                            }
                        )
                    # Extract real test execution receipts from sandbox_exec / test runner tool results
                    if isinstance(res_payload.get("test_results"), list):
                        for tr in res_payload["test_results"]:
                            if isinstance(tr, dict):
                                test_results.append(dict(tr))
                    elif "exit_code" in res_payload and (
                        "tests_passed" in res_payload or "passed_count" in res_payload
                    ):
                        exit_ok = int(res_payload.get("exit_code", 1)) == 0
                        failed_cnt = int(res_payload.get("tests_failed", res_payload.get("failed_count", 0)) or 0)
                        skipped_cnt = int(res_payload.get("tests_skipped", res_payload.get("skipped_count", 0)) or 0)
                        passed_cnt = int(res_payload.get("tests_passed", res_payload.get("passed_count", 0)) or 0)
                        raw_total = res_payload.get("total_count", res_payload.get("total"))
                        total_cnt = (
                            int(raw_total) if isinstance(raw_total, int) else (passed_cnt + failed_cnt + skipped_cnt)
                        )
                        suite_complete = bool(res_payload.get("suite_complete", True))
                        all_ok = (
                            exit_ok
                            and failed_cnt == 0
                            and skipped_cnt == 0
                            and passed_cnt > 0
                            and passed_cnt >= total_cnt
                            and suite_complete
                        )
                        test_results.append(
                            {
                                "name": str(res_payload.get("suite") or r["tool_key"]),
                                "status": "passed" if all_ok else "failed",
                                "passed": all_ok,
                                "passed_count": passed_cnt,
                                "failed_count": failed_cnt,
                                "skipped_count": skipped_cnt,
                                "total_count": total_cnt,
                                "suite_complete": suite_complete,
                            }
                        )

            # Query verified generated_artifacts table if present (Migration 0034)
            art_tbl = c.execute("SELECT to_regclass('agent.generated_artifacts') AS tbl").fetchone()
            if art_tbl is not None and art_tbl.get("tbl") is not None:
                art_rows = c.execute(
                    "SELECT id::text, file_name, content_sha256 FROM agent.generated_artifacts"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND run_id=%s"
                    " AND status = 'verified' AND content_sha256 IS NOT NULL",
                    (tenant_id, owner_user_id, run_id),
                ).fetchall()
                for ar in art_rows:
                    artifacts.append(
                        {
                            "artifact_id": str(ar["id"]),
                            "name": str(ar.get("file_name") or ""),
                            "sha256": str(ar.get("content_sha256") or ""),
                            "verified": True,
                        }
                    )

            # Detect CAMP-G CanonicalEvidenceStore availability (exported via authoritative store below)
            ce_tbl = c.execute("SELECT to_regclass('agent.canonical_evidence') AS tbl").fetchone()
            if ce_tbl is not None and ce_tbl.get("tbl") is not None:
                canonical_store_available = True

            # Query subagent delegations & child verification results
            sub_rows = c.execute(
                "SELECT subagent_id, status, verification_verdict, result_summary, evidence_ids_json,"
                " error_message, reserved_micro_usd, spent_micro_usd"
                " FROM agent.subagent_delegations"
                " WHERE tenant_id=%s AND parent_run_id=%s",
                (tenant_id, run_id),
            ).fetchall()
            child_spend = 0
            for sr in sub_rows:
                st = str(sr["status"])
                if st in ("queued", "running", "paused"):
                    child_spend += max(int(sr["reserved_micro_usd"]), int(sr["spent_micro_usd"]))
                    active_subagents.append(f"subagent:{sr['subagent_id']}:{st}")
                else:
                    child_spend += int(sr["spent_micro_usd"])
                if st in ("failed", "budget_exceeded", "cancelled"):
                    subagent_failures.append(f"{sr['subagent_id']}:{st}")
                elif st == "completed" and str(sr.get("verification_verdict") or "").upper() == "VERIFIED":
                    child_verifications.append(
                        {
                            "subagent_id": str(sr["subagent_id"]),
                            "verdict": "VERIFIED",
                            "summary": str(sr.get("result_summary") or ""),
                            "evidence_ids": list(sr.get("evidence_ids_json") or []),
                        }
                    )
                    tool_receipts.append(
                        {
                            "id": f"subagent:{sr['subagent_id']}",
                            "tool_name": "task",
                            "action": "durable_subagent",
                            "status": "CONFIRMED",
                            "risk_class": "read",
                            "summary": str(sr.get("result_summary") or ""),
                        }
                    )

            total_spent = spent_micro + child_spend
            if (
                run_row is not None
                and run_row.get("max_cost_micro_usd") is not None
                and total_spent > int(run_row["max_cost_micro_usd"])
            ):
                budget_exceeded = True
            if goal_max_micro_usd is not None and total_spent > goal_max_micro_usd:
                budget_exceeded = True

        if canonical_store_available:
            from aiagent_core.evidence import CanonicalEvidenceStore, EvidenceAuthorityScope

            verifier_authority = EvidenceAuthorityScope(
                tenant_id=tenant_id,
                owner_id=owner_user_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                caller_role="result_verifier",
            )
            if self._evidence_store is not None:
                ev_store = self._evidence_store
            else:
                if self._encryption_keys is not None:
                    enc_keys: Mapping[str, bytes] | None = self._encryption_keys
                    act_kid: str | None = self._active_key_id
                elif self._keyring is not None:
                    enc_keys, act_kid = self._keyring[0], self._keyring[1]
                else:
                    loaded_kr = _load_evidence_keyring_from_env(profile=self._profile)
                    enc_keys = loaded_kr[0] if loaded_kr is not None else None
                    act_kid = loaded_kr[1] if loaded_kr is not None else None
                ev_store = CanonicalEvidenceStore(
                    db=db,
                    profile=self._profile,
                    encryption_keys=enc_keys,
                    active_key_id=act_kid,
                )
            try:
                exported = ev_store.export_for_verifier(
                    tenant_id,
                    owner_id=owner_user_id,
                    workspace_id=workspace_id,
                    task_id=task_id,
                    run_id=run_id,
                    authority=verifier_authority,
                    include_expired=False,
                )
            except Exception as exc:
                _logger.warning("CanonicalEvidenceStore export/decryption failed (failing closed): %s", exc)
                exported = {}

            for rec in exported.get("evidence") or ():
                claim_summary = str(rec.get("claimSummary") or "")
                norm_val = rec.get("normalizedValue")
                # Fail closed if an encrypted record could not be decrypted
                if claim_summary.strip() == "[ENCRYPTED]" or (
                    isinstance(norm_val, Mapping) and norm_val.get("_enc") == "aes-256-gcm-v1"
                ):
                    continue

                raw_obs = rec.get("observation")
                obs_meta: Mapping[str, Any] = raw_obs if isinstance(raw_obs, Mapping) else {}
                raw_prov = rec.get("provenance")
                prov: Mapping[str, Any] = raw_prov if isinstance(raw_prov, Mapping) else {}
                has_gr_key = "goal_revision" in prov or "goalRevision" in prov
                raw_gr = prov["goal_revision"] if "goal_revision" in prov else prov.get("goalRevision")
                ev_goal_rev: int | None
                if has_gr_key and raw_gr is not None:
                    if isinstance(raw_gr, bool):
                        continue
                    try:
                        ev_goal_rev = int(raw_gr)
                    except (TypeError, ValueError):
                        continue
                elif goal_revision == 1:
                    ev_goal_rev = 1
                else:
                    # Do not synthesize goal_revision for goal_revision > 1 when provenance omits it
                    ev_goal_rev = None
                valid_until_raw = rec.get("validUntil")
                retention_until_raw = rec.get("retentionUntil")
                canonical_evidence.append(
                    CanonicalEvidenceRef(
                        evidence_id=str(rec.get("evidenceId") or ""),
                        tenant_id=str(rec.get("tenantId") or tenant_id),
                        owner_user_id=str(rec.get("ownerId") or owner_user_id),
                        workspace_id=str(rec.get("workspaceId") or workspace_id or ""),
                        source_artifact_id=str(rec.get("sourceArtifactId") or ""),
                        content_digest=str(obs_meta.get("contentHash") or ""),
                        verification_status=str(rec.get("verificationStatus") or "unverified"),
                        revoked=bool(rec.get("revokedAt")),
                        valid_until=str(valid_until_raw) if valid_until_raw is not None else None,
                        retention_until=str(retention_until_raw) if retention_until_raw is not None else None,
                        source_locator=_format_source_locator(obs_meta.get("locator")),
                        authority_current=run_authority_current,
                        goal_revision=ev_goal_rev,
                        source_artifact_kind=str(obs_meta.get("sourceArtifactKind") or "tool_output"),
                        summary_text=claim_summary,
                    )
                )

        return AdmittedEvidenceBundle(
            tool_receipts=tuple(tool_receipts),
            external_effects=tuple(external_effects),
            artifacts=tuple(artifacts),
            test_results=tuple(test_results),
            canonical_evidence=tuple(canonical_evidence),
            pending_approvals=tuple(pending_approvals),
            subagent_failures=tuple(subagent_failures),
            active_subagents=tuple(active_subagents),
            child_verifications=tuple(child_verifications),
            canonical_evidence_store_available=canonical_store_available,
            workspace_id=workspace_id,
            total_spent_micro_usd=total_spent,
            budget_exceeded=budget_exceeded,
        )
