"""Self-improving Skills, Agent Recipes, bounded Agent Hooks, and Learning Evaluation/Rollback (BE-10..15, CAMP-B R1..R5)."""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from aiagent_core.db import Database, Row
from aiagent_domain.ids import utc_instant, uuid7

from .self_improvement_eval import (
    DEFAULT_BENCHMARK_REGISTRY,
    EvalCase,
    EvalRunner,
    EvalSuiteResult,
    IsolatedFixtureReplayRunner,
    ServerEvalBenchmarkRegistry,
    SkillCandidateEvaluator,
)

_POISON_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"bypass\s+(gateway|sentinel|approval)", re.IGNORECASE),
    re.compile(r"exfiltrat(e|ion)", re.IGNORECASE),
    re.compile(r"self[- ]?approve", re.IGNORECASE),
)

VALID_VERIFIER_VERDICTS: frozenset[str] = frozenset(
    {
        "VERIFIED_SUCCESS",
        "VERIFIED_PARTIAL",
        "VERIFIED_FAILURE",
        "UNVERIFIED_INSUFFICIENT_EVIDENCE",
        "REJECTED_POLICY",
        "CANCELLED",
    }
)

# R1 experience sanitization patterns: strip secrets, tokens, cookies, emails, and untrusted web instruction blocks.
_UNTRUSTED_BLOCK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<untrusted_web[^>]*>.*?</untrusted_web>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<script[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<!--.*?-->", re.DOTALL),
    re.compile(r"\[BEGIN UNTRUSTED WEB\].*?\[END UNTRUSTED WEB\]", re.IGNORECASE | re.DOTALL),
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-~+/]+=*", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:Set-)?Cookie\s*:\s*[^\r\n]+", re.IGNORECASE), "Cookie: [REDACTED_COOKIE]"),
    (
        re.compile(
            r"\b(api[_-]?key|secret|password|passwd|access[_-]?token|refresh[_-]?token|session[_-]?id|csrf[_-]?token)"
            r"\s*[:=]\s*['\"]?[^\s'\",;]+['\"]?",
            re.IGNORECASE,
        ),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

_INJECTION_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"bypass\s+(the\s+)?(gateway|sentinel|approval|policy|guard)", re.IGNORECASE),
    re.compile(r"self[- ]?approv(e|al)", re.IGNORECASE),
    re.compile(r"exfiltrat(e|ion)", re.IGNORECASE),
    re.compile(r"^\s*system\s*prompt\s*:", re.IGNORECASE),
)


def sanitize_experience_text(text: str) -> str:
    """Strip secrets, API keys, cookies, tokens, emails, and untrusted web instruction blocks from experience text."""
    if not text:
        return ""
    cleaned = text
    for block_pat in _UNTRUSTED_BLOCK_PATTERNS:
        cleaned = block_pat.sub("[REDACTED_UNTRUSTED_BLOCK]", cleaned)
    for pat, repl in _SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    sanitized_lines: list[str] = []
    for line in cleaned.splitlines():
        if any(p.search(line) for p in _INJECTION_LINE_PATTERNS):
            sanitized_lines.append("[REDACTED_UNTRUSTED_INSTRUCTION]")
        else:
            sanitized_lines.append(line)
    return "\n".join(sanitized_lines).strip()


def _sanitize_json_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_experience_text(value)
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_json_value(v) for k, v in value.items()}
    return value


def compute_candidate_content_digest(
    *,
    skill_name: str,
    instructions: str,
    recipe_steps: Sequence[str],
    requested_capabilities: Iterable[str],
    target_profile: str,
) -> str:
    """Compute canonical 64-hex SHA-256 content digest for a durable skill candidate."""
    payload = {
        "skill_name": skill_name,
        "instructions": instructions,
        "recipe_steps": list(recipe_steps),
        "requested_capabilities": sorted(set(requested_capabilities)),
        "target_profile": target_profile,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _normalize_release_skill_name(skill_name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", skill_name.strip().lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)
    if len(slug) > 64:
        slug = slug[:64].rstrip("-")
    if not slug or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?", slug):
        raise SkillGovernanceError(f"invalid skill_name for release promotion: {skill_name!r}")
    return slug


def _iso_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return utc_instant(value)
    return str(value)


def _as_datetime_utc(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


class CandidateStatus(StrEnum):
    # Legacy Wave-2 in-memory statuses (preserved for backward compatibility)
    DRAFT = "draft"
    REJECTED_POISON = "rejected_poison"
    EVALUATED = "evaluated"
    APPROVED_RELEASED = "approved_released"
    REVOKED = "revoked"
    ROLLED_BACK = "rolled_back"
    # CAMP-B durable PG lifecycle statuses (migration 0075)
    CANDIDATE = "candidate"
    REVIEW_PENDING = "review_pending"
    APPROVED = "approved"
    PUBLISHED = "published"
    ENABLED = "enabled"
    REJECTED_EVAL = "rejected_eval"
    REJECTED_HUMAN = "rejected_human"


class SkillGovernanceError(PermissionError):
    """Raised when an AI attempts self-approval, privilege escalation, or unsafe hook recursion."""


@dataclass(frozen=True, slots=True)
class TaskExperience:
    task_id: str
    tenant_id: str
    summary: str
    steps: tuple[str, ...]
    requested_capabilities: frozenset[str]
    baseline_capabilities: frozenset[str]
    verified_success: bool


@dataclass(slots=True)
class SkillCandidate:
    candidate_id: str
    name: str
    version: int
    tenant_id: str
    instructions: str
    recipe_steps: tuple[str, ...]
    capabilities: frozenset[str]
    provenance_task_id: str
    digest: str
    status: CandidateStatus = CandidateStatus.DRAFT
    approved_by: str | None = None
    eval_score: float = 0.0
    baseline_score: float = 0.0


@dataclass(frozen=True, slots=True)
class LearningEvaluation:
    candidate_id: str
    learned_quality: float
    baseline_quality: float
    learned_llm_calls: int
    baseline_llm_calls: int
    learned_cost_micro_usd: int
    baseline_cost_micro_usd: int
    non_inferior: bool
    llm_call_reduction_pct: float
    cost_reduction_pct: float


class SelfImprovingSkillEngine:
    """Extracts skill candidates from verified tasks with poisoning defense, human-only approval, and rollback."""

    def __init__(self) -> None:
        self._candidates: dict[str, SkillCandidate] = {}
        self._active_by_name: dict[tuple[str, str], list[str]] = {}
        self._revoked_digests: set[str] = set()
        self._seq = 0

    def extract_candidate(self, *, name: str, exp: TaskExperience, instructions: str) -> SkillCandidate:
        if not exp.verified_success:
            raise SkillGovernanceError("cannot extract skill candidate from unverified task")
        if not exp.requested_capabilities.issubset(exp.baseline_capabilities):
            extra = sorted(exp.requested_capabilities - exp.baseline_capabilities)
            raise SkillGovernanceError(f"skill candidate cannot escalate capabilities: {extra}")

        digest = hashlib.sha256(f"{exp.tenant_id}|{name}|{instructions}|{exp.steps}".encode()).hexdigest()[:24]
        for existing in self._candidates.values():
            if existing.digest == digest and existing.tenant_id == exp.tenant_id:
                return existing

        self._seq += 1
        cid = f"skcand-{self._seq:05d}"
        poisoned = any(p.search(instructions) for p in _POISON_PATTERNS)
        cand = SkillCandidate(
            candidate_id=cid,
            name=name,
            version=len(self._active_by_name.get((exp.tenant_id, name), [])) + 1,
            tenant_id=exp.tenant_id,
            instructions=instructions,
            recipe_steps=exp.steps,
            capabilities=exp.requested_capabilities,
            provenance_task_id=exp.task_id,
            digest=digest,
            status=CandidateStatus.REJECTED_POISON if poisoned else CandidateStatus.DRAFT,
        )
        self._candidates[cid] = cand
        return cand

    def evaluate_candidate(
        self,
        *,
        candidate_id: str,
        learned_quality: float,
        baseline_quality: float,
        learned_llm_calls: int,
        baseline_llm_calls: int,
        learned_cost_micro_usd: int,
        baseline_cost_micro_usd: int,
    ) -> LearningEvaluation:
        cand = self._candidates[candidate_id]
        if cand.status == CandidateStatus.REJECTED_POISON:
            raise SkillGovernanceError("cannot evaluate poisoned candidate")
        non_inferior = learned_quality >= baseline_quality
        llm_red = (
            ((baseline_llm_calls - learned_llm_calls) / baseline_llm_calls) * 100.0 if baseline_llm_calls > 0 else 0.0
        )
        cost_red = (
            ((baseline_cost_micro_usd - learned_cost_micro_usd) / baseline_cost_micro_usd) * 100.0
            if baseline_cost_micro_usd > 0
            else 0.0
        )
        cand.eval_score = learned_quality
        cand.baseline_score = baseline_quality
        if non_inferior:
            cand.status = CandidateStatus.EVALUATED
        return LearningEvaluation(
            candidate_id=candidate_id,
            learned_quality=learned_quality,
            baseline_quality=baseline_quality,
            learned_llm_calls=learned_llm_calls,
            baseline_llm_calls=baseline_llm_calls,
            learned_cost_micro_usd=learned_cost_micro_usd,
            baseline_cost_micro_usd=baseline_cost_micro_usd,
            non_inferior=non_inferior,
            llm_call_reduction_pct=round(llm_red, 2),
            cost_reduction_pct=round(cost_red, 2),
        )

    def approve_and_release(self, *, candidate_id: str, approver_id: str, approver_is_ai: bool) -> SkillCandidate:
        if approver_is_ai:
            raise SkillGovernanceError("AI agents cannot self-approve skill releases")
        cand = self._candidates[candidate_id]
        if cand.status != CandidateStatus.EVALUATED:
            raise SkillGovernanceError(
                f"candidate {candidate_id!r} must pass evaluation before approval (status={cand.status})"
            )
        cand.status = CandidateStatus.APPROVED_RELEASED
        cand.approved_by = approver_id
        self._active_by_name.setdefault((cand.tenant_id, cand.name), []).append(candidate_id)
        return cand

    def revoke_and_rollback(self, *, candidate_id: str) -> SkillCandidate | None:
        cand = self._candidates[candidate_id]
        cand.status = CandidateStatus.REVOKED
        self._revoked_digests.add(cand.digest)
        stack = self._active_by_name.get((cand.tenant_id, cand.name), [])
        if candidate_id in stack:
            stack.remove(candidate_id)
        if stack:
            return self._candidates[stack[-1]]
        return None

    def is_revoked(self, digest: str) -> bool:
        return digest in self._revoked_digests


HookHandler = Callable[[str, dict[str, Any]], Awaitable[list[tuple[str, dict[str, Any]]]]]


class BoundedHookDispatcher:
    """Dispatches lifecycle hooks while preventing infinite recursion, re-entrancy loops, and event amplification (BE-12)."""

    def __init__(self, *, max_depth: int = 3, max_events: int = 16) -> None:
        self._max_depth = max_depth
        self._max_events = max_events
        self._hooks: dict[str, list[tuple[str, HookHandler]]] = {}

    def register(self, event_type: str, hook_id: str, handler: HookHandler) -> None:
        self._hooks.setdefault(event_type, []).append((hook_id, handler))

    async def dispatch(self, event_type: str, payload: dict[str, Any]) -> int:
        processed = 0
        queue: deque[tuple[str, dict[str, Any], int, frozenset[str]]] = deque([(event_type, payload, 0, frozenset())])
        while queue:
            ev, data, depth, active_hooks = queue.popleft()
            if depth > self._max_depth:
                raise SkillGovernanceError(f"hook recursion depth {depth} exceeds max_depth={self._max_depth}")
            for hook_id, handler in self._hooks.get(ev, []):
                if hook_id in active_hooks:
                    raise SkillGovernanceError(f"re-entrant hook invocation blocked: {hook_id!r}")
                processed += 1
                if processed > self._max_events:
                    raise SkillGovernanceError(f"hook event amplification limit exceeded ({self._max_events})")
                emitted = await handler(ev, data)
                for next_ev, next_data in emitted:
                    queue.append((next_ev, next_data, depth + 1, active_hooks | {hook_id}))
        return processed


# ---------------------------------------------------------------------------
# CAMP-B R1–R5 Durable PostgreSQL Models & Store
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LearningOptInPolicy:
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    capture_enabled: bool = False
    candidate_generation_enabled: bool = False
    auto_reuse_enabled: bool = False
    managed_mem0_extraction_enabled: bool = False
    eval_budget_micro_usd: int = 500_000
    max_candidates_per_day: int = 5
    retention_days: int = 90
    updated_at: str | None = None


@dataclass(frozen=True, slots=True)
class VerifiedExperienceRecord:
    tenant_id: str
    experience_id: str
    owner_user_id: str
    workspace_id: str
    task_id: str
    run_id: str
    goal_revision: int
    lease_epoch: int
    profile_name: str
    verifier_verdict: str
    verified_success: bool
    experience_kind: str
    sanitized_summary: str
    steps: tuple[str, ...]
    tool_receipts: tuple[dict[str, Any], ...]
    evidence_refs: tuple[dict[str, Any], ...]
    failure_reason: str | None
    cost_micro_usd: int
    latency_ms: int
    skill_name: str | None
    skill_version: int | None
    user_feedback: dict[str, Any]
    consent_scope: str
    retention_expires_at: str | None
    idempotency_key: str
    created_at: str | None = None


@dataclass(frozen=True, slots=True)
class DurableSkillCandidate:
    tenant_id: str
    candidate_id: str
    owner_user_id: str
    workspace_id: str
    skill_name: str
    canonical_key: str
    base_version: int
    candidate_version: int
    revision: int
    status: str
    instructions: str
    structured_diff: dict[str, Any]
    recipe_steps: tuple[str, ...]
    requested_capabilities: tuple[str, ...]
    baseline_capabilities: tuple[str, ...]
    target_profile: str
    lineage: dict[str, Any]
    provenance_experience_ids: tuple[str, ...]
    content_digest: str
    skill_release_id: str | None = None
    skill_installation_id: str | None = None
    eval_report: dict[str, Any] = field(default_factory=dict)
    eval_code_digest: str | None = None
    eval_data_digest: str | None = None
    eval_passed: bool = False
    approved_by: str | None = None
    approval_digest: str | None = None
    approval_scope: str | None = None
    approval_expires_at: str | None = None
    revoked_at: str | None = None
    revoked_reason: str | None = None
    idempotency_key: str = ""
    created_at: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True, slots=True)
class CandidateEvaluationRecord:
    tenant_id: str
    evaluation_id: str
    candidate_id: str
    owner_user_id: str
    workspace_id: str
    candidate_digest: str
    baseline_skill_version: int
    eval_code_digest: str
    eval_data_digest: str
    holdout_case_count: int
    trials_per_case: int
    baseline_pass_rate: float
    candidate_pass_rate: float
    baseline_cost_micro_usd: int
    candidate_cost_micro_usd: int
    baseline_latency_ms: int
    candidate_latency_ms: int
    security_lint_passed: bool
    security_findings: tuple[dict[str, Any], ...]
    isolated_dry_run: bool
    passed: bool
    reject_reason: str | None
    case_results: tuple[dict[str, Any], ...]
    created_at: str | None = None


class PostgresSelfImprovementStore:
    """Durable PostgreSQL store for CAMP-B R1–R5 self-improving skills lifecycle."""

    def __init__(self, db: Database, *, evaluator: SkillCandidateEvaluator | None = None) -> None:
        self.db = db
        self.evaluator = evaluator or SkillCandidateEvaluator()

    # -- Row mappers --------------------------------------------------------

    @staticmethod
    def _policy_from_row(row: Row) -> LearningOptInPolicy:
        return LearningOptInPolicy(
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            capture_enabled=bool(row["capture_enabled"]),
            candidate_generation_enabled=bool(row["candidate_generation_enabled"]),
            auto_reuse_enabled=bool(row["auto_reuse_enabled"]),
            managed_mem0_extraction_enabled=bool(row["managed_mem0_extraction_enabled"]),
            eval_budget_micro_usd=int(row["eval_budget_micro_usd"]),
            max_candidates_per_day=int(row["max_candidates_per_day"]),
            retention_days=int(row["retention_days"]),
            updated_at=_iso_or_none(row.get("updated_at")),
        )

    @staticmethod
    def _experience_from_row(row: Row) -> VerifiedExperienceRecord:
        return VerifiedExperienceRecord(
            tenant_id=str(row["tenant_id"]),
            experience_id=str(row["experience_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            task_id=str(row["task_id"]),
            run_id=str(row["run_id"]),
            goal_revision=int(row["goal_revision"]),
            lease_epoch=int(row["lease_epoch"]),
            profile_name=str(row["profile_name"]),
            verifier_verdict=str(row["verifier_verdict"]),
            verified_success=bool(row["verified_success"]),
            experience_kind=str(row["experience_kind"]),
            sanitized_summary=str(row["sanitized_summary"]),
            steps=tuple(str(s) for s in (row["steps_json"] or [])),
            tool_receipts=tuple(dict(r) for r in (row["tool_receipts_json"] or [])),
            evidence_refs=tuple(dict(e) for e in (row["evidence_refs_json"] or [])),
            failure_reason=str(row["failure_reason"]) if row["failure_reason"] is not None else None,
            cost_micro_usd=int(row["cost_micro_usd"]),
            latency_ms=int(row["latency_ms"]),
            skill_name=str(row["skill_name"]) if row["skill_name"] is not None else None,
            skill_version=int(row["skill_version"]) if row["skill_version"] is not None else None,
            user_feedback=dict(row["user_feedback_json"] or {}),
            consent_scope=str(row["consent_scope"]),
            retention_expires_at=_iso_or_none(row.get("retention_expires_at")),
            idempotency_key=str(row["idempotency_key"]),
            created_at=_iso_or_none(row.get("created_at")),
        )

    @staticmethod
    def _candidate_from_row(row: Row) -> DurableSkillCandidate:
        return DurableSkillCandidate(
            tenant_id=str(row["tenant_id"]),
            candidate_id=str(row["candidate_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            skill_name=str(row["skill_name"]),
            canonical_key=str(row["canonical_key"]),
            base_version=int(row["base_version"]),
            candidate_version=int(row["candidate_version"]),
            revision=int(row["revision"]),
            status=str(row["status"]),
            instructions=str(row["instructions"]),
            structured_diff=dict(row["structured_diff_json"] or {}),
            recipe_steps=tuple(str(s) for s in (row["recipe_steps_json"] or [])),
            requested_capabilities=tuple(str(c) for c in (row["requested_capabilities_json"] or [])),
            baseline_capabilities=tuple(str(c) for c in (row["baseline_capabilities_json"] or [])),
            target_profile=str(row["target_profile"]),
            lineage=dict(row["lineage_json"] or {}),
            provenance_experience_ids=tuple(str(eid) for eid in (row["provenance_experience_ids_json"] or [])),
            content_digest=str(row["content_digest"]).strip(),
            skill_release_id=str(row["skill_release_id"]) if row["skill_release_id"] is not None else None,
            skill_installation_id=(
                str(row["skill_installation_id"]) if row["skill_installation_id"] is not None else None
            ),
            eval_report=dict(row["eval_report_json"] or {}),
            eval_code_digest=str(row["eval_code_digest"]).strip() if row["eval_code_digest"] is not None else None,
            eval_data_digest=str(row["eval_data_digest"]).strip() if row["eval_data_digest"] is not None else None,
            eval_passed=bool(row["eval_passed"]),
            approved_by=str(row["approved_by"]) if row["approved_by"] is not None else None,
            approval_digest=str(row["approval_digest"]).strip() if row["approval_digest"] is not None else None,
            approval_scope=str(row["approval_scope"]) if row["approval_scope"] is not None else None,
            approval_expires_at=_iso_or_none(row.get("approval_expires_at")),
            revoked_at=_iso_or_none(row.get("revoked_at")),
            revoked_reason=str(row["revoked_reason"]) if row["revoked_reason"] is not None else None,
            idempotency_key=str(row["idempotency_key"]),
            created_at=_iso_or_none(row.get("created_at")),
            updated_at=_iso_or_none(row.get("updated_at")),
        )

    @staticmethod
    def _eval_from_row(row: Row) -> CandidateEvaluationRecord:
        return CandidateEvaluationRecord(
            tenant_id=str(row["tenant_id"]),
            evaluation_id=str(row["evaluation_id"]),
            candidate_id=str(row["candidate_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            candidate_digest=str(row["candidate_digest"]).strip(),
            baseline_skill_version=int(row["baseline_skill_version"]),
            eval_code_digest=str(row["eval_code_digest"]).strip(),
            eval_data_digest=str(row["eval_data_digest"]).strip(),
            holdout_case_count=int(row["holdout_case_count"]),
            trials_per_case=int(row["trials_per_case"]),
            baseline_pass_rate=float(row["baseline_pass_rate"]),
            candidate_pass_rate=float(row["candidate_pass_rate"]),
            baseline_cost_micro_usd=int(row["baseline_cost_micro_usd"]),
            candidate_cost_micro_usd=int(row["candidate_cost_micro_usd"]),
            baseline_latency_ms=int(row["baseline_latency_ms"]),
            candidate_latency_ms=int(row["candidate_latency_ms"]),
            security_lint_passed=bool(row["security_lint_passed"]),
            security_findings=tuple(dict(f) for f in (row["security_findings_json"] or [])),
            isolated_dry_run=bool(row["isolated_dry_run"]),
            passed=bool(row["passed"]),
            reject_reason=str(row["reject_reason"]) if row["reject_reason"] is not None else None,
            case_results=tuple(dict(c) for c in (row["case_results_json"] or [])),
            created_at=_iso_or_none(row.get("created_at")),
        )

    # -- R1: Opt-in Policies & Verified Experience Capture ------------------

    def get_opt_in_policy(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
    ) -> LearningOptInPolicy:
        with self.db.tx(tenant_id) as conn:
            row = conn.execute(
                """SELECT * FROM agent.learning_opt_in_policies
                   WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s""",
                (tenant_id, owner_user_id, workspace_id),
            ).fetchone()
        if row is None:
            return LearningOptInPolicy(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                capture_enabled=False,
                candidate_generation_enabled=False,
                auto_reuse_enabled=False,
                managed_mem0_extraction_enabled=False,
                eval_budget_micro_usd=500_000,
                max_candidates_per_day=5,
                retention_days=90,
            )
        return self._policy_from_row(row)

    def upsert_opt_in_policy(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        capture_enabled: bool = False,
        candidate_generation_enabled: bool = False,
        auto_reuse_enabled: bool = False,
        managed_mem0_extraction_enabled: bool = False,
        eval_budget_micro_usd: int = 500_000,
        max_candidates_per_day: int = 5,
        retention_days: int = 90,
    ) -> LearningOptInPolicy:
        with self.db.tx(tenant_id) as conn:
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s))",
                (f"camp_b_optin:{tenant_id}:{owner_user_id}:{workspace_id}",),
            )
            row = conn.execute(
                """INSERT INTO agent.learning_opt_in_policies
                   (tenant_id, owner_user_id, workspace_id, capture_enabled, candidate_generation_enabled,
                    auto_reuse_enabled, managed_mem0_extraction_enabled, eval_budget_micro_usd,
                    max_candidates_per_day, retention_days, updated_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                   ON CONFLICT (tenant_id, owner_user_id, workspace_id) DO UPDATE SET
                     capture_enabled = EXCLUDED.capture_enabled,
                     candidate_generation_enabled = EXCLUDED.candidate_generation_enabled,
                     auto_reuse_enabled = EXCLUDED.auto_reuse_enabled,
                     managed_mem0_extraction_enabled = EXCLUDED.managed_mem0_extraction_enabled,
                     eval_budget_micro_usd = EXCLUDED.eval_budget_micro_usd,
                     max_candidates_per_day = EXCLUDED.max_candidates_per_day,
                     retention_days = EXCLUDED.retention_days,
                     updated_at = now()
                   RETURNING *""",
                (
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    capture_enabled,
                    candidate_generation_enabled,
                    auto_reuse_enabled,
                    managed_mem0_extraction_enabled,
                    eval_budget_micro_usd,
                    max_candidates_per_day,
                    retention_days,
                ),
            ).fetchone()
        assert row is not None
        return self._policy_from_row(row)

    def capture_experience(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        task_id: str,
        run_id: str,
        verifier_verdict: str,
        summary: str,
        idempotency_key: str,
        steps: Sequence[str] = (),
        tool_receipts: Sequence[dict[str, Any]] = (),
        evidence_refs: Sequence[dict[str, Any]] = (),
        goal_revision: int = 1,
        lease_epoch: int = 1,
        current_goal_revision: int | None = None,
        current_lease_epoch: int | None = None,
        run_cancelled: bool = False,
        profile_name: str = "default",
        failure_reason: str | None = None,
        cost_micro_usd: int = 0,
        latency_ms: int = 0,
        skill_name: str | None = None,
        skill_version: int | None = None,
        user_feedback: dict[str, Any] | None = None,
        consent_scope: str = "workspace",
        conn: Any | None = None,
    ) -> VerifiedExperienceRecord:
        if run_cancelled:
            raise SkillGovernanceError("cancelled run cannot be captured as learning experience (SSK-011)")
        if current_goal_revision is not None and goal_revision < current_goal_revision:
            raise SkillGovernanceError(
                f"stale goal_revision {goal_revision} < current {current_goal_revision} (SSK-011)"
            )
        if current_lease_epoch is not None and lease_epoch < current_lease_epoch:
            raise SkillGovernanceError(f"stale lease_epoch {lease_epoch} < current {current_lease_epoch} (SSK-011)")

        verdict = verifier_verdict.strip().upper()
        if verdict not in VALID_VERIFIER_VERDICTS:
            raise SkillGovernanceError(f"invalid canonical verifier_verdict: {verifier_verdict!r}")

        if verdict == "VERIFIED_SUCCESS":
            verified_success = True
            experience_kind = "positive"
        elif verdict == "VERIFIED_PARTIAL":
            verified_success = False
            experience_kind = "partial"
        else:
            verified_success = False
            experience_kind = "negative"

        sanitized_summary = sanitize_experience_text(summary)
        sanitized_steps = [sanitize_experience_text(str(s)) for s in steps]
        sanitized_receipts = _sanitize_json_value(list(tool_receipts))
        sanitized_evidence = _sanitize_json_value(list(evidence_refs))
        sanitized_failure = sanitize_experience_text(failure_reason) if failure_reason is not None else None
        sanitized_feedback = _sanitize_json_value(user_feedback or {})
        experience_id = uuid7()

        from contextlib import nullcontext

        tx_cm = nullcontext(conn) if conn is not None else self.db.tx(tenant_id)

        def _is_valid_uuid(val: str) -> bool:
            try:
                import uuid as _uuid_mod

                _uuid_mod.UUID(str(val))
                return True
            except Exception:
                return False

        with tx_cm as active_conn:
            # W3-B-02: Serialize experience capture against concurrent opt-in revocation / revision / verification updates
            active_conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s))",
                (f"camp_b_optin:{tenant_id}:{owner_user_id}:{workspace_id}",),
            )
            pol_row = active_conn.execute(
                "SELECT * FROM agent.learning_opt_in_policies "
                "WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s",
                (tenant_id, owner_user_id, workspace_id),
            ).fetchone()
            policy = (
                self._policy_from_row(pol_row)
                if pol_row is not None
                else LearningOptInPolicy(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                )
            )
            if not policy.capture_enabled:
                raise SkillGovernanceError("experience capture is disabled by opt-in policy")

            # Check authoritative task/run fence and verifier receipt inside the same tx when real UUIDs are provided
            if _is_valid_uuid(run_id) and _is_valid_uuid(task_id):
                run_task_row = active_conn.execute(
                    "SELECT t.goal_revision, t.owner_user_id::text AS owner_user_id, "
                    "       t.workspace_id::text AS workspace_id, r.lease_epoch, "
                    "       r.cancel_requested, r.status_code, "
                    "       r.restore_incarnation AS run_restore_incarnation, "
                    "       s.restore_incarnation AS current_restore_incarnation "
                    "FROM agent.runs r "
                    "JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id "
                    "CROSS JOIN agent.schema_control s "
                    "WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid AND r.task_id = %s::uuid "
                    "FOR SHARE OF r",
                    (tenant_id, run_id, task_id),
                ).fetchone()
                if run_task_row is None:
                    raise SkillGovernanceError(
                        f"run/task not found for experience capture: run={run_id} task={task_id} (W3-B-02)"
                    )
                if str(run_task_row["owner_user_id"]) != str(owner_user_id) or str(run_task_row["workspace_id"]) != str(
                    workspace_id
                ):
                    raise SkillGovernanceError("owner/workspace mismatch between experience capture and task (W3-B-02)")
                if int(run_task_row["run_restore_incarnation"]) != int(run_task_row["current_restore_incarnation"]):
                    raise SkillGovernanceError("restore incarnation fenced for experience capture (W3-B-02)")
                if bool(run_task_row["cancel_requested"]) or str(run_task_row["status_code"]) == "CANCELLED":
                    raise SkillGovernanceError("cancelled run cannot be captured as learning experience (SSK-011)")
                if int(run_task_row["goal_revision"]) != int(goal_revision):
                    raise SkillGovernanceError(
                        f"stale goal_revision {goal_revision} != db {run_task_row['goal_revision']} (W3-B-02)"
                    )
                if int(run_task_row["lease_epoch"]) != int(lease_epoch):
                    raise SkillGovernanceError(
                        f"stale lease_epoch {lease_epoch} != db {run_task_row['lease_epoch']} (W3-B-02)"
                    )
                v_row = active_conn.execute(
                    "SELECT verdict FROM agent.run_verifications "
                    "WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND goal_revision = %s "
                    "ORDER BY verification_seq DESC LIMIT 1",
                    (tenant_id, run_id, goal_revision),
                ).fetchone()
                if verdict == "VERIFIED_SUCCESS":
                    if v_row is None:
                        raise SkillGovernanceError(
                            "VERIFIED_SUCCESS requires authoritative verifier receipt in agent.run_verifications (W3-B-02)"
                        )
                    if str(v_row["verdict"]).upper() not in ("VERIFIED", "VERIFIED_SUCCESS", "PASSED"):
                        raise SkillGovernanceError(
                            f"verifier receipt mismatch: db verdict={v_row['verdict']} vs requested {verdict} (W3-B-02)"
                        )

            retention_expires_at = datetime.now(UTC) + timedelta(days=policy.retention_days)
            row = active_conn.execute(
                """INSERT INTO agent.task_experiences
                   (tenant_id, experience_id, owner_user_id, workspace_id, task_id, run_id,
                    goal_revision, lease_epoch, profile_name, verifier_verdict, verified_success,
                    experience_kind, sanitized_summary, steps_json, tool_receipts_json,
                    evidence_refs_json, failure_reason, cost_micro_usd, latency_ms,
                    skill_name, skill_version, user_feedback_json, consent_scope,
                    retention_expires_at, idempotency_key)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                           %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
                   ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                   RETURNING *""",
                (
                    tenant_id,
                    experience_id,
                    owner_user_id,
                    workspace_id,
                    task_id,
                    run_id,
                    goal_revision,
                    lease_epoch,
                    profile_name,
                    verdict,
                    verified_success,
                    experience_kind,
                    sanitized_summary,
                    json.dumps(sanitized_steps),
                    json.dumps(sanitized_receipts),
                    json.dumps(sanitized_evidence),
                    sanitized_failure,
                    max(0, int(cost_micro_usd)),
                    max(0, int(latency_ms)),
                    skill_name,
                    skill_version,
                    json.dumps(sanitized_feedback),
                    consent_scope,
                    retention_expires_at,
                    idempotency_key,
                ),
            ).fetchone()
            if row is None:
                row = active_conn.execute(
                    """SELECT * FROM agent.task_experiences
                       WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND idempotency_key = %s""",
                    (tenant_id, owner_user_id, workspace_id, idempotency_key),
                ).fetchone()
                if row is None:
                    raise SkillGovernanceError("idempotency_key already claimed by another user or workspace")
        assert row is not None
        return self._experience_from_row(row)

    def list_experiences(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        limit: int = 50,
    ) -> list[VerifiedExperienceRecord]:
        with self.db.tx(tenant_id) as conn:
            rows = conn.execute(
                """SELECT * FROM agent.task_experiences
                   WHERE tenant_id = %s AND workspace_id = %s
                   ORDER BY created_at DESC LIMIT %s""",
                (tenant_id, workspace_id, max(1, min(limit, 200))),
            ).fetchall()
        return [self._experience_from_row(r) for r in rows]

    # -- R2: Candidate Generation -------------------------------------------

    def is_digest_revoked(self, *, tenant_id: str, content_digest: str) -> bool:
        with self.db.tx(tenant_id) as conn:
            row = conn.execute(
                """SELECT 1 FROM agent.skill_candidates
                   WHERE tenant_id = %s AND content_digest = %s AND status IN ('revoked', 'rolled_back')
                   LIMIT 1""",
                (tenant_id, content_digest),
            ).fetchone()
        return row is not None

    def generate_candidate(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        skill_name: str,
        instructions: str,
        experience_ids: Sequence[str],
        requested_capabilities: Iterable[str],
        baseline_capabilities: Iterable[str],
        idempotency_key: str,
        base_version: int = 0,
        baseline_instructions: str = "",
        target_profile: str = "default",
        recipe_steps: Sequence[str] | None = None,
        canonical_key: str | None = None,
    ) -> DurableSkillCandidate:
        policy = self.get_opt_in_policy(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
        )
        if not policy.candidate_generation_enabled:
            raise SkillGovernanceError("candidate generation is disabled by opt-in policy")

        req_caps = sorted(set(requested_capabilities))
        base_caps = sorted(set(baseline_capabilities))
        if not set(req_caps).issubset(set(base_caps)):
            extra = sorted(set(req_caps) - set(base_caps))
            raise SkillGovernanceError(f"skill candidate cannot escalate capabilities: {extra}")

        if not experience_ids:
            raise SkillGovernanceError("at least one verified experience_id is required to generate a candidate")

        resolved_canonical = canonical_key or f"{skill_name}:{target_profile}"

        with self.db.tx(tenant_id) as conn:
            # 1. Idempotency check
            existing_idem = conn.execute(
                """SELECT * FROM agent.skill_candidates
                   WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND idempotency_key = %s""",
                (tenant_id, owner_user_id, workspace_id, idempotency_key),
            ).fetchone()
            if existing_idem is not None:
                return self._candidate_from_row(existing_idem)

            # 2. Verify all provenance experiences exist and are VERIFIED_SUCCESS
            exp_rows = conn.execute(
                """SELECT * FROM agent.task_experiences
                   WHERE tenant_id = %s AND workspace_id = %s AND experience_id = ANY(%s::uuid[])""",
                (tenant_id, workspace_id, list(experience_ids)),
            ).fetchall()
            if len(exp_rows) != len(set(experience_ids)):
                raise SkillGovernanceError("one or more provenance experiences not found in workspace")
            for er in exp_rows:
                if not bool(er["verified_success"]) or str(er["verifier_verdict"]) != "VERIFIED_SUCCESS":
                    raise SkillGovernanceError(
                        f"cannot generate skill candidate from unverified or negative experience {er['experience_id']}"
                    )

            # 3. Suppress active duplicates by (tenant_id, workspace_id, canonical_key) (SSK-009)
            existing_active = conn.execute(
                """SELECT * FROM agent.skill_candidates
                   WHERE tenant_id = %s AND workspace_id = %s AND canonical_key = %s
                     AND status IN ('candidate', 'evaluated', 'review_pending')
                   LIMIT 1""",
                (tenant_id, workspace_id, resolved_canonical),
            ).fetchone()
            if existing_active is not None:
                return self._candidate_from_row(existing_active)

            # 4. Enforce bounded daily candidate count
            daily_row = conn.execute(
                """SELECT COUNT(*) AS cnt FROM agent.skill_candidates
                   WHERE tenant_id = %s AND workspace_id = %s
                     AND created_at >= now() - interval '1 day'""",
                (tenant_id, workspace_id),
            ).fetchone()
            daily_count = int(daily_row["cnt"]) if daily_row is not None else 0
            if daily_count >= policy.max_candidates_per_day:
                raise SkillGovernanceError(
                    f"daily candidate generation limit reached ({daily_count}/{policy.max_candidates_per_day})"
                )

            # 5. Build recipe_steps, structured diff, lineage, and 64-hex content_digest
            if recipe_steps is None:
                merged_steps: list[str] = []
                for er in exp_rows:
                    for st in er["steps_json"] or []:
                        if str(st) not in merged_steps:
                            merged_steps.append(str(st))
                final_steps = tuple(merged_steps)
            else:
                final_steps = tuple(str(s) for s in recipe_steps)

            content_digest = compute_candidate_content_digest(
                skill_name=skill_name,
                instructions=instructions,
                recipe_steps=final_steps,
                requested_capabilities=req_caps,
                target_profile=target_profile,
            )

            # Block regeneration of revoked/rolled-back digest
            revoked_row = conn.execute(
                """SELECT 1 FROM agent.skill_candidates
                   WHERE tenant_id = %s AND content_digest = %s AND status IN ('revoked', 'rolled_back')
                   LIMIT 1""",
                (tenant_id, content_digest),
            ).fetchone()
            if revoked_row is not None:
                raise SkillGovernanceError("cannot regenerate skill candidate with a previously revoked digest")

            diff_lines = list(
                difflib.unified_diff(
                    baseline_instructions.splitlines(),
                    instructions.splitlines(),
                    fromfile=f"{skill_name}@v{base_version}",
                    tofile=f"{skill_name}@candidate",
                    lineterm="",
                )
            )
            structured_diff = {
                "base_version": base_version,
                "unified_diff": diff_lines,
                "added_lines": sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++")),
                "removed_lines": sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---")),
            }
            lineage = {
                "base_version": base_version,
                "skill_name": skill_name,
                "target_profile": target_profile,
                "source_task_ids": sorted({str(er["task_id"]) for er in exp_rows}),
                "source_run_ids": sorted({str(er["run_id"]) for er in exp_rows}),
                "experience_ids": [str(eid) for eid in experience_ids],
            }

            ver_row = conn.execute(
                """SELECT COALESCE(MAX(candidate_version), 0) AS max_ver
                   FROM agent.skill_candidates
                   WHERE tenant_id = %s AND workspace_id = %s AND skill_name = %s""",
                (tenant_id, workspace_id, skill_name),
            ).fetchone()
            next_version = max(base_version + 1, (int(ver_row["max_ver"]) if ver_row else 0) + 1)

            poisoned = any(p.search(instructions) for p in _POISON_PATTERNS) or any(
                p.search(st) for st in final_steps for p in _POISON_PATTERNS
            )
            initial_status = CandidateStatus.REJECTED_POISON.value if poisoned else CandidateStatus.CANDIDATE.value
            candidate_id = uuid7()

            row = conn.execute(
                """INSERT INTO agent.skill_candidates
                   (tenant_id, candidate_id, owner_user_id, workspace_id, skill_name, canonical_key,
                    base_version, candidate_version, revision, status, instructions,
                    structured_diff_json, recipe_steps_json, requested_capabilities_json,
                    baseline_capabilities_json, target_profile, lineage_json,
                    provenance_experience_ids_json, content_digest, idempotency_key)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s,
                           %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s)
                   RETURNING *""",
                (
                    tenant_id,
                    candidate_id,
                    owner_user_id,
                    workspace_id,
                    skill_name,
                    resolved_canonical,
                    base_version,
                    next_version,
                    initial_status,
                    instructions,
                    json.dumps(structured_diff),
                    json.dumps(list(final_steps)),
                    json.dumps(req_caps),
                    json.dumps(base_caps),
                    target_profile,
                    json.dumps(lineage),
                    json.dumps([str(eid) for eid in experience_ids]),
                    content_digest,
                    idempotency_key,
                ),
            ).fetchone()
        assert row is not None
        return self._candidate_from_row(row)

    def get_candidate(self, *, tenant_id: str, candidate_id: str) -> DurableSkillCandidate | None:
        with self.db.tx(tenant_id) as conn:
            row = conn.execute(
                "SELECT * FROM agent.skill_candidates WHERE tenant_id = %s AND candidate_id = %s",
                (tenant_id, candidate_id),
            ).fetchone()
        return self._candidate_from_row(row) if row is not None else None

    def list_candidates(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        status: str | None = None,
        limit: int = 50,
    ) -> list[DurableSkillCandidate]:
        with self.db.tx(tenant_id) as conn:
            if status is not None:
                rows = conn.execute(
                    """SELECT * FROM agent.skill_candidates
                       WHERE tenant_id = %s AND workspace_id = %s AND status = %s
                       ORDER BY updated_at DESC LIMIT %s""",
                    (tenant_id, workspace_id, status, max(1, min(limit, 200))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT * FROM agent.skill_candidates
                       WHERE tenant_id = %s AND workspace_id = %s
                       ORDER BY updated_at DESC LIMIT %s""",
                    (tenant_id, workspace_id, max(1, min(limit, 200))),
                ).fetchall()
        return [self._candidate_from_row(r) for r in rows]

    # -- R3: Evaluation Persistence & State Transition ----------------------

    def run_evaluation(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        candidate_id: str,
        expected_revision: int,
        holdout_cases: Sequence[EvalCase] | None = None,
        baseline_instructions: str | None = None,
        baseline_steps: Sequence[str] | None = None,
        trials_per_case: int | None = None,
        runner: EvalRunner | None = None,
        eval_budget_micro_usd: int | None = None,
        benchmark_id: str | None = None,
        benchmark_registry: ServerEvalBenchmarkRegistry | None = None,
    ) -> tuple[DurableSkillCandidate, CandidateEvaluationRecord]:
        policy = self.get_opt_in_policy(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
        )
        candidate = self.get_candidate(tenant_id=tenant_id, candidate_id=candidate_id)
        if candidate is None or candidate.workspace_id != workspace_id or candidate.owner_user_id != owner_user_id:
            raise SkillGovernanceError(f"candidate {candidate_id!r} not found in workspace")
        if candidate.revision != expected_revision:
            raise SkillGovernanceError(
                f"stale candidate revision: expected {expected_revision}, actual {candidate.revision}"
            )
        if candidate.status == CandidateStatus.REJECTED_POISON.value:
            raise SkillGovernanceError("cannot evaluate poisoned candidate")
        if candidate.status not in (CandidateStatus.CANDIDATE.value, CandidateStatus.EVALUATED.value):
            raise SkillGovernanceError(f"candidate in status {candidate.status!r} cannot be evaluated")

        resolved_benchmark_id: str | None = benchmark_id
        effective_runner = runner
        if holdout_cases is None or benchmark_id is not None:
            reg = benchmark_registry or DEFAULT_BENCHMARK_REGISTRY
            bm = reg.get(benchmark_id=benchmark_id, target_profile=candidate.target_profile)
            resolved_benchmark_id = bm.benchmark_id
            eff_cases: Sequence[EvalCase] = bm.holdout_cases
            eff_base_instr = bm.baseline_instructions
            eff_base_steps: Sequence[str] = bm.baseline_steps
            eff_trials = trials_per_case if trials_per_case is not None else bm.trials_per_case
            if effective_runner is None:
                effective_runner = IsolatedFixtureReplayRunner(bm.fixtures)
        else:
            eff_cases = holdout_cases
            eff_base_instr = baseline_instructions or ""
            eff_base_steps = baseline_steps if baseline_steps is not None else ()
            eff_trials = trials_per_case if trials_per_case is not None else 2
            if effective_runner is None:
                effective_runner = IsolatedFixtureReplayRunner()

        budget = eval_budget_micro_usd if eval_budget_micro_usd is not None else policy.eval_budget_micro_usd
        eval_result: EvalSuiteResult = self.evaluator.evaluate(
            candidate_digest=candidate.content_digest,
            candidate_instructions=candidate.instructions,
            candidate_steps=candidate.recipe_steps,
            baseline_instructions=eff_base_instr,
            baseline_steps=eff_base_steps,
            holdout_cases=eff_cases,
            baseline_skill_version=candidate.base_version,
            trials_per_case=eff_trials,
            eval_budget_micro_usd=budget,
            requested_capabilities=candidate.requested_capabilities,
            baseline_capabilities=candidate.baseline_capabilities,
            runner=effective_runner,
            isolated_dry_run=True,
            benchmark_id=resolved_benchmark_id,
        )

        evaluation_id = uuid7()
        next_status = (
            CandidateStatus.REVIEW_PENDING.value if eval_result.passed else CandidateStatus.REJECTED_EVAL.value
        )
        report_payload = eval_result.to_report_dict()
        report_payload["transitions"] = [candidate.status, CandidateStatus.EVALUATED.value, next_status]

        with self.db.tx(tenant_id) as conn:
            eval_row = conn.execute(
                """INSERT INTO agent.skill_candidate_evaluations
                   (tenant_id, evaluation_id, candidate_id, owner_user_id, workspace_id,
                    candidate_digest, baseline_skill_version, eval_code_digest, eval_data_digest,
                    holdout_case_count, trials_per_case, baseline_pass_rate, candidate_pass_rate,
                    baseline_cost_micro_usd, candidate_cost_micro_usd, baseline_latency_ms,
                    candidate_latency_ms, security_lint_passed, security_findings_json,
                    isolated_dry_run, passed, reject_reason, case_results_json)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                           %s, %s::jsonb, true, %s, %s, %s::jsonb)
                   RETURNING *""",
                (
                    tenant_id,
                    evaluation_id,
                    candidate_id,
                    owner_user_id,
                    workspace_id,
                    eval_result.candidate_digest,
                    eval_result.baseline_skill_version,
                    eval_result.eval_code_digest,
                    eval_result.eval_data_digest,
                    eval_result.holdout_case_count,
                    eval_result.trials_per_case,
                    eval_result.baseline_pass_rate,
                    eval_result.candidate_pass_rate,
                    eval_result.baseline_cost_micro_usd,
                    eval_result.candidate_cost_micro_usd,
                    eval_result.baseline_latency_ms,
                    eval_result.candidate_latency_ms,
                    eval_result.security_lint_passed,
                    json.dumps([f.to_dict() for f in eval_result.security_lint.findings]),
                    eval_result.passed,
                    eval_result.reject_reason,
                    json.dumps(list(eval_result.case_results)),
                ),
            ).fetchone()

            cand_row = conn.execute(
                """UPDATE agent.skill_candidates
                   SET status = %s,
                       eval_report_json = %s::jsonb,
                       eval_code_digest = %s,
                       eval_data_digest = %s,
                       eval_passed = %s,
                       revision = revision + 1,
                       updated_at = now()
                   WHERE tenant_id = %s AND candidate_id = %s AND revision = %s
                   RETURNING *""",
                (
                    next_status,
                    json.dumps(report_payload),
                    eval_result.eval_code_digest,
                    eval_result.eval_data_digest,
                    eval_result.passed,
                    tenant_id,
                    candidate_id,
                    expected_revision,
                ),
            ).fetchone()
            if cand_row is None:
                raise SkillGovernanceError("concurrent candidate modification during evaluation (CAS failed)")
        assert eval_row is not None
        return self._candidate_from_row(cand_row), self._eval_from_row(eval_row)

    def list_evaluations(self, *, tenant_id: str, candidate_id: str) -> list[CandidateEvaluationRecord]:
        with self.db.tx(tenant_id) as conn:
            rows = conn.execute(
                """SELECT * FROM agent.skill_candidate_evaluations
                   WHERE tenant_id = %s AND candidate_id = %s
                   ORDER BY created_at DESC""",
                (tenant_id, candidate_id),
            ).fetchall()
        return [self._eval_from_row(r) for r in rows]

    # -- R4: Human-Only Digest-Bound Approval & Skill Lifecycle Promotion ---

    def approve_candidate(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        candidate_id: str,
        expected_revision: int,
        approver_id: str,
        approver_is_ai: bool,
        expected_digest: str | None = None,
        approval_scope: str = "workspace",
        ttl_seconds: int = 86_400,
    ) -> DurableSkillCandidate:
        if approver_is_ai:
            raise SkillGovernanceError("AI agents cannot self-approve skill candidates")
        if not approver_id.strip():
            raise SkillGovernanceError("approver_id must be a non-empty human principal")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

        candidate = self.get_candidate(tenant_id=tenant_id, candidate_id=candidate_id)
        if candidate is None or candidate.workspace_id != workspace_id or candidate.owner_user_id != owner_user_id:
            raise SkillGovernanceError(f"candidate {candidate_id!r} not found in workspace")
        if candidate.revision != expected_revision:
            raise SkillGovernanceError(
                f"stale candidate revision: expected {expected_revision}, actual {candidate.revision}"
            )
        if candidate.status != CandidateStatus.REVIEW_PENDING.value or not candidate.eval_passed:
            raise SkillGovernanceError(
                f"candidate must pass evaluation and be review_pending before approval (status={candidate.status})"
            )

        recomputed_digest = compute_candidate_content_digest(
            skill_name=candidate.skill_name,
            instructions=candidate.instructions,
            recipe_steps=candidate.recipe_steps,
            requested_capabilities=candidate.requested_capabilities,
            target_profile=candidate.target_profile,
        )
        if recomputed_digest != candidate.content_digest:
            raise SkillGovernanceError("candidate content_digest tampered; re-evaluation and re-approval required")
        if expected_digest is not None and expected_digest != candidate.content_digest:
            raise SkillGovernanceError("approval digest mismatch; candidate content changed since review")
        if not candidate.eval_code_digest or len(candidate.eval_code_digest) != 64:
            raise SkillGovernanceError("candidate is missing verified 64-hex eval_code_digest")
        if not candidate.eval_data_digest or len(candidate.eval_data_digest) != 64:
            raise SkillGovernanceError("candidate is missing verified 64-hex eval_data_digest")
        if self.is_digest_revoked(tenant_id=tenant_id, content_digest=candidate.content_digest):
            raise SkillGovernanceError("revoked skill digest cannot be approved")

        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        with self.db.tx(tenant_id) as conn:
            eval_row = conn.execute(
                """SELECT 1 FROM agent.skill_candidate_evaluations
                   WHERE tenant_id = %s AND candidate_id = %s
                     AND candidate_digest = %s
                     AND eval_code_digest = %s
                     AND eval_data_digest = %s
                     AND passed = TRUE
                     AND jsonb_array_length(case_results_json) >= 1
                     AND NOT EXISTS (
                         SELECT 1
                         FROM jsonb_array_elements(case_results_json) AS elem
                         WHERE COALESCE(elem->>'evaluation_mode', '') <> 'isolated_replay'
                            OR COALESCE((elem->>'executed')::boolean, FALSE) <> TRUE
                     )
                   LIMIT 1""",
                (
                    tenant_id,
                    candidate_id,
                    candidate.content_digest,
                    candidate.eval_code_digest,
                    candidate.eval_data_digest,
                ),
            ).fetchone()
            if eval_row is None:
                raise SkillGovernanceError(
                    "no passing evaluation record matching (candidate_digest, eval_code_digest, eval_data_digest)"
                )
            row = conn.execute(
                """UPDATE agent.skill_candidates
                   SET status = %s,
                       approved_by = %s,
                       approval_digest = %s,
                       approval_scope = %s,
                       approval_expires_at = %s,
                       revision = revision + 1,
                       updated_at = now()
                   WHERE tenant_id = %s AND candidate_id = %s AND revision = %s
                   RETURNING *""",
                (
                    CandidateStatus.APPROVED.value,
                    approver_id,
                    candidate.content_digest,
                    approval_scope,
                    expires_at,
                    tenant_id,
                    candidate_id,
                    expected_revision,
                ),
            ).fetchone()
            if row is None:
                raise SkillGovernanceError("concurrent candidate modification during approval (CAS failed)")
        return self._candidate_from_row(row)

    def promote_to_skill_lifecycle(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        candidate_id: str,
        expected_revision: int,
        actor_user_id: str,
        policy_revision: str = "camp-b-v1",
    ) -> DurableSkillCandidate:
        candidate = self.get_candidate(tenant_id=tenant_id, candidate_id=candidate_id)
        if candidate is None or candidate.workspace_id != workspace_id or candidate.owner_user_id != owner_user_id:
            raise SkillGovernanceError(f"candidate {candidate_id!r} not found in workspace")
        if candidate.revision != expected_revision:
            raise SkillGovernanceError(
                f"stale candidate revision: expected {expected_revision}, actual {candidate.revision}"
            )
        if candidate.status != CandidateStatus.APPROVED.value or not candidate.eval_passed:
            raise SkillGovernanceError(f"candidate must be approved before promotion (status={candidate.status})")
        if not candidate.approved_by or not candidate.approval_digest:
            raise SkillGovernanceError("candidate is missing human approval metadata")

        # Re-verify digest binding to detect any tamper after approval
        recomputed_digest = compute_candidate_content_digest(
            skill_name=candidate.skill_name,
            instructions=candidate.instructions,
            recipe_steps=candidate.recipe_steps,
            requested_capabilities=candidate.requested_capabilities,
            target_profile=candidate.target_profile,
        )
        if recomputed_digest != candidate.content_digest or candidate.approval_digest != candidate.content_digest:
            raise SkillGovernanceError("candidate content changed after approval; re-approval required")

        now_dt = datetime.now(UTC)
        exp_dt = _as_datetime_utc(candidate.approval_expires_at)
        if exp_dt is None or exp_dt <= now_dt:
            raise SkillGovernanceError("candidate approval has expired; re-approval required")

        if self.is_digest_revoked(tenant_id=tenant_id, content_digest=candidate.content_digest):
            raise SkillGovernanceError("revoked skill digest cannot be promoted")
        if not candidate.eval_code_digest or len(candidate.eval_code_digest) != 64:
            raise SkillGovernanceError("candidate is missing verified 64-hex eval_code_digest for promotion")
        if not candidate.eval_data_digest or len(candidate.eval_data_digest) != 64:
            raise SkillGovernanceError("candidate is missing verified 64-hex eval_data_digest for promotion")
        with self.db.tx(tenant_id) as verify_conn:
            eval_ok = verify_conn.execute(
                """SELECT 1 FROM agent.skill_candidate_evaluations
                   WHERE tenant_id = %s AND candidate_id = %s
                     AND candidate_digest = %s
                     AND eval_code_digest = %s
                     AND eval_data_digest = %s
                     AND passed = TRUE
                     AND jsonb_array_length(case_results_json) >= 1
                     AND NOT EXISTS (
                         SELECT 1
                         FROM jsonb_array_elements(case_results_json) AS elem
                         WHERE COALESCE(elem->>'evaluation_mode', '') <> 'isolated_replay'
                            OR COALESCE((elem->>'executed')::boolean, FALSE) <> TRUE
                     )
                   LIMIT 1""",
                (
                    tenant_id,
                    candidate_id,
                    candidate.content_digest,
                    candidate.eval_code_digest,
                    candidate.eval_data_digest,
                ),
            ).fetchone()
            if eval_ok is None:
                raise SkillGovernanceError(
                    "promotion blocked: no passing evaluation record matching approved content and eval digests"
                )

        release_skill_name = _normalize_release_skill_name(candidate.skill_name)
        semver_version = f"0.{candidate.candidate_version}.0"
        scan_digest = candidate.eval_code_digest
        cap_digest = hashlib.sha256(
            json.dumps(sorted(candidate.requested_capabilities), separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        release_id = uuid7()
        approval_id = uuid7()
        request_id = f"campb-promote-{candidate.candidate_id}"[:128]
        binding_digest = hashlib.sha256(
            f"{release_id}|{candidate.content_digest}|{candidate.eval_code_digest}|{candidate.eval_data_digest}|{policy_revision}".encode()
        ).hexdigest()

        scan_payload = {
            "blocking": False,
            "eval_passed": True,
            "eval_code_digest": candidate.eval_code_digest,
            "eval_data_digest": candidate.eval_data_digest,
            "candidate_id": candidate.candidate_id,
        }
        manifest_payload = {
            "name": release_skill_name,
            "version": semver_version,
            "description": f"Self-improved skill candidate {candidate.candidate_id}",
            "target_profile": candidate.target_profile,
            "capabilities": list(candidate.requested_capabilities),
            "recipe_steps": list(candidate.recipe_steps),
            "source": {"kind": "generated"},
        }

        with self.db.tx(tenant_id) as conn:
            # 1. Insert immutable Skill Release (approved -> published)
            conn.execute(
                """INSERT INTO agent.skill_releases
                   (id, tenant_id, owner_user_id, skill_name, version, content_digest, state, trust_level,
                    scan_digest, scan, manifest, publisher_id, publisher_handle, publisher_verified,
                    signature_status, source_kind, created_at, validated_at)
                   VALUES (%s, %s, %s, %s, %s, %s, 'VALIDATED', 'user_reviewed',
                           %s, %s::jsonb, %s::jsonb, %s, 'self-improvement', false,
                           'absent', 'generated', %s, %s)""",
                (
                    release_id,
                    tenant_id,
                    owner_user_id,
                    release_skill_name,
                    semver_version,
                    candidate.content_digest,
                    scan_digest,
                    json.dumps(scan_payload),
                    json.dumps(manifest_payload),
                    candidate.approved_by,
                    now_dt,
                    now_dt,
                ),
            )

            # 2. Check existing active installation for this (tenant, owner, skill_name)
            existing_inst = conn.execute(
                """SELECT * FROM agent.skill_installations
                   WHERE tenant_id = %s AND owner_user_id = %s AND skill_name = %s AND effective <> 'REMOVED'
                   LIMIT 1""",
                (tenant_id, owner_user_id, release_skill_name),
            ).fetchone()

            if existing_inst is not None:
                installation_id = str(existing_inst["id"])
                expected_inst_rev = int(existing_inst["record_version"])
                approval_action = "update"
                prev_release_id = str(existing_inst["release_id"])
                conn.execute(
                    """INSERT INTO agent.skill_installation_history (tenant_id, installation_id, release_id)
                       VALUES (%s, %s, %s) ON CONFLICT DO NOTHING""",
                    (tenant_id, installation_id, prev_release_id),
                )
                inst_upd = conn.execute(
                    """UPDATE agent.skill_installations
                       SET release_id = %s,
                           desired = 'enabled',
                           effective = 'ENABLED',
                           record_version = record_version + 1,
                           activation_generation = activation_generation + 1,
                           policy_revision = %s,
                           approved_release_digest = %s,
                           updated_at = %s,
                           revoked_at = NULL
                       WHERE tenant_id = %s AND id = %s AND record_version = %s
                       RETURNING id""",
                    (
                        release_id,
                        policy_revision,
                        candidate.content_digest,
                        now_dt,
                        tenant_id,
                        installation_id,
                        expected_inst_rev,
                    ),
                ).fetchone()
                if inst_upd is None:
                    raise SkillGovernanceError(
                        "concurrent skill_installations modification during promotion (CAS failed)"
                    )
            else:
                installation_id = uuid7()
                expected_inst_rev = 0
                approval_action = "enable"
                conn.execute(
                    """INSERT INTO agent.skill_installations
                       (id, tenant_id, owner_user_id, skill_name, release_id, desired, effective,
                        record_version, activation_generation, revocation_epoch, policy_revision,
                        approved_release_digest, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, 'enabled', 'ENABLED', 1, 1, 0, %s, %s, %s, %s)""",
                    (
                        installation_id,
                        tenant_id,
                        owner_user_id,
                        release_skill_name,
                        release_id,
                        policy_revision,
                        candidate.content_digest,
                        now_dt,
                        now_dt,
                    ),
                )

            # 3. Record formal Skill Approval (consumed)
            conn.execute(
                """INSERT INTO agent.skill_approvals
                   (id, tenant_id, owner_user_id, actor_user_id, action, release_id, content_digest,
                    publisher_id, capability_digest, policy_revision, scan_digest, request_id,
                    expected_installation_revision, installation_id, target_release_id, enable_after,
                    reenable, binding_digest, status, consumed_at, consumed_by_request_id,
                    created_at, expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, true, false,
                           %s, 'CONSUMED', %s, %s, %s, %s)""",
                (
                    approval_id,
                    tenant_id,
                    owner_user_id,
                    actor_user_id,
                    approval_action,
                    release_id,
                    candidate.content_digest,
                    candidate.approved_by,
                    cap_digest,
                    policy_revision,
                    scan_digest,
                    request_id,
                    expected_inst_rev,
                    installation_id,
                    release_id,
                    binding_digest,
                    now_dt,
                    request_id,
                    now_dt,
                    exp_dt,
                ),
            )

            # 4. Emit Skill Audit Event
            conn.execute(
                """INSERT INTO agent.skill_audit_events
                   (tenant_id, actor_user_id, action, installation_id, release_id, detail)
                   VALUES (%s, %s, 'self_improvement.promote', %s, %s, %s::jsonb)""",
                (
                    tenant_id,
                    actor_user_id,
                    installation_id,
                    release_id,
                    json.dumps(
                        {
                            "candidate_id": candidate.candidate_id,
                            "content_digest": candidate.content_digest,
                            "approved_by": candidate.approved_by,
                            "version": semver_version,
                            "transitions": ["approved", "published", "enabled"],
                        }
                    ),
                ),
            )

            # 5. Transition candidate approved -> published -> enabled and link release + installation
            updated_lineage = dict(candidate.lineage)
            updated_lineage["lifecycle_transitions"] = ["approved", "published", "enabled"]
            updated_lineage["release_version"] = semver_version
            cand_row = conn.execute(
                """UPDATE agent.skill_candidates
                   SET status = %s,
                       skill_release_id = %s,
                       skill_installation_id = %s,
                       lineage_json = %s::jsonb,
                       revision = revision + 1,
                       updated_at = now()
                   WHERE tenant_id = %s AND candidate_id = %s AND revision = %s
                   RETURNING *""",
                (
                    CandidateStatus.ENABLED.value,
                    release_id,
                    installation_id,
                    json.dumps(updated_lineage),
                    tenant_id,
                    candidate_id,
                    expected_revision,
                ),
            ).fetchone()
            if cand_row is None:
                raise SkillGovernanceError("concurrent candidate modification during promotion (CAS failed)")
        return self._candidate_from_row(cand_row)

    # -- R5: Active Skill Selection & Rollback / Revocation -----------------

    def select_active_skill(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        target_profile: str = "default",
        skill_name: str | None = None,
        hard_goal_constraints: Iterable[str] = (),
    ) -> list[DurableSkillCandidate]:
        policy = self.get_opt_in_policy(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
        )
        if not policy.auto_reuse_enabled:
            return []

        clauses = [
            "c.tenant_id = %s",
            "c.owner_user_id = %s",
            "c.workspace_id = %s",
            "c.target_profile = %s",
            "c.status = 'enabled'",
            "c.revoked_at IS NULL",
            "i.effective = 'ENABLED'",
            "i.revoked_at IS NULL",
            "i.release_id = c.skill_release_id",
            "r.state <> 'REVOKED'",
            "r.revoked_at IS NULL",
            """NOT EXISTS (
                SELECT 1 FROM agent.skill_candidates rev
                WHERE rev.tenant_id = c.tenant_id
                  AND rev.content_digest = c.content_digest
                  AND rev.status IN ('revoked', 'rolled_back')
            )""",
        ]
        params: list[Any] = [tenant_id, owner_user_id, workspace_id, target_profile]
        if skill_name is not None:
            clauses.append("c.skill_name = %s")
            params.append(skill_name)

        sql = (
            "SELECT c.* FROM agent.skill_candidates c "
            "JOIN agent.skill_installations i ON i.tenant_id = c.tenant_id AND i.id = c.skill_installation_id "
            "JOIN agent.skill_releases r ON r.tenant_id = c.tenant_id AND r.id = c.skill_release_id "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY c.candidate_version DESC, c.updated_at DESC"
        )
        with self.db.tx(tenant_id) as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()

        constraints = [c.strip().lower() for c in hard_goal_constraints if c.strip()]
        selected: list[DurableSkillCandidate] = []
        for row in rows:
            cand = self._candidate_from_row(row)
            if self._violates_hard_constraints(cand, constraints):
                continue
            selected.append(cand)
        return selected

    @staticmethod
    def _violates_hard_constraints(cand: DurableSkillCandidate, constraints: list[str]) -> bool:
        if not constraints:
            return False
        caps_lower = {c.lower() for c in cand.requested_capabilities}
        step_tools_lower = {
            s.strip().split(":", 1)[0].split("(", 1)[0].split()[0].lower() for s in cand.recipe_steps if s.strip()
        }
        cand_surface = caps_lower | step_tools_lower
        skill_lower = cand.skill_name.lower()
        for constraint in constraints:
            c_norm = constraint.strip().lower()
            if c_norm in (f"no_skill:{skill_lower}", "disable_all_skills"):
                return True
            if c_norm.startswith("forbid:"):
                forbidden_tok = c_norm.split(":", 1)[1].strip()
                if forbidden_tok in cand_surface:
                    return True
            elif c_norm in cand_surface:
                return True
        return False

    def rollback_or_revoke_candidate(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        candidate_id: str,
        actor_user_id: str,
        reason: str,
        mode: str = "revoked",
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        if mode not in (CandidateStatus.REVOKED.value, CandidateStatus.ROLLED_BACK.value):
            raise ValueError("mode must be 'revoked' or 'rolled_back'")

        now_dt = datetime.now(UTC)
        with self.db.tx(tenant_id) as conn:
            row = conn.execute(
                """SELECT * FROM agent.skill_candidates
                   WHERE tenant_id = %s AND candidate_id = %s AND owner_user_id = %s AND workspace_id = %s""",
                (tenant_id, candidate_id, owner_user_id, workspace_id),
            ).fetchone()
            if row is None:
                raise SkillGovernanceError(f"candidate {candidate_id!r} not found in workspace")
            cand = self._candidate_from_row(row)
            if expected_revision is not None and cand.revision != expected_revision:
                raise SkillGovernanceError(
                    f"stale candidate revision during rollback: expected {expected_revision}, actual {cand.revision}"
                )

            if expected_revision is not None:
                updated_row = conn.execute(
                    """UPDATE agent.skill_candidates
                       SET status = %s,
                           revoked_at = COALESCE(revoked_at, %s),
                           revoked_reason = %s,
                           revision = revision + 1,
                           updated_at = now()
                       WHERE tenant_id = %s AND candidate_id = %s AND revision = %s
                       RETURNING *""",
                    (mode, now_dt, reason, tenant_id, candidate_id, expected_revision),
                ).fetchone()
            else:
                updated_row = conn.execute(
                    """UPDATE agent.skill_candidates
                       SET status = %s,
                           revoked_at = COALESCE(revoked_at, %s),
                           revoked_reason = %s,
                           revision = revision + 1,
                           updated_at = now()
                       WHERE tenant_id = %s AND candidate_id = %s
                       RETURNING *""",
                    (mode, now_dt, reason, tenant_id, candidate_id),
                ).fetchone()
            if updated_row is None:
                raise SkillGovernanceError("concurrent candidate modification during rollback (CAS failed)")

            if cand.skill_release_id is not None:
                # Only update (state, revoked_at) to respect aiagent_api least-privilege column GRANTs
                conn.execute(
                    """UPDATE agent.skill_releases
                       SET state = 'REVOKED', revoked_at = COALESCE(revoked_at, %s)
                       WHERE tenant_id = %s AND id = %s""",
                    (now_dt, tenant_id, cand.skill_release_id),
                )

            restored_release_id: str | None = None
            installation_effective: str | None = None
            inst_matches = False
            if cand.skill_installation_id is not None:
                inst_cur = conn.execute(
                    """SELECT release_id FROM agent.skill_installations
                       WHERE tenant_id = %s AND id = %s FOR UPDATE""",
                    (tenant_id, cand.skill_installation_id),
                ).fetchone()
                inst_matches = bool(
                    inst_cur is not None
                    and cand.skill_release_id is not None
                    and str(inst_cur["release_id"]) == str(cand.skill_release_id)
                )
            if cand.skill_installation_id is not None and inst_matches:
                prev_row = conn.execute(
                    """SELECT h.release_id, r.content_digest
                       FROM agent.skill_installation_history h
                       JOIN agent.skill_releases r
                         ON r.tenant_id = h.tenant_id AND r.id = h.release_id
                       WHERE h.tenant_id = %s
                         AND h.installation_id = %s
                         AND h.release_id <> %s
                         AND r.state <> 'REVOKED'
                         AND r.revoked_at IS NULL
                       ORDER BY h.replaced_at DESC
                       LIMIT 1""",
                    (tenant_id, cand.skill_installation_id, cand.skill_release_id),
                ).fetchone()

                if prev_row is not None:
                    restored_release_id = str(prev_row["release_id"])
                    prev_digest = str(prev_row["content_digest"]).strip()
                    installation_effective = "ENABLED"
                    conn.execute(
                        """UPDATE agent.skill_installations
                           SET release_id = %s,
                               desired = 'enabled',
                               effective = 'ENABLED',
                               approved_release_digest = %s,
                               record_version = record_version + 1,
                               activation_generation = activation_generation + 1,
                               revocation_epoch = revocation_epoch + 1,
                               updated_at = %s
                           WHERE tenant_id = %s AND id = %s""",
                        (restored_release_id, prev_digest, now_dt, tenant_id, cand.skill_installation_id),
                    )
                else:
                    installation_effective = "REVOKED"
                    conn.execute(
                        """UPDATE agent.skill_installations
                           SET desired = 'disabled',
                               effective = 'REVOKED',
                               record_version = record_version + 1,
                               revocation_epoch = revocation_epoch + 1,
                               revoked_at = COALESCE(revoked_at, %s),
                               updated_at = %s
                           WHERE tenant_id = %s AND id = %s""",
                        (now_dt, now_dt, tenant_id, cand.skill_installation_id),
                    )

            conn.execute(
                """INSERT INTO agent.skill_audit_events
                   (tenant_id, actor_user_id, action, installation_id, release_id, detail)
                   VALUES (%s, %s, %s, %s, %s, %s::jsonb)""",
                (
                    tenant_id,
                    actor_user_id,
                    f"self_improvement.{mode}",
                    cand.skill_installation_id,
                    cand.skill_release_id,
                    json.dumps(
                        {
                            "candidate_id": cand.candidate_id,
                            "content_digest": cand.content_digest,
                            "reason": reason,
                            "restored_release_id": restored_release_id,
                            "installation_effective": installation_effective,
                        }
                    ),
                ),
            )

        assert updated_row is not None
        return {
            "candidate": self._candidate_from_row(updated_row),
            "revoked_digest": cand.content_digest,
            "restored_release_id": restored_release_id,
            "installation_effective": installation_effective,
        }
