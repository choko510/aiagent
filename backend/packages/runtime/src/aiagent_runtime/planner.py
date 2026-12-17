"""Goal constraint representation, DAG planning, replanning, loop guards, and control state (BE-01 / CAMP-A R1, R2, R8)."""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class StepStatus(StrEnum):
    PENDING = "pending"
    READY = "ready"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    WAITING_INPUT = "waiting_input"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    SUPERSEDED = "superseded"


class RunControlStatus(StrEnum):
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ReplanTrigger(StrEnum):
    TOOL_FAILURE = "tool_failure"
    NEW_EVIDENCE = "new_evidence"
    PREMISE_BROKEN = "premise_broken"
    USER_STEER = "user_steer"
    PROVIDER_FAILURE = "provider_failure"
    BUDGET_LOW = "budget_low"
    SUBAGENT_FAILURE = "subagent_failure"


class LoopGuardAction(StrEnum):
    ALLOW = "allow"
    CHANGE_STRATEGY = "change_strategy"
    REPLAN = "replan"
    ASK_USER = "ask_user"
    SAFE_STOP = "safe_stop"


@dataclass(frozen=True, slots=True)
class LoopGuardVerdict:
    action: LoopGuardAction
    reason: str = ""
    stalled_steps: int = 0
    stalled_spend_micro_usd: int = 0


class PlanValidationError(ValueError):
    """Raised when a plan violates DAG, dependency, or constraint invariants."""


def _dedupe_clean_tuple(items: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        cleaned = raw.strip()
        if not cleaned:
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            out.append(cleaned)
    return tuple(out)


_USD_RE = re.compile(
    r"(?:budget|under|max(?:imum)?|limit|cap)?\s*(?:\$\s*(\d+(?:\.\d+)?)|(\d+(?:\.\d+)?)\s*(?:usd|dollars?))",
    re.IGNORECASE,
)
_MICRO_USD_RE = re.compile(r"(\d+)\s*micro[_\s-]*usd", re.IGNORECASE)
_FORBIDDEN_RE = re.compile(
    r"\b(?:do\s+not|don't|never|forbid|must\s+not|cannot|can't)\s+([a-z0-9_]+(?:\s+[a-z0-9_-]+){0,3})",
    re.IGNORECASE,
)
_CONSTRAINT_RE = re.compile(
    r"(?:^|[.;\n])\s*((?:must|do\s+not|don't|never|cannot|can't|only|without|constraint\s*:|read-only)[^.;\n]*)",
    re.IGNORECASE,
)
_PREF_RE = re.compile(
    r"(?:^|[.;\n])\s*((?:prefer|ideally|if\s+possible|nice\s+to\s+have)[^.;\n]*)",
    re.IGNORECASE,
)
_CRITERIA_RE = re.compile(
    r"(?:^|[.;\n])\s*(?:acceptance\s+criteria\s*:|verify\s+that|ensure\s+that|must\s+include)\s*([^.;\n]+)",
    re.IGNORECASE,
)
_APPROVAL_RE = re.compile(
    r"\b(require(?:s|d)?\s+approval|approval\s+required|ask\s+before\s+[a-z0-9_\s]+|confirm\s+before\s+[a-z0-9_\s]+)",
    re.IGNORECASE,
)
_EVIDENCE_RE = re.compile(
    r"\b(cite\s+sources?|with\s+citations?|with\s+evidence|with\s+proof|provide\s+receipts?|grounded\s+citations?)\b",
    re.IGNORECASE,
)
_MULTISTEP_CUE_RE = re.compile(
    r"\b(first\b.+\bthen\b|step\s*1\b|and\s+then\b|after\s+that\b|compare\b.+\band\b|research\b.+\band\b|"
    r"fetch\b.+\band\b|build\b.+\band\b|analyze\b.+\band\b|verify\b.+\band\b|migrate\b|deploy\b|benchmark\b)",
    re.IGNORECASE | re.DOTALL,
)

# R16-03: Japanese constraint / criteria / approval / evidence / budget extractors
_JP_CONSTRAINT_RE = re.compile(
    r"(?:^|[。、\n])\s*([^。\n]*(?:必ず|禁止|してはいけない|しないで|読み取り専用|変更禁止|送信禁止|削除禁止|のみ|以外禁止|厳守)[^。\n]*)"
)
_JP_FORBIDDEN_RE = re.compile(
    r"(送信禁止|削除禁止|変更禁止|実行禁止|外部送信禁止|書き込み禁止|送信しない|削除しない|変更しない|実行しない)"
)
_JP_CRITERIA_RE = re.compile(r"(?:完了条件|受け入れ条件|達成条件)\s*[：:]\s*([^。\n]+)")
_JP_APPROVAL_RE = re.compile(r"(承認必須|承認が必要|実行前に承認|送信前に承認|確認してから[^。\n]{0,20})")
_JP_EVIDENCE_RE = re.compile(r"(根拠を示|出典を明記|証拠付き|証跡を|エビデンス)")
_DOMAIN_RE = re.compile(
    r"\b(?:only\s+(?:domain|host|url)|allowed\s+host)\s*[:=]?\s*([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE
)
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_REQ_ID_RE = re.compile(
    r"""(?:"|')?(?:request_id|trace_id|nonce|timestamp|ts)(?:"|')?\s*[:=]\s*(?:"|')?[A-Za-z0-9._-]+(?:"|')?""",
    re.IGNORECASE,
)


def normalize_evidence_text(text: str) -> str:
    """Normalize volatile timestamps, UUIDs, and request IDs before evidence digesting (R16-08)."""
    s = _ISO_TS_RE.sub("<TS>", text)
    s = _UUID_RE.sub("<UUID>", s)
    s = _REQ_ID_RE.sub("<ID>", s)
    return re.sub(r"\s+", " ", s).strip()


@dataclass(frozen=True, slots=True)
class GoalSpec:
    """Explicit, immutable representation of a task goal and its hard constraints."""

    goal_id: str
    objective: str
    constraints: tuple[str, ...] = ()
    acceptance_criteria: tuple[str, ...] = ()
    forbidden_tools: frozenset[str] = frozenset()
    max_steps: int = 32
    max_replans: int = 3
    max_micro_usd: int | None = None
    max_identical_actions: int = 3
    hard_constraints: tuple[str, ...] = ()
    soft_preferences: tuple[str, ...] = ()
    allowed_tools: frozenset[str] | None = None
    forbidden_actions: frozenset[str] = frozenset()
    deadline_at: str | None = None
    required_approvals: tuple[str, ...] = ()
    evidence_requirements: tuple[str, ...] = ()
    source: str = "user"
    network_destinations: frozenset[str] = frozenset()
    workspace_scope: str | None = None
    ambiguous_constraints: tuple[str, ...] = ()
    parent_authority_ref: str | None = None

    def __post_init__(self) -> None:
        if not self.goal_id.strip():
            raise PlanValidationError("goal_id must be non-empty")
        if not self.objective.strip():
            raise PlanValidationError("objective must be non-empty")
        if self.max_steps < 1:
            raise PlanValidationError("max_steps must be >= 1")
        if self.max_replans < 0:
            raise PlanValidationError("max_replans must be >= 0")
        if self.max_identical_actions < 1:
            raise PlanValidationError("max_identical_actions must be >= 1")
        if self.max_micro_usd is not None and self.max_micro_usd < 0:
            raise PlanValidationError("max_micro_usd must be >= 0")
        if self.source not in ("user", "steer", "delegation"):
            raise PlanValidationError(f"source must be 'user', 'steer', or 'delegation', got {self.source!r}")

        merged_hard = _dedupe_clean_tuple((*self.constraints, *self.hard_constraints))
        object.__setattr__(self, "constraints", merged_hard)
        object.__setattr__(self, "hard_constraints", merged_hard)
        object.__setattr__(self, "soft_preferences", _dedupe_clean_tuple(self.soft_preferences))
        object.__setattr__(self, "acceptance_criteria", _dedupe_clean_tuple(self.acceptance_criteria))
        object.__setattr__(self, "required_approvals", _dedupe_clean_tuple(self.required_approvals))
        object.__setattr__(self, "evidence_requirements", _dedupe_clean_tuple(self.evidence_requirements))

    def canonical_sha256(self) -> str:
        payload = {
            "goal_id": self.goal_id,
            "objective": self.objective,
            "hard_constraints": list(self.hard_constraints),
            "soft_preferences": list(self.soft_preferences),
            "acceptance_criteria": list(self.acceptance_criteria),
            "allowed_tools": sorted(self.allowed_tools) if self.allowed_tools is not None else None,
            "forbidden_tools": sorted(self.forbidden_tools),
            "forbidden_actions": sorted(self.forbidden_actions),
            "max_steps": self.max_steps,
            "max_replans": self.max_replans,
            "max_micro_usd": self.max_micro_usd,
            "max_identical_actions": self.max_identical_actions,
            "deadline_at": self.deadline_at,
            "required_approvals": list(self.required_approvals),
            "evidence_requirements": list(self.evidence_requirements),
            "source": self.source,
            "network_destinations": sorted(self.network_destinations),
            "workspace_scope": self.workspace_scope,
            "parent_authority_ref": self.parent_authority_ref,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal_id": self.goal_id,
            "objective": self.objective,
            "constraints": list(self.hard_constraints),
            "hard_constraints": list(self.hard_constraints),
            "soft_preferences": list(self.soft_preferences),
            "acceptance_criteria": list(self.acceptance_criteria),
            "allowed_tools": sorted(self.allowed_tools) if self.allowed_tools is not None else None,
            "forbidden_tools": sorted(self.forbidden_tools),
            "forbidden_actions": sorted(self.forbidden_actions),
            "max_steps": self.max_steps,
            "max_replans": self.max_replans,
            "max_micro_usd": self.max_micro_usd,
            "max_identical_actions": self.max_identical_actions,
            "deadline_at": self.deadline_at,
            "required_approvals": list(self.required_approvals),
            "evidence_requirements": list(self.evidence_requirements),
            "source": self.source,
            "network_destinations": sorted(self.network_destinations),
            "workspace_scope": self.workspace_scope,
            "ambiguous_constraints": list(self.ambiguous_constraints),
            "parent_authority_ref": self.parent_authority_ref,
            "immutable_sha256": self.canonical_sha256(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GoalSpec:
        raw_constraints = tuple(str(x) for x in d.get("constraints", ()))
        raw_hard = tuple(str(x) for x in d.get("hard_constraints", ()))
        max_micro = d.get("max_micro_usd")
        if max_micro is None and "budget_micro_usd" in d:
            max_micro = d.get("budget_micro_usd")
        return cls(
            goal_id=str(d["goal_id"]),
            objective=str(d["objective"]),
            constraints=raw_constraints,
            hard_constraints=raw_hard,
            soft_preferences=tuple(str(x) for x in d.get("soft_preferences", ())),
            acceptance_criteria=tuple(str(x) for x in d.get("acceptance_criteria", ())),
            allowed_tools=(
                frozenset(str(x) for x in d["allowed_tools"]) if d.get("allowed_tools") is not None else None
            ),
            forbidden_tools=frozenset(str(x) for x in d.get("forbidden_tools", ())),
            forbidden_actions=frozenset(str(x) for x in d.get("forbidden_actions", ())),
            max_steps=int(d.get("max_steps", 32)),
            max_replans=int(d.get("max_replans", 3)),
            max_micro_usd=int(max_micro) if max_micro is not None else None,
            max_identical_actions=int(d.get("max_identical_actions", 3)),
            deadline_at=str(d["deadline_at"]) if d.get("deadline_at") is not None else None,
            required_approvals=tuple(str(x) for x in d.get("required_approvals", ())),
            evidence_requirements=tuple(str(x) for x in d.get("evidence_requirements", ())),
            source=str(d.get("source", "user")),
            network_destinations=frozenset(str(x) for x in d.get("network_destinations", ())),
            workspace_scope=str(d["workspace_scope"]) if d.get("workspace_scope") is not None else None,
            ambiguous_constraints=tuple(str(x) for x in d.get("ambiguous_constraints", ())),
            parent_authority_ref=str(d["parent_authority_ref"]) if d.get("parent_authority_ref") is not None else None,
        )

    @classmethod
    def extract_from_goal_text(
        cls,
        goal_id: str,
        goal_text: str,
        *,
        source: str = "user",
        max_steps: int = 32,
        max_replans: int = 3,
        max_micro_usd: int | None = None,
        allowed_tools: frozenset[str] | None = None,
        forbidden_tools: frozenset[str] = frozenset(),
        deadline_at: str | None = None,
    ) -> GoalSpec:
        """Deterministically extract hard constraints, budget, forbidden actions, and criteria from goal text."""
        text = goal_text.strip()
        if not text:
            raise PlanValidationError("goal_text must be non-empty")

        resolved_budget = max_micro_usd
        if resolved_budget is None:
            m_micro = _MICRO_USD_RE.search(text)
            if m_micro:
                resolved_budget = int(m_micro.group(1))
            else:
                m_usd = _USD_RE.search(text)
                if m_usd:
                    amount_str = m_usd.group(1) or m_usd.group(2)
                    if amount_str is not None:
                        resolved_budget = round(float(amount_str) * 1_000_000)

        hard_constraints: list[str] = []
        for match in _CONSTRAINT_RE.finditer(text):
            clause = match.group(1).strip().rstrip(",;.")
            if clause:
                hard_constraints.append(clause)
        if re.search(r"\bread-only\b", text, re.IGNORECASE):
            hard_constraints.append("read-only")

        forbidden_actions: set[str] = set()
        for match in _FORBIDDEN_RE.finditer(text):
            action = re.sub(r"\s+", "_", match.group(1).strip().lower()).strip("_")
            if action:
                forbidden_actions.add(action)

        for match in _JP_CONSTRAINT_RE.finditer(text):
            clause = match.group(1).strip()
            if clause:
                hard_constraints.append(clause)
        if "読み取り専用" in text:
            hard_constraints.append("read-only")
        for match in _JP_FORBIDDEN_RE.finditer(text):
            tok = match.group(1).strip()
            if "送信" in tok:
                forbidden_actions.add("send_message")
            elif "削除" in tok:
                forbidden_actions.add("delete")
            elif "変更" in tok or "書き込み" in tok:
                forbidden_actions.add("write")
            elif "実行" in tok:
                forbidden_actions.add("execute")

        soft_prefs = [m.group(1).strip().rstrip(",;.") for m in _PREF_RE.finditer(text) if m.group(1).strip()]
        criteria = [m.group(1).strip().rstrip(",;.") for m in _CRITERIA_RE.finditer(text) if m.group(1).strip()]
        criteria.extend(m.group(1).strip() for m in _JP_CRITERIA_RE.finditer(text) if m.group(1).strip())
        approvals = [m.group(1).strip().rstrip(",;.") for m in _APPROVAL_RE.finditer(text) if m.group(1).strip()]
        approvals.extend(m.group(1).strip() for m in _JP_APPROVAL_RE.finditer(text) if m.group(1).strip())
        evidence = [m.group(1).strip().rstrip(",;.") for m in _EVIDENCE_RE.finditer(text) if m.group(1).strip()]
        evidence.extend(m.group(1).strip() for m in _JP_EVIDENCE_RE.finditer(text) if m.group(1).strip())
        net_dests = frozenset(m.group(1).lower() for m in _DOMAIN_RE.finditer(text) if m.group(1).strip())

        return cls(
            goal_id=goal_id,
            objective=text,
            hard_constraints=tuple(hard_constraints),
            soft_preferences=tuple(soft_prefs),
            acceptance_criteria=tuple(criteria),
            allowed_tools=allowed_tools,
            forbidden_tools=forbidden_tools,
            forbidden_actions=frozenset(forbidden_actions),
            max_steps=max_steps,
            max_replans=max_replans,
            max_micro_usd=resolved_budget,
            deadline_at=deadline_at,
            required_approvals=tuple(approvals),
            evidence_requirements=tuple(evidence),
            source=source,
            network_destinations=net_dests,
        )

    def assert_constraints_preserved(self, candidate: GoalSpec) -> None:
        """Raise PlanValidationError if candidate drops or weakens any authoritative constraint."""
        cand_hard = {c.strip().lower() for c in candidate.hard_constraints}
        missing_hard = [c for c in self.hard_constraints if c.strip().lower() not in cand_hard]
        if missing_hard:
            raise PlanValidationError(f"candidate dropped hard constraints: {missing_hard}")

        missing_tools = sorted(self.forbidden_tools - candidate.forbidden_tools)
        if missing_tools:
            raise PlanValidationError(f"candidate dropped forbidden tools: {missing_tools}")

        cand_forbidden_all = candidate.forbidden_actions | candidate.forbidden_tools
        missing_actions = sorted(self.forbidden_actions - cand_forbidden_all)
        if missing_actions:
            raise PlanValidationError(f"candidate dropped forbidden actions: {missing_actions}")

        if self.allowed_tools is not None and (
            candidate.allowed_tools is None or not candidate.allowed_tools.issubset(self.allowed_tools)
        ):
            raise PlanValidationError(
                f"candidate widened allowed_tools beyond {sorted(self.allowed_tools)}: "
                f"{sorted(candidate.allowed_tools) if candidate.allowed_tools is not None else None}"
            )

        if self.max_micro_usd is not None and (
            candidate.max_micro_usd is None or candidate.max_micro_usd > self.max_micro_usd
        ):
            raise PlanValidationError(
                f"candidate weakened budget ceiling ({self.max_micro_usd} -> {candidate.max_micro_usd})"
            )

        cand_approvals = {a.strip().lower() for a in candidate.required_approvals}
        missing_approvals = [a for a in self.required_approvals if a.strip().lower() not in cand_approvals]
        if missing_approvals:
            raise PlanValidationError(f"candidate dropped required approvals: {missing_approvals}")

        if self.network_destinations and (
            not candidate.network_destinations or not candidate.network_destinations.issubset(self.network_destinations)
        ):
            raise PlanValidationError(
                f"candidate widened network_destinations beyond {sorted(self.network_destinations)}"
            )

        if self.workspace_scope is not None and candidate.workspace_scope != self.workspace_scope:
            raise PlanValidationError(
                f"candidate altered workspace_scope ({self.workspace_scope!r} -> {candidate.workspace_scope!r})"
            )

        if self.parent_authority_ref is not None and candidate.parent_authority_ref != self.parent_authority_ref:
            raise PlanValidationError(
                f"candidate altered parent_authority_ref ({self.parent_authority_ref!r} -> {candidate.parent_authority_ref!r})"
            )


def should_use_planner(goal_spec: GoalSpec, *, message_count: int = 1) -> bool:
    """Return True when constraints, criteria, or multi-step cues warrant DAG planning; False for trivial chat."""
    if (
        goal_spec.hard_constraints
        or goal_spec.acceptance_criteria
        or goal_spec.forbidden_tools
        or goal_spec.forbidden_actions
        or goal_spec.allowed_tools is not None
        or goal_spec.required_approvals
        or goal_spec.evidence_requirements
        or goal_spec.deadline_at is not None
        or goal_spec.max_micro_usd is not None
        or goal_spec.source == "steer"
    ):
        return True
    obj = goal_spec.objective.strip()
    if "\n- " in obj or "\n1." in obj or _MULTISTEP_CUE_RE.search(obj) is not None:
        return True
    return len(obj) >= 160 and message_count >= 1


@dataclass(slots=True)
class PlanStep:
    """Single bounded step inside an execution DAG."""

    step_id: str
    description: str
    tool_name: str | None = None
    depends_on: tuple[str, ...] = ()
    required: bool = True
    status: StepStatus = StepStatus.PENDING
    output_summary: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    error: str | None = None
    expected_result: str = ""
    budget_reservation_micro_usd: int = 0
    approval_required: bool = False
    verification_required: bool = True
    parallel_group: str | None = None
    subagent_id: str | None = None
    artifact_ids: list[str] = field(default_factory=list)
    tool_call_ids: list[str] = field(default_factory=list)
    expected_args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "description": self.description,
            "tool_name": self.tool_name,
            "depends_on": list(self.depends_on),
            "required": self.required,
            "status": self.status.value,
            "output_summary": self.output_summary,
            "evidence_ids": list(self.evidence_ids),
            "error": self.error,
            "expected_result": self.expected_result,
            "budget_reservation_micro_usd": self.budget_reservation_micro_usd,
            "approval_required": self.approval_required,
            "verification_required": self.verification_required,
            "parallel_group": self.parallel_group,
            "subagent_id": self.subagent_id,
            "artifact_ids": list(self.artifact_ids),
            "tool_call_ids": list(self.tool_call_ids),
            "expected_args": dict(self.expected_args),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PlanStep:
        return cls(
            step_id=str(d["step_id"]),
            description=str(d["description"]),
            tool_name=str(d["tool_name"]) if d.get("tool_name") is not None else None,
            depends_on=tuple(str(x) for x in d.get("depends_on", ())),
            required=bool(d.get("required", True)),
            status=StepStatus(str(d.get("status", StepStatus.PENDING.value))),
            output_summary=str(d["output_summary"]) if d.get("output_summary") is not None else None,
            evidence_ids=[str(x) for x in d.get("evidence_ids", [])],
            error=str(d["error"]) if d.get("error") is not None else None,
            expected_result=str(d.get("expected_result", "")),
            budget_reservation_micro_usd=int(d.get("budget_reservation_micro_usd", 0)),
            approval_required=bool(d.get("approval_required", False)),
            verification_required=bool(d.get("verification_required", True)),
            parallel_group=str(d["parallel_group"]) if d.get("parallel_group") is not None else None,
            subagent_id=str(d["subagent_id"]) if d.get("subagent_id") is not None else None,
            artifact_ids=[str(x) for x in d.get("artifact_ids", [])],
            tool_call_ids=[str(x) for x in d.get("tool_call_ids", [])],
            expected_args=dict(d.get("expected_args") or {}),
        )


@dataclass(slots=True)
class ExplorationLoopGuard:
    """Detects and blocks repetitive, non-productive exploration loops (R8)."""

    max_repeats: int = 3
    max_plan_repeats: int = 2
    max_stalled_steps: int = 3
    max_stalled_spend_micro_usd: int = 500_000
    allow_legitimate_wait: bool = True
    _counts: dict[str, int] = field(default_factory=dict)
    _plan_counts: dict[str, int] = field(default_factory=dict)
    _stalled_steps: int = 0
    _stalled_spend_micro_usd: int = 0
    _seen_evidence_digests: set[str] = field(default_factory=set)

    def fingerprint(self, tool_name: str, args: dict[str, Any]) -> str:
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

    def record_and_check(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        is_external_wait: bool = False,
    ) -> bool:
        """Record an action and return True if allowed, False if loop limit exceeded."""
        if is_external_wait and self.allow_legitimate_wait:
            return True
        fp = self.fingerprint(tool_name, args)
        count = self._counts.get(fp, 0) + 1
        self._counts[fp] = count
        return count <= self.max_repeats

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        is_external_wait: bool = False,
    ) -> LoopGuardVerdict:
        """Record a tool call and return a structured LoopGuardVerdict."""
        if is_external_wait and self.allow_legitimate_wait:
            return LoopGuardVerdict(
                action=LoopGuardAction.ALLOW,
                reason="legitimate external wait permitted",
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        fp = self.fingerprint(tool_name, args)
        count = self._counts.get(fp, 0) + 1
        self._counts[fp] = count
        if count <= self.max_repeats:
            return LoopGuardVerdict(
                action=LoopGuardAction.ALLOW,
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        if count == self.max_repeats + 1:
            return LoopGuardVerdict(
                action=LoopGuardAction.CHANGE_STRATEGY,
                reason=f"identical tool call {tool_name!r} repeated {count} times",
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        if count == self.max_repeats + 2:
            return LoopGuardVerdict(
                action=LoopGuardAction.REPLAN,
                reason=f"identical tool call {tool_name!r} persisted ({count} times)",
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        return LoopGuardVerdict(
            action=LoopGuardAction.SAFE_STOP,
            reason=f"identical tool call {tool_name!r} loop hard limit exceeded ({count} times)",
            stalled_steps=self._stalled_steps,
            stalled_spend_micro_usd=self._stalled_spend_micro_usd,
        )

    def record_plan_hash(self, plan_sha: str) -> bool:
        """Record a generated plan hash; return True if within limit, False if regenerating identical plans."""
        count = self._plan_counts.get(plan_sha, 0) + 1
        self._plan_counts[plan_sha] = count
        return count <= self.max_plan_repeats

    def observe_evidence_digest(
        self,
        digest: str,
        spent_delta_micro_usd: int = 0,
        *,
        is_external_wait: bool = False,
    ) -> LoopGuardVerdict:
        """Deduplicate evidence digests and delegate to record_evidence_progress."""
        is_new = bool(digest) and digest not in self._seen_evidence_digests
        if is_new:
            self._seen_evidence_digests.add(digest)
        return self.record_evidence_progress(
            1 if is_new else 0,
            spent_delta_micro_usd,
            is_external_wait=is_external_wait,
        )

    def record_evidence_progress(
        self,
        new_evidence_count: int,
        spent_delta_micro_usd: int,
        *,
        is_external_wait: bool = False,
    ) -> LoopGuardVerdict:
        """Track progress vs. spend; escalate when exploring without new evidence."""
        if is_external_wait and self.allow_legitimate_wait:
            return LoopGuardVerdict(
                action=LoopGuardAction.ALLOW,
                reason="legitimate external wait permitted",
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        if new_evidence_count > 0:
            self._stalled_steps = 0
            self._stalled_spend_micro_usd = 0
            return LoopGuardVerdict(
                action=LoopGuardAction.ALLOW,
                reason="new evidence observed",
                stalled_steps=0,
                stalled_spend_micro_usd=0,
            )
        self._stalled_steps += 1
        self._stalled_spend_micro_usd += max(0, spent_delta_micro_usd)
        if (
            self._stalled_spend_micro_usd >= self.max_stalled_spend_micro_usd * 2
            or self._stalled_steps >= self.max_stalled_steps + 3
        ):
            return LoopGuardVerdict(
                action=LoopGuardAction.SAFE_STOP,
                reason=(
                    f"no new evidence after {self._stalled_steps} steps "
                    f"({self._stalled_spend_micro_usd} micro_usd spent)"
                ),
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        if self._stalled_steps == self.max_stalled_steps + 2:
            return LoopGuardVerdict(
                action=LoopGuardAction.ASK_USER,
                reason=f"stalled without new evidence for {self._stalled_steps} steps; user guidance needed",
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        if (
            self._stalled_steps == self.max_stalled_steps + 1
            or self._stalled_spend_micro_usd >= self.max_stalled_spend_micro_usd
        ):
            return LoopGuardVerdict(
                action=LoopGuardAction.REPLAN,
                reason=(
                    f"exploration stalled without new evidence "
                    f"(steps={self._stalled_steps}, spend={self._stalled_spend_micro_usd})"
                ),
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        if self._stalled_steps >= self.max_stalled_steps:
            return LoopGuardVerdict(
                action=LoopGuardAction.CHANGE_STRATEGY,
                reason=f"no new evidence across {self._stalled_steps} consecutive steps",
                stalled_steps=self._stalled_steps,
                stalled_spend_micro_usd=self._stalled_spend_micro_usd,
            )
        return LoopGuardVerdict(
            action=LoopGuardAction.ALLOW,
            stalled_steps=self._stalled_steps,
            stalled_spend_micro_usd=self._stalled_spend_micro_usd,
        )

    def count_of(self, tool_name: str, args: dict[str, Any]) -> int:
        return self._counts.get(self.fingerprint(tool_name, args), 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_repeats": self.max_repeats,
            "max_plan_repeats": self.max_plan_repeats,
            "max_stalled_steps": self.max_stalled_steps,
            "max_stalled_spend_micro_usd": self.max_stalled_spend_micro_usd,
            "allow_legitimate_wait": self.allow_legitimate_wait,
            "counts": dict(self._counts),
            "plan_counts": dict(self._plan_counts),
            "stalled_steps": self._stalled_steps,
            "stalled_spend_micro_usd": self._stalled_spend_micro_usd,
            "seen_evidence_digests": sorted(self._seen_evidence_digests),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ExplorationLoopGuard:
        return cls(
            max_repeats=int(d.get("max_repeats", 3)),
            max_plan_repeats=int(d.get("max_plan_repeats", 2)),
            max_stalled_steps=int(d.get("max_stalled_steps", 3)),
            max_stalled_spend_micro_usd=int(d.get("max_stalled_spend_micro_usd", 500_000)),
            allow_legitimate_wait=bool(d.get("allow_legitimate_wait", True)),
            _counts={str(k): int(v) for k, v in dict(d.get("counts", {})).items()},
            _plan_counts={str(k): int(v) for k, v in dict(d.get("plan_counts", {})).items()},
            _stalled_steps=int(d.get("stalled_steps", 0)),
            _stalled_spend_micro_usd=int(d.get("stalled_spend_micro_usd", 0)),
            _seen_evidence_digests={str(x) for x in d.get("seen_evidence_digests", ())},
        )


@dataclass(slots=True)
class ExecutionPlan:
    """Validated DAG execution plan with mid-run replanning and control state."""

    goal: GoalSpec
    steps: dict[str, PlanStep]
    revision: int = 1
    replan_count: int = 0
    control_status: RunControlStatus = RunControlStatus.RUNNING
    steer_notes: list[str] = field(default_factory=list)
    planner_llm_calls: int = 0
    planner_latency_ms: int = 0
    last_replan_reason: str = "initial"
    replan_history: list[dict[str, Any]] = field(default_factory=list)
    loop_guard: ExplorationLoopGuard = field(init=False)

    def __post_init__(self) -> None:
        self.loop_guard = ExplorationLoopGuard(max_repeats=self.goal.max_identical_actions)
        self.validate()

    def plan_sha256(self) -> str:
        canonical = json.dumps(
            [
                {
                    "step_id": sid,
                    "description": st.description,
                    "tool_name": st.tool_name,
                    "depends_on": list(st.depends_on),
                    "required": st.required,
                }
                for sid, st in sorted(self.steps.items())
            ],
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def build_initial_plan(
        cls,
        goal: GoalSpec,
        steps: list[PlanStep] | None = None,
        *,
        planner_llm_calls: int = 0,
        planner_latency_ms: int = 0,
    ) -> ExecutionPlan:
        """Build and validate an initial DAG ExecutionPlan from a GoalSpec."""
        if steps is not None:
            step_map = {st.step_id: st for st in steps}
        else:
            step_map = {}
            if goal.acceptance_criteria:
                crit_ids: list[str] = []
                max_work = max(1, goal.max_steps - 1) if goal.max_steps > 1 else 1
                for idx, criterion in enumerate(goal.acceptance_criteria[:max_work], start=1):
                    sid = f"step_{idx}"
                    crit_ids.append(sid)
                    step_map[sid] = PlanStep(
                        step_id=sid,
                        description=criterion,
                        expected_result=criterion,
                        approval_required=bool(goal.required_approvals),
                        verification_required=True,
                    )
                if len(step_map) < goal.max_steps:
                    step_map["verify"] = PlanStep(
                        step_id="verify",
                        description="Verify acceptance criteria and hard constraints",
                        depends_on=tuple(crit_ids),
                        expected_result="All required criteria verified",
                        verification_required=True,
                    )
            else:
                step_map["execute"] = PlanStep(
                    step_id="execute",
                    description=goal.objective,
                    expected_result="Objective satisfied",
                    approval_required=bool(goal.required_approvals),
                    verification_required=True,
                )
                if goal.evidence_requirements and goal.max_steps >= 2:
                    step_map["verify"] = PlanStep(
                        step_id="verify",
                        description="Verify evidence requirements",
                        depends_on=("execute",),
                        expected_result="Grounded evidence verified",
                        verification_required=True,
                    )
        plan = cls(
            goal=goal,
            steps=step_map,
            planner_llm_calls=planner_llm_calls,
            planner_latency_ms=planner_latency_ms,
            last_replan_reason="initial",
        )
        plan.loop_guard.record_plan_hash(plan.plan_sha256())
        return plan

    def validate(self) -> None:
        if len(self.steps) > self.goal.max_steps:
            raise PlanValidationError(f"plan has {len(self.steps)} steps exceeding max_steps={self.goal.max_steps}")
        forbidden_surface = self.goal.forbidden_tools | self.goal.forbidden_actions
        for sid, step in self.steps.items():
            if step.step_id != sid:
                raise PlanValidationError(f"step key {sid!r} does not match step_id {step.step_id!r}")
            if step.tool_name and step.tool_name in forbidden_surface:
                raise PlanValidationError(f"step {sid!r} references forbidden tool {step.tool_name!r}")
            if step.tool_name and self.goal.allowed_tools is not None and step.tool_name not in self.goal.allowed_tools:
                raise PlanValidationError(f"step {sid!r} references tool {step.tool_name!r} outside allowed_tools")
            for dep in step.depends_on:
                if dep not in self.steps:
                    raise PlanValidationError(f"step {sid!r} depends on unknown step {dep!r}")
                if dep == sid:
                    raise PlanValidationError(f"step {sid!r} cannot depend on itself")
        # Kahn topological cycle check
        in_deg: dict[str, int] = {sid: 0 for sid in self.steps}
        adj: dict[str, list[str]] = {sid: [] for sid in self.steps}
        for sid, step in self.steps.items():
            for dep in step.depends_on:
                adj[dep].append(sid)
                in_deg[sid] += 1
        q = deque(sid for sid, deg in in_deg.items() if deg == 0)
        visited = 0
        while q:
            cur = q.popleft()
            visited += 1
            for nxt in adj[cur]:
                in_deg[nxt] -= 1
                if in_deg[nxt] == 0:
                    q.append(nxt)
        if visited != len(self.steps):
            raise PlanValidationError("plan dependency graph contains a cycle")

    def refresh_ready_steps(self) -> list[PlanStep]:
        """Promote eligible PENDING steps whose dependencies are all COMPLETED to READY."""
        if self.control_status != RunControlStatus.RUNNING:
            return []
        promoted: list[PlanStep] = []
        for step in self.steps.values():
            if step.status == StepStatus.PENDING and all(
                self.steps[d].status == StepStatus.COMPLETED for d in step.depends_on
            ):
                step.status = StepStatus.READY
                promoted.append(step)
        return promoted

    def ready_steps(self) -> list[PlanStep]:
        if self.control_status != RunControlStatus.RUNNING:
            return []
        ready: list[PlanStep] = []
        for step in self.steps.values():
            if step.status not in (StepStatus.PENDING, StepStatus.READY):
                continue
            if all(self.steps[d].status == StepStatus.COMPLETED for d in step.depends_on):
                ready.append(step)
        return ready

    def mark_running(self, step_id: str) -> None:
        if self.control_status != RunControlStatus.RUNNING:
            raise PlanValidationError(f"cannot start step while control_status={self.control_status}")
        step = self.steps[step_id]
        if step.status not in (
            StepStatus.PENDING,
            StepStatus.READY,
            StepStatus.WAITING_APPROVAL,
            StepStatus.WAITING_INPUT,
        ):
            raise PlanValidationError(f"step {step_id!r} is {step.status}, expected pending/ready/waiting")
        unmet = [d for d in step.depends_on if self.steps[d].status != StepStatus.COMPLETED]
        if unmet:
            raise PlanValidationError(f"step {step_id!r} has unmet dependencies: {unmet}")
        step.status = StepStatus.RUNNING

    def mark_waiting_approval(self, step_id: str) -> None:
        self.steps[step_id].status = StepStatus.WAITING_APPROVAL

    def mark_waiting_input(self, step_id: str) -> None:
        self.steps[step_id].status = StepStatus.WAITING_INPUT

    def mark_superseded(self, step_id: str) -> None:
        self.steps[step_id].status = StepStatus.SUPERSEDED

    def bind_tool_call(self, step_id: str, tool_call_id: str) -> None:
        if tool_call_id and tool_call_id not in self.steps[step_id].tool_call_ids:
            self.steps[step_id].tool_call_ids.append(tool_call_id)

    def bind_subagent(self, step_id: str, subagent_id: str) -> None:
        self.steps[step_id].subagent_id = subagent_id

    def bind_artifact(self, step_id: str, artifact_id: str) -> None:
        if artifact_id and artifact_id not in self.steps[step_id].artifact_ids:
            self.steps[step_id].artifact_ids.append(artifact_id)

    @staticmethod
    def _args_compatible(step: PlanStep, tool_args: dict[str, Any] | None) -> bool:
        if not step.expected_args or tool_args is None:
            return True
        return all(tool_args.get(k) == v for k, v in step.expected_args.items())

    @staticmethod
    def _unbound_step_compatible_with_tool(step: PlanStep, tool_name: str) -> bool:
        """Prevent unrelated read-only/search tools from being bound to artifact-generation or mutating steps (R17-03)."""
        text = f"{step.description} {step.expected_result}".lower()
        artifact_markers = (
            "generate_artifact",
            "artifact:",
            "create file",
            "create artifact",
            "build report",
            "成果物",
            "ファイル生成",
        )
        if any(m in text for m in artifact_markers) and tool_name in ("search", "http_fetch", "read_file"):
            return False
        send_markers = ("send_message", "send email", "送信")
        return not (any(m in text for m in send_markers) and tool_name in ("search", "http_fetch", "read_file"))

    def next_step_for_tool(
        self,
        tool_name: str,
        *,
        tool_args: dict[str, Any] | None = None,
        tool_call_id: str | None = None,
    ) -> PlanStep | None:
        """Strictly bind a tool call to its matching PlanStep, enforcing tool match, arg compatibility, DAG deps, and parallel-call safety (R17-03)."""
        # 1. Exact RUNNING step match
        for step in self.steps.values():
            if step.status == StepStatus.RUNNING and step.tool_name == tool_name:
                if tool_call_id and step.tool_call_ids and tool_call_id not in step.tool_call_ids:
                    raise PlanValidationError(
                        f"step {step.step_id!r} already has active tool_call_id {step.tool_call_ids[-1]!r}; "
                        f"parallel conflicting call {tool_call_id!r} rejected"
                    )
                if not self._args_compatible(step, tool_args):
                    raise PlanValidationError(
                        f"tool {tool_name!r} args do not match step {step.step_id!r} expected_args"
                    )
                return step

        # 2. Exact WAITING_APPROVAL / WAITING_INPUT resume match
        for step in self.steps.values():
            if step.status in (StepStatus.WAITING_APPROVAL, StepStatus.WAITING_INPUT) and step.tool_name == tool_name:
                if not self._args_compatible(step, tool_args):
                    raise PlanValidationError(
                        f"tool {tool_name!r} args do not match step {step.step_id!r} expected_args"
                    )
                return step

        # 3. Exact PENDING / READY step match — enforce DAG dependencies strictly!
        exact_candidates = [
            st
            for st in self.steps.values()
            if st.tool_name == tool_name and st.status in (StepStatus.PENDING, StepStatus.READY)
        ]
        if exact_candidates:
            unmet_errors: list[str] = []
            for st in exact_candidates:
                unmet = [d for d in st.depends_on if self.steps[d].status != StepStatus.COMPLETED]
                if not unmet:
                    if not self._args_compatible(st, tool_args):
                        raise PlanValidationError(
                            f"tool {tool_name!r} args do not match step {st.step_id!r} expected_args"
                        )
                    return st
                unmet_errors.append(f"{st.step_id}(needs {unmet})")
            raise PlanValidationError(
                f"tool {tool_name!r} cannot execute before dependencies complete: {', '.join(unmet_errors)}"
            )

        # 4. Unbound (tool_name=None) RUNNING/WAITING/READY step, ONLY if semantically compatible (never steal an explicit-tool step!)
        for step in self.steps.values():
            if step.status == StepStatus.RUNNING and step.tool_name is None:
                if not self._unbound_step_compatible_with_tool(step, tool_name):
                    continue
                if tool_call_id and step.tool_call_ids and tool_call_id not in step.tool_call_ids:
                    raise PlanValidationError(
                        f"step {step.step_id!r} already has active tool_call_id {step.tool_call_ids[-1]!r}"
                    )
                return step
        for step in self.steps.values():
            if (
                step.status in (StepStatus.WAITING_APPROVAL, StepStatus.WAITING_INPUT)
                and step.tool_name is None
                and self._unbound_step_compatible_with_tool(step, tool_name)
            ):
                return step
        for step in self.ready_steps():
            if (
                step.tool_name is None
                and self._unbound_step_compatible_with_tool(step, tool_name)
                and self._args_compatible(step, tool_args)
            ):
                return step
        return None

    def incomplete_required_steps(self) -> list[str]:
        """Return all required steps that have not reached COMPLETED (never treat SKIPPED/SUPERSEDED required steps as done)."""
        return [sid for sid, st in self.steps.items() if st.required and st.status != StepStatus.COMPLETED]

    def replan_with_strategy_shift(
        self,
        reason: str,
        *,
        trigger: ReplanTrigger = ReplanTrigger.PREMISE_BROKEN,
        new_evidence_summary: str = "",
        preferred_tool: str | None = None,
    ) -> list[str]:
        """Execute a grounded strategy-shifting replan carrying forward unmet required acceptance criteria while reusing COMPLETED steps (R17-03)."""
        completed_ids = tuple(sid for sid, st in self.steps.items() if st.status == StepStatus.COMPLETED)
        superseded_steps = [
            st
            for st in self.steps.values()
            if st.status not in (StepStatus.COMPLETED, StepStatus.RUNNING, StepStatus.SUPERSEDED)
        ]
        superseded = [st.step_id for st in superseded_steps]
        carried_criteria: list[str] = []
        carried_approval = False
        for st in superseded_steps:
            if st.required:
                cand = (st.expected_result or st.description).strip()
                if cand and cand not in carried_criteria:
                    carried_criteria.append(cand)
                if st.approval_required:
                    carried_approval = True
        if not carried_criteria and self.goal.acceptance_criteria:
            carried_criteria = list(self.goal.acceptance_criteria)
        expected_str = "; ".join(carried_criteria) if carried_criteria else "Satisfy remaining goal acceptance criteria"
        ev_note = f" [evidence: {new_evidence_summary[:100]}]" if new_evidence_summary.strip() else ""
        new_sid = f"replan_r{self.revision + 1}_alt"
        alt_step = PlanStep(
            step_id=new_sid,
            description=f"Recover from {reason[:120]}{ev_note} — fulfill: {expected_str[:200]}",
            tool_name=preferred_tool,
            depends_on=completed_ids,
            required=True,
            expected_result=expected_str,
            approval_required=carried_approval,
            verification_required=True,
        )
        self.replan_for_trigger(trigger, [alt_step], reason=reason)
        if superseded:
            self.replan_history[-1]["superseded_steps"] = superseded
            self.replan_history[-1]["carried_criteria"] = carried_criteria
        return superseded

    def mark_completed(self, step_id: str, *, summary: str = "", evidence_ids: list[str] | None = None) -> None:
        step = self.steps[step_id]
        step.status = StepStatus.COMPLETED
        step.output_summary = summary
        if evidence_ids:
            step.evidence_ids.extend(evidence_ids)

    def mark_failed(self, step_id: str, error: str) -> None:
        step = self.steps[step_id]
        step.status = StepStatus.FAILED
        step.error = error

    def pause(self) -> None:
        if self.control_status == RunControlStatus.RUNNING:
            self.control_status = RunControlStatus.PAUSED

    def resume(self) -> None:
        if self.control_status == RunControlStatus.PAUSED:
            self.control_status = RunControlStatus.RUNNING

    def cancel(self) -> None:
        self.control_status = RunControlStatus.CANCELLED
        for step in self.steps.values():
            if step.status in (
                StepStatus.PENDING,
                StepStatus.READY,
                StepStatus.RUNNING,
                StepStatus.WAITING_APPROVAL,
                StepStatus.WAITING_INPUT,
            ):
                step.status = StepStatus.CANCELLED

    def steer(self, instruction: str) -> None:
        if self.control_status in (RunControlStatus.CANCELLED, RunControlStatus.COMPLETED):
            raise PlanValidationError(f"cannot steer plan in terminal status {self.control_status}")
        cleaned = instruction.strip()
        if cleaned:
            self.steer_notes.append(cleaned)

    def replan(self, new_pending_steps: list[PlanStep], *, allow_drop_required: bool = False) -> None:
        """Replace remaining pending/failed steps while preserving completed history and required acceptance criteria (R17-03)."""
        if self.control_status == RunControlStatus.CANCELLED:
            raise PlanValidationError("cannot replan a cancelled execution")
        if self.replan_count >= self.goal.max_replans:
            raise PlanValidationError(f"replan limit reached ({self.goal.max_replans})")
        preserved = {
            sid: st for sid, st in self.steps.items() if st.status in (StepStatus.COMPLETED, StepStatus.RUNNING)
        }
        dropped_required = [
            st
            for sid, st in self.steps.items()
            if sid not in preserved and st.required and st.status != StepStatus.COMPLETED
        ]
        if dropped_required and not allow_drop_required and not any(st.required for st in new_pending_steps):
            raise PlanValidationError(
                "replan cannot drop all remaining required steps without a replacement required step"
            )
        merged = dict(preserved)
        for st in new_pending_steps:
            if st.step_id in preserved:
                raise PlanValidationError(f"cannot overwrite completed/running step {st.step_id!r}")
            merged[st.step_id] = st
        prev_steps = self.steps
        self.steps = merged
        try:
            self.validate()
        except Exception:
            self.steps = prev_steps
            raise
        self.replan_count += 1
        self.revision += 1

    def replan_for_trigger(
        self,
        trigger: ReplanTrigger,
        new_pending_steps: list[PlanStep],
        *,
        reason: str = "",
        planner_llm_calls: int = 0,
        planner_latency_ms: int = 0,
    ) -> None:
        """Trigger a structured mid-run replan while preserving all COMPLETED steps."""
        self.replan(new_pending_steps)
        self.planner_llm_calls += max(0, planner_llm_calls)
        self.planner_latency_ms += max(0, planner_latency_ms)
        cleaned_reason = reason.strip()
        self.last_replan_reason = f"{trigger.value}: {cleaned_reason}" if cleaned_reason else trigger.value
        self.replan_history.append(
            {
                "revision": self.revision,
                "trigger": trigger.value,
                "reason": cleaned_reason,
            }
        )
        self.loop_guard.record_plan_hash(self.plan_sha256())

    def completion_outcome(self) -> RunControlStatus:
        """Distinguish full completion, partial completion, failure, and cancellation."""
        if self.control_status == RunControlStatus.CANCELLED:
            return RunControlStatus.CANCELLED
        required = [s for s in self.steps.values() if s.required]
        optional = [s for s in self.steps.values() if not s.required]
        if required and all(s.status == StepStatus.COMPLETED for s in required):
            if any(s.status == StepStatus.FAILED for s in optional):
                return RunControlStatus.PARTIAL
            return RunControlStatus.COMPLETED
        if any(s.status == StepStatus.COMPLETED for s in self.steps.values()) and all(
            s.status in (StepStatus.COMPLETED, StepStatus.FAILED, StepStatus.SKIPPED, StepStatus.CANCELLED)
            for s in self.steps.values()
        ):
            return (
                RunControlStatus.PARTIAL
                if any(s.status == StepStatus.FAILED for s in required)
                else RunControlStatus.COMPLETED
            )
        if any(s.status == StepStatus.FAILED for s in required):
            return RunControlStatus.FAILED
        return self.control_status

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal.to_dict(),
            "steps": [st.to_dict() for st in self.steps.values()],
            "revision": self.revision,
            "replan_count": self.replan_count,
            "control_status": self.control_status.value,
            "steer_notes": list(self.steer_notes),
            "planner_llm_calls": self.planner_llm_calls,
            "planner_latency_ms": self.planner_latency_ms,
            "last_replan_reason": self.last_replan_reason,
            "replan_history": list(self.replan_history),
            "loop_guard": self.loop_guard.to_dict(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ExecutionPlan:
        goal = GoalSpec.from_dict(dict(d["goal"]))
        raw_steps = d.get("steps", [])
        if isinstance(raw_steps, dict):
            steps = {str(k): PlanStep.from_dict(dict(v)) for k, v in raw_steps.items()}
        else:
            steps = {str(item["step_id"]): PlanStep.from_dict(dict(item)) for item in raw_steps}
        plan = cls(
            goal=goal,
            steps=steps,
            revision=int(d.get("revision", 1)),
            replan_count=int(d.get("replan_count", 0)),
            control_status=RunControlStatus(str(d.get("control_status", RunControlStatus.RUNNING.value))),
            steer_notes=[str(x) for x in d.get("steer_notes", [])],
            planner_llm_calls=int(d.get("planner_llm_calls", 0)),
            planner_latency_ms=int(d.get("planner_latency_ms", 0)),
            last_replan_reason=str(d.get("last_replan_reason", "initial")),
            replan_history=[dict(x) for x in d.get("replan_history", [])],
        )
        if isinstance(d.get("loop_guard"), dict):
            plan.loop_guard = ExplorationLoopGuard.from_dict(dict(d["loop_guard"]))
        return plan
