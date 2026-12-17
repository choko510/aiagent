"""Persistent Goal model and deterministic zero-LLM idle Heartbeat loop (BE-16, BE-17, BE-22, CAMP-C R1-R3)."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, NamedTuple, Protocol
from zoneinfo import ZoneInfo

DEFAULT_APPROVAL_BOUNDARY: dict[str, Any] = {
    "readOnly": True,
    "requireApprovalFor": ["purchase", "external_send", "watch_mutation"],
}


class GoalState(StrEnum):
    ACTIVE = "active"
    PAUSED = "paused"
    SLEEPING_BUDGET = "sleeping_budget"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class HeartbeatAction(StrEnum):
    NOOP_IDLE = "noop_idle"
    DISPATCH_TASK = "dispatch_task"
    SKIP_DUPLICATE_EVENT = "skip_duplicate_event"
    SKIP_ACTIVE_TASK = "skip_active_task"
    SLEEP_BUDGET_EXHAUSTED = "sleep_budget_exhausted"
    SKIP_STOPPED = "skip_stopped"
    MARK_COMPLETED = "mark_completed"


def compute_effective_feedback_digest(
    entries: list[tuple[str, str, int, str, Any]] | dict[str, Any],
) -> str:
    """Canonical SHA-256 over sorted [(scope, key, version, intent, value_sha256)] entries (R16-07 / C-09)."""
    normalized: list[list[Any]] = []
    if isinstance(entries, dict):
        for key, entry in entries.items():
            scope_val = entry.scope.value if hasattr(entry.scope, "value") else str(entry.scope)
            intent_val = entry.intent.value if hasattr(entry.intent, "value") else str(entry.intent)
            val_raw = json.dumps(entry.value, sort_keys=True, separators=(",", ":"), default=str)
            val_sha = hashlib.sha256(val_raw.encode("utf-8")).hexdigest()
            normalized.append([str(scope_val), str(key), int(entry.version), str(intent_val), val_sha])
    else:
        for scope_s, key_s, ver_i, intent_s, val in entries:
            val_raw = json.dumps(val, sort_keys=True, separators=(",", ":"), default=str)
            val_sha = hashlib.sha256(val_raw.encode("utf-8")).hexdigest()
            normalized.append([str(scope_s), str(key_s), int(ver_i), str(intent_s), val_sha])
    normalized.sort(key=lambda row: (row[0], row[1], row[2], row[3], row[4]))
    raw = json.dumps(normalized, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


_EMPTY_FEEDBACK_DIGEST = compute_effective_feedback_digest([])


def _is_feedback_entry_expired(value: Any, now_utc: datetime) -> bool:
    """Checks optional TTL fields (expires_at / expiresAt / ttl_until) on a feedback value."""
    if not isinstance(value, dict):
        return False
    raw_exp = value.get("expires_at") or value.get("expiresAt") or value.get("ttl_until")
    if not isinstance(raw_exp, str) or not raw_exp.strip():
        return False
    try:
        exp_dt = datetime.fromisoformat(raw_exp.strip().replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=UTC)
        return exp_dt.astimezone(UTC) <= now_utc.astimezone(UTC)
    except ValueError:
        return False


class FeedbackResolution(NamedTuple):
    preferences: dict[str, Any]
    exclusions: list[str]
    feedback_version: int
    effective_feedback_digest: str = _EMPTY_FEEDBACK_DIGEST


class FeedbackPort(Protocol):
    """Typed port for reading active scoped preferences/exclusions for persistent goal planning."""

    def resolve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        goal_id: str,
    ) -> FeedbackResolution: ...


class PostgresFeedbackPort:
    """Integrates with CAMP-B PostgresFeedbackLearningStore.resolve_deterministic honoring scope precedence, TTL, tombstones, and consent (C-09)."""

    def __init__(self, conn: Any, *, require_consent: bool = False, now_utc: datetime | None = None) -> None:
        self._conn = conn
        self._require_consent = require_consent
        self._now_utc = now_utc

    def _consent_allowed(self, *, tenant_id: str, owner_user_id: str, workspace_id: str) -> bool:
        from aiagent_core.control import scope_active

        if not scope_active(self._conn, tenant_id, owner_user_id, workspace_id):
            return False
        fn_row = self._conn.execute(
            "SELECT to_regprocedure('agent.check_memory_consent_active(text,text,text)') IS NOT NULL AS ok"
        ).fetchone()
        if fn_row is not None and bool(fn_row["ok"]):
            consent_row = self._conn.execute(
                "SELECT agent.check_memory_consent_active(%s, %s, 'feedback_learning') AS ok",
                (tenant_id, owner_user_id),
            ).fetchone()
            ok_val = consent_row["ok"] if consent_row is not None else None
            if ok_val is False:
                return False
            return not (self._require_consent and ok_val is not True)
        # Fallback when direct SELECT privilege exists on agent.memory_consents.
        priv = self._conn.execute(
            "SELECT has_table_privilege(current_user, 'agent.memory_consents', 'SELECT') AS ok"
        ).fetchone()
        if priv is not None and bool(priv["ok"]):
            rev = self._conn.execute(
                """
                SELECT granted_at, revoked_at
                  FROM agent.memory_consents
                 WHERE tenant_id = %s::uuid
                   AND owner_user_id = %s::uuid
                   AND recipient = 'feedback_learning'
                 ORDER BY record_version DESC, granted_at DESC
                 LIMIT 1
                """,
                (tenant_id, owner_user_id),
            ).fetchone()
            if rev is not None and rev["revoked_at"] is not None:
                return False
            return not (self._require_consent and (rev is None or rev["granted_at"] is None))
        if self._require_consent:
            row = self._conn.execute(
                "SELECT agent.memory_consent_granted(%s::uuid, %s::uuid, %s) AS ok",
                (tenant_id, owner_user_id, "feedback_learning"),
            ).fetchone()
            if row is None or not bool(row["ok"]):
                return False
        return True

    def resolve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        goal_id: str,
    ) -> FeedbackResolution:
        from aiagent_memory.feedback_learning import (
            FeedbackEntry,
            FeedbackIntent,
            FeedbackProvenance,
            FeedbackScope,
        )

        if not self._consent_allowed(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
        ):
            return FeedbackResolution(
                preferences={},
                exclusions=[],
                feedback_version=0,
                effective_feedback_digest=_EMPTY_FEEDBACK_DIGEST,
            )

        now_utc = self._now_utc or _db_now(self._conn)
        ordered_scopes = [
            (FeedbackScope.USER, owner_user_id),
            (FeedbackScope.WORKSPACE, workspace_id),
            (FeedbackScope.PROJECT, goal_id),
            (FeedbackScope.WATCH, goal_id),
            (FeedbackScope.TASK, goal_id),
        ]
        resolved: dict[str, FeedbackEntry] = {}
        for scope, scope_id in ordered_scopes:
            rows = self._conn.execute(
                """
                SELECT DISTINCT ON (entry_key)
                  entry_id::text, owner_user_id::text, entry_key, version, intent, value_json,
                  content_hash, active, prior_version, source_task_id, evidence_id, reason
                  FROM agent.feedback_learning_entries
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                   AND scope = %s AND scope_id = %s
                 ORDER BY entry_key, version DESC
                """,
                (tenant_id, owner_user_id, workspace_id, scope.value, scope_id),
            ).fetchall()
            for r in rows:
                k = str(r["entry_key"])
                if not bool(r["active"]):
                    resolved.pop(k, None)
                    continue
                if _is_feedback_entry_expired(r["value_json"], now_utc):
                    continue
                resolved[k] = FeedbackEntry(
                    entry_id=str(r["entry_id"]),
                    key=k,
                    intent=FeedbackIntent(str(r["intent"])),
                    scope=scope,
                    scope_id=scope_id,
                    value=r["value_json"],
                    version=int(r["version"]),
                    provenance=FeedbackProvenance(
                        tenant_id,
                        str(r["owner_user_id"]),
                        r["source_task_id"],
                        r["evidence_id"],
                        str(r["reason"] or ""),
                    ),
                    active=True,
                    content_hash=str(r["content_hash"]),
                    prior_version=r["prior_version"],
                )

        active_entries: dict[str, Any] = {}
        preferences: dict[str, Any] = {}
        exclusion_set: set[str] = set()
        feedback_version = 0
        for key in sorted(resolved):
            entry = resolved[key]
            if not entry.active or _is_feedback_entry_expired(entry.value, now_utc):
                continue
            active_entries[key] = entry
            feedback_version += int(entry.version)
            intent = entry.intent.value
            val = entry.value
            if intent == "exclusion":
                if isinstance(val, list):
                    for elem in val:
                        s = str(elem).strip()
                        if s:
                            exclusion_set.add(s)
                elif isinstance(val, str):
                    s = val.strip()
                    if s:
                        exclusion_set.add(s)
                elif val is not None:
                    exclusion_set.add(f"{key}:{json.dumps(val, sort_keys=True)}")
            else:
                preferences[key] = val

        digest = compute_effective_feedback_digest(active_entries)
        return FeedbackResolution(
            preferences=preferences,
            exclusions=sorted(exclusion_set),
            feedback_version=feedback_version,
            effective_feedback_digest=digest,
        )


def _validate_timezone(timezone_id: str) -> ZoneInfo:
    tz_clean = timezone_id.strip()
    if not tz_clean or len(tz_clean) > 64:
        raise ValueError(f"invalid timezone_id: {timezone_id!r}")
    return ZoneInfo(tz_clean)


def _validate_cron(cron_expr: str, timezone_id: str) -> None:
    from apscheduler.triggers.cron import CronTrigger  # type: ignore[import-untyped]

    CronTrigger.from_crontab(cron_expr, timezone=_validate_timezone(timezone_id))


def compute_state_fingerprint(
    *,
    revision: int,
    constraints: list[str] | tuple[str, ...],
    pending_wake_event_key: str | None = None,
    prior_cycle_outcome: dict[str, Any] | None = None,
    feedback_version: int = 0,
    effective_feedback_digest: str | None = None,
    periodic_slot_iso: str | None = None,
) -> str:
    """Deterministic SHA-256 fingerprint over goal state, wake event, outcome, canonical feedback digest, and periodic slot."""
    outcome_raw = json.dumps(prior_cycle_outcome or {}, sort_keys=True, separators=(",", ":"), default=str)
    outcome_hash = hashlib.sha256(outcome_raw.encode("utf-8")).hexdigest()
    normalized_digest = effective_feedback_digest if effective_feedback_digest else _EMPTY_FEEDBACK_DIGEST
    payload = {
        "revision": int(revision),
        "constraints": [str(c) for c in constraints],
        "pending_wake_event_key": pending_wake_event_key or "",
        "prior_cycle_outcome_hash": outcome_hash,
        "feedback_version": int(feedback_version),
        "effective_feedback_digest": normalized_digest,
        "periodic_slot_iso": periodic_slot_iso or "",
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _filter_preferences_by_constraints(
    constraints: list[str],
    preferences: dict[str, Any],
) -> tuple[dict[str, Any], list[str], list[dict[str, str]]]:
    """Current hard goal constraints always take precedence over learned preferences (C-09)."""
    effective: dict[str, Any] = {}
    overridden: list[str] = []
    decisions: list[dict[str, str]] = []
    for key in sorted(preferences):
        kl = key.lower()
        matched_constraint: str | None = None
        for orig_c in constraints:
            cl = orig_c.lower()
            if f"{kl}=" in cl or f"{kl}:" in cl or f"override {kl}" in cl or f"ignore {kl}" in cl:
                matched_constraint = orig_c
                break
        if matched_constraint is not None:
            overridden.append(key)
            decisions.append(
                {
                    "kind": "preference",
                    "key": key,
                    "decision": "overridden_by_hard_constraint",
                    "constraint": matched_constraint,
                }
            )
        else:
            effective[key] = preferences[key]
    return effective, overridden, decisions


def _filter_exclusions_by_constraints(
    constraints: list[str],
    exclusions: list[str],
) -> tuple[list[str], list[str], list[dict[str, str]]]:
    """Hard goal constraints that explicitly require/include an entity override learned exclusions (C-09)."""
    effective: list[str] = []
    overridden: list[str] = []
    decisions: list[dict[str, str]] = []
    for item in exclusions:
        il = item.lower()
        matched_constraint: str | None = None
        for orig_c in constraints:
            cl = orig_c.lower()
            if (
                f"include {il}" in cl
                or f"require {il}" in cl
                or f"allow {il}" in cl
                or f"={il}" in cl
                or f":{il}" in cl
            ):
                matched_constraint = orig_c
                break
        if matched_constraint is not None:
            overridden.append(item)
            decisions.append(
                {
                    "kind": "exclusion",
                    "key": item,
                    "decision": "overridden_by_hard_constraint",
                    "constraint": matched_constraint,
                }
            )
        else:
            effective.append(item)
    return effective, overridden, decisions


def evaluate_stop_conditions(
    stop_conditions: dict[str, Any] | None,
    *,
    spent_micro_usd: int,
    completed_cycles: int,
    consecutive_failures: int,
    prior_outcome: dict[str, Any] | None = None,
) -> str | None:
    """Evaluates structured goal stop_conditions deterministically (R16-02 / C-02)."""
    if not isinstance(stop_conditions, dict) or not stop_conditions:
        return None
    if bool(stop_conditions.get("stop_now") or stop_conditions.get("stopNow")):
        return "stop_now"
    raw_max_spend = stop_conditions.get("max_spent_micro_usd", stop_conditions.get("maxSpentMicroUsd"))
    if isinstance(raw_max_spend, int) and not isinstance(raw_max_spend, bool) and spent_micro_usd >= raw_max_spend:
        return "max_spent_micro_usd"
    raw_max_cycles = stop_conditions.get("max_cycles", stop_conditions.get("maxCycles"))
    if isinstance(raw_max_cycles, int) and not isinstance(raw_max_cycles, bool) and completed_cycles >= raw_max_cycles:
        return "max_cycles"
    raw_max_fail = stop_conditions.get("max_consecutive_failures", stop_conditions.get("maxConsecutiveFailures"))
    if isinstance(raw_max_fail, int) and not isinstance(raw_max_fail, bool) and consecutive_failures >= raw_max_fail:
        return "max_consecutive_failures"
    raw_kw = stop_conditions.get("stop_on_keywords") or stop_conditions.get("stopOnKeywords")
    if isinstance(raw_kw, list) and prior_outcome:
        outcome_blob = json.dumps(prior_outcome, sort_keys=True, default=str).lower()
        for kw in raw_kw:
            tok = str(kw).strip().lower()
            if tok and tok in outcome_blob:
                return f"stop_keyword:{tok[:32]}"
    return None


def _build_persistent_goal_spec(
    *,
    goal_id: str,
    revision: int,
    objective: str,
    constraints: list[str],
    allowed_tools: list[str],
    allowed_providers: list[str],
    approval_boundary: dict[str, Any],
    stop_conditions: dict[str, Any],
    max_cycles: int | None,
    effective_cap: int,
    deadline_at: datetime | str | None,
) -> dict[str, Any]:
    """Builds structured executable goal_spec for create_task_tx (R16-02 / C-02)."""
    req_approvals = [str(x).strip() for x in (approval_boundary.get("requireApprovalFor") or []) if str(x).strip()]
    return {
        "goal_id": f"persistent_goal:{goal_id}:r{int(revision)}",
        "objective": objective,
        "hard_constraints": list(constraints),
        "persistent_goal_id": goal_id,
        "persistent_goal_revision": int(revision),
        "allowed_tools": list(allowed_tools) if allowed_tools else None,
        "allowed_providers": list(allowed_providers),
        "approval_boundary": dict(approval_boundary),
        "required_approvals": req_approvals,
        "stop_conditions": dict(stop_conditions),
        "max_cycles": int(max_cycles) if max_cycles is not None else None,
        "budget_micro_usd": int(effective_cap),
        "deadline_at": deadline_at.isoformat() if isinstance(deadline_at, datetime) else deadline_at,
    }


def build_next_action_context(
    *,
    objective: str,
    constraints: list[str],
    prior_cycle_outcome: dict[str, Any],
    remaining_budget_micro_usd: int,
    daily_remaining_micro_usd: int | None,
    cycle_budget_micro_usd: int | None,
    completed_cycles: int,
    max_cycles: int | None,
    feedback: FeedbackResolution,
    approval_boundary: dict[str, Any],
    wake_reason: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Builds a structured next-action prompt and feedback receipt for CAMP-A's Planner."""
    effective_prefs, overridden_keys, pref_decisions = _filter_preferences_by_constraints(
        constraints, feedback.preferences
    )
    effective_exclusions, overridden_exclusions, excl_decisions = _filter_exclusions_by_constraints(
        constraints, feedback.exclusions
    )
    coverage_gaps = prior_cycle_outcome.get("coverage_gaps") or prior_cycle_outcome.get("unexplored_slots") or []

    receipt: dict[str, Any] = {
        "feedbackVersion": feedback.feedback_version,
        "effectiveFeedbackDigest": feedback.effective_feedback_digest,
        "appliedPreferences": effective_prefs,
        "overriddenByGoalConstraints": overridden_keys,
        "exclusions": list(effective_exclusions),
        "overriddenExclusionsByGoalConstraints": overridden_exclusions,
        "precedenceDecisions": [*pref_decisions, *excl_decisions],
        "constraintsPrecedence": True,
    }

    lines = [objective]
    if constraints:
        lines.append("Authoritative Goal Constraints (override learned preferences): " + "; ".join(constraints))
    lines.append(
        f"Budget & Cycle State: remaining_total_micro_usd={remaining_budget_micro_usd}"
        + (f", remaining_daily_micro_usd={daily_remaining_micro_usd}" if daily_remaining_micro_usd is not None else "")
        + (f", cycle_cap_micro_usd={cycle_budget_micro_usd}" if cycle_budget_micro_usd is not None else "")
        + f", completed_cycles={completed_cycles}"
        + (f"/{max_cycles}" if max_cycles is not None else "")
    )
    if wake_reason:
        lines.append(f"Wake Reason: {wake_reason}")
    if prior_cycle_outcome:
        lines.append("Prior Cycle Outcome: " + json.dumps(prior_cycle_outcome, sort_keys=True, default=str))
    if coverage_gaps:
        lines.append("Coverage Gaps: " + json.dumps(coverage_gaps, sort_keys=True, default=str))
    if effective_exclusions:
        lines.append("Exclusions (do not revisit/recommend): " + ", ".join(effective_exclusions))
    if effective_prefs:
        lines.append(
            f"Learned Preferences (feedback_version={feedback.feedback_version}, subordinate to goal constraints): "
            + json.dumps(effective_prefs, sort_keys=True, default=str)
        )
    if overridden_keys:
        lines.append("Preferences Overridden by Goal Constraints: " + ", ".join(overridden_keys))
    lines.append("Approval Boundary: " + json.dumps(approval_boundary, sort_keys=True))
    return "\n".join(lines), receipt


@dataclass(slots=True)
class PersistentGoal:
    goal_id: str
    tenant_id: str
    objective: str
    constraints: tuple[str, ...] = ()
    budget_micro_usd: int = 1_000_000
    spent_micro_usd: int = 0
    progress: float = 0.0
    next_eval_epoch: float = 0.0
    revision: int = 1
    deadline_epoch: float | None = None
    priority: int = 50
    state: GoalState = GoalState.ACTIVE
    active_task_id: str | None = None
    last_state_fingerprint: str = ""
    dispatched_event_keys: set[str] = field(default_factory=set)
    completed_cycles: int = 0

    def pause(self) -> None:
        if self.state == GoalState.ACTIVE:
            self.state = GoalState.PAUSED

    def resume(self) -> None:
        if self.state in (GoalState.PAUSED, GoalState.SLEEPING_BUDGET):
            self.state = GoalState.ACTIVE

    def cancel(self) -> None:
        self.state = GoalState.CANCELLED
        self.active_task_id = None

    def revise(self, *, objective: str | None = None, budget_micro_usd: int | None = None) -> None:
        if objective is not None:
            self.objective = objective
        if budget_micro_usd is not None:
            self.budget_micro_usd = budget_micro_usd
        self.revision += 1

    def to_snapshot(self) -> dict[str, object]:
        return {
            "goal_id": self.goal_id,
            "tenant_id": self.tenant_id,
            "objective": self.objective,
            "constraints": list(self.constraints),
            "budget_micro_usd": self.budget_micro_usd,
            "spent_micro_usd": self.spent_micro_usd,
            "progress": self.progress,
            "next_eval_epoch": self.next_eval_epoch,
            "revision": self.revision,
            "deadline_epoch": self.deadline_epoch,
            "priority": self.priority,
            "state": self.state.value,
            "active_task_id": self.active_task_id,
            "last_state_fingerprint": self.last_state_fingerprint,
            "dispatched_event_keys": sorted(self.dispatched_event_keys),
            "completed_cycles": self.completed_cycles,
        }

    @classmethod
    def from_snapshot(cls, data: dict[str, object]) -> PersistentGoal:
        raw_constraints = data.get("constraints", [])
        constraints = tuple(str(x) for x in raw_constraints) if isinstance(raw_constraints, list) else ()
        raw_keys = data.get("dispatched_event_keys", [])
        keys = {str(x) for x in raw_keys} if isinstance(raw_keys, list) else set()
        raw_deadline = data.get("deadline_epoch")
        deadline = float(raw_deadline) if isinstance(raw_deadline, (int, float)) else None
        raw_active = data.get("active_task_id")
        return cls(
            goal_id=str(data["goal_id"]),
            tenant_id=str(data["tenant_id"]),
            objective=str(data["objective"]),
            constraints=constraints,
            budget_micro_usd=int(str(data["budget_micro_usd"])),
            spent_micro_usd=int(str(data["spent_micro_usd"])),
            progress=float(str(data["progress"])),
            next_eval_epoch=float(str(data["next_eval_epoch"])),
            revision=int(str(data["revision"])),
            deadline_epoch=deadline,
            priority=int(str(data["priority"])),
            state=GoalState(str(data["state"])),
            active_task_id=str(raw_active) if raw_active is not None else None,
            last_state_fingerprint=str(data.get("last_state_fingerprint", "")),
            dispatched_event_keys=keys,
            completed_cycles=int(str(data.get("completed_cycles", 0))),
        )


@dataclass(frozen=True, slots=True)
class HeartbeatDecision:
    goal_id: str
    action: HeartbeatAction
    llm_calls: int = 0
    task_id: str | None = None
    reason: str = ""


class DeterministicHeartbeatLoop:
    """Evaluates persistent goals deterministically with 0 LLM calls on idle ticks."""

    def __init__(self) -> None:
        self._leases: dict[str, str] = {}
        self._task_seq = 0

    def acquire_lease(self, goal_id: str, worker_id: str) -> bool:
        holder = self._leases.get(goal_id)
        if holder is not None and holder != worker_id:
            return False
        self._leases[goal_id] = worker_id
        return True

    def release_lease(self, goal_id: str, worker_id: str) -> None:
        if self._leases.get(goal_id) == worker_id:
            del self._leases[goal_id]

    def evaluate_tick(
        self,
        *,
        goal: PersistentGoal,
        worker_id: str,
        now_epoch: float,
        state_fingerprint: str,
        logical_event_key: str | None = None,
        resource_pressure_high: bool = False,
    ) -> HeartbeatDecision:
        if not self.acquire_lease(goal.goal_id, worker_id):
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="lease held by another worker"
            )

        if goal.state in (GoalState.PAUSED, GoalState.CANCELLED, GoalState.COMPLETED):
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason=f"goal is {goal.state.value}"
            )

        if goal.deadline_epoch is not None and now_epoch >= goal.deadline_epoch:
            goal.state = GoalState.COMPLETED
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.MARK_COMPLETED, llm_calls=0, reason="deadline reached"
            )

        if goal.progress >= 1.0:
            goal.state = GoalState.COMPLETED
            return HeartbeatDecision(goal.goal_id, HeartbeatAction.MARK_COMPLETED, llm_calls=0, reason="goal achieved")

        if goal.spent_micro_usd >= goal.budget_micro_usd:
            goal.state = GoalState.SLEEPING_BUDGET
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.SLEEP_BUDGET_EXHAUSTED, llm_calls=0, reason="budget exhausted"
            )

        if goal.active_task_id is not None:
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.SKIP_ACTIVE_TASK, llm_calls=0, reason="task already running"
            )

        if resource_pressure_high:
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="deferred under resource pressure"
            )

        if logical_event_key is not None and logical_event_key in goal.dispatched_event_keys:
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.SKIP_DUPLICATE_EVENT, llm_calls=0, reason="duplicate logical event"
            )

        # Deterministic idle check: no material state change and not due -> ZERO LLM calls
        material_change = state_fingerprint != goal.last_state_fingerprint or logical_event_key is not None
        if not material_change and now_epoch < goal.next_eval_epoch:
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="idle heartbeat (no change)"
            )

        if not material_change and goal.last_state_fingerprint:
            return HeartbeatDecision(
                goal.goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="no material change since last cycle"
            )

        self._task_seq += 1
        task_id = f"gtask-{goal.goal_id}-{self._task_seq:04d}"
        goal.active_task_id = task_id
        goal.last_state_fingerprint = state_fingerprint
        if logical_event_key is not None:
            goal.dispatched_event_keys.add(logical_event_key)
        return HeartbeatDecision(
            goal.goal_id,
            HeartbeatAction.DISPATCH_TASK,
            llm_calls=0,
            task_id=task_id,
            reason="material change or event triggered bounded task dispatch",
        )

    def complete_task(
        self, goal: PersistentGoal, *, cost_micro_usd: int, progress_delta: float, next_eval_epoch: float
    ) -> None:
        goal.active_task_id = None
        goal.spent_micro_usd += max(0, cost_micro_usd)
        goal.progress = min(1.0, goal.progress + max(0.0, progress_delta))
        goal.next_eval_epoch = next_eval_epoch
        goal.completed_cycles += 1
        if goal.progress >= 1.0:
            goal.state = GoalState.COMPLETED


_GOAL_RETURNING_COLS = """
    id::text, tenant_id::text, owner_user_id::text, workspace_id::text,
    objective, constraints_json, budget_micro_usd, reserved_micro_usd, spent_micro_usd,
    progress, revision, state, goal_kind, target_cycles, eval_interval_seconds, cron_expr,
    active_task_id, active_reservation_id::text, active_reservation_micro_usd,
    last_state_fingerprint, lease_owner, lease_token, completed_cycles,
    deadline_at, next_eval_at,
    timezone_id, daily_budget_micro_usd, cycle_budget_micro_usd, max_cycles,
    allowed_tools_json, allowed_providers_json, notification_policy_json,
    approval_boundary_json, stop_conditions_json,
    consecutive_failures, max_consecutive_failures, pause_reason, last_wake_reason,
    last_cycle_outcome_json, feedback_receipt_json, last_heartbeat_at,
    idle_tick_count, backoff_until, daily_spent_micro_usd, daily_spent_date
"""


def _compute_next_eval(
    *,
    now: datetime,
    cron_expr: str | None,
    timezone_id: str,
    interval_s: int,
) -> datetime:
    if cron_expr:
        from apscheduler.triggers.cron import CronTrigger  # type: ignore[import-untyped]

        trig = CronTrigger.from_crontab(cron_expr, timezone=_validate_timezone(timezone_id))
        nxt: datetime | None = trig.get_next_fire_time(None, now + timedelta(microseconds=1))
        if nxt is not None:
            return nxt
    return now + timedelta(seconds=interval_s)


def _db_now(conn: Any) -> datetime:
    row = conn.execute("SELECT now() AS n").fetchone()
    val = row["n"]
    return val if isinstance(val, datetime) else datetime.now(UTC)


class PostgresPersistentGoalStore:
    """PostgreSQL-backed Persistent Goal store enforcing owner/workspace isolation, lease expiry, CAS revision,
    canonical Task creation (commands.create_task_tx), typed FeedbackPort, and idempotent settlements."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def create_goal(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        objective: str,
        constraints: list[str] | None = None,
        budget_micro_usd: int = 1_000_000,
        priority: int = 50,
        deadline_iso: str | None = None,
        goal_kind: str = "until_stopped",
        target_cycles: int | None = None,
        eval_interval_seconds: int | None = None,
        cron_expr: str | None = None,
        achievement_criteria: list[dict[str, Any]] | None = None,
        timezone_id: str = "UTC",
        daily_budget_micro_usd: int | None = None,
        cycle_budget_micro_usd: int | None = None,
        max_cycles: int | None = None,
        allowed_tools: list[str] | None = None,
        allowed_providers: list[str] | None = None,
        notification_policy: dict[str, Any] | None = None,
        approval_boundary: dict[str, Any] | None = None,
        stop_conditions: dict[str, Any] | None = None,
        max_consecutive_failures: int = 3,
    ) -> dict[str, Any]:
        from aiagent_core.control import scope_active

        if not scope_active(self._conn, tenant_id, owner_user_id, workspace_id):
            raise ValueError("SCOPE_REVOKED")
        _validate_timezone(timezone_id)
        if cron_expr is not None:
            _validate_cron(cron_expr, timezone_id)
        if daily_budget_micro_usd is not None and daily_budget_micro_usd < 0:
            raise ValueError("daily_budget_micro_usd must be >= 0")
        if cycle_budget_micro_usd is not None and cycle_budget_micro_usd < 0:
            raise ValueError("cycle_budget_micro_usd must be >= 0")
        if max_cycles is not None and max_cycles < 1:
            raise ValueError("max_cycles must be >= 1")
        if max_consecutive_failures < 1:
            raise ValueError("max_consecutive_failures must be >= 1")

        boundary = dict(DEFAULT_APPROVAL_BOUNDARY) if approval_boundary is None else dict(approval_boundary)
        goal_id = str(uuid.uuid4())
        row = self._conn.execute(
            f"""
            INSERT INTO agent.persistent_goals (
              tenant_id, id, owner_user_id, workspace_id, objective, constraints_json,
              budget_micro_usd, priority, deadline_at, goal_kind, target_cycles,
              eval_interval_seconds, cron_expr, achievement_criteria_json,
              timezone_id, daily_budget_micro_usd, cycle_budget_micro_usd, max_cycles,
              allowed_tools_json, allowed_providers_json, notification_policy_json,
              approval_boundary_json, stop_conditions_json, max_consecutive_failures
            ) VALUES (
              %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s::jsonb,
              %s, %s, %s::timestamptz, %s, %s, %s, %s, %s::jsonb,
              %s, %s, %s, %s,
              %s::jsonb, %s::jsonb, %s::jsonb,
              %s::jsonb, %s::jsonb, %s
            )
            RETURNING {_GOAL_RETURNING_COLS}
            """,
            (
                tenant_id,
                goal_id,
                owner_user_id,
                workspace_id,
                objective,
                json.dumps(constraints or []),
                budget_micro_usd,
                priority,
                deadline_iso,
                goal_kind,
                target_cycles,
                eval_interval_seconds,
                cron_expr,
                json.dumps(achievement_criteria or []),
                timezone_id.strip(),
                daily_budget_micro_usd,
                cycle_budget_micro_usd,
                max_cycles,
                json.dumps(allowed_tools or []),
                json.dumps(allowed_providers or []),
                json.dumps(notification_policy or {}),
                json.dumps(boundary),
                json.dumps(stop_conditions or {}),
                max_consecutive_failures,
            ),
        ).fetchone()
        return dict(row)

    def get_goal(self, *, tenant_id: str, owner_user_id: str, workspace_id: str, goal_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            f"""
            SELECT {_GOAL_RETURNING_COLS}
              FROM agent.persistent_goals
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
               AND workspace_id = %s::uuid AND id = %s::uuid
            """,
            (tenant_id, owner_user_id, workspace_id, goal_id),
        ).fetchone()
        return dict(row) if row is not None else None

    def list_goals(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        state: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if state is not None:
            rows = self._conn.execute(
                f"""
                SELECT {_GOAL_RETURNING_COLS}
                  FROM agent.persistent_goals
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND state = %s
                 ORDER BY priority DESC, created_at DESC
                 LIMIT %s OFFSET %s
                """,
                (tenant_id, owner_user_id, workspace_id, state, max(1, min(limit, 200)), max(0, offset)),
            ).fetchall()
        else:
            rows = self._conn.execute(
                f"""
                SELECT {_GOAL_RETURNING_COLS}
                  FROM agent.persistent_goals
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid
                 ORDER BY priority DESC, created_at DESC
                 LIMIT %s OFFSET %s
                """,
                (tenant_id, owner_user_id, workspace_id, max(1, min(limit, 200)), max(0, offset)),
            ).fetchall()
        return [dict(r) for r in rows]

    def revise_goal(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        goal_id: str,
        expected_revision: int,
        objective: str | None = None,
        budget_micro_usd: int | None = None,
        constraints: list[str] | None = None,
        timezone_id: str | None = None,
        daily_budget_micro_usd: int | None = None,
        cycle_budget_micro_usd: int | None = None,
        max_cycles: int | None = None,
        allowed_tools: list[str] | None = None,
        allowed_providers: list[str] | None = None,
        notification_policy: dict[str, Any] | None = None,
        approval_boundary: dict[str, Any] | None = None,
        stop_conditions: dict[str, Any] | None = None,
        max_consecutive_failures: int | None = None,
        priority: int | None = None,
        eval_interval_seconds: int | None = None,
        cron_expr: str | None = None,
    ) -> dict[str, Any] | None:
        from aiagent_core.control import scope_active

        if not scope_active(self._conn, tenant_id, owner_user_id, workspace_id):
            return None
        if timezone_id is not None:
            _validate_timezone(timezone_id)
        if cron_expr is not None:
            _validate_cron(cron_expr, timezone_id or "UTC")

        row = self._conn.execute(
            f"""
            UPDATE agent.persistent_goals
               SET objective = COALESCE(%s, objective),
                   budget_micro_usd = COALESCE(%s, budget_micro_usd),
                   constraints_json = COALESCE(%s::jsonb, constraints_json),
                   timezone_id = COALESCE(%s, timezone_id),
                   daily_budget_micro_usd = COALESCE(%s, daily_budget_micro_usd),
                   cycle_budget_micro_usd = COALESCE(%s, cycle_budget_micro_usd),
                   max_cycles = COALESCE(%s, max_cycles),
                   allowed_tools_json = COALESCE(%s::jsonb, allowed_tools_json),
                   allowed_providers_json = COALESCE(%s::jsonb, allowed_providers_json),
                   notification_policy_json = COALESCE(%s::jsonb, notification_policy_json),
                   approval_boundary_json = COALESCE(%s::jsonb, approval_boundary_json),
                   stop_conditions_json = COALESCE(%s::jsonb, stop_conditions_json),
                   max_consecutive_failures = COALESCE(%s, max_consecutive_failures),
                   priority = COALESCE(%s, priority),
                   eval_interval_seconds = COALESCE(%s, eval_interval_seconds),
                   cron_expr = COALESCE(%s, cron_expr),
                   revision = revision + 1,
                   lease_owner = NULL,
                   lease_token = lease_token + 1,
                   lease_expires_at = NULL,
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
               AND workspace_id = %s::uuid AND id = %s::uuid
               AND revision = %s
               AND state NOT IN ('cancelled', 'completed')
            RETURNING {_GOAL_RETURNING_COLS}
            """,
            (
                objective,
                budget_micro_usd,
                json.dumps(constraints) if constraints is not None else None,
                timezone_id.strip() if timezone_id is not None else None,
                daily_budget_micro_usd,
                cycle_budget_micro_usd,
                max_cycles,
                json.dumps(allowed_tools) if allowed_tools is not None else None,
                json.dumps(allowed_providers) if allowed_providers is not None else None,
                json.dumps(notification_policy) if notification_policy is not None else None,
                json.dumps(approval_boundary) if approval_boundary is not None else None,
                json.dumps(stop_conditions) if stop_conditions is not None else None,
                max_consecutive_failures,
                priority,
                eval_interval_seconds,
                cron_expr,
                tenant_id,
                owner_user_id,
                workspace_id,
                goal_id,
                expected_revision,
            ),
        ).fetchone()
        return dict(row) if row is not None else None

    def steer_goal(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        goal_id: str,
        expected_revision: int,
        objective: str | None = None,
        constraints: list[str] | None = None,
        budget_micro_usd: int | None = None,
        daily_budget_micro_usd: int | None = None,
        cycle_budget_micro_usd: int | None = None,
        max_cycles: int | None = None,
        allowed_tools: list[str] | None = None,
        allowed_providers: list[str] | None = None,
        notification_policy: dict[str, Any] | None = None,
        approval_boundary: dict[str, Any] | None = None,
        stop_conditions: dict[str, Any] | None = None,
        timezone_id: str | None = None,
    ) -> dict[str, Any] | None:
        """CAS steer: bumps revision and lease_token, clears stale lease/next_eval_at, records wake_reason='user_steer'."""
        from aiagent_core.control import scope_active

        if not scope_active(self._conn, tenant_id, owner_user_id, workspace_id):
            return None
        if timezone_id is not None:
            _validate_timezone(timezone_id)

        row = self._conn.execute(
            f"""
            UPDATE agent.persistent_goals
               SET objective = COALESCE(%s, objective),
                   constraints_json = COALESCE(%s::jsonb, constraints_json),
                   budget_micro_usd = COALESCE(%s, budget_micro_usd),
                   daily_budget_micro_usd = COALESCE(%s, daily_budget_micro_usd),
                   cycle_budget_micro_usd = COALESCE(%s, cycle_budget_micro_usd),
                   max_cycles = COALESCE(%s, max_cycles),
                   allowed_tools_json = COALESCE(%s::jsonb, allowed_tools_json),
                   allowed_providers_json = COALESCE(%s::jsonb, allowed_providers_json),
                   notification_policy_json = COALESCE(%s::jsonb, notification_policy_json),
                   approval_boundary_json = COALESCE(%s::jsonb, approval_boundary_json),
                   stop_conditions_json = COALESCE(%s::jsonb, stop_conditions_json),
                   timezone_id = COALESCE(%s, timezone_id),
                   revision = revision + 1,
                   lease_owner = NULL,
                   lease_token = lease_token + 1,
                   lease_expires_at = NULL,
                   next_eval_at = GREATEST(now(), COALESCE(backoff_until, now())),
                   last_wake_reason = 'user_steer',
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
               AND workspace_id = %s::uuid AND id = %s::uuid
               AND revision = %s
               AND state NOT IN ('cancelled', 'completed')
            RETURNING {_GOAL_RETURNING_COLS}
            """,
            (
                objective,
                json.dumps(constraints) if constraints is not None else None,
                budget_micro_usd,
                daily_budget_micro_usd,
                cycle_budget_micro_usd,
                max_cycles,
                json.dumps(allowed_tools) if allowed_tools is not None else None,
                json.dumps(allowed_providers) if allowed_providers is not None else None,
                json.dumps(notification_policy) if notification_policy is not None else None,
                json.dumps(approval_boundary) if approval_boundary is not None else None,
                json.dumps(stop_conditions) if stop_conditions is not None else None,
                timezone_id.strip() if timezone_id is not None else None,
                tenant_id,
                owner_user_id,
                workspace_id,
                goal_id,
                expected_revision,
            ),
        ).fetchone()
        return dict(row) if row is not None else None

    def pause_goal(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        goal_id: str,
        pause_reason: str = "user_paused",
    ) -> bool:
        from aiagent_core.control import scope_active

        if not scope_active(self._conn, tenant_id, owner_user_id, workspace_id):
            return False
        row = self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET state = 'paused',
                   pause_reason = %s,
                   lease_expires_at = NULL,
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
               AND workspace_id = %s::uuid AND id = %s::uuid AND state = 'active'
            RETURNING id
            """,
            (pause_reason, tenant_id, owner_user_id, workspace_id, goal_id),
        ).fetchone()
        return row is not None

    def resume_goal(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        goal_id: str,
        override_backoff: bool = False,
    ) -> bool:
        from aiagent_core.control import scope_active

        if not scope_active(self._conn, tenant_id, owner_user_id, workspace_id):
            return False
        row = self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET state = 'active',
                   consecutive_failures = 0,
                   pause_reason = NULL,
                   backoff_until = NULL,
                   revision = revision + 1,
                   last_wake_reason = CASE
                     WHEN %s AND backoff_until IS NOT NULL AND backoff_until > now()
                       THEN 'user_resume_override_backoff'
                     ELSE 'user_resume'
                   END,
                   next_eval_at = now(),
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
               AND workspace_id = %s::uuid AND id = %s::uuid
               AND state IN ('paused', 'sleeping_budget')
               AND (state <> 'sleeping_budget' OR budget_micro_usd > spent_micro_usd + reserved_micro_usd)
               AND (%s OR backoff_until IS NULL OR backoff_until <= now())
            RETURNING id
            """,
            (override_backoff, tenant_id, owner_user_id, workspace_id, goal_id, override_backoff),
        ).fetchone()
        return row is not None

    def cancel_goal(
        self, *, tenant_id: str, owner_user_id: str, workspace_id: str, goal_id: str
    ) -> tuple[bool, str | None]:
        """Cancels an owned goal and returns (cancelled, active_task_id_to_cancel)."""
        row = self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET state = 'cancelled', lease_expires_at = NULL, updated_at = now()
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
               AND workspace_id = %s::uuid AND id = %s::uuid
            RETURNING id, active_task_id
            """,
            (tenant_id, owner_user_id, workspace_id, goal_id),
        ).fetchone()
        if row is None:
            return False, None
        return True, row["active_task_id"]

    def acquire_atomic_lease(
        self, *, tenant_id: str, goal_id: str, worker_id: str, lease_seconds: int = 30
    ) -> int | None:
        row = self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET lease_owner = %s,
                   lease_token = lease_token + 1,
                   lease_expires_at = now() + make_interval(secs => %s),
                   updated_at = now()
             WHERE tenant_id = %s::uuid
               AND id = %s::uuid
               AND (lease_expires_at IS NULL OR lease_expires_at < now() OR lease_owner = %s)
            RETURNING lease_token
            """,
            (worker_id, lease_seconds, tenant_id, goal_id, worker_id),
        ).fetchone()
        return int(row["lease_token"]) if row is not None else None

    def evaluate_and_dispatch(
        self,
        *,
        tenant_id: str,
        goal_id: str,
        worker_id: str,
        lease_token: int,
        state_fingerprint: str | None = None,
        logical_event_key: str | None = None,
        reserve_micro_usd: int = 0,
        next_eval_interval_s: int = 60,
        wake_reason: str | None = None,
        feedback_port: FeedbackPort | None = None,
        now: datetime | None = None,
    ) -> HeartbeatDecision:
        """Transactional fenced dispatch: verifies unexpired lease, scope_active, backoff, failures, budgets,
        FeedbackPort, deterministic fingerprint, and mints a canonical Task via commands.create_task_tx."""
        from aiagent_core.commands import create_task_tx
        from aiagent_core.control import scope_active

        eval_now = now or _db_now(self._conn)
        row = self._conn.execute(
            """
            SELECT owner_user_id::text, workspace_id::text, objective, constraints_json, state,
                   active_task_id, last_state_fingerprint, budget_micro_usd, reserved_micro_usd,
                   spent_micro_usd, progress, revision, completed_cycles, target_cycles, max_cycles,
                   goal_kind, eval_interval_seconds, cron_expr, timezone_id,
                   daily_budget_micro_usd, cycle_budget_micro_usd, daily_spent_micro_usd, daily_spent_date,
                   allowed_tools_json, allowed_providers_json, stop_conditions_json,
                   approval_boundary_json, consecutive_failures, max_consecutive_failures,
                   last_cycle_outcome_json, last_heartbeat_at, backoff_until, next_eval_at,
                   deadline_at, lease_owner, lease_token,
                   (lease_expires_at IS NULL OR lease_expires_at <= now()) AS lease_expired,
                   (deadline_at IS NOT NULL AND deadline_at <= %s) AS past_deadline
              FROM agent.persistent_goals
             WHERE tenant_id = %s::uuid AND id = %s::uuid
             FOR UPDATE
            """,
            (eval_now, tenant_id, goal_id),
        ).fetchone()
        if row is None:
            return HeartbeatDecision(goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason="goal not found")
        if str(row["lease_owner"] or "") != worker_id or int(row["lease_token"]) != lease_token:
            return HeartbeatDecision(goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="stale lease fence")
        if bool(row["lease_expired"]):
            return HeartbeatDecision(goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="lease expired")

        uid = str(row["owner_user_id"])
        wid = str(row["workspace_id"])
        if not scope_active(self._conn, tenant_id, uid, wid):
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'cancelled', pause_reason = 'scope_revoked',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, tenant_id, goal_id),
            )
            return HeartbeatDecision(goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason="scope_revoked")

        state = str(row["state"])
        if state in ("paused", "cancelled", "completed"):
            return HeartbeatDecision(goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason=f"goal is {state}")

        if int(row["consecutive_failures"]) >= int(row["max_consecutive_failures"]):
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'paused', pause_reason = 'consecutive_failures_exceeded',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, tenant_id, goal_id),
            )
            return HeartbeatDecision(
                goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason="consecutive_failures_exceeded"
            )

        if bool(row["past_deadline"]):
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'cancelled', pause_reason = 'deadline_reached',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, tenant_id, goal_id),
            )
            return HeartbeatDecision(goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason="deadline expired")

        completed_cycles = int(row["completed_cycles"])
        max_cycles = row["max_cycles"]
        target_cycles = row["target_cycles"]
        if (
            float(row["progress"]) >= 1.0
            or (max_cycles is not None and completed_cycles >= int(max_cycles))
            or (target_cycles is not None and completed_cycles >= int(target_cycles))
        ):
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'completed', lease_expires_at = NULL,
                       last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, tenant_id, goal_id),
            )
            return HeartbeatDecision(goal_id, HeartbeatAction.MARK_COMPLETED, llm_calls=0, reason="goal achieved")

        interval_s = (
            int(row["eval_interval_seconds"]) if row["eval_interval_seconds"] is not None else next_eval_interval_s
        )
        tz_id = str(row["timezone_id"] or "UTC")
        tz = _validate_timezone(tz_id)
        today_local = eval_now.astimezone(tz).date()
        daily_spent = int(row["daily_spent_micro_usd"] or 0)
        if row["daily_spent_date"] != today_local:
            daily_spent = 0

        backoff_until = row["backoff_until"]
        if backoff_until is not None and backoff_until > eval_now:
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET idle_tick_count = idle_tick_count + 1,
                       last_heartbeat_at = %s,
                       next_eval_at = GREATEST(backoff_until, %s + make_interval(secs => %s)),
                       daily_spent_micro_usd = %s,
                       daily_spent_date = %s,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, eval_now, interval_s, daily_spent, today_local, tenant_id, goal_id),
            )
            return HeartbeatDecision(goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="backoff active")

        total_remaining = int(row["budget_micro_usd"]) - int(row["spent_micro_usd"]) - int(row["reserved_micro_usd"])
        if total_remaining <= 0 or total_remaining < reserve_micro_usd:
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'sleeping_budget', pause_reason = 'budget_exhausted',
                       last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, tenant_id, goal_id),
            )
            return HeartbeatDecision(
                goal_id, HeartbeatAction.SLEEP_BUDGET_EXHAUSTED, llm_calls=0, reason="budget exhausted"
            )

        daily_budget = row["daily_budget_micro_usd"]
        daily_remaining: int | None = None
        if daily_budget is not None:
            daily_remaining = int(daily_budget) - daily_spent
            if daily_remaining <= 0 or daily_remaining < reserve_micro_usd:
                next_eval = _compute_next_eval(
                    now=eval_now, cron_expr=row["cron_expr"], timezone_id=tz_id, interval_s=interval_s
                )
                self._conn.execute(
                    """
                    UPDATE agent.persistent_goals
                       SET idle_tick_count = idle_tick_count + 1,
                           last_heartbeat_at = %s,
                           next_eval_at = %s,
                           daily_spent_micro_usd = %s,
                           daily_spent_date = %s,
                           updated_at = now()
                     WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (eval_now, next_eval, daily_spent, today_local, tenant_id, goal_id),
                )
                return HeartbeatDecision(
                    goal_id, HeartbeatAction.SLEEP_BUDGET_EXHAUSTED, llm_calls=0, reason="daily budget exhausted"
                )

        if row["active_task_id"] is not None:
            return HeartbeatDecision(
                goal_id, HeartbeatAction.SKIP_ACTIVE_TASK, llm_calls=0, reason="task already active"
            )

        constraints_list = (
            [str(x) for x in row["constraints_json"]] if isinstance(row["constraints_json"], list) else []
        )
        prior_outcome = row["last_cycle_outcome_json"] if isinstance(row["last_cycle_outcome_json"], dict) else {}
        port = feedback_port or PostgresFeedbackPort(self._conn)
        fb = port.resolve(tenant_id=tenant_id, owner_user_id=uid, workspace_id=wid, goal_id=goal_id)

        periodic_slot_iso: str | None = None
        if (
            str(row["goal_kind"]) == "periodic"
            and row["next_eval_at"] is not None
            and row["next_eval_at"] <= eval_now
            and (row["last_heartbeat_at"] is None or row["next_eval_at"] > row["last_heartbeat_at"])
        ):
            periodic_slot_iso = row["next_eval_at"].astimezone(tz).isoformat()

        stop_conds = row["stop_conditions_json"] if isinstance(row["stop_conditions_json"], dict) else {}
        stop_reason = evaluate_stop_conditions(
            stop_conds,
            spent_micro_usd=int(row["spent_micro_usd"]),
            completed_cycles=completed_cycles,
            consecutive_failures=int(row["consecutive_failures"]),
            prior_outcome=prior_outcome,
        )
        if stop_reason is not None:
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'paused', pause_reason = %s,
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (f"stop_condition:{stop_reason}", eval_now, tenant_id, goal_id),
            )
            return HeartbeatDecision(
                goal_id, HeartbeatAction.SKIP_STOPPED, llm_calls=0, reason=f"stop_condition:{stop_reason}"
            )

        effective_fp = (
            state_fingerprint
            if state_fingerprint
            else compute_state_fingerprint(
                revision=int(row["revision"]),
                constraints=constraints_list,
                pending_wake_event_key=logical_event_key,
                prior_cycle_outcome=prior_outcome,
                feedback_version=fb.feedback_version,
                effective_feedback_digest=fb.effective_feedback_digest,
                periodic_slot_iso=periodic_slot_iso,
            )
        )

        prev_fp = str(row["last_state_fingerprint"] or "")
        if logical_event_key is None and prev_fp == effective_fp and prev_fp != "":
            next_eval = _compute_next_eval(
                now=eval_now, cron_expr=row["cron_expr"], timezone_id=tz_id, interval_s=interval_s
            )
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET idle_tick_count = idle_tick_count + 1,
                       last_heartbeat_at = %s,
                       next_eval_at = %s,
                       daily_spent_micro_usd = %s,
                       daily_spent_date = %s,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eval_now, next_eval, daily_spent, today_local, tenant_id, goal_id),
            )
            return HeartbeatDecision(
                goal_id, HeartbeatAction.NOOP_IDLE, llm_calls=0, reason="idle heartbeat (no change)"
            )

        if logical_event_key is not None:
            dup = self._conn.execute(
                "SELECT 1 FROM agent.persistent_goal_events WHERE tenant_id = %s::uuid AND goal_id = %s::uuid AND logical_event_key = %s",
                (tenant_id, goal_id, logical_event_key),
            ).fetchone()
            if dup is not None:
                return HeartbeatDecision(
                    goal_id, HeartbeatAction.SKIP_DUPLICATE_EVENT, llm_calls=0, reason="duplicate logical event"
                )

        cycle_budget = row["cycle_budget_micro_usd"]
        effective_cap = total_remaining
        if daily_remaining is not None:
            effective_cap = min(effective_cap, daily_remaining)
        if cycle_budget is not None:
            effective_cap = min(effective_cap, int(cycle_budget))
        if effective_cap <= 0:
            return HeartbeatDecision(
                goal_id, HeartbeatAction.SLEEP_BUDGET_EXHAUSTED, llm_calls=0, reason="cycle budget exhausted"
            )

        approval_boundary = (
            row["approval_boundary_json"]
            if isinstance(row["approval_boundary_json"], dict) and row["approval_boundary_json"]
            else dict(DEFAULT_APPROVAL_BOUNDARY)
        )
        resolved_wake_reason = wake_reason or (
            f"event:{logical_event_key}"
            if logical_event_key
            else ("periodic_slot" if periodic_slot_iso else "state_change")
        )
        goal_prompt, feedback_receipt = build_next_action_context(
            objective=str(row["objective"]),
            constraints=constraints_list,
            prior_cycle_outcome=prior_outcome,
            remaining_budget_micro_usd=total_remaining,
            daily_remaining_micro_usd=daily_remaining,
            cycle_budget_micro_usd=int(cycle_budget) if cycle_budget is not None else None,
            completed_cycles=completed_cycles,
            max_cycles=int(max_cycles) if max_cycles is not None else None,
            feedback=fb,
            approval_boundary=approval_boundary,
            wake_reason=resolved_wake_reason,
        )

        from aiagent_domain import uuid7

        allowed_tools_list = (
            [str(x).strip() for x in row["allowed_tools_json"] if str(x).strip()]
            if isinstance(row["allowed_tools_json"], list)
            else []
        )
        allowed_providers_list = (
            [str(x).strip() for x in row["allowed_providers_json"] if str(x).strip()]
            if isinstance(row["allowed_providers_json"], list)
            else []
        )
        structured_goal_spec = _build_persistent_goal_spec(
            goal_id=goal_id,
            revision=int(row["revision"]),
            objective=str(row["objective"]),
            constraints=constraints_list,
            allowed_tools=allowed_tools_list,
            allowed_providers=allowed_providers_list,
            approval_boundary=approval_boundary,
            stop_conditions=stop_conds,
            max_cycles=int(max_cycles) if max_cycles is not None else None,
            effective_cap=effective_cap,
            deadline_at=row["deadline_at"],
        )

        # R16-03 (C-03): Proactively reserve cycle budget in DB BEFORE task creation/dispatch.
        effective_reserve = max(0, reserve_micro_usd) if reserve_micro_usd > 0 else effective_cap
        reservation_id = uuid7()
        self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET active_reservation_id = %s::uuid,
                   active_reservation_micro_usd = %s,
                   reserved_micro_usd = reserved_micro_usd + %s,
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND id = %s::uuid AND lease_token = %s
            """,
            (reservation_id, effective_reserve, effective_reserve, tenant_id, goal_id, lease_token),
        )

        created = create_task_tx(
            self._conn,
            tenant_id=tenant_id,
            owner_user_id=uid,
            workspace_id=wid,
            goal=goal_prompt,
            actor={"type": "service", "id": worker_id},
            trigger_key=logical_event_key or f"goal:{goal_id}:fp:{effective_fp}:r{int(row['revision'])}",
            max_cost_micro_usd=effective_cap,
            deadline_at=row["deadline_at"],
            goal_spec=structured_goal_spec,
        )
        task_id = created["taskId"]

        if logical_event_key is not None:
            self._conn.execute(
                """
                INSERT INTO agent.persistent_goal_events (tenant_id, goal_id, logical_event_key, task_id)
                VALUES (%s::uuid, %s::uuid, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (tenant_id, goal_id, logical_event_key, task_id),
            )

        next_eval = _compute_next_eval(
            now=eval_now, cron_expr=row["cron_expr"], timezone_id=tz_id, interval_s=interval_s
        )
        self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET active_task_id = %s,
                   active_goal_revision = revision,
                   last_state_fingerprint = %s,
                   next_eval_at = %s,
                   last_heartbeat_at = %s,
                   last_wake_reason = %s,
                   feedback_receipt_json = %s::jsonb,
                   daily_spent_micro_usd = %s,
                   daily_spent_date = %s,
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND id = %s::uuid AND lease_token = %s
            """,
            (
                task_id,
                effective_fp,
                next_eval,
                eval_now,
                resolved_wake_reason,
                json.dumps(feedback_receipt),
                daily_spent,
                today_local,
                tenant_id,
                goal_id,
                lease_token,
            ),
        )
        return HeartbeatDecision(
            goal_id, HeartbeatAction.DISPATCH_TASK, llm_calls=0, task_id=task_id, reason="canonical task dispatched"
        )

    def settle_task_idempotent(
        self,
        *,
        tenant_id: str,
        goal_id: str,
        settlement_key: str,
        task_id: str,
        lease_token: int,
        released_reservation_micro_usd: int,
        actual_spend_micro_usd: int,
        progress_delta: float,
        terminal_status: str = "SUCCEEDED",
        cycle_outcome: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        """Idempotently settles a bound Task's spend, outcome, failures/backoff, & progress; never revives cancelled goals."""
        row = self._conn.execute(
            """
            SELECT state, active_task_id, lease_token, progress, completed_cycles,
                   max_cycles, target_cycles, consecutive_failures, max_consecutive_failures,
                   pause_reason, timezone_id, daily_spent_micro_usd, daily_spent_date,
                   last_cycle_outcome_json
              FROM agent.persistent_goals
             WHERE tenant_id = %s::uuid AND id = %s::uuid
             FOR UPDATE
            """,
            (tenant_id, goal_id),
        ).fetchone()
        if row is None:
            return False, "goal not found"

        # Check if already settled idempotently for this exact (settlement_key, task_id)
        existing = self._conn.execute(
            """
            SELECT task_id FROM agent.persistent_goal_settlements
             WHERE tenant_id = %s::uuid AND goal_id = %s::uuid AND settlement_key = %s
            """,
            (tenant_id, goal_id, settlement_key),
        ).fetchone()
        if existing is not None:
            if str(existing["task_id"]) == task_id:
                return True, "already_settled_idempotent"
            return False, f"settlement_key already used for task {existing['task_id']!r}"

        if str(row["active_task_id"] or "") != task_id:
            return False, f"task_id mismatch: expected {row['active_task_id']!r}, got {task_id!r}"

        ins = self._conn.execute(
            """
            INSERT INTO agent.persistent_goal_settlements (
              tenant_id, goal_id, settlement_key, task_id, lease_token,
              released_reservation_micro_usd, actual_spend_micro_usd
            ) VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, goal_id, settlement_key) DO NOTHING
            RETURNING settlement_key
            """,
            (
                tenant_id,
                goal_id,
                settlement_key,
                task_id,
                lease_token,
                max(0, released_reservation_micro_usd),
                max(0, actual_spend_micro_usd),
            ),
        ).fetchone()
        if ins is None:
            return True, "already_settled_idempotent"

        now_ts = _db_now(self._conn)
        tz = _validate_timezone(str(row["timezone_id"] or "UTC"))
        today_local = now_ts.astimezone(tz).date()
        prev_daily_spent = int(row["daily_spent_micro_usd"] or 0)
        if row["daily_spent_date"] != today_local:
            prev_daily_spent = 0
        spend_inc = max(0, actual_spend_micro_usd)
        new_daily_spent = prev_daily_spent + spend_inc

        was_cancelled = str(row["state"]) == "cancelled"
        is_failure = terminal_status.upper() in ("FAILED", "ERROR", "TIMED_OUT")
        new_outcome_json = (
            json.dumps(cycle_outcome)
            if cycle_outcome is not None
            else (
                json.dumps(
                    {
                        "taskId": task_id,
                        "status": terminal_status,
                        "progressDelta": max(0.0, progress_delta),
                        "spentMicroUsd": spend_inc,
                    }
                )
                if not was_cancelled
                else json.dumps(row["last_cycle_outcome_json"] or {})
            )
        )

        if is_failure:
            new_failures = int(row["consecutive_failures"]) + 1
            max_failures = int(row["max_consecutive_failures"])
            backoff_seconds = min(3600, 30 * (2 ** (new_failures - 1)))
            auto_paused = (not was_cancelled) and (new_failures >= max_failures)
            new_state = "cancelled" if was_cancelled else ("paused" if auto_paused else str(row["state"]))
            new_pause_reason = "consecutive_failures_exceeded" if auto_paused else row["pause_reason"]
            self._conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET active_task_id = NULL,
                       active_reservation_id = NULL,
                       active_reservation_micro_usd = 0,
                       active_goal_revision = NULL,
                       lease_expires_at = NULL,
                       reserved_micro_usd = GREATEST(0, reserved_micro_usd - GREATEST(active_reservation_micro_usd, %s)),
                       spent_micro_usd = spent_micro_usd + %s,
                       daily_spent_micro_usd = %s,
                       daily_spent_date = %s,
                       consecutive_failures = %s,
                       backoff_until = CASE WHEN %s THEN NULL ELSE %s + make_interval(secs => %s) END,
                       state = %s,
                       pause_reason = %s,
                       last_cycle_outcome_json = %s::jsonb,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (
                    max(0, released_reservation_micro_usd),
                    spend_inc,
                    new_daily_spent,
                    today_local,
                    new_failures,
                    auto_paused,
                    now_ts,
                    backoff_seconds,
                    new_state,
                    new_pause_reason,
                    new_outcome_json,
                    tenant_id,
                    goal_id,
                ),
            )
            return True, "settled_failed_paused" if auto_paused else "settled_failed"

        new_progress = (
            float(row["progress"]) if was_cancelled else min(1.0, float(row["progress"]) + max(0.0, progress_delta))
        )
        new_completed = int(row["completed_cycles"]) + (0 if was_cancelled else 1)
        max_cycles = row["max_cycles"]
        target_cycles = row["target_cycles"]
        hit_cycle_limit = (not was_cancelled) and (
            (max_cycles is not None and new_completed >= int(max_cycles))
            or (target_cycles is not None and new_completed >= int(target_cycles))
        )
        if was_cancelled:
            new_state = "cancelled"
        elif new_progress >= 1.0 or hit_cycle_limit:
            new_state = "completed"
        else:
            new_state = str(row["state"])

        self._conn.execute(
            """
            UPDATE agent.persistent_goals
               SET active_task_id = NULL,
                   active_reservation_id = NULL,
                   active_reservation_micro_usd = 0,
                   active_goal_revision = NULL,
                   lease_expires_at = NULL,
                   reserved_micro_usd = GREATEST(0, reserved_micro_usd - GREATEST(active_reservation_micro_usd, %s)),
                   spent_micro_usd = spent_micro_usd + %s,
                   daily_spent_micro_usd = %s,
                   daily_spent_date = %s,
                   progress = %s,
                   completed_cycles = %s,
                   consecutive_failures = 0,
                   backoff_until = NULL,
                   state = %s,
                   last_cycle_outcome_json = %s::jsonb,
                   updated_at = now()
             WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (
                max(0, released_reservation_micro_usd),
                spend_inc,
                new_daily_spent,
                today_local,
                new_progress,
                new_completed,
                new_state,
                new_outcome_json,
                tenant_id,
                goal_id,
            ),
        )
        return True, "settled"


def evaluate_due_goals_tx(
    conn: Any,
    *,
    worker_id: str,
    now: datetime,
    batch: int = 50,
    feedback_port: FeedbackPort | None = None,
) -> list[dict[str, Any]]:
    """Deterministic LLM-free batch evaluator for Scheduler._tick_persistent_goals.

    Claims due active goals under FOR UPDATE SKIP LOCKED, enforces scope_active, backoff, failure auto-pause,
    deadlines, cycle/daily/total budgets, and SHA-256 state_fingerprint idle short-circuiting before minting
    any canonical Task via commands.create_task_tx.
    """
    from aiagent_core.commands import create_task_tx
    from aiagent_core.control import scope_active
    from aiagent_domain import uuid7

    goals = conn.execute(
        """
        SELECT id, tenant_id, owner_user_id, workspace_id, objective,
               constraints_json, budget_micro_usd, reserved_micro_usd, spent_micro_usd,
               progress, revision, deadline_at, completed_cycles, lease_token,
               goal_kind, target_cycles, eval_interval_seconds, cron_expr,
               last_state_fingerprint, timezone_id, daily_budget_micro_usd,
               cycle_budget_micro_usd, max_cycles, allowed_tools_json,
               allowed_providers_json, stop_conditions_json, approval_boundary_json,
               consecutive_failures, max_consecutive_failures, last_cycle_outcome_json,
               last_heartbeat_at, backoff_until, daily_spent_micro_usd, daily_spent_date,
               next_eval_at, last_wake_reason
          FROM agent.persistent_goals
         WHERE state = 'active'
           AND active_task_id IS NULL
           AND next_eval_at <= %s
           AND (lease_expires_at IS NULL OR lease_expires_at <= %s)
         ORDER BY priority DESC, next_eval_at ASC
         LIMIT %s
         FOR UPDATE SKIP LOCKED
        """,
        (now, now, batch),
    ).fetchall()

    port = feedback_port or PostgresFeedbackPort(conn)
    results: list[dict[str, Any]] = []

    for g in goals:
        tid, gid = str(g["tenant_id"]), str(g["id"])
        uid, wid = str(g["owner_user_id"]), str(g["workspace_id"])
        interval_s = (
            int(g["eval_interval_seconds"])
            if g["eval_interval_seconds"] is not None
            else (300 if str(g["goal_kind"]) == "periodic" else 60)
        )
        tz_id = str(g["timezone_id"] or "UTC")
        tz = _validate_timezone(tz_id)
        today_local = now.astimezone(tz).date()
        daily_spent = int(g["daily_spent_micro_usd"] or 0)
        if g["daily_spent_date"] != today_local:
            daily_spent = 0

        if not scope_active(conn, tid, uid, wid):
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'cancelled', pause_reason = 'scope_revoked',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (now, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.SKIP_STOPPED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "scope_revoked",
                }
            )
            continue

        # Normal exponential backoff is enforced via next_eval_at >= backoff_until in the SQL WHERE clause.
        # If next_eval_at was explicitly moved <= now (e.g. manual/scheduled retry), clear the expired backoff window.

        if int(g["consecutive_failures"]) >= int(g["max_consecutive_failures"]):
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'paused', pause_reason = 'consecutive_failures_exceeded',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (now, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.SKIP_STOPPED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "consecutive_failures_exceeded",
                }
            )
            continue

        if g["deadline_at"] is not None and g["deadline_at"] <= now:
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'cancelled', pause_reason = 'deadline_reached',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (now, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.SKIP_STOPPED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "deadline expired",
                }
            )
            continue

        completed_cycles = int(g["completed_cycles"])
        max_cycles = g["max_cycles"]
        target_cycles = g["target_cycles"]
        if (
            float(g["progress"]) >= 1.0
            or (max_cycles is not None and completed_cycles >= int(max_cycles))
            or (target_cycles is not None and completed_cycles >= int(target_cycles))
        ):
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'completed', lease_expires_at = NULL,
                       last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (now, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.MARK_COMPLETED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "goal achieved",
                }
            )
            continue

        total_remaining = int(g["budget_micro_usd"]) - int(g["spent_micro_usd"]) - int(g["reserved_micro_usd"])
        if total_remaining <= 0:
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'sleeping_budget', pause_reason = 'budget_exhausted',
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (now, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.SLEEP_BUDGET_EXHAUSTED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "budget exhausted",
                }
            )
            continue

        daily_budget = g["daily_budget_micro_usd"]
        daily_remaining: int | None = None
        if daily_budget is not None:
            daily_remaining = int(daily_budget) - daily_spent
            if daily_remaining <= 0:
                next_eval = _compute_next_eval(
                    now=now, cron_expr=g["cron_expr"], timezone_id=tz_id, interval_s=interval_s
                )
                conn.execute(
                    """
                    UPDATE agent.persistent_goals
                       SET idle_tick_count = idle_tick_count + 1,
                           last_heartbeat_at = %s,
                           next_eval_at = %s,
                           daily_spent_micro_usd = %s,
                           daily_spent_date = %s,
                           updated_at = now()
                     WHERE tenant_id = %s AND id = %s
                    """,
                    (now, next_eval, daily_spent, today_local, g["tenant_id"], g["id"]),
                )
                results.append(
                    {
                        "goal_id": gid,
                        "tenant_id": tid,
                        "action": HeartbeatAction.SLEEP_BUDGET_EXHAUSTED.value,
                        "task_id": None,
                        "llm_calls": 0,
                        "reason": "daily budget exhausted",
                    }
                )
                continue

        constraints_list = [str(x) for x in g["constraints_json"]] if isinstance(g["constraints_json"], list) else []
        prior_outcome = g["last_cycle_outcome_json"] if isinstance(g["last_cycle_outcome_json"], dict) else {}
        fb = port.resolve(tenant_id=tid, owner_user_id=uid, workspace_id=wid, goal_id=gid)

        periodic_slot_iso: str | None = None
        if (
            str(g["goal_kind"]) == "periodic"
            and g["next_eval_at"] is not None
            and g["next_eval_at"] <= now
            and (g["last_heartbeat_at"] is None or g["next_eval_at"] > g["last_heartbeat_at"])
        ):
            periodic_slot_iso = g["next_eval_at"].astimezone(tz).isoformat()

        stop_conds = g["stop_conditions_json"] if isinstance(g["stop_conditions_json"], dict) else {}
        stop_reason = evaluate_stop_conditions(
            stop_conds,
            spent_micro_usd=int(g["spent_micro_usd"]),
            completed_cycles=completed_cycles,
            consecutive_failures=int(g["consecutive_failures"]),
            prior_outcome=prior_outcome,
        )
        if stop_reason is not None:
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET state = 'paused', pause_reason = %s,
                       lease_expires_at = NULL, last_heartbeat_at = %s, updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (f"stop_condition:{stop_reason}", now, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.SKIP_STOPPED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": f"stop_condition:{stop_reason}",
                }
            )
            continue

        fp = compute_state_fingerprint(
            revision=int(g["revision"]),
            constraints=constraints_list,
            pending_wake_event_key=None,
            prior_cycle_outcome=prior_outcome,
            feedback_version=fb.feedback_version,
            effective_feedback_digest=fb.effective_feedback_digest,
            periodic_slot_iso=periodic_slot_iso,
        )

        prev_fp = str(g["last_state_fingerprint"] or "")
        next_eval = _compute_next_eval(now=now, cron_expr=g["cron_expr"], timezone_id=tz_id, interval_s=interval_s)
        if prev_fp != "" and fp == prev_fp:
            conn.execute(
                """
                UPDATE agent.persistent_goals
                   SET idle_tick_count = idle_tick_count + 1,
                       last_heartbeat_at = %s,
                       next_eval_at = %s,
                       daily_spent_micro_usd = %s,
                       daily_spent_date = %s,
                       updated_at = now()
                 WHERE tenant_id = %s AND id = %s
                """,
                (now, next_eval, daily_spent, today_local, g["tenant_id"], g["id"]),
            )
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.NOOP_IDLE.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "idle heartbeat (no change)",
                    "state_fingerprint": fp,
                }
            )
            continue

        cycle_budget = g["cycle_budget_micro_usd"]
        effective_cap = total_remaining
        if daily_remaining is not None:
            effective_cap = min(effective_cap, daily_remaining)
        if cycle_budget is not None:
            effective_cap = min(effective_cap, int(cycle_budget))
        if effective_cap <= 0:
            results.append(
                {
                    "goal_id": gid,
                    "tenant_id": tid,
                    "action": HeartbeatAction.SLEEP_BUDGET_EXHAUSTED.value,
                    "task_id": None,
                    "llm_calls": 0,
                    "reason": "cycle budget exhausted",
                }
            )
            continue

        approval_boundary = (
            g["approval_boundary_json"]
            if isinstance(g["approval_boundary_json"], dict) and g["approval_boundary_json"]
            else dict(DEFAULT_APPROVAL_BOUNDARY)
        )
        wake_reason = (
            "periodic_slot"
            if periodic_slot_iso
            else (str(g["last_wake_reason"]) if g["last_wake_reason"] else "state_change")
        )
        goal_prompt, feedback_receipt = build_next_action_context(
            objective=str(g["objective"]),
            constraints=constraints_list,
            prior_cycle_outcome=prior_outcome,
            remaining_budget_micro_usd=total_remaining,
            daily_remaining_micro_usd=daily_remaining,
            cycle_budget_micro_usd=int(cycle_budget) if cycle_budget is not None else None,
            completed_cycles=completed_cycles,
            max_cycles=int(max_cycles) if max_cycles is not None else None,
            feedback=fb,
            approval_boundary=approval_boundary,
            wake_reason=wake_reason,
        )

        allowed_tools_list = (
            [str(x).strip() for x in g["allowed_tools_json"] if str(x).strip()]
            if isinstance(g["allowed_tools_json"], list)
            else []
        )
        allowed_providers_list = (
            [str(x).strip() for x in g["allowed_providers_json"] if str(x).strip()]
            if isinstance(g["allowed_providers_json"], list)
            else []
        )
        structured_goal_spec = _build_persistent_goal_spec(
            goal_id=gid,
            revision=int(g["revision"]),
            objective=str(g["objective"]),
            constraints=constraints_list,
            allowed_tools=allowed_tools_list,
            allowed_providers=allowed_providers_list,
            approval_boundary=approval_boundary,
            stop_conditions=stop_conds,
            max_cycles=int(max_cycles) if max_cycles is not None else None,
            effective_cap=effective_cap,
            deadline_at=g["deadline_at"],
        )

        # R16-03 (C-03): Proactively reserve cycle budget in DB BEFORE task creation/dispatch.
        reservation_id = uuid7()
        dispatch_seq = int(g["lease_token"]) + 1
        conn.execute(
            """
            UPDATE agent.persistent_goals
               SET active_reservation_id = %s::uuid,
                   active_reservation_micro_usd = %s,
                   reserved_micro_usd = reserved_micro_usd + %s,
                   updated_at = now()
             WHERE tenant_id = %s AND id = %s
            """,
            (reservation_id, effective_cap, effective_cap, g["tenant_id"], g["id"]),
        )
        out = create_task_tx(
            conn,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            goal=goal_prompt,
            actor={"type": "service", "id": worker_id},
            trigger_key=f"goal:{gid}:dispatch:{dispatch_seq}:r{int(g['revision'])}",
            max_cost_micro_usd=effective_cap,
            deadline_at=g["deadline_at"],
            goal_spec=structured_goal_spec,
        )
        conn.execute(
            """
            UPDATE agent.persistent_goals
               SET active_task_id = %s,
                   active_goal_revision = revision,
                   last_state_fingerprint = %s,
                   lease_owner = %s,
                   lease_token = lease_token + 1,
                   lease_expires_at = %s + interval '60 seconds',
                   next_eval_at = %s,
                   last_heartbeat_at = %s,
                   last_wake_reason = %s,
                   feedback_receipt_json = %s::jsonb,
                   daily_spent_micro_usd = %s,
                   daily_spent_date = %s,
                   updated_at = now()
             WHERE tenant_id = %s AND id = %s
            """,
            (
                out["taskId"],
                fp,
                worker_id,
                now,
                next_eval,
                now,
                wake_reason,
                json.dumps(feedback_receipt),
                daily_spent,
                today_local,
                g["tenant_id"],
                g["id"],
            ),
        )
        results.append(
            {
                "goal_id": gid,
                "tenant_id": tid,
                "action": HeartbeatAction.DISPATCH_TASK.value,
                "task_id": out["taskId"],
                "llm_calls": 0,
                "reason": "canonical task dispatched",
                "state_fingerprint": fp,
                "wake_reason": wake_reason,
            }
        )

    return results
