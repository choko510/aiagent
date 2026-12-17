"""Bounded campaign state machine. No provider, DB schema, or Tool Gateway authority lives here.

Store.mutate is a SERIALIZABLE transaction containing the aggregate and its dispatch outbox.
The production PostgreSQL adapter and new Task/Run admission hook belong to AI-07.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, tzinfo
from enum import StrEnum
from typing import Any, Protocol, TypeVar


class CampaignState(StrEnum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    QUOTA_WAIT = "QUOTA_WAIT"
    WAITING_INPUT = "WAITING_INPUT"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    WAITING_RECONCILIATION = "WAITING_RECONCILIATION"
    STOP_REQUESTED = "STOP_REQUESTED"
    STOPPED = "STOPPED"
    REVOKED = "REVOKED"
    LIMIT_REACHED = "LIMIT_REACHED"
    TARGET_REACHED = "TARGET_REACHED"


class Phase(StrEnum):
    PLAN = "PLAN"
    EXECUTE = "EXECUTE"
    VERIFY = "VERIFY"
    DONE = "DONE"


class EffectState(StrEnum):
    MAY_HAVE_SENT = "MAY_HAVE_SENT"
    UNKNOWN = "UNKNOWN"
    CONFIRMED = "CONFIRMED"
    NOT_SENT = "NOT_SENT"


class ResultState(StrEnum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    FAILED = "FAILED"


class Rejected(ValueError):
    """A rejected admission makes no persistent change."""


@dataclass(frozen=True, slots=True)
class StopPolicy:
    max_cycles: int
    deadline_utc: str
    max_cost_micro_usd: int
    max_tokens: int
    max_tool_calls: int
    target_count: int | None = None
    max_concurrent_cycles: int = 1
    daily_cost_limit_micro_usd: int | None = None
    timezone_id: str = "UTC"

    def __post_init__(self) -> None:
        if any(
            not isinstance(n, int) or isinstance(n, bool) or n < 1
            for n in (
                self.max_cycles,
                self.max_cost_micro_usd,
                self.max_tokens,
                self.max_tool_calls,
                self.max_concurrent_cycles,
            )
        ):
            raise Rejected("FINITE_LIMITS_REQUIRED")
        if self.target_count is not None and (
            not isinstance(self.target_count, int) or isinstance(self.target_count, bool) or self.target_count < 1
        ):
            raise Rejected("BAD_TARGET")
        if self.daily_cost_limit_micro_usd is not None and (
            not isinstance(self.daily_cost_limit_micro_usd, int)
            or isinstance(self.daily_cost_limit_micro_usd, bool)
            or self.daily_cost_limit_micro_usd < 1
        ):
            raise Rejected("BAD_DAILY_COST_LIMIT")
        parse_utc(self.deadline_utc)
        if not isinstance(self.timezone_id, str) or not self.timezone_id.strip():
            raise Rejected("BAD_TIMEZONE")
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

        try:
            ZoneInfo(self.timezone_id)
        except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
            raise Rejected(f"BAD_TIMEZONE:{self.timezone_id}") from exc


@dataclass(frozen=True, slots=True)
class CampaignPlan:
    campaign_id: str
    tenant_id: str
    goal_revision: str
    policy: StopPolicy
    cost_per_cycle: int
    tokens_per_cycle: int
    tools_per_cycle: int
    goal_text: str = ""
    work_item_goals: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.campaign_id or not self.tenant_id or not self.goal_revision:
            raise Rejected("IDENTITY_REQUIRED")
        for number in (self.cost_per_cycle, self.tokens_per_cycle, self.tools_per_cycle):
            if not isinstance(number, int) or isinstance(number, bool) or number < 1:
                raise Rejected("POSITIVE_RESERVATION_REQUIRED")

    def child_task_goal(self, cycle_id: str, work_item_id: str) -> str:
        """Render the authorized Campaign work instruction and cycle bounds for a spawned child Task."""
        per_item = dict(self.work_item_goals).get(work_item_id, "").strip()
        instruction = per_item or self.goal_text.strip()
        bounds = (
            f"[campaign={self.campaign_id} cycle={cycle_id} work_item={work_item_id}"
            f" goal_rev={self.goal_revision} cost_micro_usd={self.cost_per_cycle}"
            f" tokens_budget={self.tokens_per_cycle} max_tools={self.tools_per_cycle}"
            f" max_cycles={self.policy.max_cycles} deadline={self.policy.deadline_utc}]"
        )
        return f"{instruction}\n{bounds}" if instruction else bounds


@dataclass(slots=True)
class Cycle:
    cycle_id: str
    logical_work_item_id: str
    phase: Phase = Phase.PLAN
    started: bool = False
    result: ResultState | None = None
    evidence_refs: list[str] = field(default_factory=list)
    gate_ref: str | None = None
    usage_finalized: bool = False
    parked: bool = False
    park_reason: str | None = None
    verified_commit_sha: str | None = None
    accumulated_cost: int = 0
    accumulated_tokens: int = 0
    accumulated_tools: int = 0


@dataclass(slots=True)
class Effect:
    intent_id: str
    cycle_id: str
    target_ref: str
    state: EffectState = EffectState.MAY_HAVE_SENT
    evidence_ref: str | None = None


@dataclass(slots=True)
class Dispatch:
    dedupe_key: str
    cycle_id: str
    control_version: int
    status: str = "PENDING"


@dataclass(slots=True)
class Audit:
    seq: int
    at_utc: str
    reason: str
    state: str
    cycle_id: str | None = None


@dataclass(slots=True)
class Campaign:
    plan: CampaignPlan
    state: CampaignState = CampaignState.ACTIVE
    control_version: int = 1
    cycles: list[Cycle] = field(default_factory=list)
    effects: list[Effect] = field(default_factory=list)
    outbox: list[Dispatch] = field(default_factory=list)
    events: list[Audit] = field(default_factory=list)
    completed_items: list[str] = field(default_factory=list)
    spent_cost: int = 0
    spent_tokens: int = 0
    spent_tools: int = 0
    held_cost: int = 0
    held_tokens: int = 0
    held_tools: int = 0
    authorized: bool = True
    pending_approval: bool = False
    control_receipts: dict[str, tuple[str, int]] = field(default_factory=dict)
    quota_retry_after_utc: str | None = None
    daily_bucket_utc: str | None = None
    daily_spent_cost: int = 0
    verified_outcomes: dict[str, str] = field(default_factory=dict)

    def wire(self) -> dict[str, object]:
        return asdict(self)

    @classmethod
    def from_wire(cls, value: dict[str, object]) -> Campaign:
        """Deserialize a trusted store record (not external requests)."""
        raw_plan = dict(_as_mapping(value["plan"], "plan"))
        raw_policy = dict(_as_mapping(raw_plan.pop("policy"), "policy"))
        policy = StopPolicy(
            max_cycles=_as_int(raw_policy["max_cycles"], "max_cycles"),
            deadline_utc=_as_str(raw_policy["deadline_utc"], "deadline_utc"),
            max_cost_micro_usd=_as_int(raw_policy["max_cost_micro_usd"], "max_cost_micro_usd"),
            max_tokens=_as_int(raw_policy["max_tokens"], "max_tokens"),
            max_tool_calls=_as_int(raw_policy["max_tool_calls"], "max_tool_calls"),
            target_count=(
                _as_int(raw_policy["target_count"], "target_count")
                if raw_policy.get("target_count") is not None
                else None
            ),
            max_concurrent_cycles=_as_int(raw_policy.get("max_concurrent_cycles", 1), "max_concurrent_cycles"),
            daily_cost_limit_micro_usd=(
                _as_int(raw_policy["daily_cost_limit_micro_usd"], "daily_cost_limit_micro_usd")
                if raw_policy.get("daily_cost_limit_micro_usd") is not None
                else None
            ),
            timezone_id=_as_str(raw_policy.get("timezone_id", "UTC"), "timezone_id"),
        )
        raw_wi = _as_list(raw_plan.get("work_item_goals", []), "work_item_goals")
        wi_pairs: list[tuple[str, str]] = []
        for pair in raw_wi:
            items = _as_list(pair, "work_item_goal")
            if len(items) != 2:
                raise Rejected("CORRUPT_WIRE_RECORD")
            wi_pairs.append((_as_str(items[0], "work_item_id"), _as_str(items[1], "work_item_instruction")))
        plan = CampaignPlan(
            campaign_id=_as_str(raw_plan["campaign_id"], "campaign_id"),
            tenant_id=_as_str(raw_plan["tenant_id"], "tenant_id"),
            goal_revision=_as_str(raw_plan["goal_revision"], "goal_revision"),
            policy=policy,
            cost_per_cycle=_as_int(raw_plan["cost_per_cycle"], "cost_per_cycle"),
            tokens_per_cycle=_as_int(raw_plan["tokens_per_cycle"], "tokens_per_cycle"),
            tools_per_cycle=_as_int(raw_plan["tools_per_cycle"], "tools_per_cycle"),
            goal_text=_as_str(raw_plan["goal_text"], "goal_text") if raw_plan.get("goal_text") else "",
            work_item_goals=tuple(wi_pairs),
        )
        cycles = [
            Cycle(
                cycle_id=_as_str(item["cycle_id"], "cycle_id"),
                logical_work_item_id=_as_str(item["logical_work_item_id"], "logical_work_item_id"),
                phase=Phase(_as_str(item["phase"], "phase")),
                started=_as_bool(item["started"], "started"),
                result=ResultState(_as_str(item["result"], "result")) if item.get("result") is not None else None,
                evidence_refs=[
                    _as_str(ref, "evidence_ref") for ref in _as_list(item.get("evidence_refs", []), "evidence_refs")
                ],
                gate_ref=_as_str(item["gate_ref"], "gate_ref") if item.get("gate_ref") is not None else None,
                usage_finalized=_as_bool(item.get("usage_finalized", False), "usage_finalized"),
                parked=_as_bool(item.get("parked", False), "parked"),
                park_reason=_as_str(item["park_reason"], "park_reason")
                if item.get("park_reason") is not None
                else None,
                verified_commit_sha=(
                    _as_str(item["verified_commit_sha"], "verified_commit_sha")
                    if item.get("verified_commit_sha") is not None
                    else None
                ),
                accumulated_cost=_as_int(item.get("accumulated_cost", 0), "accumulated_cost"),
                accumulated_tokens=_as_int(item.get("accumulated_tokens", 0), "accumulated_tokens"),
                accumulated_tools=_as_int(item.get("accumulated_tools", 0), "accumulated_tools"),
            )
            for item in (_as_mapping(x, "cycle") for x in _as_list(value.get("cycles", []), "cycles"))
        ]
        effects = [
            Effect(
                intent_id=_as_str(item["intent_id"], "intent_id"),
                cycle_id=_as_str(item["cycle_id"], "cycle_id"),
                target_ref=_as_str(item["target_ref"], "target_ref"),
                state=EffectState(_as_str(item["state"], "effect_state")),
                evidence_ref=(
                    _as_str(item["evidence_ref"], "evidence_ref") if item.get("evidence_ref") is not None else None
                ),
            )
            for item in (_as_mapping(x, "effect") for x in _as_list(value.get("effects", []), "effects"))
        ]
        outbox = [
            Dispatch(
                dedupe_key=_as_str(item["dedupe_key"], "dedupe_key"),
                cycle_id=_as_str(item["cycle_id"], "cycle_id"),
                control_version=_as_int(item["control_version"], "control_version"),
                status=_as_str(item["status"], "dispatch_status"),
            )
            for item in (_as_mapping(x, "dispatch") for x in _as_list(value.get("outbox", []), "outbox"))
        ]
        events = [
            Audit(
                seq=_as_int(item["seq"], "seq"),
                at_utc=_as_str(item["at_utc"], "at_utc"),
                reason=_as_str(item["reason"], "reason"),
                state=_as_str(item["state"], "audit_state"),
                cycle_id=_as_str(item["cycle_id"], "cycle_id") if item.get("cycle_id") is not None else None,
            )
            for item in (_as_mapping(x, "audit") for x in _as_list(value.get("events", []), "events"))
        ]
        raw_receipts = _as_mapping(value.get("control_receipts", {}), "control_receipts")
        receipts: dict[str, tuple[str, int]] = {}
        for cmd_id, pair_obj in raw_receipts.items():
            pair = _as_list(pair_obj, "control_receipt")
            if len(pair) != 2:
                raise Rejected("CORRUPT_WIRE_RECORD")
            receipts[_as_str(cmd_id, "command_id")] = (_as_str(pair[0], "action"), _as_int(pair[1], "version"))
        return cls(
            plan=plan,
            state=CampaignState(_as_str(value["state"], "state")),
            control_version=_as_int(value["control_version"], "control_version"),
            cycles=cycles,
            effects=effects,
            outbox=outbox,
            events=events,
            completed_items=[
                _as_str(x, "completed_item") for x in _as_list(value.get("completed_items", []), "completed_items")
            ],
            spent_cost=_as_int(value.get("spent_cost", 0), "spent_cost"),
            spent_tokens=_as_int(value.get("spent_tokens", 0), "spent_tokens"),
            spent_tools=_as_int(value.get("spent_tools", 0), "spent_tools"),
            held_cost=_as_int(value.get("held_cost", 0), "held_cost"),
            held_tokens=_as_int(value.get("held_tokens", 0), "held_tokens"),
            held_tools=_as_int(value.get("held_tools", 0), "held_tools"),
            authorized=_as_bool(value.get("authorized", True), "authorized"),
            pending_approval=_as_bool(value.get("pending_approval", False), "pending_approval"),
            control_receipts=receipts,
            quota_retry_after_utc=(
                _as_str(value["quota_retry_after_utc"], "quota_retry_after_utc")
                if value.get("quota_retry_after_utc") is not None
                else None
            ),
            daily_bucket_utc=(
                _as_str(value["daily_bucket_utc"], "daily_bucket_utc")
                if value.get("daily_bucket_utc") is not None
                else None
            ),
            daily_spent_cost=_as_int(value.get("daily_spent_cost", 0), "daily_spent_cost"),
            verified_outcomes={
                _as_str(k, "verified_outcome_key"): _as_str(v, "verified_outcome_sha")
                for k, v in _as_mapping(value.get("verified_outcomes", {}), "verified_outcomes").items()
            },
        )


def _as_mapping(value: object, field_name: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise Rejected(f"CORRUPT_WIRE_{field_name.upper()}")
    return value


def _as_list(value: object, field_name: str) -> list[object]:
    if not isinstance(value, list):
        raise Rejected(f"CORRUPT_WIRE_{field_name.upper()}")
    return value


def _as_str(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise Rejected(f"CORRUPT_WIRE_{field_name.upper()}")
    return value


def _as_int(value: object, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise Rejected(f"CORRUPT_WIRE_{field_name.upper()}")
    return value


def _as_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise Rejected(f"CORRUPT_WIRE_{field_name.upper()}")
    return value


T = TypeVar("T")


class Store(Protocol):
    def create(self, campaign: Campaign) -> None: ...
    def read(self, campaign_id: str) -> Campaign: ...
    def mutate(self, campaign_id: str, fn: Callable[[Campaign], T]) -> T: ...


class Clock(Protocol):
    def now(self) -> datetime: ...


class QueueDispatch(Protocol):
    def request_run(
        self, *, tenant_id: str, campaign_id: str, cycle_id: str, dedupe_key: str, control_version: int
    ) -> bool:
        """Return true only after atomic admission against campaign control_version.

        AI-07 MUST re-check auth/policy/control_version under the same DB lock as
        create_task_tx + run.start outbox. A preflight check here is insufficient.
        """
        ...


class VerificationPort(Protocol):
    def passes(self, *, campaign_id: str, cycle_id: str, evidence_refs: list[str], quality_gate_ref: str) -> bool: ...


class DenyUntrustedVerification:
    def passes(self, *, campaign_id: str, cycle_id: str, evidence_refs: list[str], quality_gate_ref: str) -> bool:
        return False


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


@dataclass(slots=True)
class FakeClock:
    current: datetime

    def now(self) -> datetime:
        return self.current

    def advance(self, **kwargs: int) -> None:
        from datetime import timedelta

        self.current += timedelta(**kwargs)


def parse_utc(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as error:
        raise Rejected("INVALID_DEADLINE") from error
    if dt.tzinfo is None or dt.utcoffset() != UTC.utcoffset(dt):
        raise Rejected("UTC_DEADLINE_REQUIRED")
    return dt.astimezone(UTC)


class CampaignController:
    def __init__(
        self,
        store: Store,
        clock: Clock,
        queue: QueueDispatch,
        verifier: VerificationPort | None = None,
        *,
        resource_governor: Any | None = None,
    ) -> None:
        self.store, self.clock, self.queue = store, clock, queue
        self.verifier = verifier or DenyUntrustedVerification()
        self._resource_governor = resource_governor

    def _can_claim_resources(self) -> bool:
        if self._resource_governor is None:
            return True
        can_claim = getattr(self._resource_governor, "can_claim", None)
        if not callable(can_claim):
            return True
        allowed, _reason = can_claim()
        return bool(allowed)

    def _rollover_daily_budget(self, c: Campaign) -> None:
        from zoneinfo import ZoneInfo

        tz: tzinfo
        tz_name = (
            str(getattr(c, "timezone_id", None) or getattr(c.plan.policy, "timezone_id", None) or "UTC").strip()
            or "UTC"
        )
        try:
            tz = ZoneInfo(tz_name)
        except Exception:
            tz = UTC
        bucket = self.clock.now().astimezone(tz).strftime("%Y-%m-%d")
        if c.daily_bucket_utc != bucket:
            c.daily_bucket_utc = bucket
            c.daily_spent_cost = 0

    def _event(self, campaign: Campaign, reason: str, cycle: Cycle | None = None) -> None:
        campaign.events.append(
            Audit(
                len(campaign.events) + 1,
                self.clock.now().isoformat(),
                reason,
                str(campaign.state),
                cycle.cycle_id if cycle else None,
            )
        )

    def _gate(self, c: Campaign, expected_version: int | None = None) -> None:
        if expected_version is not None and expected_version != c.control_version:
            raise Rejected("STALE_CONTROL_VERSION")
        if not c.authorized:
            raise Rejected("AUTH_REVOKED")
        if c.state != CampaignState.ACTIVE:
            raise Rejected(f"CAMPAIGN_{c.state}")
        if self.clock.now() >= parse_utc(c.plan.policy.deadline_utc):
            c.state = CampaignState.LIMIT_REACHED
            self._event(c, "DEADLINE_REACHED")
            raise _CommitRejection("DEADLINE_REACHED")
        if c.pending_approval:
            c.state = CampaignState.WAITING_APPROVAL
            self._event(c, "APPROVAL_PENDING")
            raise _CommitRejection("APPROVAL_PENDING")
        if any(e.state in (EffectState.MAY_HAVE_SENT, EffectState.UNKNOWN) for e in c.effects):
            c.state = CampaignState.WAITING_RECONCILIATION
            self._event(c, "EFFECT_BARRIER")
            raise _CommitRejection("EFFECT_BARRIER")

    def _reserve(self, c: Campaign, cycle_id: str, work_id: str) -> Cycle | None:
        self._rollover_daily_budget(c)
        p = c.plan
        if len(c.cycles) >= p.policy.max_cycles:
            c.state = CampaignState.LIMIT_REACHED
            self._event(c, "MAX_CYCLES_REACHED")
            return None
        if (
            c.spent_cost + c.held_cost + p.cost_per_cycle > p.policy.max_cost_micro_usd
            or c.spent_tokens + c.held_tokens + p.tokens_per_cycle > p.policy.max_tokens
            or c.spent_tools + c.held_tools + p.tools_per_cycle > p.policy.max_tool_calls
        ):
            c.state = CampaignState.LIMIT_REACHED
            self._event(c, "INSUFFICIENT_BUDGET")
            return None
        if (
            p.policy.daily_cost_limit_micro_usd is not None
            and c.daily_spent_cost + c.held_cost + p.cost_per_cycle > p.policy.daily_cost_limit_micro_usd
        ):
            c.state = CampaignState.LIMIT_REACHED
            self._event(c, "DAILY_COST_LIMIT_REACHED")
            return None
        if any(x.logical_work_item_id == work_id for x in c.cycles):
            c.state = CampaignState.WAITING_INPUT
            self._event(c, "DUPLICATE_WORK_ITEM")
            return None
        cycle = Cycle(cycle_id, work_id)
        c.cycles.append(cycle)
        c.held_cost += p.cost_per_cycle
        c.held_tokens += p.tokens_per_cycle
        c.held_tools += p.tools_per_cycle
        c.outbox.append(Dispatch(f"campaign:{p.campaign_id}:cycle:{cycle_id}:start", cycle_id, c.control_version))
        self._event(c, "CYCLE_RESERVED", cycle)
        return cycle

    def create(self, plan: CampaignPlan, first_work_item_id: str) -> None:
        if not first_work_item_id:
            raise Rejected("WORK_ITEM_REQUIRED")
        if self.clock.now() >= parse_utc(plan.policy.deadline_utc):
            raise Rejected("DEADLINE_REACHED")
        c = Campaign(plan=plan)
        if self._reserve(c, f"{plan.campaign_id}:1", first_work_item_id) is None:
            raise Rejected("INSUFFICIENT_INITIAL_BUDGET")
        self.store.create(c)

    def dispatch_pending(self, campaign_id: str) -> int:
        """Outbox relay; duplicates across crash are expected and MUST be deduped by Queue/Task admission."""
        if not self._can_claim_resources():
            return 0
        sent = 0
        campaign = self.store.read(campaign_id)
        tenant_id = campaign.plan.tenant_id
        for item in campaign.outbox:
            if item.status != "PENDING":
                continue

            def allowed(c: Campaign, item: Dispatch = item) -> bool:
                try:
                    self._gate(c, item.control_version)
                except (Rejected, _CommitRejection):
                    return False
                return any(x.dedupe_key == item.dedupe_key and x.status == "PENDING" for x in c.outbox)

            if not self.store.mutate(campaign_id, allowed):
                continue
            # This call must be a trusted Task/Run intent; it MUST NOT itself send external effects.
            accepted = self.queue.request_run(
                tenant_id=tenant_id,
                campaign_id=campaign_id,
                cycle_id=item.cycle_id,
                dedupe_key=item.dedupe_key,
                control_version=item.control_version,
            )
            if not accepted:
                continue

            def ack(c: Campaign, item: Dispatch = item) -> bool:
                if c.control_version != item.control_version or c.state != CampaignState.ACTIVE:
                    return False
                for pending in c.outbox:
                    if pending.dedupe_key == item.dedupe_key and pending.status == "PENDING":
                        pending.status = "SENT"
                        return True
                return False

            if self.store.mutate(campaign_id, ack):
                sent += 1
        return sent

    def admit_cycle(self, campaign_id: str, cycle_id: str, expected_control_version: int) -> bool:
        """Admit once; a redelivery resumes the same logical cycle, not a new child/effect."""

        def op(c: Campaign) -> bool:
            self._gate(c, expected_control_version)
            cycle = self._cycle(c, cycle_id)
            if cycle.parked:
                raise Rejected("CYCLE_PARKED")
            if cycle.started:
                return False
            active_others = sum(
                1 for x in c.cycles if x.started and not x.parked and x.phase != Phase.DONE and x.cycle_id != cycle_id
            )
            if active_others >= c.plan.policy.max_concurrent_cycles:
                raise Rejected("ACTIVE_CYCLE_EXISTS")
            cycle.started = True
            self._event(c, "CYCLE_ADMITTED", cycle)
            return True

        return self._mutate(campaign_id, op)

    @staticmethod
    def _cycle(c: Campaign, cycle_id: str) -> Cycle:
        return next((v for v in c.cycles if v.cycle_id == cycle_id), None) or _missing_cycle()

    def advance(
        self, campaign_id: str, cycle_id: str, from_phase: Phase, to_phase: Phase, expected_control_version: int
    ) -> bool:
        if (from_phase, to_phase) not in ((Phase.PLAN, Phase.EXECUTE), (Phase.EXECUTE, Phase.VERIFY)):
            raise Rejected("INVALID_PHASE_TRANSITION")

        def op(c: Campaign) -> bool:
            self._gate(c, expected_control_version)
            cycle = self._cycle(c, cycle_id)
            if not cycle.started:
                raise Rejected("CYCLE_NOT_ADMITTED")
            if cycle.phase == to_phase:
                return False
            if cycle.phase != from_phase:
                raise Rejected("INVALID_PHASE_TRANSITION")
            cycle.phase = to_phase
            self._event(c, f"PHASE_{to_phase}", cycle)
            return True

        return self._mutate(campaign_id, op)

    def admit_effect(
        self, campaign_id: str, cycle_id: str, intent_id: str, target_ref: str, expected_control_version: int
    ) -> bool:
        if not intent_id or not target_ref:
            raise Rejected("EFFECT_ID_REQUIRED")

        def op(c: Campaign) -> bool:
            # Duplicate identity must never become a second external send, even if state is CONFIRMED.
            if any(e.intent_id == intent_id for e in c.effects):
                existing = next(e for e in c.effects if e.intent_id == intent_id)
                if existing.cycle_id != cycle_id or existing.target_ref != target_ref:
                    raise Rejected("INTENT_ID_CONFLICT")
                return False
            self._gate(c, expected_control_version)
            cycle = self._cycle(c, cycle_id)
            if cycle.phase != Phase.EXECUTE or not cycle.started:
                raise Rejected("NOT_EXECUTING")
            c.effects.append(Effect(intent_id, cycle_id, target_ref))
            self._event(c, "EFFECT_MAY_HAVE_SENT", cycle)
            return True

        return self._mutate(campaign_id, op)

    def record_effect(
        self, campaign_id: str, intent_id: str, state: EffectState, evidence_ref: str | None = None
    ) -> None:
        if state not in (EffectState.CONFIRMED, EffectState.UNKNOWN, EffectState.NOT_SENT):
            raise Rejected("INVALID_EFFECT_RESULT")
        if state != EffectState.UNKNOWN and not evidence_ref:
            raise Rejected("EVIDENCE_REQUIRED")

        def op(c: Campaign) -> None:
            effect = next((e for e in c.effects if e.intent_id == intent_id), None)
            if effect is None:
                raise Rejected("EFFECT_NOT_FOUND")
            if effect.state not in (EffectState.MAY_HAVE_SENT, EffectState.UNKNOWN):
                if effect.state != state or effect.evidence_ref != evidence_ref:
                    raise Rejected("EFFECT_ALREADY_FINAL")
                return
            effect.state, effect.evidence_ref = state, evidence_ref
            barrier = any(e.state in (EffectState.UNKNOWN, EffectState.MAY_HAVE_SENT) for e in c.effects)
            if c.state == CampaignState.STOP_REQUESTED:
                if not barrier:
                    c.state = CampaignState.STOPPED
            elif c.state in (
                CampaignState.REVOKED,
                CampaignState.STOPPED,
                CampaignState.LIMIT_REACHED,
                CampaignState.TARGET_REACHED,
            ):
                pass
            elif state == EffectState.UNKNOWN:
                c.state = CampaignState.WAITING_RECONCILIATION
            elif c.state == CampaignState.WAITING_RECONCILIATION and not barrier and c.authorized:
                c.state = CampaignState.PAUSED  # explicit authenticated resume required
            self._event(c, f"EFFECT_{state}")

        self.store.mutate(campaign_id, op)

    def finalize_reconciled_cycle(self, campaign_id: str, cycle_id: str, *, evidence_ref: str) -> None:
        """Finalize a cycle whose UNKNOWN effect was externally reconciled as CONFIRMED (B-P1)."""

        def op(c: Campaign) -> None:
            cycle = self._cycle(c, cycle_id)
            if cycle.phase == Phase.DONE:
                return
            if any(
                e.state in (EffectState.MAY_HAVE_SENT, EffectState.UNKNOWN) and e.cycle_id == cycle_id
                for e in c.effects
            ):
                raise Rejected("EFFECT_BARRIER")
            if not cycle.usage_finalized:
                rem_cost = max(0, c.plan.cost_per_cycle - cycle.accumulated_cost)
                rem_tok = max(0, c.plan.tokens_per_cycle - cycle.accumulated_tokens)
                rem_tool = max(0, c.plan.tools_per_cycle - cycle.accumulated_tools)
                c.held_cost = max(0, c.held_cost - rem_cost)
                c.held_tokens = max(0, c.held_tokens - rem_tok)
                c.held_tools = max(0, c.held_tools - rem_tool)
                cycle.usage_finalized = True
            cycle.phase = Phase.DONE
            cycle.parked = False
            cycle.park_reason = None
            if evidence_ref and evidence_ref not in cycle.evidence_refs:
                cycle.evidence_refs.append(evidence_ref)
            if cycle.result is None:
                cycle.result = ResultState.UNVERIFIED
            self._event(c, "CYCLE_RECONCILED_CONFIRMED", cycle)

        self.store.mutate(campaign_id, op)

    def record_partial_usage(
        self,
        campaign_id: str,
        cycle_id: str,
        *,
        cost_micro_usd: int,
        tokens: int,
        tools: int,
        reason: str = "PARTIAL_USAGE",
    ) -> None:
        """Accumulate spend from non-terminal attempts (QUOTA_WAIT, UNKNOWN, retries) without dropping prior spend (C-04)."""
        add_cost = max(0, int(cost_micro_usd))
        add_tokens = max(0, int(tokens))
        add_tools = max(0, int(tools))
        if add_cost == 0 and add_tokens == 0 and add_tools == 0:
            return

        def op(c: Campaign) -> None:
            cycle = self._cycle(c, cycle_id)
            if cycle.usage_finalized:
                return
            self._rollover_daily_budget(c)
            prev_rem_cost = max(0, c.plan.cost_per_cycle - cycle.accumulated_cost)
            prev_rem_tokens = max(0, c.plan.tokens_per_cycle - cycle.accumulated_tokens)
            prev_rem_tools = max(0, c.plan.tools_per_cycle - cycle.accumulated_tools)
            cycle.accumulated_cost += add_cost
            cycle.accumulated_tokens += add_tokens
            cycle.accumulated_tools += add_tools
            new_rem_cost = max(0, c.plan.cost_per_cycle - cycle.accumulated_cost)
            new_rem_tokens = max(0, c.plan.tokens_per_cycle - cycle.accumulated_tokens)
            new_rem_tools = max(0, c.plan.tools_per_cycle - cycle.accumulated_tools)
            c.spent_cost += add_cost
            c.daily_spent_cost += add_cost
            c.spent_tokens += add_tokens
            c.spent_tools += add_tools
            c.held_cost = max(0, c.held_cost - (prev_rem_cost - new_rem_cost))
            c.held_tokens = max(0, c.held_tokens - (prev_rem_tokens - new_rem_tokens))
            c.held_tools = max(0, c.held_tools - (prev_rem_tools - new_rem_tools))
            self._event(c, reason, cycle)

        self.store.mutate(campaign_id, op)

    def complete_cycle(
        self,
        campaign_id: str,
        cycle_id: str,
        *,
        claimed_success: bool,
        evidence_refs: list[str],
        quality_gate_ref: str | None,
        cost_micro_usd: int | None,
        tokens: int | None,
        tools: int | None,
        next_work_item_id: str | None = None,
        expected_control_version: int | None = None,
        verified_commit_sha: str | None = None,
    ) -> ResultState:
        def op(c: Campaign) -> ResultState:
            self._gate(c, expected_control_version)
            cycle = self._cycle(c, cycle_id)
            if cycle.phase == Phase.DONE:
                return cycle.result or ResultState.UNVERIFIED
            if cycle.phase != Phase.VERIFY:
                raise Rejected("NOT_VERIFYING")
            if any(
                e.state in (EffectState.MAY_HAVE_SENT, EffectState.UNKNOWN) and e.cycle_id == cycle_id
                for e in c.effects
            ):
                raise Rejected("EFFECT_BARRIER")
            receipt_valid = all(
                isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in (cost_micro_usd, tokens, tools)
            )
            if receipt_valid:
                assert cost_micro_usd is not None and tokens is not None and tools is not None
                total_cycle_cost = cycle.accumulated_cost + cost_micro_usd
                total_cycle_tokens = cycle.accumulated_tokens + tokens
                total_cycle_tools = cycle.accumulated_tools + tools
                if (
                    total_cycle_cost > c.plan.cost_per_cycle
                    or total_cycle_tokens > c.plan.tokens_per_cycle
                    or total_cycle_tools > c.plan.tools_per_cycle
                ):
                    raise Rejected("USAGE_OVER_RESERVATION")
                self._rollover_daily_budget(c)
                rem_cost_hold = max(0, c.plan.cost_per_cycle - cycle.accumulated_cost)
                rem_tok_hold = max(0, c.plan.tokens_per_cycle - cycle.accumulated_tokens)
                rem_tool_hold = max(0, c.plan.tools_per_cycle - cycle.accumulated_tools)
                c.spent_cost += cost_micro_usd
                c.daily_spent_cost += cost_micro_usd
                c.spent_tokens += tokens
                c.spent_tools += tools
                cycle.accumulated_cost = total_cycle_cost
                cycle.accumulated_tokens = total_cycle_tokens
                cycle.accumulated_tools = total_cycle_tools
                c.held_cost = max(0, c.held_cost - rem_cost_hold)
                c.held_tokens = max(0, c.held_tokens - rem_tok_hold)
                c.held_tools = max(0, c.held_tools - rem_tool_hold)
            # Unknown usage remains held, and new cycles cannot begin.
            cycle.usage_finalized = receipt_valid
            passed = bool(
                claimed_success
                and quality_gate_ref
                and evidence_refs
                and receipt_valid
                and self.verifier.passes(
                    campaign_id=campaign_id,
                    cycle_id=cycle_id,
                    evidence_refs=evidence_refs,
                    quality_gate_ref=quality_gate_ref,
                )
            )
            cycle.result = (
                ResultState.VERIFIED if passed else ResultState.UNVERIFIED if claimed_success else ResultState.FAILED
            )
            cycle.evidence_refs = list(evidence_refs)
            cycle.gate_ref = quality_gate_ref
            cycle.phase = Phase.DONE
            cycle.parked = False
            cycle.park_reason = None
            if verified_commit_sha is not None:
                cycle.verified_commit_sha = verified_commit_sha
            if cycle.result == ResultState.VERIFIED and cycle.logical_work_item_id not in c.completed_items:
                duplicate_sha = verified_commit_sha is not None and verified_commit_sha in c.verified_outcomes.values()
                if not duplicate_sha:
                    c.completed_items.append(cycle.logical_work_item_id)
                    if verified_commit_sha is not None:
                        c.verified_outcomes[cycle.logical_work_item_id] = verified_commit_sha
            self._event(c, f"CYCLE_{cycle.result}", cycle)
            if not receipt_valid:
                c.state = CampaignState.WAITING_RECONCILIATION
                self._event(c, "UNKNOWN_USAGE_HELD", cycle)
            elif c.plan.policy.target_count is not None and len(c.completed_items) >= c.plan.policy.target_count:
                c.state = CampaignState.TARGET_REACHED
                self._event(c, "TARGET_REACHED", cycle)
            elif c.state == CampaignState.ACTIVE:
                if not next_work_item_id:
                    c.state = CampaignState.WAITING_INPUT
                    self._event(c, "NO_NEXT_WORK", cycle)
                else:
                    self._reserve(c, f"{c.plan.campaign_id}:{len(c.cycles) + 1}", next_work_item_id)
            return cycle.result

        return self._mutate(campaign_id, op)

    def control(
        self, campaign_id: str, action: str, expected_control_version: int, command_id: str | None = None
    ) -> int:
        if action not in {"PAUSE", "RESUME", "STOP", "REVOKE", "APPROVAL_PENDING", "APPROVAL_GRANTED"}:
            raise Rejected("BAD_CONTROL")

        def op(c: Campaign) -> int:
            if command_id and command_id in c.control_receipts:
                prior_action, prior_version = c.control_receipts[command_id]
                if prior_action != action:
                    raise Rejected("CONTROL_COMMAND_CONFLICT")
                return prior_version
            if expected_control_version != c.control_version:
                raise Rejected("STALE_CONTROL_VERSION")
            if action == "REVOKE":
                c.authorized, c.state = False, CampaignState.REVOKED
            elif action == "STOP":
                c.state = (
                    CampaignState.STOP_REQUESTED
                    if any(e.state in (EffectState.MAY_HAVE_SENT, EffectState.UNKNOWN) for e in c.effects)
                    else CampaignState.STOPPED
                )
            elif action == "PAUSE":
                if c.state != CampaignState.ACTIVE:
                    raise Rejected("NOT_PAUSABLE")
                c.state = CampaignState.PAUSED
            elif action == "RESUME":
                if not c.authorized or c.state not in (
                    CampaignState.PAUSED,
                    CampaignState.WAITING_INPUT,
                    CampaignState.WAITING_APPROVAL,
                ):
                    raise Rejected("NOT_RESUMABLE")
                if c.pending_approval or any(
                    e.state in (EffectState.MAY_HAVE_SENT, EffectState.UNKNOWN) for e in c.effects
                ):
                    raise Rejected("BLOCKED_RESUME")
                if self.clock.now() >= parse_utc(c.plan.policy.deadline_utc):
                    c.state = CampaignState.LIMIT_REACHED
                else:
                    c.state = CampaignState.ACTIVE
            elif action == "APPROVAL_PENDING":
                if c.state not in (
                    CampaignState.ACTIVE,
                    CampaignState.PAUSED,
                    CampaignState.WAITING_INPUT,
                    CampaignState.WAITING_APPROVAL,
                ):
                    raise Rejected("INVALID_APPROVAL_TRANSITION")
                c.pending_approval, c.state = True, CampaignState.WAITING_APPROVAL
            elif action == "APPROVAL_GRANTED":
                c.pending_approval = False
                if c.state == CampaignState.WAITING_APPROVAL:
                    c.state = CampaignState.PAUSED
            c.control_version += 1
            if action in ("STOP", "REVOKE", "PAUSE", "APPROVAL_PENDING"):
                for item in c.outbox:
                    if item.status == "PENDING":
                        item.status = "CANCELLED"
            if action == "RESUME":
                for cycle in c.cycles:
                    if cycle.phase != Phase.DONE and not cycle.parked:
                        key = f"campaign:{c.plan.campaign_id}:cycle:{cycle.cycle_id}:resume:v{c.control_version}"
                        c.outbox.append(Dispatch(key, cycle.cycle_id, c.control_version))
            if command_id:
                c.control_receipts[command_id] = (action, c.control_version)
            self._event(c, action)
            return c.control_version

        return self.store.mutate(campaign_id, op)

    def reserve_parallel_cycle(self, campaign_id: str, work_item_id: str, expected_control_version: int) -> str | None:
        """Reserve an additional bounded parallel cycle when max_concurrent_cycles > 1."""
        if not work_item_id:
            raise Rejected("WORK_ITEM_REQUIRED")

        def op(c: Campaign) -> str | None:
            self._gate(c, expected_control_version)
            open_cycles = sum(1 for x in c.cycles if x.phase != Phase.DONE and not x.parked)
            if open_cycles >= c.plan.policy.max_concurrent_cycles:
                raise Rejected("CONCURRENCY_LIMIT_REACHED")
            cycle_id = f"{c.plan.campaign_id}:{len(c.cycles) + 1}"
            cycle = self._reserve(c, cycle_id, work_item_id)
            return cycle.cycle_id if cycle is not None else None

        return self._mutate(campaign_id, op)

    def park_cycle(self, campaign_id: str, cycle_id: str, *, reason: str, expected_control_version: int) -> None:
        """Park a cycle awaiting dependency or user decision without blocking independent cycles."""
        if not reason.strip():
            raise Rejected("PARK_REASON_REQUIRED")

        def op(c: Campaign) -> None:
            self._gate(c, expected_control_version)
            cycle = self._cycle(c, cycle_id)
            if cycle.phase == Phase.DONE:
                raise Rejected("CYCLE_ALREADY_DONE")
            if cycle.parked:
                return
            cycle.parked = True
            cycle.park_reason = reason.strip()
            for item in c.outbox:
                if item.cycle_id == cycle_id and item.status == "PENDING":
                    item.status = "PARKED"
            self._event(c, f"CYCLE_PARKED:{cycle.park_reason}", cycle)

        self._mutate(campaign_id, op)

    def unpark_cycle(self, campaign_id: str, cycle_id: str, *, expected_control_version: int) -> None:
        """Unpark a previously parked cycle and re-enqueue its dispatch if not yet started."""

        def op(c: Campaign) -> None:
            self._gate(c, expected_control_version)
            cycle = self._cycle(c, cycle_id)
            if not cycle.parked:
                return
            open_cycles = sum(1 for x in c.cycles if x.phase != Phase.DONE and not x.parked)
            if open_cycles >= c.plan.policy.max_concurrent_cycles:
                raise Rejected("CONCURRENCY_LIMIT_REACHED")
            cycle.parked = False
            cycle.park_reason = None
            if not cycle.started:
                key = f"campaign:{c.plan.campaign_id}:cycle:{cycle.cycle_id}:unpark:v{c.control_version}"
                c.outbox.append(Dispatch(key, cycle.cycle_id, c.control_version))
            self._event(c, "CYCLE_UNPARKED", cycle)

        self._mutate(campaign_id, op)

    def pause_quota(self, campaign_id: str, retry_after_utc: str, expected_control_version: int) -> int:
        """Enter QUOTA_WAIT on 429/rate-limit while preserving reserved cycle budgets."""
        parse_utc(retry_after_utc)

        def op(c: Campaign) -> int:
            self._gate(c, expected_control_version)
            c.state = CampaignState.QUOTA_WAIT
            c.quota_retry_after_utc = retry_after_utc
            c.control_version += 1
            for item in c.outbox:
                if item.status == "PENDING":
                    item.status = "CANCELLED"
            self._event(c, "QUOTA_WAIT")
            return c.control_version

        return self._mutate(campaign_id, op)

    def resume_quota(self, campaign_id: str, expected_control_version: int) -> int:
        def op(c: Campaign) -> int:
            if expected_control_version != c.control_version:
                raise Rejected("STALE_CONTROL_VERSION")
            if not c.authorized or c.state != CampaignState.QUOTA_WAIT or c.quota_retry_after_utc is None:
                raise Rejected("NOT_QUOTA_WAITING")
            if self.clock.now() < parse_utc(c.quota_retry_after_utc):
                raise Rejected("QUOTA_COOLDOWN_ACTIVE")
            if self.clock.now() >= parse_utc(c.plan.policy.deadline_utc):
                c.state = CampaignState.LIMIT_REACHED
                c.control_version += 1
                self._event(c, "DEADLINE_REACHED")
                return c.control_version
            c.state = CampaignState.ACTIVE
            c.quota_retry_after_utc = None
            c.control_version += 1
            for cycle in c.cycles:
                if cycle.phase != Phase.DONE:
                    key = f"campaign:{c.plan.campaign_id}:cycle:{cycle.cycle_id}:resume:v{c.control_version}"
                    c.outbox.append(Dispatch(key, cycle.cycle_id, c.control_version))
            self._event(c, "QUOTA_RESUMED")
            return c.control_version

        return self._mutate(campaign_id, op)

    def steer(
        self,
        campaign_id: str,
        *,
        new_goal_revision: str,
        expected_control_version: int,
        new_goal_text: str | None = None,
    ) -> int:
        """Update goal_revision cleanly, fence in-flight pending dispatches, and emit STEER audit."""
        if not new_goal_revision:
            raise Rejected("GOAL_REVISION_REQUIRED")

        def op(c: Campaign) -> int:
            if expected_control_version != c.control_version:
                raise Rejected("STALE_CONTROL_VERSION")
            if not c.authorized or c.state in (
                CampaignState.REVOKED,
                CampaignState.STOPPED,
                CampaignState.LIMIT_REACHED,
                CampaignState.TARGET_REACHED,
            ):
                raise Rejected(f"CAMPAIGN_{c.state}")
            c.plan = CampaignPlan(
                campaign_id=c.plan.campaign_id,
                tenant_id=c.plan.tenant_id,
                goal_revision=new_goal_revision,
                policy=c.plan.policy,
                cost_per_cycle=c.plan.cost_per_cycle,
                tokens_per_cycle=c.plan.tokens_per_cycle,
                tools_per_cycle=c.plan.tools_per_cycle,
                goal_text=new_goal_text if new_goal_text is not None else c.plan.goal_text,
                work_item_goals=c.plan.work_item_goals,
            )
            c.control_version += 1
            for item in c.outbox:
                if item.status == "PENDING":
                    item.status = "CANCELLED"
            for cycle in c.cycles:
                if cycle.phase != Phase.DONE:
                    key = f"campaign:{c.plan.campaign_id}:cycle:{cycle.cycle_id}:steer:v{c.control_version}"
                    c.outbox.append(Dispatch(key, cycle.cycle_id, c.control_version))
            self._event(c, "STEER")
            return c.control_version

        return self._mutate(campaign_id, op)

    def view(self, campaign_id: str) -> dict[str, object]:
        c = self.store.read(campaign_id)
        return {
            "campaignId": c.plan.campaign_id,
            "tenantId": c.plan.tenant_id,
            "state": str(c.state),
            "controlVersion": c.control_version,
            "completedCount": len(c.completed_items),
            "cycleCount": len(c.cycles),
            "spentMicroUsd": str(c.spent_cost),
            "heldMicroUsd": str(c.held_cost),
            "remainingMicroUsd": str(max(0, c.plan.policy.max_cost_micro_usd - c.spent_cost - c.held_cost)),
            "dailySpentMicroUsd": str(c.daily_spent_cost),
            "dailyCostLimitMicroUsd": (
                str(c.plan.policy.daily_cost_limit_micro_usd)
                if c.plan.policy.daily_cost_limit_micro_usd is not None
                else None
            ),
            "parkedCycles": [x.cycle_id for x in c.cycles if x.parked],
            "verifiedOutcomes": dict(c.verified_outcomes),
            "cycles": [
                {
                    "cycleId": x.cycle_id,
                    "phase": str(x.phase),
                    "parked": x.parked,
                    "parkReason": x.park_reason,
                    "verifiedCommitSha": x.verified_commit_sha,
                    "result": str(x.result) if x.result else None,
                    "evidenceRefs": x.evidence_refs,
                }
                for x in c.cycles
            ],
            "audit": [asdict(x) for x in c.events],
        }

    def _mutate(self, campaign_id: str, fn: Callable[[Campaign], T]) -> T:
        try:
            return self.store.mutate(campaign_id, fn)
        except _CommitRejection as exc:
            # This sentinel must be transformed by Store AFTER committing the blocked state.
            raise Rejected(str(exc)) from exc


class _CommitRejection(Exception):
    pass


def _missing_cycle() -> Cycle:
    raise Rejected("CYCLE_NOT_FOUND")
