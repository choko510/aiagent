"""FakeClock-friendly bounded daily Watch scheduling with DST gap skip and first-fold policy.

This is *not* a new broker. AI-07 maps the durable slot outbox to the existing
scheduler Task/Run path and handles its PostgreSQL occurrence ledger.
"""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Any, Protocol
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .campaign import Clock, Rejected, parse_utc

CATCHUP_POLICIES: frozenset[str] = frozenset({"skip", "latest", "all_bounded"})
MAX_CATCHUP_CAP = 10
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 10_080
DEFAULT_GRACE_SECONDS = 300
LIFECYCLE_STATES: frozenset[str] = frozenset({"active", "paused", "retired"})


@dataclass(frozen=True, slots=True)
class DailyWatch:
    watch_id: str
    tenant_id: str
    revision: int
    timezone_id: str
    local_hour: int
    local_minute: int
    start_utc: str
    max_occurrences: int

    def __post_init__(self) -> None:
        if not self.watch_id or not self.tenant_id or self.revision < 1 or self.max_occurrences < 1:
            raise Rejected("BAD_WATCH_ID_OR_LIMIT")
        if not 0 <= self.local_hour <= 23 or not 0 <= self.local_minute <= 59:
            raise Rejected("BAD_LOCAL_TIME")
        try:
            ZoneInfo(self.timezone_id)
        except ZoneInfoNotFoundError as exc:
            raise Rejected("UNKNOWN_TIMEZONE") from exc
        parse_utc(self.start_utc)


def local_slot(day: date, watch: DailyWatch) -> datetime | None:
    """Roundtrip detects nonexistent wall times. fold=0 chooses first repeated hour."""
    zone = ZoneInfo(watch.timezone_id)
    candidate = datetime.combine(day, time(watch.local_hour, watch.local_minute), zone).replace(fold=0)
    utc = candidate.astimezone(UTC)
    restored = utc.astimezone(zone)
    if (restored.date(), restored.hour, restored.minute, restored.fold) != (
        day,
        watch.local_hour,
        watch.local_minute,
        0,
    ):
        return None
    return utc


def next_daily(watch: DailyWatch, after_utc: datetime) -> datetime | None:
    if after_utc.tzinfo is None:
        raise Rejected("NAIVE_CLOCK")
    zone = ZoneInfo(watch.timezone_id)
    first_day = max(parse_utc(watch.start_utc).astimezone(zone).date(), after_utc.astimezone(zone).date())
    for offset in range(370):
        slot = local_slot(first_day + timedelta(days=offset), watch)
        if slot is not None and slot > after_utc and slot >= parse_utc(watch.start_utc):
            return slot
    return None


def _bounded_interval_minutes(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise Rejected("BAD_INTERVAL_MINUTES")
    if not (MIN_INTERVAL_MINUTES <= raw <= MAX_INTERVAL_MINUTES):
        raise Rejected("BAD_INTERVAL_MINUTES")
    return raw


def _parse_optional_utc(raw: Any, code: str) -> datetime | None:
    if raw is None or str(raw).strip() == "":
        return None
    try:
        return parse_utc(str(raw).strip())
    except Rejected as exc:
        raise Rejected(code) from exc


def due_watch_slots(
    watch: DailyWatch,
    now_utc: datetime,
    *,
    catchup_policy: str = "latest",
    max_catchup: int = 1,
    grace_seconds: int = DEFAULT_GRACE_SECONDS,
    interval_minutes: int | None = None,
    expires_at: datetime | None = None,
    last_slot: datetime | None = None,
) -> list[datetime]:
    """Compute bounded due slots up to `now_utc`, respecting DST, deadline, and catchup policy."""
    if now_utc.tzinfo is None:
        raise Rejected("NAIVE_CLOCK")
    if catchup_policy not in CATCHUP_POLICIES:
        raise Rejected("BAD_CATCHUP_POLICY")
    if isinstance(max_catchup, bool) or not isinstance(max_catchup, int) or not (1 <= max_catchup <= MAX_CATCHUP_CAP):
        raise Rejected("BAD_MAX_CATCHUP")
    if isinstance(grace_seconds, bool) or not isinstance(grace_seconds, int) or grace_seconds < 0:
        raise Rejected("BAD_GRACE_SECONDS")
    eff_interval = _bounded_interval_minutes(interval_minutes)

    eval_now = now_utc.astimezone(UTC)
    if expires_at is not None:
        exp_utc = expires_at.astimezone(UTC) if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)
        if eval_now > exp_utc:
            return []

    start_dt = parse_utc(watch.start_utc)
    if eval_now < start_dt:
        return []
    lower_bound = last_slot.astimezone(UTC) if (last_slot is not None and last_slot.tzinfo is not None) else None

    candidates: list[datetime] = []
    if eff_interval is not None:
        step = timedelta(minutes=eff_interval)
        anchor = start_dt
        if lower_bound is not None and lower_bound >= start_dt:
            elapsed_steps = max(1, int((lower_bound - start_dt) // step) + 1)
            anchor = start_dt + step * elapsed_steps
        total_steps = max(0, int((eval_now - anchor) // step))
        start_idx = max(0, total_steps - (MAX_CATCHUP_CAP + 2))
        cur = anchor + step * start_idx
        while cur <= eval_now:
            if cur >= start_dt and (lower_bound is None or cur > lower_bound):
                candidates.append(cur)
            cur = cur + step
    else:
        zone = ZoneInfo(watch.timezone_id)
        now_local_day = eval_now.astimezone(zone).date()
        lookback_days = min(MAX_CATCHUP_CAP + 2, 14)
        for offset in range(lookback_days, -1, -1):
            slot = local_slot(now_local_day - timedelta(days=offset), watch)
            if slot is not None and start_dt <= slot <= eval_now and (lower_bound is None or slot > lower_bound):
                candidates.append(slot)

    if not candidates:
        return []
    if catchup_policy == "skip":
        latest = candidates[-1]
        return [latest] if (eval_now - latest).total_seconds() <= grace_seconds else []
    if catchup_policy == "latest":
        return [candidates[-1]]
    return candidates[-max_catchup:]


def next_watch_run(
    watch: DailyWatch,
    after_utc: datetime,
    *,
    interval_minutes: int | None = None,
    expires_at: datetime | None = None,
) -> datetime | None:
    """Compute the next scheduled UTC run time, returning None after deadline expiration."""
    if after_utc.tzinfo is None:
        raise Rejected("NAIVE_CLOCK")
    eval_after = after_utc.astimezone(UTC)
    exp_utc = (
        expires_at.astimezone(UTC)
        if (expires_at is not None and expires_at.tzinfo is not None)
        else (expires_at.replace(tzinfo=UTC) if expires_at is not None else None)
    )
    if exp_utc is not None and eval_after >= exp_utc:
        return None
    eff_interval = _bounded_interval_minutes(interval_minutes)
    if eff_interval is None:
        nxt = next_daily(watch, eval_after)
    else:
        start_dt = parse_utc(watch.start_utc)
        if eval_after < start_dt:
            nxt = start_dt
        else:
            step = timedelta(minutes=eff_interval)
            steps = int((eval_after - start_dt) // step) + 1
            nxt = start_dt + step * steps
    if nxt is not None and exp_utc is not None and nxt > exp_utc:
        return None
    return nxt


def normalize_watch_source_config(
    raw_config: Mapping[str, Any] | None,
    *,
    target_url: str | None,
    change_policy: Mapping[str, Any] | None,
    binding_ids: list[str] | tuple[str, ...],
    auto_dispatch_enabled: bool,
) -> dict[str, Any]:
    """Validate and normalize Watch source_config_json (catchup, cadence, deadline, quiet hours, NL ambiguity)."""
    cfg = dict(raw_config or {})

    catchup_policy = str(cfg.get("catchupPolicy") or "latest").strip()
    if catchup_policy not in CATCHUP_POLICIES:
        raise Rejected("BAD_CATCHUP_POLICY")
    cfg["catchupPolicy"] = catchup_policy

    raw_max_catchup = cfg.get("maxCatchup", 3 if catchup_policy == "all_bounded" else 1)
    if isinstance(raw_max_catchup, bool) or not isinstance(raw_max_catchup, int):
        raise Rejected("BAD_MAX_CATCHUP")
    if not (1 <= raw_max_catchup <= MAX_CATCHUP_CAP):
        raise Rejected("BAD_MAX_CATCHUP")
    cfg["maxCatchup"] = raw_max_catchup

    raw_grace = cfg.get("graceSeconds", DEFAULT_GRACE_SECONDS)
    if isinstance(raw_grace, bool) or not isinstance(raw_grace, int) or raw_grace < 0 or raw_grace > 86400:
        raise Rejected("BAD_GRACE_SECONDS")
    cfg["graceSeconds"] = raw_grace

    if cfg.get("intervalMinutes") is not None:
        cfg["intervalMinutes"] = _bounded_interval_minutes(cfg["intervalMinutes"])

    exp_dt = _parse_optional_utc(cfg.get("expiresAt"), "BAD_EXPIRES_AT")
    if exp_dt is not None:
        cfg["expiresAt"] = exp_dt.isoformat().replace("+00:00", "Z")

    qs = cfg.get("quietStartHour")
    qe = cfg.get("quietEndHour")
    if (qs is None) != (qe is None):
        raise Rejected("BAD_QUIET_HOURS")
    if qs is not None and qe is not None:
        if isinstance(qs, bool) or isinstance(qe, bool) or not isinstance(qs, int) or not isinstance(qe, int):
            raise Rejected("BAD_QUIET_HOURS")
        if not (0 <= qs <= 23 and 0 <= qe <= 23):
            raise Rejected("BAD_QUIET_HOURS")

    lifecycle = str(cfg.get("lifecycleState") or "active").strip()
    if lifecycle not in LIFECYCLE_STATES:
        raise Rejected("BAD_LIFECYCLE_STATE")
    cfg["lifecycleState"] = lifecycle

    for bkey, limit_max in (("tokenBudget", 200_000), ("maxModelCalls", 20), ("maxToolCalls", 30)):
        if cfg.get(bkey) is not None:
            bval = cfg[bkey]
            if isinstance(bval, bool) or not isinstance(bval, int) or not (1 <= bval <= limit_max):
                raise Rejected("BAD_WATCH_BUDGET")

    # Never mark user-supplied manual prices as verified baseline observations.
    if cfg.get("manualPrice") is not None or cfg.get("initialPrice") is not None:
        cfg["manualReferenceUnverified"] = True

    nl_spec = str(cfg.get("naturalLanguageSpec") or cfg.get("conditionDescription") or "").strip()
    has_policy = bool(change_policy)
    if not target_url and not has_policy:
        cfg["conditionStatus"] = "unconfigured"
    elif nl_spec and (not target_url or not has_policy):
        cfg["conditionStatus"] = "needs_confirmation"
    else:
        cfg["conditionStatus"] = str(cfg.get("conditionStatus") or "configured")

    if "consentGranted" in cfg and not isinstance(cfg["consentGranted"], bool):
        raise Rejected("BAD_CONSENT_FLAG")
    if auto_dispatch_enabled and cfg.get("consentGranted") is False:
        raise Rejected("WATCH_CONSENT_REQUIRED")
    if "consentGranted" not in cfg:
        cfg["consentGranted"] = bool(binding_ids) or not auto_dispatch_enabled

    return cfg


class WatchQueue(Protocol):
    def request_watch(self, *, tenant_id: str, watch_id: str, slot_utc: str, dedupe_key: str) -> bool: ...


class SqliteWatchHarness:
    """Test-only transactional occurrence/outbox, no changes to production PostgreSQL."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        with self._connection() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS watch_slots (watch_id TEXT, slot TEXT, tenant_id TEXT,"
                " dedupe TEXT UNIQUE, status TEXT, PRIMARY KEY (tenant_id, watch_id, slot))"
            )

    @contextlib.contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute("PRAGMA busy_timeout=10000")
            with db:
                yield db
        finally:
            db.close()

    def claim(self, watch: DailyWatch, slot: datetime) -> bool:
        dedupe = f"watch:{watch.tenant_id}:{watch.watch_id}:r{watch.revision}:{slot.isoformat()}"
        with self._connection() as db:
            cur = db.execute(
                "INSERT OR IGNORE INTO watch_slots VALUES (?,?,?,?, 'PENDING')",
                (watch.watch_id, slot.isoformat(), watch.tenant_id, dedupe),
            )
            return cur.rowcount == 1

    def claim_bounded(self, watch: DailyWatch, slot: datetime) -> bool:
        """Atomically enforce per-tenant max_occurrences and claim slot under BEGIN IMMEDIATE."""
        dedupe = f"watch:{watch.tenant_id}:{watch.watch_id}:r{watch.revision}:{slot.isoformat()}"
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = int(
                db.execute(
                    "SELECT count(*) FROM watch_slots WHERE tenant_id=? AND watch_id=?",
                    (watch.tenant_id, watch.watch_id),
                ).fetchone()[0]
            )
            if existing >= watch.max_occurrences:
                return False
            cur = db.execute(
                "INSERT OR IGNORE INTO watch_slots VALUES (?,?,?,?, 'PENDING')",
                (watch.watch_id, slot.isoformat(), watch.tenant_id, dedupe),
            )
            return cur.rowcount == 1

    def pending(self) -> list[tuple[str, str, str, str]]:
        with self._connection() as db:
            return db.execute(
                "SELECT tenant_id,watch_id,slot,dedupe FROM watch_slots WHERE status='PENDING'"
            ).fetchall()

    def ack(self, dedupe: str) -> None:
        with self._connection() as db:
            db.execute("UPDATE watch_slots SET status='SENT' WHERE dedupe=? AND status='PENDING'", (dedupe,))

    def count(self, tenant_id: str, watch_id: str) -> int:
        with self._connection() as db:
            return int(
                db.execute(
                    "SELECT count(*) FROM watch_slots WHERE tenant_id=? AND watch_id=?",
                    (tenant_id, watch_id),
                ).fetchone()[0]
            )


class WatchController:
    def __init__(self, store: SqliteWatchHarness, clock: Clock, queue: WatchQueue) -> None:
        self.store, self.clock, self.queue = store, clock, queue

    def tick(self, watch: DailyWatch) -> bool:
        """Bounded latest slot, no infinite catch-up or provider access. Occurrence admission is atomic."""
        now = self.clock.now()
        if now.tzinfo is None:
            raise Rejected("NAIVE_CLOCK")
        # Only the current local day; missed days are skipped, never replayed unboundedly.
        day = now.astimezone(ZoneInfo(watch.timezone_id)).date()
        slot = local_slot(day, watch)
        if slot is None or not parse_utc(watch.start_utc) <= slot <= now:
            return False
        return self.store.claim_bounded(watch, slot)

    def relay(self) -> int:
        sent = 0
        for tenant, watch, slot, dedupe in self.store.pending():
            if self.queue.request_watch(tenant_id=tenant, watch_id=watch, slot_utc=slot, dedupe_key=dedupe):
                self.store.ack(dedupe)
                sent += 1
        return sent


class WatchObservationDispatcher:
    """Bridges scheduled Watch slots to Change Intelligence evaluation and Outbox handoff."""

    def __init__(self, controller: WatchController, change_store: object) -> None:
        self.controller = controller
        self.change_store = change_store

    def run_slot(
        self,
        watch: DailyWatch,
        *,
        owner_user_id: str,
        workspace_id: str,
        snapshot: object,
        policy: object,
        binding_ids: tuple[str, ...] = (),
        expected_version: int | None = None,
    ) -> dict[str, object]:
        """Claim due slot via WatchController, then evaluate observation and enqueue Outbox if changed."""
        from .change_intelligence import ChangePolicy, ChangeSnapshot
        from .change_store import ChangeStore

        assert isinstance(snapshot, ChangeSnapshot)
        assert isinstance(policy, ChangePolicy)
        claimed = self.controller.tick(watch)
        if not claimed:
            return {"claimed": False, "relayed": 0, "result": None}
        relayed = self.controller.relay()
        store: ChangeStore = self.change_store  # type: ignore[assignment]
        result = store.evaluate_and_record(
            tenant_id=watch.tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            watch_id=watch.watch_id,
            snapshot=snapshot,
            policy=policy,
            now=self.controller.clock.now(),
            expected_version=expected_version,
            binding_ids=binding_ids,
        )
        return {"claimed": True, "relayed": relayed, "result": result}
