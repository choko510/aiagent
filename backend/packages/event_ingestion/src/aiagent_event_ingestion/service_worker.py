"""Supervised background Event Worker with round-robin fairness, DB health reporting, and drain-safe shutdown."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from aiagent_core import config
from aiagent_core.db import Database
from aiagent_core.logging import redact as redact_secrets

from .adapters import ConnectorPollPort, PollCoordinator
from .contracts import event_ingestion_availability_decision
from .service import EventIngestionService
from .store import EventIngestionStore
from .worker import EventIngestionWorker

_LOG = logging.getLogger("aiagent.event_ingestion.supervisor")

WorkerMode = Literal["running", "manual_only", "stopped", "degraded"]


@dataclass(frozen=True, slots=True)
class WorkerHealthSnapshot:
    worker_id: str
    process_role: str
    mode: WorkerMode
    started_at: datetime | None = None
    last_poll_at: datetime | None = None
    last_heartbeat_at: datetime | None = None
    stopped_at: datetime | None = None
    lag_seconds: float = 0.0
    pending_count: int = 0
    retry_count: int = 0
    dead_letter_count: int = 0
    duplicate_count: int = 0
    processed_count: int = 0
    error_count: int = 0
    last_error: str | None = None

    def to_public_projection(self) -> dict[str, Any]:
        return {
            "workerId": self.worker_id,
            "processRole": self.process_role,
            "status": self.mode,
            "startedAt": self.started_at.isoformat() if self.started_at else None,
            "lastPollAt": self.last_poll_at.isoformat() if self.last_poll_at else None,
            "lastHeartbeatAt": self.last_heartbeat_at.isoformat() if self.last_heartbeat_at else None,
            "stoppedAt": self.stopped_at.isoformat() if self.stopped_at else None,
            "lagSeconds": round(max(0.0, float(self.lag_seconds)), 3),
            "pendingCount": self.pending_count,
            "retryCount": self.retry_count,
            "deadLetterCount": self.dead_letter_count,
            "duplicateCount": self.duplicate_count,
            "processedCount": self.processed_count,
            "errorCount": self.error_count,
            "lastError": self.last_error,
        }


class EventWorkerSupervisor:
    """Bounded, fair, drain-safe supervisor for EventIngestionWorker and ConnectorPollPort."""

    def __init__(
        self,
        store: EventIngestionStore,
        *,
        db: Database | None = None,
        worker: EventIngestionWorker | None = None,
        worker_id: str | None = None,
        process_role: Literal["api", "relay", "worker", "test"] = "api",
        batch_size: int = 10,
        poll_interval_seconds: float = 0.25,
        connector_pollers: Mapping[str, ConnectorPollPort] | None = None,
        connector_pollers_factory: Callable[[], Mapping[str, ConnectorPollPort]] | None = None,
        max_concurrent_polls: int = 4,
        poll_lease_seconds: int = 60,
        availability_fn: Callable[[], tuple[bool, str]] | None = None,
        governor: Any | None = None,
        x_monitor_service_getter: Callable[[], Any | None] | None = None,
        telegram_poller_getter: Callable[[], Any | None] | None = None,
    ) -> None:
        self.store = store
        self._db = db
        self.worker_id = (
            worker_id or f"event-sup:{process_role}:{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        )
        self.worker = worker or EventIngestionWorker(store, worker_id=self.worker_id)
        self.process_role = process_role
        self.batch_size = max(1, min(int(batch_size), 100))
        self.poll_interval_seconds = max(0.05, min(float(poll_interval_seconds), 30.0))
        self.connector_pollers: dict[str, ConnectorPollPort] = dict(connector_pollers or {})
        self._connector_pollers_factory = connector_pollers_factory
        self._pollers_initialized = bool(self.connector_pollers)
        self._poller_init_failures = 0
        self._poller_init_next_retry_at: datetime | None = None
        self.max_concurrent_polls = max(1, min(int(max_concurrent_polls), 20))
        self.poll_lease_seconds = max(10, min(int(poll_lease_seconds), 600))
        self._availability_fn = availability_fn or (
            lambda: event_ingestion_availability_decision(profile=config.profile())
        )
        self._governor = governor
        self._x_monitor_service_getter = x_monitor_service_getter
        self._telegram_poller_getter = telegram_poller_getter

        self.stop_event = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._async_stop: asyncio.Event | None = None
        self._inflight_future: asyncio.Future[Any] | None = None

        self._lock = threading.Lock()
        self._rr_cursor = 0
        self._mode: WorkerMode = "stopped"
        self._started_at: datetime | None = None
        self._last_poll_at: datetime | None = None
        self._last_heartbeat_at: datetime | None = None
        self._stopped_at: datetime | None = None
        self._lag_seconds = 0.0
        self._pending_count = 0
        self._retry_count = 0
        self._dead_letter_count = 0
        self._duplicate_count = 0
        self._processed_count = 0
        self._error_count = 0
        self._last_error: str | None = None

    def health(self) -> WorkerHealthSnapshot:
        with self._lock:
            return WorkerHealthSnapshot(
                worker_id=self.worker_id,
                process_role=self.process_role,
                mode=self._mode,
                started_at=self._started_at,
                last_poll_at=self._last_poll_at,
                last_heartbeat_at=self._last_heartbeat_at,
                stopped_at=self._stopped_at,
                lag_seconds=self._lag_seconds,
                pending_count=self._pending_count,
                retry_count=self._retry_count,
                dead_letter_count=self._dead_letter_count,
                duplicate_count=self._duplicate_count,
                processed_count=self._processed_count,
                error_count=self._error_count,
                last_error=self._last_error,
            )

    def _persist_health_db(self, snap: WorkerHealthSnapshot) -> None:
        if self._db is None:
            return
        safe_err = redact_secrets(snap.last_error)[:512] if snap.last_error else None
        try:
            with self._db.tx() as c:
                c.execute(
                    "INSERT INTO agent.event_worker_health("
                    " worker_id, process_role, mode, started_at, last_poll_at, last_heartbeat_at,"
                    " stopped_at, lag_seconds, pending_count, dead_letter_count, processed_count, error_count,"
                    " last_error, updated_at)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())"
                    " ON CONFLICT (worker_id) DO UPDATE SET"
                    " process_role=EXCLUDED.process_role,"
                    " mode=EXCLUDED.mode,"
                    " started_at=COALESCE(EXCLUDED.started_at, agent.event_worker_health.started_at),"
                    " last_poll_at=COALESCE(EXCLUDED.last_poll_at, agent.event_worker_health.last_poll_at),"
                    " last_heartbeat_at=EXCLUDED.last_heartbeat_at,"
                    " stopped_at=EXCLUDED.stopped_at,"
                    " lag_seconds=EXCLUDED.lag_seconds,"
                    " pending_count=EXCLUDED.pending_count,"
                    " dead_letter_count=EXCLUDED.dead_letter_count,"
                    " processed_count=EXCLUDED.processed_count,"
                    " error_count=EXCLUDED.error_count,"
                    " last_error=EXCLUDED.last_error,"
                    " updated_at=now()",
                    (
                        snap.worker_id,
                        snap.process_role,
                        snap.mode,
                        snap.started_at or datetime.now(UTC),
                        snap.last_poll_at,
                        snap.last_heartbeat_at or datetime.now(UTC),
                        snap.stopped_at,
                        snap.lag_seconds,
                        snap.pending_count,
                        snap.dead_letter_count,
                        snap.processed_count,
                        snap.error_count,
                        safe_err,
                    ),
                )
        except Exception as exc:
            _LOG.warning("failed persisting event worker health err=%s", type(exc).__name__)

    def mark_started(self, *, now: datetime | None = None) -> None:
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        with self._lock:
            self._mode = "running"
            self._started_at = self._started_at or ts
            self._last_heartbeat_at = ts
            self._stopped_at = None
        self._persist_health_db(self.health())

    def mark_stopped(self, *, now: datetime | None = None) -> None:
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        with self._lock:
            self._mode = "stopped"
            self._stopped_at = ts
            self._last_heartbeat_at = ts
        self._persist_health_db(self.health())

    def request_stop(self) -> None:
        """Signal the worker loop to stop accepting new batches and drain cleanly."""
        self.stop_event.set()
        loop = self._loop
        ev = self._async_stop
        if loop is not None and ev is not None:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(ev.set)

    def _discover_tenants(self) -> list[str | None]:
        if self._db is not None:
            with self._db.conn() as c:
                rows = c.execute("SELECT id FROM agent.tenants WHERE disabled_at IS NULL ORDER BY id").fetchall()
            return [str(r["id"]) for r in rows]
        known_fn = getattr(self.store, "known_tenants", None)
        if callable(known_fn):
            tids = list(known_fn())
            return tids if tids else []
        return [None]

    def _collect_queue_stats(self, tenants: list[str | None], *, now: datetime) -> tuple[float, int, int, int, int]:
        stats_fn = getattr(self.store, "receipt_stats", None)
        if not callable(stats_fn):
            return 0.0, 0, 0, 0, 0
        if self._db is None:
            st = stats_fn(now=now)
            return (
                float(st.get("lagSeconds", 0.0)),
                int(st.get("pendingCount", 0)),
                int(st.get("retryCount", 0)),
                int(st.get("deadLetterCount", 0)),
                int(st.get("duplicateCount", 0)),
            )
        max_lag = 0.0
        pending = 0
        retry = 0
        dlq = 0
        dup = 0
        for tid in tenants:
            if tid is None:
                continue
            st = stats_fn(tenant_id=tid, now=now)
            max_lag = max(max_lag, float(st.get("lagSeconds", 0.0)))
            pending += int(st.get("pendingCount", 0))
            retry += int(st.get("retryCount", 0))
            dlq += int(st.get("deadLetterCount", 0))
            dup += int(st.get("duplicateCount", 0))
        return max_lag, pending, retry, dlq, dup

    def _resolve_connector_pollers(self, *, now: datetime | None = None) -> dict[str, ConnectorPollPort]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        if not self._pollers_initialized and self._connector_pollers_factory is not None:
            if self._poller_init_next_retry_at is not None and eval_now < self._poller_init_next_retry_at:
                return self.connector_pollers
            try:
                built = self._connector_pollers_factory() or {}
                self.connector_pollers.update(built)
                self._pollers_initialized = True
                self._poller_init_failures = 0
                self._poller_init_next_retry_at = None
            except Exception as exc:
                self._poller_init_failures += 1
                delay_s = min(300, 5 * (2 ** min(self._poller_init_failures - 1, 6)))
                self._poller_init_next_retry_at = eval_now + timedelta(seconds=delay_s)
                _LOG.warning(
                    "connector_pollers_factory_failed attempt=%d retry_in_s=%d err=%s",
                    self._poller_init_failures,
                    delay_s,
                    type(exc).__name__,
                )
        return self.connector_pollers

    def _poll_connectors_for_tenant(self, tenant_id: str, *, now: datetime | None) -> None:
        pollers = self._resolve_connector_pollers(now=now)
        if not pollers or self._db is None:
            return
        with self._db.tx(tenant=tenant_id) as c:
            sub_rows = c.execute(
                "SELECT id, owner_user_id FROM agent.event_subscriptions"
                " WHERE tenant_id=%s AND status='enabled' AND transport='connector_poll'"
                " ORDER BY updated_at ASC LIMIT %s",
                (tenant_id, self.max_concurrent_polls),
            ).fetchall()
        svc = EventIngestionService(self.store, worker=self.worker)
        coord = PollCoordinator(svc)
        claim_fn = getattr(self.store, "claim_poll_lease", None)
        release_fn = getattr(self.store, "release_poll_lease", None)
        inc_fn = getattr(self.store, "get_restore_incarnation", None)
        restore_inc: int | None = inc_fn() if callable(inc_fn) else None
        polled_count = 0
        for row in sub_rows:
            if self.stop_event.is_set() or polled_count >= self.max_concurrent_polls:
                break
            sub_id = str(row["id"])
            owner_uid = str(row["owner_user_id"])
            sub = self.store.get_subscription(tenant_id, owner_uid, sub_id)
            if sub is None or sub.provider not in pollers:
                continue
            lease_epoch: int | None = None
            if callable(claim_fn):
                lease_epoch = claim_fn(
                    tenant_id,
                    sub_id,
                    owner=self.worker_id,
                    lease_seconds=self.poll_lease_seconds,
                    now=now,
                )
                if lease_epoch is None:
                    continue
            try:
                coord.poll_subscription(
                    tenant_id=tenant_id,
                    owner_user_id=owner_uid,
                    subscription_id=sub_id,
                    adapter=pollers[sub.provider],
                    lease_owner=self.worker_id if lease_epoch is not None else None,
                    lease_epoch=lease_epoch,
                    expected_generation=int(sub.generation),
                    expected_restore_incarnation=restore_inc,
                    now=now,
                )
                polled_count += 1
            finally:
                if lease_epoch is not None and callable(release_fn):
                    with contextlib.suppress(Exception):
                        release_fn(tenant_id, sub_id, owner=self.worker_id, lease_epoch=lease_epoch)

    def _poll_telegram_bots_for_tenant(self, tg_poller: Any, tenant_id: str, *, now: datetime) -> int:
        if self._db is None:
            return 0
        poll_all_fn = getattr(tg_poller, "poll_active_bots_for_tenant", None)
        if callable(poll_all_fn):
            res = poll_all_fn(tenant_id=tenant_id, max_bots=self.max_concurrent_polls, now=now)
            return int(res.get("processed", 0)) if isinstance(res, dict) else 0
        return 0

    def _poll_x_monitors_for_tenant(self, x_mon: Any, tenant_id: str, *, now: datetime) -> int:
        """Poll due X Connector 2.0 autonomous monitor subscriptions for a tenant under worker lease."""
        if self._db is None and hasattr(getattr(x_mon, "_store", None), "_db"):
            return 0
        from aiagent_connectors.x_v2.contracts import XExecutionContext

        subs = x_mon.list_subscriptions(tenant_id=tenant_id)
        polled = 0
        for sub in subs:
            if self.stop_event.is_set():
                break
            if getattr(sub, "status", None) != "active":
                continue
            fence_checker = None
            if self._db is not None:
                from aiagent_connectors.x_v2.run_fence import PostgresRunFenceAuthority

                fence_checker = PostgresRunFenceAuthority(self._db).as_checker()
            ctx = XExecutionContext(
                tenant_id=sub.tenant_id,
                owner_id=sub.owner_id,
                workspace_id=sub.workspace_id,
                principal_kind="monitor_subscription",
                subscription_id=sub.subscription_id,
                subscription_generation=int(getattr(sub, "generation", 1)),
                purpose=getattr(sub, "purpose", None) or "monitoring",
                user_consent_attested=True,
                read_scope_granted=True,
                write_scope_granted=False,
                root_run_id=f"x-mon:{sub.subscription_id}:g{int(getattr(sub, 'generation', 1))}",
                run_fence_checker=fence_checker,
            )
            outcome = asyncio.run(
                x_mon.poll_once(
                    sub.subscription_id,
                    ctx,
                    worker_id=self.worker_id,
                    now=now,
                )
            )
            if getattr(outcome, "polled", False):
                polled += 1
        return polled

    def run_poll_cycle(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Run one bounded round-robin poll cycle across tenants, updating health and surfacing errors."""
        if self.stop_event.is_set():
            return {"processed": 0, "stopped": True}

        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        admit = config.check_untrusted_admission_allowed(self.process_role)
        if not admit.allowed:
            att_reason = admit.revoked_reason or admit.failure_reason or "ATTESTATION_DENIED"
            with self._lock:
                self._mode = "stopped"
                self._last_error = att_reason
                self._last_heartbeat_at = eval_now
            self._persist_health_db(self.health())
            return {"processed": 0, "skippedReason": att_reason}

        ok, reason = self._availability_fn()
        if not ok:
            with self._lock:
                self._mode = "stopped"
                self._last_heartbeat_at = eval_now
            self._persist_health_db(self.health())
            return {"processed": 0, "skippedReason": reason}

        if self._governor is not None:
            can_claim, claim_reason = self._governor.can_claim()
            if not can_claim:
                with self._lock:
                    self._mode = "degraded"
                    self._last_error = claim_reason
                    self._last_heartbeat_at = eval_now
                self._persist_health_db(self.health())
                return {"processed": 0, "skippedReason": claim_reason, "pressureBlocked": True}

        processed_this_cycle = 0
        tg_updates_this_cycle = 0
        cycle_errors: list[str] = []

        try:
            tenants = self._discover_tenants()
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {redact_secrets(str(exc))[:200]}"
            _LOG.warning("event supervisor tenant discovery failed: %s", err_msg)
            with self._lock:
                self._error_count += 1
                self._last_error = err_msg
                self._last_poll_at = eval_now
                self._last_heartbeat_at = eval_now
                self._mode = "degraded"
            self._persist_health_db(self.health())
            return {"processed": 0, "errors": [err_msg]}

        if tenants:
            with self._lock:
                start_idx = self._rr_cursor % len(tenants)
                ordered = tenants[start_idx:] + tenants[:start_idx]
                self._rr_cursor = (start_idx + 1) % len(tenants)

            if self.connector_pollers or self._connector_pollers_factory is not None:
                resolved_pollers = self._resolve_connector_pollers(now=eval_now)
                if resolved_pollers:
                    for tid in ordered:
                        if self.stop_event.is_set() or tid is None:
                            continue
                        try:
                            self._poll_connectors_for_tenant(tid, now=now)
                        except Exception as exc:
                            err_msg = f"poll tenant={tid}: {type(exc).__name__}: {redact_secrets(str(exc))[:180]}"
                            _LOG.warning("connector poll failed: %s", err_msg)
                            cycle_errors.append(err_msg)

            if self._telegram_poller_getter is not None:
                tg_poller = self._telegram_poller_getter()
                if tg_poller is not None:
                    for tid in ordered:
                        if self.stop_event.is_set() or tid is None:
                            continue
                        try:
                            tg_updates_this_cycle += int(
                                self._poll_telegram_bots_for_tenant(tg_poller, tid, now=eval_now) or 0
                            )
                        except Exception as exc:
                            err_msg = (
                                f"telegram_poll tenant={tid}: {type(exc).__name__}: {redact_secrets(str(exc))[:180]}"
                            )
                            _LOG.warning("telegram poll failed: %s", err_msg)
                            cycle_errors.append(err_msg)

            if self._x_monitor_service_getter is not None:
                x_mon = self._x_monitor_service_getter()
                if x_mon is not None:
                    for tid in ordered:
                        if self.stop_event.is_set() or tid is None:
                            continue
                        try:
                            self._poll_x_monitors_for_tenant(x_mon, tid, now=eval_now)
                        except Exception as exc:
                            err_msg = f"x_monitor tenant={tid}: {type(exc).__name__}: {redact_secrets(str(exc))[:180]}"
                            _LOG.warning("x monitor poll failed: %s", err_msg)
                            cycle_errors.append(err_msg)

            # Multi-round round-robin fairness: serve 1 receipt per tenant per pass up to batch_size.
            active_tenants = list(ordered)
            while processed_this_cycle < self.batch_size and active_tenants and not self.stop_event.is_set():
                next_round: list[str | None] = []
                for tid in active_tenants:
                    if processed_this_cycle >= self.batch_size or self.stop_event.is_set():
                        break
                    try:
                        disp = self.worker.process_one(tenant_id=tid, now=now)
                    except Exception as exc:
                        err_msg = f"tenant={tid}: {type(exc).__name__}: {redact_secrets(str(exc))[:180]}"
                        _LOG.warning("event supervisor dispatch failed: %s", err_msg)
                        cycle_errors.append(err_msg)
                        continue
                    if disp is not None:
                        processed_this_cycle += 1
                        next_round.append(tid)
                active_tenants = next_round

        if self._db is not None and not self.stop_event.is_set():
            try:
                from .notification_intelligence import reconcile_unnotified_event_tasks

                reconcile_unnotified_event_tasks(self._db, batch=25, now_utc=eval_now)
            except Exception as exc:
                _LOG.warning("event_task_terminal_reconcile_failed err=%s", type(exc).__name__)

        lag, pending, retry, dlq, dup = 0.0, 0, 0, 0, 0
        try:
            lag, pending, retry, dlq, dup = self._collect_queue_stats(tenants, now=eval_now)
        except Exception as exc:
            err_msg = f"stats: {type(exc).__name__}: {redact_secrets(str(exc))[:180]}"
            _LOG.warning("event supervisor stats failed: %s", err_msg)
            cycle_errors.append(err_msg)

        with self._lock:
            self._processed_count += processed_this_cycle
            self._last_poll_at = eval_now
            self._last_heartbeat_at = eval_now
            self._lag_seconds = lag
            self._pending_count = pending
            self._retry_count = retry
            self._dead_letter_count = dlq
            self._duplicate_count = dup
            if cycle_errors:
                self._error_count += len(cycle_errors)
                self._last_error = cycle_errors[0]
                self._mode = "degraded"
            else:
                self._mode = "stopped" if self.stop_event.is_set() else "running"
                if self._started_at is None:
                    self._started_at = eval_now

        self._persist_health_db(self.health())
        return {
            "processed": processed_this_cycle,
            "telegramUpdates": tg_updates_this_cycle,
            "lagSeconds": lag,
            "pendingCount": pending,
            "deadLetterCount": dlq,
            "errors": cycle_errors,
        }

    async def run_loop_async(self) -> None:
        """Async supervisor loop that drains in-flight thread work before returning."""
        self._loop = asyncio.get_running_loop()
        self._async_stop = asyncio.Event()
        if self.stop_event.is_set():
            self._async_stop.set()
        self.mark_started()
        try:
            while not self.stop_event.is_set():
                inflight = asyncio.create_task(asyncio.to_thread(self.run_poll_cycle))
                self._inflight_future = inflight
                try:
                    await asyncio.shield(inflight)
                except asyncio.CancelledError:
                    self.request_stop()
                    await asyncio.gather(inflight, return_exceptions=True)
                    raise
                finally:
                    self._inflight_future = None
                if self.stop_event.is_set():
                    break
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._async_stop.wait(), timeout=self.poll_interval_seconds)
        finally:
            self.mark_stopped()

    async def shutdown(self, task: asyncio.Task[None], *, drain_timeout_seconds: float = 10.0) -> None:
        """Signal stop and await graceful drain of any in-flight poll thread BEFORE DB close."""
        self.request_stop()
        try:
            await asyncio.wait_for(task, timeout=drain_timeout_seconds)
        except TimeoutError:
            _LOG.warning("event supervisor shutdown timed out after %.1fs; cancelling awaiter", drain_timeout_seconds)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def read_worker_health(
    *,
    db: Database | None = None,
    supervisor: EventWorkerSupervisor | None = None,
    store: EventIngestionStore | None = None,
    auto_worker_enabled: bool,
    ingestion_enabled: bool,
    stale_seconds: float = 30.0,
    now: datetime | None = None,
) -> WorkerHealthSnapshot:
    """Compute real worker status; never reports 'running' from the env flag alone."""
    eval_now = (now or datetime.now(UTC)).astimezone(UTC)

    if supervisor is not None:
        snap = supervisor.health()
        eff_mode: WorkerMode = snap.mode
        if not ingestion_enabled:
            eff_mode = "stopped"
        elif not auto_worker_enabled and eff_mode == "stopped":
            eff_mode = "manual_only"
        elif eff_mode in ("running", "degraded") and snap.last_heartbeat_at is not None:
            age = (eval_now - snap.last_heartbeat_at.astimezone(UTC)).total_seconds()
            if age > stale_seconds:
                eff_mode = "stopped"
        if eff_mode != snap.mode:
            return WorkerHealthSnapshot(
                worker_id=snap.worker_id,
                process_role=snap.process_role,
                mode=eff_mode,
                started_at=snap.started_at,
                last_poll_at=snap.last_poll_at,
                last_heartbeat_at=snap.last_heartbeat_at,
                stopped_at=snap.stopped_at,
                lag_seconds=snap.lag_seconds,
                pending_count=snap.pending_count,
                retry_count=snap.retry_count,
                dead_letter_count=snap.dead_letter_count,
                duplicate_count=snap.duplicate_count,
                processed_count=snap.processed_count,
                error_count=snap.error_count,
                last_error=snap.last_error,
            )
        return snap

    if db is not None and hasattr(db, "conn"):
        try:
            with db.conn() as c:
                row = c.execute(
                    "SELECT worker_id, process_role, mode, started_at, last_poll_at, last_heartbeat_at,"
                    " stopped_at, lag_seconds, pending_count, dead_letter_count, processed_count, error_count,"
                    " last_error"
                    " FROM agent.event_worker_health"
                    " WHERE worker_id NOT LIKE 'watch-runner:%%'"
                    " ORDER BY last_heartbeat_at DESC LIMIT 1"
                ).fetchone()
            if row is not None:
                raw_mode = str(row["mode"])
                hb = row.get("last_heartbeat_at")
                fresh = hb is not None and (eval_now - hb.astimezone(UTC)).total_seconds() <= stale_seconds
                eff: WorkerMode
                if not ingestion_enabled:
                    eff = "stopped"
                elif not auto_worker_enabled:
                    eff = "manual_only"
                elif raw_mode in ("running", "degraded") and fresh:
                    eff = raw_mode  # type: ignore[assignment]
                else:
                    eff = "stopped"
                return WorkerHealthSnapshot(
                    worker_id=str(row["worker_id"]),
                    process_role=str(row["process_role"]),
                    mode=eff,
                    started_at=row.get("started_at"),
                    last_poll_at=row.get("last_poll_at"),
                    last_heartbeat_at=hb,
                    stopped_at=row.get("stopped_at"),
                    lag_seconds=float(row.get("lag_seconds") or 0.0),
                    pending_count=int(row.get("pending_count") or 0),
                    retry_count=0,
                    dead_letter_count=int(row.get("dead_letter_count") or 0),
                    duplicate_count=0,
                    processed_count=int(row.get("processed_count") or 0),
                    error_count=int(row.get("error_count") or 0),
                    last_error=row.get("last_error"),
                )
        except Exception as exc:
            _LOG.warning("read_worker_health DB query failed err=%s", type(exc).__name__)

    # No live worker supervisor or DB heartbeat found: never report 'running' from flag alone!
    fallback_mode: WorkerMode
    if not ingestion_enabled:
        fallback_mode = "stopped"
    elif not auto_worker_enabled:
        fallback_mode = "manual_only"
    else:
        fallback_mode = "stopped"

    pending = 0
    retry = 0
    dlq = 0
    dup = 0
    lag = 0.0
    stats_fn = getattr(store, "receipt_stats", None) if store is not None else None
    if callable(stats_fn) and db is None:
        st = stats_fn(now=eval_now)
        lag = float(st.get("lagSeconds", 0.0))
        pending = int(st.get("pendingCount", 0))
        retry = int(st.get("retryCount", 0))
        dlq = int(st.get("deadLetterCount", 0))
        dup = int(st.get("duplicateCount", 0))

    return WorkerHealthSnapshot(
        worker_id="none",
        process_role="none",
        mode=fallback_mode,
        lag_seconds=lag,
        pending_count=pending,
        retry_count=retry,
        dead_letter_count=dlq,
        duplicate_count=dup,
        last_error=("AUTO_WORKER_FLAG_ON_NO_ACTIVE_HEARTBEAT" if (ingestion_enabled and auto_worker_enabled) else None),
    )


__all__ = [
    "EventWorkerSupervisor",
    "WorkerHealthSnapshot",
    "WorkerMode",
    "read_worker_health",
]
