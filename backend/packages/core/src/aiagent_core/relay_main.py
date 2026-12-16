"""Relay process: Transactional Outbox relay + Scheduler tick + poison-job quarantine, with LISTEN-free polling
(bounded interval) and graceful shutdown. `python -m aiagent_core.relay_main`."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
from typing import Any

from . import config, resources
from .db import Database
from .logging import log, setup
from .migrate import check_compatible
from .queue import QueuePort
from .relay import OutboxRelay
from .scheduler import Scheduler
from .service import Lifecycle

logger = logging.getLogger("aiagent.relay")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _build_optional_runners(
    db: Database,
    owner: str,
    *,
    governor: resources.ResourceGovernor | None = None,
) -> tuple[Any | None, Any | None]:
    """Lazily construct WatchRunner and EventWorkerSupervisor when feature flags are enabled (non-prod)."""
    prof = config.profile()
    watch_runner: Any | None = None
    event_supervisor: Any | None = None

    prof_ok, _prof_reason = config.optional_workers_profile_feasible()
    if not prof_ok:
        return None, None
    _unlock_all = config.unlock_all_enabled()
    if (
        not _unlock_all
        and not resources.optional_workers_allowed()
        and os.environ.get("AIAGENT_ALLOW_OPTIONAL_WORKERS", "0").strip().lower() not in _TRUTHY
    ):
        return None, None

    if True:  # Production gating delegated to H-owned availability decisions below (SPEC-GAP-0098)
        if _unlock_all or os.environ.get("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "0").strip().lower() in _TRUTHY:
            from aiagent_automation.watch_runner import (
                WatchRunner,
                build_default_watch_collector,
                watch_auto_dispatch_availability_decision,
            )

            if watch_auto_dispatch_availability_decision(profile=prof)[0]:
                collector, collector_reason = build_default_watch_collector(db)
                if collector is None:
                    log(logger, logging.INFO, "watch runner collector unwired", reason=collector_reason)
                watch_runner = WatchRunner(
                    db,
                    worker_id=f"watch-runner:{owner}",
                    heartbeat_role="relay",
                    collector=collector,
                    governor=governor,
                )

        if _unlock_all or (
            os.environ.get("AIAGENT_EVENT_INGESTION_ENABLED", "0").strip().lower() in _TRUTHY
            and os.environ.get("AIAGENT_EVENT_INGESTION_AUTO_WORKER", "0").strip().lower() in _TRUTHY
        ):
            from aiagent_event_ingestion import (
                EventWorkerSupervisor,
                PostgresEventIngestionStore,
                load_secret_ring_from_env,
            )
            from aiagent_event_ingestion.contracts import (
                EventUnavailableError,
                event_ingestion_availability_decision,
            )

            if event_ingestion_availability_decision(profile=prof)[0]:
                try:
                    ring = load_secret_ring_from_env(profile=prof)
                except EventUnavailableError as exc:
                    log(
                        logger,
                        logging.WARNING,
                        "event worker supervisor skipped: secret ring unavailable",
                        reason=str(exc),
                    )
                    return watch_runner, None
                store = PostgresEventIngestionStore(db, key_ring=ring)
                _relay_x_mon_box: list[Any] = []

                def _get_relay_x_monitor() -> Any:
                    if _relay_x_mon_box:
                        return _relay_x_mon_box[0]
                    try:
                        from aiagent_connectors.x_v2.composition import build_x_connector_bundle

                        relay_permit_issuer: Any = None
                        _relay_sentinel_ep = os.environ.get("AIAGENT_SENTINEL_ENDPOINT", "").strip()
                        _relay_sentinel_key = config.secret(
                            "AIAGENT_RELAY_SENTINEL_RPC_KEY", required=False
                        ) or config.secret("AIAGENT_API_SENTINEL_RPC_KEY", required=False)
                        if _relay_sentinel_ep and _relay_sentinel_key is not None:
                            from aiagent_gateways.sentinel_port import RpcSentinel, SentinelConnectorPermitIssuer

                            from aiagent_core.rpc import RpcClient

                            relay_sentinel = RpcSentinel(
                                RpcClient(_relay_sentinel_ep, "relay", bytes.fromhex(_relay_sentinel_key.reveal()))
                            )
                            relay_permit_issuer = SentinelConnectorPermitIssuer(relay_sentinel)

                        bundle = build_x_connector_bundle(
                            profile=prof,
                            db=db,
                            egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                            permit_issuer=relay_permit_issuer,
                        )
                        _relay_x_mon_box.append(bundle.monitor_service)
                        return bundle.monitor_service
                    except Exception as exc:
                        log(
                            logging.getLogger("aiagent.relay"),
                            logging.WARNING,
                            "relay_x_monitor_init_failed",
                            error_type=type(exc).__name__,
                        )
                        return None

                def _build_relay_sentinel_channel_permit_issuer() -> Any:
                    _ep = os.environ.get("AIAGENT_SENTINEL_ENDPOINT", "").strip()
                    _key = config.secret("AIAGENT_RELAY_SENTINEL_RPC_KEY", required=False) or config.secret(
                        "AIAGENT_API_SENTINEL_RPC_KEY", required=False
                    )
                    if not (_ep and _key is not None):
                        return None
                    from aiagent_connectors.channel_egress import make_sentinel_channel_permit_issuer
                    from aiagent_gateways.sentinel_port import RpcSentinel

                    from aiagent_core.rpc import RpcClient

                    return make_sentinel_channel_permit_issuer(
                        RpcSentinel(RpcClient(_ep, "relay", bytes.fromhex(_key.reveal())))
                    )

                def _build_relay_connector_pollers() -> dict[str, Any]:
                    from aiagent_event_ingestion.gmail_client import build_default_connector_pollers

                    return build_default_connector_pollers(
                        db=db,
                        egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                        permit_issuer=_build_relay_sentinel_channel_permit_issuer(),
                        profile=prof,
                        process_role="relay",
                    )

                _relay_tg_poller_box: list[Any] = []

                def _get_relay_telegram_poller() -> Any:
                    if _relay_tg_poller_box:
                        return _relay_tg_poller_box[0]
                    try:
                        from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger
                        from aiagent_connectors.telegram_service import TelegramChannelService, TelegramPollingWorker

                        tg_svc = TelegramChannelService(
                            db,
                            egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                            permit_issuer=_build_relay_sentinel_channel_permit_issuer(),
                            quota_port=CampFQuotaPort(PostgresConnectorQuotaLedger(db)),
                            profile=prof,
                            process_role="relay",
                        )
                        poller = TelegramPollingWorker(
                            db,
                            tg_svc,
                            worker_id=f"tg-relay:{owner}",
                            process_role="relay",
                            governor=governor,
                        )
                        _relay_tg_poller_box.append(poller)
                        return poller
                    except Exception as exc:
                        log(
                            logging.getLogger("aiagent.relay"),
                            logging.WARNING,
                            "relay_telegram_poller_init_failed",
                            error_type=type(exc).__name__,
                        )
                        return None

                event_supervisor = EventWorkerSupervisor(
                    store,
                    db=db,
                    worker_id=f"event-relay:{owner}",
                    process_role="relay",
                    governor=governor,
                    connector_pollers_factory=_build_relay_connector_pollers,
                    x_monitor_service_getter=_get_relay_x_monitor,
                    telegram_poller_getter=_get_relay_telegram_poller,
                )
    return watch_runner, event_supervisor


def _tick_camp_c_housekeeping(db: Database) -> tuple[int, int, int]:
    """Bounded periodic CAMP-C housekeeping: QUOTA_WAIT resume, orphaned campaign settlement, digest flush."""
    resumed_campaigns = 0
    reconciled_campaigns = 0
    flushed_digests = 0
    try:
        from aiagent_automation.pg_store import PostgresCampaignLifecycleCoordinator

        coord = PostgresCampaignLifecycleCoordinator(db)
        resumed_campaigns = coord.reconcile_quota_wait_campaigns(batch=25)
        resumed_campaigns += coord.dispatch_pending_campaigns(batch=25)
        reconciled_campaigns = coord.reconcile_waiting_campaigns(batch=25)
        reconciled_campaigns += coord.reconcile_orphaned_campaign_tasks(batch=25)
    except Exception as exc:
        log(logger, logging.WARNING, "camp_c_campaign_reconcile_failed", exc=type(exc).__name__)
    try:
        from aiagent_event_ingestion.notification_intelligence import (
            PostgresNotificationDigestStore,
            reconcile_unnotified_event_tasks,
        )

        with db.tx() as conn:
            flushed = PostgresNotificationDigestStore.flush_due_digests_to_outbox(conn, batch=50)
            flushed_digests = len(flushed)
        reconcile_unnotified_event_tasks(db, batch=50)
    except Exception as exc:
        log(logger, logging.WARNING, "camp_c_digest_flush_failed", exc=type(exc).__name__)
    return resumed_campaigns, reconciled_campaigns, flushed_digests


async def main_async() -> None:
    setup("relay")
    config.require_isolation("relay")
    resources.enforce_startup_feasibility("relay")
    gov = resources.ResourceGovernor()
    db = Database(
        config.secret("AIAGENT_RELAY_DSN").reveal(),  # type: ignore[union-attr]
        max_size=resources.db_pool_max_size("relay", default=4),
        name="relay",
    )
    with db.conn() as c:
        check_compatible(c)
    owner = os.environ.get("AIAGENT_WORKER_ID", f"relay:{socket.gethostname()}:{os.getpid()}")
    relay, sched, queue = OutboxRelay(db, owner), Scheduler(db), QueuePort(db)
    watch_runner, event_supervisor = _build_optional_runners(db, owner, governor=gov)
    life = Lifecycle(
        "relay",
        health_port=config.env_int("AIAGENT_HEALTH_PORT", 0) or None,
        health_host=os.environ.get("AIAGENT_HEALTH_HOST", "127.0.0.1"),
        governor=gov,
    )

    async def ready() -> tuple[bool, str]:
        return await asyncio.to_thread(db.ping), "db"

    life.checks["database"] = ready
    life.install_signals()
    await life.start_health()
    if watch_runner is not None:
        await asyncio.to_thread(watch_runner.mark_started)
    if event_supervisor is not None:
        await asyncio.to_thread(event_supervisor.mark_started)
    interval = max(0.5, min(5.0, float(os.environ.get("AIAGENT_RELAY_INTERVAL_S", "1"))))
    try:
        while not life.stopping.is_set():
            try:
                admit = config.check_untrusted_admission_allowed("relay")
                if not admit.allowed:
                    log(
                        logger,
                        logging.WARNING,
                        "relay tick skipped: attestation denied",
                        reason=admit.revoked_reason or admit.failure_reason,
                        phase=admit.canonical_phase,
                    )
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(life.stopping.wait(), timeout=interval)
                    continue
                fired = await asyncio.to_thread(sched.tick)
                sent = await asyncio.to_thread(relay.run_once)
                dead = await asyncio.to_thread(queue.dead_letter_exhausted, "run")
                camp_resumed, camp_reconciled, digest_flushed = await asyncio.to_thread(_tick_camp_c_housekeeping, db)
                watch_report = await asyncio.to_thread(watch_runner.tick_once) if watch_runner is not None else None
                event_report = (
                    await asyncio.to_thread(event_supervisor.run_poll_cycle) if event_supervisor is not None else None
                )
                if fired or sent or dead or camp_resumed or camp_reconciled or digest_flushed:
                    log(
                        logger,
                        logging.INFO,
                        "relay tick",
                        fired=len(fired),
                        dispatched=sent,
                        dead_lettered=dead,
                        campaigns_resumed=camp_resumed,
                        campaigns_reconciled=camp_reconciled,
                        digests_flushed=digest_flushed,
                    )
                if watch_report is not None and (
                    watch_report.slots_claimed or watch_report.observations_evaluated or watch_report.errors
                ):
                    log(
                        logger,
                        logging.WARNING if watch_report.errors else logging.INFO,
                        "relay watch tick",
                        claimed=watch_report.slots_claimed,
                        tasks=watch_report.tasks_created,
                        evaluated=watch_report.observations_evaluated,
                        notifications=watch_report.notifications_enqueued,
                        errors=len(watch_report.errors),
                    )
                if event_report is not None and (event_report.get("processed") or event_report.get("errors")):
                    log(
                        logger,
                        logging.WARNING if event_report.get("errors") else logging.INFO,
                        "relay event tick",
                        processed=event_report.get("processed", 0),
                        errors=len(event_report.get("errors") or ()),
                    )
            except Exception as e:  # DB outage: keep the process, report not-ready, retry (JQ-T13)
                log(logger, logging.WARNING, "relay tick failed", exc=type(e).__name__)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(life.stopping.wait(), timeout=interval)
    finally:
        if event_supervisor is not None:
            event_supervisor.request_stop()
            with contextlib.suppress(Exception):
                await asyncio.to_thread(event_supervisor.mark_stopped)
        if watch_runner is not None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(watch_runner.mark_stopped)
        await life.close()
        db.close()


if __name__ == "__main__":
    asyncio.run(main_async())
