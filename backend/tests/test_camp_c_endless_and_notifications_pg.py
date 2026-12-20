"""Real PostgreSQL 15 tests for CAMP-C R7/R8 Endless Run lifecycle & R10 Notification Intelligence."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from aiagent_automation.campaign import (
    CampaignController,
    CampaignPlan,
    CampaignState,
    FakeClock,
    ResultState,
    StopPolicy,
)
from aiagent_automation.pg_store import (
    PostgresCampaignLifecycleCoordinator,
    PostgresCampaignStore,
    PostgresQueueDispatch,
)
from aiagent_core import notifications
from aiagent_core.db import Database
from aiagent_domain import uuid7
from aiagent_event_ingestion.notification_intelligence import (
    DeliveryAction,
    NotificationCandidate,
    NotificationIntelligenceEngine,
    NotificationIntent,
    PostgresNotificationDigestStore,
    compute_quiet_window_exit_utc,
    is_in_quiet_hours_tz,
    route_notification_tx,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class _TestKeyring:
    active = "k1"

    def __init__(self) -> None:
        self._cipher = AESGCM(b"\x22" * 32)

    def cipher(self, key_id: str) -> AESGCM:
        if key_id != self.active:
            raise KeyError(key_id)
        return self._cipher


def _make_plan(
    tenant_id: str,
    campaign_id: str,
    *,
    max_cycles: int = 3,
    target_count: int | None = 3,
    cost_per_cycle: int = 1_000,
    max_cost_micro_usd: int = 10_000,
    deadline_utc: str | None = None,
) -> CampaignPlan:
    effective_deadline = deadline_utc or (datetime.now(UTC) + timedelta(days=7)).isoformat()
    return CampaignPlan(
        campaign_id=campaign_id,
        tenant_id=tenant_id,
        goal_revision="1",
        policy=StopPolicy(
            max_cycles=max_cycles,
            deadline_utc=effective_deadline,
            max_cost_micro_usd=max_cost_micro_usd,
            max_tokens=50_000,
            max_tool_calls=50,
            target_count=target_count,
            max_concurrent_cycles=1,
        ),
        cost_per_cycle=cost_per_cycle,
        tokens_per_cycle=5_000,
        tools_per_cycle=5,
        goal_text="Autonomous discovery campaign",
    )


def _create_and_dispatch_cycle1(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    campaign_id: str,
    clock: FakeClock,
    **plan_kw: Any,
) -> tuple[PostgresCampaignStore, CampaignController, str]:
    store = PostgresCampaignStore(
        dbs["api"],
        tenant_id=tenant["tenantId"],
        owner_user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
    )
    queue = PostgresQueueDispatch(
        dbs["api"],
        owner_user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
    )
    ctrl = CampaignController(store, clock, queue)
    plan = _make_plan(tenant["tenantId"], campaign_id, **plan_kw)
    ctrl.create(plan, f"{campaign_id}:work:1")
    assert ctrl.dispatch_pending(campaign_id) == 1
    assert len(queue.created_runs) == 1
    task1_id = queue.created_runs[0]["taskId"]
    return store, ctrl, task1_id


def test_r7_endless_run_three_cycles_to_target_reached_with_cost_ledger(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    clock = FakeClock(datetime(2026, 12, 13, 10, 0, tzinfo=UTC))
    camp_id = f"camp-endless-{uuid7()[:8]}"
    store, _ctrl, task1_id = _create_and_dispatch_cycle1(
        dbs, tenant, camp_id, clock, max_cycles=3, target_count=3, cost_per_cycle=1_000
    )

    # Verify durable campaign_task_bindings row was created in the same TX as create_task_tx.
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        b1 = c.execute(
            "SELECT campaign_id, cycle_id, logical_work_item_id, control_version, goal_revision, settled_at"
            " FROM agent.campaign_task_bindings WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task1_id),
        ).fetchone()
        assert b1 is not None
        assert b1["campaign_id"] == camp_id
        assert b1["cycle_id"] == f"{camp_id}:1"
        assert int(b1["control_version"]) == 1
        assert int(b1["goal_revision"]) == 1
        assert b1["settled_at"] is None

        run1_row = c.execute(
            "SELECT id::text FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task1_id),
        ).fetchone()
        assert run1_row is not None
        run1_id = str(run1_row["id"])

    # Insert a real cost_usage_records entry via model_gateway (higher than caller-reported cost) to verify ledger precedence.
    with dbs["model_gateway"].tx(tenant=tenant["tenantId"]) as mc:
        mc.execute(
            "INSERT INTO agent.cost_usage_records ("
            " tenant_id, id, task_id, run_id, usage_key, metering_kind_code, usage_kind,"
            " input_units, output_units, estimated_cost_micro_usd)"
            " VALUES (%s,%s,%s,%s,%s,'llm.tokens','MEASURED',300,200,750)",
            (tenant["tenantId"], uuid7(), task1_id, run1_id, f"usage:{task1_id}:1"),
        )

    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)

    # Cycle 1 -> reserves & dispatches Cycle 2
    res1 = coord.settle_bound_task(
        tenant["tenantId"],
        task1_id,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=200,  # ledger has 750 -> coordinator must enforce 750
        tokens_used=100,  # ledger has 500 -> coordinator must enforce 500
        tools_used=2,
    )
    assert res1["settled"] is True
    assert res1["verifiedSuccess"] is True
    assert res1["completedCount"] == 1
    assert res1["spentCostMicroUsd"] == 750
    assert res1["dispatchedNext"] == 1
    assert len(res1["createdRuns"]) == 1
    task2_id = res1["createdRuns"][0]["taskId"]

    # Cycle 2 -> reserves & dispatches Cycle 3
    res2 = coord.settle_bound_task(
        tenant["tenantId"],
        task2_id,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=400,
        tokens_used=800,
        tools_used=1,
    )
    assert res2["settled"] is True
    assert res2["verifiedSuccess"] is True
    assert res2["completedCount"] == 2
    assert res2["dispatchedNext"] == 1
    task3_id = res2["createdRuns"][0]["taskId"]

    # Cycle 3 -> reaches target_count=3 -> TARGET_REACHED, dispatches 0 further cycles
    res3 = coord.settle_bound_task(
        tenant["tenantId"],
        task3_id,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=350,
        tokens_used=600,
        tools_used=1,
    )
    assert res3["settled"] is True
    assert res3["state"] == str(CampaignState.TARGET_REACHED)
    assert res3["completedCount"] == 3
    assert res3["cycleCount"] == 3
    assert res3["spentCostMicroUsd"] == 1_500
    assert res3["dispatchedNext"] == 0

    final_camp = store.read(camp_id)
    assert final_camp.state == CampaignState.TARGET_REACHED
    assert len(final_camp.completed_items) == 3


def test_r7_verifier_gated_success_rejects_unverified_self_report(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    clock = FakeClock(datetime(2026, 12, 13, 10, 0, tzinfo=UTC))
    camp_id = f"camp-unverified-{uuid7()[:8]}"
    store, _ctrl, task1_id = _create_and_dispatch_cycle1(dbs, tenant, camp_id, clock, max_cycles=2, target_count=2)
    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)

    res = coord.settle_bound_task(
        tenant["tenantId"],
        task1_id,
        terminal_status="SUCCEEDED",
        verified_success=False,
        actual_cost_micro_usd=100,
        tokens_used=200,
        tools_used=1,
    )
    assert res["settled"] is True
    assert res["verifiedSuccess"] is False
    assert res["result"] == str(ResultState.UNVERIFIED)
    assert res["completedCount"] == 0

    camp = store.read(camp_id)
    assert len(camp.completed_items) == 0


def test_r7_duplicate_settlement_and_orphan_crash_recovery_zero_duplicates(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    clock = FakeClock(datetime(2026, 12, 13, 10, 0, tzinfo=UTC))
    camp_id = f"camp-orphan-{uuid7()[:8]}"
    store, _ctrl, task1_id = _create_and_dispatch_cycle1(dbs, tenant, camp_id, clock, max_cycles=3, target_count=3)
    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)

    # Simulate worker crash/SIGKILL after marking agent.runs terminal but before settle_bound_task ran.
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        c.execute(
            "UPDATE agent.runs SET status_code='FAILED', error_code='WORKER_CRASH', ended_at=now()"
            " WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task1_id),
        )

    reconciled_first = coord.reconcile_orphaned_campaign_tasks(batch=20)
    assert reconciled_first >= 1

    # Duplicate settlement via settle_bound_task must be a strict no-op.
    dup = coord.settle_bound_task(
        tenant["tenantId"],
        task1_id,
        terminal_status="FAILED",
        verified_success=False,
    )
    assert dup["settled"] is False
    assert dup["reason"] == "already_settled"

    # Second orphan sweep must find 0 newly settled tasks for this campaign.
    camp_after_first = store.read(camp_id)
    cycles_after_first = len(camp_after_first.cycles)
    assert cycles_after_first == 2  # Cycle 1 settled FAILED, Cycle 2 dispatched once
    reconciled_second = coord.reconcile_orphaned_campaign_tasks(batch=20)
    assert reconciled_second == 0
    assert len(store.read(camp_id).cycles) == cycles_after_first


def test_r8_quota_wait_no_busy_loop_and_clean_resume(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    t0 = datetime(2026, 12, 13, 10, 0, tzinfo=UTC)
    clock = FakeClock(t0)
    camp_id = f"camp-quota-{uuid7()[:8]}"
    store, _ctrl, task1_id = _create_and_dispatch_cycle1(dbs, tenant, camp_id, clock, max_cycles=3, target_count=2)
    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)
    retry_after = (t0 + timedelta(minutes=5)).isoformat()

    q_res = coord.settle_bound_task(
        tenant["tenantId"],
        task1_id,
        terminal_status="FAILED",
        verified_success=False,
        error_code="429",
        quota_retry_after_utc=retry_after,
    )
    assert q_res["settled"] is True
    assert q_res["state"] == str(CampaignState.QUOTA_WAIT)
    assert q_res["dispatchedNext"] == 0
    assert store.read(camp_id).state == CampaignState.QUOTA_WAIT

    # Before retry_after_utc -> 0 busy-loop resumes/dispatches.
    assert coord.reconcile_quota_wait_campaigns(now_utc=t0 + timedelta(minutes=2)) == 0
    assert store.read(camp_id).state == CampaignState.QUOTA_WAIT

    # After retry_after_utc -> resumes cleanly and dispatches resumed cycle task.
    resumed = coord.reconcile_quota_wait_campaigns(now_utc=t0 + timedelta(minutes=6))
    assert resumed >= 1
    assert store.read(camp_id).state == CampaignState.ACTIVE

    # Verify the re-dispatched task for cycle 1 is durably bound and can now settle cleanly.
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        rebound = c.execute(
            "SELECT task_id::text, settled_at, control_version FROM agent.campaign_task_bindings"
            " WHERE tenant_id=%s AND campaign_id=%s AND cycle_id=%s",
            (tenant["tenantId"], camp_id, f"{camp_id}:1"),
        ).fetchone()
        assert rebound is not None
        assert rebound["task_id"] != task1_id
        assert rebound["settled_at"] is None
        assert int(rebound["control_version"]) >= 3
        resumed_task_id = str(rebound["task_id"])

    clock.advance(minutes=6)
    ok_res = coord.settle_bound_task(
        tenant["tenantId"],
        resumed_task_id,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=300,
        tokens_used=400,
        tools_used=1,
    )
    assert ok_res["settled"] is True
    assert ok_res["verifiedSuccess"] is True
    assert ok_res["completedCount"] == 1
    assert ok_res["dispatchedNext"] == 1


def test_r8_unknown_effect_guard_and_pause_cancel_fence(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    clock = FakeClock(datetime(2026, 12, 13, 10, 0, tzinfo=UTC))

    # Part 1: UNKNOWN effect parks campaign in WAITING_RECONCILIATION with 0 next dispatches.
    camp_unknown = f"camp-unknown-{uuid7()[:8]}"
    store_u, _ctrl_u, task_u = _create_and_dispatch_cycle1(
        dbs, tenant, camp_unknown, clock, max_cycles=3, target_count=3
    )
    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)
    res_u = coord.settle_bound_task(
        tenant["tenantId"],
        task_u,
        terminal_status="PARTIAL",
        verified_success=False,
        effect_state="UNKNOWN",
    )
    assert res_u["settled"] is True
    assert res_u["state"] == str(CampaignState.WAITING_RECONCILIATION)
    assert res_u["dispatchedNext"] == 0
    assert store_u.read(camp_unknown).state == CampaignState.WAITING_RECONCILIATION
    assert len(store_u.read(camp_unknown).cycles) == 1

    # Part 2: Pause/Cancel fence settles accounting cleanly and dispatches 0 new cycles.
    camp_paused = f"camp-cancel-{uuid7()[:8]}"
    store_p, ctrl_p, task_p = _create_and_dispatch_cycle1(dbs, tenant, camp_paused, clock, max_cycles=3, target_count=3)
    ctrl_p.control(camp_paused, "STOP", expected_control_version=1)
    assert store_p.read(camp_paused).state == CampaignState.STOPPED

    res_p = coord.settle_bound_task(
        tenant["tenantId"],
        task_p,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=250,
        tokens_used=300,
        tools_used=1,
    )
    assert res_p["settled"] is True
    assert res_p["fenced"] is True
    assert res_p["state"] == str(CampaignState.STOPPED)
    assert res_p["dispatchedNext"] == 0
    assert res_p["spentCostMicroUsd"] == 250
    assert len(store_p.read(camp_paused).cycles) == 1


def test_r10_iana_tz_quiet_hours_dst_leap_day() -> None:
    # Asia/Tokyo (UTC+9): 2026-12-13 14:30 UTC == 23:30 JST (inside 23:00-07:00 quiet hours)
    tokyo_quiet = datetime(2026, 12, 13, 14, 30, tzinfo=UTC)
    assert is_in_quiet_hours_tz(tokyo_quiet, "Asia/Tokyo", 23, 7) is True
    tokyo_exit = compute_quiet_window_exit_utc(tokyo_quiet, "Asia/Tokyo", 23, 7)
    # 2026-12-14 07:00 JST == 2026-12-13 22:00 UTC
    assert tokyo_exit == datetime(2026, 12, 13, 22, 0, tzinfo=UTC)

    # 2026-12-13 22:30 UTC == 2026-12-14 07:30 JST (outside quiet hours)
    assert is_in_quiet_hours_tz(datetime(2026, 12, 13, 22, 30, tzinfo=UTC), "Asia/Tokyo", 23, 7) is False

    # America/New_York DST spring-forward: 2026-03-08 02:00 jumps to 03:00 EDT (UTC-4)
    # 2026-03-08 04:30 UTC == 2026-03-07 23:30 EST (inside 23:00-07:00)
    ny_spring = datetime(2026, 3, 8, 4, 30, tzinfo=UTC)
    assert is_in_quiet_hours_tz(ny_spring, "America/New_York", 23, 7) is True
    ny_spring_exit = compute_quiet_window_exit_utc(ny_spring, "America/New_York", 23, 7)
    # 2026-03-08 07:00 EDT == 2026-03-08 11:00 UTC (7.5h later, not 8.5h, because of DST spring-forward)
    assert ny_spring_exit == datetime(2026, 3, 8, 11, 0, tzinfo=UTC)

    # America/New_York DST fall-back: 2026-11-01 02:00 repeats (EDT -> EST)
    # 2026-11-01 03:30 UTC == 2026-10-31 23:30 EDT (inside 23:00-07:00)
    ny_fall = datetime(2026, 11, 1, 3, 30, tzinfo=UTC)
    assert is_in_quiet_hours_tz(ny_fall, "America/New_York", 23, 7) is True
    ny_fall_exit = compute_quiet_window_exit_utc(ny_fall, "America/New_York", 23, 7)
    # 2026-11-01 07:00 EST == 2026-11-01 12:00 UTC
    assert ny_fall_exit == datetime(2026, 11, 1, 12, 0, tzinfo=UTC)

    # Leap day: 2024-02-28 23:30 UTC -> exits 2024-02-29 07:00 UTC
    leap_quiet = datetime(2024, 2, 28, 23, 30, tzinfo=UTC)
    assert compute_quiet_window_exit_utc(leap_quiet, "UTC", 23, 7) == datetime(2024, 2, 29, 7, 0, tzinfo=UTC)


def test_r10_durable_digest_grouping_flush_idempotency_and_invariants_pg(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    keyring = _TestKeyring()
    approved_binding = notifications.create_binding(
        dbs["api"],
        keyring,
        tenant_id=tenant["tenantId"],
        user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
        channel="webhook",
        label="Approved Ops Webhook",
        destination={"url": "https://hooks.example.com/notify/test"},
        consent_granted=True,
        quiet_start_hour=23,
        quiet_end_hour=7,
        timezone_id="Asia/Tokyo",
    )
    unconsented_binding = notifications.create_binding(
        dbs["api"],
        keyring,
        tenant_id=tenant["tenantId"],
        user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
        channel="webhook",
        label="Unconsented Webhook",
        destination={"url": "https://hooks.example.com/notify/unconsented"},
        consent_granted=False,
        quiet_start_hour=23,
        quiet_end_hour=7,
        timezone_id="Asia/Tokyo",
    )

    # 2026-12-13 14:30 UTC == 23:30 JST (inside quiet hours; exit at 2026-12-13 22:00 UTC)
    quiet_now = datetime(2026, 12, 13, 14, 30, tzinfo=UTC)
    after_quiet = datetime(2026, 12, 13, 22, 5, tzinfo=UTC)

    with dbs["api"].tx(tenant=tenant["tenantId"]) as conn:
        # 1. Two compatible opportunities during quiet hours -> deferred to digest with flush_after_at
        r1 = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=approved_binding["id"],
            destination_id="ops-webhook",
            dedup_key=f"opp-1-{uuid7()[:8]}",
            intent=NotificationIntent.OPPORTUNITY,
            title="Price Drop A",
            body="Item A dropped 20%",
            timezone_id="Asia/Tokyo",
            locale="ja",
            trust_level="standard",
            purpose="radar",
            now_utc=quiet_now,
        )
        r2 = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=approved_binding["id"],
            destination_id="ops-webhook",
            dedup_key=f"opp-2-{uuid7()[:8]}",
            intent=NotificationIntent.OPPORTUNITY,
            title="Price Drop B",
            body="Item B dropped 15%",
            timezone_id="Asia/Tokyo",
            locale="ja",
            trust_level="standard",
            purpose="radar",
            now_utc=quiet_now,
        )
        # 2. Incompatible locale ("en") -> must NOT be merged into the "ja" digest group (NIR-008)
        r3 = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=approved_binding["id"],
            destination_id="ops-webhook",
            dedup_key=f"opp-3-{uuid7()[:8]}",
            intent=NotificationIntent.OPPORTUNITY,
            title="English Alert",
            body="Separate locale digest",
            timezone_id="Asia/Tokyo",
            locale="en",
            trust_level="standard",
            purpose="radar",
            now_utc=quiet_now,
        )
        assert r1["action"] == DeliveryAction.DEFER_DIGEST.value
        assert r2["action"] == DeliveryAction.DEFER_DIGEST.value
        assert r3["action"] == DeliveryAction.DEFER_DIGEST.value
        assert r1["flushAfterUtc"] == "2026-12-13T22:00:00+00:00"

        # 3. Hard invariants: REQUIRED_ALERT and ACTION_APPROVAL are NEVER suppressed or deferred
        req_res = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=approved_binding["id"],
            destination_id="ops-webhook",
            dedup_key=f"req-{uuid7()[:8]}",
            intent=NotificationIntent.REQUIRED_ALERT,
            title="Critical Security Alert",
            body="Immediate action required",
            timezone_id="Asia/Tokyo",
            learned_suppress_score=0.99,
            now_utc=quiet_now,
        )
        assert req_res["action"] == DeliveryAction.DELIVER_NOW.value
        assert req_res["deliveryStatus"] == "QUEUED"
        assert req_res["enqueuedNotificationId"] is not None

        appr_res = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=approved_binding["id"],
            destination_id="ops-webhook",
            dedup_key=f"appr-{uuid7()[:8]}",
            intent=NotificationIntent.ACTION_APPROVAL,
            title="Approval Needed",
            body="Approve external purchase",
            timezone_id="Asia/Tokyo",
            learned_suppress_score=0.99,
            now_utc=quiet_now,
        )
        assert appr_res["action"] == DeliveryAction.DELIVER_NOW.value
        assert appr_res["deliveryStatus"] == "QUEUED"
        assert appr_res["enqueuedNotificationId"] is not None

        # 4. Unapproved destination / unconsented binding rejected (never sent externally)
        unconsented_res = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=unconsented_binding["id"],
            destination_id="unconsented-webhook",
            dedup_key=f"uncons-{uuid7()[:8]}",
            intent=NotificationIntent.REQUIRED_ALERT,
            title="Blocked Alert",
            body="Must fail consent check",
            timezone_id="Asia/Tokyo",
            now_utc=quiet_now,
        )
        assert unconsented_res["deliveryStatus"] == "REJECTED"
        assert unconsented_res["errorCode"] == "NOTIFICATION_CONSENT_REQUIRED"
        assert unconsented_res["enqueuedNotificationId"] is None

        missing_binding_res = route_notification_tx(
            conn,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=None,
            destination_id="raw-unapproved-dest",
            dedup_key=f"nobind-{uuid7()[:8]}",
            intent=NotificationIntent.REQUIRED_ALERT,
            title="No Binding",
            body="Must be rejected",
            timezone_id="Asia/Tokyo",
            now_utc=quiet_now,
        )
        assert missing_binding_res["deliveryStatus"] == "REJECTED"
        assert missing_binding_res["errorCode"] == "UNAPPROVED_DESTINATION"

        # 5. Also enqueue a deferred digest for an unconsented binding to verify flush rejects it cleanly
        store = PostgresNotificationDigestStore(conn, engine=NotificationIntelligenceEngine())
        store.enqueue(
            candidate=NotificationCandidate(
                notification_id=uuid7(),
                tenant_id=tenant["tenantId"],
                destination_id="unconsented-webhook",
                dedup_key=f"defer-uncons-{uuid7()[:8]}",
                intent=NotificationIntent.DIGEST_UPDATE,
                title="Unconsented Digest",
                body="Should be rejected on flush",
                created_epoch=quiet_now.timestamp(),
                timezone_id="Asia/Tokyo",
                workspace_id=tenant["workspaceId"],
                binding_id=unconsented_binding["id"],
            ),
            owner_user_id=tenant["userId"],
            now_utc=quiet_now,
        )

    # Flush BEFORE quiet window ends -> 0 items flushed for this tenant
    with dbs["relay"].tx() as conn:
        early = [
            g
            for g in PostgresNotificationDigestStore.flush_due_digests_to_outbox(
                conn, now_utc=datetime(2026, 12, 13, 18, 0, tzinfo=UTC)
            )
            if g["tenantId"] == tenant["tenantId"]
        ]
        assert early == []

    # Flush AFTER quiet window ends -> groups compatible (ja: 2 items) separately from (en: 1 item), rejects unconsented
    with dbs["relay"].tx() as conn:
        flushed = [
            g
            for g in PostgresNotificationDigestStore.flush_due_digests_to_outbox(conn, now_utc=after_quiet)
            if g["tenantId"] == tenant["tenantId"]
        ]

    enqueued_groups = [g for g in flushed if g["status"] == "enqueued"]
    rejected_groups = [g for g in flushed if g["status"] == "rejected"]
    assert len(enqueued_groups) == 2
    assert sorted(g["itemCount"] for g in enqueued_groups) == [1, 2]
    assert {g["locale"] for g in enqueued_groups} == {"ja", "en"}
    assert len(rejected_groups) == 1
    assert rejected_groups[0]["reason"] == "NOTIFICATION_CONSENT_REQUIRED"

    # Second flush is strictly idempotent -> returns [] and creates 0 duplicate notification_intents
    with dbs["relay"].tx() as conn:
        second_flush = [
            g
            for g in PostgresNotificationDigestStore.flush_due_digests_to_outbox(conn, now_utc=after_quiet)
            if g["tenantId"] == tenant["tenantId"]
        ]
        assert second_flush == []

    # Verify exact rows in agent.notification_intents (2 immediate + 2 flushed digests = 4 total)
    with dbs["api"].tx(tenant=tenant["tenantId"]) as conn:
        intents = conn.execute(
            "SELECT id::text, delivery_purpose, status, binding_id::text"
            " FROM agent.notification_intents WHERE tenant_id=%s",
            (tenant["tenantId"],),
        ).fetchall()
        assert len(intents) == 4
        assert all(str(r["binding_id"]) == approved_binding["id"] for r in intents)
        digest_intents = [r for r in intents if r["delivery_purpose"] == "digest"]
        assert len(digest_intents) == 2
        assert all(r["status"] == "QUEUED" for r in digest_intents)


def test_r16_03_campaign_proactive_cost_cap_real_tools_and_cumulative_spend_across_quota_wait(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """R16-03 (C-03/C-04): Proactive cycle max_cost_micro_usd, real tool count, and cumulative spend across QUOTA_WAIT retry."""
    t0 = datetime(2026, 12, 13, 10, 0, tzinfo=UTC)
    clock = FakeClock(t0)
    camp_id = f"camp-cumul-{uuid7()[:8]}"
    store, _ctrl, task1_id = _create_and_dispatch_cycle1(
        dbs, tenant, camp_id, clock, max_cycles=3, target_count=3, cost_per_cycle=1_000, max_cost_micro_usd=2_500
    )

    # Verify create_task_tx received proactive max_cost_micro_usd == 1000 and deadline_at
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        run1 = c.execute(
            "SELECT id::text, max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task1_id),
        ).fetchone()
        assert run1 is not None
        assert int(run1["max_cost_micro_usd"]) == 1_000
        run1_id = str(run1["id"])

    # Insert 2 real executed tool_intents + 1 DENIED intent via tool_gateway
    with dbs["tool_gateway"].tx(tenant=tenant["tenantId"]) as tc:
        for idx, status in enumerate(("DONE", "CONFIRMED", "DENIED"), start=1):
            tc.execute(
                "INSERT INTO agent.tool_intents ("
                " tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
                " safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s,%s,%s,%s,'web.search',%s,%s,'{}'::jsonb,'read',1,%s)",
                (tenant["tenantId"], uuid7(), task1_id, run1_id, f"inv-{idx}", f"{idx:064x}", status),
            )

    # Settle via runtime role (which can read agent.tool_intents) with QUOTA_WAIT (429) and spend 300
    coord_rt = PostgresCampaignLifecycleCoordinator(dbs["runtime"], clock=clock)
    retry_after = (t0 + timedelta(minutes=5)).isoformat()
    q_res = coord_rt.settle_bound_task(
        tenant["tenantId"],
        task1_id,
        terminal_status="FAILED",
        verified_success=False,
        actual_cost_micro_usd=300,
        tokens_used=400,
        tools_used=0,  # deliberately 0; coordinator MUST read real 2 tools from agent.tool_intents!
        error_code="429",
        quota_retry_after_utc=retry_after,
    )
    assert q_res["settled"] is True
    assert q_res["state"] == str(CampaignState.QUOTA_WAIT)
    assert q_res["spentCostMicroUsd"] == 300
    assert q_res["spentTools"] == 2

    # Resume QUOTA_WAIT after cooldown -> re-dispatches Cycle 1 Attempt 2 with remaining cycle cap 700
    coord_relay = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)
    assert coord_relay.reconcile_quota_wait_campaigns(now_utc=t0 + timedelta(minutes=6)) >= 1
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        rebound = c.execute(
            "SELECT task_id::text, actual_cost_micro_usd FROM agent.campaign_task_bindings"
            " WHERE tenant_id=%s AND campaign_id=%s AND cycle_id=%s",
            (tenant["tenantId"], camp_id, f"{camp_id}:1"),
        ).fetchone()
        assert rebound is not None
        task1_retry_id = str(rebound["task_id"])
        assert task1_retry_id != task1_id
        # Prior attempt spend must NOT be wiped to 0 on rebind!
        assert int(rebound["actual_cost_micro_usd"]) == 300

        run2 = c.execute(
            "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task1_retry_id),
        ).fetchone()
        assert run2 is not None
        assert int(run2["max_cost_micro_usd"]) == 700

    # Settle Attempt 2 with spend 450, tools 1 -> cumulative spent_cost == 750, spent_tools == 3
    clock.advance(minutes=6)
    ok_res = coord_relay.settle_bound_task(
        tenant["tenantId"],
        task1_retry_id,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=450,
        tokens_used=500,
        tools_used=1,
    )
    assert ok_res["settled"] is True
    assert ok_res["verifiedSuccess"] is True
    assert ok_res["spentCostMicroUsd"] == 750
    assert ok_res["spentTools"] == 3
    camp_after = store.read(camp_id)
    assert camp_after.spent_cost == 750
    assert camp_after.spent_tools == 3


def test_r16_04_unknown_effect_reconciliation_and_stale_settlement_fencing(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """R16-04 (C-05/C-06): UNKNOWN_EFFECT keeps settled_at=NULL until receipt confirms; stale settlement settles spend without crediting achievement."""
    from aiagent_automation.pg_store import reconcile_waiting_campaigns_tx

    clock = FakeClock(datetime(2026, 12, 13, 10, 0, tzinfo=UTC))

    # Part 1 (C-05): UNKNOWN_EFFECT -> settled_at=NULL, effect_reconciled=false, spend preserved, receipt-gated recovery
    camp_u = f"camp-reconcile-{uuid7()[:8]}"
    store_u, _ctrl_u, task_u = _create_and_dispatch_cycle1(dbs, tenant, camp_u, clock, max_cycles=3, target_count=3)
    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)
    res_u = coord.settle_bound_task(
        tenant["tenantId"],
        task_u,
        terminal_status="PARTIAL",
        verified_success=False,
        actual_cost_micro_usd=200,
        tokens_used=250,
        tools_used=1,
        effect_state="UNKNOWN",
    )
    assert res_u["settled"] is True
    assert res_u["state"] == str(CampaignState.WAITING_RECONCILIATION)
    assert res_u["effectReconciled"] is False
    assert res_u["spentCostMicroUsd"] == 200

    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        b_u = c.execute(
            "SELECT settled_at, settlement_status, effect_reconciled, actual_cost_micro_usd"
            " FROM agent.campaign_task_bindings WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task_u),
        ).fetchone()
        assert b_u is not None
        assert b_u["settled_at"] is None
        assert b_u["settlement_status"] == "UNKNOWN_EFFECT"
        assert bool(b_u["effect_reconciled"]) is False
        assert int(b_u["actual_cost_micro_usd"]) == 200
        run_u_row = c.execute(
            "SELECT id::text FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task_u),
        ).fetchone()
        assert run_u_row is not None
        run_u_id = str(run_u_row["id"])

    # Orphan sweeper MUST NOT touch UNKNOWN_EFFECT rows; waiting reconciler without receipt returns 0
    assert coord.reconcile_orphaned_campaign_tasks(batch=25) == 0
    assert reconcile_waiting_campaigns_tx(dbs["api"], clock=clock, batch=25) == 0
    assert store_u.read(camp_u).state == CampaignState.WAITING_RECONCILIATION

    # Insert canonical tool_intent + side_effect_record confirming RECONCILED_SENT
    ti_id = uuid7()
    with dbs["tool_gateway"].tx(tenant=tenant["tenantId"]) as tc:
        tc.execute(
            "INSERT INTO agent.tool_intents ("
            " tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
            " safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,'email.send','eff-key-1',%s,'{}'::jsonb,'external_irreversible',1,'CONFIRMED')",
            (tenant["tenantId"], ti_id, task_u, run_u_id, "a" * 64),
        )
        tc.execute(
            "INSERT INTO agent.side_effect_records ("
            " tenant_id, id, tool_intent_id, effect_key, request_sha256, outcome_code,"
            " attempt_fence, external_receipt_ref)"
            " VALUES (%s,%s,%s,%s,%s,'RECONCILED_SENT',1,'rcpt-ext-123')",
            (tenant["tenantId"], uuid7(), ti_id, f"eff:{task_u}", "a" * 64),
        )

    # Reconciler sees canonical receipt -> marks effect_reconciled=true, settled_at=now(), moves WAITING_RECONCILIATION -> PAUSED
    rec_cnt = reconcile_waiting_campaigns_tx(
        dbs["relay"],
        clock=clock,
        batch=25,
        receipt_verifier=lambda b: ("CONFIRMED", "rcpt-ext-123") if b["task_id"] == task_u else None,
    )
    assert rec_cnt == 1
    assert store_u.read(camp_u).state == CampaignState.PAUSED
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        b_after = c.execute(
            "SELECT settled_at, settlement_status, effect_reconciled"
            " FROM agent.campaign_task_bindings WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task_u),
        ).fetchone()
        assert b_after is not None
        assert b_after["settled_at"] is not None
        assert bool(b_after["effect_reconciled"]) is True
        assert b_after["settlement_status"] == "EFFECT_RECONCILED_CONFIRMED"

    # Part 2 (C-06): Stale settlement after steer -> settles spend, NEVER credits achievement
    camp_s = f"camp-stale-{uuid7()[:8]}"
    store_s, ctrl_s, task_s = _create_and_dispatch_cycle1(dbs, tenant, camp_s, clock, max_cycles=3, target_count=3)
    ctrl_s.steer(camp_s, new_goal_revision="2", expected_control_version=1, new_goal_text="Pivoted goal")

    res_s = coord.settle_bound_task(
        tenant["tenantId"],
        task_s,
        terminal_status="SUCCEEDED",
        verified_success=True,
        actual_cost_micro_usd=350,
        tokens_used=400,
        tools_used=2,
    )
    assert res_s["settled"] is True
    assert res_s["staleFenced"] is True
    assert res_s["verifiedSuccess"] is False
    assert res_s["completedCount"] == 0
    assert res_s["spentCostMicroUsd"] == 350
    assert res_s["dispatchedNext"] == 0
    camp_s_after = store_s.read(camp_s)
    assert len(camp_s_after.completed_items) == 0
    assert camp_s_after.spent_cost == 350


def test_audit_b_fenced_unknown_reconcile_finalizes_cycle_and_multi_intent_guard(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """B-P0/B-P1: Fenced UNKNOWN_EFFECT reconciles cleanly; CONFIRMED finalizes cycle so RESUME does not re-enqueue; multi-intent blocks premature confirmation; stale lease_epoch does not poison settlement."""
    from aiagent_automation.campaign import Campaign, EffectState, Phase
    from aiagent_automation.pg_store import (
        PostgresQueueDispatch,
        _inspect_canonical_effect_receipt,
        reconcile_waiting_campaigns_tx,
    )
    from aiagent_core import control
    from aiagent_runtime.worker import RuntimeWorker

    clock = FakeClock(datetime(2026, 12, 13, 12, 0, tzinfo=UTC))

    # 1. Fenced UNKNOWN_EFFECT -> reconcile -> CONFIRMED finalizes cycle (no re-enqueue on RESUME)
    camp_id = f"camp-fenced-unk-{uuid7()[:8]}"
    store, ctrl, task_id = _create_and_dispatch_cycle1(dbs, tenant, camp_id, clock, max_cycles=3, target_count=3)
    ctrl.control(camp_id, "PAUSE", expected_control_version=1)

    coord = PostgresCampaignLifecycleCoordinator(dbs["relay"], clock=clock)
    res_f = coord.settle_bound_task(
        tenant["tenantId"],
        task_id,
        terminal_status="PARTIAL",
        verified_success=False,
        actual_cost_micro_usd=150,
        tokens_used=200,
        tools_used=1,
        effect_state="UNKNOWN",
    )
    assert res_f["settled"] is True
    assert res_f["state"] == str(CampaignState.WAITING_RECONCILIATION)

    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        run_row = c.execute(
            "SELECT id::text FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task_id),
        ).fetchone()
        assert run_row is not None
        run_id = str(run_row["id"])

    # Insert 2 tool_intents: intent 1 CONFIRMED with side_effect_record, intent 2 still SENDING
    ti1 = uuid7()
    ti2 = uuid7()
    with dbs["tool_gateway"].tx(tenant=tenant["tenantId"]) as tc:
        tc.execute(
            "INSERT INTO agent.tool_intents (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,'email.send','k1',%s,'{}'::jsonb,'external_irreversible',1,'CONFIRMED')",
            (tenant["tenantId"], ti1, task_id, run_id, "b" * 64),
        )
        tc.execute(
            "INSERT INTO agent.side_effect_records (tenant_id, id, tool_intent_id, effect_key, request_sha256, outcome_code, attempt_fence, external_receipt_ref)"
            " VALUES (%s,%s,%s,%s,%s,'CONFIRMED',1,'rcpt-1')",
            (tenant["tenantId"], uuid7(), ti1, f"eff1:{task_id}", "b" * 64),
        )
        tc.execute(
            "INSERT INTO agent.tool_intents (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,'email.send','k2',%s,'{}'::jsonb,'external_irreversible',1,'SENDING')",
            (tenant["tenantId"], ti2, task_id, run_id, "c" * 64),
        )

    # Multi-intent guard: must return UNKNOWN and NOT reconcile while ti2 is SENDING
    with dbs["relay"].tx(tenant=tenant["tenantId"]) as rc:
        inspected = _inspect_canonical_effect_receipt(rc, tenant_id=tenant["tenantId"], task_id=task_id)
        assert inspected is not None and inspected[0] == EffectState.UNKNOWN
    assert reconcile_waiting_campaigns_tx(dbs["relay"], clock=clock, batch=25) == 0

    # Resolve ti2 -> now reconciler confirms and finalizes cycle (phase=DONE, usage_finalized=True, held_cost=0)
    with dbs["tool_gateway"].tx(tenant=tenant["tenantId"]) as tc:
        tc.execute(
            "UPDATE agent.tool_intents SET status_code='CONFIRMED' WHERE tenant_id=%s AND id=%s",
            (tenant["tenantId"], ti2),
        )
        tc.execute(
            "INSERT INTO agent.side_effect_records (tenant_id, id, tool_intent_id, effect_key, request_sha256, outcome_code, attempt_fence, external_receipt_ref)"
            " VALUES (%s,%s,%s,%s,%s,'CONFIRMED',1,'rcpt-2')",
            (tenant["tenantId"], uuid7(), ti2, f"eff2:{task_id}", "c" * 64),
        )
    assert reconcile_waiting_campaigns_tx(dbs["relay"], clock=clock, batch=25) == 1
    camp_after = store.read(camp_id)
    assert camp_after.state == CampaignState.PAUSED
    assert camp_after.cycles[0].phase == Phase.DONE
    assert camp_after.cycles[0].usage_finalized is True
    assert camp_after.held_cost == 0

    # RESUME must NOT re-enqueue the already-confirmed cycle
    pending_before = sum(1 for item in camp_after.outbox if item.status == "PENDING")
    ctrl.control(camp_id, "RESUME", expected_control_version=camp_after.control_version)
    camp_resumed = store.read(camp_id)
    pending_after = sum(1 for item in camp_resumed.outbox if item.status == "PENDING")
    assert pending_after == pending_before

    # 2. Stale lease_epoch worker must NOT poison valid campaign settlement
    camp_ep = f"camp-epoch-{uuid7()[:8]}"
    store_ep, _ctrl_ep, task_ep = _create_and_dispatch_cycle1(dbs, tenant, camp_ep, clock, max_cycles=2, target_count=2)
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        rr = c.execute(
            "SELECT id::text FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task_ep),
        ).fetchone()
        assert rr is not None
        run_ep = str(rr["id"])
    claim_ep = control.claim_run(dbs["runtime"], tenant["tenantId"], run_ep, "w-ep-1", lease_s=60.0)
    control.mark_running(dbs["runtime"], claim_ep)
    control.finish_segment(dbs["runtime"], claim_ep, "SUCCEEDED", result_text="done")
    from dataclasses import replace as _replace

    stale_claim = _replace(claim_ep, lease_epoch=claim_ep.lease_epoch - 1)
    worker = RuntimeWorker(dbs["runtime"], None, worker_id="w-ep-stale")  # type: ignore[arg-type]
    worker._settle_bound_campaign_task(stale_claim, "SUCCEEDED", verified_success=True)
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        b_ep = c.execute(
            "SELECT settled_at, settlement_status FROM agent.campaign_task_bindings WHERE tenant_id=%s AND task_id=%s",
            (tenant["tenantId"], task_ep),
        ).fetchone()
        assert b_ep is not None
        assert b_ep["settled_at"] is None  # stale worker did NOT poison settlement!

    # 3. Re-dispatch after steer updates campaign_task_bindings cleanly & exhausted token budget rejects dispatch
    camp_re = f"camp-redisp-{uuid7()[:8]}"
    store_re, ctrl_re, task_re1 = _create_and_dispatch_cycle1(dbs, tenant, camp_re, clock, max_cycles=2, target_count=2)
    ctrl_re.control(camp_re, "PAUSE", expected_control_version=1)
    ctrl_re.control(camp_re, "RESUME", expected_control_version=2)
    camp_re_state = store_re.read(camp_re)
    q = PostgresQueueDispatch(dbs["relay"], owner_user_id=tenant["userId"], workspace_id=tenant["workspaceId"])
    dispatched = q.request_run(
        tenant_id=tenant["tenantId"],
        campaign_id=camp_re,
        cycle_id=camp_re_state.cycles[0].cycle_id,
        dedupe_key=f"redisp-key-{uuid7()[:8]}",
        control_version=camp_re_state.control_version,
    )
    assert dispatched is True
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        b_re = c.execute(
            "SELECT task_id::text, control_version FROM agent.campaign_task_bindings WHERE tenant_id=%s AND campaign_id=%s AND cycle_id=%s",
            (tenant["tenantId"], camp_re, camp_re_state.cycles[0].cycle_id),
        ).fetchone()
        assert b_re is not None
        assert str(b_re["task_id"]) != task_re1
        assert int(b_re["control_version"]) == camp_re_state.control_version

    # Exhausted cycle tokens must reject dispatch instead of clamping to 1
    def _exhaust_tokens(ag: Campaign) -> None:
        ag.cycles[0].accumulated_tokens = ag.plan.tokens_per_cycle

    store_re.mutate(camp_re, _exhaust_tokens)
    dispatched_exhausted = q.request_run(
        tenant_id=tenant["tenantId"],
        campaign_id=camp_re,
        cycle_id=camp_re_state.cycles[0].cycle_id,
        dedupe_key=f"redisp-exhausted-{uuid7()[:8]}",
        control_version=camp_re_state.control_version + 1,
    )
    assert dispatched_exhausted is False
