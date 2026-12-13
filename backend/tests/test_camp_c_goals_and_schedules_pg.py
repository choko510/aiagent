"""CAMP-C Wave 3 PostgreSQL 15 tests for Persistent Goals (R1-R3) and Recurring Schedules API (R9)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Annotated

import pytest
from aiagent_api.schedule_routes import register_schedule_routes
from aiagent_automation.persistent_goal import (
    DEFAULT_APPROVAL_BOUNDARY,
    HeartbeatAction,
    PostgresFeedbackPort,
    PostgresPersistentGoalStore,
    compute_state_fingerprint,
    evaluate_due_goals_tx,
)
from aiagent_core import admin
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.scheduler import Scheduler
from aiagent_memory.feedback_learning import FeedbackIntent, FeedbackScope, PostgresFeedbackLearningStore
from conftest import PgEnv
from fastapi import FastAPI, Header
from fastapi.testclient import TestClient

pytestmark = pytest.mark.pg


def _make_schedule_client(db: Database) -> TestClient:
    app = FastAPI()

    def scope_dep(
        x_tenant_id: Annotated[str, Header(alias="X-Tenant-Id")],
        x_user_id: Annotated[str, Header(alias="X-User-Id")],
        x_workspace_id: Annotated[str, Header(alias="X-Workspace-Id")],
    ) -> Scope:
        return Scope(tenant_id=x_tenant_id, user_id=x_user_id, workspace_id=x_workspace_id)

    register_schedule_routes(app, get_db=lambda: db, scope_dep=scope_dep)
    return TestClient(app)


def _scope_headers(t: dict[str, str], **extra: str) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": t["tenantId"],
        "X-User-Id": t["userId"],
        "X-Workspace-Id": t["workspaceId"],
    }
    hdrs.update(extra)
    return hdrs


def test_camp_c_r2_100_unchanged_heartbeat_ticks_zero_tasks_zero_llm(pg: PgEnv, tenant: dict[str, str]) -> None:
    """100 unchanged heartbeat ticks produce 0 tasks, 0 LLM calls, and idle_tick_count == 100."""
    rt_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with rt_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Monitor Tokyo semiconductor supply updates",
                constraints=["source=official"],
                budget_micro_usd=500_000,
                timezone_id="Asia/Tokyo",
                daily_budget_micro_usd=100_000,
                cycle_budget_micro_usd=50_000,
                max_cycles=10,
                allowed_tools=["web.search"],
                allowed_providers=["google", "web"],
                notification_policy={"quietHours": True},
            )
            assert goal["timezone_id"] == "Asia/Tokyo"
            assert goal["approval_boundary_json"] == DEFAULT_APPROVAL_BOUNDARY
            assert goal["daily_budget_micro_usd"] == 100_000
            assert goal["cycle_budget_micro_usd"] == 50_000
            assert goal["max_cycles"] == 10
            goal_id = goal["id"]

            # Seed initial fingerprint as already evaluated (simulating steady-state after initial cycle)
            initial_fp = compute_state_fingerprint(
                revision=int(goal["revision"]),
                constraints=["source=official"],
                pending_wake_event_key=None,
                prior_cycle_outcome={},
                feedback_version=0,
                periodic_slot_iso=None,
            )
            c.execute(
                "UPDATE agent.persistent_goals SET last_state_fingerprint = %s WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (initial_fp, tenant["tenantId"], goal_id),
            )

        base_now = datetime.now(UTC)
        total_dispatched = 0
        total_llm_calls = 0
        for i in range(100):
            tick_now = base_now + timedelta(minutes=i + 1)
            with rt_db.tx() as c:
                c.execute(
                    "UPDATE agent.persistent_goals SET next_eval_at = %s WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (tick_now - timedelta(seconds=1), tenant["tenantId"], goal_id),
                )
                decisions = evaluate_due_goals_tx(c, worker_id="hb-worker-1", now=tick_now, batch=50)
                goal_decs = [d for d in decisions if d["goal_id"] == goal_id]
                assert len(goal_decs) == 1
                assert goal_decs[0]["action"] == HeartbeatAction.NOOP_IDLE.value
                assert goal_decs[0]["task_id"] is None
                total_llm_calls += int(goal_decs[0]["llm_calls"])
                if goal_decs[0]["task_id"] is not None:
                    total_dispatched += 1

        assert total_dispatched == 0
        assert total_llm_calls == 0

        with rt_db.tx() as c:
            cnt_row = c.execute(
                "SELECT count(*) AS cnt FROM agent.tasks WHERE tenant_id = %s::uuid",
                (tenant["tenantId"],),
            ).fetchone()
            assert cnt_row is not None
            task_count = cnt_row["cnt"]
            assert int(task_count) == 0

            g_final = PostgresPersistentGoalStore(c).get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_final is not None
            assert int(g_final["idle_tick_count"]) == 100
            assert g_final["last_heartbeat_at"] is not None
    finally:
        rt_db.close()


def test_camp_c_r2_explicit_wake_event_dedup_and_concurrent_ticks(pg: PgEnv, tenant: dict[str, str]) -> None:
    """Explicit wake event creates 1 task, duplicate logical_event_key rejected, concurrent ticks -> 0 duplicates."""
    rt_db = Database(pg.dsn["relay"], max_size=8)
    try:
        with rt_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Watch NVDA earnings release",
                budget_micro_usd=500_000,
            )
            goal_id = goal["id"]

            tok = store.acquire_atomic_lease(tenant_id=tenant["tenantId"], goal_id=goal_id, worker_id="w-event")
            assert tok is not None
            d1 = store.evaluate_and_dispatch(
                tenant_id=tenant["tenantId"],
                goal_id=goal_id,
                worker_id="w-event",
                lease_token=tok,
                logical_event_key="evt:nvda:q4",
            )
            assert d1.action == HeartbeatAction.DISPATCH_TASK
            assert d1.task_id is not None
            assert d1.llm_calls == 0

            # Settle task 1
            ok, status = store.settle_task_idempotent(
                tenant_id=tenant["tenantId"],
                goal_id=goal_id,
                settlement_key="settle-evt-1",
                task_id=d1.task_id,
                lease_token=tok,
                released_reservation_micro_usd=0,
                actual_spend_micro_usd=1000,
                progress_delta=0.2,
            )
            assert ok is True and status == "settled"

            # Replaying duplicate logical_event_key is rejected
            tok2 = store.acquire_atomic_lease(tenant_id=tenant["tenantId"], goal_id=goal_id, worker_id="w-event")
            assert tok2 is not None
            d_dup = store.evaluate_and_dispatch(
                tenant_id=tenant["tenantId"],
                goal_id=goal_id,
                worker_id="w-event",
                lease_token=tok2,
                logical_event_key="evt:nvda:q4",
            )
            assert d_dup.action == HeartbeatAction.SKIP_DUPLICATE_EVENT
            assert d_dup.task_id is None

        # Now test concurrent evaluate_due_goals_tx across 2 threads on a newly steered goal
        with rt_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            cur = store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert cur is not None
            steered = store.steer_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
                expected_revision=int(cur["revision"]),
                objective="Watch NVDA earnings release + guidance",
            )
            assert steered is not None
            c.execute(
                "UPDATE agent.persistent_goals SET next_eval_at = now() - interval '5 seconds' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )

        barrier = threading.Barrier(2)
        dispatched_ids: list[str] = []
        lock = threading.Lock()

        def worker_fn(wid: str) -> None:
            now = datetime.now(UTC)
            with rt_db.tx() as c:
                barrier.wait(timeout=5)
                decs = evaluate_due_goals_tx(c, worker_id=wid, now=now, batch=50)
                for d in decs:
                    if d["goal_id"] == goal_id and d["task_id"] is not None:
                        with lock:
                            dispatched_ids.append(str(d["task_id"]))

        t1 = threading.Thread(target=worker_fn, args=("sched-A",))
        t2 = threading.Thread(target=worker_fn, args=("sched-B",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        assert len(dispatched_ids) == 1
    finally:
        rt_db.close()


def test_camp_c_r3_feedback_port_precedence_and_receipt(pg: PgEnv, tenant: dict[str, str]) -> None:
    """FeedbackPort injects exclusions/preferences into next-action prompt & receipt; goal constraints take precedence."""
    rt_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with rt_db.tx() as c:
            fb_store = PostgresFeedbackLearningStore(c)
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="excluded_vendors",
                intent=FeedbackIntent.EXCLUSION,
                scope=FeedbackScope.WORKSPACE,
                scope_id=tenant["workspaceId"],
                value=["vendor-spam", "vendor-unverified"],
            )
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="currency",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=tenant["userId"],
                value="EUR",
            )
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="summary_style",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=tenant["userId"],
                value="bullet_points",
            )

            goal_store = PostgresPersistentGoalStore(c)
            goal = goal_store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Find best enterprise GPU cloud rates",
                constraints=["currency=JPY", "region=ap-northeast-1"],
                budget_micro_usd=200_000,
                cycle_budget_micro_usd=40_000,
            )
            goal_id = goal["id"]

            # Verify PostgresFeedbackPort directly
            fb_res = PostgresFeedbackPort(c).resolve(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert fb_res.exclusions == ["vendor-spam", "vendor-unverified"]
            assert fb_res.preferences["currency"] == "EUR"
            assert fb_res.preferences["summary_style"] == "bullet_points"
            assert fb_res.feedback_version >= 3

            c.execute(
                "UPDATE agent.persistent_goals SET next_eval_at = now() - interval '1 second' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )
            decs = evaluate_due_goals_tx(c, worker_id="planner-w1", now=datetime.now(UTC), batch=50)
            goal_decs = [d for d in decs if d["goal_id"] == goal_id]
            assert len(goal_decs) == 1
            assert goal_decs[0]["action"] == HeartbeatAction.DISPATCH_TASK.value
            task_id = goal_decs[0]["task_id"]
            assert task_id is not None

            # Verify feedback_receipt_json on goal
            g_after = goal_store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_after is not None
            receipt = g_after["feedback_receipt_json"]
            assert receipt["constraintsPrecedence"] is True
            assert receipt["exclusions"] == ["vendor-spam", "vendor-unverified"]
            assert receipt["overriddenByGoalConstraints"] == ["currency"]
            assert receipt["appliedPreferences"] == {"summary_style": "bullet_points"}
            assert int(receipt["feedbackVersion"]) == fb_res.feedback_version

            # Verify canonical Task prompt contains next-action context, exclusions, and authoritative constraint
            t_row = c.execute(
                "SELECT goal_text FROM agent.task_goal_revisions WHERE tenant_id = %s::uuid AND task_id = %s::uuid ORDER BY revision DESC LIMIT 1",
                (tenant["tenantId"], task_id),
            ).fetchone()
            assert t_row is not None
            prompt_text = str(t_row["goal_text"])
            assert "currency=JPY" in prompt_text
            assert "vendor-spam" in prompt_text
            assert "bullet_points" in prompt_text
            assert '"readOnly": true' in prompt_text
    finally:
        rt_db.close()


def test_camp_c_r3_consecutive_failures_auto_pause_and_resume(pg: PgEnv, tenant: dict[str, str]) -> None:
    """3 consecutive failures auto-pause goal with pause_reason='consecutive_failures_exceeded'; resume resets counter."""
    rt_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with rt_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Poll flaky upstream feed",
                budget_micro_usd=500_000,
                max_consecutive_failures=3,
            )
            goal_id = goal["id"]

            for attempt in range(1, 4):
                # Clear backoff from prior failure so we can test 3 consecutive failures
                c.execute(
                    "UPDATE agent.persistent_goals SET backoff_until = NULL, next_eval_at = now() - interval '1 second' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (tenant["tenantId"], goal_id),
                )
                tok = store.acquire_atomic_lease(tenant_id=tenant["tenantId"], goal_id=goal_id, worker_id="w-fail")
                assert tok is not None
                dec = store.evaluate_and_dispatch(
                    tenant_id=tenant["tenantId"],
                    goal_id=goal_id,
                    worker_id="w-fail",
                    lease_token=tok,
                    state_fingerprint=f"fp-attempt-{attempt}",
                )
                assert dec.action == HeartbeatAction.DISPATCH_TASK and dec.task_id is not None

                ok, status = store.settle_task_idempotent(
                    tenant_id=tenant["tenantId"],
                    goal_id=goal_id,
                    settlement_key=f"fail-settle-{attempt}",
                    task_id=dec.task_id,
                    lease_token=tok,
                    released_reservation_micro_usd=0,
                    actual_spend_micro_usd=500,
                    progress_delta=0.0,
                    terminal_status="FAILED",
                    cycle_outcome={"error": f"upstream_503_{attempt}"},
                )
                assert ok is True
                if attempt < 3:
                    assert status == "settled_failed"
                    # During backoff_until > now, tick returns NOOP_IDLE
                    tok_bo = store.acquire_atomic_lease(
                        tenant_id=tenant["tenantId"], goal_id=goal_id, worker_id="w-fail"
                    )
                    assert tok_bo is not None
                    bo_dec = store.evaluate_and_dispatch(
                        tenant_id=tenant["tenantId"],
                        goal_id=goal_id,
                        worker_id="w-fail",
                        lease_token=tok_bo,
                        state_fingerprint=f"fp-bo-{attempt}",
                    )
                    assert bo_dec.action == HeartbeatAction.NOOP_IDLE and "backoff" in bo_dec.reason
                else:
                    assert status == "settled_failed_paused"

            g_paused = store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_paused is not None
            assert g_paused["state"] == "paused"
            assert g_paused["pause_reason"] == "consecutive_failures_exceeded"
            assert int(g_paused["consecutive_failures"]) == 3
            rev_before_resume = int(g_paused["revision"])

            # Explicit resume resets counter, clears pause_reason & backoff_until, bumps revision
            resumed = store.resume_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert resumed is True
            g_resumed = store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_resumed is not None
            assert g_resumed["state"] == "active"
            assert int(g_resumed["consecutive_failures"]) == 0
            assert g_resumed["pause_reason"] is None
            assert g_resumed["backoff_until"] is None
            assert int(g_resumed["revision"]) == rev_before_resume + 1

            # Next tick dispatches cleanly
            c.execute(
                "UPDATE agent.persistent_goals SET next_eval_at = now() - interval '1 second' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )
            decs = evaluate_due_goals_tx(c, worker_id="w-resumed", now=datetime.now(UTC), batch=50)
            goal_decs = [d for d in decs if d["goal_id"] == goal_id]
            assert len(goal_decs) == 1
            assert goal_decs[0]["action"] == HeartbeatAction.DISPATCH_TASK.value
            assert goal_decs[0]["task_id"] is not None
    finally:
        rt_db.close()


def test_camp_c_r1_steer_cas_conflict_and_stale_lease_fence(pg: PgEnv, tenant: dict[str, str]) -> None:
    """Goal steer/revision CAS conflict returns None and fences stale lease holders."""
    rt_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with rt_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Initial discovery objective",
                budget_micro_usd=300_000,
            )
            goal_id = goal["id"]

            # list_goals returns the goal for this owner/workspace
            listed = store.list_goals(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
            )
            assert any(g["id"] == goal_id for g in listed)

            # Wrong expected_revision -> None
            assert (
                store.revise_goal(
                    tenant_id=tenant["tenantId"],
                    owner_user_id=tenant["userId"],
                    workspace_id=tenant["workspaceId"],
                    goal_id=goal_id,
                    expected_revision=999,
                    objective="Should fail",
                )
                is None
            )

            # Worker acquires lease token T1
            stale_tok = store.acquire_atomic_lease(
                tenant_id=tenant["tenantId"], goal_id=goal_id, worker_id="w-stale", lease_seconds=60
            )
            assert stale_tok is not None

            # User steers goal -> bumps revision & lease_token, clears stale lease, records user_steer
            steered = store.steer_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
                expected_revision=1,
                objective="Pivoted discovery objective",
                constraints=["priority=high"],
            )
            assert steered is not None
            assert int(steered["revision"]) == 2
            assert steered["last_wake_reason"] == "user_steer"
            assert steered["lease_owner"] is None
            assert int(steered["lease_token"]) > stale_tok

            # Re-steering with stale revision 1 fails CAS
            assert (
                store.steer_goal(
                    tenant_id=tenant["tenantId"],
                    owner_user_id=tenant["userId"],
                    workspace_id=tenant["workspaceId"],
                    goal_id=goal_id,
                    expected_revision=1,
                    objective="Stale steer",
                )
                is None
            )

            # Old worker with stale_tok is fenced out and cannot dispatch
            fenced = store.evaluate_and_dispatch(
                tenant_id=tenant["tenantId"],
                goal_id=goal_id,
                worker_id="w-stale",
                lease_token=stale_tok,
                state_fingerprint="fp-old-plan",
            )
            assert fenced.action == HeartbeatAction.NOOP_IDLE
            assert "stale lease" in fenced.reason
            assert fenced.task_id is None
    finally:
        rt_db.close()


def test_camp_c_r9_schedules_crud_cas_dst_isolation_and_disable(pg: PgEnv) -> None:
    """Full /v1/schedules CRUD, pause/resume/disable, If-Match CAS, DST TZ, min interval, isolation, and 0 fires after disable."""
    owner_a = admin.provision_tenant(pg.owner)
    owner_b_same_tenant = admin.add_user(pg.owner, owner_a["tenantId"])
    other_tenant = admin.provision_tenant(pg.owner)

    api_db = Database(pg.dsn["api"], max_size=4)
    relay_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with _make_schedule_client(api_db) as client:
            # 1. Minimum cron interval rejection (6-field sub-minute cron) & invalid TZ/catchup rejection
            r_submin = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a),
                json={"goal": "Too frequent", "cron_expr": "*/5 * * * * *", "timezone_id": "UTC"},
            )
            assert r_submin.status_code == 422

            r_bad_tz = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a),
                json={"goal": "Bad TZ", "cron_expr": "0 9 * * *", "timezone_id": "Mars/Olympus"},
            )
            assert r_bad_tz.status_code == 422

            r_bad_catchup = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a),
                json={
                    "goal": "Bad catchup",
                    "cron_expr": "0 9 * * *",
                    "timezone_id": "UTC",
                    "catchup_policy": "invalid",
                },
            )
            assert r_bad_catchup.status_code == 422

            r_bad_max = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a),
                json={"goal": "Bad max", "cron_expr": "0 9 * * *", "timezone_id": "UTC", "max_catchup": 101},
            )
            assert r_bad_max.status_code == 422

            # 2. Create cron schedule in America/New_York (DST-aware) with Idempotency-Key
            idem_key = "sched-create-ny-1"
            r_ny = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a, **{"Idempotency-Key": idem_key}),
                json={
                    "goal": "Daily NYC market open brief",
                    "cron_expr": "30 2 * * *",
                    "timezone_id": "America/New_York",
                    "catchup_policy": "latest",
                    "max_catchup": 3,
                },
            )
            assert r_ny.status_code == 200, r_ny.text
            ny_data = r_ny.json()
            sid_ny = ny_data["scheduleId"]
            assert ny_data["enabled"] is True
            assert ny_data["recordVersion"] == 1
            assert ny_data["definitionRevision"] == 1
            assert ny_data["nextFireAt"] is not None
            assert "/v1/tasks/{id}/cancel" in ny_data["uiHint"]

            # Idempotency-Key replay returns exact same scheduleId
            r_ny_replay = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a, **{"Idempotency-Key": idem_key}),
                json={
                    "goal": "Daily NYC market open brief",
                    "cron_expr": "30 2 * * *",
                    "timezone_id": "America/New_York",
                    "catchup_policy": "latest",
                    "max_catchup": 3,
                },
            )
            assert r_ny_replay.status_code == 200
            assert r_ny_replay.json()["scheduleId"] == sid_ny

            # Reusing same Idempotency-Key with different payload -> 409
            r_ny_conflict = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a, **{"Idempotency-Key": idem_key}),
                json={
                    "goal": "Different payload",
                    "cron_expr": "30 2 * * *",
                    "timezone_id": "America/New_York",
                },
            )
            assert r_ny_conflict.status_code == 409

            # 3. Create Asia/Tokyo cron schedule + one-shot schedule
            r_tyo = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a),
                json={
                    "goal": "Tokyo morning check",
                    "cron_expr": "0 8 * * *",
                    "timezone_id": "Asia/Tokyo",
                    "catchup_policy": "all_bounded",
                    "max_catchup": 5,
                },
            )
            assert r_tyo.status_code == 200, r_tyo.text
            assert r_tyo.json()["timezoneId"] == "Asia/Tokyo"

            run_at_iso = (datetime.now(UTC) + timedelta(hours=2)).isoformat()
            r_once = client.post(
                "/v1/schedules",
                headers=_scope_headers(owner_a),
                json={"goal": "One-shot reminder", "run_at": run_at_iso, "timezone_id": "Asia/Tokyo"},
            )
            assert r_once.status_code == 200, r_once.text
            assert r_once.json()["kind"] == "one_shot"

            # 4. GET /v1/schedules lists owner_a's 3 schedules; cross-owner & cross-tenant see 0
            r_list_a = client.get("/v1/schedules", headers=_scope_headers(owner_a))
            assert r_list_a.status_code == 200
            assert len(r_list_a.json()["schedules"]) == 3

            r_list_b = client.get("/v1/schedules", headers=_scope_headers(owner_b_same_tenant))
            assert r_list_b.status_code == 200 and r_list_b.json()["schedules"] == []

            r_list_other = client.get("/v1/schedules", headers=_scope_headers(other_tenant))
            assert r_list_other.status_code == 200 and r_list_other.json()["schedules"] == []

            # Cross-owner & cross-tenant cannot GET/PATCH/pause/resume/disable Owner A's schedule
            for intruder in (owner_b_same_tenant, other_tenant):
                assert client.get(f"/v1/schedules/{sid_ny}", headers=_scope_headers(intruder)).status_code == 404
                assert (
                    client.patch(
                        f"/v1/schedules/{sid_ny}",
                        headers=_scope_headers(intruder, **{"If-Match": '"1"'}),
                        json={"goal": "Hijacked"},
                    ).status_code
                    == 404
                )
                assert client.post(f"/v1/schedules/{sid_ny}/pause", headers=_scope_headers(intruder)).status_code == 404
                assert (
                    client.post(f"/v1/schedules/{sid_ny}/disable", headers=_scope_headers(intruder)).status_code == 404
                )

            # 5. PATCH CAS: missing If-Match -> 428, stale If-Match -> 409, valid If-Match -> 200
            r_no_match = client.patch(
                f"/v1/schedules/{sid_ny}",
                headers=_scope_headers(owner_a),
                json={"goal": "Updated goal"},
            )
            assert r_no_match.status_code == 428

            r_stale_match = client.patch(
                f"/v1/schedules/{sid_ny}",
                headers=_scope_headers(owner_a, **{"If-Match": '"99"'}),
                json={"goal": "Updated goal"},
            )
            assert r_stale_match.status_code == 409

            r_patch_ok = client.patch(
                f"/v1/schedules/{sid_ny}",
                headers=_scope_headers(owner_a, **{"If-Match": '"1"'}),
                json={"goal": "Updated NYC brief", "cron_expr": "0 9 * * *", "timezone_id": "America/New_York"},
            )
            assert r_patch_ok.status_code == 200, r_patch_ok.text
            patched = r_patch_ok.json()
            assert patched["goal"] == "Updated NYC brief"
            assert patched["recordVersion"] == 2
            assert patched["definitionRevision"] == 2

            # 6. Pause -> enabled=False, nextFireAt=None; Resume -> enabled=True, nextFireAt recomputed
            r_pause = client.post(f"/v1/schedules/{sid_ny}/pause", headers=_scope_headers(owner_a))
            assert r_pause.status_code == 200
            assert r_pause.json()["enabled"] is False
            assert r_pause.json()["nextFireAt"] is None
            assert r_pause.json()["recordVersion"] == 3

            r_resume = client.post(f"/v1/schedules/{sid_ny}/resume", headers=_scope_headers(owner_a))
            assert r_resume.status_code == 200
            assert r_resume.json()["enabled"] is True
            assert r_resume.json()["nextFireAt"] is not None
            assert r_resume.json()["recordVersion"] == 4

            # 7. Make schedule due and run real Scheduler.tick(), then check GET /v1/schedules/{id} occurrences
            with relay_db.tx() as c:
                c.execute(
                    "UPDATE agent.schedules SET next_fire_at = now() - interval '2 minutes', created_at = now() - interval '2 days' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (owner_a["tenantId"], sid_ny),
                )
            sched = Scheduler(relay_db)
            fired = [f for f in sched.tick() if f.schedule_id == sid_ny]
            assert len(fired) == 1

            r_get = client.get(f"/v1/schedules/{sid_ny}", headers=_scope_headers(owner_a))
            assert r_get.status_code == 200
            detail = r_get.json()
            assert len(detail["occurrences"]) == 1
            assert detail["occurrences"][0]["taskId"] == fired[0].task_id

            # 8. Disable schedule -> returns note about /v1/tasks/{id}/cancel, and 0 tasks fire on future ticks
            r_dis = client.post(f"/v1/schedules/{sid_ny}/disable", headers=_scope_headers(owner_a))
            assert r_dis.status_code == 200
            dis_data = r_dis.json()
            assert dis_data["enabled"] is False
            assert dis_data["disabled"] is True
            assert dis_data["nextFireAt"] is None
            assert "/v1/tasks/{id}/cancel" in dis_data["note"]

            # Even if someone ticks Scheduler repeatedly, 0 tasks are fired for disabled schedule
            fired_after = [f for f in sched.tick() if f.schedule_id == sid_ny]
            assert fired_after == []
    finally:
        api_db.close()
        relay_db.close()


def test_camp_c_r16_02_persistent_goal_executable_authority_and_runtime_enforcement(
    pg: PgEnv, tenant: dict[str, str]
) -> None:
    """R16-02 (C-02/C-10): Structured goal_spec + proactive reservation + RuntimeWorker executable authority check."""
    from aiagent_core import control
    from aiagent_runtime.worker import RuntimeWorker

    rt_db = Database(pg.dsn["runtime"], max_size=4)
    relay_db = Database(pg.dsn["relay"], max_size=4)
    try:
        deadline = datetime.now(UTC) + timedelta(hours=2)
        with relay_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Research GPU cloud pricing",
                constraints=["currency=JPY"],
                budget_micro_usd=100_000,
                cycle_budget_micro_usd=20_000,
                max_cycles=3,
                deadline_iso=deadline.isoformat(),
                allowed_tools=["web.search", "web.external_send"],
                allowed_providers=["google", "web"],
                approval_boundary={"readOnly": True, "requireApprovalFor": ["purchase", "external_send"]},
                stop_conditions={"max_spent_micro_usd": 50_000},
            )
            goal_id = goal["id"]
            c.execute(
                "UPDATE agent.persistent_goals SET next_eval_at = now() - interval '1 second'"
                " WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )
            decs = evaluate_due_goals_tx(c, worker_id="w-auth-1", now=datetime.now(UTC), batch=50)
            goal_decs = [d for d in decs if d["goal_id"] == goal_id]
            assert len(goal_decs) == 1
            assert goal_decs[0]["action"] == HeartbeatAction.DISPATCH_TASK.value
            task_id = str(goal_decs[0]["task_id"])

            # Verify proactive DB budget reservation, run max_cost_micro_usd, deadline_at, and structured task_goal_specs
            g_row = store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_row is not None
            assert int(g_row["reserved_micro_usd"]) == 20_000
            assert int(g_row["active_reservation_micro_usd"]) == 20_000

            run_row = c.execute(
                "SELECT id::text, max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s::uuid AND task_id=%s::uuid",
                (tenant["tenantId"], task_id),
            ).fetchone()
            assert run_row is not None
            assert int(run_row["max_cost_micro_usd"]) == 20_000
            run_id = str(run_row["id"])

            spec_row = c.execute(
                "SELECT goal_id, allowed_tools_json, budget_micro_usd, required_approvals_json"
                " FROM agent.task_goal_specs WHERE tenant_id=%s::uuid AND task_id=%s::uuid AND goal_revision=1",
                (tenant["tenantId"], task_id),
            ).fetchone()
            assert spec_row is not None
            assert spec_row["goal_id"] == f"persistent_goal:{goal_id}:r1"
            assert sorted(spec_row["allowed_tools_json"]) == ["web.external_send", "web.search"]
            assert int(spec_row["budget_micro_usd"]) == 20_000
            assert "external_send" in spec_row["required_approvals_json"]

        claim = control.claim_run(rt_db, tenant["tenantId"], run_id, "w-auth-rt", lease_s=60.0)
        worker = RuntimeWorker(rt_db, None, worker_id="w-auth-rt")  # type: ignore[arg-type]

        # Allowed read-only tool & provider -> allowed
        assert worker._verify_persistent_goal_authority(claim, tool_name="web.search", provider_name="google") == (
            True,
            None,
        )

        # Disallowed tool -> rejected
        ok_tool, r_tool = worker._verify_persistent_goal_authority(claim, tool_name="shell.exec")
        assert ok_tool is False and r_tool == "PERSISTENT_GOAL_TOOL_NOT_ALLOWED:shell.exec"

        # Disallowed provider -> rejected
        ok_prov, r_prov = worker._verify_persistent_goal_authority(
            claim, tool_name="web.search", provider_name="openai"
        )
        assert ok_prov is False and r_prov == "PERSISTENT_GOAL_PROVIDER_NOT_ALLOWED:openai"

        # Approval-gated / mutating tool without approval -> rejected; with approval_granted -> allowed
        ok_mut, r_mut = worker._verify_persistent_goal_authority(claim, tool_name="web.external_send")
        assert ok_mut is False and r_mut == "PERSISTENT_GOAL_APPROVAL_REQUIRED:web.external_send"
        assert worker._verify_persistent_goal_authority(
            claim, tool_name="web.external_send", approval_granted=True
        ) == (True, None)

        # Pause goal -> fail-closed
        with relay_db.tx() as c:
            assert PostgresPersistentGoalStore(c).pause_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
        ok_paused, r_paused = worker._verify_persistent_goal_authority(claim)
        assert ok_paused is False and r_paused == "PERSISTENT_GOAL_PAUSED"

        # Resume & bump revision (steer) -> RunFence rejects stale bound revision
        with relay_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            assert store.resume_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
        ok_rev, r_rev = worker._verify_persistent_goal_authority(claim)
        assert ok_rev is False and r_rev == "PERSISTENT_GOAL_REVISION_MISMATCH"
    finally:
        rt_db.close()
        relay_db.close()


def test_camp_c_r16_02_steer_and_resume_cannot_bypass_backoff_or_sleeping_budget(
    pg: PgEnv, tenant: dict[str, str]
) -> None:
    """R16-02 (C-10): steer/revise cannot clear backoff_until or wake sleeping_budget; resume enforces budget & backoff."""
    rt_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with rt_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Bounded monitoring goal",
                budget_micro_usd=10_000,
            )
            goal_id = goal["id"]

            # Put goal into sleeping_budget with exhausted budget and active backoff
            future_backoff = datetime.now(UTC) + timedelta(minutes=10)
            c.execute(
                "UPDATE agent.persistent_goals"
                "   SET state = 'sleeping_budget', spent_micro_usd = 10000,"
                "       backoff_until = %s, next_eval_at = %s"
                " WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (future_backoff, future_backoff, tenant["tenantId"], goal_id),
            )

            # revise_goal MUST NOT clear backoff_until or change sleeping_budget to active
            rev = store.revise_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
                expected_revision=1,
                objective="Revised while sleeping",
            )
            assert rev is not None
            assert rev["state"] == "sleeping_budget"
            assert rev["backoff_until"] is not None

            # steer_goal MUST NOT clear backoff_until or change sleeping_budget to active
            steered = store.steer_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
                expected_revision=2,
                objective="Steered while in backoff",
            )
            assert steered is not None
            assert steered["state"] == "sleeping_budget"
            assert steered["backoff_until"] is not None
            assert steered["next_eval_at"] >= future_backoff - timedelta(seconds=1)

            # resume_goal MUST reject sleeping_budget when budget is not increased (spent >= budget)
            assert (
                store.resume_goal(
                    tenant_id=tenant["tenantId"],
                    owner_user_id=tenant["userId"],
                    workspace_id=tenant["workspaceId"],
                    goal_id=goal_id,
                    override_backoff=True,
                )
                is False
            )

            # Increase budget via revise_goal -> still blocked by active backoff unless override_backoff=True
            rev2 = store.revise_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
                expected_revision=3,
                budget_micro_usd=50_000,
            )
            assert rev2 is not None
            assert rev2["state"] == "sleeping_budget"

            assert (
                store.resume_goal(
                    tenant_id=tenant["tenantId"],
                    owner_user_id=tenant["userId"],
                    workspace_id=tenant["workspaceId"],
                    goal_id=goal_id,
                    override_backoff=False,
                )
                is False
            )

            # Explicit override_backoff=True succeeds and audits the override in last_wake_reason
            assert (
                store.resume_goal(
                    tenant_id=tenant["tenantId"],
                    owner_user_id=tenant["userId"],
                    workspace_id=tenant["workspaceId"],
                    goal_id=goal_id,
                    override_backoff=True,
                )
                is True
            )
            g_after = store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_after is not None
            assert g_after["state"] == "active"
            assert g_after["backoff_until"] is None
            assert g_after["last_wake_reason"] == "user_resume_override_backoff"
    finally:
        rt_db.close()


def test_camp_c_r16_07_feedback_canonical_digest_scope_ttl_tombstone_and_hard_constraints(
    pg: PgEnv, tenant: dict[str, str]
) -> None:
    """R16-07 (C-09): Canonical SHA-256 effective_feedback_digest, scope precedence, TTL, tombstone, and constraint precedence."""
    rt_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with rt_db.tx() as c:
            fb_store = PostgresFeedbackLearningStore(c)
            goal_store = PostgresPersistentGoalStore(c)
            goal = goal_store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Select cloud regions",
                constraints=["currency=JPY", "include vendor-alpha"],
                budget_micro_usd=100_000,
            )
            goal_id = goal["id"]

            # USER scope sets region=eu, PROJECT scope overrides region=ap-northeast-1
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="region",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=tenant["userId"],
                value="eu-west-1",
            )
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="region",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.PROJECT,
                scope_id=goal_id,
                value="ap-northeast-1",
            )
            # Expired TTL preference should be filtered out
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="stale_hint",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=tenant["userId"],
                value={"note": "expired", "expires_at": "2020-01-01T00:00:00+00:00"},
            )
            # Exclusion that partially conflicts with hard constraint "include vendor-alpha"
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="blocked_vendors",
                intent=FeedbackIntent.EXCLUSION,
                scope=FeedbackScope.WORKSPACE,
                scope_id=tenant["workspaceId"],
                value=["vendor-alpha", "vendor-beta"],
            )

            res1 = PostgresFeedbackPort(c).resolve(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert res1.preferences["region"] == "ap-northeast-1"
            assert "stale_hint" not in res1.preferences
            assert len(res1.effective_feedback_digest) == 64

            # Tombstone (undo) removes region -> digest changes even if another key keeps same version sum!
            fb_store.undo(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                scope=FeedbackScope.PROJECT,
                scope_id=goal_id,
                key="region",
                expected_version=1,
            )
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="currency",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=tenant["userId"],
                value="USD",
            )
            res2 = PostgresFeedbackPort(c).resolve(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert "region" not in res2.preferences
            assert res2.feedback_version == res1.feedback_version
            assert res2.effective_feedback_digest != res1.effective_feedback_digest

            fp1 = compute_state_fingerprint(
                revision=1,
                constraints=["currency=JPY", "include vendor-alpha"],
                feedback_version=res1.feedback_version,
                effective_feedback_digest=res1.effective_feedback_digest,
            )
            fp2 = compute_state_fingerprint(
                revision=1,
                constraints=["currency=JPY", "include vendor-alpha"],
                feedback_version=res2.feedback_version,
                effective_feedback_digest=res2.effective_feedback_digest,
            )
            assert fp1 != fp2

            # Dispatch and verify hard constraints override both conflicting preference (currency) and exclusion (vendor-alpha)
            c.execute(
                "UPDATE agent.persistent_goals SET next_eval_at = now() - interval '1 second'"
                " WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )
            decs = evaluate_due_goals_tx(c, worker_id="w-c09", now=datetime.now(UTC), batch=50)
            assert any(d["goal_id"] == goal_id and d["action"] == HeartbeatAction.DISPATCH_TASK.value for d in decs)

            g_after = goal_store.get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_after is not None
            receipt = g_after["feedback_receipt_json"]
            assert receipt["effectiveFeedbackDigest"] == res2.effective_feedback_digest
            assert "currency" in receipt["overriddenByGoalConstraints"]
            assert "vendor-alpha" in receipt["overriddenExclusionsByGoalConstraints"]
            assert receipt["exclusions"] == ["vendor-beta"]
            assert len(receipt["precedenceDecisions"]) == 2
    finally:
        rt_db.close()


def test_camp_c_audit_b_c_consent_revocation_and_expired_scope_fallback(pg: PgEnv, tenant: dict[str, str]) -> None:
    """B-P0/C-P0/C-P2: Revoked feedback_learning consent blocks without UndefinedColumn; expired PROJECT entry falls back to active USER entry."""
    api_db = Database(pg.dsn["api"], max_size=4)
    relay_db = Database(pg.dsn["relay"], max_size=4)
    try:
        with relay_db.tx() as c:
            goal = PostgresPersistentGoalStore(c).create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Consent and TTL precedence regression",
                budget_micro_usd=50_000,
            )
            goal_id = goal["id"]
            fb_store = PostgresFeedbackLearningStore(c)
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="region",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.USER,
                scope_id=tenant["userId"],
                value="ap-northeast-1",
            )
            # Expired PROJECT entry must NOT shadow active USER entry
            fb_store.record(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                key="region",
                intent=FeedbackIntent.PREFERENCE,
                scope=FeedbackScope.PROJECT,
                scope_id=goal_id,
                value={"val": "us-east-1", "expires_at": "2020-01-01T00:00:00+00:00"},
            )
            res_ttl = PostgresFeedbackPort(c).resolve(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert res_ttl.preferences.get("region") == "ap-northeast-1"

        # Under aiagent_api (has direct SELECT on agent.memory_consents): active managed_mem0 must NOT mask revoked feedback_learning
        with api_db.tx(tenant=tenant["tenantId"]) as ac:
            ac.execute(
                """
                INSERT INTO agent.memory_consents (tenant_id, owner_user_id, recipient, consent_basis, granted_at, revoked_at, record_version)
                VALUES (%s::uuid, %s::uuid, 'managed_mem0', 'user_explicit', now(), NULL, 1)
                ON CONFLICT (tenant_id, owner_user_id, recipient) DO UPDATE SET revoked_at = NULL, record_version = agent.memory_consents.record_version + 1
                """,
                (tenant["tenantId"], tenant["userId"]),
            )
            ac.execute(
                """
                INSERT INTO agent.memory_consents (tenant_id, owner_user_id, recipient, consent_basis, granted_at, revoked_at, record_version)
                VALUES (%s::uuid, %s::uuid, 'feedback_learning', 'user_explicit', now() - interval '1 hour', now(), 2)
                ON CONFLICT (tenant_id, owner_user_id, recipient) DO UPDATE SET revoked_at = now(), record_version = agent.memory_consents.record_version + 1
                """,
                (tenant["tenantId"], tenant["userId"]),
            )
            res_revoked = PostgresFeedbackPort(ac, require_consent=False).resolve(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert res_revoked.preferences == {}
            assert res_revoked.exclusions == []
            assert res_revoked.feedback_version == 0
    finally:
        api_db.close()
        relay_db.close()


def test_camp_c_audit_b_revoked_release_superseded_stale_spend_and_approval_binding(
    pg: PgEnv, tenant: dict[str, str]
) -> None:
    """B-P0/B-P1: REVOKED releases reservation; cleared active_task_id fails closed; stale task settles spend; expired/mismatched approvals & empty provider fail closed."""
    import hashlib
    import json

    from aiagent_core import control
    from aiagent_domain import uuid7
    from aiagent_runtime.adapter import SegmentOutcome
    from aiagent_runtime.worker import RuntimeWorker

    rt_db = Database(pg.dsn["runtime"], max_size=4)
    relay_db = Database(pg.dsn["relay"], max_size=4)
    tg_db = Database(pg.dsn["tool_gateway"], max_size=4)
    mg_db = Database(pg.dsn["model_gateway"], max_size=4)
    try:
        with relay_db.tx() as c:
            store = PostgresPersistentGoalStore(c)
            goal = store.create_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                objective="Steer and approval binding audit test",
                budget_micro_usd=100_000,
                cycle_budget_micro_usd=15_000,
                allowed_tools=["web.search", "web.external_send"],
                allowed_providers=["google", "web"],
                approval_boundary={"readOnly": True, "requireApprovalFor": ["external_send"]},
            )
            goal_id = goal["id"]
            c.execute(
                "UPDATE agent.persistent_goals SET next_eval_at = now() - interval '1 second' WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )
            decs = evaluate_due_goals_tx(c, worker_id="w-audit-b", now=datetime.now(UTC), batch=50)
            goal_decs = [d for d in decs if d["goal_id"] == goal_id]
            assert len(goal_decs) == 1
            task_id = str(goal_decs[0]["task_id"])
            run_row = c.execute(
                "SELECT id::text FROM agent.runs WHERE tenant_id = %s::uuid AND task_id = %s::uuid",
                (tenant["tenantId"], task_id),
            ).fetchone()
            assert run_row is not None
            run_id = str(run_row["id"])

        claim = control.claim_run(rt_db, tenant["tenantId"], run_id, "w-audit-rt", lease_s=60.0)
        control.mark_running(rt_db, claim)
        worker = RuntimeWorker(rt_db, None, worker_id="w-audit-rt")  # type: ignore[arg-type]

        # 1. Empty provider fails closed when allowed_providers is non-empty
        ok_empty_prov, r_empty_prov = worker._verify_persistent_goal_authority(claim, provider_name="")
        assert ok_empty_prov is False
        assert r_empty_prov == "PERSISTENT_GOAL_PROVIDER_NOT_ALLOWED:unknown"

        # 2. Approval binding: expired approval & mismatched args rejected; valid matching approval accepted
        good_args = {"to": "alice@example.com"}
        good_sha = hashlib.sha256(
            json.dumps({"tool": "web.external_send", "args": good_args}, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest()
        ti_exp = uuid7()
        ti_ok = uuid7()
        with tg_db.tx(tenant=tenant["tenantId"]) as tc:
            tc.execute(
                "INSERT INTO agent.tool_intents (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s,%s,%s,%s,'web.external_send','k-exp',%s,'{}'::jsonb,'external_irreversible',1,'PENDING_APPROVAL')",
                (tenant["tenantId"], ti_exp, task_id, run_id, good_sha),
            )
            tc.execute(
                "INSERT INTO agent.approval_records (tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id, tool_key, request_sha256, goal_revision, safe_summary, decision_code, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,'web.external_send',%s,1,'expired','APPROVED', now() - interval '10 minutes')",
                (tenant["tenantId"], uuid7(), ti_exp, task_id, run_id, tenant["userId"], good_sha),
            )
        # Expired approval must be rejected
        ok_exp, _ = worker._verify_persistent_goal_authority(claim, tool_name="web.external_send", tool_args=good_args)
        assert ok_exp is False

        with tg_db.tx(tenant=tenant["tenantId"]) as tc:
            tc.execute(
                "INSERT INTO agent.tool_intents (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s,%s,%s,%s,'web.external_send','k-ok',%s,'{}'::jsonb,'external_irreversible',1,'PENDING_APPROVAL')",
                (tenant["tenantId"], ti_ok, task_id, run_id, good_sha),
            )
            tc.execute(
                "INSERT INTO agent.approval_records (tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id, tool_key, request_sha256, goal_revision, safe_summary, decision_code, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,'web.external_send',%s,1,'valid','APPROVED', now() + interval '10 minutes')",
                (tenant["tenantId"], uuid7(), ti_ok, task_id, run_id, tenant["userId"], good_sha),
            )
        # Different args (replay attempt) must be rejected; matching args accepted
        ok_replay, _ = worker._verify_persistent_goal_authority(
            claim, tool_name="web.external_send", tool_args={"to": "evil@example.com"}
        )
        assert ok_replay is False
        ok_match, _ = worker._verify_persistent_goal_authority(
            claim, tool_name="web.external_send", tool_args=good_args
        )
        assert ok_match is True

        # 3. Pre-execution REVOKED outcome (e.g. revision mismatch after steer) releases active_task_id and reserved_micro_usd
        with relay_db.tx() as c:
            PostgresPersistentGoalStore(c).steer_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
                expected_revision=1,
                objective="Steered objective",
            )
        fin_res = worker._finish(claim, SegmentOutcome("REVOKED", detail="PERSISTENT_GOAL_REVISION_MISMATCH"))
        assert fin_res == "CANCELLED"
        with relay_db.tx() as c:
            g_after = PostgresPersistentGoalStore(c).get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_after is not None
            assert g_after["active_task_id"] is None
            assert int(g_after["reserved_micro_usd"]) == 0

        # 4. Pre-finalization authority check fails closed (PERSISTENT_GOAL_SUPERSEDED) when active_task_id is cleared
        from aiagent_runtime.planner_store import load_goal_spec

        loaded_spec = load_goal_spec(rt_db, tenant["tenantId"], task_id, claim.goal_revision)
        assert loaded_spec is not None
        with relay_db.tx() as c:
            # Reset revision back to 1 so only active_task_id=NULL triggers superseded check
            c.execute(
                "UPDATE agent.persistent_goals SET revision = 1 WHERE tenant_id = %s::uuid AND id = %s::uuid",
                (tenant["tenantId"], goal_id),
            )
        ok_sup, r_sup = worker._verify_persistent_goal_authority(claim, goal_spec=loaded_spec)
        assert ok_sup is False
        assert r_sup == "PERSISTENT_GOAL_SUPERSEDED"

        # 5. Stale task binding still settles actual spend into spent_micro_usd & daily_spent_micro_usd
        with mg_db.tx(tenant=tenant["tenantId"]) as mc:
            mc.execute(
                "INSERT INTO agent.cost_usage_records ("
                " tenant_id, id, task_id, run_id, usage_key, metering_kind_code, usage_kind,"
                " input_units, output_units, estimated_cost_micro_usd)"
                " VALUES (%s,%s,%s,%s,%s,'llm.tokens','MEASURED',100,50,1234)",
                (tenant["tenantId"], uuid7(), task_id, run_id, f"usage:{task_id}:stale"),
            )
        stale_res = worker._settle_persistent_goal_verified(
            tenant_id=tenant["tenantId"],
            goal_id=goal_id,
            task_id=task_id,
            run_id=run_id,
        )
        assert stale_res == "STALE"
        with relay_db.tx() as c:
            g_spent = PostgresPersistentGoalStore(c).get_goal(
                tenant_id=tenant["tenantId"],
                owner_user_id=tenant["userId"],
                workspace_id=tenant["workspaceId"],
                goal_id=goal_id,
            )
            assert g_spent is not None
            assert int(g_spent["spent_micro_usd"]) >= 1234
            assert int(g_spent["daily_spent_micro_usd"]) >= 1234
            assert int(g_spent["completed_cycles"]) == 0
    finally:
        rt_db.close()
        relay_db.close()
        tg_db.close()
        mg_db.close()
