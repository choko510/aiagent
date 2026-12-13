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
                allowed_providers=["google"],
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
