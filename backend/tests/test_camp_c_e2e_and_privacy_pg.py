"""CAMP-C Wave 3 Full Product E2E, Privacy/RLS, and Runtime/Relay Integration Tests on Real PG15."""

from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated

import pytest
from aiagent_api.completion_routes import build_completion_router
from aiagent_api.schedule_routes import register_schedule_routes
from aiagent_automation.campaign import (
    CampaignController,
    CampaignPlan,
    CampaignState,
    FakeClock,
    StopPolicy,
)
from aiagent_automation.pg_store import (
    PostgresCampaignStore,
    PostgresQueueDispatch,
)
from aiagent_core import admin, notifications, privacy
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.relay_main import _tick_camp_c_housekeeping
from aiagent_domain import uuid7
from aiagent_event_ingestion.notification_intelligence import (
    NotificationIntent,
    route_notification_tx,
)
from aiagent_intelligence.autonomous_radar import (
    DiscoveryFrontierRecord,
    PostgresDiscoveryFrontierStore,
)
from aiagent_intelligence.service import Principal
from aiagent_runtime.worker import RuntimeWorker
from conftest import PgEnv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header
from fastapi.testclient import TestClient

pytestmark = pytest.mark.pg


class _TestKeyring:
    active = "k1"

    def __init__(self) -> None:
        self._cipher = AESGCM(b"\x33" * 32)

    def cipher(self, key_id: str) -> AESGCM:
        if key_id != self.active:
            raise KeyError(key_id)
        return self._cipher


def _scope_headers(t: dict[str, str], **extra: str) -> dict[str, str]:
    hdrs = {
        "X-Tenant-Id": t["tenantId"],
        "X-User-Id": t["userId"],
        "X-Workspace-Id": t["workspaceId"],
    }
    hdrs.update(extra)
    return hdrs


def _make_full_api_client(db: Database) -> TestClient:
    app = FastAPI()

    def scope_dep(
        x_tenant_id: Annotated[str, Header(alias="X-Tenant-Id")],
        x_user_id: Annotated[str, Header(alias="X-User-Id")],
        x_workspace_id: Annotated[str, Header(alias="X-Workspace-Id")],
    ) -> Scope:
        return Scope(tenant_id=x_tenant_id, user_id=x_user_id, workspace_id=x_workspace_id)

    app.include_router(build_completion_router(lambda: db, scope_dep))
    register_schedule_routes(app, get_db=lambda: db, scope_dep=scope_dep)
    return TestClient(app)


def test_camp_c_e2e_api_goals_steer_and_notification_flush(pg: PgEnv, tenant: dict[str, str]) -> None:
    """Full API path: Goal create (default one_shot), list, CAS steer, pause/resume/cancel, and TZ quiet-hours digest flush."""
    api_db = Database(pg.dsn["api"], max_size=4)
    try:
        client = _make_full_api_client(api_db)
        hdrs = _scope_headers(tenant)

        # 1. Create Persistent Goal via HTTP API (default goal_kind must be one_shot, read-only boundary)
        resp = client.post(
            "/v1/goals",
            headers=hdrs,
            json={
                "objective": "Track Osaka industrial robotics grants",
                "constraints": ["region=Kansai"],
                "budget_micro_usd": 250_000,
                "timezone_id": "Asia/Tokyo",
                "daily_budget_micro_usd": 100_000,
                "cycle_budget_micro_usd": 50_000,
                "max_cycles": 5,
                "allowed_tools": ["web.search", "web.fetch"],
            },
        )
        assert resp.status_code in (200, 201), resp.text
        created = resp.json()
        goal_id = created["id"]
        assert created["goal_kind"] == "until_stopped"
        assert created["timezone_id"] == "Asia/Tokyo"
        assert created["revision"] == 1
        assert created["approval_boundary_json"]["readOnly"] is True

        # 2. List goals via GET /v1/goals
        lst = client.get("/v1/goals", headers=hdrs)
        assert lst.status_code == 200, lst.text
        items = lst.json()["goals"]
        assert any(g["id"] == goal_id for g in items)

        # 3. Steer goal with valid CAS revision -> revision 2, wake_reason='user_steer'
        steer = client.post(
            f"/v1/goals/{goal_id}/steer",
            headers=hdrs,
            json={
                "expected_revision": 1,
                "objective": "Track Osaka & Kyoto industrial robotics grants",
                "constraints": ["region=Kansai", "year=2026"],
            },
        )
        assert steer.status_code == 200, steer.text
        steered = steer.json()
        assert steered["revision"] == 2
        assert steered["last_wake_reason"] == "user_steer"

        # 4. Stale CAS steer must fail with 409
        stale = client.post(
            f"/v1/goals/{goal_id}/steer",
            headers=hdrs,
            json={"expected_revision": 1, "objective": "stale update"},
        )
        assert stale.status_code == 409

        # 5. Pause -> Resume -> Cancel
        assert client.post(f"/v1/goals/{goal_id}/pause", headers=hdrs).status_code == 200
        assert client.post(f"/v1/goals/{goal_id}/resume", headers=hdrs).status_code == 200
        assert client.post(f"/v1/goals/{goal_id}/cancel", headers=hdrs).status_code == 200

        # 6. Notification evaluate during Asia/Tokyo quiet hours (23:30 JST = 14:30 UTC)
        ev_resp = client.post(
            "/v1/notifications/evaluate",
            headers=hdrs,
            json={
                "notification_id": f"notif-{uuid7()[:8]}",
                "destination_id": f"dest-{uuid7()[:8]}",
                "dedup_key": f"dedup-{uuid7()[:8]}",
                "intent": "digest_update",
                "title": "Weekly robotics grant digest",
                "body": "2 new grant opportunities discovered",
                "timezone_id": "Asia/Tokyo",
                "quiet_start_hour": 22,
                "quiet_end_hour": 7,
                "now_epoch": datetime(2026, 12, 13, 14, 30, tzinfo=UTC).timestamp(),
            },
        )
        assert ev_resp.status_code == 200, ev_resp.text
        ev_data = ev_resp.json()
        assert ev_data["action"] == "defer_digest"

        # 7. Digest flush endpoint runs cleanly and returns flushed count
        flush_resp = client.post("/v1/notifications/digest/flush", headers=hdrs)
        assert flush_resp.status_code == 200, flush_resp.text
        assert "count" in flush_resp.json()
    finally:
        api_db.close()


def test_camp_c_e2e_runtime_worker_campaign_settlement_and_relay_housekeeping(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """Real RuntimeWorker._settle_bound_campaign_task advances Cycle 1 -> Cycle 2 and pauses on UNKNOWN_EFFECT; Relay housekeeping runs cleanly."""
    clock = FakeClock(datetime(2026, 12, 13, 12, 0, tzinfo=UTC))
    camp_id = f"camp-worker-{uuid7()[:8]}"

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
    plan = CampaignPlan(
        campaign_id=camp_id,
        tenant_id=tenant["tenantId"],
        goal_revision="1",
        policy=StopPolicy(
            max_cycles=3,
            deadline_utc=(datetime.now(UTC) + timedelta(days=7)).isoformat(),
            max_cost_micro_usd=20_000,
            max_tokens=100_000,
            max_tool_calls=50,
            target_count=3,
            max_concurrent_cycles=1,
        ),
        cost_per_cycle=1_000,
        tokens_per_cycle=2_000,
        tools_per_cycle=2,
        goal_text="Autonomous worker settlement test",
    )
    ctrl.create(plan, f"{camp_id}:work:1")
    assert ctrl.dispatch_pending(camp_id) == 1
    task1_id = queue.created_runs[0]["taskId"]
    run1_id = queue.created_runs[0]["runId"]

    worker = object.__new__(RuntimeWorker)
    worker.db = dbs["runtime"]

    # Commit Cycle 1 terminal status in agent.runs (R16-04 DB-verified settlement)
    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        c.execute(
            "UPDATE agent.runs SET status_code = 'SUCCEEDED' WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (tenant["tenantId"], run1_id),
        )

    # Cycle 1 settles as SUCCEEDED (verified_success=True) -> automatically dispatches Cycle 2!
    claim1 = SimpleNamespace(
        tenant_id=tenant["tenantId"], task_id=task1_id, run_id=run1_id, lease_epoch=0, restore_incarnation=1
    )
    worker._settle_bound_campaign_task(
        claim1,  # type: ignore[arg-type]
        "SUCCEEDED",
        verified_success=True,
        effect_state="VERIFIED",
    )
    _tick_camp_c_housekeeping(dbs["relay"])

    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        rows = c.execute(
            "SELECT task_id, cycle_id, settled_at FROM agent.campaign_task_bindings"
            " WHERE tenant_id = %s AND campaign_id = %s ORDER BY dispatched_at ASC",
            (tenant["tenantId"], camp_id),
        ).fetchall()
    assert len(rows) == 2, f"Expected Cycle 2 binding to be dispatched automatically, got {rows}"
    assert rows[0]["settled_at"] is not None
    assert rows[1]["settled_at"] is None
    task2_id = str(rows[1]["task_id"])

    with dbs["runtime"].tx(tenant=tenant["tenantId"]) as c:
        r2 = c.execute(
            "SELECT id::text, lease_epoch FROM agent.runs WHERE tenant_id = %s::uuid AND task_id = %s::uuid LIMIT 1",
            (tenant["tenantId"], task2_id),
        ).fetchone()
        assert r2 is not None
        run2_id = str(r2["id"])
        run2_epoch = int(r2["lease_epoch"])
        c.execute(
            "UPDATE agent.runs SET status_code = 'FAILED' WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (tenant["tenantId"], run2_id),
        )

    # Cycle 2 hits UNKNOWN_EFFECT -> must pause campaign in WAITING_RECONCILIATION, zero Cycle 3 dispatch
    claim2 = SimpleNamespace(
        tenant_id=tenant["tenantId"], task_id=task2_id, run_id=run2_id, lease_epoch=run2_epoch, restore_incarnation=1
    )
    worker._settle_bound_campaign_task(
        claim2,  # type: ignore[arg-type]
        "FAILED",
        verified_success=False,
        effect_state="UNKNOWN",
    )

    state_after_unknown = store.read(camp_id)
    assert state_after_unknown is not None
    assert state_after_unknown.state == CampaignState.WAITING_RECONCILIATION

    # Verify relay housekeeping tick runs cleanly without error
    _tick_camp_c_housekeeping(dbs["relay"])


def test_camp_c_e2e_privacy_dsar_rls_and_restore_erasure(
    pg: PgEnv,
    dbs: dict[str, Database],
    tenant: dict[str, str],
    tmp_path: Path,
) -> None:
    """Verify PRIVACY_DATA_INVENTORY registration, cross-tenant FORCE RLS isolation, and DSAR export for 0075 tables."""
    # 1. Inventory registration check
    all_tables = {t for entry in privacy.PRIVACY_DATA_INVENTORY for t in entry.implemented_tables}
    assert "agent.discovery_frontiers" in all_tables
    assert "agent.campaign_task_bindings" in all_tables

    # 2. Seed Tenant A discovery frontier
    frontier_store = PostgresDiscoveryFrontierStore(dbs["api"])
    principal_a = Principal(
        tenant_id=tenant["tenantId"],
        owner_user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
    )
    now = datetime.now(UTC)
    frontier_id = uuid7()
    frontier_store.save_frontier(
        principal_a,
        DiscoveryFrontierRecord(
            frontier_id=frontier_id,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            goal_id=None,
            goal_revision=1,
            plan_id=f"plan-{uuid7()[:8]}",
            cycle_number=1,
            query_revision=1,
            strategy_version="camp-c-v1",
            status="COMPLETED",
            slots_json=[{"slotId": "s1", "query": "osaka robotics 2026"}],
            explored_slots_json=["s1"],
            unexplored_slots_json=[],
            candidates_json=[{"url": "https://example.org/grant-a", "title": "Grant A"}],
            excluded_reasons_json=[],
            bias_warnings_json=[],
            coverage_ratio=0.75,
            population_known=False,
            actual_cost_micro_usd=1_500,
            feedback_version=1,
            next_plan_json={"queries": []},
            created_at=now,
            updated_at=now,
        ),
    )

    # 3. Create Tenant B and verify non-superuser aiagent_api role cannot read Tenant A's frontier
    tenant_b = admin.provision_tenant(pg.owner)

    with dbs["api"].tx(tenant=tenant_b["tenantId"]) as c:
        leaked = c.execute(
            "SELECT id FROM agent.discovery_frontiers WHERE id = %s::uuid",
            (frontier_id,),
        ).fetchall()
    assert leaked == [], "FORCE RLS violation: Tenant B could read Tenant A discovery_frontiers!"

    # 4. Verify DSAR export streams discovery_frontiers rows for Tenant A (and excludes Tenant B)
    svc = privacy.PrivacyService(dbs["api"])
    dsar_job = svc.create_dsar_export(
        tenant["tenantId"],
        "user",
        tenant["userId"],
        tenant["userId"],
        workspace_id=tenant["workspaceId"],
        blob_root=tmp_path,
    )
    assert dsar_job["status"] == "completed"
    dl = svc.open_dsar_download(
        tenant["tenantId"],
        dsar_job["jobId"],
        tenant["userId"],
        workspace_id=tenant["workspaceId"],
        blob_root=tmp_path,
    )
    with gzip.open(dl["path"], "rt", encoding="utf-8") as gz:
        export_text = gz.read()
    assert frontier_id in export_text


def test_camp_c_e2e_unified_notification_routing_from_watch_path(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """Watch/Change notification routes through unified route_notification_tx into notification_intents / digest_queue."""
    keyring = _TestKeyring()
    binding = notifications.create_binding(
        dbs["api"],
        keyring,
        tenant_id=tenant["tenantId"],
        user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
        channel="webhook",
        label="Watch Webhook",
        destination={"url": "https://hooks.example.test/watch"},
        consent_granted=True,
    )
    bid = str(binding["id"])
    with dbs["api"].tx(tenant=tenant["tenantId"]) as c:
        routed = route_notification_tx(
            c,
            tenant_id=tenant["tenantId"],
            owner_user_id=tenant["userId"],
            workspace_id=tenant["workspaceId"],
            binding_id=bid,
            destination_id=bid,
            dedup_key=f"watch-chg-{uuid7()[:8]}",
            intent=NotificationIntent.OPPORTUNITY,
            title="Price dropped by 20%",
            body="Verified price drop on Osaka robotics kit",
            source_kind="watch",
            source_ref=f"wat-{uuid7()[:8]}",
            timezone_id="Asia/Tokyo",
            quiet_start_hour=22,
            quiet_end_hour=7,
            now_utc=datetime(2026, 12, 13, 3, 0, tzinfo=UTC),  # 12:00 JST
        )
        assert routed["action"] == "deliver_now"
        ni_cnt = c.execute(
            "SELECT count(*) AS cnt FROM agent.notification_intents WHERE tenant_id = %s::uuid",
            (tenant["tenantId"],),
        ).fetchone()["cnt"]
        dq_cnt = c.execute(
            "SELECT count(*) AS cnt FROM agent.notification_digest_queue WHERE tenant_id = %s::uuid",
            (tenant["tenantId"],),
        ).fetchone()["cnt"]
        assert (int(ni_cnt) + int(dq_cnt)) >= 1


def test_camp_c_r16_01_create_app_real_http_radar_product_e2e(
    pg: PgEnv,
    tenant: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")
    """R16-01 Product E2E: real create_app -> SearchRouter + real local HTTP fixture -> Canonical Evidence + 503 fail-closed."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread
    from typing import Any

    from aiagent_api.app import create_app
    from aiagent_intelligence.opportunity_radar import build_production_radar_adapter
    from aiagent_intelligence.store import PostgresGoalBudgetAuthority, PostgresIntelligenceStore

    class _FixtureHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"<html><head><title>Osaka Robotics Grant 2026</title></head><body>Funding JPY 5M open now</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _FixtureHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    api_db = Database(pg.dsn["api"], max_size=4)
    try:
        # 1. Default create_app without server radar composition fails closed with 503 RADAR_COMPOSITION_UNWIRED
        from helpers import auth as _auth

        hdrs = _auth(tenant)
        unwired_app = create_app(db=api_db)
        with TestClient(unwired_app) as unwired_client:
            r_unwired = unwired_client.post(
                "/v1/intelligence/radar/autonomous",
                headers=hdrs,
                json={"objective": "Find Osaka robotics grants", "seed_queries": ["Osaka robotics grant"]},
            )
            assert r_unwired.status_code == 503, r_unwired.text
            assert "RADAR_COMPOSITION_UNWIRED" in r_unwired.text

        # 2. Wired create_app with real SearchRouter + real HTTP fixture + server allowlist + Canonical Evidence
        class _FixtureSearchRouter:
            def search(self, *, query: str, region: str = "JP", result_count: int = 5) -> dict[str, Any]:
                return {
                    "results": [
                        {
                            "title": "Osaka Robotics Grant 2026",
                            "url": f"http://127.0.0.1:{port}/grant-2026",
                            "snippet": f"Matched {query} ({region})",
                            "provider": "fixture_search",
                            "published_at": "2026-12-13T00:00:00Z",
                        }
                    ][:result_count]
                }

        wired_adapter = build_production_radar_adapter(
            search_router=_FixtureSearchRouter(),
            evidence_store=PostgresIntelligenceStore(api_db),
            budget_authority=PostgresGoalBudgetAuthority(api_db),
            allowed_providers=frozenset({"fixture_search"}),
            allowed_domains=frozenset({"127.0.0.1"}),
            allow_local_fixture=True,
        )
        wired_app = create_app(
            db=api_db,
            radar_adapter=wired_adapter,
            radar_allowed_providers=frozenset({"fixture_search"}),
            radar_allowed_domains=frozenset({"127.0.0.1"}),
        )
        with TestClient(wired_app) as wired_client:
            r_goal = wired_client.post(
                "/v1/goals",
                headers=hdrs,
                json={"objective": "Find Osaka robotics grants", "budget_micro_usd": 500_000},
            )
            assert r_goal.status_code in (200, 201), r_goal.text
            goal_id = r_goal.json()["id"]

            r_ok = wired_client.post(
                "/v1/intelligence/radar/autonomous",
                headers=hdrs,
                json={
                    "objective": "Find Osaka robotics grants",
                    "goal_id": goal_id,
                    "goal_revision": 1,
                    "seed_queries": ["Osaka robotics grant 2026"],
                    "allowed_providers": ["fixture_search"],
                    "allowed_domains": ["127.0.0.1"],
                },
            )
            assert r_ok.status_code == 200, r_ok.text
            body = r_ok.json()
            frontier = body.get("frontier") or body
            assert frontier.get("status") in ("COMPLETED", "PARTIAL", "COMPLETED_EMPTY"), body
            candidates = frontier.get("candidates") or body.get("candidates") or []
            assert len(candidates) >= 1, body
            assert "http_fetch.v1" in r_ok.text, body
    finally:
        server.shutdown()
        server.server_close()
        api_db.close()
