"""Wave 4 AI-07 (Watch / Event / Notification) local fixture & unit acceptance tests (AUT-T01..AUT-T05).

These tests execute without external credentials or Docker PG (using real local HTTP fixtures,
SubprocessWebExtractionWorker, InMemoryChangeStore, InMemoryEventIngestionStore, ResourceGovernor,
and FastAPI TestClient). Live PostgreSQL + relay tests live in `test_watch_event_live_pg.py` (@pytest.mark.pg).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import http.server
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_api.change_routes import build_change_router
from aiagent_automation.change_adapters import DefaultObservationProjectionAdapter
from aiagent_automation.change_intelligence import (
    ArticleValue,
    ChangePolicy,
    ChangeSeriesKey,
    ChangeSnapshot,
    FieldObservation,
    MoneyValue,
    evaluate_change,
)
from aiagent_automation.change_store import InMemoryChangeStore, WatchRegistration
from aiagent_automation.watch import (
    DailyWatch,
    due_watch_slots,
    next_watch_run,
    normalize_watch_source_config,
)
from aiagent_automation.watch_runner import (
    WatchRunner,
    WexWatchObservationCollector,
    build_default_watch_collector,
)
from aiagent_core import notifications, relay_main
from aiagent_core.resources import (
    CgroupSnapshot,
    ProcessResourceSnapshot,
    ResourceGovernor,
    ResourceProfile,
    ResourceSnapshot,
)
from aiagent_event_ingestion import (
    EventIngestionService,
    EventWorkerSupervisor,
    InMemoryEventIngestionStore,
    sign_github_body,
)
from aiagent_web_extraction import to_canonical_observation_snapshot
from aiagent_web_extraction.adapters import from_http_fetch_response
from aiagent_web_extraction.service import InMemoryWebArtifactStore, OwnerPrincipal, WebExtractionService
from aiagent_web_extraction.worker import SubprocessWebExtractionWorker
from fastapi import FastAPI
from fastapi.testclient import TestClient

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
TENANT_ID = "01980000-0000-7000-8000-000000000001"
USER_ID = "01980000-0000-7000-8000-000000000002"
WS_ID = "01980000-0000-7000-8000-000000000003"
WATCH_ID = "01980000-0000-7000-8000-000000000004"
BINDING_ID = "01980000-0000-7000-8000-000000000010"
NOTIF_ID = "01980000-0000-7000-8000-000000000020"


def _pressure_governor(level: str = "DRAINING") -> ResourceGovernor:
    prof = ResourceProfile(
        name="development-4g",
        total_ram_mib=4096,
        os_vm_reserve_mib=512,
        db_reserve_mib=1024,
        control_plane_reserve_mib=1024,
        runtime_workers=1,
        runtime_memory_mib=768,
        cell_headroom_mib=768,
        worker_concurrency=2,
        optional_workers_default=True,
        db_pools={"api": 4, "relay": 2},
        class_limits=ResourceGovernor().profile.class_limits,
        sustained_samples=1,
    )
    ratio = 0.90 if level == "DRAINING" else (0.98 if level == "EMERGENCY_STOP" else 0.30)
    total = 1000 * 1024 * 1024
    snap = ResourceSnapshot(
        captured_at_epoch=1.0,
        cgroup=CgroupSnapshot(available=False, version="unavailable"),
        process=ProcessResourceSnapshot(pid=1, rss_bytes=int(total * ratio)),
        host_mem_total_bytes=total,
        host_mem_available_bytes=int(total * (1.0 - ratio)),
        memory_source="proc_meminfo",
    )
    return ResourceGovernor(prof, snapshot_provider=lambda: snap)


@contextlib.contextmanager
def _local_http_server(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> Iterator[tuple[str, int]]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = srv.server_address
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield str(host), int(port)
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


# --------------------------------------------------------------------------- AUT-01 / Watch schedule & catchup


def test_aut_01_bounded_catchup_deadline_and_nl_spec_normalization() -> None:
    dw = DailyWatch(
        watch_id="w-catch",
        tenant_id=TENANT_ID,
        revision=1,
        timezone_id="Asia/Tokyo",
        local_hour=9,
        local_minute=0,
        start_utc="2026-11-25T00:00:00Z",
        max_occurrences=10,
    )
    now = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)  # 11:00 JST (2h after 09:00 JST)

    # skip policy: missed beyond grace -> []
    assert due_watch_slots(dw, now, catchup_policy="skip", grace_seconds=60) == []
    # skip policy within grace -> fires 1
    assert (
        len(due_watch_slots(dw, datetime(2026, 12, 1, 0, 0, 30, tzinfo=UTC), catchup_policy="skip", grace_seconds=60))
        == 1
    )
    # latest policy -> 1 newest slot only
    latest = due_watch_slots(dw, now, catchup_policy="latest")
    assert len(latest) == 1
    assert latest[0] == datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    # all_bounded -> strictly capped by max_catchup
    bounded = due_watch_slots(dw, now, catchup_policy="all_bounded", max_catchup=3)
    assert len(bounded) == 3
    assert bounded[-1] == datetime(2026, 12, 1, 0, 0, tzinfo=UTC)

    # Expired watch produces no due slots and nextRunUtc=None
    expired = datetime(2026, 11, 30, 0, 0, tzinfo=UTC)
    assert due_watch_slots(dw, now, expires_at=expired) == []
    assert next_watch_run(dw, now, expires_at=expired) is None

    # Interval cadence + next_watch_run
    nxt_iv = next_watch_run(dw, datetime(2026, 11, 25, 0, 10, tzinfo=UTC), interval_minutes=30)
    assert nxt_iv == datetime(2026, 11, 25, 0, 30, tzinfo=UTC)

    # Ambiguous NL spec without structured policy/URL -> needs_confirmation, manual price stays unverified
    cfg = normalize_watch_source_config(
        {"naturalLanguageSpec": "安くなったら通知して", "manualPrice": 12000},
        target_url="https://shop.example/item",
        change_policy={},
        binding_ids=[BINDING_ID],
        auto_dispatch_enabled=False,
    )
    assert cfg["conditionStatus"] == "needs_confirmation"
    assert cfg["manualReferenceUnverified"] is True


# --------------------------------------------------------------------------- AUT-T01: Local Web fixture -> WEX -> Baseline -> 1 Notification


def test_aut_t01_local_web_fixture_wex_collector_and_change_evaluation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_WEB_FETCH_ALLOW_PRIVATE", "127.0.0.1")

    state: dict[str, Any] = {
        "mode": "ok",
        "price": "45,000",
        "pub": "2026-12-01T08:00:00Z",
    }

    class FixtureHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if state["mode"] == "error_503":
                self.send_response(503)
                self.end_headers()
                return
            if state["mode"] == "not_modified":
                self.send_response(304)
                self.end_headers()
                return
            if state["mode"] == "missing_price":
                html = "<html><head><title>Notice</title></head><body><p>Maintenance</p></body></html>"
            else:
                html = (
                    "<html><head>"
                    "<title>Widget X</title>"
                    f'<meta property="article:published_time" content="{state["pub"]}" />'
                    "</head><body>"
                    '<div class="ad-banner">Ad 99999</div>'
                    f'<div class="item-price">{state["price"]}円 (税込)</div>'
                    "</body></html>"
                )
            raw = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    with _local_http_server(FixtureHandler) as (host, port):
        url = f"http://{host}:{port}/item"
        collector, reason = build_default_watch_collector()
        assert collector is not None and reason == "OK"

        sent: list[dict[str, Any]] = []

        class _Sink:
            def emit(self, **kw: Any) -> dict[str, Any]:
                sent.append(kw)
                return {"id": f"n-{len(sent)}", "status": "QUEUED"}

        store = InMemoryChangeStore(outbox_sink=_Sink())
        store.register_watch(
            WatchRegistration(
                tenant_id=TENANT_ID,
                watch_id=WATCH_ID,
                owner_user_id=USER_ID,
                workspace_id=WS_ID,
                revision=1,
                active=True,
                target_url=url,
                notification_binding_ids=(BINDING_ID,),
                auto_dispatch_enabled=True,
            )
        )
        proj = DefaultObservationProjectionAdapter()
        watch_row = {
            "watch_id": WATCH_ID,
            "owner_user_id": USER_ID,
            "workspace_id": WS_ID,
            "revision": 1,
            "timezone_id": "UTC",
            "target_url": url,
            "source_config_json": {"currency": "JPY", "locale": "ja-JP", "region": "JP"},
            "extraction_spec_json": {"extractorRevision": "v1"},
            "change_policy_json": {"direction": "down", "minAbsDeltaMinorUnits": 500, "enabledKinds": ["price"]},
        }

        # 1. Initial seed at 45,000 JPY -> baseline seeded, 0 notifications
        obs1 = collector.collect(
            tenant_id=TENANT_ID, watch=watch_row, slot_iso=T0.isoformat(), task_id="t1", run_id="r1", now=T0
        )
        assert obs1 is not None and obs1["taskSucceeded"] is True
        snap1, pol1 = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=obs1,
            default_now=T0,
            provenance="SERVER_OBSERVATION",
        )
        assert snap1.provenance == "SERVER_OBSERVATION"
        assert snap1.status == "ok"
        assert any(isinstance(f.value, MoneyValue) and f.value.minor_units == 45000 for f in snap1.fields)
        r1 = store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap1,
            policy=pol1,
            now=T0,
            binding_ids=[BINDING_ID],
        )
        assert r1["decision"]["outcome"] == "seed"
        assert len(sent) == 0

        # 2. HTTP 503 failure -> unavailable, baseline preserved, 0 notifications
        state["mode"] = "error_503"
        t2 = T0 + timedelta(minutes=5)
        obs_fail = collector.collect(
            tenant_id=TENANT_ID, watch=watch_row, slot_iso=t2.isoformat(), task_id="t2", run_id="r2", now=t2
        )
        assert obs_fail is not None and obs_fail["status"] == "unavailable"
        snap_fail, pol_fail = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=obs_fail,
            default_now=t2,
            provenance="SERVER_OBSERVATION",
        )
        r_fail = store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap_fail,
            policy=pol_fail,
            now=t2,
            binding_ids=[BINDING_ID],
        )
        assert r_fail["decision"]["outcome"] == "unavailable"
        assert r_fail["decision"]["baselineUpdated"] is False
        assert len(sent) == 0

        # 3. Missing price field -> extraction_failed, baseline preserved, 0 notifications
        state["mode"] = "missing_price"
        t3 = T0 + timedelta(minutes=10)
        obs_miss = collector.collect(
            tenant_id=TENANT_ID, watch=watch_row, slot_iso=t3.isoformat(), task_id="t3", run_id="r3", now=t3
        )
        assert obs_miss is not None
        snap_miss, pol_miss = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=obs_miss,
            default_now=t3,
            provenance="SERVER_OBSERVATION",
        )
        r_miss = store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap_miss,
            policy=pol_miss,
            now=t3,
            binding_ids=[BINDING_ID],
        )
        assert r_miss["decision"]["outcome"] in ("unchanged", "extraction_failed")
        assert r_miss["decision"]["shouldNotify"] is False
        assert len(sent) == 0

        # 4. Real price drop 45,000 -> 40,000 JPY -> 1 notification!
        state["mode"] = "ok"
        state["price"] = "40,000"
        t4 = T0 + timedelta(minutes=15)
        obs_drop = collector.collect(
            tenant_id=TENANT_ID, watch=watch_row, slot_iso=t4.isoformat(), task_id="t4", run_id="r4", now=t4
        )
        assert obs_drop is not None
        snap_drop, pol_drop = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=obs_drop,
            default_now=t4,
            provenance="SERVER_OBSERVATION",
        )
        r_drop = store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap_drop,
            policy=pol_drop,
            now=t4,
            binding_ids=[BINDING_ID],
        )
        assert r_drop["decision"]["outcome"] == "changed"
        assert len(sent) == 1

        # 5. Stopped watch -> blocked, 0 additional notifications
        store.set_watch_active(TENANT_ID, WATCH_ID, False)
        state["price"] = "35,000"
        t5 = T0 + timedelta(minutes=20)
        obs_stop = collector.collect(
            tenant_id=TENANT_ID, watch=watch_row, slot_iso=t5.isoformat(), task_id="t5", run_id="r5", now=t5
        )
        assert obs_stop is not None
        snap_stop, pol_stop = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=obs_stop,
            default_now=t5,
            provenance="SERVER_OBSERVATION",
        )
        r_stop = store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap_stop,
            policy=pol_stop,
            now=t5,
            binding_ids=[BINDING_ID],
        )
        assert r_stop["decision"]["outcome"] == "blocked"
        assert len(sent) == 1


# --------------------------------------------------------------------------- AUT-T02: Event Ingress -> Supervisor -> 1 Task


def test_aut_t02_signed_webhook_event_supervisor_dedupe_and_rejections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_AUTO_WORKER", "1")
    monkeypatch.setenv(
        "AIAGENT_EVENT_INGESTION_SECRET_KEYS",
        json.dumps({"active": "e1", "keys": {"e1": (b"E" * 32).hex()}}),
    )

    store = InMemoryEventIngestionStore()
    svc = EventIngestionService(store)
    sup = EventWorkerSupervisor(store, process_role="relay", batch_size=10)
    sup.mark_started()

    class _FakeDb:
        def close(self) -> None:
            return None

    app = create_app(_FakeDb(), event_ingestion_service=svc)  # type: ignore[arg-type]
    # Override auth dependency by testing svc + routes directly via TestClient on event_routes
    from aiagent_api.event_routes import register_event_routes
    from aiagent_core.commands import Scope

    ev_app = FastAPI()
    register_event_routes(
        ev_app,
        get_db=lambda: _FakeDb(),  # type: ignore[arg-type,return-value]
        scope_dep=lambda: Scope(TENANT_ID, USER_ID, WS_ID),
        event_ingestion_service=svc,
        worker_supervisor_getter=lambda: sup,
    )
    client = TestClient(ev_app)
    del app

    c_res = client.post(
        "/v1/events/subscriptions",
        json={
            "provider": "github",
            "providerStableIdentity": "octo/aut-repo",
            "eventTypes": ["push"],
            "goalTemplate": "Summarize push event",
        },
    )
    assert c_res.status_code == 201
    sub_id = c_res.json()["subscription"]["subscriptionId"]
    sub_ref = c_res.json()["subscription"]["subscriptionRef"]
    secret = c_res.json()["signingSecret"]

    body = json.dumps({"ref": "refs/heads/main", "repository": {"full_name": "octo/aut-repo"}}).encode("utf-8")
    good_hdr = {
        "Content-Type": "application/json",
        "X-GitHub-Event": "push",
        "X-GitHub-Delivery": "aut-d1",
        "X-Hub-Signature-256": sign_github_body(secret, body),
    }

    # 1. Disabled subscription rejects signed webhook (409 SUBSCRIPTION_DISABLED)
    assert client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=good_hdr).status_code == 409

    # Enable subscription
    assert client.post(f"/v1/events/subscriptions/{sub_id}/enable").status_code == 200

    # 2. Invalid signature rejected (401)
    bad_hdr = {**good_hdr, "X-Hub-Signature-256": "sha256=" + "0" * 64}
    assert client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=bad_hdr).status_code == 401

    # 3. Expired timestamp rejected (401)
    old_hdr = {**good_hdr, "X-Webhook-Timestamp": "1000000000"}
    assert client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=old_hdr).status_code == 401

    # 4. Valid ingress + duplicate replay -> single Task
    r1 = client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=good_hdr)
    r2 = client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=good_hdr)
    assert r1.status_code == 202 and r1.json()["status"] == "accepted"
    assert r2.status_code == 202 and r2.json()["status"] == "duplicate"

    out1 = sup.run_poll_cycle()
    assert out1["processed"] == 1
    assert len(store.submitted_tasks) == 1

    # Simulated worker crash & new supervisor restart -> 0 extra tasks
    sup_restarted = EventWorkerSupervisor(store, process_role="relay", batch_size=10)
    out2 = sup_restarted.run_poll_cycle()
    assert out2["processed"] == 0
    assert len(store.submitted_tasks) == 1


# --------------------------------------------------------------------------- AUT-T03: Outbox Delivery, UNKNOWN, & Reconciliation


class _InMemNotifyConn:
    """Minimal transactional PG cursor mock for NotificationDeliveryWorker & reconcile_unknown_notification tests."""

    def __init__(self, state: dict[str, Any]) -> None:
        self.s = state

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _InMemNotifyRes:
        q = " ".join(sql.split())
        if q.startswith("SELECT restore_incarnation FROM agent.schema_control"):
            return _InMemNotifyRes([{"restore_incarnation": self.s["incarnation"]}])
        if q.startswith("SELECT now() AS n"):
            return _InMemNotifyRes([{"n": self.s["now"]}])
        if q.startswith("UPDATE agent.notification_intents i SET status='DELIVERY_UNKNOWN'"):
            return _InMemNotifyRes([])
        if q.startswith("SELECT DISTINCT i.tenant_id, i.binding_id FROM agent.notification_intents i"):
            rows = [
                {"tenant_id": it["tenant_id"], "binding_id": it["binding_id"]}
                for it in self.s["intents"].values()
                if it["status"] in ("QUEUED", "DEFERRED_QUIET_HOURS")
            ]
            return _InMemNotifyRes(rows)
        if q.startswith("SELECT b.* FROM agent.notification_bindings b"):
            return _InMemNotifyRes(list(self.s["bindings"].values()))
        if q.startswith("SELECT i.* FROM agent.notification_intents i"):
            rows = [it for it in self.s["intents"].values() if it["status"] in ("QUEUED", "DEFERRED_QUIET_HOURS")]
            return _InMemNotifyRes(rows)
        if q.startswith("UPDATE agent.notification_intents SET status='SENDING'"):
            attempt_count, lease_epoch, owner_ref, _, tid, iid = params
            it = self.s["intents"][(tid, iid)]
            it["status"] = "SENDING"
            it["attempt_count"] = attempt_count
            it["lease_epoch"] = lease_epoch
            it["lease_owner_ref"] = owner_ref
            it["lease_valid"] = True
            return _InMemNotifyRes([])
        if q.startswith("INSERT INTO agent.notification_attempts"):
            tid, aid, iid, bid, attempt_no, send_token, claimed_epoch = params
            self.s["attempts"].append(
                {
                    "id": aid,
                    "tenant_id": tid,
                    "intent_id": iid,
                    "binding_id": bid,
                    "attempt_no": attempt_no,
                    "send_token": send_token,
                    "claimed_lease_epoch": claimed_epoch,
                    "disposition": "NOT_STARTED",
                    "provider_receipt_ref": None,
                    "error_code": None,
                    "permit_issued_at": None,
                    "started_at": self.s["now"],
                    "finished_at": None,
                }
            )
            return _InMemNotifyRes([])
        if q.startswith(
            "SELECT binding_version, consent_granted, consent_version, opted_out_at, revoked_at FROM agent.notification_bindings"
        ):
            tid, bid = params[0], params[1]
            b = self.s["bindings"].get((tid, bid))
            return _InMemNotifyRes([b] if b else [])
        if q.startswith("SELECT owner_user_id, workspace_id, binding_id"):
            tid, iid = params
            it = self.s["intents"].get((tid, iid))
            return _InMemNotifyRes([it] if it else [])
        if q.startswith("UPDATE agent.notification_attempts SET request_path_sha256="):
            return _InMemNotifyRes([{"id": params[2]}])
        if q.startswith("UPDATE agent.notification_intents SET status='PROVIDER_ACCEPTED', provider_receipt_ref=%s"):
            if len(params) == 4:
                receipt_ref, tid, iid, epoch = params
                it = self.s["intents"][(tid, iid)]
                if it["lease_epoch"] != epoch or it["status"] != "SENDING":
                    return _InMemNotifyRes([])
            else:
                receipt_ref, tid, iid = params
                it = self.s["intents"][(tid, iid)]
            it["status"] = "PROVIDER_ACCEPTED"
            it["provider_receipt_ref"] = receipt_ref
            it["delivered_at"] = self.s["now"]
            it["last_error_code"] = None
            return _InMemNotifyRes([it])
        if q.startswith("UPDATE agent.notification_intents SET status=%s, last_error_code=%s"):
            status, err_code, tid, iid, epoch = params
            it = self.s["intents"][(tid, iid)]
            if it["lease_epoch"] != epoch or it["status"] != "SENDING":
                return _InMemNotifyRes([])
            it["status"] = status
            it["last_error_code"] = err_code
            return _InMemNotifyRes([it])
        if q.startswith("UPDATE agent.notification_intents SET status='FAILED'"):
            err_code, tid, iid = params
            it = self.s["intents"][(tid, iid)]
            it["status"] = "FAILED"
            it["last_error_code"] = err_code
            return _InMemNotifyRes([it])
        if q.startswith("UPDATE agent.notification_intents SET status='QUEUED', binding_version="):
            bver, cver, tid, iid = params
            it = self.s["intents"][(tid, iid)]
            it["status"] = "QUEUED"
            it["binding_version"] = bver
            it["consent_version"] = cver
            it["last_error_code"] = None
            return _InMemNotifyRes([it])
        if q.startswith("UPDATE agent.notification_attempts SET disposition='PROVIDER_ACCEPTED'"):
            receipt_ref, tid, iid, attempt_no = params
            for a in self.s["attempts"]:
                if a["tenant_id"] == tid and a["intent_id"] == iid and a["attempt_no"] == attempt_no:
                    a["disposition"] = "PROVIDER_ACCEPTED"
                    a["provider_receipt_ref"] = receipt_ref
                    a["error_code"] = None
                    a["finished_at"] = self.s["now"]
            return _InMemNotifyRes([])
        if q.startswith("UPDATE agent.notification_attempts SET disposition="):
            disp, receipt_ref, err_code, tid, iid, attempt_no = params
            for a in self.s["attempts"]:
                if a["tenant_id"] == tid and a["intent_id"] == iid and a["attempt_no"] == attempt_no:
                    a["disposition"] = disp
                    a["provider_receipt_ref"] = receipt_ref
                    a["error_code"] = err_code
                    a["finished_at"] = self.s["now"]
            return _InMemNotifyRes([])
        if q.startswith("UPDATE agent.outbox_messages"):
            return _InMemNotifyRes([])
        if q.startswith("SELECT * FROM agent.notification_intents WHERE tenant_id=%s AND id=%s"):
            tid, iid = params[0], params[1]
            it = self.s["intents"].get((tid, iid))
            return _InMemNotifyRes([it] if it else [])
        if q.startswith("SELECT 1 FROM agent.notification_intents WHERE tenant_id=%s AND id=%s"):
            tid, iid, uid = params
            it = self.s["intents"].get((tid, iid))
            return _InMemNotifyRes([{"ok": 1}] if (it and it["owner_user_id"] == uid) else [])
        if q.startswith("SELECT id, intent_id, binding_id, attempt_no"):
            tid, iid, limit = params
            rows = [a for a in self.s["attempts"] if a["tenant_id"] == tid and a["intent_id"] == iid]
            rows.sort(key=lambda r: r["attempt_no"], reverse=True)
            return _InMemNotifyRes(rows[:limit])
        return _InMemNotifyRes([])


class _InMemNotifyRes:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self.rowcount = len(rows)

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _InMemNotifyDb:
    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state

    @contextlib.contextmanager
    def tx(self, *, tenant: str | None = None) -> Iterator[_InMemNotifyConn]:
        del tenant
        yield _InMemNotifyConn(self.state)

    @contextlib.contextmanager
    def conn(self) -> Iterator[_InMemNotifyConn]:
        yield _InMemNotifyConn(self.state)


def test_aut_t03_outbox_receipt_lost_ack_unknown_and_reconcile_resend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    key_ring = {"active": "k1", "keys": {"k1": (b"K" * 32).hex()}}
    monkeypatch.setenv("AIAGENT_NOTIFICATION_SECRET_KEYS", json.dumps(key_ring))
    monkeypatch.setattr("aiagent_core.control.scope_active", lambda *_a, **_kw: True)
    monkeypatch.setattr("aiagent_core.events.append_event", lambda *_a, **_kw: "ev-1")

    wh_state: dict[str, Any] = {"mode": "drop_ack", "deliveries": []}

    class HookHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln)
            wh_state["deliveries"].append(json.loads(raw.decode("utf-8")))
            if wh_state["mode"] == "drop_ack":
                # Simulate post-send lost ACK / upstream 502 after delivery
                self.send_response(502)
                self.end_headers()
                return
            resp = json.dumps({"ok": True, "receiptId": f"rcpt-{len(wh_state['deliveries'])}"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    with _local_http_server(HookHandler) as (host, port):
        hook_url = f"http://{host}:{port}/notify"
        nonce, ct, kid, sha = notifications.encrypt_binding_secret(
            None, {"url": hook_url}, tenant_id=TENANT_ID, user_id=USER_ID, binding_id=BINDING_ID
        )
        db_state: dict[str, Any] = {
            "incarnation": 1,
            "now": T0,
            "bindings": {
                (TENANT_ID, BINDING_ID): {
                    "tenant_id": TENANT_ID,
                    "id": BINDING_ID,
                    "owner_user_id": USER_ID,
                    "workspace_id": WS_ID,
                    "channel": "webhook",
                    "destination_scheme": "http",
                    "destination_host": host,
                    "destination_port": port,
                    "secret_nonce": nonce,
                    "secret_ciphertext": ct,
                    "secret_key_id": kid,
                    "secret_sha256": sha,
                    "binding_version": 1,
                    "consent_granted": True,
                    "consent_version": 1,
                    "quiet_start_hour": None,
                    "quiet_end_hour": None,
                    "timezone_id": "UTC",
                    "opted_out_at": None,
                    "revoked_at": None,
                }
            },
            "intents": {
                (TENANT_ID, NOTIF_ID): {
                    "tenant_id": TENANT_ID,
                    "id": NOTIF_ID,
                    "owner_user_id": USER_ID,
                    "workspace_id": WS_ID,
                    "binding_id": BINDING_ID,
                    "binding_version": 1,
                    "consent_version": 1,
                    "semantic_event_key": "chg:w1:r1",
                    "delivery_purpose": "alert",
                    "source_kind": "watch",
                    "source_ref": WATCH_ID,
                    "evidence_urls_json": [],
                    "observed_at": T0,
                    "priority": "standard",
                    "title": "Price dropped",
                    "summary_text": "45000 -> 40000 JPY",
                    "status": "QUEUED",
                    "attempt_count": 0,
                    "lease_epoch": 0,
                    "lease_owner_ref": None,
                    "last_error_code": None,
                    "provider_receipt_ref": None,
                    "not_before_at": T0,
                    "delivered_at": None,
                    "read_at": None,
                    "created_at": T0,
                    "restore_incarnation": 1,
                }
            },
            "attempts": [],
        }
        fake_db = _InMemNotifyDb(db_state)
        worker = notifications.NotificationDeliveryWorker(
            fake_db,  # type: ignore[arg-type]
            allow_private_addrs=frozenset({"127.0.0.1"}),
        )

        # 1. Lost ACK (502 after send) -> DELIVERY_UNKNOWN, ZERO auto-retry
        c1 = asyncio.run(worker.run_once(tenant_id=TENANT_ID, batch=5))
        assert c1.get("DELIVERY_UNKNOWN") == 1
        assert db_state["intents"][(TENANT_ID, NOTIF_ID)]["status"] == "DELIVERY_UNKNOWN"
        assert len(wh_state["deliveries"]) == 1

        # Second run_once MUST NOT auto-retry DELIVERY_UNKNOWN
        c2 = asyncio.run(worker.run_once(tenant_id=TENANT_ID, batch=5))
        assert c2["claimed"] == 0
        assert len(wh_state["deliveries"]) == 1

        # Attempts ledger exposes disposition='UNKNOWN' without leaking send_token
        attempts = notifications.list_notification_attempts(
            fake_db,
            tenant_id=TENANT_ID,
            user_id=USER_ID,
            notification_id=NOTIF_ID,  # type: ignore[arg-type]
        )
        assert len(attempts) == 1
        assert attempts[0]["disposition"] == "UNKNOWN"
        assert "sendToken" not in attempts[0] and "send_token" not in attempts[0]

        # 2. Resend without confirmResend=True is rejected (403 RESEND_PERMISSION_REQUIRED)
        with pytest.raises(notifications.NotificationError) as exc_perm:
            notifications.reconcile_unknown_notification(
                fake_db,  # type: ignore[arg-type]
                tenant_id=TENANT_ID,
                user_id=USER_ID,
                workspace_id=WS_ID,
                notification_id=NOTIF_ID,
                resolution="resend",
                confirm_resend=False,
            )
        assert exc_perm.value.code == "RESEND_PERMISSION_REQUIRED"

        # 3. Resend with revoked consent is rejected (403 NOTIFICATION_CONSENT_REQUIRED)
        db_state["bindings"][(TENANT_ID, BINDING_ID)]["consent_granted"] = False
        with pytest.raises(notifications.NotificationError) as exc_con:
            notifications.reconcile_unknown_notification(
                fake_db,  # type: ignore[arg-type]
                tenant_id=TENANT_ID,
                user_id=USER_ID,
                workspace_id=WS_ID,
                notification_id=NOTIF_ID,
                resolution="resend",
                confirm_resend=True,
            )
        assert exc_con.value.code == "NOTIFICATION_CONSENT_REQUIRED"

        # 4. Restore consent + explicit confirmResend=True -> QUEUED -> delivered with receipt
        db_state["bindings"][(TENANT_ID, BINDING_ID)]["consent_granted"] = True
        wh_state["mode"] = "ok"
        rec = notifications.reconcile_unknown_notification(
            fake_db,  # type: ignore[arg-type]
            tenant_id=TENANT_ID,
            user_id=USER_ID,
            workspace_id=WS_ID,
            notification_id=NOTIF_ID,
            resolution="resend",
            confirm_resend=True,
        )
        assert rec["status"] == "QUEUED"
        c3 = asyncio.run(worker.run_once(tenant_id=TENANT_ID, batch=5))
        assert c3.get("PROVIDER_ACCEPTED") == 1
        assert db_state["intents"][(TENANT_ID, NOTIF_ID)]["provider_receipt_ref"] == "rcpt-2"


# --------------------------------------------------------------------------- AUT-T04: published_at downstream & price_role/quantity


def test_aut_t04_published_at_none_past_future_out_of_order_and_price_role_guards() -> None:
    sk = ChangeSeriesKey(
        tenant_id=TENANT_ID,
        owner_user_id=USER_ID,
        target_id="article-1",
        entity_mapping_ref="unmapped:0",
        locale="ja-JP",
        region="JP",
        session_profile="anonymous",
        condition="default",
        currency="JPY",
        extractor_revision="v1",
    )
    pol = ChangePolicy()

    # 1. Canonical WEX artifact where page only has dateCreated / dateModified (no datePublished)
    # AI-09 _verify_published_at_semantics keeps published_at = None; downstream treats source_at=None safely.
    html_updated_only = (
        b"<html><head><title>Release Notes</title>"
        b'<meta property="article:modified_time" content="2026-12-01T10:00:00Z" />'
        b"</head><body><main><p>Version 1.0 published.</p></main></body></html>"
    )

    class _Resp:
        def __init__(self, body: bytes) -> None:
            self.status = 200
            self.final_url = "https://news.example/post-1"
            self.content_type = "text/html; charset=utf-8"
            self.body = body
            self.observed_at = T0.isoformat()
            self.content_sha256 = hashlib.sha256(body).hexdigest()

    store = InMemoryWebArtifactStore()
    wex = WebExtractionService(store=store, worker=SubprocessWebExtractionWorker())
    owner = OwnerPrincipal(TENANT_ID, USER_ID, WS_ID)
    stored = wex.register_artifact(
        owner, from_http_fetch_response(_Resp(html_updated_only), provenance_kind="SERVER_FETCH").artifact
    )
    res = wex.extract_artifact(owner, stored.artifact_id)
    snap_unknown_pub = to_canonical_observation_snapshot(
        extract_result=res,
        owner=owner,
        watch_id=WATCH_ID,
        watch_definition_revision=1,
        series_key=sk,
        store=store,
        artifact_id=stored.artifact_id,
        require_verified_server_artifact=True,
        now=T0,
    )
    assert snap_unknown_pub.source_at is None
    d_seed = evaluate_change(snap_unknown_pub, None, pol, now=T0, decision_id="d1")
    assert d_seed.outcome == "seed"
    assert d_seed.next_baseline is not None
    assert d_seed.next_baseline.source_at is None

    # 2. Future published_at -> stale (FUTURE_SOURCE_AT), MUST NOT overwrite baseline or suppress later valid obs
    future_snap = ChangeSnapshot(
        snapshot_id="s-future",
        observation_id="obs-future",
        watch_id=WATCH_ID,
        watch_definition_revision=1,
        series_key=sk,
        status="ok",
        retrieved_at=T0 + timedelta(minutes=5),
        observed_at=T0 + timedelta(minutes=5),
        source_at=T0 + timedelta(days=3),
        fields=(
            FieldObservation(
                field_path="article.main",
                kind="article",
                value=ArticleValue(title="Release Notes", normalized_text="Future hoax"),
            ),
        ),
        provenance="SERVER_OBSERVATION",
    )
    d_future = evaluate_change(future_snap, d_seed.next_baseline, pol, now=T0 + timedelta(minutes=5), decision_id="d2")
    assert d_future.outcome == "stale"
    assert "FUTURE_SOURCE_AT" in d_future.reason_codes
    assert d_future.baseline_updated is False
    assert d_future.should_notify is False

    # 3. Legitimate past datePublished advances baseline source_at; older out-of-order source_at is rejected cleanly
    t_pub_new = T0 - timedelta(hours=2)
    t_pub_old = T0 - timedelta(hours=5)
    valid_pub_snap = ChangeSnapshot(
        snapshot_id="s-pub2",
        observation_id="obs-pub2",
        watch_id=WATCH_ID,
        watch_definition_revision=1,
        series_key=sk,
        status="ok",
        retrieved_at=T0 + timedelta(minutes=10),
        observed_at=T0 + timedelta(minutes=10),
        source_at=t_pub_new,
        fields=(
            FieldObservation(
                field_path="article.main",
                kind="article",
                value=ArticleValue(title="Release Notes", normalized_text="Version 2.0 released."),
            ),
        ),
        provenance="SERVER_OBSERVATION",
    )
    d_pub2 = evaluate_change(
        valid_pub_snap, d_seed.next_baseline, pol, now=T0 + timedelta(minutes=10), decision_id="d3"
    )
    assert d_pub2.outcome == "changed"
    assert d_pub2.should_notify is True
    assert d_pub2.next_baseline is not None and d_pub2.next_baseline.source_at == t_pub_new

    out_of_order_snap = ChangeSnapshot(
        snapshot_id="s-pub-old",
        observation_id="obs-pub-old",
        watch_id=WATCH_ID,
        watch_definition_revision=1,
        series_key=sk,
        status="ok",
        retrieved_at=T0 + timedelta(minutes=15),
        observed_at=T0 + timedelta(minutes=15),
        source_at=t_pub_old,
        fields=(
            FieldObservation(
                field_path="article.main",
                kind="article",
                value=ArticleValue(title="Release Notes", normalized_text="Version 1.0 old cached."),
            ),
        ),
        provenance="SERVER_OBSERVATION",
    )
    d_ooo = evaluate_change(
        out_of_order_snap, d_pub2.next_baseline, pol, now=T0 + timedelta(minutes=15), decision_id="d4"
    )
    assert d_ooo.outcome == "out_of_order"
    assert "OUT_OF_ORDER_SOURCE_AT" in d_ooo.reason_codes
    assert d_ooo.baseline_updated is False
    assert d_ooo.should_notify is False

    # 4. Price role / quantity mismatch never triggers false price drop
    proj = DefaultObservationProjectionAdapter()
    s_unit, p_unit = proj.project_observation(
        watch_id=WATCH_ID,
        watch_definition_revision=1,
        tenant_id=TENANT_ID,
        owner_user_id=USER_ID,
        payload={
            "observationRecords": [
                {
                    "observationId": "obs-pr-1",
                    "acquisition": "succeeded",
                    "fetchedAt": T0.isoformat(),
                    "role": "total_price",
                    "valueState": "ok",
                    "value": "10000",
                    "currency": "JPY",
                    "quantity": 2,
                    "verifiedLocator": True,
                    "verifiedAcquisition": True,
                }
            ]
        },
        default_now=T0,
    )
    b1 = evaluate_change(s_unit, None, p_unit, now=T0, decision_id="d-pr-1").next_baseline
    s_other_role, p_other_role = proj.project_observation(
        watch_id=WATCH_ID,
        watch_definition_revision=1,
        tenant_id=TENANT_ID,
        owner_user_id=USER_ID,
        payload={
            "observationRecords": [
                {
                    "observationId": "obs-pr-2",
                    "acquisition": "succeeded",
                    "fetchedAt": (T0 + timedelta(minutes=5)).isoformat(),
                    "role": "unit_price",
                    "valueState": "ok",
                    "value": "5000",
                    "currency": "JPY",
                    "quantity": 1,
                    "verifiedLocator": True,
                    "verifiedAcquisition": True,
                }
            ]
        },
        default_now=T0 + timedelta(minutes=5),
    )
    d_role = evaluate_change(s_other_role, b1, p_other_role, now=T0 + timedelta(minutes=5), decision_id="d-pr-2")
    assert d_role.outcome == "unchanged"
    assert d_role.should_notify is False
    assert any("PRICE_ROLE_MISMATCH" in rc for rc in d_role.reason_codes)


# --------------------------------------------------------------------------- AUT-T05: Resource Pressure / Off / Hard-Off


def test_aut_t05_resource_pressure_refuses_new_claims_and_surfaces_degraded_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AIAGENT_RESOURCE_PROFILE", raising=False)
    monkeypatch.delenv("AIAGENT_UNLOCK_ALL", raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_AUTO_WORKER", "1")
    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CHANGE_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv(
        "AIAGENT_EVENT_INGESTION_SECRET_KEYS",
        json.dumps({"active": "e1", "keys": {"e1": (b"E" * 32).hex()}}),
    )

    gov_drain = _pressure_governor("DRAINING")
    recorded_health: list[dict[str, Any]] = []

    class _HealthDb:
        @contextlib.contextmanager
        def tx(self, *, tenant: str | None = None) -> Iterator[Any]:
            del tenant

            class _C:
                def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
                    if "INSERT INTO agent.event_worker_health" in sql:
                        recorded_health.append({"worker_id": params[0], "mode": params[2], "last_error": params[7]})
                    return _InMemNotifyRes([])

            yield _C()

        @contextlib.contextmanager
        def conn(self) -> Iterator[Any]:
            class _C:
                def execute(self, *_a: Any, **_kw: Any) -> Any:
                    return _InMemNotifyRes([{"mode": "degraded", "last_error": "MEMORY_DRAIN_PRESSURE", "fresh": True}])

            yield _C()

    health_db = _HealthDb()

    # 1. WatchRunner refuses claim under DRAINING and records degraded health
    w_runner = WatchRunner(health_db, governor=gov_drain)  # type: ignore[arg-type]
    w_rep = w_runner.tick_once(now=T0)
    assert w_rep.slots_claimed == 0
    assert w_rep.skipped_reason == "MEMORY_DRAIN_PRESSURE"
    assert recorded_health[-1]["mode"] == "degraded"

    # 2. EventWorkerSupervisor refuses claim under DRAINING
    ev_store = InMemoryEventIngestionStore()
    ev_sup = EventWorkerSupervisor(ev_store, db=health_db, process_role="relay", governor=gov_drain)  # type: ignore[arg-type]
    ev_out = ev_sup.run_poll_cycle(now=T0)
    assert ev_out["processed"] == 0
    assert ev_out["skippedReason"] == "MEMORY_DRAIN_PRESSURE"
    assert ev_out["pressureBlocked"] is True
    assert ev_sup.health().mode == "degraded"

    # 3. NotificationDeliveryWorker refuses claim under EMERGENCY_STOP
    gov_emerg = _pressure_governor("EMERGENCY_STOP")
    n_worker = notifications.NotificationDeliveryWorker(health_db, governor=gov_emerg)  # type: ignore[arg-type]
    n_res = asyncio.run(n_worker.run_once())
    assert n_res["claimed"] == 0
    assert n_res.get("pressureBlocked") == 1

    # 4. relay_main wires WexWatchObservationCollector + governor in development, suppresses in 2g & production
    w_dev, e_dev = relay_main._build_optional_runners(health_db, "owner-dev", governor=gov_drain)  # type: ignore[arg-type]
    assert isinstance(w_dev, WatchRunner) and w_dev.observation_collector_wired is True
    assert isinstance(e_dev, EventWorkerSupervisor)

    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "development-core-2g")
    w_2g, e_2g = relay_main._build_optional_runners(health_db, "owner-2g", governor=gov_drain)  # type: ignore[arg-type]
    assert w_2g is None and e_2g is None

    monkeypatch.delenv("AIAGENT_RESOURCE_PROFILE", raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    w_prod, e_prod = relay_main._build_optional_runners(health_db, "owner-prod", governor=gov_drain)  # type: ignore[arg-type]
    assert w_prod is None and e_prod is None

    # 5. change_routes surfaces degraded WatchRunner status accurately
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    c_store = InMemoryChangeStore()
    c_store.register_watch(
        WatchRegistration(
            tenant_id=TENANT_ID,
            watch_id=WATCH_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            revision=1,
            active=True,
        )
    )
    from aiagent_api.change_routes import _query_watch_runner_status
    from aiagent_core.commands import Scope

    c_app = FastAPI()
    c_app.include_router(
        build_change_router(
            store_factory=lambda: c_store,
            scope_dep=lambda: Scope(TENANT_ID, USER_ID, WS_ID),
            auto_dispatch_wired=lambda: _query_watch_runner_status(lambda: health_db),  # type: ignore[arg-type]
        )
    )
    c_client = TestClient(c_app)
    det = c_client.get(f"/v1/watches/{WATCH_ID}/changes")
    assert det.status_code == 200
    assert det.json()["autoWatchDispatchWired"] is False
    assert det.json()["watchDispatchReason"] == "WATCH_RUNNER_DEGRADED"
    assert det.json()["watchDispatchLastError"] == "MEMORY_DRAIN_PRESSURE"


def test_watch_collector_wex_local_http_fixture_to_change_decision_and_notify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_default_watch_collector + local HTTP fixture + SubprocessWebExtractionWorker -> Ingest -> Notify."""
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CHANGE_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_WEB_FETCH_ALLOW_PRIVATE", "127.0.0.1")
    monkeypatch.delenv("AIAGENT_EGRESS_PROXY", raising=False)

    collector, reason = build_default_watch_collector()
    assert reason == "OK"
    assert isinstance(collector, WexWatchObservationCollector)

    state = {"price_text": "45,000円 (税込)"}

    class _ItemHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = (
                "<!doctype html><html><head>"
                "<title>Test Item</title>"
                '<meta property="article:published_time" content="2026-12-01T08:00:00Z"/>'
                "</head><body>"
                f'<div class="item-price">{state["price_text"]}</div>'
                "</body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            return None

    enqueued: list[dict[str, Any]] = []

    class _RecordingOutboxSink:
        def emit(self, **kwargs: Any) -> dict[str, Any]:
            enqueued.append(kwargs)
            return {"queued": 1, "intentIds": [NOTIF_ID]}

    c_store = InMemoryChangeStore(outbox_sink=_RecordingOutboxSink())
    c_store.register_watch(
        WatchRegistration(
            tenant_id=TENANT_ID,
            watch_id=WATCH_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            revision=1,
            active=True,
            notification_binding_ids=(BINDING_ID,),
        )
    )
    proj = DefaultObservationProjectionAdapter()

    with _local_http_server(_ItemHandler) as (host, port):
        url = f"http://{host}:{port}/item"
        watch_row = {
            "watch_id": WATCH_ID,
            "owner_user_id": USER_ID,
            "workspace_id": WS_ID,
            "timezone_id": "Asia/Tokyo",
            "target_url": url,
            "source_config_json": {"targetId": "item-1", "locale": "ja-JP", "currency": "JPY"},
            "extraction_spec_json": {"extractorRevision": "v1"},
            "change_policy_json": {
                "enabledKinds": ["price"],
                "priceDropOnly": True,
                "minAbsDelta": "100",
            },
        }
        obs1 = collector.collect(
            tenant_id=TENANT_ID,
            watch=watch_row,
            slot_iso=T0.isoformat(),
            task_id="01980000-0000-7000-8000-000000000701",
            run_id="01980000-0000-7000-8000-000000000801",
            now=T0,
        )
        assert obs1 is not None and obs1.get("taskSucceeded") is True
        snap1, pol1 = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=dict(obs1),
            default_now=T0,
            provenance="SERVER_OBSERVATION",
        )
        res1 = c_store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap1,
            policy=pol1,
            now=T0,
            binding_ids=(BINDING_ID,),
        )
        assert res1["decision"]["outcome"] == "seed"
        assert res1["decision"]["shouldNotify"] is False
        assert enqueued == []

        state["price_text"] = "38,000円 (税込)"
        t1 = T0 + timedelta(minutes=10)
        obs2 = collector.collect(
            tenant_id=TENANT_ID,
            watch=watch_row,
            slot_iso=t1.isoformat(),
            task_id="01980000-0000-7000-8000-000000000702",
            run_id="01980000-0000-7000-8000-000000000802",
            now=t1,
        )
        assert obs2 is not None and obs2.get("taskSucceeded") is True
        snap2, pol2 = proj.project_observation(
            watch_id=WATCH_ID,
            watch_definition_revision=1,
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            payload=dict(obs2),
            default_now=t1,
            provenance="SERVER_OBSERVATION",
        )
        res2 = c_store.evaluate_and_record(
            tenant_id=TENANT_ID,
            owner_user_id=USER_ID,
            workspace_id=WS_ID,
            watch_id=WATCH_ID,
            snapshot=snap2,
            policy=pol2,
            now=t1,
            expected_version=res1["decision"]["newBaselineVersion"],
            binding_ids=(BINDING_ID,),
        )
        assert res2["decision"]["outcome"] == "changed"
        assert res2["decision"]["shouldNotify"] is True
        assert len(enqueued) == 1
        assert "45000" in str(enqueued[0]["summary_text"]) and "38000" in str(enqueued[0]["summary_text"])

    # Production hard-off refuses default collector construction even if env var is set
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    c_prod, r_prod = build_default_watch_collector()
    assert c_prod is None
    assert r_prod == "WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED"


def test_api_watch_lifecycle_and_notification_reconcile_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FastAPI route verification for /v1/watches/{pause,resume,retire} and /v1/notifications/{attempts,reconcile}."""
    from aiagent_domain.canonical import sha256_bytes

    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CHANGE_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv(
        "AIAGENT_EVENT_INGESTION_SECRET_KEYS",
        json.dumps({"active": "e1", "keys": {"e1": (b"E" * 32).hex()}}),
    )

    token_hash = sha256_bytes(b"watch-api-token")
    watches_db: dict[str, dict[str, Any]] = {}
    notify_state: dict[str, Any] = {
        "incarnation": 1,
        "now": T0 + timedelta(seconds=5),
        "bindings": {
            (TENANT_ID, BINDING_ID): {
                "id": BINDING_ID,
                "tenant_id": TENANT_ID,
                "owner_user_id": USER_ID,
                "workspace_id": WS_ID,
                "binding_version": 1,
                "consent_version": 1,
                "channel": "webhook",
                "label": "Alerts",
                "destination_redacted": "https://hook.example/***",
                "destination_encrypted": b"unused",
                "send_token_hash": "0" * 64,
                "consent_granted": True,
                "opted_out_at": None,
                "revoked_at": None,
                "quiet_start_hour": None,
                "quiet_end_hour": None,
                "timezone_id": "UTC",
                "updated_at": T0,
            }
        },
        "intents": {
            (TENANT_ID, NOTIF_ID): {
                "id": NOTIF_ID,
                "tenant_id": TENANT_ID,
                "owner_user_id": USER_ID,
                "workspace_id": WS_ID,
                "binding_id": BINDING_ID,
                "binding_version": 1,
                "consent_version": 1,
                "semantic_event_key": "chg:w1:r1",
                "delivery_purpose": "alert",
                "source_kind": "watch",
                "source_ref": WATCH_ID,
                "evidence_urls_json": [],
                "observed_at": T0,
                "priority": "standard",
                "title": "Price dropped",
                "summary_text": "45000 -> 40000 JPY",
                "status": "DELIVERY_UNKNOWN",
                "attempt_count": 1,
                "lease_epoch": 1,
                "lease_owner_ref": None,
                "last_error_code": "HTTP_502",
                "provider_receipt_ref": None,
                "not_before_at": T0,
                "delivered_at": None,
                "read_at": None,
                "created_at": T0,
                "restore_incarnation": 1,
            }
        },
        "attempts": [
            {
                "id": "01980000-0000-7000-8000-000000000901",
                "tenant_id": TENANT_ID,
                "intent_id": NOTIF_ID,
                "binding_id": BINDING_ID,
                "attempt_no": 1,
                "claimed_lease_epoch": 1,
                "disposition": "UNKNOWN",
                "error_code": "HTTP_502",
                "provider_receipt_ref": None,
                "permit_issued_at": T0,
                "started_at": T0,
                "finished_at": T0 + timedelta(seconds=2),
            }
        ],
    }
    notify_db = _InMemNotifyDb(notify_state)

    class _FakeRouteDb:
        def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
            if "resolve_api_token" in sql and params and params[0] == token_hash:
                return {"tenant_id": TENANT_ID, "user_id": USER_ID, "workspace_id": WS_ID}
            return None

        @contextlib.contextmanager
        def conn(self) -> Iterator[Any]:
            with notify_db.conn() as nc:

                class _C:
                    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
                        return nc.execute(sql, params)

                yield _C()

        @contextlib.contextmanager
        def tx(self, *, tenant: str | None = None) -> Iterator[Any]:
            with notify_db.tx(tenant=tenant) as nc:

                class _C:
                    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
                        if "INSERT INTO agent.automation_watches" in sql:
                            wid = str(params[1])
                            watches_db[wid] = {
                                "watch_id": wid,
                                "tenant_id": str(params[0]),
                                "owner_user_id": str(params[2]),
                                "workspace_id": str(params[3]),
                                "revision": int(params[4]),
                                "max_occurrences": int(params[5]),
                                "timezone_id": str(params[6]),
                                "local_hour": 9,
                                "local_minute": 0,
                                "start_utc": datetime.fromisoformat(str(params[7]).replace("Z", "+00:00")),
                                "active": True,
                                "source_config_json": {},
                            }
                            return _InMemNotifyRes([{"watch_id": wid}])
                        if "UPDATE agent.automation_watches" in sql and "target_url=" in sql:
                            wid = str(params[10])
                            w = watches_db[wid]
                            w["local_hour"] = int(params[0])
                            w["local_minute"] = int(params[1])
                            w["active"] = True
                            w["target_url"] = params[2]
                            w["source_config_json"] = dict(params[3].obj if hasattr(params[3], "obj") else params[3])
                            return _InMemNotifyRes([])
                        if "FROM agent.automation_watches" in sql and "FOR UPDATE" in sql:
                            wid = str(params[1])
                            w = watches_db.get(wid)
                            return _InMemNotifyRes([w] if w else [])
                        if "UPDATE agent.automation_watches" in sql and "SET active=%s" in sql:
                            wid = str(params[3])
                            w = watches_db[wid]
                            w["active"] = bool(params[0])
                            w["source_config_json"] = dict(params[1].obj if hasattr(params[1], "obj") else params[1])
                            return _InMemNotifyRes([])
                        return nc.execute(sql, params)

                yield _C()

    ev_store = InMemoryEventIngestionStore()
    ev_svc = EventIngestionService(ev_store)
    app = create_app(_FakeRouteDb(), event_ingestion_service=ev_svc)  # type: ignore[arg-type]
    hdr = {"Authorization": "Bearer watch-api-token"}

    with TestClient(app) as client:
        bad_w = client.post("/v1/watches", headers=hdr, json={"catchupPolicy": "bogus"})
        assert bad_w.status_code == 422

        created_w = client.post(
            "/v1/watches",
            headers=hdr,
            json={
                "watchId": WATCH_ID,
                "timezoneId": "Asia/Tokyo",
                "targetUrl": "https://shop.example/item",
                "catchupPolicy": "all_bounded",
                "maxCatchup": 2,
                "graceSeconds": 300,
                "intervalMinutes": 15,
                "naturalLanguageSpec": "price below 40000 JPY",
                "expiresAt": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
                "autoDispatchEnabled": True,
            },
        )
        assert created_w.status_code == 201, created_w.text
        w_json = created_w.json()
        assert w_json["lifecycleState"] == "active"
        assert w_json["nextRunUtc"] is not None
        assert w_json["sourceConfig"]["catchupPolicy"] == "all_bounded"

        paused = client.post(f"/v1/watches/{WATCH_ID}/pause", headers=hdr)
        assert paused.status_code == 200
        assert paused.json()["lifecycleState"] == "paused"
        assert paused.json()["active"] is False

        resumed = client.post(f"/v1/watches/{WATCH_ID}/resume", headers=hdr)
        assert resumed.status_code == 200
        assert resumed.json()["lifecycleState"] == "active"
        assert resumed.json()["active"] is True

        retired = client.post(f"/v1/watches/{WATCH_ID}/retire", headers=hdr)
        assert retired.status_code == 200
        assert retired.json()["lifecycleState"] == "retired"

        pause_after_retire = client.post(f"/v1/watches/{WATCH_ID}/pause", headers=hdr)
        assert pause_after_retire.status_code == 409
        assert pause_after_retire.json()["detail"]["error"] == "WATCH_RETIRED"

        att = client.get(f"/v1/notifications/{NOTIF_ID}/attempts", headers=hdr)
        assert att.status_code == 200
        assert len(att.json()["items"]) == 1

        # Resend without confirmResend=true MUST be rejected (403)
        no_conf = client.post(
            f"/v1/notifications/{NOTIF_ID}/reconcile",
            headers=hdr,
            json={"resolution": "resend"},
        )
        assert no_conf.status_code == 403

        # mark_delivered without receipt -> 422; with receipt -> 200 PROVIDER_ACCEPTED
        no_rcpt = client.post(
            f"/v1/notifications/{NOTIF_ID}/reconcile",
            headers=hdr,
            json={"resolution": "mark_delivered"},
        )
        assert no_rcpt.status_code == 422

        rec_ok = client.post(
            f"/v1/notifications/{NOTIF_ID}/reconcile",
            headers=hdr,
            json={"resolution": "mark_delivered", "providerReceiptRef": "rcpt-manual-99"},
        )
        assert rec_ok.status_code == 200
        assert rec_ok.json()["notification"]["status"] == "PROVIDER_ACCEPTED"
        assert rec_ok.json()["notification"]["providerReceiptRef"] == "rcpt-manual-99"

        # Production hard-off refuses public event ingestion even when env flags are 1
        monkeypatch.setenv("AIAGENT_PROFILE", "production")
        prod_ingest = client.post("/v1/events/ingress/sub-any", content=b"{}")
        assert prod_ingest.status_code == 503
