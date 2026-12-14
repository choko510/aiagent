"""PostgreSQL integration tests for live Watch -> Task -> Observation -> Outbox and EventWorkerSupervisor."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from aiagent_api.app import create_app
from aiagent_automation.change_intelligence import ChangeAccessError
from aiagent_automation.watch_runner import WatchRunner
from aiagent_core import migrate, notifications
from aiagent_event_ingestion import (
    EventWorkerSupervisor,
    PostgresEventIngestionStore,
    load_secret_ring_from_env,
    sign_github_body,
)
from conftest import PgEnv
from fastapi.testclient import TestClient

pytestmark = pytest.mark.pg


def _setup_notify_and_event_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CHANGE_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "1")
    monkeypatch.setenv(
        "AIAGENT_NOTIFICATION_SECRET_KEYS",
        json.dumps({"active": "k1", "keys": {"k1": (b"N" * 32).hex()}}),
    )
    monkeypatch.setenv(
        "AIAGENT_EVENT_INGESTION_SECRET_KEYS",
        json.dumps({"active": "e1", "keys": {"e1": (b"E" * 32).hex()}}),
    )


def test_pg_signed_http_to_event_worker_supervisor_and_dedupe(
    memory_pg: PgEnv,
    memory_dbs: dict[str, Any],
    memory_tenant: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pg = memory_pg
    dbs = memory_dbs
    tenant = memory_tenant
    del pg
    _setup_notify_and_event_keys(monkeypatch)
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_AUTO_WORKER", "0")
    hdr = {"Authorization": f"Bearer {tenant['token']}"}

    app = create_app(dbs["api"])
    with TestClient(app) as client:
        created = client.post(
            "/v1/events/subscriptions",
            headers=hdr,
            json={
                "provider": "github",
                "providerStableIdentity": "octo/live-repo",
                "eventTypes": ["push"],
                "goalTemplate": "Inspect live push event",
            },
        )
        assert created.status_code == 201, created.text
        sub_id = created.json()["subscription"]["subscriptionId"]
        sub_ref = created.json()["subscription"]["subscriptionRef"]
        secret = created.json()["signingSecret"]

        en = client.post(f"/v1/events/subscriptions/{sub_id}/enable", headers=hdr)
        assert en.status_code == 200

        body = json.dumps({"ref": "refs/heads/main", "repository": {"full_name": "octo/live-repo"}}).encode("utf-8")
        bad = client.post(
            f"/v1/events/ingress/{sub_ref}",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "push",
                "X-GitHub-Delivery": "pg-d1",
                "X-Hub-Signature-256": "sha256=" + "0" * 64,
            },
        )
        assert bad.status_code == 401

        good_hdr = {
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "pg-d1",
            "X-Hub-Signature-256": sign_github_body(secret, body),
        }
        r1 = client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=good_hdr)
        assert r1.status_code == 202 and r1.json()["status"] == "accepted"
        r2 = client.post(f"/v1/events/ingress/{sub_ref}", content=body, headers=good_hdr)
        assert r2.status_code == 202 and r2.json()["status"] == "duplicate"

    # Relay role runs EventWorkerSupervisor (must NOT read secret columns, CAN settle & create 1 Task)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        dbs["relay"].all("SELECT secret_ciphertext FROM agent.event_subscriptions LIMIT 1")

    ring = load_secret_ring_from_env(profile="test")
    relay_store = PostgresEventIngestionStore(dbs["relay"], key_ring=ring)
    sup = EventWorkerSupervisor(relay_store, db=dbs["relay"], process_role="relay", batch_size=10)
    sup.mark_started()
    out = sup.run_poll_cycle()
    assert out["processed"] == 1
    assert not out["errors"]

    # Restart / second supervisor cycle produces 0 duplicates
    sup2 = EventWorkerSupervisor(relay_store, db=dbs["relay"], process_role="relay", batch_size=10)
    out2 = sup2.run_poll_cycle()
    assert out2["processed"] == 0

    tasks = dbs["owner"].all(
        "SELECT id FROM agent.tasks WHERE tenant_id=%s AND trigger_key LIKE %s",
        (tenant["tenantId"], f"event:{sub_id}:%"),
    )
    assert len(tasks) == 1


def test_pg_watch_runner_end_to_end_same_tx_outbox_and_relay_isolation(
    memory_pg: PgEnv,
    memory_dbs: dict[str, Any],
    memory_tenant: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pg = memory_pg
    dbs = memory_dbs
    tenant = memory_tenant
    del pg
    _setup_notify_and_event_keys(monkeypatch)
    hdr = {"Authorization": f"Bearer {tenant['token']}"}

    # Verify relay role still has NO direct table SELECT on notification tables (least privilege preserved)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        dbs["relay"].all("SELECT id FROM agent.notification_bindings LIMIT 1")

    app = create_app(dbs["api"])
    now = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    with TestClient(app) as client:
        b_res = client.post(
            "/v1/notifications/bindings",
            headers=hdr,
            json={
                "channel": "webhook",
                "label": "Watch Hook",
                "destination": {"url": "https://hooks.example.test/watch"},
                "consentGranted": True,
                "timezoneId": "UTC",
            },
        )
        assert b_res.status_code == 201, b_res.text
        binding_id = b_res.json()["binding"]["id"]

        w_res = client.post(
            "/v1/watches",
            headers=hdr,
            json={
                "timezoneId": "UTC",
                "localHour": now.hour,
                "localMinute": 0,
                "startUtc": (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                "maxOccurrences": 5,
                "targetUrl": "https://shop.example.test/sku-1",
                "profileCode": "default",
                "autoDispatchEnabled": True,
                "notificationBindingIds": [binding_id],
            },
        )
        assert w_res.status_code == 201, w_res.text
        watch_id = w_res.json()["watchId"]

        runner = WatchRunner(dbs["relay"], heartbeat_role="relay")
        rep = runner.tick_once(now=now + timedelta(minutes=5), tenant_ids=[tenant["tenantId"]])
        assert rep.slots_claimed == 1
        assert rep.tasks_created == 1
        assert not rep.errors

        # Seed 10,000 JPY -> 0 notifications
        r_seed = runner.ingest_server_observation(
            tenant_id=tenant["tenantId"],
            watch_id=watch_id,
            payload={
                "observationId": "pg-obs-seed",
                "rawPayload": "<html><body><span data-change-field='price'>10000</span></body></html>",
                "contentType": "text/html",
                "currency": "JPY",
            },
            now=now + timedelta(minutes=6),
        )
        assert r_seed["decision"]["outcome"] == "seed"
        assert len(r_seed["notifications"]) == 0

        # Ad noise only -> unchanged -> 0 notifications
        r_noise = runner.ingest_server_observation(
            tenant_id=tenant["tenantId"],
            watch_id=watch_id,
            payload={
                "observationId": "pg-obs-noise",
                "rawPayload": "<html><body><div class='ad-banner'>Sale!</div><span data-change-field='price'>10000</span></body></html>",
                "contentType": "text/html",
                "currency": "JPY",
            },
            now=now + timedelta(minutes=7),
        )
        assert r_noise["decision"]["outcome"] == "unchanged"
        assert len(r_noise["notifications"]) == 0

        # Fetch failure -> unavailable -> 0 notifications
        r_fail = runner.ingest_server_observation(
            tenant_id=tenant["tenantId"],
            watch_id=watch_id,
            payload={"observationId": "pg-obs-fail", "errorCode": "HTTP_503"},
            task_succeeded=False,
            now=now + timedelta(minutes=8),
        )
        assert r_fail["decision"]["outcome"] == "unavailable"
        assert len(r_fail["notifications"]) == 0

        # USER_PROVIDED rejected -> 0 notifications
        with pytest.raises(ChangeAccessError, match="UNVERIFIED_OBSERVATION_FORBIDDEN"):
            runner.ingest_server_observation(
                tenant_id=tenant["tenantId"],
                watch_id=watch_id,
                payload={
                    "observationId": "pg-obs-user",
                    "provenanceKind": "USER_PROVIDED",
                    "currency": "JPY",
                    "fields": [
                        {
                            "fieldPath": "price.current",
                            "kind": "price",
                            "status": "valid",
                            "value": {"kind": "money", "minorUnits": "5000", "currency": "JPY", "taxMode": "included"},
                        }
                    ],
                },
                now=now + timedelta(minutes=9),
            )

        # Price drop 10,000 -> 8,000 JPY -> 1 notification in SAME TX
        r_drop = runner.ingest_server_observation(
            tenant_id=tenant["tenantId"],
            watch_id=watch_id,
            payload={
                "observationId": "pg-obs-drop",
                "rawPayload": "<html><body><span data-change-field='price'>8000</span></body></html>",
                "contentType": "text/html",
                "currency": "JPY",
            },
            slot_iso=now.isoformat(),
            now=now + timedelta(minutes=10),
        )
        assert r_drop["decision"]["outcome"] == "changed"
        assert len(r_drop["notifications"]) == 1

        det = client.get(f"/v1/watches/{watch_id}/changes", headers=hdr)
        assert det.status_code == 200
        assert det.json()["schedulerRunning"] is True
        assert det.json()["observationCollectorWired"] is False
        assert det.json()["autoWatchDispatchWired"] is False
        assert det.json()["watchDispatchReason"] == "WATCH_OBSERVATION_COLLECTOR_UNWIRED"
        assert det.json()["mode"] == "preview_and_rebaseline_only"
        assert len(det.json()["notifications"]) == 1

    # Verify schema version matches APP_SCHEMA_VERSION
    with dbs["owner"].conn() as c:
        row = c.execute("SELECT schema_version FROM agent.schema_control").fetchone()
        assert row is not None and int(row["schema_version"]) == migrate.APP_SCHEMA_VERSION
    assert notifications is not None
