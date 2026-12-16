"""Real PostgreSQL integration tests for Spaces V8 (`0063_ui_spaces_v8` + `PostgresUiSpacesStore` + `/v1/ui/*`)."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from aiagent_api.app import create_app
from aiagent_api.ui_spaces_routes import PostgresUiSpacesStore
from aiagent_core import admin, migrate, ops
from aiagent_core.commands import Scope
from aiagent_core.db import Database, connect
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_hex
from conftest import PgEnv, drop_database, make_database
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

pytestmark = pytest.mark.pg


def _valid_surface() -> dict[str, Any]:
    return {
        "schemaVersion": 1,
        "catalog": "aiagent.basic.v1",
        "surfaceId": "pg-card-1",
        "revision": 1,
        "root": "root-col",
        "fallbackText": "Summary fallback",
        "actions": [],
        "nodes": [
            {"id": "root-col", "kind": "Column", "children": ["txt-1"]},
            {"id": "txt-1", "kind": "Text", "props": {"text": "PG verified output"}},
        ],
    }


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_ui_spaces_v8_end_to_end_on_pg(pg: PgEnv, dbs: dict[str, Database]) -> None:
    t1 = admin.provision_tenant(pg.owner)
    t2 = admin.provision_tenant(pg.owner)
    h1 = _hdr(t1["token"])
    h2 = _hdr(t2["token"])

    def _catalog_provider(_tenant_id: str) -> dict[str, Any]:
        return {
            "schemaVersion": "1.0",
            "gatewayConnected": True,
            "models": [{"model": "fake-gateway", "selectable": True, "enabled": True}],
        }

    app = create_app(dbs["api"], model_catalog_provider=_catalog_provider)
    with TestClient(app) as client:
        # 1. Personal chat CRUD + message + real task dispatch + soft delete preserves tasks/runs
        c_res = client.post("/v1/ui/chats", headers=h1, json={"title": "PG Personal Chat", "icon": "💬"})
        assert c_res.status_code == 201
        chat = c_res.json()["chat"]
        chat_ch = chat["defaultChannelId"]

        m_res = client.post(
            f"/v1/ui/channels/{chat_ch}/messages",
            headers=h1,
            json={
                "idempotencyKey": "pg-msg-1",
                "content": "Execute real PG task",
                "model": "fake-gateway",
                "uiSurface": _valid_surface(),
                "dispatchTask": True,
            },
        )
        assert m_res.status_code == 201
        msg1 = m_res.json()["message"]
        assert m_res.json()["taskDispatchError"] is None
        assert msg1["taskId"] is not None
        assert msg1["runId"] is not None

        # Idempotent replay on PG
        m_rep = client.post(
            f"/v1/ui/channels/{chat_ch}/messages",
            headers=h1,
            json={
                "idempotencyKey": "pg-msg-1",
                "content": "Execute real PG task",
                "model": "fake-gateway",
                "uiSurface": _valid_surface(),
                "dispatchTask": True,
            },
        )
        assert m_rep.status_code == 201
        assert m_rep.json()["replayed"] is True
        assert m_rep.json()["message"]["id"] == msg1["id"]

        # Soft-delete chat -> authoritative agent.tasks / agent.runs remain intact
        assert client.delete(f"/v1/ui/chats/{chat['id']}", headers=h1).status_code == 200
        with dbs["owner"].conn() as oc:
            t_row = oc.execute(
                "SELECT id, active_run_id FROM agent.tasks WHERE tenant_id=%s AND id=%s",
                (t1["tenantId"], msg1["taskId"]),
            ).fetchone()
            assert t_row is not None
            assert str(t_row["active_run_id"]) == msg1["runId"]

        # 2. Space + atomic メイン channel + channel branching + thread branching + notes CRUD
        sp_res = client.post("/v1/ui/spaces", headers=h1, json={"name": "PG Space", "description": "Real PG"})
        assert sp_res.status_code == 201
        sp = sp_res.json()["space"]
        main_ch = sp_res.json()["defaultChannel"]
        assert main_ch["isDefault"] is True
        assert main_ch["name"] == "メイン"

        # Default channel protected from archive/delete
        assert client.patch(f"/v1/ui/channels/{main_ch['id']}", headers=h1, json={"archived": True}).status_code == 409
        assert client.delete(f"/v1/ui/channels/{main_ch['id']}", headers=h1).status_code == 409

        # Space message with real task dispatch
        sp_m = client.post(
            f"/v1/ui/channels/{main_ch['id']}/messages",
            headers=h1,
            json={
                "idempotencyKey": "pg-sp-msg-1",
                "content": "Space task for approval & artifacts",
                "model": "fake-gateway",
                "dispatchTask": True,
            },
        )
        assert sp_m.status_code == 201
        sp_msg = sp_m.json()["message"]
        sp_task_id = sp_msg["taskId"]
        sp_run_id = sp_msg["runId"]
        assert sp_task_id is not None and sp_run_id is not None

        br_ch = client.post(
            f"/v1/ui/spaces/{sp['id']}/channels",
            headers=h1,
            json={"name": "Branch", "originChannelId": main_ch["id"], "originMessageId": sp_msg["id"]},
        )
        assert br_ch.status_code == 201
        assert br_ch.json()["channel"]["originChannelId"] == main_ch["id"]

        th_r = client.post(
            f"/v1/ui/channels/{main_ch['id']}/threads",
            headers=h1,
            json={"title": "PG Thread", "originMessageId": sp_msg["id"]},
        )
        assert th_r.status_code == 201
        thread = th_r.json()["thread"]
        assert client.get(f"/v1/ui/threads/{thread['id']}/messages", headers=h1).json()["items"] == []
        th_msg = client.post(
            f"/v1/ui/threads/{thread['id']}/messages",
            headers=h1,
            json={"content": "Thread message"},
        )
        assert th_msg.status_code == 201
        assert th_msg.json()["message"]["threadId"] == thread["id"]

        # List spaces checks ANY(%s::uuid[]) on channel_count & default_channel_map
        sp_list = client.get("/v1/ui/spaces", headers=h1)
        assert sp_list.status_code == 200
        assert sp_list.json()["items"][0]["channelCount"] == 2

        # Notes CRUD
        n_res = client.post(
            "/v1/ui/notes",
            headers=h1,
            json={"scopeKind": "space", "scopeId": sp["id"], "title": "PG Note", "body": "Clean note body"},
        )
        assert n_res.status_code == 201
        note = n_res.json()["note"]
        assert (
            client.patch(
                f"/v1/ui/notes/{note['id']}", headers=h1, json={"body": "Updated", "expectedRevision": 1}
            ).status_code
            == 200
        )
        assert client.delete(f"/v1/ui/notes/{note['id']}", headers=h1).status_code == 200

        # 3. Space proposal create + idempotent accept (ANY(%s::uuid[]), taskId/runId cleared)
        prop_res = client.post(
            f"/v1/ui/channels/{main_ch['id']}/proposals",
            headers=h1,
            json={
                "idempotencyKey": "pg-prop-1",
                "title": "Promoted PG Space",
                "messageIds": [sp_msg["id"]],
            },
        )
        assert prop_res.status_code == 201
        prop_id = prop_res.json()["proposal"]["id"]

        # Replay with mismatched payload -> 409
        assert (
            client.post(
                f"/v1/ui/channels/{main_ch['id']}/proposals",
                headers=h1,
                json={"idempotencyKey": "pg-prop-1", "title": "Promoted PG Space", "description": "mutated"},
            ).status_code
            == 409
        )

        acc1 = client.post(f"/v1/ui/proposals/{prop_id}/accept", headers=h1)
        assert acc1.status_code == 200
        assert acc1.json()["idempotentReplay"] is False
        promoted_sp_id = acc1.json()["createdSpaceId"]
        promoted_ch_id = acc1.json()["defaultChannelId"]
        copied = client.get(f"/v1/ui/channels/{promoted_ch_id}/messages", headers=h1).json()["items"]
        assert len(copied) == 1
        assert copied[0]["taskId"] is None
        assert copied[0]["runId"] is None

        acc2 = client.post(f"/v1/ui/proposals/{prop_id}/accept", headers=h1)
        assert acc2.status_code == 200
        assert acc2.json()["idempotentReplay"] is True
        assert acc2.json()["createdSpaceId"] == promoted_sp_id

        # 4. Seed UNKNOWN tool_intent, PENDING approval, watch, and 3 artifact tables on PG
        gen_id = uuid7()
        mmi_id = uuid7()
        wex_id = uuid7()
        intent_id = uuid7()
        approval_id = uuid7()
        now = datetime.now(UTC)
        with dbs["owner"].conn() as oc, oc.transaction():
            oc.execute(
                "INSERT INTO agent.tool_intents"
                " (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
                " safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s,%s,%s,%s,'http.post','inv-1',%s,%s,'external_irreversible',1,'UNKNOWN')",
                (
                    t1["tenantId"],
                    intent_id,
                    sp_task_id,
                    sp_run_id,
                    sha256_hex("req"),
                    Jsonb({"url": "https://example.com"}),
                ),
            )
            oc.execute(
                "INSERT INTO agent.approval_records"
                " (tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id, tool_key,"
                " request_sha256, goal_revision, safe_summary, decision_code, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,'http.post',%s,1,'Approve PG call','PENDING',%s)",
                (
                    t1["tenantId"],
                    approval_id,
                    intent_id,
                    sp_task_id,
                    sp_run_id,
                    t1["userId"],
                    sha256_hex("req"),
                    now + timedelta(hours=1),
                ),
            )
            oc.execute(
                "INSERT INTO agent.generated_artifacts"
                " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id, version_group_id, version_number,"
                " format, mime_type, file_name, byte_length, content_sha256, storage_key, renderer, renderer_version,"
                " font_status, status, manifest_json, inspection_json, plan_json, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'pdf','application/pdf','pg-report.pdf',512,%s,%s,'weasyprint','1.0','ok','verified',%s,%s,%s,%s)",
                (
                    t1["tenantId"],
                    gen_id,
                    t1["userId"],
                    t1["workspaceId"],
                    sp_task_id,
                    sp_run_id,
                    uuid7(),
                    sha256_hex("pdf"),
                    f"{gen_id}/{gen_id}.bin",
                    Jsonb({}),
                    Jsonb({}),
                    Jsonb({}),
                    now + timedelta(days=7),
                ),
            )
            oc.execute(
                "INSERT INTO agent.mmi_artifacts"
                " (tenant_id, id, owner_user_id, workspace_id, original_filename, declared_media_type,"
                " detected_format, content_sha256, byte_length, storage_key, quarantine_state, expires_at)"
                " VALUES (%s,%s,%s,%s,'scan.png','image/png','png',%s,256,%s,'admitted',%s)",
                (
                    t1["tenantId"],
                    mmi_id,
                    t1["userId"],
                    t1["workspaceId"],
                    sha256_hex("png"),
                    f"{mmi_id}/{mmi_id}.bin",
                    now + timedelta(days=7),
                ),
            )
            oc.execute(
                "INSERT INTO agent.web_extraction_artifacts"
                " (tenant_id, id, owner_user_id, workspace_id, provenance_kind, source_kind, base_url,"
                " status_code, content_type, source_digest, byte_length, content_bytes, fetched_at)"
                " VALUES (%s,%s,%s,%s,'SERVER_FETCH','http_fetch','https://user:pw@example.com/p?token=sec',200,'text/html',%s,12,%s,%s)",
                (
                    t1["tenantId"],
                    wex_id,
                    t1["userId"],
                    t1["workspaceId"],
                    sha256_hex("html"),
                    b"<html>ok</html>",
                    now,
                ),
            )

        # Link mmi & wex artifacts to a message in main_ch
        link_msg = client.post(
            f"/v1/ui/channels/{main_ch['id']}/messages",
            headers=h1,
            json={"content": "Attached artifacts", "artifactIds": [mmi_id, wex_id]},
        )
        assert link_msg.status_code == 201

        # Create real watch via /v1/watches
        w_res = client.post(
            "/v1/watches",
            headers=h1,
            json={
                "timezoneId": "UTC",
                "targetUrl": "https://example.com/watch?token=secret",
                "maxOccurrences": 5,
            },
        )
        assert w_res.status_code == 201

        # Activity projection on PG
        act_all = client.get("/v1/ui/activity", headers=h1, params={"filter": "all"})
        assert act_all.status_code == 200
        assert act_all.json()["badgeCounts"]["pendingApprovals"] == 1
        assert act_all.json()["badgeCounts"]["activeWatches"] == 1
        assert act_all.json()["badgeCounts"]["runningRuns"] >= 1
        ops.assert_secret_free_payload(act_all.json())

        act_run = client.get("/v1/ui/activity", headers=h1, params={"filter": "running"})
        reconcile_items = [x for x in act_run.json()["items"] if x["taskId"] == sp_task_id]
        assert len(reconcile_items) == 1
        assert reconcile_items[0]["reconciliationRequired"] is True
        assert reconcile_items[0]["unknownEffectCount"] == 1
        assert reconcile_items[0]["spaceId"] == sp["id"]
        assert reconcile_items[0]["channelId"] == main_ch["id"]

        act_watch = client.get("/v1/ui/activity", headers=h1, params={"filter": "watch"})
        assert len(act_watch.json()["items"]) == 1
        assert act_watch.json()["items"][0]["kind"] == "watch"

        # Artifacts projection on PG across all 3 artifact tables
        art_res = client.get("/v1/ui/artifacts", headers=h1, params={"scopeKind": "space", "scopeId": sp["id"]})
        assert art_res.status_code == 200
        arts = art_res.json()["items"]
        assert {a["id"] for a in arts} == {gen_id, mmi_id, wex_id}
        ops.assert_secret_free_payload(art_res.json())

        # 5. Cross-tenant / cross-owner 404 isolation
        assert client.get("/v1/ui/spaces", headers=h2).json()["items"] == []
        assert client.get(f"/v1/ui/spaces/{sp['id']}/channels", headers=h2).status_code == 404
        assert client.post(f"/v1/ui/proposals/{prop_id}/accept", headers=h2).status_code == 404
        assert (
            client.get("/v1/ui/artifacts", headers=h2, params={"scopeKind": "space", "scopeId": sp["id"]}).status_code
            == 404
        )

    # 6. Direct FORCED RLS fail-closed check (missing aiagent.owner_user_id must fail closed!)
    with dbs["api"].tx(tenant=t1["tenantId"]) as c:
        assert c.execute("SELECT count(*) AS n FROM agent.ui_spaces").fetchone()["n"] == 0  # type: ignore[index]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with dbs["api"].tx(tenant=t1["tenantId"]) as c:
            c.execute(
                "INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name)"
                " VALUES (%s,%s,%s,%s,'space','unauth')",
                (uuid7(), t1["tenantId"], t1["userId"], t1["workspaceId"]),
            )

    # 7. Same-tenant different-owner RLS isolation via PostgresUiSpacesStore
    same_t_other_u = uuid7()
    same_t_other_w = uuid7()
    with dbs["owner"].conn() as oc, oc.transaction():
        oc.execute("INSERT INTO agent.users(id) VALUES (%s)", (same_t_other_u,))
        oc.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s,%s,'member')",
            (t1["tenantId"], same_t_other_u),
        )
        oc.execute(
            "INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)",
            (t1["tenantId"], same_t_other_w, same_t_other_u),
        )
    pg_store = PostgresUiSpacesStore(dbs["api"])
    other_scope = Scope(t1["tenantId"], same_t_other_u, same_t_other_w)
    assert pg_store.list_spaces(other_scope) == []

    # 8. aiagent_ops has SELECT only (INSERT/UPDATE/DELETE denied)
    with dbs["ops"].conn() as ops_c:
        assert ops_c.execute("SELECT count(*) AS n FROM agent.ui_spaces").fetchone()["n"] >= 1  # type: ignore[index]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with dbs["ops"].conn() as ops_c:
            ops_c.execute(
                "INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name)"
                " VALUES (%s,%s,%s,%s,'space','ops-denied')",
                (uuid7(), t1["tenantId"], t1["userId"], t1["workspaceId"]),
            )


def test_migration_0063_down_up_roundtrip(pg: PgEnv) -> None:
    del pg
    env = make_database("aiagent_ui63")
    try:
        os.environ["AIAGENT_ALLOW_DOWN"] = "1"
        expected_down = list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        assert migrate.down(env.owner, 0) == expected_down
        assert migrate.up(env.owner) == list(range(1, migrate.APP_SCHEMA_VERSION + 1))
        with connect(env.owner) as c:
            migrate.check_compatible(c)
            for tbl in ("ui_spaces", "ui_channels", "ui_threads", "ui_messages", "ui_notes", "ui_space_proposals"):
                row = c.execute("SELECT to_regclass(%s) AS reg", (f"agent.{tbl}",)).fetchone()
                assert row is not None and row["reg"] is not None
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(env.name)


def test_ui_messages_pg_cursor_pagination_10050_rows(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Real PostgreSQL 10,050+ row keyset cursor pagination with identical-timestamp clusters & mid-walk inserts."""
    t1 = admin.provision_tenant(pg.owner)
    h1 = _hdr(t1["token"])

    app = create_app(dbs["api"])
    with TestClient(app) as client:
        sp_res = client.post("/v1/ui/spaces", headers=h1, json={"name": "PG Cursor 10k"})
        assert sp_res.status_code == 201
        space_id = sp_res.json()["space"]["id"]
        ch_id = sp_res.json()["defaultChannel"]["id"]

        th_res = client.post(f"/v1/ui/channels/{ch_id}/threads", headers=h1, json={"title": "PG Cursor Thread"})
        assert th_res.status_code == 201
        th_id = th_res.json()["thread"]["id"]

        base_dt = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
        cluster_dt = base_dt + timedelta(minutes=30)

        ch_rows_to_insert: list[tuple[Any, ...]] = []
        ch_expected: list[tuple[datetime, str]] = []
        for idx in range(10050):
            # Include a 120-row identical-timestamp cluster spanning multiple limit=50 page boundaries
            ts = cluster_dt if 5000 <= idx < 5120 else base_dt + timedelta(milliseconds=idx)
            mid = uuid7()
            ch_rows_to_insert.append(
                (
                    mid,
                    space_id,
                    ch_id,
                    None,
                    t1["tenantId"],
                    t1["userId"],
                    t1["workspaceId"],
                    "user" if idx % 2 == 0 else "assistant",
                    f"pg-msg-{idx}",
                    ts,
                    ts,
                )
            )
            ch_expected.append((ts, mid))

        th_cluster_dt = base_dt + timedelta(hours=2)
        th_rows_to_insert: list[tuple[Any, ...]] = []
        th_expected: list[tuple[datetime, str]] = []
        for idx in range(115):
            ts = th_cluster_dt if 30 <= idx < 100 else base_dt + timedelta(seconds=idx)
            mid = uuid7()
            th_rows_to_insert.append(
                (
                    mid,
                    space_id,
                    ch_id,
                    th_id,
                    t1["tenantId"],
                    t1["userId"],
                    t1["workspaceId"],
                    "user",
                    f"pg-th-msg-{idx}",
                    ts,
                    ts,
                )
            )
            th_expected.append((ts, mid))

        with dbs["owner"].conn() as oc, oc.transaction():
            with oc.cursor() as cur:
                cur.executemany(
                    "INSERT INTO agent.ui_messages"
                    " (id, space_id, channel_id, thread_id, tenant_id, owner_user_id, workspace_id,"
                    "  role, content, created_at, updated_at)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    ch_rows_to_insert + th_rows_to_insert,
                )

        ch_expected.sort(key=lambda pair: (pair[0], pair[1]))
        th_expected.sort(key=lambda pair: (pair[0], pair[1]))

        # 1. Fetch page 1 (latest 50)
        p1_resp = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h1, params={"limit": 50})
        assert p1_resp.status_code == 200
        p1 = p1_resp.json()
        assert len(p1["items"]) == 50
        assert p1["pageInfo"]["hasMoreOlder"] is True
        assert p1["pageInfo"]["hasMoreNewer"] is False
        initial_newest_cursor = p1["pageInfo"]["newestCursor"]
        next_before = p1["pageInfo"]["nextBeforeCursor"]
        assert next_before == p1["pageInfo"]["oldestCursor"]

        # 2. Validation checks on PG route
        assert (
            client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h1, params={"before": "bad-cur"}).status_code == 422
        )
        unpadded = next_before.rstrip("=")
        if len(unpadded) != len(next_before):
            assert (
                client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h1, params={"before": unpadded}).status_code
                == 422
            )
        assert (
            client.get(
                f"/v1/ui/channels/{ch_id}/messages",
                headers=h1,
                params={"before": next_before, "after": initial_newest_cursor},
            ).status_code
            == 422
        )

        # 3. Insert 15 new tail rows mid-walk and verify backward walk has 0 duplicates & 0 skips
        appended_ids: list[str] = []
        for idx in range(15):
            r_post = client.post(
                f"/v1/ui/channels/{ch_id}/messages",
                headers=h1,
                json={"content": f"pg-tail-{idx}"},
            )
            assert r_post.status_code == 201
            appended_ids.append(r_post.json()["message"]["id"])

        collected_backward: list[str] = [m["id"] for m in p1["items"]]
        cursor = next_before
        pages = 1
        while cursor:
            pg_resp = client.get(
                f"/v1/ui/channels/{ch_id}/messages", headers=h1, params={"limit": 50, "before": cursor}
            )
            assert pg_resp.status_code == 200
            pg_json = pg_resp.json()
            assert pg_json["pageInfo"]["hasMoreNewer"] is True
            page_ids = [m["id"] for m in pg_json["items"]]
            collected_backward = page_ids + collected_backward
            cursor = pg_json["pageInfo"]["nextBeforeCursor"]
            pages += 1

        assert pages == 201  # 10,050 / 50
        assert len(collected_backward) == 10050
        assert len(set(collected_backward)) == 10050
        assert collected_backward == [pair[1] for pair in ch_expected]

        # 4. Forward after=<initial_newest_cursor> retrieves the exact 15 appended rows
        after_resp = client.get(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h1,
            params={"limit": 50, "after": initial_newest_cursor},
        )
        assert after_resp.status_code == 200
        after_json = after_resp.json()
        assert [m["id"] for m in after_json["items"]] == appended_ids
        assert after_json["pageInfo"]["hasMoreOlder"] is True
        assert after_json["pageInfo"]["hasMoreNewer"] is False

        # 5. Thread backward & forward cursor pagination across identical-timestamp cluster
        th_collected: list[str] = []
        th_cursor: str | None = None
        th_first_page_newest: str | None = None
        while True:
            th_params: dict[str, Any] = {"limit": 50}
            if th_cursor:
                th_params["before"] = th_cursor
            th_page = client.get(f"/v1/ui/threads/{th_id}/messages", headers=h1, params=th_params)
            assert th_page.status_code == 200
            th_json = th_page.json()
            if th_first_page_newest is None:
                th_first_page_newest = th_json["pageInfo"]["oldestCursor"]
            th_collected = [m["id"] for m in th_json["items"]] + th_collected
            th_cursor = th_json["pageInfo"]["nextBeforeCursor"]
            if not th_cursor:
                break
        assert th_collected == [pair[1] for pair in th_expected]

        assert th_first_page_newest is not None
        th_fwd = client.get(
            f"/v1/ui/threads/{th_id}/messages", headers=h1, params={"limit": 50, "after": th_first_page_newest}
        )
        assert th_fwd.status_code == 200
        assert [m["id"] for m in th_fwd.json()["items"]] == [pair[1] for pair in th_expected[-49:]]
