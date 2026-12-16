"""Spaces V8 backend API, security isolation, migration 0053, and projection tests."""

from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

from aiagent_api.app import create_app
from aiagent_api.ui_spaces_routes import InMemoryUiSpacesStore, PostgresUiSpacesStore
from aiagent_core import migrate, ops
from aiagent_core.commands import Scope
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from fastapi.testclient import TestClient


class _AuthDb:
    """Minimal Database stub supporting bearer token resolution and tracking SQL calls."""

    def __init__(self) -> None:
        self.tokens: dict[bytes, dict[str, str]] = {}
        self.tx_calls: list[tuple[str | None, list[tuple[str, Any]]]] = []

    def register_token(self, token: str, *, tenant_id: str, user_id: str, workspace_id: str) -> None:
        self.tokens[sha256_bytes(token.encode("utf-8"))] = {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "workspace_id": workspace_id,
        }

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        if "resolve_api_token" in sql and params:
            return self.tokens.get(params[0])
        return None

    @contextmanager
    def tx(self, tenant: str | None = None):
        executed: list[tuple[str, Any]] = []
        self.tx_calls.append((tenant, executed))

        class _Cur:
            def execute(self, sql: str, params: Any = None):
                executed.append((sql, params))
                return self

            def fetchall(self) -> list[dict[str, Any]]:
                return []

            def fetchone(self) -> dict[str, Any] | None:
                return None

        yield _Cur()

    def close(self) -> None:
        return None


def _valid_surface() -> dict[str, Any]:
    return {
        "schemaVersion": 1,
        "catalog": "aiagent.basic.v1",
        "surfaceId": "summary-card-1",
        "revision": 1,
        "root": "root-col",
        "fallbackText": "Summary fallback",
        "actions": [],
        "nodes": [
            {"id": "root-col", "kind": "Column", "children": ["txt-1"]},
            {"id": "txt-1", "kind": "Text", "props": {"text": "Clean declarative output"}},
        ],
    }


def _make_env(
    *,
    model_catalog_provider: Any = None,
    task_dispatcher: Any = None,
) -> tuple[_AuthDb, InMemoryUiSpacesStore, TestClient, dict[str, dict[str, str]]]:
    db = _AuthDb()
    store = InMemoryUiSpacesStore()
    users = {
        "a": {
            "token": "tok_owner_a_123456",
            "tenant_id": uuid7(),
            "user_id": uuid7(),
            "workspace_id": uuid7(),
        },
        "b_same_tenant": {
            "token": "tok_owner_b_123456",
            "tenant_id": "",
            "user_id": uuid7(),
            "workspace_id": uuid7(),
        },
        "c_other_tenant": {
            "token": "tok_owner_c_123456",
            "tenant_id": uuid7(),
            "user_id": uuid7(),
            "workspace_id": uuid7(),
        },
    }
    users["b_same_tenant"]["tenant_id"] = users["a"]["tenant_id"]
    for u in users.values():
        db.register_token(
            u["token"],
            tenant_id=u["tenant_id"],
            user_id=u["user_id"],
            workspace_id=u["workspace_id"],
        )
    app = create_app(
        db,  # type: ignore[arg-type]
        ui_spaces_store=store,
        model_catalog_provider=model_catalog_provider,
        ui_task_dispatcher=task_dispatcher,
    )
    return db, store, TestClient(app), users


def _hdr(user: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {user['token']}"}


def test_personal_chats_crud_search_pin_archive_cas_and_delete_preserves_tasks() -> None:
    _, store, client, users = _make_env()
    with client:
        assert client.get("/v1/ui/chats").status_code == 401

        h_a = _hdr(users["a"])
        r1 = client.post("/v1/ui/chats", headers=h_a, json={"title": "Quarterly Review", "icon": "📊"})
        assert r1.status_code == 201
        chat1 = r1.json()["chat"]
        assert chat1["kind"] == "personal"
        assert chat1["revision"] == 1
        assert chat1["defaultChannelId"]
        ops.assert_secret_free_payload(r1.json())

        r2 = client.post("/v1/ui/chats", headers=h_a, json={"title": "Daily Scratchpad"})
        assert r2.status_code == 201
        chat2 = r2.json()["chat"]

        # Seed an authoritative task linked to a message in chat1
        task_id = uuid7()
        run_id = uuid7()
        store.tasks.append(
            {
                "id": task_id,
                "tenant_id": users["a"]["tenant_id"],
                "owner_user_id": users["a"]["user_id"],
                "workspace_id": users["a"]["workspace_id"],
                "status_code": "SUCCEEDED",
                "profile_code": "default",
                "goal_revision": 1,
                "active_run_id": run_id,
                "run_state": "SUCCEEDED",
                "goal_text": "Generate Q4 summary",
                "deadline_at": None,
                "lease_expires_at": None,
                "error_code": None,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
            }
        )
        msg_r = client.post(
            f"/v1/ui/channels/{chat1['defaultChannelId']}/messages",
            headers=h_a,
            json={"content": "Summarize Q4"},
        )
        assert msg_r.status_code == 201
        store.messages[msg_r.json()["message"]["id"]]["task_id"] = task_id
        store.messages[msg_r.json()["message"]["id"]]["run_id"] = run_id

        # Search & pin & archive
        q_res = client.get("/v1/ui/chats", headers=h_a, params={"q": "Quarterly"})
        assert q_res.status_code == 200
        assert [c["id"] for c in q_res.json()["items"]] == [chat1["id"]]

        # CAS mismatch returns 409
        bad_patch = client.patch(
            f"/v1/ui/chats/{chat1['id']}",
            headers=h_a,
            json={"title": "Stale Update", "expectedRevision": 99},
        )
        assert bad_patch.status_code == 409

        # Pin chat2 and archive chat1
        p2 = client.patch(
            f"/v1/ui/chats/{chat2['id']}",
            headers=h_a,
            json={"pinned": True, "expectedRevision": 1},
        )
        assert p2.status_code == 200
        assert p2.json()["chat"]["pinned"] is True
        assert p2.json()["chat"]["revision"] == 2

        p1 = client.patch(
            f"/v1/ui/chats/{chat1['id']}",
            headers=h_a,
            json={"archived": True, "expectedRevision": 1},
        )
        assert p1.status_code == 200
        assert p1.json()["chat"]["archived"] is True

        active_list = client.get("/v1/ui/chats", headers=h_a)
        assert [c["id"] for c in active_list.json()["items"]] == [chat2["id"]]

        all_list = client.get("/v1/ui/chats", headers=h_a, params={"includeArchived": "true"})
        assert {c["id"] for c in all_list.json()["items"]} == {chat1["id"], chat2["id"]}

        # Soft-delete chat1 MUST NOT delete authoritative tasks/runs
        del_r = client.delete(f"/v1/ui/chats/{chat1['id']}", headers=h_a)
        assert del_r.status_code == 200
        assert len(store.tasks) == 1
        assert store.tasks[0]["id"] == task_id
        act_r = client.get("/v1/ui/activity", headers=h_a, params={"filter": "completed"})
        assert act_r.status_code == 200
        assert any(item["taskId"] == task_id for item in act_r.json()["items"])

        # Deleted chat returns 404 on further access
        assert client.patch(f"/v1/ui/chats/{chat1['id']}", headers=h_a, json={"title": "x"}).status_code == 404


def test_spaces_channels_threads_and_notes_isolation() -> None:
    _, store, client, users = _make_env()
    with client:
        h_a = _hdr(users["a"])
        # Create Space -> atomically creates default 'メイン' channel
        sp_r = client.post(
            "/v1/ui/spaces",
            headers=h_a,
            json={"name": "Product Launch", "icon": "🚀", "accent": "#4f46e5", "description": "Q1 launch"},
        )
        assert sp_r.status_code == 201
        space = sp_r.json()["space"]
        main_ch = sp_r.json()["defaultChannel"]
        assert space["kind"] == "space"
        assert main_ch["kind"] == "main"
        assert main_ch["isDefault"] is True
        assert main_ch["name"] == "メイン"

        # Default main channel cannot be archived or deleted
        assert client.patch(f"/v1/ui/channels/{main_ch['id']}", headers=h_a, json={"archived": True}).status_code == 409
        assert client.delete(f"/v1/ui/channels/{main_ch['id']}", headers=h_a).status_code == 409

        # Personal chat forbids sub-channel creation
        chat_r = client.post("/v1/ui/chats", headers=h_a, json={"title": "Solo"})
        assert (
            client.post(
                f"/v1/ui/spaces/{chat_r.json()['chat']['id']}/channels", headers=h_a, json={"name": "Sub"}
            ).status_code
            == 409
        )

        # Post message in main channel, then branch a channel and a thread
        m_main = client.post(
            f"/v1/ui/channels/{main_ch['id']}/messages",
            headers=h_a,
            json={"content": "Parent planning message"},
        )
        assert m_main.status_code == 201
        parent_msg_id = m_main.json()["message"]["id"]

        br_ch = client.post(
            f"/v1/ui/spaces/{space['id']}/channels",
            headers=h_a,
            json={"name": "Design", "originChannelId": main_ch["id"], "originMessageId": parent_msg_id},
        )
        assert br_ch.status_code == 201
        design_ch = br_ch.json()["channel"]
        assert design_ch["originChannelId"] == main_ch["id"]
        assert design_ch["originMessageId"] == parent_msg_id

        # Create thread off main channel message -> never duplicates parent history
        th_r = client.post(
            f"/v1/ui/channels/{main_ch['id']}/threads",
            headers=h_a,
            json={"title": "Deep dive", "originMessageId": parent_msg_id},
        )
        assert th_r.status_code == 201
        thread = th_r.json()["thread"]
        assert thread["originMessageId"] == parent_msg_id

        th_msgs_empty = client.get(f"/v1/ui/threads/{thread['id']}/messages", headers=h_a)
        assert th_msgs_empty.status_code == 200
        assert th_msgs_empty.json()["items"] == []

        th_post = client.post(
            f"/v1/ui/threads/{thread['id']}/messages",
            headers=h_a,
            json={"content": "Thread-only reply"},
        )
        assert th_post.status_code == 201
        assert th_post.json()["message"]["threadId"] == thread["id"]

        # Channel message list excludes thread replies; thread list excludes parent messages
        assert [
            m["content"] for m in client.get(f"/v1/ui/channels/{main_ch['id']}/messages", headers=h_a).json()["items"]
        ] == ["Parent planning message"]
        assert [
            m["content"] for m in client.get(f"/v1/ui/threads/{thread['id']}/messages", headers=h_a).json()["items"]
        ] == ["Thread-only reply"]

        # Notes scope isolation + secret-like text guard + length limit
        n_ok = client.post(
            "/v1/ui/notes",
            headers=h_a,
            json={
                "scopeKind": "channel",
                "scopeId": design_ch["id"],
                "title": "Design decisions",
                "body": "Use clean modular layout.",
                "shareScope": "space",
            },
        )
        assert n_ok.status_code == 201
        note = n_ok.json()["note"]
        assert client.get(
            "/v1/ui/notes", headers=h_a, params={"scopeKind": "channel", "scopeId": design_ch["id"]}
        ).json()["items"] == [note]
        assert (
            client.get("/v1/ui/notes", headers=h_a, params={"scopeKind": "channel", "scopeId": main_ch["id"]}).json()[
                "items"
            ]
            == []
        )

        # Secret-like note rejected
        n_sec = client.post(
            "/v1/ui/notes",
            headers=h_a,
            json={
                "scopeKind": "space",
                "scopeId": space["id"],
                "title": "Creds",
                "body": "api_key=super_secret_value_123456",
            },
        )
        assert n_sec.status_code == 422
        assert n_sec.json()["detail"]["error"] == "SECRET_LIKE_CONTENT_REJECTED"

        # Oversized note rejected
        n_big = client.post(
            "/v1/ui/notes",
            headers=h_a,
            json={
                "scopeKind": "space",
                "scopeId": space["id"],
                "title": "Too long",
                "body": "x" * 20001,
            },
        )
        assert n_big.status_code == 422

        # Update & delete note
        n_upd = client.patch(
            f"/v1/ui/notes/{note['id']}",
            headers=h_a,
            json={"body": "Updated note body", "expectedRevision": 1},
        )
        assert n_upd.status_code == 200
        assert n_upd.json()["note"]["revision"] == 2
        assert client.delete(f"/v1/ui/notes/{note['id']}", headers=h_a).status_code == 200
        assert len(store.notes) == 0


def test_space_proposal_accept_idempotency_no_run_duplication_and_dismiss() -> None:
    _, store, client, users = _make_env()
    with client:
        h_a = _hdr(users["a"])
        chat_r = client.post("/v1/ui/chats", headers=h_a, json={"title": "Research Chat"})
        ch_id = chat_r.json()["chat"]["defaultChannelId"]

        m1 = client.post(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, json={"content": "Idea 1"}).json()["message"]
        # Simulate that m1 had an attached task/run in the origin chat
        store.messages[m1["id"]]["task_id"] = uuid7()
        store.messages[m1["id"]]["run_id"] = uuid7()

        prop_r = client.post(
            f"/v1/ui/channels/{ch_id}/proposals",
            headers=h_a,
            json={
                "idempotencyKey": "promote-space-1",
                "title": "Research Space",
                "description": "Promoted from chat",
                "messageIds": [m1["id"]],
                "payload": {"taskId": "forged-task", "runs": ["forged-run"], "note": "kept"},
            },
        )
        assert prop_r.status_code == 201
        prop = prop_r.json()["proposal"]
        assert "taskId" not in prop["payload"]
        assert "runs" not in prop["payload"]

        # Idempotent replay on create_proposal with mismatched payload -> 409
        assert (
            client.post(
                f"/v1/ui/channels/{ch_id}/proposals",
                headers=h_a,
                json={
                    "idempotencyKey": "promote-space-1",
                    "title": "Research Space",
                    "description": "Tampered",
                    "messageIds": [m1["id"]],
                },
            ).status_code
            == 409
        )

        # Accept proposal
        acc1 = client.post(f"/v1/ui/proposals/{prop['id']}/accept", headers=h_a)
        assert acc1.status_code == 200
        d1 = acc1.json()
        assert d1["idempotentReplay"] is False
        created_space_id = d1["createdSpaceId"]
        def_ch_id = d1["defaultChannelId"]

        # Copied messages in new space MUST NOT copy task_id / run_id
        copied_msgs = client.get(f"/v1/ui/channels/{def_ch_id}/messages", headers=h_a).json()["items"]
        assert len(copied_msgs) == 1
        assert copied_msgs[0]["content"] == "Idea 1"
        assert copied_msgs[0]["taskId"] is None
        assert copied_msgs[0]["runId"] is None
        assert copied_msgs[0]["proposalId"] == prop["id"]
        assert len(store.tasks) == 0

        # Idempotent replay on accept returns SAME createdSpaceId with zero duplicates
        acc2 = client.post(f"/v1/ui/proposals/{prop['id']}/accept", headers=h_a)
        assert acc2.status_code == 200
        d2 = acc2.json()
        assert d2["idempotentReplay"] is True
        assert d2["createdSpaceId"] == created_space_id
        assert len(client.get(f"/v1/ui/channels/{def_ch_id}/messages", headers=h_a).json()["items"]) == 1
        assert len([s for s in store.spaces.values() if s["kind"] == "space"]) == 1

        # Cannot dismiss an already accepted proposal
        assert client.post(f"/v1/ui/proposals/{prop['id']}/dismiss", headers=h_a).status_code == 409

        # Second proposal dismissed -> cannot accept
        prop2 = client.post(
            f"/v1/ui/channels/{ch_id}/proposals",
            headers=h_a,
            json={"idempotencyKey": "promote-space-2", "title": "Rejected Space"},
        ).json()["proposal"]
        dis = client.post(f"/v1/ui/proposals/{prop2['id']}/dismiss", headers=h_a)
        assert dis.status_code == 200
        assert dis.json()["proposal"]["status"] == "dismissed"
        assert client.post(f"/v1/ui/proposals/{prop2['id']}/accept", headers=h_a).status_code == 409


def test_message_ui_ir_validation_idempotency_and_model_allowlist_dispatch() -> None:
    dispatched_calls: list[dict[str, Any]] = []

    def _catalog_provider(_tenant_id: str) -> dict[str, Any]:
        return {
            "schemaVersion": "1.0",
            "gatewayConnected": True,
            "models": [
                {"model": "claude-sonnet-5-5", "selectable": True, "enabled": True},
                {"model": "blocked-model", "selectable": False, "enabled": False, "reason": "MODEL_DISABLED"},
            ],
        }

    def _dispatcher(
        s: Scope, goal: str, *, profile: str, model: str | None, idempotency_key: str | None
    ) -> dict[str, str]:
        dispatched_calls.append(
            {"tenant": s.tenant_id, "goal": goal, "profile": profile, "model": model, "idem": idempotency_key}
        )
        return {"taskId": uuid7(), "runId": uuid7()}

    _, _, client, users = _make_env(model_catalog_provider=_catalog_provider, task_dispatcher=_dispatcher)
    with client:
        h_a = _hdr(users["a"])
        ch_id = client.post("/v1/ui/chats", headers=h_a, json={"title": "AI Chat"}).json()["chat"]["defaultChannelId"]

        # 1. Adversarial uiSurface (spoofed approval action + script tag) MUST be rejected via ui_ir
        bad_surface = _valid_surface()
        bad_surface["actions"] = [{"id": "act-1", "kind": "ApproveToolIntent", "label": "Approve"}]
        r_bad_ir = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Look at this", "uiSurface": bad_surface},
        )
        assert r_bad_ir.status_code == 422
        assert r_bad_ir.json()["detail"]["error"] == "INVALID_UI_SURFACE"

        # 2. Disallowed / unknown model rejected by allowlist
        r_unk = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Run task", "model": "evil-unlisted-model", "dispatchTask": True},
        )
        assert r_unk.status_code == 422
        assert r_unk.json()["detail"]["error"] == "UNKNOWN_MODEL"

        r_dis = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Run task", "model": "blocked-model", "dispatchTask": True},
        )
        assert r_dis.status_code == 422
        assert r_dis.json()["detail"]["error"] == "MODEL_DISABLED"

        # 3. Valid uiSurface + allowlisted model + idempotencyKey replay
        good_payload = {
            "idempotencyKey": "msg-idem-1",
            "content": "Analyze metrics",
            "model": "claude-sonnet-5-5",
            "uiSurface": _valid_surface(),
            "dispatchTask": True,
        }
        r_ok = client.post(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, json=good_payload)
        assert r_ok.status_code == 201
        d_ok = r_ok.json()
        assert d_ok["replayed"] is False
        assert d_ok["taskDispatchError"] is None
        assert d_ok["message"]["taskId"] is not None
        assert d_ok["message"]["runId"] is not None
        assert len(dispatched_calls) == 1

        # Replay with same idempotencyKey returns SAME message and does NOT re-dispatch
        r_rep = client.post(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, json=good_payload)
        assert r_rep.status_code == 201
        assert r_rep.json()["replayed"] is True
        assert r_rep.json()["message"]["id"] == d_ok["message"]["id"]
        assert len(dispatched_calls) == 1

        # Reusing idempotencyKey with different content fails with 409
        r_conflict = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"idempotencyKey": "msg-idem-1", "content": "Different prompt"},
        )
        assert r_conflict.status_code == 409

    # 4. When dispatchTask=True and commands.submit_task fails (no PG), explicit taskDispatchError is returned without faking execution
    _, _, client_unwired, users2 = _make_env()
    with client_unwired:
        h2 = _hdr(users2["a"])
        ch2 = client_unwired.post("/v1/ui/chats", headers=h2, json={"title": "Unwired"}).json()["chat"][
            "defaultChannelId"
        ]
        r_err = client_unwired.post(
            f"/v1/ui/channels/{ch2}/messages",
            headers=h2,
            json={"content": "Run without PG", "dispatchTask": True},
        )
        assert r_err.status_code == 201
        body_err = r_err.json()
        assert body_err["message"]["taskId"] is None
        assert body_err["message"]["runId"] is None
        assert body_err["taskDispatchError"] is not None
        assert body_err["taskDispatchError"]["code"] in ("FORBIDDEN", "TASK_DISPATCH_UNAVAILABLE")

        # Content > 20000 when dispatchTask=True must be rejected upfront with 422
        r_long = client_unwired.post(
            f"/v1/ui/channels/{ch2}/messages",
            headers=h2,
            json={"content": "x" * 20001, "dispatchTask": True},
        )
        assert r_long.status_code == 422
        assert r_long.json()["detail"]["error"] == "CONTENT_TOO_LONG_FOR_DISPATCH"


def test_activity_and_artifacts_projections_watch_vs_run_unknown_and_badges() -> None:
    _, store, client, users = _make_env()
    with client:
        h_a = _hdr(users["a"])
        t_id = users["a"]["tenant_id"]
        u_id = users["a"]["user_id"]
        w_id = users["a"]["workspace_id"]
        now = datetime.now(UTC)

        # Create a space + channel and a linked message
        sp_res = client.post("/v1/ui/spaces", headers=h_a, json={"name": "Ops Space"}).json()
        sp_id = sp_res["space"]["id"]
        ch_id = sp_res["defaultChannel"]["id"]
        task_unknown_id = uuid7()
        run_unknown_id = uuid7()
        task_done_id = uuid7()
        run_done_id = uuid7()
        art_gen_id = uuid7()
        art_other_owner_id = uuid7()

        # 5) Artifacts (owned + other-owner that must NOT leak)
        store.artifacts.append(
            {
                "id": art_gen_id,
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "workspace_id": w_id,
                "task_id": task_unknown_id,
                "run_id": run_unknown_id,
                "artifact_kind": "generated",
                "file_name": "report.pdf",
                "format": "pdf",
                "mime_type": "application/pdf",
                "byte_length": 4096,
                "status": "verified",
                "storage_key": "should-never-appear",
                "created_at": now,
                "expires_at": now + timedelta(days=7),
            }
        )
        store.artifacts.append(
            {
                "id": art_other_owner_id,
                "tenant_id": t_id,
                "owner_user_id": users["b_same_tenant"]["user_id"],
                "workspace_id": users["b_same_tenant"]["workspace_id"],
                "task_id": None,
                "run_id": None,
                "artifact_kind": "generated",
                "file_name": "secret-other.pdf",
                "format": "pdf",
                "mime_type": "application/pdf",
                "byte_length": 1024,
                "status": "verified",
                "created_at": now,
                "expires_at": now + timedelta(days=7),
            }
        )

        # Foreign artifact attachment MUST fail closed with 404 ARTIFACT_NOT_FOUND
        m_foreign = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Should reject foreign artifact", "artifactIds": [art_gen_id, art_other_owner_id]},
        )
        assert m_foreign.status_code == 404
        assert m_foreign.json()["detail"]["error"] == "ARTIFACT_NOT_FOUND"

        m_r = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Run deployment check", "artifactIds": [art_gen_id]},
        )
        assert m_r.status_code == 201
        store.messages[m_r.json()["message"]["id"]]["task_id"] = task_unknown_id
        store.messages[m_r.json()["message"]["id"]]["run_id"] = run_unknown_id
        store.messages[m_r.json()["message"]["id"]]["artifact_ids_json"] = [art_gen_id, art_other_owner_id]

        # Seed: 1) Task with UNKNOWN tool intent (must stay reconciliation/running, never masked as completed!)
        store.tasks.append(
            {
                "id": task_unknown_id,
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "workspace_id": w_id,
                "status_code": "RUNNING",
                "profile_code": "default",
                "goal_revision": 1,
                "active_run_id": run_unknown_id,
                "run_state": "RUNNING",
                "goal_text": "Deploy with sk-ant-secretvalue12345",
                "deadline_at": now - timedelta(minutes=5),
                "lease_expires_at": now - timedelta(minutes=2),
                "error_code": None,
                "created_at": now - timedelta(minutes=10),
                "updated_at": now,
            }
        )
        store.tool_intents.append({"tenant_id": t_id, "task_id": task_unknown_id, "status_code": "UNKNOWN"})
        # 2) Completed task
        store.tasks.append(
            {
                "id": task_done_id,
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "workspace_id": w_id,
                "status_code": "SUCCEEDED",
                "profile_code": "default",
                "goal_revision": 1,
                "active_run_id": run_done_id,
                "run_state": "SUCCEEDED",
                "goal_text": "Completed check",
                "deadline_at": None,
                "lease_expires_at": None,
                "error_code": None,
                "created_at": now - timedelta(minutes=20),
                "updated_at": now - timedelta(minutes=15),
            }
        )
        # 3) Pending approval
        store.approval_records.append(
            {
                "id": uuid7(),
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "task_id": task_unknown_id,
                "run_id": run_unknown_id,
                "tool_key": "http.post",
                "safe_summary": "Approve external webhook",
                "decision_code": "PENDING",
                "goal_revision": 1,
                "expires_at": now + timedelta(hours=1),
                "requested_at": now,
                "decided_at": None,
                "record_version": 1,
            }
        )
        # 4) Active watch
        watch_id = uuid7()
        store.watches.append(
            {
                "watch_id": watch_id,
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "workspace_id": w_id,
                "timezone_id": "UTC",
                "local_hour": 9,
                "local_minute": 0,
                "start_utc": now - timedelta(days=1),
                "max_occurrences": 10,
                "revision": 1,
                "active": True,
                "target_url": "https://user:pass@example.com/status?token=secret",
                "source_config_json": {"lifecycleState": "active"},
                "profile_code": "default",
                "auto_dispatch_enabled": True,
                "created_at": now - timedelta(hours=1),
                "updated_at": now - timedelta(minutes=1),
            }
        )
        # 5) Artifacts already seeded above before posting message

        # Activity: all
        act_all = client.get("/v1/ui/activity", headers=h_a, params={"filter": "all"})
        assert act_all.status_code == 200
        d_all = act_all.json()
        assert d_all["badgeCounts"] == {"pendingApprovals": 1, "runningRuns": 1, "activeWatches": 1}
        ops.assert_secret_free_payload(d_all)
        for item in d_all["items"]:
            assert "progressPct" not in item

        # Running filter includes UNKNOWN/reconciliation run with origin deep link and stale/timedOut flags
        act_run = client.get("/v1/ui/activity", headers=h_a, params={"filter": "running"})
        run_items = act_run.json()["items"]
        assert len(run_items) == 1
        assert run_items[0]["kind"] == "run"
        assert run_items[0]["reconciliationRequired"] is True
        assert run_items[0]["unknownEffectCount"] == 1
        assert run_items[0]["stale"] is True
        assert run_items[0]["timedOut"] is True
        assert run_items[0]["spaceId"] == sp_id
        assert run_items[0]["channelId"] == ch_id

        # Completed filter MUST NOT include the UNKNOWN/reconciliation task
        act_comp = client.get("/v1/ui/activity", headers=h_a, params={"filter": "completed"})
        assert [x["taskId"] for x in act_comp.json()["items"]] == [task_done_id]

        # Watch filter returns watch with redacted URL
        act_watch = client.get("/v1/ui/activity", headers=h_a, params={"filter": "watch"})
        w_items = act_watch.json()["items"]
        assert len(w_items) == 1
        assert w_items[0]["kind"] == "watch"
        assert "pass" not in str(w_items[0]["targetUrl"])
        assert "secret" not in str(w_items[0]["targetUrl"])

        # Approval filter
        act_apr = client.get("/v1/ui/activity", headers=h_a, params={"filter": "approval"})
        assert len(act_apr.json()["items"]) == 1
        assert act_apr.json()["items"][0]["kind"] == "approval"

        # Artifacts projection: only owner's artifact returned, never other owner's, never storage_key
        art_r = client.get("/v1/ui/artifacts", headers=h_a, params={"scopeKind": "space", "scopeId": sp_id})
        assert art_r.status_code == 200
        arts = art_r.json()["items"]
        assert [a["id"] for a in arts] == [art_gen_id]
        assert "storage_key" not in arts[0]
        assert arts[0]["spaceId"] == sp_id
        assert arts[0]["channelId"] == ch_id


def test_cross_tenant_and_cross_owner_404_isolation() -> None:
    _, _, client, users = _make_env()
    with client:
        h_a = _hdr(users["a"])
        h_b = _hdr(users["b_same_tenant"])
        h_c = _hdr(users["c_other_tenant"])

        chat_a = client.post("/v1/ui/chats", headers=h_a, json={"title": "Private A"}).json()["chat"]
        sp_a = client.post("/v1/ui/spaces", headers=h_a, json={"name": "Space A"}).json()
        sp_id = sp_a["space"]["id"]
        ch_id = sp_a["defaultChannel"]["id"]
        th_id = client.post(f"/v1/ui/channels/{ch_id}/threads", headers=h_a, json={"title": "Thread A"}).json()[
            "thread"
        ]["id"]
        note_id = client.post(
            "/v1/ui/notes",
            headers=h_a,
            json={"scopeKind": "space", "scopeId": sp_id, "title": "Note A", "body": "Secret-free note"},
        ).json()["note"]["id"]
        prop_id = client.post(
            f"/v1/ui/channels/{ch_id}/proposals",
            headers=h_a,
            json={"idempotencyKey": "p-iso", "title": "Prop A"},
        ).json()["proposal"]["id"]

        for other_hdr in (h_b, h_c):
            assert client.get("/v1/ui/chats", headers=other_hdr).json()["items"] == []
            assert client.get("/v1/ui/spaces", headers=other_hdr).json()["items"] == []
            assert client.get("/v1/ui/notes", headers=other_hdr).json()["items"] == []
            assert client.get("/v1/ui/artifacts", headers=other_hdr).json()["items"] == []
            assert client.get("/v1/ui/activity", headers=other_hdr).json()["items"] == []

            assert (
                client.patch(f"/v1/ui/chats/{chat_a['id']}", headers=other_hdr, json={"title": "hijack"}).status_code
                == 404
            )
            assert client.delete(f"/v1/ui/chats/{chat_a['id']}", headers=other_hdr).status_code == 404
            assert client.patch(f"/v1/ui/spaces/{sp_id}", headers=other_hdr, json={"name": "hijack"}).status_code == 404
            assert client.delete(f"/v1/ui/spaces/{sp_id}", headers=other_hdr).status_code == 404
            assert client.get(f"/v1/ui/spaces/{sp_id}/channels", headers=other_hdr).status_code == 404
            assert (
                client.post(f"/v1/ui/spaces/{sp_id}/channels", headers=other_hdr, json={"name": "x"}).status_code == 404
            )
            assert client.patch(f"/v1/ui/channels/{ch_id}", headers=other_hdr, json={"name": "x"}).status_code == 404
            assert client.get(f"/v1/ui/channels/{ch_id}/messages", headers=other_hdr).status_code == 404
            assert (
                client.post(f"/v1/ui/channels/{ch_id}/messages", headers=other_hdr, json={"content": "x"}).status_code
                == 404
            )
            assert client.get(f"/v1/ui/channels/{ch_id}/threads", headers=other_hdr).status_code == 404
            assert (
                client.post(f"/v1/ui/channels/{ch_id}/threads", headers=other_hdr, json={"title": "x"}).status_code
                == 404
            )
            assert client.get(f"/v1/ui/threads/{th_id}/messages", headers=other_hdr).status_code == 404
            assert (
                client.post(f"/v1/ui/threads/{th_id}/messages", headers=other_hdr, json={"content": "x"}).status_code
                == 404
            )
            assert client.patch(f"/v1/ui/notes/{note_id}", headers=other_hdr, json={"title": "x"}).status_code == 404
            assert client.delete(f"/v1/ui/notes/{note_id}", headers=other_hdr).status_code == 404
            assert (
                client.post(
                    "/v1/ui/notes",
                    headers=other_hdr,
                    json={"scopeKind": "space", "scopeId": sp_id, "title": "x", "body": "y"},
                ).status_code
                == 404
            )
            assert (
                client.post(f"/v1/ui/channels/{ch_id}/proposals", headers=other_hdr, json={"title": "x"}).status_code
                == 404
            )
            assert client.post(f"/v1/ui/proposals/{prop_id}/accept", headers=other_hdr).status_code == 404
            assert client.post(f"/v1/ui/proposals/{prop_id}/dismiss", headers=other_hdr).status_code == 404
            assert (
                client.get(
                    "/v1/ui/artifacts", headers=other_hdr, params={"scopeKind": "space", "scopeId": sp_id}
                ).status_code
                == 404
            )


def test_postgres_store_sets_owner_rls_config_in_tx() -> None:
    db = _AuthDb()
    store = PostgresUiSpacesStore(db)  # type: ignore[arg-type]
    s = Scope(tenant_id=uuid7(), user_id=uuid7(), workspace_id=uuid7())
    store.list_chats(s)
    assert len(db.tx_calls) == 1
    tenant_arg, executed = db.tx_calls[0]
    assert tenant_arg == s.tenant_id
    assert executed[0][0] == "SELECT set_config('aiagent.owner_user_id', %s, true)"
    assert executed[0][1] == (s.user_id,)


def test_migration_0053_structure_rls_and_down_order() -> None:
    mig_dir = migrate.default_dir()
    up_path = mig_dir / "0001_initial.up.sql"
    down_path = mig_dir / "0001_initial.down.sql"
    assert up_path.is_file()
    assert down_path.is_file()

    up_sql = up_path.read_text(encoding="utf-8")
    down_sql = down_path.read_text(encoding="utf-8")

    tables = [
        "ui_spaces",
        "ui_channels",
        "ui_threads",
        "ui_messages",
        "ui_notes",
        "ui_space_proposals",
    ]
    for tbl in tables:
        assert f"CREATE TABLE agent.{tbl}" in up_sql
        assert f"'{tbl}'" in up_sql

    assert up_sql.count("REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT") >= 6
    assert "REVOKE ALL ON agent.ui_spaces" in up_sql
    assert "ENABLE ROW LEVEL SECURITY" in up_sql
    assert "FORCE ROW LEVEL SECURITY" in up_sql
    assert "aiagent.owner_user_id" in up_sql
    assert "nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL" in up_sql
    assert "TO aiagent_api" in up_sql
    assert "FOR SELECT TO aiagent_ops" in up_sql
    assert "GRANT SELECT, INSERT, UPDATE, DELETE ON agent.ui_spaces" in up_sql
    assert "GRANT SELECT ON agent.ui_spaces" in up_sql

    drop_positions = [down_sql.index(f"DROP TABLE IF EXISTS agent.{tbl};") for tbl in reversed(tables)]
    assert drop_positions == sorted(drop_positions), "down.sql must drop tables in reverse dependency order"


def test_role_anti_spoofing_and_studio_reply_endpoint() -> None:
    _, _, client, users = _make_env()
    with client:
        h_a = _hdr(users["a"])
        h_b = _hdr(users["b_same_tenant"])
        ch_id = client.post("/v1/ui/chats", headers=h_a, json={"title": "Spoof Check"}).json()["chat"][
            "defaultChannelId"
        ]
        th_id = client.post(f"/v1/ui/channels/{ch_id}/threads", headers=h_a, json={"title": "T1"}).json()["thread"][
            "id"
        ]

        # 1. Client cannot post role=assistant or role=system on /messages (channel or thread)
        for bad_role in ("assistant", "system", "ASSISTANT"):
            r_ch = client.post(
                f"/v1/ui/channels/{ch_id}/messages",
                headers=h_a,
                json={"content": "spoofed reply", "role": bad_role},
            )
            assert r_ch.status_code == 403
            assert r_ch.json()["detail"]["error"] == "ROLE_FORBIDDEN"

            r_th = client.post(
                f"/v1/ui/threads/{th_id}/messages",
                headers=h_a,
                json={"content": "spoofed thread reply", "role": bad_role},
            )
            assert r_th.status_code == 403
            assert r_th.json()["detail"]["error"] == "ROLE_FORBIDDEN"

        # Invalid role -> 422 INVALID_ROLE
        for inv in ("admin", "", 123):
            r_inv = client.post(
                f"/v1/ui/channels/{ch_id}/messages",
                headers=h_a,
                json={"content": "invalid role", "role": inv},
            )
            assert r_inv.status_code == 422
            assert r_inv.json()["detail"]["error"] == "INVALID_ROLE"

        # Default or explicit role=user succeeds
        r_user = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "legit user message", "role": "user"},
        )
        assert r_user.status_code == 201
        msg_u = r_user.json()["message"]
        assert msg_u["role"] == "user"
        assert msg_u["deliveryStatus"] == "final"
        assert msg_u["replyToMessageId"] is None
        assert msg_u["updatedAt"]

        # 2. Server-authorized POST /studio-reply
        # Missing uiSurface -> 422
        assert (
            client.post(
                f"/v1/ui/channels/{ch_id}/studio-reply", headers=h_a, json={"content": "no surface"}
            ).status_code
            == 422
        )
        # Disallowed action in uiSurface -> 422
        bad_surface = _valid_surface()
        bad_surface["actions"] = [{"id": "a1", "kind": "ApproveToolIntent", "label": "Approve"}]
        assert (
            client.post(
                f"/v1/ui/channels/{ch_id}/studio-reply",
                headers=h_a,
                json={"uiSurface": bad_surface},
            ).status_code
            == 422
        )

        # Valid studio-reply with omitted content derives default and ignores any spoofed role in body
        r_sr = client.post(
            f"/v1/ui/channels/{ch_id}/studio-reply",
            headers=h_a,
            json={
                "idempotencyKey": "sr-1",
                "role": "system",
                "uiSurface": _valid_surface(),
                "draftId": uuid7(),
                "releaseId": uuid7(),
            },
        )
        assert r_sr.status_code == 201
        sr_msg = r_sr.json()["message"]
        assert sr_msg["role"] == "assistant"
        assert sr_msg["deliveryStatus"] == "final"
        assert sr_msg["taskId"] is None
        assert sr_msg["runId"] is None
        assert sr_msg["content"] == "Summary fallback"
        assert sr_msg["uiSurface"] is not None

        # Idempotent replay on studio-reply
        r_sr2 = client.post(
            f"/v1/ui/channels/{ch_id}/studio-reply",
            headers=h_a,
            json={"idempotencyKey": "sr-1", "uiSurface": _valid_surface()},
        )
        assert r_sr2.status_code == 201
        assert r_sr2.json()["replayed"] is True
        assert r_sr2.json()["message"]["id"] == sr_msg["id"]

        # Cross-owner isolation -> 404
        assert (
            client.post(
                f"/v1/ui/channels/{ch_id}/studio-reply",
                headers=h_b,
                json={"uiSurface": _valid_surface()},
            ).status_code
            == 404
        )


def test_channel_stream_sse_active_runs_and_reconciliation() -> None:
    def _dispatcher(
        _s: Scope, _goal: str, *, profile: str, model: str | None, idempotency_key: str | None
    ) -> dict[str, str]:
        del profile, model, idempotency_key
        return {"taskId": uuid7(), "runId": uuid7()}

    _, store, client, users = _make_env(task_dispatcher=_dispatcher)
    with client:
        h_a = _hdr(users["a"])
        h_b = _hdr(users["b_same_tenant"])
        t_id = users["a"]["tenant_id"]
        u_id = users["a"]["user_id"]
        w_id = users["a"]["workspace_id"]
        ch_id = client.post("/v1/ui/chats", headers=h_a, json={"title": "Stream Chat"}).json()["chat"][
            "defaultChannelId"
        ]

        r_post = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Stream me a reply", "dispatchTask": True},
        )
        assert r_post.status_code == 201
        u_msg = r_post.json()["message"]
        task_id = u_msg["taskId"]
        run_id = u_msg["runId"]
        assert task_id and run_id

        store.tasks.append(
            {
                "id": task_id,
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "workspace_id": w_id,
                "status_code": "RUNNING",
                "profile_code": "default",
                "goal_revision": 1,
                "active_run_id": run_id,
                "run_state": "RUNNING",
                "goal_text": "Stream me a reply",
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
            }
        )
        store.stream_chunks[run_id] = [
            {"seq": 0, "text_delta": "Hello "},
            {"seq": 1, "text_delta": "streaming world!"},
        ]

        # GET /messages returns activeRuns with provisionalContent, chunkIds, and nextCursor before completion
        list1 = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a)
        assert list1.status_code == 200
        d1 = list1.json()
        assert len(d1["items"]) == 1
        assert len(d1["activeRuns"]) == 1
        assert d1["activeRuns"][0]["runId"] == run_id
        assert d1["activeRuns"][0]["replyToMessageId"] == u_msg["id"]
        assert d1["activeRuns"][0]["provisionalContent"] == "Hello streaming world!"
        assert d1["activeRuns"][0]["chunkIds"] == [f"{run_id}:0", f"{run_id}:1"]
        assert d1["activeRuns"][0]["nextCursor"]

        # GET /stream with follow=false emits both deltas (with chunkId & opaque cursor) and run.state
        sse1 = client.get(
            f"/v1/ui/channels/{ch_id}/stream",
            headers=h_a,
            params={"taskId": task_id, "follow": "false"},
        )
        assert sse1.status_code == 200
        assert "event: message.delta" in sse1.text
        assert "Hello " in sse1.text
        assert "streaming world!" in sse1.text
        assert "event: run.state" in sse1.text
        sse_ids = [ln[3:].strip() for ln in sse1.text.splitlines() if ln.startswith("id:")]
        assert len(sse_ids) == 2

        # Resume via Last-Event-ID opaque cursor skips first chunk and emits only second chunk
        sse_resume = client.get(
            f"/v1/ui/channels/{ch_id}/stream",
            headers={**h_a, "Last-Event-ID": sse_ids[0]},
            params={"taskId": task_id, "follow": "false"},
        )
        assert sse_resume.status_code == 200
        assert "Hello " not in sse_resume.text
        assert "streaming world!" in sse_resume.text

        # Resume via afterCursor query parameter also skips first chunk
        sse_cursor = client.get(
            f"/v1/ui/channels/{ch_id}/stream",
            headers=h_a,
            params={"taskId": task_id, "afterCursor": sse_ids[0], "follow": "false"},
        )
        assert sse_cursor.status_code == 200
        assert "Hello " not in sse_cursor.text
        assert "streaming world!" in sse_cursor.text

        # Cross-owner stream access -> 404
        assert client.get(f"/v1/ui/channels/{ch_id}/stream", headers=h_b).status_code == 404

        # Complete the task -> SSE emits message.final and GET /messages reconciles final assistant row
        store.tasks[-1]["status_code"] = "SUCCEEDED"
        store.tasks[-1]["run_state"] = "SUCCEEDED"
        store.tasks[-1]["result_text"] = "Hello streaming world! (final)"

        sse_final = client.get(
            f"/v1/ui/channels/{ch_id}/stream",
            headers=h_a,
            params={"taskId": task_id, "afterSeq": 2, "follow": "false"},
        )
        assert sse_final.status_code == 200
        assert "event: message.final" in sse_final.text
        assert "Hello streaming world! (final)" in sse_final.text

        list2 = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a).json()
        assert list2["activeRuns"] == []
        assert len(list2["items"]) == 2
        asst = list2["items"][1]
        assert asst["role"] == "assistant"
        assert asst["replyToMessageId"] == u_msg["id"]
        assert asst["deliveryStatus"] == "final"
        assert asst["content"] == "Hello streaming world! (final)"

        # Thread dispatch + isolation + reconciliation
        th_id = client.post(f"/v1/ui/channels/{ch_id}/threads", headers=h_a, json={"title": "Thread"}).json()["thread"][
            "id"
        ]
        th_post = client.post(
            f"/v1/ui/threads/{th_id}/messages",
            headers=h_a,
            json={"content": "Thread question", "dispatchTask": True},
        )
        assert th_post.status_code == 201
        th_msg = th_post.json()["message"]
        store.tasks.append(
            {
                "id": th_msg["taskId"],
                "tenant_id": t_id,
                "owner_user_id": u_id,
                "workspace_id": w_id,
                "status_code": "SUCCEEDED",
                "profile_code": "default",
                "goal_revision": 1,
                "active_run_id": th_msg["runId"],
                "run_state": "SUCCEEDED",
                "result_text": "Thread answer",
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
            }
        )
        th_list = client.get(f"/v1/ui/threads/{th_id}/messages", headers=h_a).json()
        assert [m["content"] for m in th_list["items"]] == ["Thread question", "Thread answer"]
        assert th_list["items"][1]["threadId"] == th_id
        # Main channel messages remain isolated from thread reply
        assert len(client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a).json()["items"]) == 2


def test_channel_stream_multi_run_interleaving_cursor_and_reload_dedup() -> None:
    def _dispatcher(
        _s: Scope, _goal: str, *, profile: str, model: str | None, idempotency_key: str | None
    ) -> dict[str, str]:
        del profile, model, idempotency_key
        return {"taskId": uuid7(), "runId": uuid7()}

    _, store, client, users = _make_env(task_dispatcher=_dispatcher)
    with client:
        h_a = _hdr(users["a"])
        t_id = users["a"]["tenant_id"]
        u_id = users["a"]["user_id"]
        w_id = users["a"]["workspace_id"]
        ch_id = client.post("/v1/ui/chats", headers=h_a, json={"title": "Multi Run Stream"}).json()["chat"][
            "defaultChannelId"
        ]

        m1 = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Run A prompt", "dispatchTask": True},
        ).json()["message"]
        m2 = client.post(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            json={"content": "Run B prompt", "dispatchTask": True},
        ).json()["message"]
        run_a, task_a = m1["runId"], m1["taskId"]
        run_b, task_b = m2["runId"], m2["taskId"]

        t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
        store.tasks.extend(
            [
                {
                    "id": task_a,
                    "tenant_id": t_id,
                    "owner_user_id": u_id,
                    "workspace_id": w_id,
                    "status_code": "RUNNING",
                    "profile_code": "default",
                    "goal_revision": 1,
                    "active_run_id": run_a,
                    "run_state": "RUNNING",
                    "created_at": t0,
                    "updated_at": t0,
                },
                {
                    "id": task_b,
                    "tenant_id": t_id,
                    "owner_user_id": u_id,
                    "workspace_id": w_id,
                    "status_code": "RUNNING",
                    "profile_code": "default",
                    "goal_revision": 1,
                    "active_run_id": run_b,
                    "run_state": "RUNNING",
                    "created_at": t0,
                    "updated_at": t0,
                },
            ]
        )

        store.stream_chunks[run_a] = [
            {"seq": 0, "text_delta": "A0 ", "created_at": t0 + timedelta(seconds=1)},
            {"seq": 1, "text_delta": "A1", "created_at": t0 + timedelta(seconds=3)},
        ]
        store.stream_chunks[run_b] = [
            {"seq": 0, "text_delta": "B0 ", "created_at": t0 + timedelta(seconds=2)},
            {"seq": 1, "text_delta": "B1", "created_at": t0 + timedelta(seconds=4)},
        ]

        # 1. Reload activeRuns exposes deterministic chunkIds + nextCursor for both runs
        msg_view = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a).json()
        by_run = {r["runId"]: r for r in msg_view["activeRuns"]}
        assert set(by_run.keys()) == {run_a, run_b}
        assert by_run[run_a]["chunkIds"] == [f"{run_a}:0", f"{run_a}:1"]
        assert by_run[run_b]["chunkIds"] == [f"{run_b}:0", f"{run_b}:1"]
        assert by_run[run_a]["nextCursor"] and by_run[run_b]["nextCursor"]

        # 2. Stream without taskId orders across interleaved runs by (created_at, model_attempt_id, seq)
        sse_all = client.get(f"/v1/ui/channels/{ch_id}/stream", headers=h_a, params={"follow": "false"})
        assert sse_all.status_code == 200
        deltas = [
            json.loads(ln[5:].strip()) for ln in sse_all.text.splitlines() if ln.startswith("data:") and "chunkId" in ln
        ]
        assert [d["delta"] for d in deltas] == ["A0 ", "B0 ", "A1", "B1"]
        assert [d["chunkId"] for d in deltas] == [f"{run_a}:0", f"{run_b}:0", f"{run_a}:1", f"{run_b}:1"]

        # 3. Late concurrent chunk inserted with earlier timestamp preserves all existing chunkIds
        store.stream_chunks[run_b].append(
            {"seq": 99, "text_delta": "B_late ", "created_at": t0 + timedelta(seconds=1, microseconds=500000)}
        )
        sse_after_a0 = client.get(
            f"/v1/ui/channels/{ch_id}/stream",
            headers=h_a,
            params={"afterCursor": deltas[0]["cursor"], "follow": "false"},
        )
        resumed_deltas = [
            json.loads(ln[5:].strip())
            for ln in sse_after_a0.text.splitlines()
            if ln.startswith("data:") and "chunkId" in ln
        ]
        assert [d["delta"] for d in resumed_deltas] == ["B_late ", "B0 ", "A1", "B1"]
        assert [d["chunkId"] for d in resumed_deltas] == [
            f"{run_b}:99",
            f"{run_b}:0",
            f"{run_a}:1",
            f"{run_b}:1",
        ]

        # 4. Invalid cursor fails closed with 422
        assert (
            client.get(
                f"/v1/ui/channels/{ch_id}/stream",
                headers=h_a,
                params={"afterCursor": "not-base64!!!", "follow": "false"},
            ).status_code
            == 422
        )

        # 5. Live follow=true SSE emits message.final for runA, keeps polling while runB is active, then closes on runB final
        def _finish_sequentially() -> None:
            time.sleep(0.12)
            store.tasks[0]["status_code"] = "SUCCEEDED"
            store.tasks[0]["run_state"] = "SUCCEEDED"
            store.tasks[0]["result_text"] = "Run A final"
            time.sleep(0.3)
            store.tasks[1]["status_code"] = "SUCCEEDED"
            store.tasks[1]["run_state"] = "SUCCEEDED"
            store.tasks[1]["result_text"] = "Run B final"

        worker = threading.Thread(target=_finish_sequentially, daemon=True)
        worker.start()
        sse_live = client.get(
            f"/v1/ui/channels/{ch_id}/stream",
            headers=h_a,
            params={"follow": "true", "maxPolls": 10},
        )
        worker.join(timeout=5)
        assert sse_live.status_code == 200
        finals = [
            json.loads(ln[5:].strip())["message"]["content"]
            for ln in sse_live.text.splitlines()
            if ln.startswith("data:") and '"message"' in ln
        ]
        assert finals == ["Run A final", "Run B final"]
        # Dedup check: chunk A0 emitted at most once across polls
        live_chunk_ids = [
            json.loads(ln[5:].strip())["chunkId"]
            for ln in sse_live.text.splitlines()
            if ln.startswith("data:") and "chunkId" in ln
        ]
        assert len(live_chunk_ids) == len(set(live_chunk_ids))


def test_message_idempotency_key_full_request_equivalence_409() -> None:
    dispatched: list[dict[str, Any]] = []

    def _catalog(_tenant_id: str) -> dict[str, Any]:
        return {
            "schemaVersion": "1.0",
            "gatewayConnected": True,
            "models": [
                {"model": "claude-sonnet-5-5", "selectable": True, "enabled": True},
                {"model": "gpt-5-mini", "selectable": True, "enabled": True},
            ],
        }

    def _dispatcher(
        _s: Scope, goal: str, *, profile: str, model: str | None, idempotency_key: str | None
    ) -> dict[str, str]:
        dispatched.append({"goal": goal, "profile": profile, "model": model, "idem": idempotency_key})
        return {"taskId": uuid7(), "runId": uuid7()}

    _, store, client, users = _make_env(model_catalog_provider=_catalog, task_dispatcher=_dispatcher)
    with client:
        h_a = _hdr(users["a"])
        art1 = uuid7()
        art2 = uuid7()
        for aid, name in ((art1, "doc1.txt"), (art2, "doc2.txt")):
            store.artifacts.append(
                {
                    "id": aid,
                    "tenant_id": users["a"]["tenant_id"],
                    "owner_user_id": users["a"]["user_id"],
                    "workspace_id": users["a"]["workspace_id"],
                    "original_filename": name,
                    "detected_format": "txt",
                    "created_at": datetime.now(UTC),
                }
            )
        ch_id = client.post("/v1/ui/chats", headers=h_a, json={"title": "Idem Eq"}).json()["chat"]["defaultChannelId"]

        base_payload: dict[str, Any] = {
            "idempotencyKey": "idem-eq-1",
            "content": "Analyze attached file",
            "artifactIds": [art1],
            "dispatchTask": True,
            "model": "claude-sonnet-5-5",
        }
        r1 = client.post(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, json=base_payload)
        assert r1.status_code == 201
        assert r1.json()["replayed"] is False
        assert len(dispatched) == 1

        # Exact replay returns replayed=True and never dispatches twice
        r_rep = client.post(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, json=base_payload)
        assert r_rep.status_code == 201
        assert r_rep.json()["replayed"] is True
        assert r_rep.json()["message"]["id"] == r1.json()["message"]["id"]
        assert len(dispatched) == 1

        # Differing artifactIds, uiSurface, dispatchTask, or model MUST fail with 409 IDEMPOTENCY_KEY_REUSED
        mutations: list[dict[str, Any]] = [
            {**base_payload, "artifactIds": [art2]},
            {**base_payload, "artifactIds": []},
            {**base_payload, "uiSurface": _valid_surface()},
            {**base_payload, "dispatchTask": False},
            {**base_payload, "model": "gpt-5-mini"},
        ]
        for mutated in mutations:
            r_conf = client.post(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, json=mutated)
            assert r_conf.status_code == 409
            assert r_conf.json()["detail"]["error"] == "IDEMPOTENCY_KEY_REUSED"

        # Same check on POST /studio-reply when uiSurface differs
        sr1 = client.post(
            f"/v1/ui/channels/{ch_id}/studio-reply",
            headers=h_a,
            json={"idempotencyKey": "sr-eq-1", "uiSurface": _valid_surface()},
        )
        assert sr1.status_code == 201
        alt_surface = _valid_surface()
        alt_surface["surfaceId"] = "other-card"
        sr_conf = client.post(
            f"/v1/ui/channels/{ch_id}/studio-reply",
            headers=h_a,
            json={"idempotencyKey": "sr-eq-1", "uiSurface": alt_surface},
        )
        assert sr_conf.status_code == 409
        assert sr_conf.json()["detail"]["error"] == "IDEMPOTENCY_KEY_REUSED"


def test_message_cursor_pagination_validation_and_tiebreak() -> None:
    import base64

    _, store, client, users = _make_env()
    with client:
        h_a = _hdr(users["a"])
        chat = client.post("/v1/ui/chats", headers=h_a, json={"title": "Cursor Chat"}).json()["chat"]
        ch_id = chat["defaultChannelId"]
        space_id = chat["id"]

        # Seed 150 messages including a 65-message identical-timestamp cluster spanning page boundary (limit=50)
        base_dt = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
        cluster_dt = base_dt + timedelta(minutes=10)
        expected_order: list[tuple[datetime, str]] = []

        for idx in range(150):
            ts = cluster_dt if 40 <= idx < 105 else base_dt + timedelta(seconds=idx)
            mid = uuid7()
            store.messages[mid] = {
                "id": mid,
                "space_id": space_id,
                "channel_id": ch_id,
                "thread_id": None,
                "tenant_id": users["a"]["tenant_id"],
                "owner_user_id": users["a"]["user_id"],
                "workspace_id": users["a"]["workspace_id"],
                "role": "user" if idx % 2 == 0 else "assistant",
                "content": f"msg-{idx}",
                "task_id": None,
                "run_id": None,
                "artifact_ids_json": [],
                "ui_surface_json": None,
                "proposal_id": None,
                "idempotency_key": None,
                "reply_to_message_id": None,
                "delivery_status": "final",
                "created_at": ts,
                "updated_at": ts,
            }
            expected_order.append((ts, mid))

        expected_order.sort(key=lambda pair: (pair[0], pair[1]))
        expected_ids = [pair[1] for pair in expected_order]

        # 1. Fail-closed 422 validation on malformed, corrupted, unpadded cursors and before+after
        bad_cursors = [
            "",
            "not-base64!!!",
            "YWJj",  # valid base64, invalid JSON
            base64.urlsafe_b64encode(b'{"a":1}').decode("ascii"),
            base64.urlsafe_b64encode(b'["not-iso","019a2bc3-4d5e-7abc-8def-123456789001"]').decode("ascii"),
            base64.urlsafe_b64encode(b'["2026-12-01T10:00:00","019a2bc3-4d5e-7abc-8def-123456789001"]').decode("ascii"),
            base64.urlsafe_b64encode(b'["2026-12-01T10:00:00+00:00","not-a-uuid"]').decode("ascii"),
        ]
        for bad in bad_cursors:
            r_bad = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, params={"before": bad})
            assert r_bad.status_code == 422, f"Expected 422 for {bad!r}, got {r_bad.status_code}"
            assert r_bad.json()["detail"]["error"] == "INVALID_CURSOR"

        # Fetch page 1 (latest 50)
        p1 = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, params={"limit": 50}).json()
        assert len(p1["items"]) == 50
        assert p1["pageInfo"]["limit"] == 50
        assert p1["pageInfo"]["hasMoreOlder"] is True
        assert p1["pageInfo"]["hasMoreNewer"] is False
        assert p1["pageInfo"]["nextBeforeCursor"] == p1["pageInfo"]["oldestCursor"]
        assert p1["pageInfo"]["nextAfterCursor"] is None

        # Strip padding from a real valid cursor -> MUST fail closed with 422 INVALID_CURSOR
        valid_cursor = p1["pageInfo"]["nextBeforeCursor"]
        unpadded_cursor = valid_cursor.rstrip("=")
        if len(unpadded_cursor) != len(valid_cursor):
            r_unpad = client.get(f"/v1/ui/channels/{ch_id}/messages", headers=h_a, params={"before": unpadded_cursor})
            assert r_unpad.status_code == 422
            assert r_unpad.json()["detail"]["error"] == "INVALID_CURSOR"

        # Both before and after -> 422 INVALID_CURSOR_COMBINATION
        r_both = client.get(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            params={"before": valid_cursor, "after": p1["pageInfo"]["newestCursor"]},
        )
        assert r_both.status_code == 422
        assert r_both.json()["detail"]["error"] == "INVALID_CURSOR_COMBINATION"

        # 2. Walk backward while appending 12 new tail messages mid-walk -> 0 duplicates, 0 skips
        collected_backward: list[str] = [m["id"] for m in p1["items"]]
        cursor = p1["pageInfo"]["nextBeforeCursor"]
        initial_newest_cursor = p1["pageInfo"]["newestCursor"]

        appended_ids: list[str] = []
        for extra_idx in range(12):
            post_res = client.post(
                f"/v1/ui/channels/{ch_id}/messages",
                headers=h_a,
                json={"content": f"tail-extra-{extra_idx}"},
            )
            assert post_res.status_code == 201
            appended_ids.append(post_res.json()["message"]["id"])

        while cursor:
            pg_res = client.get(
                f"/v1/ui/channels/{ch_id}/messages", headers=h_a, params={"limit": 50, "before": cursor}
            ).json()
            assert pg_res["pageInfo"]["hasMoreNewer"] is True
            page_ids = [m["id"] for m in pg_res["items"]]
            collected_backward = page_ids + collected_backward
            cursor = pg_res["pageInfo"]["nextBeforeCursor"]

        assert len(collected_backward) == 150
        assert len(set(collected_backward)) == 150
        assert collected_backward == expected_ids

        # 3. Walk forward via after=<initial_newest_cursor> retrieves exact 12 appended rows
        after_res = client.get(
            f"/v1/ui/channels/{ch_id}/messages",
            headers=h_a,
            params={"limit": 50, "after": initial_newest_cursor},
        ).json()
        assert [m["id"] for m in after_res["items"]] == appended_ids
        assert after_res["pageInfo"]["hasMoreOlder"] is True
        assert after_res["pageInfo"]["hasMoreNewer"] is False

        # 4. Thread cursor pagination + invalid cursor checks
        th = client.post(f"/v1/ui/channels/{ch_id}/threads", headers=h_a, json={"title": "Cursor Thread"}).json()[
            "thread"
        ]
        th_id = th["id"]
        th_expected: list[tuple[datetime, str]] = []
        for idx in range(75):
            ts = cluster_dt if 20 <= idx < 55 else base_dt + timedelta(seconds=idx)
            mid = uuid7()
            store.messages[mid] = {
                "id": mid,
                "space_id": space_id,
                "channel_id": ch_id,
                "thread_id": th_id,
                "tenant_id": users["a"]["tenant_id"],
                "owner_user_id": users["a"]["user_id"],
                "workspace_id": users["a"]["workspace_id"],
                "role": "user",
                "content": f"th-msg-{idx}",
                "task_id": None,
                "run_id": None,
                "artifact_ids_json": [],
                "ui_surface_json": None,
                "proposal_id": None,
                "idempotency_key": None,
                "reply_to_message_id": None,
                "delivery_status": "final",
                "created_at": ts,
                "updated_at": ts,
            }
            th_expected.append((ts, mid))
        th_expected.sort(key=lambda pair: (pair[0], pair[1]))

        th_collected: list[str] = []
        th_cursor: str | None = None
        while True:
            params: dict[str, Any] = {"limit": 25}
            if th_cursor:
                params["before"] = th_cursor
            res = client.get(f"/v1/ui/threads/{th_id}/messages", headers=h_a, params=params).json()
            th_collected = [m["id"] for m in res["items"]] + th_collected
            th_cursor = res["pageInfo"]["nextBeforeCursor"]
            if not th_cursor:
                break
        assert th_collected == [pair[1] for pair in th_expected]

        assert client.get(f"/v1/ui/threads/{th_id}/messages", headers=h_a, params={"before": "bad"}).status_code == 422
        assert (
            client.get(
                f"/v1/ui/threads/{th_id}/messages",
                headers=h_a,
                params={"before": valid_cursor, "after": initial_newest_cursor},
            ).status_code
            == 422
        )
