"""Unit tests for PR 1: RBAC Scope, self-service account routes, and admin user management."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiagent_api.user_routes import build_user_management_router
from aiagent_core import migrate
from aiagent_core.commands import Scope
from aiagent_core.password_auth import hash_password
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_schema_version_and_migration_0004_structure() -> None:
    assert migrate.APP_SCHEMA_VERSION >= 4
    up_sql = (REPO_ROOT / "backend" / "migrations" / "0004_user_management.up.sql").read_text(encoding="utf-8")
    down_sql = (REPO_ROOT / "backend" / "migrations" / "0004_user_management.down.sql").read_text(encoding="utf-8")

    for expected in (
        "display_name",
        "must_change_password",
        "CREATE FUNCTION agent.resolve_api_token",
        "CREATE FUNCTION agent.resolve_web_session",
        "CREATE FUNCTION agent.get_user_account_profile",
        "CREATE FUNCTION agent.update_user_display_name",
        "CREATE FUNCTION agent.change_user_password",
        "CREATE FUNCTION agent.list_user_web_sessions",
        "CREATE FUNCTION agent.revoke_user_web_session_by_id",
        "CREATE FUNCTION agent.admin_list_tenant_users",
        "CREATE FUNCTION agent.admin_create_tenant_user",
        "CREATE FUNCTION agent.admin_update_tenant_user",
        "CREATE FUNCTION agent.admin_reset_user_password",
        "LAST_ADMIN",
        "TO aiagent_api",
    ):
        assert expected in up_sql, f"missing in 0004 up: {expected}"

    assert "DROP FUNCTION IF EXISTS agent.admin_reset_user_password" in down_sql
    assert "DROP COLUMN IF EXISTS must_change_password" in down_sql
    assert "DROP COLUMN IF EXISTS display_name" in down_sql


def test_scope_role_code_defaults_and_is_admin() -> None:
    s_default = Scope("t1", "u1", "w1")
    assert s_default.role_code == "member"
    assert s_default.is_admin is False

    s_admin = Scope("t1", "u1", "w1", "admin")
    assert s_admin.is_admin is True

    s_admin_upper = Scope("t1", "u1", "w1", "ADMIN")
    assert s_admin_upper.is_admin is True


class _FakeUserDb:
    def __init__(self) -> None:
        self.tenant_id = str(uuid.uuid4())
        self.admin_id = str(uuid.uuid4())
        self.member_id = str(uuid.uuid4())
        self.admin_ws = str(uuid.uuid4())
        self.member_ws = str(uuid.uuid4())
        self.now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
        self.admin_pw_hash = hash_password("AdminPass123!")
        self.member_pw_hash = hash_password("MemberPass123!")
        self.users: dict[str, dict[str, Any]] = {
            self.admin_id: {
                "tenant_id": self.tenant_id,
                "user_id": self.admin_id,
                "workspace_id": self.admin_ws,
                "role_code": "admin",
                "username": "admin",
                "display_name": "Initial Admin",
                "password_hash": self.admin_pw_hash,
                "has_password": True,
                "must_change_password": False,
                "disabled": False,
                "disabled_at": None,
                "locked_until": None,
                "created_at": self.now,
            },
            self.member_id: {
                "tenant_id": self.tenant_id,
                "user_id": self.member_id,
                "workspace_id": self.member_ws,
                "role_code": "member",
                "username": "alice",
                "display_name": "Alice",
                "password_hash": self.member_pw_hash,
                "has_password": True,
                "must_change_password": False,
                "disabled": False,
                "disabled_at": None,
                "locked_until": None,
                "created_at": self.now,
            },
        }
        self.sess_1 = str(uuid.uuid4())
        self.sess_2 = str(uuid.uuid4())
        self.sessions: list[dict[str, Any]] = [
            {"session_id": self.sess_1, "user_id": self.admin_id, "created_at": self.now, "expires_at": self.now},
            {"session_id": self.sess_2, "user_id": self.admin_id, "created_at": self.now, "expires_at": self.now},
        ]

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        if "get_user_account_profile" in sql:
            u = self.users.get(params[1])
            return dict(u) if u else None
        if "update_user_display_name" in sql:
            u = self.users.get(params[1])
            if u:
                u["display_name"] = params[2]
                return {"display_name": params[2]}
            return {"display_name": None}
        if "get_own_password_hash" in sql:
            u = self.users.get(params[1])
            return {"password_hash": u["password_hash"]} if u else None
        if "change_user_password" in sql:
            uid, new_hash, keep_sid = params[1], params[2], params[3]
            u = self.users.get(uid)
            if not u:
                return {"revoked_count": -1}
            u["password_hash"] = new_hash
            u["must_change_password"] = False
            before = len([s for s in self.sessions if s["user_id"] == uid])
            self.sessions = [s for s in self.sessions if s["user_id"] != uid or s["session_id"] == keep_sid]
            after = len([s for s in self.sessions if s["user_id"] == uid])
            return {"revoked_count": before - after}
        if "revoke_user_web_session_by_id" in sql:
            uid, sid = params[1], params[2]
            before = len(self.sessions)
            self.sessions = [s for s in self.sessions if not (s["user_id"] == uid and s["session_id"] == sid)]
            return {"revoked": len(self.sessions) < before}
        if "admin_create_tenant_user" in sql:
            tid, uid, ws, uname, dname, role, pw_hash, must_chg = params
            if any(u["username"].lower() == uname.lower() for u in self.users.values()):
                raise RuntimeError("duplicate key value violates unique constraint")
            rec = {
                "tenant_id": tid,
                "user_id": uid,
                "workspace_id": ws,
                "role_code": role,
                "username": uname,
                "display_name": dname,
                "password_hash": pw_hash,
                "has_password": True,
                "must_change_password": must_chg,
                "disabled": False,
                "disabled_at": None,
                "locked_until": None,
                "created_at": self.now,
            }
            self.users[uid] = rec
            return dict(rec)
        if "admin_update_tenant_user" in sql:
            _tid, target_uid, role_code, dname, set_dname, disabled = params
            u = self.users.get(target_uid)
            if not u:
                return {"status": "NOT_FOUND", "role_code": None, "disabled": None, "display_name": None}
            new_role = role_code or u["role_code"]
            new_disabled = u["disabled"] if disabled is None else disabled
            if u["role_code"] == "admin" and not u["disabled"] and (new_role != "admin" or new_disabled):
                other_admins = [
                    x
                    for x in self.users.values()
                    if x["user_id"] != target_uid and x["role_code"] == "admin" and not x["disabled"]
                ]
                if not other_admins:
                    return {
                        "status": "LAST_ADMIN",
                        "role_code": u["role_code"],
                        "disabled": u["disabled"],
                        "display_name": u["display_name"],
                    }
            u["role_code"] = new_role
            u["disabled"] = new_disabled
            if set_dname:
                u["display_name"] = dname
            return {
                "status": "OK",
                "role_code": u["role_code"],
                "disabled": u["disabled"],
                "display_name": u["display_name"],
            }
        if "admin_reset_user_password" in sql:
            _tid, target_uid, pw_hash, must_chg = params
            u = self.users.get(target_uid)
            if not u:
                return {"ok": False}
            u["password_hash"] = pw_hash
            u["must_change_password"] = must_chg
            return {"ok": True}
        raise AssertionError(f"unexpected SQL one(): {sql}")

    def all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        if "list_user_web_sessions" in sql:
            return [dict(s) for s in self.sessions if s["user_id"] == params[1]]
        if "admin_list_tenant_users" in sql:
            return [dict(u) for u in self.users.values()]
        raise AssertionError(f"unexpected SQL all(): {sql}")


def _make_client(db: _FakeUserDb, current_scope: dict[str, Scope]) -> TestClient:
    app = FastAPI()

    async def scope_dep() -> Scope:
        return current_scope["s"]

    async def admin_dep() -> Scope:
        s = current_scope["s"]
        if not s.is_admin:
            raise HTTPException(status_code=403, detail={"error": "ADMIN_REQUIRED"})
        return s

    async def run_kdf(fn: Any, *args: Any) -> Any:
        return fn(*args)

    app.include_router(build_user_management_router(lambda: db, scope_dep, admin_dep, run_kdf))
    return TestClient(app)


def test_account_and_admin_user_lifecycle() -> None:
    db = _FakeUserDb()
    state = {"s": Scope(db.tenant_id, db.admin_id, db.admin_ws, "admin")}
    client = _make_client(db, state)

    # Profile read & update
    me = client.get("/v1/account/me")
    assert me.status_code == 200
    assert me.json()["isAdmin"] is True
    assert "passwordHash" not in me.json()
    assert "password_hash" not in me.json()

    upd = client.patch("/v1/account/profile", json={"displayName": "Owner"})
    assert upd.status_code == 200
    assert upd.json()["displayName"] == "Owner"

    # Password change: wrong current rejected, valid succeeds and revokes other sessions
    bad_pw = client.post(
        "/v1/account/password",
        json={"currentPassword": "wrong-password", "newPassword": "NewStrongPassword9!"},
    )
    assert bad_pw.status_code == 401
    ok_pw = client.post(
        "/v1/account/password",
        json={"currentPassword": "AdminPass123!", "newPassword": "NewStrongPassword9!"},
    )
    assert ok_pw.status_code == 200
    assert ok_pw.json()["ok"] is True

    # Member cannot access admin endpoints
    state["s"] = Scope(db.tenant_id, db.member_id, db.member_ws, "member")
    assert client.get("/v1/admin/users").status_code == 403
    assert client.post("/v1/admin/users", json={"username": "bob"}).status_code == 403

    # Admin lists, creates, protects last admin, and resets password
    state["s"] = Scope(db.tenant_id, db.admin_id, db.admin_ws, "admin")
    listing = client.get("/v1/admin/users")
    assert listing.status_code == 200
    assert len(listing.json()["users"]) == 2
    assert all("password_hash" not in u and "passwordHash" not in u for u in listing.json()["users"])

    last_admin_demote = client.patch(f"/v1/admin/users/{db.admin_id}", json={"roleCode": "member"})
    assert last_admin_demote.status_code == 409
    assert last_admin_demote.json()["detail"]["error"] == "LAST_ADMIN_CANNOT_BE_REMOVED"

    created = client.post("/v1/admin/users", json={"username": "bob", "displayName": "Bob", "roleCode": "member"})
    assert created.status_code == 201
    assert created.json()["mustChangePassword"] is True
    assert len(created.json()["temporaryPassword"]) >= 8

    dup = client.post("/v1/admin/users", json={"username": "BOB"})
    assert dup.status_code == 409

    reset = client.post(f"/v1/admin/users/{created.json()['userId']}/reset-password", json={})
    assert reset.status_code == 200
    assert reset.json()["mustChangePassword"] is True
    assert len(reset.json()["temporaryPassword"]) >= 8
