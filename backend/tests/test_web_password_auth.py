"""Tests for Web UI initial setup and username/password authentication."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from aiagent_core import password_auth


def test_username_and_password_validation() -> None:
    assert password_auth.validate_username("  admin_01  ") == "admin_01"
    assert password_auth.validate_username("user.name-1") == "user.name-1"

    for bad_user in ("", "a", "user name", "user@example.com", "日本語", "x" * 65, 123):
        with pytest.raises(password_auth.PasswordValidationError) as exc:
            password_auth.validate_username(bad_user)
        assert exc.value.code == "INVALID_USERNAME"

    assert password_auth.validate_password("correct horse battery") == "correct horse battery"
    for bad_pw in ("", "1234567", "        ", "x" * 129, None):
        with pytest.raises(password_auth.PasswordValidationError) as exc:
            password_auth.validate_password(bad_pw)
        assert exc.value.code == "INVALID_PASSWORD"


def test_scrypt_hash_and_verify_roundtrip() -> None:
    h1 = password_auth.hash_password("S3curePassphrase!")
    h2 = password_auth.hash_password("S3curePassphrase!")
    assert h1.startswith("scrypt$16384$8$1$")
    assert h1 != h2  # distinct random salts
    assert password_auth.verify_password("S3curePassphrase!", h1) is True
    assert password_auth.verify_password("S3curePassphrase!", h2) is True
    assert password_auth.verify_password("wrong-password", h1) is False
    assert password_auth.verify_password("S3curePassphrase!", "invalid$hash") is False
    assert password_auth.verify_password("anything", password_auth.DUMMY_PASSWORD_HASH) is False


def test_web_setup_and_password_login_api_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_api.app import create_app
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    state: dict[str, Any] = {
        "tenants": [],
        "creds": {},  # username_norm -> dict
        "sessions": {},  # session_sha -> dict
    }

    class FakeDB:
        def close(self) -> None:
            return None

        def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
            if "agent.web_auth_setup_status()" in sql:
                return {
                    "needs_setup": len(state["tenants"]) == 0,
                    "password_auth_enabled": len(state["creds"]) > 0,
                }
            if "agent.complete_initial_web_setup(" in sql:
                if state["tenants"]:
                    return None
                t_id, u_id, w_id, username, pw_hash, sess_id, sess_sha, csrf_tok, ttl_s = params
                state["tenants"].append(t_id)
                state["creds"][username.lower()] = {
                    "tenant_id": t_id,
                    "user_id": u_id,
                    "workspace_id": w_id,
                    "username": username,
                    "password_hash": pw_hash,
                    "failed_attempts": 0,
                    "locked_until": None,
                }
                exp = datetime.now(UTC) + timedelta(seconds=int(ttl_s))
                row = {
                    "session_id": sess_id,
                    "tenant_id": t_id,
                    "user_id": u_id,
                    "workspace_id": w_id,
                    "csrf_token": csrf_tok,
                    "expires_at": exp,
                }
                state["sessions"][sess_sha] = row
                return row
            if "agent.lookup_password_credential(" in sql:
                return state["creds"].get(str(params[0]).strip().lower())
            if "agent.record_password_login_failure(" in sql:
                t_id, u_id, max_attempts, lock_secs = params
                for cred in state["creds"].values():
                    if cred["tenant_id"] == t_id and cred["user_id"] == u_id:
                        cred["failed_attempts"] += 1
                        if cred["failed_attempts"] >= int(max_attempts):
                            cred["locked_until"] = datetime.now(UTC) + timedelta(seconds=int(lock_secs))
                        return {
                            "failed_attempts": cred["failed_attempts"],
                            "locked_until": cred["locked_until"],
                        }
                return None
            if "agent.create_web_session_for_password_user(" in sql:
                t_id, u_id, w_id, sess_id, sess_sha, csrf_tok, ttl_s = params
                for cred in state["creds"].values():
                    if cred["tenant_id"] == t_id and cred["user_id"] == u_id:
                        cred["failed_attempts"] = 0
                        cred["locked_until"] = None
                exp = datetime.now(UTC) + timedelta(seconds=int(ttl_s))
                row = {
                    "session_id": sess_id,
                    "tenant_id": t_id,
                    "user_id": u_id,
                    "workspace_id": w_id,
                    "csrf_token": csrf_tok,
                    "expires_at": exp,
                }
                state["sessions"][sess_sha] = row
                return row
            if "agent.resolve_web_session(" in sql:
                return state["sessions"].get(str(params[0]))
            return None

    app = create_app(db=FakeDB())  # type: ignore[arg-type]
    with TestClient(app) as client:
        # 1. Initially needsSetup=True, passwordAuthEnabled=False
        r0 = client.get("/v1/auth/setup-status")
        assert r0.status_code == 200
        assert r0.json() == {"schemaVersion": "1.0", "needsSetup": True, "passwordAuthEnabled": False}

        # 2. Invalid password rejected (422)
        r_bad = client.post("/v1/auth/setup", json={"username": "admin", "password": "short"})
        assert r_bad.status_code == 422

        # 3. Valid initial setup creates admin + session cookie
        r_setup = client.post("/v1/auth/setup", json={"username": "admin", "password": "super-secret-password"})
        assert r_setup.status_code == 201
        body = r_setup.json()
        assert body["authenticated"] is True
        assert body["username"] == "admin"
        assert body["csrfToken"]

        # Session cookie works on GET /v1/auth/session
        r_sess = client.get("/v1/auth/session")
        assert r_sess.status_code == 200
        assert r_sess.json()["authenticated"] is True

        # 4. Second setup attempt is rejected with 409 ALREADY_INITIALIZED
        r_dup = client.post("/v1/auth/setup", json={"username": "admin2", "password": "another-secret-password"})
        assert r_dup.status_code == 409
        assert r_dup.json()["detail"]["error"] == "ALREADY_INITIALIZED"

        # 5. setup-status now reports needsSetup=False, passwordAuthEnabled=True
        r1 = client.get("/v1/auth/setup-status")
        assert r1.status_code == 200
        assert r1.json() == {"schemaVersion": "1.0", "needsSetup": False, "passwordAuthEnabled": True}

        # 6. Username/password login succeeds (case-insensitive username)
        client.cookies.clear()
        r_login = client.post(
            "/v1/auth/password-login", json={"username": "Admin", "password": "super-secret-password"}
        )
        assert r_login.status_code == 201
        assert r_login.json()["authenticated"] is True

        # 7. Wrong password returns 401 and locks out on 5th failure (429)
        for i in range(4):
            r_fail = client.post("/v1/auth/password-login", json={"username": "admin", "password": f"wrong-pass-{i}"})
            assert r_fail.status_code == 401
        r_lock = client.post("/v1/auth/password-login", json={"username": "admin", "password": "wrong-pass-5"})
        assert r_lock.status_code == 429
        assert r_lock.json()["detail"]["error"] == "ACCOUNT_LOCKED"
