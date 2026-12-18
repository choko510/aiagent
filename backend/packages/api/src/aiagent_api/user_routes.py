"""User management, self-service account, and RBAC routes (0004_user_management).

Provides:
- Self-service account endpoints (any authenticated user):
  - GET    /v1/account/me
  - PATCH  /v1/account/profile
  - POST   /v1/account/password
  - GET    /v1/account/sessions
  - DELETE /v1/account/sessions/{session_id}
- Admin-only user management endpoints (requires Scope.is_admin):
  - GET    /v1/admin/users
  - POST   /v1/admin/users
  - PATCH  /v1/admin/users/{user_id}
  - POST   /v1/admin/users/{user_id}/reset-password

Never returns password hashes, session tokens, or CSRF secrets in list/profile projections.
All responses carry Cache-Control: no-store.
"""

import asyncio
import secrets
import unicodedata
import uuid
from collections.abc import Callable
from typing import Annotated, Any, Literal

import psycopg
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.password_auth import (
    DUMMY_PASSWORD_HASH,
    PasswordValidationError,
    hash_password,
    validate_password,
    validate_username,
    verify_password,
)
from aiagent_domain import uuid7
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

_NO_STORE_HEADERS = {"Cache-Control": "no-store"}
_USERNAME_UNIQUE_CONSTRAINT = "user_password_credentials_username_norm_idx"


class UpdateProfileRequest(BaseModel):
    displayName: str | None = Field(default=None, max_length=80)


class ChangePasswordRequest(BaseModel):
    currentPassword: str = Field(..., min_length=1, max_length=128)
    newPassword: str = Field(..., min_length=1, max_length=128)


class AdminCreateUserRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    displayName: str | None = Field(default=None, max_length=80)
    roleCode: Literal["member", "admin"] = "member"
    temporaryPassword: str | None = Field(default=None, max_length=128)
    mustChangePassword: bool = True


class AdminUpdateUserRequest(BaseModel):
    roleCode: Literal["member", "admin"] | None = None
    displayName: str | None = Field(default=None, max_length=80)
    setDisplayName: bool = False
    disabled: bool | None = None


class AdminResetPasswordRequest(BaseModel):
    temporaryPassword: str | None = Field(default=None, max_length=128)
    mustChangePassword: bool = True


def _no_store_json(payload: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(payload, status_code=status_code, headers=_NO_STORE_HEADERS)


def _validate_uuid(raw: str, err_code: str) -> str:
    try:
        return str(uuid.UUID(raw))
    except (ValueError, AttributeError):
        raise HTTPException(status_code=400, detail={"error": err_code}, headers=_NO_STORE_HEADERS) from None


def _clean_display_name(raw: str | None) -> str | None:
    if raw is None:
        return None
    if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in raw):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "INVALID_DISPLAY_NAME",
                "message": "Display name must not contain control or formatting characters.",
            },
            headers=_NO_STORE_HEADERS,
        )
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > 80:
        raise HTTPException(
            status_code=400,
            detail={"error": "INVALID_DISPLAY_NAME", "message": "Display name must be at most 80 characters."},
            headers=_NO_STORE_HEADERS,
        )
    return cleaned


def _generate_temp_password() -> str:
    return secrets.token_urlsafe(16)


def _format_iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _is_username_unique_violation(exc: Exception) -> bool:
    if isinstance(exc, psycopg.errors.UniqueViolation):
        cname = getattr(getattr(exc, "diag", None), "constraint_name", None)
        return cname in (None, _USERNAME_UNIQUE_CONSTRAINT)
    return False


def build_user_management_router(
    get_db: Callable[[], Database],
    scope_dep: Callable[..., Any],
    admin_dep: Callable[..., Any],
    run_kdf: Callable[..., Any],
    check_ip_rate_limit: Callable[[Request], None] | None = None,
) -> APIRouter:
    router = APIRouter(tags=["user-management"])
    S = Annotated[Scope, Depends(scope_dep)]
    AdminS = Annotated[Scope, Depends(admin_dep)]
    _in_flight_pw_users: set[str] = set()

    # ---- Self-service account endpoints ----

    @router.get("/v1/account/me")
    async def get_account_me(s: S) -> JSONResponse:
        row = await asyncio.to_thread(
            get_db().one,
            "SELECT * FROM agent.get_user_account_profile(%s, %s)",
            (s.tenant_id, s.user_id),
        )
        if row is None:
            raise HTTPException(status_code=404, detail={"error": "ACCOUNT_NOT_FOUND"}, headers=_NO_STORE_HEADERS)
        role_code = str(row["role_code"])
        return _no_store_json(
            {
                "schemaVersion": "1.0",
                "tenantId": str(row["tenant_id"]),
                "userId": str(row["user_id"]),
                "workspaceId": str(row["workspace_id"]) if row.get("workspace_id") else s.workspace_id,
                "roleCode": role_code,
                "isAdmin": role_code == "admin",
                "username": row.get("username"),
                "displayName": row.get("display_name"),
                "hasPassword": bool(row.get("has_password")),
                "mustChangePassword": bool(row.get("must_change_password")),
                "createdAt": _format_iso(row.get("created_at")),
            }
        )

    @router.patch("/v1/account/profile")
    async def update_account_profile(body: UpdateProfileRequest, s: S) -> JSONResponse:
        clean_name = _clean_display_name(body.displayName)
        row = await asyncio.to_thread(
            get_db().one,
            "SELECT agent.update_user_display_name(%s, %s, %s) AS display_name",
            (s.tenant_id, s.user_id, clean_name),
        )
        return _no_store_json(
            {
                "schemaVersion": "1.0",
                "userId": s.user_id,
                "displayName": row["display_name"] if row else None,
            }
        )

    @router.post("/v1/account/password")
    async def change_account_password(request: Request, body: ChangePasswordRequest, s: S) -> JSONResponse:
        if check_ip_rate_limit is not None:
            check_ip_rate_limit(request)

        try:
            new_pw = validate_password(body.newPassword)
        except PasswordValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"error": exc.code, "message": exc.message},
                headers=_NO_STORE_HEADERS,
            ) from None

        if s.user_id in _in_flight_pw_users:
            raise HTTPException(
                status_code=429,
                detail={"error": "RATE_LIMITED", "retryAfterSeconds": 2},
                headers={"Retry-After": "2", "Cache-Control": "no-store"},
            )
        _in_flight_pw_users.add(s.user_id)
        try:
            pw_row = await asyncio.to_thread(
                get_db().one,
                "SELECT * FROM agent.get_own_password_hash(%s, %s)",
                (s.tenant_id, s.user_id),
            )
            if pw_row is None or not pw_row.get("password_hash"):
                await run_kdf(verify_password, body.currentPassword, DUMMY_PASSWORD_HASH)
                raise HTTPException(
                    status_code=400,
                    detail={"error": "PASSWORD_AUTH_NOT_CONFIGURED"},
                    headers=_NO_STORE_HEADERS,
                )

            if bool(pw_row.get("is_locked")):
                retry_after = max(1, int(pw_row.get("retry_after_seconds") or 1))
                raise HTTPException(
                    status_code=429,
                    detail={"error": "ACCOUNT_LOCKED", "retryAfterSeconds": retry_after},
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
                )

            ok = await run_kdf(verify_password, body.currentPassword, str(pw_row["password_hash"]))
            if not ok:
                fail_row = await asyncio.to_thread(
                    get_db().one,
                    "SELECT * FROM agent.record_password_login_failure(%s,%s,%s,%s)",
                    (s.tenant_id, s.user_id, 5, 300),
                )
                if fail_row and bool(fail_row.get("is_locked")):
                    retry_after = max(1, int(fail_row.get("retry_after_seconds") or 1))
                    raise HTTPException(
                        status_code=429,
                        detail={"error": "ACCOUNT_LOCKED", "retryAfterSeconds": retry_after},
                        headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
                    )
                raise HTTPException(
                    status_code=401,
                    detail={"error": "INVALID_CURRENT_PASSWORD"},
                    headers=_NO_STORE_HEADERS,
                )

            new_hash = await run_kdf(hash_password, new_pw)
            keep_session_id = getattr(request.state, "auth_session_id", None)
            res = await asyncio.to_thread(
                get_db().one,
                "SELECT agent.change_user_password(%s, %s, %s, %s) AS revoked_count",
                (s.tenant_id, s.user_id, new_hash, keep_session_id),
            )
            revoked_count = int(res["revoked_count"]) if res and res["revoked_count"] is not None else -1
            if revoked_count < 0:
                raise HTTPException(
                    status_code=404,
                    detail={"error": "PASSWORD_CREDENTIAL_NOT_FOUND"},
                    headers=_NO_STORE_HEADERS,
                )
            return _no_store_json(
                {
                    "schemaVersion": "1.0",
                    "ok": True,
                    "revokedOtherSessions": revoked_count,
                    "mustChangePassword": False,
                }
            )
        finally:
            _in_flight_pw_users.discard(s.user_id)

    @router.get("/v1/account/sessions")
    async def list_account_sessions(request: Request, s: S) -> JSONResponse:
        current_sid = getattr(request.state, "auth_session_id", None)
        rows = await asyncio.to_thread(
            get_db().all,
            "SELECT * FROM agent.list_user_web_sessions(%s, %s)",
            (s.tenant_id, s.user_id),
        )
        sessions = [
            {
                "sessionId": str(r["session_id"]),
                "createdAt": _format_iso(r.get("created_at")),
                "expiresAt": _format_iso(r.get("expires_at")),
                "current": bool(current_sid and str(r["session_id"]) == str(current_sid)),
            }
            for r in rows
        ]
        return _no_store_json({"schemaVersion": "1.0", "sessions": sessions})

    @router.delete("/v1/account/sessions/{session_id}")
    async def revoke_account_session(session_id: str, s: S) -> JSONResponse:
        sid = _validate_uuid(session_id, "INVALID_SESSION_ID")
        row = await asyncio.to_thread(
            get_db().one,
            "SELECT agent.revoke_user_web_session_by_id(%s, %s, %s) AS revoked",
            (s.tenant_id, s.user_id, sid),
        )
        if not row or not row["revoked"]:
            raise HTTPException(status_code=404, detail={"error": "SESSION_NOT_FOUND"}, headers=_NO_STORE_HEADERS)
        return _no_store_json({"schemaVersion": "1.0", "ok": True, "sessionId": sid})

    # ---- Admin-only user management endpoints ----

    @router.get("/v1/admin/users")
    async def admin_list_users(
        s: AdminS,
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        rows = await asyncio.to_thread(
            get_db().all,
            "SELECT * FROM agent.admin_list_tenant_users(%s, %s, %s, %s)",
            (s.tenant_id, s.user_id, limit, offset),
        )
        users = [
            {
                "userId": str(r["user_id"]),
                "workspaceId": str(r["workspace_id"]) if r.get("workspace_id") else None,
                "roleCode": str(r["role_code"]),
                "username": r.get("username"),
                "displayName": r.get("display_name"),
                "hasPassword": bool(r.get("has_password")),
                "mustChangePassword": bool(r.get("must_change_password")),
                "disabled": bool(r.get("disabled")),
                "disabledAt": _format_iso(r.get("disabled_at")),
                "lockedUntil": _format_iso(r.get("locked_until")),
                "createdAt": _format_iso(r.get("created_at")),
                "isSelf": str(r["user_id"]) == s.user_id,
            }
            for r in rows
        ]
        return _no_store_json({"schemaVersion": "1.0", "users": users, "limit": limit, "offset": offset})

    @router.post("/v1/admin/users", status_code=201)
    async def admin_create_user(body: AdminCreateUserRequest, s: AdminS) -> JSONResponse:
        try:
            username = validate_username(body.username)
            temp_pw = (
                validate_password(body.temporaryPassword)
                if body.temporaryPassword is not None and body.temporaryPassword != ""
                else _generate_temp_password()
            )
        except PasswordValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"error": exc.code, "message": exc.message},
                headers=_NO_STORE_HEADERS,
            ) from None

        clean_name = _clean_display_name(body.displayName)
        pw_hash = await run_kdf(hash_password, temp_pw)
        user_id = uuid7()
        workspace_id = uuid7()
        try:
            row = await asyncio.to_thread(
                get_db().one,
                "SELECT * FROM agent.admin_create_tenant_user(%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    s.tenant_id,
                    s.user_id,
                    user_id,
                    workspace_id,
                    username,
                    clean_name,
                    body.roleCode,
                    pw_hash,
                    body.mustChangePassword,
                ),
            )
        except Exception as exc:
            if _is_username_unique_violation(exc):
                raise HTTPException(
                    status_code=409,
                    detail={"error": "USERNAME_ALREADY_EXISTS"},
                    headers=_NO_STORE_HEADERS,
                ) from None
            raise

        assert row is not None
        return _no_store_json(
            {
                "schemaVersion": "1.0",
                "userId": str(row["user_id"]),
                "workspaceId": str(row["workspace_id"]),
                "roleCode": str(row["role_code"]),
                "username": str(row["username"]),
                "displayName": row.get("display_name"),
                "mustChangePassword": bool(row.get("must_change_password")),
                "createdAt": _format_iso(row.get("created_at")),
                # Returned exactly once on creation so the admin can hand it to the new user.
                "temporaryPassword": temp_pw,
            },
            status_code=201,
        )

    @router.patch("/v1/admin/users/{user_id}")
    async def admin_update_user(user_id: str, body: AdminUpdateUserRequest, s: AdminS) -> JSONResponse:
        target_uid = _validate_uuid(user_id, "INVALID_USER_ID")
        set_display = body.setDisplayName or body.displayName is not None
        clean_name = _clean_display_name(body.displayName) if set_display else None
        row = await asyncio.to_thread(
            get_db().one,
            "SELECT * FROM agent.admin_update_tenant_user(%s, %s, %s, %s, %s, %s, %s)",
            (s.tenant_id, s.user_id, target_uid, body.roleCode, clean_name, set_display, body.disabled),
        )
        if row is None or row["status"] == "NOT_FOUND":
            raise HTTPException(status_code=404, detail={"error": "USER_NOT_FOUND"}, headers=_NO_STORE_HEADERS)
        if row["status"] == "LAST_ADMIN":
            raise HTTPException(
                status_code=409,
                detail={"error": "LAST_ADMIN_CANNOT_BE_REMOVED"},
                headers=_NO_STORE_HEADERS,
            )
        if row["status"] == "GLOBALLY_DISABLED":
            raise HTTPException(
                status_code=409,
                detail={"error": "USER_GLOBALLY_DISABLED"},
                headers=_NO_STORE_HEADERS,
            )
        return _no_store_json(
            {
                "schemaVersion": "1.0",
                "userId": target_uid,
                "roleCode": str(row["role_code"]),
                "disabled": bool(row["disabled"]),
                "displayName": row.get("display_name"),
            }
        )

    @router.post("/v1/admin/users/{user_id}/reset-password")
    async def admin_reset_password(
        user_id: str,
        s: AdminS,
        body: AdminResetPasswordRequest | None = None,
    ) -> JSONResponse:
        target_uid = _validate_uuid(user_id, "INVALID_USER_ID")
        raw_pw = body.temporaryPassword if body else None
        must_change = body.mustChangePassword if body else True
        try:
            temp_pw = validate_password(raw_pw) if raw_pw is not None and raw_pw != "" else _generate_temp_password()
        except PasswordValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"error": exc.code, "message": exc.message},
                headers=_NO_STORE_HEADERS,
            ) from None

        pw_hash = await run_kdf(hash_password, temp_pw)
        row = await asyncio.to_thread(
            get_db().one,
            "SELECT agent.admin_reset_user_password(%s, %s, %s, %s, %s, %s) AS ok",
            (s.tenant_id, s.user_id, target_uid, pw_hash, must_change, True),
        )
        if not row or not row["ok"]:
            raise HTTPException(
                status_code=404,
                detail={"error": "PASSWORD_CREDENTIAL_NOT_FOUND"},
                headers=_NO_STORE_HEADERS,
            )
        return _no_store_json(
            {
                "schemaVersion": "1.0",
                "ok": True,
                "userId": target_uid,
                "mustChangePassword": must_change,
                "temporaryPassword": temp_pw,
            }
        )

    return router
