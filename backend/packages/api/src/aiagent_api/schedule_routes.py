"""Authenticated recurring & one-shot schedule CRUD/lifecycle routes over agent.schedules (CAMP-C R9)."""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aiagent_core.commands import Scope
from aiagent_core.control import scope_active
from aiagent_core.scheduler import next_after
from aiagent_domain import sha256_hex, uuid7
from apscheduler.triggers.cron import CronTrigger  # type: ignore[import-untyped]
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from psycopg.types.json import Jsonb
from pydantic import AliasChoices, BaseModel, Field

_VALID_CATCHUP_POLICIES = frozenset({"skip", "latest", "all_bounded"})
_MIN_CRON_INTERVAL = timedelta(seconds=60)
_SCHEDULE_UI_HINT = (
    "Pausing or disabling a schedule only stops future occurrences from firing; "
    "any task already running must be cancelled separately via POST /v1/tasks/{id}/cancel."
)


class ScheduleCreateIn(BaseModel):
    goal: str = Field(
        min_length=1,
        max_length=20000,
        validation_alias=AliasChoices("goal", "goal_text", "goalText"),
    )
    cron_expr: str | None = Field(
        default=None,
        validation_alias=AliasChoices("cron_expr", "cron", "cronExpr"),
    )
    run_at: datetime | str | None = Field(
        default=None,
        validation_alias=AliasChoices("run_at", "runAt"),
    )
    timezone_id: str = Field(
        default="UTC",
        min_length=1,
        max_length=64,
        validation_alias=AliasChoices("timezone_id", "timezone", "timezoneId"),
    )
    catchup_policy: str = Field(
        default="latest",
        validation_alias=AliasChoices("catchup_policy", "catchup", "catchupPolicy"),
    )
    max_catchup: int = Field(
        default=3,
        validation_alias=AliasChoices("max_catchup", "maxCatchup"),
    )
    profile_code: str = Field(
        default="default",
        min_length=1,
        max_length=64,
        validation_alias=AliasChoices("profile_code", "profile", "profileCode"),
    )


class ScheduleUpdateIn(BaseModel):
    expected_record_version: int | None = Field(
        default=None,
        ge=1,
        validation_alias=AliasChoices("expected_record_version", "expectedRecordVersion"),
    )
    goal: str | None = Field(
        default=None,
        min_length=1,
        max_length=20000,
        validation_alias=AliasChoices("goal", "goal_text", "goalText"),
    )
    cron_expr: str | None = Field(
        default=None,
        validation_alias=AliasChoices("cron_expr", "cron", "cronExpr"),
    )
    run_at: datetime | str | None = Field(
        default=None,
        validation_alias=AliasChoices("run_at", "runAt"),
    )
    timezone_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        validation_alias=AliasChoices("timezone_id", "timezone", "timezoneId"),
    )
    catchup_policy: str | None = Field(
        default=None,
        validation_alias=AliasChoices("catchup_policy", "catchup", "catchupPolicy"),
    )
    max_catchup: int | None = Field(
        default=None,
        validation_alias=AliasChoices("max_catchup", "maxCatchup"),
    )


def _validate_uuid(raw: str) -> str:
    try:
        return str(uuid.UUID(raw))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="schedule not found") from exc


def _validate_tz(timezone_id: str) -> ZoneInfo:
    tz_name = timezone_id.strip()
    if not tz_name or len(tz_name) > 64:
        raise HTTPException(status_code=422, detail=f"invalid timezone_id: {timezone_id!r}")
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"unknown IANA timezone: {timezone_id!r}") from exc


def _validate_catchup(policy: str, max_catchup: int) -> None:
    if policy not in _VALID_CATCHUP_POLICIES:
        raise HTTPException(
            status_code=422,
            detail=f"catchup_policy must be one of {sorted(_VALID_CATCHUP_POLICIES)}, got {policy!r}",
        )
    if not (1 <= max_catchup <= 100):
        raise HTTPException(status_code=422, detail="max_catchup must be between 1 and 100")


def _validate_cron_expr(cron_expr: str, tz: ZoneInfo, now: datetime) -> CronTrigger:
    expr = cron_expr.strip()
    if len(expr) < 9 or len(expr) > 120:
        raise HTTPException(status_code=422, detail="cron_expr length must be between 9 and 120 characters")
    parts = expr.split()
    if len(parts) != 5:
        raise HTTPException(
            status_code=422,
            detail="cron_expr must be a 5-field crontab expression with minimum interval >= 60s",
        )
    try:
        trigger = CronTrigger.from_crontab(expr, timezone=tz)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid cron_expr: {exc}") from exc

    t1: datetime | None = trigger.get_next_fire_time(None, now + timedelta(microseconds=1))
    if t1 is None:
        raise HTTPException(status_code=422, detail="cron_expr has no future fire time")
    t2: datetime | None = trigger.get_next_fire_time(t1, t1 + timedelta(microseconds=1))
    if t2 is not None and (t2.astimezone(UTC) - t1.astimezone(UTC)) < _MIN_CRON_INTERVAL:
        raise HTTPException(status_code=422, detail="cron_expr minimum interval must be >= 60 seconds")
    return trigger


def _parse_run_at(raw: datetime | str, tz: ZoneInfo) -> datetime:
    if isinstance(raw, datetime):
        parsed = raw
    else:
        s = raw.strip()
        if not s:
            raise HTTPException(status_code=422, detail="run_at must be a valid ISO-8601 timestamp")
        try:
            parsed = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"invalid run_at timestamp: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz)
    return parsed


def _parse_if_match(if_match: str | None) -> int | None:
    if if_match is None:
        return None
    raw = if_match.strip()
    if not raw:
        return None
    if raw.startswith("W/"):
        raw = raw[2:].strip()
    raw = raw.strip('"').strip("'")
    try:
        val = int(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid If-Match version: {if_match!r}") from exc
    if val < 1:
        raise HTTPException(status_code=422, detail="If-Match version must be >= 1")
    return val


def _iso(val: datetime | None) -> str | None:
    return val.isoformat() if val is not None else None


def _serialize_schedule(row: dict[str, Any], *, include_note: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "scheduleId": str(row["id"]),
        "kind": str(row["kind"]),
        "cronExpr": row["cron_expr"],
        "runAt": _iso(row["run_at"]),
        "timezoneId": str(row["timezone_id"]),
        "goal": str(row["goal_text"]),
        "profileCode": str(row["profile_code"]),
        "catchupPolicy": str(row["catchup_policy"]),
        "maxCatchup": int(row["max_catchup"]),
        "enabled": bool(row["enabled"]),
        "definitionRevision": int(row["definition_revision"]),
        "recordVersion": int(row["record_version"]),
        "nextFireAt": _iso(row["next_fire_at"]),
        "lastSlotAt": _iso(row["last_slot_at"]),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row["updated_at"]),
        "uiHint": _SCHEDULE_UI_HINT,
    }
    if include_note:
        out["disabled"] = not bool(row["enabled"])
        out["note"] = (
            "Schedule disabled; future runs will not fire. "
            "Already-running tasks must be cancelled separately via POST /v1/tasks/{id}/cancel."
        )
    return out


def _serialize_occurrence(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "occurrenceId": str(row["id"]),
        "scheduleId": str(row["schedule_id"]),
        "definitionRevision": int(row["definition_revision"]),
        "slotAt": _iso(row["slot_at"]),
        "taskId": str(row["task_id"]),
        "firedAt": _iso(row["fired_at"]),
        "lateByMs": int(row["late_by_ms"]),
    }


def _idem_begin(
    conn: Any,
    sc: Scope,
    op: str,
    key: str | None,
    req_payload: dict[str, Any],
) -> dict[str, Any] | None:
    if not key:
        return None
    req_hash = sha256_hex(req_payload)
    conn.execute(
        """
        INSERT INTO agent.api_idempotency (
          tenant_id, actor_user_id, operation_name, operation_key, request_sha256, expires_at
        ) VALUES (%s, %s, %s, %s, %s, now() + interval '1 day')
        ON CONFLICT DO NOTHING
        """,
        (sc.tenant_id, sc.user_id, op, key, req_hash),
    )
    row = conn.execute(
        """
        SELECT request_sha256, response_json, completed_at
          FROM agent.api_idempotency
         WHERE tenant_id = %s AND actor_user_id = %s
           AND operation_name = %s AND operation_key = %s
         FOR UPDATE
        """,
        (sc.tenant_id, sc.user_id, op, key),
    ).fetchone()
    if row is None:
        return None
    if str(row["request_sha256"]) != req_hash:
        raise HTTPException(status_code=409, detail="IDEMPOTENCY_KEY_REUSED")
    if row["completed_at"] is not None and isinstance(row["response_json"], dict):
        return dict(row["response_json"])
    return None


def _idem_end(conn: Any, sc: Scope, op: str, key: str | None, resp: dict[str, Any]) -> None:
    if not key:
        return
    conn.execute(
        """
        UPDATE agent.api_idempotency
           SET response_json = %s, response_http_status = 200, completed_at = now()
         WHERE tenant_id = %s AND actor_user_id = %s
           AND operation_name = %s AND operation_key = %s
        """,
        (Jsonb(resp), sc.tenant_id, sc.user_id, op, key),
    )


def build_schedule_router(
    get_db: Callable[[], Any],
    scope_dep: Callable[..., Any],
) -> APIRouter:
    router = APIRouter(tags=["schedules"])
    S = Annotated[Scope, Depends(scope_dep)]

    @router.post("/v1/schedules")
    async def create_schedule_route(
        body: ScheduleCreateIn,
        sc: S,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> dict[str, Any]:
        if (body.cron_expr is None) == (body.run_at is None):
            raise HTTPException(
                status_code=422,
                detail="exactly one of cron_expr or run_at must be provided",
            )
        tz = _validate_tz(body.timezone_id)
        tz_name = body.timezone_id.strip()
        _validate_catchup(body.catchup_policy, body.max_catchup)

        parsed_run_at: datetime | None = None
        clean_cron: str | None = None
        if body.cron_expr is not None:
            clean_cron = body.cron_expr.strip()
            kind = "cron"
        else:
            assert body.run_at is not None
            parsed_run_at = _parse_run_at(body.run_at, tz)
            kind = "one_shot"

        idem_payload = {
            "workspace_id": str(sc.workspace_id),
            "goal": body.goal,
            "kind": kind,
            "cron_expr": clean_cron,
            "run_at": parsed_run_at.isoformat() if parsed_run_at is not None else None,
            "timezone_id": tz_name,
            "catchup_policy": body.catchup_policy,
            "max_catchup": body.max_catchup,
            "profile_code": body.profile_code,
        }

        with get_db().tx(tenant=sc.tenant_id) as conn:
            if not scope_active(conn, str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id)):
                raise HTTPException(status_code=403, detail="SCOPE_REVOKED")

            cached = _idem_begin(conn, sc, "schedule.create", idempotency_key, idem_payload)
            if cached is not None:
                return cached

            now: datetime = conn.execute("SELECT now() AS n").fetchone()["n"]
            if clean_cron is not None:
                _validate_cron_expr(clean_cron, tz, now)
                nxt = next_after(clean_cron, tz_name, now)
            else:
                nxt = parsed_run_at

            sid = uuid7()
            row = conn.execute(
                """
                INSERT INTO agent.schedules (
                  tenant_id, id, owner_user_id, workspace_id, kind, cron_expr, timezone_id,
                  run_at, goal_text, profile_code, catchup_policy, max_catchup, next_fire_at
                ) VALUES (
                  %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s,
                  %s, %s, %s, %s, %s, %s
                )
                RETURNING *
                """,
                (
                    sc.tenant_id,
                    sid,
                    sc.user_id,
                    sc.workspace_id,
                    kind,
                    clean_cron,
                    tz_name,
                    parsed_run_at,
                    body.goal,
                    body.profile_code,
                    body.catchup_policy,
                    body.max_catchup,
                    nxt,
                ),
            ).fetchone()
            out = _serialize_schedule(dict(row))
            _idem_end(conn, sc, "schedule.create", idempotency_key, out)
            return out

    @router.get("/v1/schedules")
    async def list_schedules_route(
        sc: S,
        enabled: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        clamped_limit = max(1, min(limit, 200))
        clamped_offset = max(0, offset)
        with get_db().tx(tenant=sc.tenant_id) as conn:
            if enabled is not None:
                rows = conn.execute(
                    """
                    SELECT *
                      FROM agent.schedules
                     WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                       AND workspace_id = %s::uuid AND enabled = %s
                     ORDER BY created_at DESC
                     LIMIT %s OFFSET %s
                    """,
                    (sc.tenant_id, sc.user_id, sc.workspace_id, enabled, clamped_limit, clamped_offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT *
                      FROM agent.schedules
                     WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                       AND workspace_id = %s::uuid
                     ORDER BY created_at DESC
                     LIMIT %s OFFSET %s
                    """,
                    (sc.tenant_id, sc.user_id, sc.workspace_id, clamped_limit, clamped_offset),
                ).fetchall()
        return {"schedules": [_serialize_schedule(dict(r)) for r in rows]}

    @router.get("/v1/schedules/{schedule_id}")
    async def get_schedule_route(schedule_id: str, sc: S, occurrences_limit: int = 20) -> dict[str, Any]:
        sid = _validate_uuid(schedule_id)
        occ_limit = max(1, min(occurrences_limit, 100))
        with get_db().tx(tenant=sc.tenant_id) as conn:
            row = conn.execute(
                """
                SELECT *
                  FROM agent.schedules
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="schedule not found")
            occs = conn.execute(
                """
                SELECT *
                  FROM agent.schedule_occurrences
                 WHERE tenant_id = %s::uuid AND schedule_id = %s::uuid
                 ORDER BY slot_at DESC
                 LIMIT %s
                """,
                (sc.tenant_id, sid, occ_limit),
            ).fetchall()
        out = _serialize_schedule(dict(row))
        out["occurrences"] = [_serialize_occurrence(dict(o)) for o in occs]
        return out

    @router.patch("/v1/schedules/{schedule_id}")
    async def update_schedule_route(
        schedule_id: str,
        body: ScheduleUpdateIn,
        sc: S,
        if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    ) -> dict[str, Any]:
        sid = _validate_uuid(schedule_id)
        hdr_ver = _parse_if_match(if_match)
        if hdr_ver is not None and body.expected_record_version is not None and hdr_ver != body.expected_record_version:
            raise HTTPException(status_code=422, detail="If-Match header and expected_record_version disagree")
        expected_version = hdr_ver if hdr_ver is not None else body.expected_record_version
        if expected_version is None:
            raise HTTPException(status_code=428, detail="If-Match header or expected_record_version is required")

        with get_db().tx(tenant=sc.tenant_id) as conn:
            if not scope_active(conn, str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id)):
                raise HTTPException(status_code=403, detail="SCOPE_REVOKED")

            cur = conn.execute(
                """
                SELECT *
                  FROM agent.schedules
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                 FOR UPDATE
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            if cur is None:
                raise HTTPException(status_code=404, detail="schedule not found")
            if int(cur["record_version"]) != expected_version:
                raise HTTPException(
                    status_code=409,
                    detail=f"record_version conflict: expected {expected_version}, current {cur['record_version']}",
                )

            new_tz_name = body.timezone_id.strip() if body.timezone_id is not None else str(cur["timezone_id"])
            tz = _validate_tz(new_tz_name)
            new_goal = body.goal if body.goal is not None else str(cur["goal_text"])
            new_catchup = body.catchup_policy if body.catchup_policy is not None else str(cur["catchup_policy"])
            new_max_catchup = body.max_catchup if body.max_catchup is not None else int(cur["max_catchup"])
            _validate_catchup(new_catchup, new_max_catchup)

            kind = str(cur["kind"])
            if body.cron_expr is not None and body.run_at is not None:
                raise HTTPException(status_code=422, detail="cannot set both cron_expr and run_at")

            now: datetime = conn.execute("SELECT now() AS n").fetchone()["n"]
            new_cron: str | None = cur["cron_expr"]
            new_run_at: datetime | None = cur["run_at"]
            if body.cron_expr is not None:
                kind = "cron"
                new_cron = body.cron_expr.strip()
                new_run_at = None
            elif body.run_at is not None:
                kind = "one_shot"
                new_run_at = _parse_run_at(body.run_at, tz)
                new_cron = None

            if kind == "cron":
                assert new_cron is not None
                _validate_cron_expr(new_cron, tz, now)
                new_next_fire = next_after(new_cron, new_tz_name, now) if bool(cur["enabled"]) else None
            else:
                new_next_fire = new_run_at if bool(cur["enabled"]) else None

            updated = conn.execute(
                """
                UPDATE agent.schedules
                   SET kind = %s,
                       cron_expr = %s,
                       run_at = %s,
                       timezone_id = %s,
                       goal_text = %s,
                       catchup_policy = %s,
                       max_catchup = %s,
                       next_fire_at = %s,
                       definition_revision = definition_revision + 1,
                       record_version = record_version + 1,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                   AND record_version = %s
                RETURNING *
                """,
                (
                    kind,
                    new_cron,
                    new_run_at,
                    new_tz_name,
                    new_goal,
                    new_catchup,
                    new_max_catchup,
                    new_next_fire,
                    sc.tenant_id,
                    sc.user_id,
                    sc.workspace_id,
                    sid,
                    expected_version,
                ),
            ).fetchone()
            if updated is None:
                raise HTTPException(status_code=409, detail="record_version conflict")
            return _serialize_schedule(dict(updated))

    @router.post("/v1/schedules/{schedule_id}/pause")
    async def pause_schedule_route(
        schedule_id: str,
        sc: S,
        if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    ) -> dict[str, Any]:
        sid = _validate_uuid(schedule_id)
        expected_version = _parse_if_match(if_match)
        with get_db().tx(tenant=sc.tenant_id) as conn:
            cur = conn.execute(
                """
                SELECT record_version
                  FROM agent.schedules
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                 FOR UPDATE
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            if cur is None:
                raise HTTPException(status_code=404, detail="schedule not found")
            if expected_version is not None and int(cur["record_version"]) != expected_version:
                raise HTTPException(status_code=409, detail="record_version conflict")

            updated = conn.execute(
                """
                UPDATE agent.schedules
                   SET enabled = false,
                       next_fire_at = NULL,
                       definition_revision = definition_revision + 1,
                       record_version = record_version + 1,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                RETURNING *
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            return _serialize_schedule(dict(updated))

    @router.post("/v1/schedules/{schedule_id}/resume")
    async def resume_schedule_route(
        schedule_id: str,
        sc: S,
        if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    ) -> dict[str, Any]:
        sid = _validate_uuid(schedule_id)
        expected_version = _parse_if_match(if_match)
        with get_db().tx(tenant=sc.tenant_id) as conn:
            if not scope_active(conn, str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id)):
                raise HTTPException(status_code=403, detail="SCOPE_REVOKED")

            cur = conn.execute(
                """
                SELECT *
                  FROM agent.schedules
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                 FOR UPDATE
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            if cur is None:
                raise HTTPException(status_code=404, detail="schedule not found")
            if expected_version is not None and int(cur["record_version"]) != expected_version:
                raise HTTPException(status_code=409, detail="record_version conflict")

            now: datetime = conn.execute("SELECT now() AS n").fetchone()["n"]
            if str(cur["kind"]) == "cron":
                nxt = next_after(str(cur["cron_expr"]), str(cur["timezone_id"]), now)
            else:
                nxt = cur["run_at"] if cur["last_slot_at"] is None else None

            updated = conn.execute(
                """
                UPDATE agent.schedules
                   SET enabled = true,
                       next_fire_at = %s,
                       definition_revision = definition_revision + 1,
                       record_version = record_version + 1,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                RETURNING *
                """,
                (nxt, sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            return _serialize_schedule(dict(updated))

    @router.post("/v1/schedules/{schedule_id}/disable")
    async def disable_schedule_route(
        schedule_id: str,
        sc: S,
        if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    ) -> dict[str, Any]:
        sid = _validate_uuid(schedule_id)
        expected_version = _parse_if_match(if_match)
        with get_db().tx(tenant=sc.tenant_id) as conn:
            cur = conn.execute(
                """
                SELECT record_version
                  FROM agent.schedules
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                 FOR UPDATE
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            if cur is None:
                raise HTTPException(status_code=404, detail="schedule not found")
            if expected_version is not None and int(cur["record_version"]) != expected_version:
                raise HTTPException(status_code=409, detail="record_version conflict")

            # Same semantics as Scheduler.disable, strictly scoped to tenant/owner/workspace.
            updated = conn.execute(
                """
                UPDATE agent.schedules
                   SET enabled = false,
                       next_fire_at = NULL,
                       definition_revision = definition_revision + 1,
                       record_version = record_version + 1,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid AND id = %s::uuid
                RETURNING *
                """,
                (sc.tenant_id, sc.user_id, sc.workspace_id, sid),
            ).fetchone()
            return _serialize_schedule(dict(updated), include_note=True)

    return router


def register_schedule_routes(
    app: FastAPI,
    get_db: Callable[[], Any],
    scope_dep: Callable[..., Any],
) -> APIRouter:
    router = build_schedule_router(get_db, scope_dep)
    app.include_router(router)
    return router
