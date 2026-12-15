"""FastAPI routes for AI-07 Change Intelligence (13-02 / 08-04).

Gated behind AIAGENT_CHANGE_INTELLIGENCE_ENABLED (default-off -> 503).
Existing /v1/watches endpoints remain unaffected when the flag is off.
"""

import asyncio
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from aiagent_automation.change_intelligence import (
    ChangeAccessError,
    ChangeError,
    ChangeValidationError,
    ChangeVersionConflict,
)
from aiagent_automation.change_store import ChangeStore, PostgresChangeStore, build_snapshot_from_dict
from aiagent_automation.watch_runner import watch_auto_dispatch_availability_decision
from aiagent_core import config
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.notifications import NotificationError
from aiagent_domain import is_uuid7
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request

_MAX_CHANGE_JSON_BYTES = 256 * 1024


def change_intelligence_availability_decision(*, profile: str | None = None) -> tuple[bool, str]:
    """Granular fail-closed gate with server-verified production preconditions (SPEC-GAP-0057)."""
    return config.change_intelligence_availability_decision(profile=profile)


def change_intelligence_enabled(*, profile: str | None = None) -> bool:
    return change_intelligence_availability_decision(profile=profile)[0]


def _require_enabled(*, profile: str | None = None) -> None:
    ok, reason = change_intelligence_availability_decision(profile=profile)
    if not ok:
        raise HTTPException(503, detail={"error": reason})


async def _parse_body(request: Request) -> dict[str, Any]:
    raw_cl = request.headers.get("content-length")
    if raw_cl is not None:
        try:
            if int(raw_cl) > _MAX_CHANGE_JSON_BYTES:
                raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        except ValueError:
            raise HTTPException(400, detail={"error": "INVALID_CONTENT_LENGTH"}) from None
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > _MAX_CHANGE_JSON_BYTES:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        buf.extend(chunk)
    raw = bytes(buf)
    try:
        body = json.loads(raw) if raw else {}
    except ValueError:
        raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
    if not isinstance(body, dict):
        raise HTTPException(422, detail={"error": "JSON_OBJECT_REQUIRED"})
    return body


def _parse_expected_version(if_match: str | None, body: dict[str, Any]) -> int | None:
    raw = if_match if if_match is not None else body.get("expectedVersion")
    if raw is None:
        return None
    cleaned = str(raw).strip().strip('"')
    if cleaned.startswith("W/"):
        cleaned = cleaned[2:].strip().strip('"')
    if not cleaned:
        return None
    try:
        val = int(cleaned)
    except ValueError as exc:
        raise HTTPException(422, detail={"error": "INVALID_EXPECTED_VERSION"}) from exc
    if val < 0:
        raise HTTPException(422, detail={"error": "INVALID_EXPECTED_VERSION"})
    return val


def _parse_binding_selection(body: dict[str, Any]) -> tuple[list[str], bool]:
    explicit: list[str] = []
    if "bindingId" in body and body["bindingId"] is not None:
        bid = str(body["bindingId"]).strip()
        if not is_uuid7(bid):
            raise HTTPException(422, detail={"error": "INVALID_BINDING_ID"})
        explicit.append(bid)
    if "bindingIds" in body and body["bindingIds"] is not None:
        raw_list = body["bindingIds"]
        if not isinstance(raw_list, list):
            raise HTTPException(422, detail={"error": "INVALID_BINDING_IDS"})
        for item in raw_list:
            if not isinstance(item, str) or not is_uuid7(item.strip()):
                raise HTTPException(422, detail={"error": "INVALID_BINDING_ID"})
            bid_s = item.strip()
            if bid_s not in explicit:
                explicit.append(bid_s)
    all_consented = body.get("allConsentedBindings", False)
    if not isinstance(all_consented, bool):
        raise HTTPException(422, detail={"error": "INVALID_ALL_CONSENTED_BINDINGS"})
    return explicit, all_consented


def _map_change_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ChangeVersionConflict):
        return HTTPException(412, detail={"error": exc.code})
    if isinstance(exc, ChangeAccessError):
        return HTTPException(exc.http_status, detail={"error": exc.code})
    if isinstance(exc, ChangeValidationError):
        return HTTPException(422, detail={"error": exc.code})
    if isinstance(exc, ChangeError):
        return HTTPException(exc.http_status, detail={"error": exc.code})
    if isinstance(exc, NotificationError):
        return HTTPException(exc.http_status, detail={"error": exc.code})
    raise exc


def _query_watch_runner_status(get_db: Callable[[], Database]) -> dict[str, Any]:
    ok, reason = watch_auto_dispatch_availability_decision(profile=config.profile())
    if not ok:
        return {
            "autoWired": False,
            "reason": reason,
            "schedulerRunning": False,
            "observationCollectorWired": False,
        }
    try:
        db = get_db()
        if not hasattr(db, "conn"):
            return {
                "autoWired": False,
                "reason": "WATCH_RUNNER_NOT_WIRED",
                "schedulerRunning": False,
                "observationCollectorWired": False,
            }
        with db.conn() as c:
            row = c.execute(
                "SELECT mode, last_error, (last_heartbeat_at >= now() - interval '30 seconds') AS fresh"
                " FROM agent.event_worker_health"
                " WHERE worker_id LIKE 'watch-runner:%%'"
                " ORDER BY last_heartbeat_at DESC LIMIT 1"
            ).fetchone()
        if row is not None and bool(row["fresh"]):
            m = str(row["mode"])
            if m == "running":
                return {
                    "autoWired": True,
                    "reason": "OK",
                    "schedulerRunning": True,
                    "observationCollectorWired": True,
                }
            if m == "manual_only":
                return {
                    "autoWired": False,
                    "reason": "WATCH_OBSERVATION_COLLECTOR_UNWIRED",
                    "schedulerRunning": True,
                    "observationCollectorWired": False,
                }
            if m == "degraded":
                from aiagent_core.logging import redact as redact_secrets

                err_val = redact_secrets(str(row["last_error"]))[:128] if row.get("last_error") else None
                return {
                    "autoWired": False,
                    "reason": "WATCH_RUNNER_DEGRADED",
                    "schedulerRunning": True,
                    "observationCollectorWired": False,
                    "lastError": err_val,
                }
        return {
            "autoWired": False,
            "reason": "WATCH_RUNNER_STOPPED",
            "schedulerRunning": False,
            "observationCollectorWired": False,
        }
    except Exception:
        return {
            "autoWired": False,
            "reason": "WATCH_RUNNER_HEALTH_UNAVAILABLE",
            "schedulerRunning": False,
            "observationCollectorWired": False,
        }


def build_change_router(
    *,
    store_factory: Callable[[], ChangeStore],
    scope_dep: Any,
    now_fn: Callable[[], datetime] | None = None,
    auto_dispatch_wired: bool | Callable[[], dict[str, Any] | tuple[bool, str] | bool] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/watches", tags=["change-intelligence"])
    S = Annotated[Scope, Depends(scope_dep)]
    _now = now_fn or (lambda: datetime.now(UTC))

    def _resolve_dispatch_wiring() -> dict[str, Any]:
        ok, reason = watch_auto_dispatch_availability_decision(profile=config.profile())
        if not ok:
            return {
                "autoWired": False,
                "reason": reason,
                "schedulerRunning": False,
                "observationCollectorWired": False,
            }
        if auto_dispatch_wired is None:
            return {
                "autoWired": False,
                "reason": "WATCH_RUNNER_NOT_WIRED",
                "schedulerRunning": False,
                "observationCollectorWired": False,
            }
        res = auto_dispatch_wired() if callable(auto_dispatch_wired) else auto_dispatch_wired
        if isinstance(res, dict):
            return {
                "autoWired": bool(res.get("autoWired", False)),
                "reason": str(res.get("reason") or "WATCH_RUNNER_NOT_WIRED"),
                "schedulerRunning": bool(res.get("schedulerRunning", False)),
                "observationCollectorWired": bool(res.get("observationCollectorWired", False)),
                "lastError": res.get("lastError"),
            }
        if isinstance(res, tuple):
            flag = bool(res[0])
            return {
                "autoWired": flag,
                "reason": str(res[1]),
                "schedulerRunning": flag,
                "observationCollectorWired": flag,
            }
        flag = bool(res)
        return {
            "autoWired": flag,
            "reason": "OK" if flag else "WATCH_RUNNER_STOPPED",
            "schedulerRunning": flag,
            "observationCollectorWired": flag,
        }

    @router.get("/{watch_id}/changes")
    async def get_watch_changes(watch_id: str, s: S, limit: int = 20) -> dict[str, Any]:
        _require_enabled()

        def op() -> tuple[dict[str, Any] | None, dict[str, Any]]:
            detail = store_factory().get_watch_detail(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                watch_id=watch_id,
                limit=limit,
                now=_now(),
            )
            wiring = _resolve_dispatch_wiring()
            return detail, wiring

        out, wiring = await asyncio.to_thread(op)
        if out is None:
            raise HTTPException(404, detail={"error": "WATCH_NOT_FOUND"})
        wired = bool(wiring["autoWired"])
        out["schedulerRunning"] = bool(wiring["schedulerRunning"])
        out["observationCollectorWired"] = bool(wiring["observationCollectorWired"])
        out["autoWatchDispatchWired"] = wired
        out["watchDispatchReason"] = str(wiring["reason"])
        if wiring.get("lastError"):
            out["watchDispatchLastError"] = str(wiring["lastError"])
        out["mode"] = "auto_watch_dispatch" if wired else "preview_and_rebaseline_only"
        return out

    @router.post("/{watch_id}/changes/preview")
    async def preview_watch_change(watch_id: str, request: Request, s: S) -> dict[str, Any]:
        _require_enabled()
        body = await _parse_body(request)
        now = _now()
        rebaseline = bool(body.get("rebaseline", False))
        rev = int(body.get("watchDefinitionRevision", 1))

        def op() -> dict[str, Any]:
            try:
                snap, policy = build_snapshot_from_dict(
                    watch_id=watch_id,
                    watch_definition_revision=rev,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    body=body,
                    default_now=now,
                    provenance="USER_PROVIDED",
                )
                return store_factory().preview(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    watch_id=watch_id,
                    snapshot=snap,
                    policy=policy,
                    now=now,
                    rebaseline=rebaseline,
                )
            except (ChangeError, NotificationError) as exc:
                raise _map_change_error(exc) from None

        return await asyncio.to_thread(op)

    @router.post("/{watch_id}/changes/evaluate")
    async def evaluate_watch_change(
        watch_id: str,
        request: Request,
        s: S,
        if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    ) -> dict[str, Any]:
        _require_enabled()
        body = await _parse_body(request)
        expected_version = _parse_expected_version(if_match, body)
        binding_ids, all_consented = _parse_binding_selection(body)
        now = _now()
        rev = int(body.get("watchDefinitionRevision", 1))

        def op() -> dict[str, Any]:
            try:
                snap, policy = build_snapshot_from_dict(
                    watch_id=watch_id,
                    watch_definition_revision=rev,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    body=body,
                    default_now=now,
                    provenance="USER_PROVIDED",
                )
                return store_factory().evaluate_and_record(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=s.workspace_id,
                    watch_id=watch_id,
                    snapshot=snap,
                    policy=policy,
                    now=now,
                    expected_version=expected_version,
                    rebaseline=False,
                    binding_ids=binding_ids,
                    all_consented_bindings=all_consented,
                )
            except (ChangeError, NotificationError) as exc:
                raise _map_change_error(exc) from None

        return await asyncio.to_thread(op)

    @router.post("/{watch_id}/changes/rebaseline")
    async def rebaseline_watch_change(
        watch_id: str,
        request: Request,
        s: S,
        if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    ) -> dict[str, Any]:
        _require_enabled()
        body = await _parse_body(request)
        consent = body.get("confirmRebaseline") is True or body.get("consent") is True
        if not consent:
            raise HTTPException(422, detail={"error": "REBASELINE_CONSENT_REQUIRED"})
        expected_version = _parse_expected_version(if_match, body)
        if expected_version is None:
            raise HTTPException(428, detail={"error": "IF_MATCH_REQUIRED"})
        now = _now()
        rev = int(body.get("watchDefinitionRevision", 1))

        def op() -> dict[str, Any]:
            try:
                snap, policy = build_snapshot_from_dict(
                    watch_id=watch_id,
                    watch_definition_revision=rev,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    body=body,
                    default_now=now,
                    provenance="USER_PROVIDED",
                )
                return store_factory().evaluate_and_record(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=s.workspace_id,
                    watch_id=watch_id,
                    snapshot=snap,
                    policy=policy,
                    now=now,
                    expected_version=expected_version,
                    rebaseline=True,
                )
            except (ChangeError, NotificationError) as exc:
                raise _map_change_error(exc) from None

        return await asyncio.to_thread(op)

    return router


def register_change_routes(
    app: FastAPI,
    *,
    get_db: Callable[[], Database],
    scope_dep: Any,
    store_factory: Callable[[], ChangeStore] | None = None,
    auto_dispatch_wired: bool | Callable[[], dict[str, Any] | tuple[bool, str] | bool] | None = None,
) -> None:
    factory = store_factory or (lambda: PostgresChangeStore(get_db()))
    wiring = auto_dispatch_wired if auto_dispatch_wired is not None else (lambda: _query_watch_runner_status(get_db))
    app.include_router(build_change_router(store_factory=factory, scope_dep=scope_dep, auto_dispatch_wired=wiring))


__all__ = ["build_change_router", "change_intelligence_enabled", "register_change_routes"]
