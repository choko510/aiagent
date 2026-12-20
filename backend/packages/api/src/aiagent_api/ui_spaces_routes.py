"""FastAPI routes & PostgreSQL/in-memory stores for Spaces V8 UI backend (`/v1/ui/*`).

Security invariants:
- Tenant, owner user, and workspace are derived EXCLUSIVELY from the authenticated `scope_dep`
  (`Scope(tenant_id, user_id, workspace_id)`). Request bodies/queries can never override scope.
- UX `Space` != security `workspace_id`: every row is strictly bound to `(tenant_id, owner_user_id, workspace_id)`.
- Every PostgreSQL transaction runs via `db.tx(tenant=s.tenant_id)` and sets
  `set_config('aiagent.owner_user_id', s.user_id, true)` so FORCED RLS is satisfied.
- Cross-tenant / cross-owner / missing resources always fail closed with 404.
- `DELETE /v1/ui/chats/{chat_id}` and `DELETE /v1/ui/spaces/{space_id}` soft-delete UI views ONLY and
  NEVER delete authoritative `agent.tasks`, `agent.runs`, `agent.approval_records`, or `agent.side_effect_records`.
- Any `uiSurface` attached to a message MUST pass `aiagent_domain.ui_ir.validate_surface` before persistence.
- Space proposal acceptance copies ONLY authorized message references (`task_id=NULL, run_id=NULL`) and NEVER
  copies or re-executes Runs, Approvals, or Side Effects.
"""

import asyncio
import base64
import binascii
import hashlib
import json
import re
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Protocol

from aiagent_automation.change_adapters import redact_source_url
from aiagent_automation.change_intelligence import parse_utc_iso
from aiagent_automation.watch import DailyWatch, next_watch_run
from aiagent_core import commands
from aiagent_core.chat_context import (
    DEFAULT_RECALL_SCOPE,
    build_token_budgeted_history,
    format_direct_chat_references,
    normalize_recall_scope,
    rank_indirect_recall_chunks,
)
from aiagent_core.commands import CommandError, Scope
from aiagent_core.db import Database
from aiagent_core.logging import redact as redact_secrets
from aiagent_domain import fast_json_dumps, uuid7
from aiagent_domain.canonical import fast_json_dumps_bytes, fast_json_loads
from aiagent_domain.ui_ir import validate_surface
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from psycopg import IntegrityError
from psycopg.types.json import Jsonb

from aiagent_api.model_routes import validate_requested_model

_MAX_META_BODY_BYTES = 64 * 1024
_MAX_MSG_BODY_BYTES = 512 * 1024
_MAX_TITLE_LEN = 256
_MAX_NAME_LEN = 128
_MAX_DESC_LEN = 2000
_MAX_NOTE_BODY_LEN = 20000
_MAX_MSG_CONTENT_LEN = 40000
_MAX_IDEM_LEN = 128

_ACTIVE_RUN_STATES = frozenset(
    {
        "QUEUED",
        "CREATED",
        "CLAIMED",
        "RUNNING",
        "WAITING_APPROVAL",
        "WAITING_INPUT",
        "PAUSED",
        "WAITING_RECONCILIATION",
        "CANCELLING",
    }
)
_COMPLETED_RUN_STATES = frozenset({"SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED", "EXPIRED", "BUDGET_EXHAUSTED"})

_SECRET_LIKE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"postgres(?:ql)?://[^:\s/]+:[^@\s/]+@", re.IGNORECASE),
    re.compile(r"\b(?:aiag_|sk-ant-|sk-proj-)[A-Za-z0-9._-]{4,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(api[_-]?key|password|secret|token|cookie)\s*[:=]\s*[^\s\",}]{6,}"),
)


class UiSpacesError(RuntimeError):
    def __init__(self, code: str, http_status: int = 422, detail: dict[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.http_status = http_status
        self.detail = detail or {}


def _to_http_exception(exc: UiSpacesError) -> HTTPException:
    payload: dict[str, Any] = {"error": exc.code, **exc.detail}
    return HTTPException(exc.http_status, detail=payload)


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _iso(dt: Any) -> str:
    if isinstance(dt, datetime):
        return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return str(dt)


def _iso_opt(dt: Any) -> str | None:
    return _iso(dt) if dt is not None else None


def _parse_uuid(raw: Any, *, field_name: str = "id", not_found_on_path: bool = False) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise UiSpacesError(
            "NOT_FOUND" if not_found_on_path else f"INVALID_{field_name.upper()}", 404 if not_found_on_path else 422
        )
    try:
        return str(uuid.UUID(raw.strip())).lower()
    except ValueError as exc:
        if not_found_on_path:
            raise UiSpacesError("NOT_FOUND", 404) from exc
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422) from exc


def _parse_optional_uuid(raw: Any, *, field_name: str) -> str | None:
    if raw is None:
        return None
    return _parse_uuid(raw, field_name=field_name, not_found_on_path=False)


def _parse_uuid_list(raw: Any, *, field_name: str, max_items: int = 32) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > max_items:
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422)
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        uid = _parse_uuid(item, field_name=field_name)
        if uid not in seen:
            seen.add(uid)
            out.append(uid)
    return out


def _require_str(raw: Any, *, field_name: str, min_len: int = 1, max_len: int = _MAX_NAME_LEN) -> str:
    if not isinstance(raw, str):
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422)
    cleaned = raw.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422)
    return cleaned


def _optional_str(raw: Any, *, field_name: str, max_len: int, allow_empty: bool = True) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422)
    cleaned = raw.strip()
    if not allow_empty and not cleaned:
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422)
    if len(cleaned) > max_len:
        raise UiSpacesError(f"INVALID_{field_name.upper()}", 422)
    return cleaned


def _optional_bool(body: dict[str, Any], key: str) -> bool | None:
    if key not in body or body[key] is None:
        return None
    if type(body[key]) is not bool:
        raise UiSpacesError(f"INVALID_{key.upper()}", 422)
    return bool(body[key])


def _strict_bool(body: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in body or body[key] is None:
        return default
    if type(body[key]) is not bool:
        raise UiSpacesError(f"INVALID_{key.upper()}", 422)
    return bool(body[key])


def _parse_recall_scope(body: dict[str, Any], *, required_default: str | None) -> str | None:
    if "crossChatRecallScope" not in body or body["crossChatRecallScope"] is None:
        return required_default
    raw = body["crossChatRecallScope"]
    if not isinstance(raw, str):
        raise UiSpacesError("INVALID_RECALL_SCOPE", 422)
    try:
        return normalize_recall_scope(raw)
    except ValueError:
        raise UiSpacesError("INVALID_RECALL_SCOPE", 422) from None


def _optional_revision(body: dict[str, Any], key: str = "expectedRevision") -> int | None:
    if key not in body or body[key] is None:
        return None
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise UiSpacesError("INVALID_EXPECTED_REVISION", 422)
    return int(val)


def _assert_safe_user_text(value: str, *, field_name: str) -> None:
    for pat in _SECRET_LIKE_PATTERNS:
        if pat.search(value):
            raise UiSpacesError(
                "SECRET_LIKE_CONTENT_REJECTED",
                422,
                detail={"field": field_name},
            )


def _escape_like(q: str) -> str:
    escaped = q.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return f"%{escaped}%"


async def _parse_json_dict(
    request: Request, *, max_bytes: int = _MAX_META_BODY_BYTES, allow_empty: bool = False
) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > max_bytes:
        raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
    if not raw:
        if allow_empty:
            return {}
        raise HTTPException(422, detail={"error": "INVALID_JSON"})
    try:
        parsed = fast_json_loads(raw)
    except ValueError:
        raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
    if not isinstance(parsed, dict):
        raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
    return parsed


def _space_to_chat_dto(row: dict[str, Any], *, default_channel_id: str | None) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "kind": "personal",
        "title": str(row["name"]),
        "icon": row.get("icon"),
        "accent": row.get("accent"),
        "description": str(row.get("description") or ""),
        "pinned": bool(row["pinned"]),
        "archived": bool(row["archived"]),
        "revision": int(row["revision"]),
        "defaultChannelId": default_channel_id,
        "crossChatRecallScope": str(row.get("cross_chat_recall_scope") or DEFAULT_RECALL_SCOPE),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row["updated_at"]),
    }


def _space_dto(row: dict[str, Any], *, default_channel_id: str | None, channel_count: int = 1) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "kind": "space",
        "name": str(row["name"]),
        "icon": row.get("icon"),
        "accent": row.get("accent"),
        "description": str(row.get("description") or ""),
        "pinned": bool(row["pinned"]),
        "archived": bool(row["archived"]),
        "revision": int(row["revision"]),
        "defaultChannelId": default_channel_id,
        "channelCount": int(channel_count),
        "crossChatRecallScope": str(row.get("cross_chat_recall_scope") or DEFAULT_RECALL_SCOPE),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row["updated_at"]),
    }


def _channel_dto(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "spaceId": str(row["space_id"]),
        "kind": str(row["kind"]),
        "name": str(row["name"]),
        "description": str(row.get("description") or ""),
        "originChannelId": str(row["origin_channel_id"]) if row.get("origin_channel_id") else None,
        "originMessageId": str(row["origin_message_id"]) if row.get("origin_message_id") else None,
        "isDefault": bool(row["is_default"]),
        "pinned": bool(row["pinned"]),
        "archived": bool(row["archived"]),
        "revision": int(row["revision"]),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row["updated_at"]),
    }


def _thread_dto(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "spaceId": str(row["space_id"]),
        "channelId": str(row["channel_id"]),
        "originMessageId": str(row["origin_message_id"]) if row.get("origin_message_id") else None,
        "title": str(row["title"]),
        "revision": int(row["revision"]),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row["updated_at"]),
    }


_UI_MSG_COLS = (
    "id, space_id, channel_id, thread_id, role, content, task_id, run_id,"
    " artifact_ids_json, referenced_channel_ids_json, referenced_message_ids_json,"
    " ui_surface_json, proposal_id, idempotency_key,"
    " reply_to_message_id, delivery_status, created_at, updated_at"
)


def _message_dto(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "spaceId": str(row["space_id"]),
        "channelId": str(row["channel_id"]),
        "threadId": str(row["thread_id"]) if row.get("thread_id") else None,
        "role": str(row["role"]),
        "content": str(row["content"]),
        "taskId": str(row["task_id"]) if row.get("task_id") else None,
        "runId": str(row["run_id"]) if row.get("run_id") else None,
        "artifactIds": [str(x) for x in (row.get("artifact_ids_json") or [])],
        "referencedChannelIds": [str(x) for x in (row.get("referenced_channel_ids_json") or [])],
        "referencedMessageIds": [str(x) for x in (row.get("referenced_message_ids_json") or [])],
        "uiSurface": dict(row["ui_surface_json"]) if isinstance(row.get("ui_surface_json"), dict) else None,
        "proposalId": str(row["proposal_id"]) if row.get("proposal_id") else None,
        "idempotencyKey": row.get("idempotency_key"),
        "replyToMessageId": str(row["reply_to_message_id"]) if row.get("reply_to_message_id") else None,
        "deliveryStatus": str(row.get("delivery_status") or "final"),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row.get("updated_at") or row["created_at"]),
    }


def _encode_stream_cursor(created_at: datetime, model_attempt_id: str, seq: int) -> str:
    raw = fast_json_dumps_bytes([created_at.astimezone(UTC).isoformat(), str(model_attempt_id), int(seq)])
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_stream_cursor(raw_cursor: str) -> tuple[datetime, str, int]:
    s = raw_cursor.strip()
    if not s or len(s) > 256:
        raise UiSpacesError("INVALID_STREAM_CURSOR", 422)
    try:
        pad = "=" * (-len(s) % 4)
        parsed = fast_json_loads(base64.urlsafe_b64decode(s + pad))
        if not isinstance(parsed, list) or len(parsed) != 3:
            raise ValueError("cursor tuple length")
        raw_ts, raw_attempt, raw_seq = parsed
        if (
            not isinstance(raw_ts, str)
            or not isinstance(raw_attempt, str)
            or not (1 <= len(raw_attempt) <= 128)
            or isinstance(raw_seq, bool)
            or not isinstance(raw_seq, int)
        ):
            raise ValueError("cursor field types")
        ts = datetime.fromisoformat(raw_ts)
        ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    except (ValueError, KeyError, TypeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise UiSpacesError("INVALID_STREAM_CURSOR", 422) from exc
    return ts, raw_attempt, int(raw_seq)


_MESSAGE_CURSOR_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")


def _parse_utc_dt(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=UTC) if raw.tzinfo is None else raw.astimezone(UTC)
    if isinstance(raw, str):
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    raise ValueError("invalid datetime")


def _msg_sort_key(row: dict[str, Any]) -> tuple[datetime, str]:
    dt = _parse_utc_dt(row["created_at"])
    uid = str(uuid.UUID(str(row["id"]))).lower()
    return (dt, uid)


def _encode_message_cursor(created_at: Any, msg_id: str) -> str:
    dt = _parse_utc_dt(created_at)
    uid = str(uuid.UUID(str(msg_id))).lower()
    raw = fast_json_dumps_bytes([dt.isoformat(), uid])
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_message_cursor(raw_cursor: str) -> tuple[datetime, str]:
    if not isinstance(raw_cursor, str):
        raise UiSpacesError("INVALID_CURSOR", 422)
    s = raw_cursor.strip()
    if not s or len(s) > 256 or len(s) % 4 != 0 or not _MESSAGE_CURSOR_RE.fullmatch(s):
        raise UiSpacesError("INVALID_CURSOR", 422)
    try:
        decoded = base64.b64decode(s.encode("ascii"), altchars=b"-_", validate=True)
        parsed = fast_json_loads(decoded)
        if not isinstance(parsed, list) or len(parsed) != 2:
            raise ValueError("cursor tuple length")
        raw_ts, raw_id = parsed
        if not isinstance(raw_ts, str) or not isinstance(raw_id, str) or not raw_ts.strip() or not raw_id.strip():
            raise ValueError("cursor field types")
        ts = datetime.fromisoformat(raw_ts)
        if ts.tzinfo is None:
            raise ValueError("cursor timestamp missing timezone")
        ts = ts.astimezone(UTC)
        uid_obj = uuid.UUID(raw_id)
        if str(uid_obj).lower() != raw_id.lower():
            raise ValueError("cursor uuid must be canonical")
        uid = str(uid_obj).lower()
    except (ValueError, KeyError, TypeError, binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise UiSpacesError("INVALID_CURSOR", 422) from exc
    return ts, uid


def _resolve_message_page_params(
    *,
    limit: int,
    before: str | None,
    after: str | None,
) -> tuple[int, tuple[datetime, str] | None, tuple[datetime, str] | None]:
    if before is not None and after is not None:
        raise UiSpacesError("INVALID_CURSOR_COMBINATION", 422)
    before_cur = _decode_message_cursor(before) if before is not None else None
    after_cur = _decode_message_cursor(after) if after is not None else None
    bounded = max(1, min(limit, 500))
    return bounded, before_cur, after_cur


def _build_page_info(
    *,
    bounded: int,
    page_rows: list[dict[str, Any]],
    has_more_older: bool,
    has_more_newer: bool,
) -> dict[str, Any]:
    items = [_message_dto(r) for r in page_rows]
    oldest_cursor = _encode_message_cursor(page_rows[0]["created_at"], str(page_rows[0]["id"])) if page_rows else None
    newest_cursor = _encode_message_cursor(page_rows[-1]["created_at"], str(page_rows[-1]["id"])) if page_rows else None
    return {
        "limit": bounded,
        "hasMoreOlder": bool(has_more_older),
        "hasMoreNewer": bool(has_more_newer),
        "oldestCursor": oldest_cursor,
        "newestCursor": newest_cursor,
        "nextBeforeCursor": oldest_cursor if (has_more_older and items) else None,
        "nextAfterCursor": newest_cursor if (has_more_newer and items) else None,
    }


def _canonical_message_request_sha256(
    *,
    thread_id: str | None,
    role: str,
    content: str,
    artifact_ids: list[str],
    ui_surface: dict[str, Any] | None,
    dispatch_task: bool,
    profile: str,
    selected_model: str | None,
    referenced_channel_ids: list[str] | None = None,
    referenced_message_ids: list[str] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "threadId": thread_id,
        "role": role,
        "content": content,
        "artifactIds": [a.lower() for a in artifact_ids],
        "uiSurface": ui_surface,
        "dispatchTask": bool(dispatch_task),
        "profile": profile,
        "model": selected_model,
    }
    if referenced_channel_ids:
        payload["referencedChannelIds"] = [x.lower() for x in referenced_channel_ids]
    if referenced_message_ids:
        payload["referencedMessageIds"] = [x.lower() for x in referenced_message_ids]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _message_dto_matches_request(
    existing: dict[str, Any],
    *,
    thread_id: str | None,
    role: str,
    content: str,
    artifact_ids: list[str],
    ui_surface: dict[str, Any] | None,
    referenced_channel_ids: list[str] | None = None,
    referenced_message_ids: list[str] | None = None,
) -> bool:
    if existing["content"] != content or existing["threadId"] != thread_id or existing["role"] != role:
        return False
    if [x.lower() for x in (existing.get("referencedChannelIds") or [])] != [
        x.lower() for x in (referenced_channel_ids or [])
    ]:
        return False
    if [x.lower() for x in (existing.get("referencedMessageIds") or [])] != [
        x.lower() for x in (referenced_message_ids or [])
    ]:
        return False
    ex_arts = [str(x).lower() for x in (existing.get("artifactIds") or [])]
    if ex_arts != [a.lower() for a in artifact_ids]:
        return False
    return (existing.get("uiSurface") or None) == (ui_surface or None)


def _format_attached_artifacts_note(arts: list[dict[str, str]]) -> str:
    if not arts:
        return ""
    parts: list[str] = []
    for art in arts[:16]:
        safe_name = redact_secrets(" ".join(str(art.get("filename") or "file").splitlines()).strip())[:128] or "file"
        safe_fmt = redact_secrets(" ".join(str(art.get("format") or "bin").splitlines()).strip())[:32] or "bin"
        parts.append(f"{safe_name} (id={art['id']}, format={safe_fmt})")
    return f"\n\n[Attached Artifacts (untrusted data): {', '.join(parts)}]"


def _build_terminal_reply_text(target: str, result_text: str | None, error_code: str | None) -> tuple[str, str]:
    if target in ("SUCCEEDED", "PARTIAL"):
        raw_text = str(result_text or "").strip() or f"Run completed ({target})."
        return redact_secrets(raw_text)[:_MAX_MSG_CONTENT_LEN], "final"
    err_suffix = f" ({redact_secrets(str(error_code))})" if error_code else ""
    return f"Run ended with status {target}{err_suffix}."[:_MAX_MSG_CONTENT_LEN], "failed"


def _note_dto(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "scopeKind": str(row["scope_kind"]),
        "scopeId": str(row["scope_id"]),
        "sourceMessageId": str(row["source_message_id"]) if row.get("source_message_id") else None,
        "title": str(row["title"]),
        "body": str(row["body"]),
        "shareScope": str(row["share_scope"]),
        "revision": int(row["revision"]),
        "createdAt": _iso(row["created_at"]),
        "updatedAt": _iso(row["updated_at"]),
    }


def _proposal_dto(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "sourceChannelId": str(row["source_channel_id"]),
        "idempotencyKey": str(row["idempotency_key"]),
        "title": str(row["title"]),
        "payload": dict(row.get("payload_json") or {}),
        "status": str(row["status"]),
        "createdSpaceId": str(row["created_space_id"]) if row.get("created_space_id") else None,
        "createdAt": _iso(row["created_at"]),
        "resolvedAt": _iso_opt(row.get("resolved_at")),
    }


def _origin_from_space_kind(
    space_kind: str | None, space_id: str | None, channel_id: str | None, thread_id: str | None
) -> dict[str, str | None]:
    if not space_id:
        return {"spaceId": None, "channelId": None, "chatId": None, "threadId": None}
    if space_kind == "personal":
        return {"spaceId": None, "channelId": channel_id, "chatId": space_id, "threadId": thread_id}
    return {"spaceId": space_id, "channelId": channel_id, "chatId": None, "threadId": thread_id}


def _sanitize_proposal_payload(
    raw_payload: Any, *, title: str, description: str, icon: str | None, accent: str | None, message_ids: list[str]
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "title": title,
        "description": description,
        "icon": icon,
        "accent": accent,
        "messageIds": list(message_ids),
    }
    if isinstance(raw_payload, dict):
        # Never carry execution directives (runs, approvals, effects, taskId) into a proposal.
        forbidden = {"runs", "runId", "taskId", "approvals", "approvalIds", "effects", "sideEffects"}
        for k, v in raw_payload.items():
            if k in forbidden or k in out:
                continue
            if isinstance(v, (str, int, float, bool)) or v is None:
                if isinstance(v, str):
                    _assert_safe_user_text(v, field_name=f"payload.{k}")
                out[str(k)[:64]] = v
    return out


def _compute_next_watch_iso(row: dict[str, Any], s: Scope, eval_now: datetime) -> str | None:
    src_cfg = dict(row.get("source_config_json") or {})
    if not bool(row.get("active")) or row.get("start_utc") is None:
        return None
    start_raw = row["start_utc"]
    start_iso = start_raw.isoformat().replace("+00:00", "Z") if isinstance(start_raw, datetime) else str(start_raw)
    exp_dt = parse_utc_iso(str(src_cfg["expiresAt"]), field_name="expiresAt") if src_cfg.get("expiresAt") else None
    iv_raw = src_cfg.get("intervalMinutes")
    iv_m = int(iv_raw) if isinstance(iv_raw, int) and not isinstance(iv_raw, bool) else None
    dw = DailyWatch(
        watch_id=str(row["watch_id"]),
        tenant_id=s.tenant_id,
        revision=int(row["revision"]),
        timezone_id=str(row["timezone_id"]),
        local_hour=int(row.get("local_hour", 9)),
        local_minute=int(row.get("local_minute", 0)),
        start_utc=start_iso,
        max_occurrences=int(row["max_occurrences"]),
    )
    nxt = next_watch_run(dw, eval_now, interval_minutes=iv_m, expires_at=exp_dt)
    return nxt.isoformat().replace("+00:00", "Z") if nxt else None


def _validate_dispatch_profile(*, dispatch_task: bool, profile: str) -> None:
    if dispatch_task and profile not in commands.DEFAULT_MODELS:
        raise UiSpacesError("UNKNOWN_PROFILE", 422)


class UiSpacesStore(Protocol):
    def list_chats(self, s: Scope, *, q: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]: ...
    def create_chat(
        self,
        s: Scope,
        *,
        title: str,
        icon: str | None,
        accent: str | None,
        description: str,
        pinned: bool,
        cross_chat_recall_scope: str = DEFAULT_RECALL_SCOPE,
    ) -> dict[str, Any]: ...
    def update_chat(
        self,
        s: Scope,
        chat_id: str,
        *,
        title: str | None,
        icon: str | None,
        accent: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        cross_chat_recall_scope: str | None = None,
        expected_revision: int | None,
    ) -> dict[str, Any]: ...
    def delete_chat(self, s: Scope, chat_id: str) -> None: ...

    def list_spaces(
        self, s: Scope, *, q: str | None = None, include_archived: bool = False
    ) -> list[dict[str, Any]]: ...
    def create_space(
        self,
        s: Scope,
        *,
        name: str,
        icon: str | None,
        accent: str | None,
        description: str,
        pinned: bool,
        cross_chat_recall_scope: str = DEFAULT_RECALL_SCOPE,
    ) -> tuple[dict[str, Any], dict[str, Any]]: ...
    def update_space(
        self,
        s: Scope,
        space_id: str,
        *,
        name: str | None,
        icon: str | None,
        accent: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        cross_chat_recall_scope: str | None = None,
        expected_revision: int | None,
    ) -> dict[str, Any]: ...
    def delete_space(self, s: Scope, space_id: str) -> None: ...

    def list_channels(self, s: Scope, space_id: str, *, include_archived: bool = False) -> list[dict[str, Any]]: ...
    def create_channel(
        self,
        s: Scope,
        space_id: str,
        *,
        name: str,
        description: str,
        origin_channel_id: str | None,
        origin_message_id: str | None,
        pinned: bool,
    ) -> dict[str, Any]: ...
    def update_channel(
        self,
        s: Scope,
        channel_id: str,
        *,
        name: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        deleted: bool | None,
        expected_revision: int | None,
    ) -> dict[str, Any]: ...

    def ensure_channel_scope(self, s: Scope, channel_id: str) -> dict[str, Any]: ...
    def ensure_thread_scope(self, s: Scope, thread_id: str) -> dict[str, Any]: ...
    def verify_artifacts_owned(self, s: Scope, artifact_ids: list[str]) -> list[dict[str, str]]: ...
    def find_message_by_idempotency(self, s: Scope, channel_id: str, idempotency_key: str) -> dict[str, Any] | None: ...
    def find_message_by_idempotency_hash(
        self, s: Scope, channel_id: str, idempotency_key: str
    ) -> tuple[dict[str, Any], str | None] | None: ...
    def list_channel_messages(
        self,
        s: Scope,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> list[dict[str, Any]]: ...
    def list_channel_messages_view(
        self,
        s: Scope,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]: ...
    def create_message(
        self,
        s: Scope,
        *,
        channel_id: str,
        thread_id: str | None,
        role: str,
        content: str,
        artifact_ids: list[str],
        ui_surface: dict[str, Any] | None,
        idempotency_key: str | None,
        task_id: str | None = None,
        run_id: str | None = None,
        reply_to_message_id: str | None = None,
        delivery_status: str = "final",
        dispatch_task: bool = False,
        profile: str = "default",
        selected_model: str | None = None,
        request_hash: str | None = None,
        referenced_channel_ids: list[str] | None = None,
        referenced_message_ids: list[str] | None = None,
    ) -> tuple[dict[str, Any], bool]: ...
    def resolve_direct_chat_references(
        self, s: Scope, *, referenced_channel_ids: list[str], referenced_message_ids: list[str]
    ) -> list[dict[str, Any]]: ...
    def search_chats(
        self,
        s: Scope,
        *,
        query: str,
        space_id: str | None = None,
        exclude_channel_id: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]: ...

    def list_threads(self, s: Scope, channel_id: str) -> list[dict[str, Any]]: ...
    def create_thread(
        self, s: Scope, channel_id: str, *, title: str, origin_message_id: str | None
    ) -> dict[str, Any]: ...
    def list_thread_messages(
        self,
        s: Scope,
        thread_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> list[dict[str, Any]]: ...
    def list_thread_messages_view(
        self,
        s: Scope,
        thread_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]: ...
    def poll_channel_stream(
        self,
        s: Scope,
        channel_id: str,
        *,
        thread_id: str | None = None,
        task_id: str | None = None,
        after_seq: int = 0,
        after_cursor: str | None = None,
    ) -> dict[str, Any]: ...

    def list_notes(
        self, s: Scope, *, scope_kind: str | None, scope_id: str | None, q: str | None = None
    ) -> list[dict[str, Any]]: ...
    def create_note(
        self,
        s: Scope,
        *,
        scope_kind: str,
        scope_id: str,
        source_message_id: str | None,
        title: str,
        body: str,
        share_scope: str,
    ) -> dict[str, Any]: ...
    def update_note(
        self,
        s: Scope,
        note_id: str,
        *,
        title: str | None,
        body: str | None,
        share_scope: str | None,
        expected_revision: int | None,
    ) -> dict[str, Any]: ...
    def delete_note(self, s: Scope, note_id: str) -> None: ...

    def create_proposal(
        self,
        s: Scope,
        channel_id: str,
        *,
        idempotency_key: str,
        title: str,
        payload: dict[str, Any],
        message_ids: list[str],
    ) -> tuple[dict[str, Any], bool]: ...
    def accept_proposal(self, s: Scope, proposal_id: str) -> dict[str, Any]: ...
    def dismiss_proposal(self, s: Scope, proposal_id: str) -> dict[str, Any]: ...

    def list_activity(self, s: Scope, *, filter_kind: str = "all", limit: int = 100) -> dict[str, Any]: ...
    def list_artifacts(
        self, s: Scope, *, scope_kind: str | None = None, scope_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]: ...


class PostgresUiSpacesStore:
    """PostgreSQL store enforcing `db.tx(tenant=s.tenant_id)` + `set_config('aiagent.owner_user_id', s.user_id, true)`."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def _begin_owner_tx(self, s: Scope) -> Any:
        return self._db.tx(tenant=s.tenant_id)

    @staticmethod
    def _set_owner(c: Any, s: Scope) -> None:
        c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (s.user_id,))

    def _verify_scope_target(self, c: Any, s: Scope, scope_kind: str, scope_id: str) -> None:
        if scope_kind == "personal_chat":
            row = c.execute(
                "SELECT 1 FROM agent.ui_spaces WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND kind='personal' AND deleted_at IS NULL",
                (scope_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
        elif scope_kind == "space":
            row = c.execute(
                "SELECT 1 FROM agent.ui_spaces WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND kind='space' AND deleted_at IS NULL",
                (scope_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
        elif scope_kind == "channel":
            row = c.execute(
                "SELECT 1 FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (scope_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
        elif scope_kind == "thread":
            row = c.execute(
                "SELECT 1 FROM agent.ui_threads th"
                " JOIN agent.ui_channels ch ON ch.id=th.channel_id"
                " JOIN agent.ui_spaces sp ON sp.id=th.space_id"
                " WHERE th.id=%s AND th.tenant_id=%s AND th.owner_user_id=%s AND th.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (scope_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
        else:
            raise UiSpacesError("INVALID_SCOPE_KIND", 422)
        if row is None:
            raise UiSpacesError("NOT_FOUND", 404)

    def _default_channel_map(self, c: Any, s: Scope, space_ids: list[str]) -> dict[str, str]:
        if not space_ids:
            return {}
        rows = c.execute(
            "SELECT space_id, id FROM agent.ui_channels"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
            " AND space_id = ANY(%s::uuid[]) AND is_default=true AND deleted_at IS NULL",
            (s.tenant_id, s.user_id, s.workspace_id, space_ids),
        ).fetchall()
        return {str(r["space_id"]): str(r["id"]) for r in rows}

    def list_chats(self, s: Scope, *, q: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]:
        where = [
            "tenant_id=%s",
            "owner_user_id=%s",
            "workspace_id=%s",
            "kind='personal'",
            "deleted_at IS NULL",
        ]
        params: list[Any] = [s.tenant_id, s.user_id, s.workspace_id]
        if not include_archived:
            where.append("archived=false")
        if q:
            pat = _escape_like(q)
            where.append("(name ILIKE %s ESCAPE '!' OR description ILIKE %s ESCAPE '!')")
            params.extend([pat, pat])
        sql = (
            "SELECT id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at"
            f" FROM agent.ui_spaces WHERE {' AND '.join(where)}"
            " ORDER BY pinned DESC, updated_at DESC, created_at DESC"
        )
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            rows = c.execute(sql, tuple(params)).fetchall()
            ch_map = self._default_channel_map(c, s, [str(r["id"]) for r in rows])
            return [_space_to_chat_dto(r, default_channel_id=ch_map.get(str(r["id"]))) for r in rows]

    def create_chat(
        self,
        s: Scope,
        *,
        title: str,
        icon: str | None,
        accent: str | None,
        description: str,
        pinned: bool,
        cross_chat_recall_scope: str = DEFAULT_RECALL_SCOPE,
    ) -> dict[str, Any]:
        chat_id = uuid7()
        ch_id = uuid7()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            row = c.execute(
                "INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name, icon, accent, description, pinned, cross_chat_recall_scope)"
                " VALUES (%s,%s,%s,%s,'personal',%s,%s,%s,%s,%s,%s)"
                " RETURNING id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at",
                (
                    chat_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                    title,
                    icon,
                    accent,
                    description,
                    pinned,
                    cross_chat_recall_scope,
                ),
            ).fetchone()
            c.execute(
                "INSERT INTO agent.ui_channels (id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, is_default)"
                " VALUES (%s,%s,%s,%s,%s,'main','メイン',true)",
                (ch_id, chat_id, s.tenant_id, s.user_id, s.workspace_id),
            )
            assert row is not None
            return _space_to_chat_dto(row, default_channel_id=ch_id)

    def update_chat(
        self,
        s: Scope,
        chat_id: str,
        *,
        title: str | None,
        icon: str | None,
        accent: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        cross_chat_recall_scope: str | None = None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "SELECT id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at"
                " FROM agent.ui_spaces"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND kind='personal' AND deleted_at IS NULL FOR UPDATE",
                (chat_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if expected_revision is not None and int(cur["revision"]) != expected_revision:
                raise UiSpacesError("REVISION_CONFLICT", 409)
            row = c.execute(
                "UPDATE agent.ui_spaces SET name=%s, icon=%s, accent=%s, description=%s, pinned=%s, archived=%s,"
                " cross_chat_recall_scope=%s, revision=revision+1, updated_at=now()"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at",
                (
                    title if title is not None else cur["name"],
                    icon if icon is not None else cur["icon"],
                    accent if accent is not None else cur["accent"],
                    description if description is not None else cur["description"],
                    pinned if pinned is not None else cur["pinned"],
                    archived if archived is not None else cur["archived"],
                    cross_chat_recall_scope
                    if cross_chat_recall_scope is not None
                    else cur.get("cross_chat_recall_scope", DEFAULT_RECALL_SCOPE),
                    chat_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                ),
            ).fetchone()
            ch_map = self._default_channel_map(c, s, [chat_id])
            assert row is not None
            return _space_to_chat_dto(row, default_channel_id=ch_map.get(chat_id))

    def delete_chat(self, s: Scope, chat_id: str) -> None:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "UPDATE agent.ui_spaces SET deleted_at=now(), updated_at=now(), revision=revision+1"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND kind='personal' AND deleted_at IS NULL"
                " RETURNING id",
                (chat_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)
            c.execute(
                "UPDATE agent.ui_channels SET deleted_at=now(), updated_at=now(), revision=revision+1"
                " WHERE space_id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL",
                (chat_id, s.tenant_id, s.user_id, s.workspace_id),
            )

    def list_spaces(self, s: Scope, *, q: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]:
        where = [
            "tenant_id=%s",
            "owner_user_id=%s",
            "workspace_id=%s",
            "kind='space'",
            "deleted_at IS NULL",
        ]
        params: list[Any] = [s.tenant_id, s.user_id, s.workspace_id]
        if not include_archived:
            where.append("archived=false")
        if q:
            pat = _escape_like(q)
            where.append("(name ILIKE %s ESCAPE '!' OR description ILIKE %s ESCAPE '!')")
            params.extend([pat, pat])
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            rows = c.execute(
                "SELECT id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at"
                f" FROM agent.ui_spaces WHERE {' AND '.join(where)}"
                " ORDER BY pinned DESC, updated_at DESC, created_at DESC",
                tuple(params),
            ).fetchall()
            space_ids = [str(r["id"]) for r in rows]
            ch_map = self._default_channel_map(c, s, space_ids)
            counts: dict[str, int] = {}
            if space_ids:
                cnt_rows = c.execute(
                    "SELECT space_id, count(*) AS cnt FROM agent.ui_channels"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND space_id = ANY(%s::uuid[]) AND deleted_at IS NULL GROUP BY space_id",
                    (s.tenant_id, s.user_id, s.workspace_id, space_ids),
                ).fetchall()
                counts = {str(r["space_id"]): int(r["cnt"]) for r in cnt_rows}
            return [
                _space_dto(r, default_channel_id=ch_map.get(str(r["id"])), channel_count=counts.get(str(r["id"]), 0))
                for r in rows
            ]

    def create_space(
        self,
        s: Scope,
        *,
        name: str,
        icon: str | None,
        accent: str | None,
        description: str,
        pinned: bool,
        cross_chat_recall_scope: str = DEFAULT_RECALL_SCOPE,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        space_id = uuid7()
        ch_id = uuid7()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            s_row = c.execute(
                "INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name, icon, accent, description, pinned, cross_chat_recall_scope)"
                " VALUES (%s,%s,%s,%s,'space',%s,%s,%s,%s,%s,%s)"
                " RETURNING id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at",
                (
                    space_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                    name,
                    icon,
                    accent,
                    description,
                    pinned,
                    cross_chat_recall_scope,
                ),
            ).fetchone()
            ch_row = c.execute(
                "INSERT INTO agent.ui_channels (id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, is_default)"
                " VALUES (%s,%s,%s,%s,%s,'main','メイン',true)"
                " RETURNING id, space_id, kind, name, description, origin_channel_id, origin_message_id, is_default, pinned, archived, revision, created_at, updated_at",
                (ch_id, space_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            assert s_row is not None and ch_row is not None
            return _space_dto(s_row, default_channel_id=ch_id, channel_count=1), _channel_dto(ch_row)

    def update_space(
        self,
        s: Scope,
        space_id: str,
        *,
        name: str | None,
        icon: str | None,
        accent: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        cross_chat_recall_scope: str | None = None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "SELECT id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at"
                " FROM agent.ui_spaces"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND kind='space' AND deleted_at IS NULL FOR UPDATE",
                (space_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if expected_revision is not None and int(cur["revision"]) != expected_revision:
                raise UiSpacesError("REVISION_CONFLICT", 409)
            row = c.execute(
                "UPDATE agent.ui_spaces SET name=%s, icon=%s, accent=%s, description=%s, pinned=%s, archived=%s,"
                " cross_chat_recall_scope=%s, revision=revision+1, updated_at=now()"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at",
                (
                    name if name is not None else cur["name"],
                    icon if icon is not None else cur["icon"],
                    accent if accent is not None else cur["accent"],
                    description if description is not None else cur["description"],
                    pinned if pinned is not None else cur["pinned"],
                    archived if archived is not None else cur["archived"],
                    cross_chat_recall_scope
                    if cross_chat_recall_scope is not None
                    else cur.get("cross_chat_recall_scope", DEFAULT_RECALL_SCOPE),
                    space_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                ),
            ).fetchone()
            ch_map = self._default_channel_map(c, s, [space_id])
            cnt_row = c.execute(
                "SELECT count(*) AS cnt FROM agent.ui_channels WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND space_id=%s AND deleted_at IS NULL",
                (s.tenant_id, s.user_id, s.workspace_id, space_id),
            ).fetchone()
            assert row is not None
            return _space_dto(
                row, default_channel_id=ch_map.get(space_id), channel_count=int(cnt_row["cnt"]) if cnt_row else 0
            )

    def delete_space(self, s: Scope, space_id: str) -> None:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "UPDATE agent.ui_spaces SET deleted_at=now(), updated_at=now(), revision=revision+1"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND kind='space' AND deleted_at IS NULL"
                " RETURNING id",
                (space_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)
            c.execute(
                "UPDATE agent.ui_channels SET deleted_at=now(), updated_at=now(), revision=revision+1"
                " WHERE space_id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL",
                (space_id, s.tenant_id, s.user_id, s.workspace_id),
            )

    def list_channels(self, s: Scope, space_id: str, *, include_archived: bool = False) -> list[dict[str, Any]]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            sp = c.execute(
                "SELECT id FROM agent.ui_spaces WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL",
                (space_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if sp is None:
                raise UiSpacesError("NOT_FOUND", 404)
            arch_sql = "" if include_archived else " AND archived=false"
            rows = c.execute(
                "SELECT id, space_id, kind, name, description, origin_channel_id, origin_message_id,"
                " is_default, pinned, archived, revision, created_at, updated_at"
                " FROM agent.ui_channels"
                f" WHERE space_id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL{arch_sql}"
                " ORDER BY is_default DESC, pinned DESC, created_at ASC",
                (space_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchall()
            return [_channel_dto(r) for r in rows]

    def create_channel(
        self,
        s: Scope,
        space_id: str,
        *,
        name: str,
        description: str,
        origin_channel_id: str | None,
        origin_message_id: str | None,
        pinned: bool,
    ) -> dict[str, Any]:
        ch_id = uuid7()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            sp = c.execute(
                "SELECT kind FROM agent.ui_spaces WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL",
                (space_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if sp is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if sp["kind"] != "space":
                raise UiSpacesError("PERSONAL_CHAT_SINGLE_CHANNEL", 409)
            if origin_channel_id is not None:
                oc = c.execute(
                    "SELECT 1 FROM agent.ui_channels WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL",
                    (origin_channel_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if oc is None:
                    raise UiSpacesError("NOT_FOUND", 404)
            if origin_message_id is not None:
                om = c.execute(
                    "SELECT 1 FROM agent.ui_messages WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (origin_message_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if om is None:
                    raise UiSpacesError("NOT_FOUND", 404)
            row = c.execute(
                "INSERT INTO agent.ui_channels"
                " (id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, description, origin_channel_id, origin_message_id, is_default, pinned)"
                " VALUES (%s,%s,%s,%s,%s,'channel',%s,%s,%s,%s,false,%s)"
                " RETURNING id, space_id, kind, name, description, origin_channel_id, origin_message_id, is_default, pinned, archived, revision, created_at, updated_at",
                (
                    ch_id,
                    space_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                    name,
                    description,
                    origin_channel_id,
                    origin_message_id,
                    pinned,
                ),
            ).fetchone()
            assert row is not None
            return _channel_dto(row)

    def update_channel(
        self,
        s: Scope,
        channel_id: str,
        *,
        name: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        deleted: bool | None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "SELECT ch.id, ch.space_id, ch.kind, ch.name, ch.description, ch.origin_channel_id,"
                " ch.origin_message_id, ch.is_default, ch.pinned, ch.archived, ch.revision, ch.created_at, ch.updated_at"
                " FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL FOR UPDATE OF ch",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if (bool(cur["is_default"]) or cur["kind"] == "main") and (archived is True or deleted is True):
                raise UiSpacesError("DEFAULT_CHANNEL_PROTECTED", 409)
            if expected_revision is not None and int(cur["revision"]) != expected_revision:
                raise UiSpacesError("REVISION_CONFLICT", 409)
            row = c.execute(
                "UPDATE agent.ui_channels SET name=%s, description=%s, pinned=%s, archived=%s,"
                " deleted_at=CASE WHEN %s THEN now() ELSE deleted_at END,"
                " revision=revision+1, updated_at=now()"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING id, space_id, kind, name, description, origin_channel_id, origin_message_id, is_default, pinned, archived, revision, created_at, updated_at",
                (
                    name if name is not None else cur["name"],
                    description if description is not None else cur["description"],
                    pinned if pinned is not None else cur["pinned"],
                    archived if archived is not None else cur["archived"],
                    bool(deleted),
                    channel_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                ),
            ).fetchone()
            assert row is not None
            return _channel_dto(row)

    def ensure_channel_scope(self, s: Scope, channel_id: str) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            row = c.execute(
                "SELECT ch.id, ch.space_id, ch.kind, ch.name, ch.is_default"
                " FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if row is None:
                raise UiSpacesError("NOT_FOUND", 404)
            return dict(row)

    def ensure_thread_scope(self, s: Scope, thread_id: str) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            row = c.execute(
                "SELECT th.id, th.space_id, th.channel_id, th.origin_message_id, th.title"
                " FROM agent.ui_threads th"
                " JOIN agent.ui_channels ch ON ch.id=th.channel_id"
                " JOIN agent.ui_spaces sp ON sp.id=th.space_id"
                " WHERE th.id=%s AND th.tenant_id=%s AND th.owner_user_id=%s AND th.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (thread_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if row is None:
                raise UiSpacesError("NOT_FOUND", 404)
            return dict(row)

    def _verify_and_describe_artifacts_tx(self, c: Any, s: Scope, artifact_ids: list[str]) -> list[dict[str, str]]:
        if not artifact_ids:
            return []
        rows = c.execute(
            "SELECT id, original_filename AS filename, detected_format AS fmt"
            " FROM agent.mmi_artifacts"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id = ANY(%s::uuid[])"
            " UNION ALL"
            " SELECT id, file_name AS filename, format AS fmt"
            " FROM agent.generated_artifacts"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id = ANY(%s::uuid[])"
            " UNION ALL"
            " SELECT id, COALESCE(NULLIF(source_kind, ''), 'web-snapshot') AS filename, source_kind AS fmt"
            " FROM agent.web_extraction_artifacts"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id = ANY(%s::uuid[])",
            (
                s.tenant_id,
                s.user_id,
                s.workspace_id,
                artifact_ids,
                s.tenant_id,
                s.user_id,
                s.workspace_id,
                artifact_ids,
                s.tenant_id,
                s.user_id,
                s.workspace_id,
                artifact_ids,
            ),
        ).fetchall()
        by_id: dict[str, dict[str, str]] = {}
        for r in rows:
            aid = str(r["id"])
            if aid not in by_id:
                by_id[aid] = {
                    "id": aid,
                    "filename": str(r.get("filename") or "file"),
                    "format": str(r.get("fmt") or "bin"),
                }
        if len(by_id) != len(artifact_ids):
            raise UiSpacesError("ARTIFACT_NOT_FOUND", 404)
        return [by_id[aid] for aid in artifact_ids]

    def verify_artifacts_owned(self, s: Scope, artifact_ids: list[str]) -> list[dict[str, str]]:
        if not artifact_ids:
            return []
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            return self._verify_and_describe_artifacts_tx(c, s, artifact_ids)

    def _fetch_scoped_history_tx(
        self,
        c: Any,
        s: Scope,
        *,
        space_id: str,
        channel_id: str,
        thread_id: str | None,
        origin_message_id: str | None,
        selected_model: str | None = None,
    ) -> list[dict[str, Any]]:
        if thread_id is None:
            hist_rows = c.execute(
                "SELECT id, role, content, created_at FROM agent.ui_messages"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " AND channel_id=%s AND thread_id IS NULL"
                " AND role IN ('user','assistant') AND delivery_status='final'"
                " ORDER BY created_at ASC, id ASC",
                (s.tenant_id, s.user_id, s.workspace_id, channel_id),
            ).fetchall()
            comp_row = c.execute(
                "SELECT id, summary_text, covered_message_count, last_covered_message_id, last_covered_created_at"
                " FROM agent.ui_channel_compactions"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " AND channel_id=%s AND thread_id IS NULL",
                (s.tenant_id, s.user_id, s.workspace_id, channel_id),
            ).fetchone()
        else:
            hist_rows = c.execute(
                "SELECT id, role, content, created_at FROM agent.ui_messages"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " AND channel_id=%s AND thread_id=%s"
                " AND role IN ('user','assistant') AND delivery_status='final'"
                " ORDER BY created_at ASC, id ASC",
                (s.tenant_id, s.user_id, s.workspace_id, channel_id, thread_id),
            ).fetchall()
            if origin_message_id is not None:
                origin_row = c.execute(
                    "SELECT id, role, content, created_at FROM agent.ui_messages"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND channel_id=%s AND id=%s AND thread_id IS NULL"
                    " AND role IN ('user','assistant') AND delivery_status='final'",
                    (s.tenant_id, s.user_id, s.workspace_id, channel_id, origin_message_id),
                ).fetchone()
                if origin_row is not None and all(str(r["id"]) != str(origin_row["id"]) for r in hist_rows):
                    hist_rows = [origin_row, *hist_rows]
            comp_row = c.execute(
                "SELECT id, summary_text, covered_message_count, last_covered_message_id, last_covered_created_at"
                " FROM agent.ui_channel_compactions"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " AND channel_id=%s AND thread_id=%s",
                (s.tenant_id, s.user_id, s.workspace_id, channel_id, thread_id),
            ).fetchone()

        built = build_token_budgeted_history(
            hist_rows,
            model_id=selected_model,
            existing_compaction=comp_row,
        )
        if built.compacted and built.compaction_snapshot is not None:
            snap = built.compaction_snapshot
            if comp_row is not None:
                c.execute(
                    "UPDATE agent.ui_channel_compactions"
                    " SET summary_text=%s, covered_message_count=%s, last_covered_message_id=%s,"
                    " last_covered_created_at=%s, token_estimate=%s, updated_at=now()"
                    " WHERE id=%s AND tenant_id=%s",
                    (
                        snap.summary_text,
                        snap.covered_message_count,
                        snap.last_covered_message_id,
                        snap.last_covered_created_at,
                        snap.token_estimate,
                        comp_row["id"],
                        s.tenant_id,
                    ),
                )
            else:
                c.execute(
                    "INSERT INTO agent.ui_channel_compactions"
                    " (id, tenant_id, owner_user_id, workspace_id, space_id, channel_id, thread_id,"
                    " summary_text, covered_message_count, last_covered_message_id, last_covered_created_at, token_estimate)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        uuid7(),
                        s.tenant_id,
                        s.user_id,
                        s.workspace_id,
                        space_id,
                        channel_id,
                        thread_id,
                        snap.summary_text,
                        snap.covered_message_count,
                        snap.last_covered_message_id,
                        snap.last_covered_created_at,
                        snap.token_estimate,
                    ),
                )
        return built.entries

    def _index_chat_memory_chunk_tx(
        self,
        c: Any,
        s: Scope,
        *,
        space_id: str,
        channel_id: str,
        thread_id: str | None,
        source_message_id: str,
        role: str,
        content: str,
    ) -> None:
        if role not in ("user", "assistant"):
            return
        cleaned = redact_secrets(content).strip()
        if not cleaned:
            return
        digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
        c.execute(
            "INSERT INTO agent.ui_chat_memory_chunks"
            " (id, tenant_id, owner_user_id, workspace_id, space_id, channel_id, thread_id,"
            " source_message_id, role, chunk_text, content_digest)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
            " ON CONFLICT (tenant_id, source_message_id) DO UPDATE SET"
            " chunk_text = EXCLUDED.chunk_text,"
            " content_digest = EXCLUDED.content_digest,"
            " updated_at = now()",
            (
                uuid7(),
                s.tenant_id,
                s.user_id,
                s.workspace_id,
                space_id,
                channel_id,
                thread_id,
                source_message_id,
                role,
                cleaned,
                digest,
            ),
        )

    def _resolve_direct_chat_references_tx(
        self,
        c: Any,
        s: Scope,
        *,
        referenced_channel_ids: list[str],
        referenced_message_ids: list[str],
    ) -> list[dict[str, Any]]:
        refs: list[dict[str, Any]] = []
        seen_channels: set[str] = set()
        for ch_id in referenced_channel_ids:
            if ch_id in seen_channels:
                continue
            seen_channels.add(ch_id)
            ch = c.execute(
                "SELECT ch.id, ch.name AS channel_name, sp.name AS space_name"
                " FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id AND sp.tenant_id=ch.tenant_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (ch_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if ch is None:
                raise UiSpacesError("REFERENCED_CHAT_NOT_FOUND", 404)
            msgs = c.execute(
                "SELECT id, role, content FROM agent.ui_messages"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s"
                " AND thread_id IS NULL AND role IN ('user','assistant') AND delivery_status='final'"
                " ORDER BY created_at ASC, id ASC",
                (s.tenant_id, s.user_id, s.workspace_id, ch_id),
            ).fetchall()
            label = f"{ch['space_name']} / {ch['channel_name']}"
            refs.append({"channelId": str(ch["id"]), "label": label, "messages": msgs})

        if referenced_message_ids:
            by_channel: dict[str, dict[str, Any]] = {}
            for mid in referenced_message_ids:
                m = c.execute(
                    "SELECT m.id, m.channel_id, m.role, m.content, ch.name AS channel_name, sp.name AS space_name"
                    " FROM agent.ui_messages m"
                    " JOIN agent.ui_channels ch ON ch.id=m.channel_id AND ch.tenant_id=m.tenant_id"
                    " JOIN agent.ui_spaces sp ON sp.id=m.space_id AND sp.tenant_id=m.tenant_id"
                    " WHERE m.id=%s AND m.tenant_id=%s AND m.owner_user_id=%s AND m.workspace_id=%s"
                    " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                    (mid, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if m is None:
                    raise UiSpacesError("REFERENCED_MESSAGE_NOT_FOUND", 404)
                cid = str(m["channel_id"])
                if cid not in by_channel:
                    by_channel[cid] = {
                        "channelId": cid,
                        "label": f"{m['space_name']} / {m['channel_name']}",
                        "messages": [],
                    }
                by_channel[cid]["messages"].append({"id": str(m["id"]), "role": m["role"], "content": m["content"]})
            refs.extend(by_channel.values())
        return refs

    def resolve_direct_chat_references(
        self,
        s: Scope,
        *,
        referenced_channel_ids: list[str],
        referenced_message_ids: list[str],
    ) -> list[dict[str, Any]]:
        if not referenced_channel_ids and not referenced_message_ids:
            return []
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            return self._resolve_direct_chat_references_tx(
                c,
                s,
                referenced_channel_ids=referenced_channel_ids,
                referenced_message_ids=referenced_message_ids,
            )

    def search_chats(
        self,
        s: Scope,
        *,
        query: str,
        space_id: str | None = None,
        exclude_channel_id: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            filters = [
                "m.tenant_id=%s",
                "m.owner_user_id=%s",
                "m.workspace_id=%s",
                "sp.deleted_at IS NULL",
                "ch.deleted_at IS NULL",
            ]
            params: list[Any] = [s.tenant_id, s.user_id, s.workspace_id]
            if space_id:
                filters.append("m.space_id=%s")
                params.append(space_id)
            if exclude_channel_id:
                filters.append("m.channel_id<>%s")
                params.append(exclude_channel_id)
            where_sql = " AND ".join(filters)
            rows = c.execute(
                "SELECT m.channel_id, m.space_id, sp.name AS space_title, ch.name AS channel_title,"
                " m.source_message_id, m.role, m.chunk_text, m.content_digest, m.embedding_json, m.created_at"
                " FROM agent.ui_chat_memory_chunks m"
                " JOIN agent.ui_spaces sp ON sp.id=m.space_id AND sp.tenant_id=m.tenant_id"
                " JOIN agent.ui_channels ch ON ch.id=m.channel_id AND ch.tenant_id=m.tenant_id"
                f" WHERE {where_sql} ORDER BY m.created_at DESC LIMIT 400",
                tuple(params),
            ).fetchall()
            if not rows:
                rows = c.execute(
                    "SELECT m.channel_id, m.space_id, sp.name AS space_title, ch.name AS channel_title,"
                    " m.id AS source_message_id, m.role, m.content AS chunk_text, m.created_at"
                    " FROM agent.ui_messages m"
                    " JOIN agent.ui_spaces sp ON sp.id=m.space_id AND sp.tenant_id=m.tenant_id"
                    " JOIN agent.ui_channels ch ON ch.id=m.channel_id AND ch.tenant_id=m.tenant_id"
                    f" WHERE {where_sql} AND m.role IN ('user','assistant') AND m.delivery_status='final'"
                    " ORDER BY m.created_at DESC LIMIT 400",
                    tuple(params),
                ).fetchall()
        ranked = rank_indirect_recall_chunks(
            query, rows, top_k=max(1, min(20, limit)), min_score=0.05, max_tokens=8_000
        )
        return [
            {
                "channelId": item.channel_id,
                "spaceId": item.space_id,
                "spaceTitle": item.space_title,
                "channelTitle": item.channel_title,
                "messageId": item.source_message_id,
                "role": item.role,
                "excerpt": item.chunk_text,
                "score": item.score,
                "createdAt": item.created_at,
            }
            for item in ranked
        ]

    def _reconcile_runs_tx(
        self,
        c: Any,
        s: Scope,
        rows: list[dict[str, Any]],
    ) -> tuple[bool, list[dict[str, Any]]]:
        finalized_assistant_runs = {
            str(r["run_id"])
            for r in rows
            if r.get("role") == "assistant"
            and r.get("run_id")
            and str(r.get("delivery_status") or "final") in ("final", "failed")
        }
        user_by_run: dict[str, dict[str, Any]] = {}
        for r in rows:
            if r.get("role") == "user" and r.get("run_id"):
                rid = str(r["run_id"])
                if rid not in finalized_assistant_runs and rid not in user_by_run:
                    user_by_run[rid] = r
        if not user_by_run:
            return False, []

        run_ids = list(user_by_run.keys())
        run_rows = c.execute(
            "SELECT id, task_id, status_code, result_text, error_code"
            " FROM agent.runs WHERE tenant_id=%s AND id = ANY(%s::uuid[])",
            (s.tenant_id, run_ids),
        ).fetchall()
        runs_by_id = {str(r["id"]): r for r in run_rows}
        reconciled = False
        active_runs: list[dict[str, Any]] = []
        for rid in run_ids:
            u_row = user_by_run[rid]
            run = runs_by_id.get(rid)
            if run is None:
                continue
            status = str(run["status_code"])
            if status in _COMPLETED_RUN_STATES:
                res_text = run.get("result_text")
                if not res_text and status in ("SUCCEEDED", "PARTIAL"):
                    cp = c.execute(
                        "SELECT checkpoint_json FROM agent.run_checkpoints"
                        " WHERE tenant_id=%s AND run_id=%s AND stream='main' AND entry_kind='assistant'"
                        " ORDER BY checkpoint_revision DESC LIMIT 1",
                        (s.tenant_id, rid),
                    ).fetchone()
                    if cp and isinstance(cp.get("checkpoint_json"), dict):
                        res_text = cp["checkpoint_json"].get("content")
                reply_text, delivery_status = _build_terminal_reply_text(
                    status, str(res_text) if res_text is not None else None, run.get("error_code")
                )
                c.execute(
                    "INSERT INTO agent.ui_messages"
                    " (id, space_id, channel_id, thread_id, tenant_id, owner_user_id, workspace_id,"
                    "  role, content, task_id, run_id, reply_to_message_id, delivery_status)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,'assistant',%s,%s,%s,%s,%s)"
                    " ON CONFLICT (tenant_id, owner_user_id, run_id)"
                    " WHERE role = 'assistant' AND run_id IS NOT NULL"
                    " DO UPDATE SET content = EXCLUDED.content,"
                    " delivery_status = EXCLUDED.delivery_status,"
                    " reply_to_message_id = EXCLUDED.reply_to_message_id,"
                    " updated_at = now()"
                    " WHERE agent.ui_messages.delivery_status <> 'final'",
                    (
                        uuid7(),
                        u_row["space_id"],
                        u_row["channel_id"],
                        u_row.get("thread_id"),
                        s.tenant_id,
                        s.user_id,
                        s.workspace_id,
                        reply_text,
                        u_row["task_id"],
                        rid,
                        u_row["id"],
                        delivery_status,
                    ),
                )
                if delivery_status == "final":
                    asst_row = c.execute(
                        "SELECT id FROM agent.ui_messages WHERE tenant_id=%s AND owner_user_id=%s AND run_id=%s AND role='assistant' LIMIT 1",
                        (s.tenant_id, s.user_id, rid),
                    ).fetchone()
                    if asst_row is not None:
                        self._index_chat_memory_chunk_tx(
                            c,
                            s,
                            space_id=str(u_row["space_id"]),
                            channel_id=str(u_row["channel_id"]),
                            thread_id=str(u_row["thread_id"]) if u_row.get("thread_id") else None,
                            source_message_id=str(asst_row["id"]),
                            role="assistant",
                            content=reply_text,
                        )
                reconciled = True
            else:
                chunk_rows = c.execute(
                    "SELECT model_attempt_id, seq, text_delta, created_at FROM agent.run_stream_chunks"
                    " WHERE tenant_id=%s AND run_id=%s"
                    " ORDER BY created_at ASC, model_attempt_id ASC, seq ASC",
                    (s.tenant_id, rid),
                ).fetchall()
                provisional = redact_secrets("".join(str(ch["text_delta"]) for ch in chunk_rows))
                chunk_ids = [f"{ch['model_attempt_id']}:{int(ch['seq'])}" for ch in chunk_rows]
                next_cursor = (
                    _encode_stream_cursor(
                        chunk_rows[-1]["created_at"],
                        str(chunk_rows[-1]["model_attempt_id"]),
                        int(chunk_rows[-1]["seq"]),
                    )
                    if chunk_rows
                    else None
                )
                active_runs.append(
                    {
                        "runId": rid,
                        "taskId": str(run["task_id"]),
                        "replyToMessageId": str(u_row["id"]),
                        "status": status,
                        "provisionalContent": provisional,
                        "chunkIds": chunk_ids,
                        "nextCursor": next_cursor,
                    }
                )
        return reconciled, active_runs

    def find_message_by_idempotency_hash(
        self, s: Scope, channel_id: str, idempotency_key: str
    ) -> tuple[dict[str, Any], str | None] | None:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            row = c.execute(
                f"SELECT {_UI_MSG_COLS}"
                " FROM agent.ui_messages"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s AND idempotency_key=%s",
                (s.tenant_id, s.user_id, s.workspace_id, channel_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            idem_row = c.execute(
                "SELECT request_sha256 FROM agent.api_idempotency"
                " WHERE tenant_id=%s AND actor_user_id=%s AND operation_name='ui_channel_message' AND operation_key=%s",
                (s.tenant_id, s.user_id, f"{channel_id}:{idempotency_key}"),
            ).fetchone()
            stored_hash = str(idem_row["request_sha256"]) if idem_row is not None else None
            return _message_dto(row), stored_hash

    def find_message_by_idempotency(self, s: Scope, channel_id: str, idempotency_key: str) -> dict[str, Any] | None:
        found = self.find_message_by_idempotency_hash(s, channel_id, idempotency_key)
        return found[0] if found is not None else None

    def _list_scoped_messages_page_tx(
        self,
        c: Any,
        s: Scope,
        *,
        scope_clause: str,
        scope_params: tuple[Any, ...],
        bounded: int,
        before_cur: tuple[datetime, str] | None,
        after_cur: tuple[datetime, str] | None,
    ) -> dict[str, Any]:
        fetch_limit = bounded + 1

        def _run_query() -> tuple[list[dict[str, Any]], bool, bool]:
            if before_cur is not None:
                c_ts, c_id = before_cur
                rows = c.execute(
                    f"SELECT {_UI_MSG_COLS}"
                    " FROM agent.ui_messages"
                    f" WHERE {scope_clause} AND (created_at, id) < (%s::timestamptz, %s::uuid)"
                    " ORDER BY created_at DESC, id DESC LIMIT %s",
                    (*scope_params, c_ts, c_id, fetch_limit),
                ).fetchall()
                more_older = len(rows) > bounded
                page = list(rows[:bounded])
                page.reverse()
                newer_row = c.execute(
                    "SELECT 1 FROM agent.ui_messages"
                    f" WHERE {scope_clause} AND (created_at, id) >= (%s::timestamptz, %s::uuid)"
                    " LIMIT 1",
                    (*scope_params, c_ts, c_id),
                ).fetchone()
                return page, more_older, (newer_row is not None)

            if after_cur is not None:
                c_ts, c_id = after_cur
                rows = c.execute(
                    f"SELECT {_UI_MSG_COLS}"
                    " FROM agent.ui_messages"
                    f" WHERE {scope_clause} AND (created_at, id) > (%s::timestamptz, %s::uuid)"
                    " ORDER BY created_at ASC, id ASC LIMIT %s",
                    (*scope_params, c_ts, c_id, fetch_limit),
                ).fetchall()
                more_newer = len(rows) > bounded
                page = list(rows[:bounded])
                older_row = c.execute(
                    "SELECT 1 FROM agent.ui_messages"
                    f" WHERE {scope_clause} AND (created_at, id) <= (%s::timestamptz, %s::uuid)"
                    " LIMIT 1",
                    (*scope_params, c_ts, c_id),
                ).fetchone()
                return page, (older_row is not None), more_newer

            rows = c.execute(
                f"SELECT {_UI_MSG_COLS}"
                " FROM agent.ui_messages"
                f" WHERE {scope_clause}"
                " ORDER BY created_at DESC, id DESC LIMIT %s",
                (*scope_params, fetch_limit),
            ).fetchall()
            more_older = len(rows) > bounded
            page = list(rows[:bounded])
            page.reverse()
            return page, more_older, False

        page_rows, has_more_older, has_more_newer = _run_query()
        reconciled, active_runs = self._reconcile_runs_tx(c, s, page_rows)
        if reconciled:
            page_rows, has_more_older, has_more_newer = _run_query()
        items = [_message_dto(r) for r in page_rows]
        page_info = _build_page_info(
            bounded=bounded,
            page_rows=page_rows,
            has_more_older=has_more_older,
            has_more_newer=has_more_newer,
        )
        return {"items": items, "activeRuns": active_runs, "pageInfo": page_info}

    def list_channel_messages_view(
        self,
        s: Scope,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        bounded, before_cur, after_cur = _resolve_message_page_params(limit=limit, before=before, after=after)
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            ch = c.execute(
                "SELECT 1 FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if ch is None:
                raise UiSpacesError("NOT_FOUND", 404)
            return self._list_scoped_messages_page_tx(
                c,
                s,
                scope_clause="tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s AND thread_id IS NULL",
                scope_params=(s.tenant_id, s.user_id, s.workspace_id, channel_id),
                bounded=bounded,
                before_cur=before_cur,
                after_cur=after_cur,
            )

    def list_channel_messages(
        self,
        s: Scope,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> list[dict[str, Any]]:
        return list(self.list_channel_messages_view(s, channel_id, limit=limit, before=before, after=after)["items"])

    def create_message(
        self,
        s: Scope,
        *,
        channel_id: str,
        thread_id: str | None,
        role: str,
        content: str,
        artifact_ids: list[str],
        ui_surface: dict[str, Any] | None,
        idempotency_key: str | None,
        task_id: str | None = None,
        run_id: str | None = None,
        reply_to_message_id: str | None = None,
        delivery_status: str = "final",
        dispatch_task: bool = False,
        profile: str = "default",
        selected_model: str | None = None,
        request_hash: str | None = None,
        referenced_channel_ids: list[str] | None = None,
        referenced_message_ids: list[str] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        _validate_dispatch_profile(dispatch_task=dispatch_task, profile=profile)
        ref_ch_ids = list(referenced_channel_ids or [])
        ref_msg_ids = list(referenced_message_ids or [])
        eff_hash = request_hash or _canonical_message_request_sha256(
            thread_id=thread_id,
            role=role,
            content=content,
            artifact_ids=artifact_ids,
            ui_surface=ui_surface,
            dispatch_task=dispatch_task,
            profile=profile,
            selected_model=selected_model,
            referenced_channel_ids=ref_ch_ids,
            referenced_message_ids=ref_msg_ids,
        )
        msg_id = uuid7()
        try:
            with self._begin_owner_tx(s) as c:
                self._set_owner(c, s)
                ch = c.execute(
                    "SELECT ch.space_id FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                    " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                    " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                    (channel_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if ch is None:
                    raise UiSpacesError("NOT_FOUND", 404)
                space_id = str(ch["space_id"])
                origin_message_id: str | None = None
                if thread_id is not None:
                    th = c.execute(
                        "SELECT origin_message_id FROM agent.ui_threads"
                        " WHERE id=%s AND channel_id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                        (thread_id, channel_id, s.tenant_id, s.user_id, s.workspace_id),
                    ).fetchone()
                    if th is None:
                        raise UiSpacesError("NOT_FOUND", 404)
                    if th.get("origin_message_id"):
                        origin_message_id = str(th["origin_message_id"])
                if idempotency_key is not None:
                    existing = c.execute(
                        f"SELECT {_UI_MSG_COLS}"
                        " FROM agent.ui_messages"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND channel_id=%s AND idempotency_key=%s",
                        (s.tenant_id, s.user_id, channel_id, idempotency_key),
                    ).fetchone()
                    if existing is not None:
                        existing_dto = _message_dto(existing)
                        idem_row = c.execute(
                            "SELECT request_sha256 FROM agent.api_idempotency"
                            " WHERE tenant_id=%s AND actor_user_id=%s"
                            " AND operation_name='ui_channel_message' AND operation_key=%s",
                            (s.tenant_id, s.user_id, f"{channel_id}:{idempotency_key}"),
                        ).fetchone()
                        if not _message_dto_matches_request(
                            existing_dto,
                            thread_id=thread_id,
                            role=role,
                            content=content,
                            artifact_ids=artifact_ids,
                            ui_surface=ui_surface,
                        ) or (idem_row is not None and str(idem_row["request_sha256"]) != eff_hash):
                            raise UiSpacesError("IDEMPOTENCY_KEY_REUSED", 409)
                        return existing_dto, True

                art_meta = self._verify_and_describe_artifacts_tx(c, s, artifact_ids)
                if dispatch_task:
                    ws = c.execute(
                        "SELECT 1 FROM agent.workspaces w JOIN agent.tenant_memberships m ON m.tenant_id=w.tenant_id"
                        " AND m.user_id=w.owner_user_id WHERE w.tenant_id=%s AND w.id=%s AND w.owner_user_id=%s"
                        " AND w.disabled_at IS NULL AND m.disabled_at IS NULL",
                        (s.tenant_id, s.workspace_id, s.user_id),
                    ).fetchone()
                    if ws is None:
                        raise UiSpacesError("FORBIDDEN", 403)
                    direct_refs = self._resolve_direct_chat_references_tx(
                        c,
                        s,
                        referenced_channel_ids=ref_ch_ids,
                        referenced_message_ids=ref_msg_ids,
                    )
                    history = self._fetch_scoped_history_tx(
                        c,
                        s,
                        space_id=space_id,
                        channel_id=channel_id,
                        thread_id=thread_id,
                        origin_message_id=origin_message_id,
                        selected_model=selected_model,
                    )
                    goal_prompt = (
                        content
                        + _format_attached_artifacts_note(art_meta)
                        + format_direct_chat_references(direct_refs, model_id=selected_model)
                    )
                    try:
                        dispatched = commands.create_task_tx(
                            c,
                            tenant_id=s.tenant_id,
                            owner_user_id=s.user_id,
                            workspace_id=s.workspace_id,
                            goal=goal_prompt,
                            profile=profile,
                            actor=s.actor,
                            allowed_models=[selected_model] if selected_model is not None else None,
                            initial_history=history,
                        )
                    except CommandError as exc:
                        raise UiSpacesError(
                            exc.code,
                            exc.http,
                            detail={"message": exc.detail or exc.code},
                        ) from None
                    task_id = dispatched["taskId"]
                    run_id = dispatched["runId"]

                if not dispatch_task and (ref_ch_ids or ref_msg_ids):
                    self._resolve_direct_chat_references_tx(
                        c,
                        s,
                        referenced_channel_ids=ref_ch_ids,
                        referenced_message_ids=ref_msg_ids,
                    )
                row = c.execute(
                    "INSERT INTO agent.ui_messages"
                    " (id, space_id, channel_id, thread_id, tenant_id, owner_user_id, workspace_id, role, content,"
                    " task_id, run_id, artifact_ids_json, referenced_channel_ids_json, referenced_message_ids_json,"
                    " ui_surface_json, idempotency_key, reply_to_message_id, delivery_status)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    f" RETURNING {_UI_MSG_COLS}",
                    (
                        msg_id,
                        space_id,
                        channel_id,
                        thread_id,
                        s.tenant_id,
                        s.user_id,
                        s.workspace_id,
                        role,
                        content,
                        task_id,
                        run_id,
                        Jsonb(artifact_ids),
                        Jsonb(ref_ch_ids),
                        Jsonb(ref_msg_ids),
                        Jsonb(ui_surface) if ui_surface is not None else None,
                        idempotency_key,
                        reply_to_message_id,
                        delivery_status,
                    ),
                ).fetchone()
                if delivery_status == "final":
                    self._index_chat_memory_chunk_tx(
                        c,
                        s,
                        space_id=space_id,
                        channel_id=channel_id,
                        thread_id=thread_id,
                        source_message_id=msg_id,
                        role=role,
                        content=content,
                    )
                c.execute(
                    "UPDATE agent.ui_spaces SET updated_at=now() WHERE id=%s AND tenant_id=%s", (space_id, s.tenant_id)
                )
                c.execute(
                    "UPDATE agent.ui_channels SET updated_at=now() WHERE id=%s AND tenant_id=%s",
                    (channel_id, s.tenant_id),
                )
                if idempotency_key is not None:
                    c.execute(
                        "INSERT INTO agent.api_idempotency"
                        " (tenant_id, actor_user_id, operation_name, operation_key, request_sha256,"
                        "  response_http_status, completed_at, expires_at)"
                        " VALUES (%s,%s,'ui_channel_message',%s,%s,201,now(),now() + interval '30 days')"
                        " ON CONFLICT (tenant_id, actor_user_id, operation_name, operation_key) DO NOTHING",
                        (s.tenant_id, s.user_id, f"{channel_id}:{idempotency_key}", eff_hash),
                    )
                assert row is not None
                return _message_dto(row), False
        except IntegrityError:
            if idempotency_key is None:
                raise
            found = self.find_message_by_idempotency_hash(s, channel_id, idempotency_key)
            if found is None:
                raise
            existing_dto, stored_hash = found
            if not _message_dto_matches_request(
                existing_dto,
                thread_id=thread_id,
                role=role,
                content=content,
                artifact_ids=artifact_ids,
                ui_surface=ui_surface,
            ) or (stored_hash is not None and stored_hash != eff_hash):
                raise UiSpacesError("IDEMPOTENCY_KEY_REUSED", 409) from None
            return existing_dto, True

    def list_threads(self, s: Scope, channel_id: str) -> list[dict[str, Any]]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            ch = c.execute(
                "SELECT 1 FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if ch is None:
                raise UiSpacesError("NOT_FOUND", 404)
            rows = c.execute(
                "SELECT id, space_id, channel_id, origin_message_id, title, revision, created_at, updated_at"
                " FROM agent.ui_threads"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s"
                " ORDER BY created_at ASC, id ASC",
                (s.tenant_id, s.user_id, s.workspace_id, channel_id),
            ).fetchall()
            return [_thread_dto(r) for r in rows]

    def create_thread(self, s: Scope, channel_id: str, *, title: str, origin_message_id: str | None) -> dict[str, Any]:
        thread_id = uuid7()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            ch = c.execute(
                "SELECT ch.space_id FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if ch is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if origin_message_id is not None:
                om = c.execute(
                    "SELECT 1 FROM agent.ui_messages WHERE id=%s AND channel_id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (origin_message_id, channel_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if om is None:
                    raise UiSpacesError("NOT_FOUND", 404)
            row = c.execute(
                "INSERT INTO agent.ui_threads (id, space_id, channel_id, tenant_id, owner_user_id, workspace_id, origin_message_id, title)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)"
                " RETURNING id, space_id, channel_id, origin_message_id, title, revision, created_at, updated_at",
                (
                    thread_id,
                    ch["space_id"],
                    channel_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                    origin_message_id,
                    title,
                ),
            ).fetchone()
            assert row is not None
            return _thread_dto(row)

    def list_thread_messages_view(
        self,
        s: Scope,
        thread_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        bounded, before_cur, after_cur = _resolve_message_page_params(limit=limit, before=before, after=after)
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            th = c.execute(
                "SELECT 1 FROM agent.ui_threads th"
                " JOIN agent.ui_channels ch ON ch.id=th.channel_id"
                " JOIN agent.ui_spaces sp ON sp.id=th.space_id"
                " WHERE th.id=%s AND th.tenant_id=%s AND th.owner_user_id=%s AND th.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (thread_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if th is None:
                raise UiSpacesError("NOT_FOUND", 404)
            return self._list_scoped_messages_page_tx(
                c,
                s,
                scope_clause="tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND thread_id=%s AND thread_id IS NOT NULL",
                scope_params=(s.tenant_id, s.user_id, s.workspace_id, thread_id),
                bounded=bounded,
                before_cur=before_cur,
                after_cur=after_cur,
            )

    def list_thread_messages(
        self,
        s: Scope,
        thread_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> list[dict[str, Any]]:
        return list(self.list_thread_messages_view(s, thread_id, limit=limit, before=before, after=after)["items"])

    def poll_channel_stream(
        self,
        s: Scope,
        channel_id: str,
        *,
        thread_id: str | None = None,
        task_id: str | None = None,
        after_seq: int = 0,
        after_cursor: str | None = None,
    ) -> dict[str, Any]:
        decoded_cursor: tuple[datetime, str, int] | None = None
        if after_cursor is not None and after_cursor.strip():
            c_ts, c_attempt, c_seq = _decode_stream_cursor(after_cursor)
            try:
                c_attempt_uuid = str(uuid.UUID(c_attempt)).lower()
            except ValueError as exc:
                raise UiSpacesError("INVALID_STREAM_CURSOR", 422) from exc
            decoded_cursor = (c_ts, c_attempt_uuid, c_seq)
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            ch = c.execute(
                "SELECT 1 FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if ch is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if thread_id is not None:
                th = c.execute(
                    "SELECT 1 FROM agent.ui_threads WHERE id=%s AND channel_id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (thread_id, channel_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if th is None:
                    raise UiSpacesError("NOT_FOUND", 404)

            where = [
                "tenant_id=%s",
                "owner_user_id=%s",
                "workspace_id=%s",
                "channel_id=%s",
                "role='user'",
                "run_id IS NOT NULL",
            ]
            params: list[Any] = [s.tenant_id, s.user_id, s.workspace_id, channel_id]
            if thread_id is None:
                where.append("thread_id IS NULL")
            else:
                where.append("thread_id=%s")
                params.append(thread_id)
            if task_id is not None:
                where.append("task_id=%s")
                params.append(task_id)

            user_rows = c.execute(
                f"SELECT {_UI_MSG_COLS} FROM agent.ui_messages WHERE {' AND '.join(where)} ORDER BY created_at ASC, id ASC",
                tuple(params),
            ).fetchall()
            if not user_rows:
                return {"deltas": [], "states": {}, "finals": [], "hasActive": False}

            run_ids = list({str(r["run_id"]) for r in user_rows if r.get("run_id")})
            existing_asst = c.execute(
                f"SELECT {_UI_MSG_COLS} FROM agent.ui_messages"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND role='assistant' AND run_id = ANY(%s::uuid[])",
                (s.tenant_id, s.user_id, s.workspace_id, run_ids),
            ).fetchall()
            self._reconcile_runs_tx(c, s, [*user_rows, *existing_asst])

            run_rows = c.execute(
                "SELECT id, task_id, status_code FROM agent.runs WHERE tenant_id=%s AND id = ANY(%s::uuid[])",
                (s.tenant_id, run_ids),
            ).fetchall()
            user_by_run = {str(r["run_id"]): r for r in user_rows if r.get("run_id")}
            states = {
                str(r["id"]): {"runId": str(r["id"]), "taskId": str(r["task_id"]), "state": str(r["status_code"])}
                for r in run_rows
            }

            if decoded_cursor is not None:
                chunk_rows = c.execute(
                    "SELECT run_id, model_attempt_id, seq, text_delta, created_at"
                    " FROM agent.run_stream_chunks"
                    " WHERE tenant_id=%s AND run_id = ANY(%s::uuid[])"
                    " AND (created_at, model_attempt_id, seq) > (%s::timestamptz, %s::uuid, %s)"
                    " ORDER BY created_at ASC, model_attempt_id ASC, seq ASC",
                    (s.tenant_id, run_ids, decoded_cursor[0], decoded_cursor[1], decoded_cursor[2]),
                ).fetchall()
            elif after_seq > 0:
                chunk_rows = c.execute(
                    "SELECT run_id, model_attempt_id, seq, text_delta, created_at"
                    " FROM agent.run_stream_chunks"
                    " WHERE tenant_id=%s AND run_id = ANY(%s::uuid[]) AND seq > %s"
                    " ORDER BY created_at ASC, model_attempt_id ASC, seq ASC",
                    (s.tenant_id, run_ids, after_seq),
                ).fetchall()
            else:
                chunk_rows = c.execute(
                    "SELECT run_id, model_attempt_id, seq, text_delta, created_at"
                    " FROM agent.run_stream_chunks"
                    " WHERE tenant_id=%s AND run_id = ANY(%s::uuid[])"
                    " ORDER BY created_at ASC, model_attempt_id ASC, seq ASC",
                    (s.tenant_id, run_ids),
                ).fetchall()
            deltas: list[dict[str, Any]] = []
            for ch_row in chunk_rows:
                rid = str(ch_row["run_id"])
                attempt_id = str(ch_row["model_attempt_id"])
                seq_val = int(ch_row["seq"])
                u_row = user_by_run.get(rid)
                deltas.append(
                    {
                        "runId": rid,
                        "taskId": str(u_row["task_id"]) if u_row and u_row.get("task_id") else None,
                        "replyToMessageId": str(u_row["id"]) if u_row else None,
                        "chunkId": f"{attempt_id}:{seq_val}",
                        "cursor": _encode_stream_cursor(ch_row["created_at"], attempt_id, seq_val),
                        "seq": seq_val,
                        "delta": redact_secrets(str(ch_row["text_delta"])),
                    }
                )

            final_rows = c.execute(
                f"SELECT {_UI_MSG_COLS} FROM agent.ui_messages"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " AND role='assistant' AND run_id = ANY(%s::uuid[]) AND delivery_status IN ('final','failed')"
                " ORDER BY created_at ASC, id ASC",
                (s.tenant_id, s.user_id, s.workspace_id, run_ids),
            ).fetchall()
            finals = [_message_dto(r) for r in final_rows]
            final_run_ids = {f["runId"] for f in finals if f.get("runId")}
            has_active = any(
                (st["state"] not in _COMPLETED_RUN_STATES) or (rid not in final_run_ids) for rid, st in states.items()
            )
            return {
                "deltas": deltas,
                "states": states,
                "finals": finals,
                "hasActive": has_active,
            }

    def list_notes(
        self, s: Scope, *, scope_kind: str | None, scope_id: str | None, q: str | None = None
    ) -> list[dict[str, Any]]:
        where = ["tenant_id=%s", "owner_user_id=%s", "workspace_id=%s"]
        params: list[Any] = [s.tenant_id, s.user_id, s.workspace_id]
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            if scope_kind is not None and scope_id is not None:
                self._verify_scope_target(c, s, scope_kind, scope_id)
                where.extend(["scope_kind=%s", "scope_id=%s"])
                params.extend([scope_kind, scope_id])
            if q:
                pat = _escape_like(q)
                where.append("(title ILIKE %s ESCAPE '!' OR body ILIKE %s ESCAPE '!')")
                params.extend([pat, pat])
            rows = c.execute(
                "SELECT id, scope_kind, scope_id, source_message_id, title, body, share_scope, revision, created_at, updated_at"
                f" FROM agent.ui_notes WHERE {' AND '.join(where)} ORDER BY updated_at DESC, created_at DESC",
                tuple(params),
            ).fetchall()
            return [_note_dto(r) for r in rows]

    def create_note(
        self,
        s: Scope,
        *,
        scope_kind: str,
        scope_id: str,
        source_message_id: str | None,
        title: str,
        body: str,
        share_scope: str,
    ) -> dict[str, Any]:
        note_id = uuid7()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            self._verify_scope_target(c, s, scope_kind, scope_id)
            if source_message_id is not None:
                om = c.execute(
                    "SELECT 1 FROM agent.ui_messages WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (source_message_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                if om is None:
                    raise UiSpacesError("NOT_FOUND", 404)
            row = c.execute(
                "INSERT INTO agent.ui_notes (id, tenant_id, owner_user_id, workspace_id, scope_kind, scope_id, source_message_id, title, body, share_scope)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                " RETURNING id, scope_kind, scope_id, source_message_id, title, body, share_scope, revision, created_at, updated_at",
                (
                    note_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                    scope_kind,
                    scope_id,
                    source_message_id,
                    title,
                    body,
                    share_scope,
                ),
            ).fetchone()
            assert row is not None
            return _note_dto(row)

    def update_note(
        self,
        s: Scope,
        note_id: str,
        *,
        title: str | None,
        body: str | None,
        share_scope: str | None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "SELECT id, scope_kind, scope_id, source_message_id, title, body, share_scope, revision, created_at, updated_at"
                " FROM agent.ui_notes WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s FOR UPDATE",
                (note_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if expected_revision is not None and int(cur["revision"]) != expected_revision:
                raise UiSpacesError("REVISION_CONFLICT", 409)
            row = c.execute(
                "UPDATE agent.ui_notes SET title=%s, body=%s, share_scope=%s, revision=revision+1, updated_at=now()"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING id, scope_kind, scope_id, source_message_id, title, body, share_scope, revision, created_at, updated_at",
                (
                    title if title is not None else cur["title"],
                    body if body is not None else cur["body"],
                    share_scope if share_scope is not None else cur["share_scope"],
                    note_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                ),
            ).fetchone()
            assert row is not None
            return _note_dto(row)

    def delete_note(self, s: Scope, note_id: str) -> None:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            cur = c.execute(
                "DELETE FROM agent.ui_notes WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s RETURNING id",
                (note_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if cur is None:
                raise UiSpacesError("NOT_FOUND", 404)

    def create_proposal(
        self,
        s: Scope,
        channel_id: str,
        *,
        idempotency_key: str,
        title: str,
        payload: dict[str, Any],
        message_ids: list[str],
    ) -> tuple[dict[str, Any], bool]:
        prop_id = uuid7()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            ch = c.execute(
                "SELECT 1 FROM agent.ui_channels ch JOIN agent.ui_spaces sp ON sp.id=ch.space_id"
                " WHERE ch.id=%s AND ch.tenant_id=%s AND ch.owner_user_id=%s AND ch.workspace_id=%s"
                " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
                (channel_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if ch is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if message_ids:
                owned_msgs = c.execute(
                    "SELECT id FROM agent.ui_messages WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s AND id = ANY(%s::uuid[])",
                    (s.tenant_id, s.user_id, s.workspace_id, channel_id, message_ids),
                ).fetchall()
                if len(owned_msgs) != len(message_ids):
                    raise UiSpacesError("NOT_FOUND", 404)
            existing = c.execute(
                "SELECT id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at"
                " FROM agent.ui_space_proposals WHERE tenant_id=%s AND owner_user_id=%s AND idempotency_key=%s",
                (s.tenant_id, s.user_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if (
                    str(existing["source_channel_id"]) != channel_id
                    or str(existing["title"]) != title
                    or dict(existing.get("payload_json") or {}) != payload
                ):
                    raise UiSpacesError("IDEMPOTENCY_KEY_REUSED", 409)
                return _proposal_dto(existing), True
            try:
                row = c.execute(
                    "INSERT INTO agent.ui_space_proposals (id, tenant_id, owner_user_id, workspace_id, source_channel_id, idempotency_key, title, payload_json)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)"
                    " RETURNING id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at",
                    (
                        prop_id,
                        s.tenant_id,
                        s.user_id,
                        s.workspace_id,
                        channel_id,
                        idempotency_key,
                        title,
                        Jsonb(payload),
                    ),
                ).fetchone()
            except IntegrityError:
                existing = c.execute(
                    "SELECT id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at"
                    " FROM agent.ui_space_proposals WHERE tenant_id=%s AND owner_user_id=%s AND idempotency_key=%s",
                    (s.tenant_id, s.user_id, idempotency_key),
                ).fetchone()
                if existing is None:
                    raise
                if (
                    str(existing["source_channel_id"]) != channel_id
                    or str(existing["title"]) != title
                    or dict(existing.get("payload_json") or {}) != payload
                ):
                    raise UiSpacesError("IDEMPOTENCY_KEY_REUSED", 409) from None
                return _proposal_dto(existing), True
            assert row is not None
            return _proposal_dto(row), False

    def accept_proposal(self, s: Scope, proposal_id: str) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            prop = c.execute(
                "SELECT id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at"
                " FROM agent.ui_space_proposals WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s FOR UPDATE",
                (proposal_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if prop is None:
                raise UiSpacesError("NOT_FOUND", 404)
            status = str(prop["status"])
            if status == "dismissed":
                raise UiSpacesError("PROPOSAL_ALREADY_DISMISSED", 409)
            if status == "accepted" and prop.get("created_space_id") is not None:
                sp_id = str(prop["created_space_id"])
                sp_row = c.execute(
                    "SELECT id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at"
                    " FROM agent.ui_spaces WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (sp_id, s.tenant_id, s.user_id, s.workspace_id),
                ).fetchone()
                ch_row = c.execute(
                    "SELECT id FROM agent.ui_channels WHERE space_id=%s AND tenant_id=%s AND owner_user_id=%s AND is_default=true LIMIT 1",
                    (sp_id, s.tenant_id, s.user_id),
                ).fetchone()
                def_ch = str(ch_row["id"]) if ch_row else None
                return {
                    "proposal": _proposal_dto(prop),
                    "createdSpaceId": sp_id,
                    "defaultChannelId": def_ch,
                    "space": _space_dto(sp_row, default_channel_id=def_ch) if sp_row else None,
                    "idempotentReplay": True,
                }
            payload = dict(prop.get("payload_json") or {})
            sp_id = uuid7()
            ch_id = uuid7()
            s_row = c.execute(
                "INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name, icon, accent, description)"
                " VALUES (%s,%s,%s,%s,'space',%s,%s,%s,%s)"
                " RETURNING id, name, icon, accent, description, pinned, archived, cross_chat_recall_scope, revision, created_at, updated_at",
                (
                    sp_id,
                    s.tenant_id,
                    s.user_id,
                    s.workspace_id,
                    str(prop["title"])[:_MAX_NAME_LEN],
                    payload.get("icon"),
                    payload.get("accent"),
                    str(payload.get("description") or "")[:_MAX_DESC_LEN],
                ),
            ).fetchone()
            c.execute(
                "INSERT INTO agent.ui_channels (id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, origin_channel_id, is_default)"
                " VALUES (%s,%s,%s,%s,%s,'main','メイン',%s,true)",
                (ch_id, sp_id, s.tenant_id, s.user_id, s.workspace_id, prop["source_channel_id"]),
            )
            raw_msg_ids = payload.get("messageIds") or []
            msg_ids = [str(m) for m in raw_msg_ids if isinstance(m, str)]
            if msg_ids:
                src_rows = c.execute(
                    "SELECT id, role, content, artifact_ids_json, ui_surface_json"
                    " FROM agent.ui_messages"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id = ANY(%s::uuid[])"
                    " ORDER BY created_at ASC, id ASC",
                    (s.tenant_id, s.user_id, s.workspace_id, msg_ids),
                ).fetchall()
                for src in src_rows:
                    # Strictly copy message text/safe UI refs ONLY; NEVER copy task_id/run_id/approvals/effects.
                    c.execute(
                        "INSERT INTO agent.ui_messages"
                        " (id, space_id, channel_id, thread_id, tenant_id, owner_user_id, workspace_id, role, content,"
                        " task_id, run_id, artifact_ids_json, ui_surface_json, proposal_id)"
                        " VALUES (%s,%s,%s,NULL,%s,%s,%s,%s,%s,NULL,NULL,%s,%s,%s)",
                        (
                            uuid7(),
                            sp_id,
                            ch_id,
                            s.tenant_id,
                            s.user_id,
                            s.workspace_id,
                            src["role"],
                            src["content"],
                            Jsonb(list(src.get("artifact_ids_json") or [])),
                            Jsonb(src["ui_surface_json"]) if isinstance(src.get("ui_surface_json"), dict) else None,
                            proposal_id,
                        ),
                    )
            upd_prop = c.execute(
                "UPDATE agent.ui_space_proposals SET status='accepted', created_space_id=%s, resolved_at=now()"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s"
                " RETURNING id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at",
                (sp_id, proposal_id, s.tenant_id, s.user_id),
            ).fetchone()
            assert upd_prop is not None and s_row is not None
            return {
                "proposal": _proposal_dto(upd_prop),
                "createdSpaceId": sp_id,
                "defaultChannelId": ch_id,
                "space": _space_dto(s_row, default_channel_id=ch_id, channel_count=1),
                "idempotentReplay": False,
            }

    def dismiss_proposal(self, s: Scope, proposal_id: str) -> dict[str, Any]:
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            prop = c.execute(
                "SELECT id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at"
                " FROM agent.ui_space_proposals WHERE id=%s AND tenant_id=%s AND owner_user_id=%s AND workspace_id=%s FOR UPDATE",
                (proposal_id, s.tenant_id, s.user_id, s.workspace_id),
            ).fetchone()
            if prop is None:
                raise UiSpacesError("NOT_FOUND", 404)
            if str(prop["status"]) == "accepted":
                raise UiSpacesError("PROPOSAL_ALREADY_ACCEPTED", 409)
            if str(prop["status"]) == "dismissed":
                return _proposal_dto(prop)
            upd = c.execute(
                "UPDATE agent.ui_space_proposals SET status='dismissed', resolved_at=now()"
                " WHERE id=%s AND tenant_id=%s AND owner_user_id=%s"
                " RETURNING id, source_channel_id, idempotency_key, title, payload_json, status, created_space_id, created_at, resolved_at",
                (proposal_id, s.tenant_id, s.user_id),
            ).fetchone()
            assert upd is not None
            return _proposal_dto(upd)

    def list_activity(self, s: Scope, *, filter_kind: str = "all", limit: int = 100) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))
        eval_now = _now_utc()
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            origin_rows = c.execute(
                "SELECT DISTINCT ON (m.task_id) m.task_id, m.space_id, m.channel_id, m.thread_id, sp.kind AS space_kind"
                " FROM agent.ui_messages m"
                " JOIN agent.ui_channels ch ON ch.id=m.channel_id"
                " JOIN agent.ui_spaces sp ON sp.id=m.space_id"
                " WHERE m.tenant_id=%s AND m.owner_user_id=%s AND m.workspace_id=%s AND m.task_id IS NOT NULL"
                " AND sp.deleted_at IS NULL AND ch.deleted_at IS NULL"
                " ORDER BY m.task_id, m.created_at DESC",
                (s.tenant_id, s.user_id, s.workspace_id),
            ).fetchall()
            origin_by_task = {
                str(r["task_id"]): _origin_from_space_kind(
                    str(r["space_kind"]) if r.get("space_kind") else None,
                    str(r["space_id"]) if r.get("space_id") else None,
                    str(r["channel_id"]) if r.get("channel_id") else None,
                    str(r["thread_id"]) if r.get("thread_id") else None,
                )
                for r in origin_rows
            }

            unknown_rows = c.execute(
                "SELECT ti.task_id, count(*) AS cnt FROM agent.tool_intents ti"
                " JOIN agent.tasks t ON t.tenant_id=ti.tenant_id AND t.id=ti.task_id"
                " WHERE ti.tenant_id=%s AND t.owner_user_id=%s AND t.workspace_id=%s"
                " AND ti.status_code IN ('UNKNOWN','SENDING') GROUP BY ti.task_id",
                (s.tenant_id, s.user_id, s.workspace_id),
            ).fetchall()
            unknown_tasks = {str(r["task_id"]): int(r["cnt"]) for r in unknown_rows}

            task_rows = c.execute(
                "SELECT t.id, t.status_code, t.profile_code, t.goal_revision, t.active_run_id, t.deadline_at,"
                " t.created_at, t.updated_at, r.status_code AS run_state, r.lease_expires_at, r.error_code,"
                " r.started_at, r.ended_at, gr.goal_text"
                " FROM agent.tasks t"
                " LEFT JOIN agent.runs r ON r.tenant_id=t.tenant_id AND r.id=t.active_run_id"
                " LEFT JOIN agent.task_goal_revisions gr ON gr.tenant_id=t.tenant_id AND gr.task_id=t.id AND gr.revision=t.goal_revision"
                " WHERE t.tenant_id=%s AND t.owner_user_id=%s AND t.workspace_id=%s"
                " ORDER BY t.updated_at DESC LIMIT %s",
                (s.tenant_id, s.user_id, s.workspace_id, bounded),
            ).fetchall()

            approval_rows = c.execute(
                "SELECT a.id, a.task_id, a.run_id, a.tool_key, a.safe_summary, a.decision_code,"
                " a.goal_revision, a.expires_at, a.requested_at, a.decided_at, a.record_version,"
                " t.goal_revision AS task_goal_revision"
                " FROM agent.approval_records a"
                " JOIN agent.tasks t ON t.tenant_id=a.tenant_id AND t.id=a.task_id"
                " WHERE a.tenant_id=%s AND a.owner_user_id=%s AND t.workspace_id=%s"
                " ORDER BY a.requested_at DESC LIMIT %s",
                (s.tenant_id, s.user_id, s.workspace_id, bounded),
            ).fetchall()

            watch_rows = c.execute(
                "SELECT watch_id, timezone_id, local_hour, local_minute, start_utc, max_occurrences,"
                " revision, active, created_at, target_url, source_config_json, profile_code, auto_dispatch_enabled, updated_at"
                " FROM agent.automation_watches"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " ORDER BY created_at DESC LIMIT %s",
                (s.tenant_id, s.user_id, s.workspace_id, bounded),
            ).fetchall()

        return _project_activity_items(
            s=s,
            filter_kind=filter_kind,
            eval_now=eval_now,
            task_rows=task_rows,
            approval_rows=approval_rows,
            watch_rows=watch_rows,
            origin_by_task=origin_by_task,
            unknown_tasks=unknown_tasks,
            limit=bounded,
        )

    def list_artifacts(
        self, s: Scope, *, scope_kind: str | None = None, scope_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 200))
        with self._begin_owner_tx(s) as c:
            self._set_owner(c, s)
            msg_where = [
                "m.tenant_id=%s",
                "m.owner_user_id=%s",
                "m.workspace_id=%s",
                "sp.deleted_at IS NULL",
                "ch.deleted_at IS NULL",
            ]
            msg_params: list[Any] = [s.tenant_id, s.user_id, s.workspace_id]
            if scope_kind is not None and scope_id is not None:
                self._verify_scope_target(c, s, scope_kind, scope_id)
                col = {
                    "personal_chat": "m.space_id",
                    "space": "m.space_id",
                    "channel": "m.channel_id",
                    "thread": "m.thread_id",
                }[scope_kind]
                msg_where.append(f"{col}=%s")
                msg_params.append(scope_id)

            msg_rows = c.execute(
                "SELECT m.id, m.space_id, m.channel_id, m.thread_id, m.task_id, m.artifact_ids_json, sp.kind AS space_kind"
                " FROM agent.ui_messages m"
                " JOIN agent.ui_channels ch ON ch.id=m.channel_id"
                " JOIN agent.ui_spaces sp ON sp.id=m.space_id"
                f" WHERE {' AND '.join(msg_where)}",
                tuple(msg_params),
            ).fetchall()

            linked_artifact_ids: set[str] = set()
            linked_task_ids: set[str] = set()
            origin_by_artifact: dict[str, dict[str, Any]] = {}
            origin_by_task: dict[str, dict[str, Any]] = {}
            for mr in msg_rows:
                origin = {
                    **_origin_from_space_kind(
                        str(mr["space_kind"]),
                        str(mr["space_id"]),
                        str(mr["channel_id"]),
                        str(mr["thread_id"]) if mr.get("thread_id") else None,
                    ),
                    "messageId": str(mr["id"]),
                }
                if mr.get("task_id"):
                    tid = str(mr["task_id"])
                    linked_task_ids.add(tid)
                    origin_by_task.setdefault(tid, origin)
                for aid in mr.get("artifact_ids_json") or []:
                    if isinstance(aid, str):
                        try:
                            norm_aid = str(uuid.UUID(aid)).lower()
                        except ValueError:
                            continue
                        linked_artifact_ids.add(norm_aid)
                        origin_by_artifact.setdefault(norm_aid, origin)

            if scope_kind is not None and not linked_artifact_ids and not linked_task_ids:
                return []

            items: list[dict[str, Any]] = []
            art_id_list = sorted(linked_artifact_ids)
            task_id_list = sorted(linked_task_ids)

            if scope_kind is None:
                gen_rows = c.execute(
                    "SELECT id, task_id, run_id, format, mime_type, file_name, byte_length, status, created_at, expires_at"
                    " FROM agent.generated_artifacts"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " ORDER BY created_at DESC LIMIT %s",
                    (s.tenant_id, s.user_id, s.workspace_id, bounded),
                ).fetchall()
            else:
                gen_rows = c.execute(
                    "SELECT id, task_id, run_id, format, mime_type, file_name, byte_length, status, created_at, expires_at"
                    " FROM agent.generated_artifacts"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND (id = ANY(%s::uuid[]) OR (task_id IS NOT NULL AND task_id = ANY(%s::uuid[])))"
                    " ORDER BY created_at DESC LIMIT %s",
                    (s.tenant_id, s.user_id, s.workspace_id, art_id_list, task_id_list, bounded),
                ).fetchall()
            for r in gen_rows:
                aid = str(r["id"])
                task_id_val = str(r["task_id"]) if r.get("task_id") else None
                origin = (
                    origin_by_artifact.get(aid)
                    or (origin_by_task.get(task_id_val) if task_id_val else None)
                    or {
                        "spaceId": None,
                        "channelId": None,
                        "chatId": None,
                        "threadId": None,
                        "messageId": None,
                    }
                )
                items.append(
                    {
                        "id": aid,
                        "artifactKind": "generated",
                        "title": str(r["file_name"]),
                        "format": str(r["format"]),
                        "mimeType": str(r["mime_type"]),
                        "byteLength": int(r["byte_length"]),
                        "status": str(r["status"]),
                        "taskId": task_id_val,
                        "runId": str(r["run_id"]) if r.get("run_id") else None,
                        "createdAt": _iso(r["created_at"]),
                        "expiresAt": _iso_opt(r.get("expires_at")),
                        **origin,
                    }
                )

            if scope_kind is None or art_id_list:
                if scope_kind is None:
                    mmi_rows = c.execute(
                        "SELECT id, original_filename, declared_media_type, detected_format, byte_length, quarantine_state, created_at, expires_at"
                        " FROM agent.mmi_artifacts"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        " ORDER BY created_at DESC LIMIT %s",
                        (s.tenant_id, s.user_id, s.workspace_id, bounded),
                    ).fetchall()
                else:
                    mmi_rows = c.execute(
                        "SELECT id, original_filename, declared_media_type, detected_format, byte_length, quarantine_state, created_at, expires_at"
                        " FROM agent.mmi_artifacts"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        " AND id = ANY(%s::uuid[])"
                        " ORDER BY created_at DESC LIMIT %s",
                        (s.tenant_id, s.user_id, s.workspace_id, art_id_list, bounded),
                    ).fetchall()
                for r in mmi_rows:
                    aid = str(r["id"])
                    origin = origin_by_artifact.get(aid) or {
                        "spaceId": None,
                        "channelId": None,
                        "chatId": None,
                        "threadId": None,
                        "messageId": None,
                    }
                    items.append(
                        {
                            "id": aid,
                            "artifactKind": "mmi",
                            "title": str(r["original_filename"]),
                            "format": str(r["detected_format"]),
                            "mimeType": str(r["declared_media_type"]),
                            "byteLength": int(r["byte_length"]),
                            "status": str(r["quarantine_state"]),
                            "taskId": None,
                            "runId": None,
                            "createdAt": _iso(r["created_at"]),
                            "expiresAt": _iso_opt(r.get("expires_at")),
                            **origin,
                        }
                    )

                if scope_kind is None:
                    wex_rows = c.execute(
                        "SELECT id, provenance_kind, source_kind, base_url, status_code, content_type, byte_length, created_at"
                        " FROM agent.web_extraction_artifacts"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        " ORDER BY created_at DESC LIMIT %s",
                        (s.tenant_id, s.user_id, s.workspace_id, bounded),
                    ).fetchall()
                else:
                    wex_rows = c.execute(
                        "SELECT id, provenance_kind, source_kind, base_url, status_code, content_type, byte_length, created_at"
                        " FROM agent.web_extraction_artifacts"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        " AND id = ANY(%s::uuid[])"
                        " ORDER BY created_at DESC LIMIT %s",
                        (s.tenant_id, s.user_id, s.workspace_id, art_id_list, bounded),
                    ).fetchall()
                for r in wex_rows:
                    aid = str(r["id"])
                    origin = origin_by_artifact.get(aid) or {
                        "spaceId": None,
                        "channelId": None,
                        "chatId": None,
                        "threadId": None,
                        "messageId": None,
                    }
                    items.append(
                        {
                            "id": aid,
                            "artifactKind": "web_extraction",
                            "title": redact_source_url(str(r["base_url"])) or "web-snapshot",
                            "format": str(r["source_kind"]),
                            "mimeType": str(r["content_type"]),
                            "byteLength": int(r["byte_length"]),
                            "status": str(r["provenance_kind"]),
                            "taskId": None,
                            "runId": None,
                            "createdAt": _iso(r["created_at"]),
                            "expiresAt": None,
                            **origin,
                        }
                    )

            items.sort(key=lambda x: str(x["createdAt"]), reverse=True)
            return items[:bounded]


def _project_activity_items(
    *,
    s: Scope,
    filter_kind: str,
    eval_now: datetime,
    task_rows: list[dict[str, Any]],
    approval_rows: list[dict[str, Any]],
    watch_rows: list[dict[str, Any]],
    origin_by_task: dict[str, dict[str, str | None]],
    unknown_tasks: dict[str, int],
    limit: int,
) -> dict[str, Any]:
    pending_approvals_count = 0
    running_runs_count = 0
    active_watches_count = 0

    run_items: list[dict[str, Any]] = []
    for t in task_rows:
        tid = str(t["id"])
        run_state = str(t.get("run_state") or t["status_code"])
        unknown_cnt = unknown_tasks.get(tid, 0)
        reconciliation_required = (
            unknown_cnt > 0
            or run_state == "WAITING_RECONCILIATION"
            or str(t["status_code"]) == "WAITING_RECONCILIATION"
        )
        effective_status = (
            "WAITING_RECONCILIATION" if reconciliation_required and run_state in _COMPLETED_RUN_STATES else run_state
        )
        lease_exp = t.get("lease_expires_at")
        stale = bool(
            effective_status in ("CLAIMED", "RUNNING")
            and isinstance(lease_exp, datetime)
            and lease_exp.astimezone(UTC) < eval_now
        )
        deadline_at = t.get("deadline_at")
        err_code = str(t.get("error_code") or "")
        timed_out = bool(
            effective_status == "EXPIRED"
            or "TIMEOUT" in err_code.upper()
            or (
                effective_status in _ACTIVE_RUN_STATES
                and isinstance(deadline_at, datetime)
                and deadline_at.astimezone(UTC) < eval_now
            )
        )
        is_running = effective_status in _ACTIVE_RUN_STATES or reconciliation_required
        if is_running:
            running_runs_count += 1
        origin = origin_by_task.get(tid) or {"spaceId": None, "channelId": None, "chatId": None, "threadId": None}
        goal_text = redact_secrets(str(t.get("goal_text") or "")).strip()
        run_items.append(
            {
                "id": str(t.get("active_run_id") or tid),
                "kind": "run",
                "taskId": tid,
                "runId": str(t["active_run_id"]) if t.get("active_run_id") else None,
                "title": " ".join(goal_text.split())[:160] or f"Task {tid[:8]}",
                "status": effective_status,
                "taskState": str(t["status_code"]),
                "profile": str(t.get("profile_code") or "default"),
                "reconciliationRequired": reconciliation_required,
                "unknownEffectCount": unknown_cnt,
                "stale": stale,
                "timedOut": timed_out,
                "errorCode": err_code or None,
                "createdAt": _iso(t["created_at"]),
                "updatedAt": _iso(t["updated_at"]),
                **origin,
            }
        )

    approval_items: list[dict[str, Any]] = []
    for a in approval_rows:
        tid = str(a["task_id"])
        decision = str(a["decision_code"])
        exp_at = a.get("expires_at")
        expired = bool(decision == "EXPIRED" or (isinstance(exp_at, datetime) and exp_at.astimezone(UTC) < eval_now))
        stale_goal = bool(int(a["goal_revision"]) != int(a["task_goal_revision"]))
        if decision == "PENDING" and not expired and not stale_goal:
            pending_approvals_count += 1
        origin = origin_by_task.get(tid) or {"spaceId": None, "channelId": None, "chatId": None, "threadId": None}
        approval_items.append(
            {
                "id": str(a["id"]),
                "kind": "approval",
                "taskId": tid,
                "runId": str(a["run_id"]),
                "toolKey": str(a["tool_key"]),
                "title": redact_secrets(str(a.get("safe_summary") or a["tool_key"])),
                "status": "EXPIRED" if (decision == "PENDING" and expired) else decision,
                "decision": decision,
                "expired": expired,
                "staleGoal": stale_goal,
                "recordVersion": str(a["record_version"]),
                "expiresAt": _iso_opt(exp_at),
                "createdAt": _iso(a["requested_at"]),
                "updatedAt": _iso(a.get("decided_at") or a["requested_at"]),
                **origin,
            }
        )

    watch_items: list[dict[str, Any]] = []
    for w in watch_rows:
        src_cfg = dict(w.get("source_config_json") or {})
        lifecycle = str(src_cfg.get("lifecycleState") or ("active" if bool(w.get("active")) else "paused"))
        if bool(w.get("active")) and lifecycle != "retired":
            active_watches_count += 1
        watch_id = str(w["watch_id"])
        watch_items.append(
            {
                "id": watch_id,
                "kind": "watch",
                "watchId": watch_id,
                "title": redact_source_url(w.get("target_url")) or f"Watch {watch_id[:8]}",
                "status": lifecycle,
                "active": bool(w.get("active")),
                "lifecycleState": lifecycle,
                "targetUrl": redact_source_url(w.get("target_url")),
                "nextRunUtc": _compute_next_watch_iso(w, s, eval_now),
                "profile": str(w.get("profile_code") or "default"),
                "autoDispatchEnabled": bool(w.get("auto_dispatch_enabled", False)),
                "createdAt": _iso(w["created_at"]),
                "updatedAt": _iso(w.get("updated_at") or w["created_at"]),
                "spaceId": None,
                "channelId": None,
                "chatId": None,
                "threadId": None,
            }
        )

    if filter_kind == "running":
        selected = [x for x in run_items if x["status"] in _ACTIVE_RUN_STATES or x["reconciliationRequired"]]
    elif filter_kind == "watch":
        selected = watch_items
    elif filter_kind == "approval":
        selected = [x for x in approval_items if x["decision"] == "PENDING" or x["status"] == "EXPIRED"]
    elif filter_kind == "completed":
        selected = [x for x in run_items if x["status"] in _COMPLETED_RUN_STATES and not x["reconciliationRequired"]]
    else:
        selected = run_items + approval_items + watch_items

    selected.sort(key=lambda x: str(x["updatedAt"]), reverse=True)
    return {
        "schemaVersion": "1.0",
        "filter": filter_kind,
        "badgeCounts": {
            "pendingApprovals": pending_approvals_count,
            "runningRuns": running_runs_count,
            "activeWatches": active_watches_count,
        },
        "items": selected[:limit],
    }


class InMemoryUiSpacesStore:
    """In-memory store matching PostgreSQL invariants 1:1 for fast unit/API tests."""

    def __init__(self) -> None:
        self.spaces: dict[str, dict[str, Any]] = {}
        self.channels: dict[str, dict[str, Any]] = {}
        self.threads: dict[str, dict[str, Any]] = {}
        self.messages: dict[str, dict[str, Any]] = {}
        self.notes: dict[str, dict[str, Any]] = {}
        self.proposals: dict[str, dict[str, Any]] = {}
        # Authoritative tables for tests (activity & artifacts projections; never deleted by UI actions)
        self.tasks: list[dict[str, Any]] = []
        self.approval_records: list[dict[str, Any]] = []
        self.tool_intents: list[dict[str, Any]] = []
        self.watches: list[dict[str, Any]] = []
        self.artifacts: list[dict[str, Any]] = []
        self.stream_chunks: dict[str, list[dict[str, Any]]] = {}
        self._idem_msg_hashes: dict[tuple[str, str, str, str], str] = {}
        self._chunk_ts: dict[tuple[str, str, int], datetime] = {}
        self._last_chunk_ts: datetime | None = None

    def _ordered_chunks_for_run(self, rid: str) -> list[tuple[datetime, str, int, dict[str, Any]]]:
        ordered: list[tuple[datetime, str, int, dict[str, Any]]] = []
        for idx, ch in enumerate(self.stream_chunks.get(rid, [])):
            attempt_id = str(ch.get("model_attempt_id") or rid)
            seq_val = int(ch.get("seq", idx))
            raw_ts = ch.get("created_at")
            if isinstance(raw_ts, datetime):
                ts = raw_ts.astimezone(UTC)
            elif isinstance(raw_ts, str):
                ts = parse_utc_iso(raw_ts)
            else:
                key = (rid, attempt_id, seq_val)
                cached = self._chunk_ts.get(key)
                if cached is None:
                    now = _now_utc()
                    if self._last_chunk_ts is not None and now <= self._last_chunk_ts:
                        now = self._last_chunk_ts + timedelta(microseconds=1)
                    self._last_chunk_ts = now
                    self._chunk_ts[key] = now
                    cached = now
                ts = cached
            ordered.append((ts, attempt_id, seq_val, ch))
        ordered.sort(key=lambda item: (item[0], item[1], item[2]))
        return ordered

    @staticmethod
    def _owned(row: dict[str, Any], s: Scope) -> bool:
        return bool(
            row["tenant_id"] == s.tenant_id
            and row["owner_user_id"] == s.user_id
            and row["workspace_id"] == s.workspace_id
        )

    def _default_channel_for(self, space_id: str) -> str | None:
        for ch in self.channels.values():
            if ch["space_id"] == space_id and ch["is_default"] and ch["deleted_at"] is None:
                return str(ch["id"])
        return None

    def _verify_scope_target(self, s: Scope, scope_kind: str, scope_id: str) -> None:
        if scope_kind == "personal_chat":
            sp = self.spaces.get(scope_id)
            if sp is None or not self._owned(sp, s) or sp["kind"] != "personal" or sp["deleted_at"] is not None:
                raise UiSpacesError("NOT_FOUND", 404)
        elif scope_kind == "space":
            sp = self.spaces.get(scope_id)
            if sp is None or not self._owned(sp, s) or sp["kind"] != "space" or sp["deleted_at"] is not None:
                raise UiSpacesError("NOT_FOUND", 404)
        elif scope_kind == "channel":
            ch = self.channels.get(scope_id)
            sp = self.spaces.get(ch["space_id"]) if ch else None
            if (
                ch is None
                or sp is None
                or not self._owned(ch, s)
                or ch["deleted_at"] is not None
                or sp["deleted_at"] is not None
            ):
                raise UiSpacesError("NOT_FOUND", 404)
        elif scope_kind == "thread":
            th = self.threads.get(scope_id)
            ch = self.channels.get(th["channel_id"]) if th else None
            sp = self.spaces.get(th["space_id"]) if th else None
            if (
                th is None
                or ch is None
                or sp is None
                or not self._owned(th, s)
                or ch["deleted_at"] is not None
                or sp["deleted_at"] is not None
            ):
                raise UiSpacesError("NOT_FOUND", 404)
        else:
            raise UiSpacesError("INVALID_SCOPE_KIND", 422)

    def list_chats(self, s: Scope, *, q: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]:
        ql = q.lower() if q else None
        rows = [
            sp
            for sp in self.spaces.values()
            if self._owned(sp, s)
            and sp["kind"] == "personal"
            and sp["deleted_at"] is None
            and (include_archived or not sp["archived"])
            and (ql is None or ql in sp["name"].lower() or ql in sp["description"].lower())
        ]
        rows.sort(key=lambda r: (r["pinned"], r["updated_at"], r["created_at"]), reverse=True)
        return [_space_to_chat_dto(r, default_channel_id=self._default_channel_for(r["id"])) for r in rows]

    def create_chat(
        self,
        s: Scope,
        *,
        title: str,
        icon: str | None,
        accent: str | None,
        description: str,
        pinned: bool,
        cross_chat_recall_scope: str = DEFAULT_RECALL_SCOPE,
    ) -> dict[str, Any]:
        now = _now_utc()
        chat_id = uuid7()
        ch_id = uuid7()
        sp = {
            "id": chat_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "kind": "personal",
            "name": title,
            "icon": icon,
            "accent": accent,
            "description": description,
            "pinned": pinned,
            "archived": False,
            "cross_chat_recall_scope": cross_chat_recall_scope,
            "revision": 1,
            "deleted_at": None,
            "created_at": now,
            "updated_at": now,
        }
        ch = {
            "id": ch_id,
            "space_id": chat_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "kind": "main",
            "name": "メイン",
            "description": "",
            "origin_channel_id": None,
            "origin_message_id": None,
            "is_default": True,
            "pinned": False,
            "archived": False,
            "revision": 1,
            "deleted_at": None,
            "created_at": now,
            "updated_at": now,
        }
        self.spaces[chat_id] = sp
        self.channels[ch_id] = ch
        return _space_to_chat_dto(sp, default_channel_id=ch_id)

    def update_chat(
        self,
        s: Scope,
        chat_id: str,
        *,
        title: str | None,
        icon: str | None,
        accent: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        cross_chat_recall_scope: str | None = None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        sp = self.spaces.get(chat_id)
        if sp is None or not self._owned(sp, s) or sp["kind"] != "personal" or sp["deleted_at"] is not None:
            raise UiSpacesError("NOT_FOUND", 404)
        if expected_revision is not None and sp["revision"] != expected_revision:
            raise UiSpacesError("REVISION_CONFLICT", 409)
        if title is not None:
            sp["name"] = title
        if icon is not None:
            sp["icon"] = icon
        if accent is not None:
            sp["accent"] = accent
        if description is not None:
            sp["description"] = description
        if pinned is not None:
            sp["pinned"] = pinned
        if archived is not None:
            sp["archived"] = archived
        if cross_chat_recall_scope is not None:
            sp["cross_chat_recall_scope"] = cross_chat_recall_scope
        sp["revision"] += 1
        sp["updated_at"] = _now_utc()
        return _space_to_chat_dto(sp, default_channel_id=self._default_channel_for(chat_id))

    def delete_chat(self, s: Scope, chat_id: str) -> None:
        sp = self.spaces.get(chat_id)
        if sp is None or not self._owned(sp, s) or sp["kind"] != "personal" or sp["deleted_at"] is not None:
            raise UiSpacesError("NOT_FOUND", 404)
        now = _now_utc()
        sp["deleted_at"] = now
        sp["updated_at"] = now
        sp["revision"] += 1
        for ch in self.channels.values():
            if ch["space_id"] == chat_id and ch["deleted_at"] is None:
                ch["deleted_at"] = now
                ch["updated_at"] = now
                ch["revision"] += 1

    def list_spaces(self, s: Scope, *, q: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]:
        ql = q.lower() if q else None
        rows = [
            sp
            for sp in self.spaces.values()
            if self._owned(sp, s)
            and sp["kind"] == "space"
            and sp["deleted_at"] is None
            and (include_archived or not sp["archived"])
            and (ql is None or ql in sp["name"].lower() or ql in sp["description"].lower())
        ]
        rows.sort(key=lambda r: (r["pinned"], r["updated_at"], r["created_at"]), reverse=True)
        return [
            _space_dto(
                r,
                default_channel_id=self._default_channel_for(r["id"]),
                channel_count=sum(
                    1 for ch in self.channels.values() if ch["space_id"] == r["id"] and ch["deleted_at"] is None
                ),
            )
            for r in rows
        ]

    def create_space(
        self,
        s: Scope,
        *,
        name: str,
        icon: str | None,
        accent: str | None,
        description: str,
        pinned: bool,
        cross_chat_recall_scope: str = DEFAULT_RECALL_SCOPE,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        now = _now_utc()
        space_id = uuid7()
        ch_id = uuid7()
        sp = {
            "id": space_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "kind": "space",
            "name": name,
            "icon": icon,
            "accent": accent,
            "description": description,
            "pinned": pinned,
            "archived": False,
            "cross_chat_recall_scope": cross_chat_recall_scope,
            "revision": 1,
            "deleted_at": None,
            "created_at": now,
            "updated_at": now,
        }
        ch = {
            "id": ch_id,
            "space_id": space_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "kind": "main",
            "name": "メイン",
            "description": "",
            "origin_channel_id": None,
            "origin_message_id": None,
            "is_default": True,
            "pinned": False,
            "archived": False,
            "revision": 1,
            "deleted_at": None,
            "created_at": now,
            "updated_at": now,
        }
        self.spaces[space_id] = sp
        self.channels[ch_id] = ch
        return _space_dto(sp, default_channel_id=ch_id, channel_count=1), _channel_dto(ch)

    def update_space(
        self,
        s: Scope,
        space_id: str,
        *,
        name: str | None,
        icon: str | None,
        accent: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        cross_chat_recall_scope: str | None = None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        sp = self.spaces.get(space_id)
        if sp is None or not self._owned(sp, s) or sp["kind"] != "space" or sp["deleted_at"] is not None:
            raise UiSpacesError("NOT_FOUND", 404)
        if expected_revision is not None and sp["revision"] != expected_revision:
            raise UiSpacesError("REVISION_CONFLICT", 409)
        if name is not None:
            sp["name"] = name
        if icon is not None:
            sp["icon"] = icon
        if accent is not None:
            sp["accent"] = accent
        if description is not None:
            sp["description"] = description
        if pinned is not None:
            sp["pinned"] = pinned
        if archived is not None:
            sp["archived"] = archived
        if cross_chat_recall_scope is not None:
            sp["cross_chat_recall_scope"] = cross_chat_recall_scope
        sp["revision"] += 1
        sp["updated_at"] = _now_utc()
        cnt = sum(1 for ch in self.channels.values() if ch["space_id"] == space_id and ch["deleted_at"] is None)
        return _space_dto(sp, default_channel_id=self._default_channel_for(space_id), channel_count=cnt)

    def delete_space(self, s: Scope, space_id: str) -> None:
        sp = self.spaces.get(space_id)
        if sp is None or not self._owned(sp, s) or sp["kind"] != "space" or sp["deleted_at"] is not None:
            raise UiSpacesError("NOT_FOUND", 404)
        now = _now_utc()
        sp["deleted_at"] = now
        sp["updated_at"] = now
        sp["revision"] += 1
        for ch in self.channels.values():
            if ch["space_id"] == space_id and ch["deleted_at"] is None:
                ch["deleted_at"] = now
                ch["updated_at"] = now
                ch["revision"] += 1

    def list_channels(self, s: Scope, space_id: str, *, include_archived: bool = False) -> list[dict[str, Any]]:
        sp = self.spaces.get(space_id)
        if sp is None or not self._owned(sp, s) or sp["deleted_at"] is not None:
            raise UiSpacesError("NOT_FOUND", 404)
        rows = [
            ch
            for ch in self.channels.values()
            if ch["space_id"] == space_id
            and self._owned(ch, s)
            and ch["deleted_at"] is None
            and (include_archived or not ch["archived"])
        ]
        rows.sort(key=lambda r: (not r["is_default"], not r["pinned"], r["created_at"]))
        return [_channel_dto(r) for r in rows]

    def create_channel(
        self,
        s: Scope,
        space_id: str,
        *,
        name: str,
        description: str,
        origin_channel_id: str | None,
        origin_message_id: str | None,
        pinned: bool,
    ) -> dict[str, Any]:
        sp = self.spaces.get(space_id)
        if sp is None or not self._owned(sp, s) or sp["deleted_at"] is not None:
            raise UiSpacesError("NOT_FOUND", 404)
        if sp["kind"] != "space":
            raise UiSpacesError("PERSONAL_CHAT_SINGLE_CHANNEL", 409)
        if origin_channel_id is not None:
            oc = self.channels.get(origin_channel_id)
            if oc is None or not self._owned(oc, s) or oc["deleted_at"] is not None:
                raise UiSpacesError("NOT_FOUND", 404)
        if origin_message_id is not None:
            om = self.messages.get(origin_message_id)
            if om is None or not self._owned(om, s):
                raise UiSpacesError("NOT_FOUND", 404)
        now = _now_utc()
        ch_id = uuid7()
        ch = {
            "id": ch_id,
            "space_id": space_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "kind": "channel",
            "name": name,
            "description": description,
            "origin_channel_id": origin_channel_id,
            "origin_message_id": origin_message_id,
            "is_default": False,
            "pinned": pinned,
            "archived": False,
            "revision": 1,
            "deleted_at": None,
            "created_at": now,
            "updated_at": now,
        }
        self.channels[ch_id] = ch
        return _channel_dto(ch)

    def update_channel(
        self,
        s: Scope,
        channel_id: str,
        *,
        name: str | None,
        description: str | None,
        pinned: bool | None,
        archived: bool | None,
        deleted: bool | None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        ch = self.channels.get(channel_id)
        sp = self.spaces.get(ch["space_id"]) if ch else None
        if (
            ch is None
            or sp is None
            or not self._owned(ch, s)
            or ch["deleted_at"] is not None
            or sp["deleted_at"] is not None
        ):
            raise UiSpacesError("NOT_FOUND", 404)
        if (ch["is_default"] or ch["kind"] == "main") and (archived is True or deleted is True):
            raise UiSpacesError("DEFAULT_CHANNEL_PROTECTED", 409)
        if expected_revision is not None and ch["revision"] != expected_revision:
            raise UiSpacesError("REVISION_CONFLICT", 409)
        if name is not None:
            ch["name"] = name
        if description is not None:
            ch["description"] = description
        if pinned is not None:
            ch["pinned"] = pinned
        if archived is not None:
            ch["archived"] = archived
        if deleted is True:
            ch["deleted_at"] = _now_utc()
        ch["revision"] += 1
        ch["updated_at"] = _now_utc()
        return _channel_dto(ch)

    def ensure_channel_scope(self, s: Scope, channel_id: str) -> dict[str, Any]:
        ch = self.channels.get(channel_id)
        sp = self.spaces.get(ch["space_id"]) if ch else None
        if (
            ch is None
            or sp is None
            or not self._owned(ch, s)
            or ch["deleted_at"] is not None
            or sp["deleted_at"] is not None
        ):
            raise UiSpacesError("NOT_FOUND", 404)
        return dict(ch)

    def ensure_thread_scope(self, s: Scope, thread_id: str) -> dict[str, Any]:
        th = self.threads.get(thread_id)
        ch = self.channels.get(th["channel_id"]) if th else None
        sp = self.spaces.get(th["space_id"]) if th else None
        if (
            th is None
            or ch is None
            or sp is None
            or not self._owned(th, s)
            or ch["deleted_at"] is not None
            or sp["deleted_at"] is not None
        ):
            raise UiSpacesError("NOT_FOUND", 404)
        return dict(th)

    def find_message_by_idempotency_hash(
        self, s: Scope, channel_id: str, idempotency_key: str
    ) -> tuple[dict[str, Any], str | None] | None:
        for m in self.messages.values():
            if self._owned(m, s) and m["channel_id"] == channel_id and m.get("idempotency_key") == idempotency_key:
                stored_hash = self._idem_msg_hashes.get((s.tenant_id, s.user_id, channel_id, idempotency_key))
                return _message_dto(m), stored_hash
        return None

    def find_message_by_idempotency(self, s: Scope, channel_id: str, idempotency_key: str) -> dict[str, Any] | None:
        found = self.find_message_by_idempotency_hash(s, channel_id, idempotency_key)
        return found[0] if found is not None else None

    def verify_artifacts_owned(self, s: Scope, artifact_ids: list[str]) -> list[dict[str, str]]:
        if not artifact_ids:
            return []
        by_id: dict[str, dict[str, str]] = {}
        for art in self.artifacts:
            if not self._owned(art, s):
                continue
            aid = str(art["id"])
            if aid in artifact_ids and aid not in by_id:
                by_id[aid] = {
                    "id": aid,
                    "filename": str(art.get("original_filename") or art.get("file_name") or art.get("title") or "file"),
                    "format": str(art.get("detected_format") or art.get("format") or "bin"),
                }
        if len(by_id) != len(artifact_ids):
            raise UiSpacesError("ARTIFACT_NOT_FOUND", 404)
        return [by_id[aid] for aid in artifact_ids]

    def _reconcile_in_memory(self, s: Scope, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        finalized_runs = {
            str(r["run_id"])
            for r in rows
            if r.get("role") == "assistant"
            and r.get("run_id")
            and str(r.get("delivery_status") or "final") in ("final", "failed")
        }
        user_by_run: dict[str, dict[str, Any]] = {}
        for r in rows:
            if r.get("role") == "user" and r.get("run_id"):
                rid = str(r["run_id"])
                if rid not in finalized_runs and rid not in user_by_run:
                    user_by_run[rid] = r
        if not user_by_run:
            return []
        tasks_by_run: dict[str, dict[str, Any]] = {}
        for t in self.tasks:
            if not self._owned(t, s):
                continue
            if t.get("active_run_id"):
                tasks_by_run[str(t["active_run_id"])] = t
        active_runs: list[dict[str, Any]] = []
        for rid, u_row in user_by_run.items():
            task_row = tasks_by_run.get(rid)
            status = (
                str(task_row.get("run_state") or task_row.get("status_code") or "RUNNING")
                if task_row is not None
                else "RUNNING"
            )
            if status in _COMPLETED_RUN_STATES:
                reply_text, delivery_status = _build_terminal_reply_text(
                    status,
                    str(task_row.get("result_text"))
                    if task_row is not None and task_row.get("result_text") is not None
                    else None,
                    str(task_row.get("error_code"))
                    if task_row is not None and task_row.get("error_code") is not None
                    else None,
                )
                existing_asst = next(
                    (
                        m
                        for m in self.messages.values()
                        if self._owned(m, s) and m.get("role") == "assistant" and m.get("run_id") == rid
                    ),
                    None,
                )
                now = _now_utc()
                if existing_asst is not None:
                    if str(existing_asst.get("delivery_status") or "final") != "final":
                        existing_asst["content"] = reply_text
                        existing_asst["delivery_status"] = delivery_status
                        existing_asst["reply_to_message_id"] = u_row["id"]
                        existing_asst["updated_at"] = now
                else:
                    aid = uuid7()
                    self.messages[aid] = {
                        "id": aid,
                        "space_id": u_row["space_id"],
                        "channel_id": u_row["channel_id"],
                        "thread_id": u_row.get("thread_id"),
                        "tenant_id": s.tenant_id,
                        "owner_user_id": s.user_id,
                        "workspace_id": s.workspace_id,
                        "role": "assistant",
                        "content": reply_text,
                        "task_id": u_row.get("task_id"),
                        "run_id": rid,
                        "artifact_ids_json": [],
                        "ui_surface_json": None,
                        "proposal_id": None,
                        "idempotency_key": None,
                        "reply_to_message_id": u_row["id"],
                        "delivery_status": delivery_status,
                        "created_at": now,
                        "updated_at": now,
                    }
            else:
                ordered_chunks = self._ordered_chunks_for_run(rid)
                provisional = redact_secrets("".join(str(ch.get("text_delta", "")) for _, _, _, ch in ordered_chunks))
                chunk_ids = [f"{attempt_id}:{seq_val}" for _, attempt_id, seq_val, _ in ordered_chunks]
                next_cursor = (
                    _encode_stream_cursor(ordered_chunks[-1][0], ordered_chunks[-1][1], ordered_chunks[-1][2])
                    if ordered_chunks
                    else None
                )
                active_runs.append(
                    {
                        "runId": rid,
                        "taskId": str(u_row.get("task_id") or (task_row["id"] if task_row is not None else "")),
                        "replyToMessageId": str(u_row["id"]),
                        "status": status,
                        "provisionalContent": provisional,
                        "chunkIds": chunk_ids,
                        "nextCursor": next_cursor,
                    }
                )
        return active_runs

    def _list_scoped_messages_page_in_memory(
        self,
        s: Scope,
        *,
        predicate: Callable[[dict[str, Any]], bool],
        bounded: int,
        before_cur: tuple[datetime, str] | None,
        after_cur: tuple[datetime, str] | None,
    ) -> dict[str, Any]:
        def _slice_rows() -> tuple[list[dict[str, Any]], bool, bool]:
            all_rows = [m for m in self.messages.values() if self._owned(m, s) and predicate(m)]
            all_rows.sort(key=_msg_sort_key)
            if before_cur is not None:
                older = [r for r in all_rows if _msg_sort_key(r) < before_cur]
                more_older = len(older) > bounded
                page = older[-bounded:]
                more_newer = any(_msg_sort_key(r) >= before_cur for r in all_rows)
                return page, more_older, more_newer
            if after_cur is not None:
                newer = [r for r in all_rows if _msg_sort_key(r) > after_cur]
                more_newer = len(newer) > bounded
                page = newer[:bounded]
                more_older = any(_msg_sort_key(r) <= after_cur for r in all_rows)
                return page, more_older, more_newer
            more_older = len(all_rows) > bounded
            page = all_rows[-bounded:]
            return page, more_older, False

        page_rows, has_more_older, has_more_newer = _slice_rows()
        active_runs = self._reconcile_in_memory(s, page_rows)
        page_rows, has_more_older, has_more_newer = _slice_rows()
        items = [_message_dto(r) for r in page_rows]
        page_info = _build_page_info(
            bounded=bounded,
            page_rows=page_rows,
            has_more_older=has_more_older,
            has_more_newer=has_more_newer,
        )
        return {"items": items, "activeRuns": active_runs, "pageInfo": page_info}

    def list_channel_messages_view(
        self,
        s: Scope,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        bounded, before_cur, after_cur = _resolve_message_page_params(limit=limit, before=before, after=after)
        self.ensure_channel_scope(s, channel_id)
        return self._list_scoped_messages_page_in_memory(
            s,
            predicate=lambda m: m["channel_id"] == channel_id and m["thread_id"] is None,
            bounded=bounded,
            before_cur=before_cur,
            after_cur=after_cur,
        )

    def list_channel_messages(
        self,
        s: Scope,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> list[dict[str, Any]]:
        return list(self.list_channel_messages_view(s, channel_id, limit=limit, before=before, after=after)["items"])

    def create_message(
        self,
        s: Scope,
        *,
        channel_id: str,
        thread_id: str | None,
        role: str,
        content: str,
        artifact_ids: list[str],
        ui_surface: dict[str, Any] | None,
        idempotency_key: str | None,
        task_id: str | None = None,
        run_id: str | None = None,
        reply_to_message_id: str | None = None,
        delivery_status: str = "final",
        dispatch_task: bool = False,
        profile: str = "default",
        selected_model: str | None = None,
        request_hash: str | None = None,
        referenced_channel_ids: list[str] | None = None,
        referenced_message_ids: list[str] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        _validate_dispatch_profile(dispatch_task=dispatch_task, profile=profile)
        ref_ch_ids = list(referenced_channel_ids or [])
        ref_msg_ids = list(referenced_message_ids or [])
        eff_hash = request_hash or _canonical_message_request_sha256(
            thread_id=thread_id,
            role=role,
            content=content,
            artifact_ids=artifact_ids,
            ui_surface=ui_surface,
            dispatch_task=dispatch_task,
            profile=profile,
            selected_model=selected_model,
            referenced_channel_ids=ref_ch_ids,
            referenced_message_ids=ref_msg_ids,
        )
        ch = self.ensure_channel_scope(s, channel_id)
        if thread_id is not None:
            th = self.ensure_thread_scope(s, thread_id)
            if th["channel_id"] != channel_id:
                raise UiSpacesError("NOT_FOUND", 404)
        if idempotency_key is not None:
            for existing in self.messages.values():
                if (
                    existing["tenant_id"] == s.tenant_id
                    and existing["owner_user_id"] == s.user_id
                    and existing["channel_id"] == channel_id
                    and existing.get("idempotency_key") == idempotency_key
                ):
                    existing_dto = _message_dto(existing)
                    stored_hash = self._idem_msg_hashes.get((s.tenant_id, s.user_id, channel_id, idempotency_key))
                    if not _message_dto_matches_request(
                        existing_dto,
                        thread_id=thread_id,
                        role=role,
                        content=content,
                        artifact_ids=artifact_ids,
                        ui_surface=ui_surface,
                    ) or (stored_hash is not None and stored_hash != eff_hash):
                        raise UiSpacesError("IDEMPOTENCY_KEY_REUSED", 409)
                    return existing_dto, True
        self.verify_artifacts_owned(s, artifact_ids)
        now = _now_utc()
        msg_id = uuid7()
        row = {
            "id": msg_id,
            "space_id": ch["space_id"],
            "channel_id": channel_id,
            "thread_id": thread_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "role": role,
            "content": content,
            "task_id": task_id,
            "run_id": run_id,
            "artifact_ids_json": list(artifact_ids),
            "referenced_channel_ids_json": list(ref_ch_ids),
            "referenced_message_ids_json": list(ref_msg_ids),
            "ui_surface_json": ui_surface,
            "proposal_id": None,
            "idempotency_key": idempotency_key,
            "reply_to_message_id": reply_to_message_id,
            "delivery_status": delivery_status,
            "created_at": now,
            "updated_at": now,
        }
        self.messages[msg_id] = row
        if idempotency_key is not None:
            self._idem_msg_hashes[(s.tenant_id, s.user_id, channel_id, idempotency_key)] = eff_hash
        if ref_ch_ids or ref_msg_ids:
            self.resolve_direct_chat_references(
                s, referenced_channel_ids=ref_ch_ids, referenced_message_ids=ref_msg_ids
            )
        self.spaces[ch["space_id"]]["updated_at"] = now
        self.channels[channel_id]["updated_at"] = now
        return _message_dto(row), False

    def resolve_direct_chat_references(
        self,
        s: Scope,
        *,
        referenced_channel_ids: list[str],
        referenced_message_ids: list[str],
    ) -> list[dict[str, Any]]:
        refs: list[dict[str, Any]] = []
        seen_channels: set[str] = set()
        for ch_id in referenced_channel_ids:
            if ch_id in seen_channels:
                continue
            seen_channels.add(ch_id)
            ch = self.channels.get(ch_id)
            sp = self.spaces.get(ch["space_id"]) if ch is not None else None
            if (
                ch is None
                or sp is None
                or ch["tenant_id"] != s.tenant_id
                or ch["owner_user_id"] != s.user_id
                or ch["workspace_id"] != s.workspace_id
                or ch.get("deleted_at") is not None
                or sp.get("deleted_at") is not None
            ):
                raise UiSpacesError("REFERENCED_CHAT_NOT_FOUND", 404)
            msgs = sorted(
                (
                    m
                    for m in self.messages.values()
                    if m["tenant_id"] == s.tenant_id
                    and m["owner_user_id"] == s.user_id
                    and m["workspace_id"] == s.workspace_id
                    and m["channel_id"] == ch_id
                    and m.get("thread_id") is None
                    and m["role"] in ("user", "assistant")
                    and m.get("delivery_status", "final") == "final"
                ),
                key=lambda x: (x["created_at"], x["id"]),
            )
            refs.append({"channelId": ch_id, "label": f"{sp['name']} / {ch['name']}", "messages": msgs})

        if referenced_message_ids:
            by_channel: dict[str, dict[str, Any]] = {}
            for mid in referenced_message_ids:
                m = self.messages.get(mid)
                ch = self.channels.get(m["channel_id"]) if m is not None else None
                sp = self.spaces.get(m["space_id"]) if m is not None else None
                if (
                    m is None
                    or ch is None
                    or sp is None
                    or m["tenant_id"] != s.tenant_id
                    or m["owner_user_id"] != s.user_id
                    or m["workspace_id"] != s.workspace_id
                    or ch.get("deleted_at") is not None
                    or sp.get("deleted_at") is not None
                ):
                    raise UiSpacesError("REFERENCED_MESSAGE_NOT_FOUND", 404)
                cid = str(m["channel_id"])
                if cid not in by_channel:
                    by_channel[cid] = {
                        "channelId": cid,
                        "label": f"{sp['name']} / {ch['name']}",
                        "messages": [],
                    }
                by_channel[cid]["messages"].append({"id": str(m["id"]), "role": m["role"], "content": m["content"]})
            refs.extend(by_channel.values())
        return refs

    def search_chats(
        self,
        s: Scope,
        *,
        query: str,
        space_id: str | None = None,
        exclude_channel_id: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for m in self.messages.values():
            if (
                m["tenant_id"] != s.tenant_id
                or m["owner_user_id"] != s.user_id
                or m["workspace_id"] != s.workspace_id
                or m["role"] not in ("user", "assistant")
                or m.get("delivery_status", "final") != "final"
            ):
                continue
            if space_id and m["space_id"] != space_id:
                continue
            if exclude_channel_id and m["channel_id"] == exclude_channel_id:
                continue
            ch = self.channels.get(m["channel_id"])
            sp = self.spaces.get(m["space_id"])
            if ch is None or sp is None or ch.get("deleted_at") is not None or sp.get("deleted_at") is not None:
                continue
            rows.append(
                {
                    "channel_id": m["channel_id"],
                    "space_id": m["space_id"],
                    "space_title": sp["name"],
                    "channel_title": ch["name"],
                    "source_message_id": m["id"],
                    "role": m["role"],
                    "chunk_text": m["content"],
                    "created_at": m["created_at"],
                }
            )
        ranked = rank_indirect_recall_chunks(
            query, rows, top_k=max(1, min(20, limit)), min_score=0.05, max_tokens=8_000
        )
        return [
            {
                "channelId": item.channel_id,
                "spaceId": item.space_id,
                "spaceTitle": item.space_title,
                "channelTitle": item.channel_title,
                "messageId": item.source_message_id,
                "role": item.role,
                "excerpt": item.chunk_text,
                "score": item.score,
                "createdAt": item.created_at,
            }
            for item in ranked
        ]

    def list_threads(self, s: Scope, channel_id: str) -> list[dict[str, Any]]:
        self.ensure_channel_scope(s, channel_id)
        rows = [th for th in self.threads.values() if self._owned(th, s) and th["channel_id"] == channel_id]
        rows.sort(key=lambda r: (r["created_at"], r["id"]))
        return [_thread_dto(r) for r in rows]

    def create_thread(self, s: Scope, channel_id: str, *, title: str, origin_message_id: str | None) -> dict[str, Any]:
        ch = self.ensure_channel_scope(s, channel_id)
        if origin_message_id is not None:
            om = self.messages.get(origin_message_id)
            if om is None or not self._owned(om, s) or om["channel_id"] != channel_id:
                raise UiSpacesError("NOT_FOUND", 404)
        now = _now_utc()
        tid = uuid7()
        th = {
            "id": tid,
            "space_id": ch["space_id"],
            "channel_id": channel_id,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "origin_message_id": origin_message_id,
            "title": title,
            "revision": 1,
            "created_at": now,
            "updated_at": now,
        }
        self.threads[tid] = th
        return _thread_dto(th)

    def list_thread_messages_view(
        self,
        s: Scope,
        thread_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        bounded, before_cur, after_cur = _resolve_message_page_params(limit=limit, before=before, after=after)
        self.ensure_thread_scope(s, thread_id)
        return self._list_scoped_messages_page_in_memory(
            s,
            predicate=lambda m: m["thread_id"] == thread_id,
            bounded=bounded,
            before_cur=before_cur,
            after_cur=after_cur,
        )

    def list_thread_messages(
        self,
        s: Scope,
        thread_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> list[dict[str, Any]]:
        return list(self.list_thread_messages_view(s, thread_id, limit=limit, before=before, after=after)["items"])

    def poll_channel_stream(
        self,
        s: Scope,
        channel_id: str,
        *,
        thread_id: str | None = None,
        task_id: str | None = None,
        after_seq: int = 0,
        after_cursor: str | None = None,
    ) -> dict[str, Any]:
        decoded_cursor: tuple[datetime, str, int] | None = None
        if after_cursor is not None and after_cursor.strip():
            decoded_cursor = _decode_stream_cursor(after_cursor)
        self.ensure_channel_scope(s, channel_id)
        if thread_id is not None:
            th = self.ensure_thread_scope(s, thread_id)
            if th["channel_id"] != channel_id:
                raise UiSpacesError("NOT_FOUND", 404)
        user_rows = [
            m
            for m in self.messages.values()
            if self._owned(m, s)
            and m["channel_id"] == channel_id
            and (m.get("thread_id") is None if thread_id is None else m.get("thread_id") == thread_id)
            and m.get("role") == "user"
            and m.get("run_id")
            and (task_id is None or m.get("task_id") == task_id)
        ]
        user_rows.sort(key=lambda r: (r["created_at"], r["id"]))
        if not user_rows:
            return {"deltas": [], "states": {}, "finals": [], "hasActive": False}
        run_ids = [str(r["run_id"]) for r in user_rows if r.get("run_id")]
        existing_asst = [
            m
            for m in self.messages.values()
            if self._owned(m, s) and m.get("role") == "assistant" and m.get("run_id") in run_ids
        ]
        self._reconcile_in_memory(s, [*user_rows, *existing_asst])
        user_by_run = {str(r["run_id"]): r for r in user_rows if r.get("run_id")}
        tasks_by_run = {
            str(t["active_run_id"]): t
            for t in self.tasks
            if self._owned(t, s) and t.get("active_run_id") in user_by_run
        }
        states: dict[str, dict[str, Any]] = {}
        for rid, u_row in user_by_run.items():
            t = tasks_by_run.get(rid)
            states[rid] = {
                "runId": rid,
                "taskId": str(u_row.get("task_id") or (t["id"] if t else "")),
                "state": str(t.get("run_state") or t.get("status_code") or "RUNNING") if t else "RUNNING",
            }
        all_chunks: list[tuple[datetime, str, int, str, dict[str, Any]]] = []
        for rid in sorted(set(run_ids)):
            for ts, attempt_id, seq_val, ch in self._ordered_chunks_for_run(rid):
                all_chunks.append((ts, attempt_id, seq_val, rid, ch))
        all_chunks.sort(key=lambda item: (item[0], item[1], item[2]))

        deltas: list[dict[str, Any]] = []
        for ts, attempt_id, seq_val, rid, ch in all_chunks:
            if decoded_cursor is not None:
                if (ts, attempt_id, seq_val) <= decoded_cursor:
                    continue
            elif after_seq > 0 and seq_val <= after_seq:
                continue
            u_row = user_by_run[rid]
            deltas.append(
                {
                    "runId": rid,
                    "taskId": str(u_row["task_id"]) if u_row.get("task_id") else None,
                    "replyToMessageId": str(u_row["id"]),
                    "chunkId": f"{attempt_id}:{seq_val}",
                    "cursor": _encode_stream_cursor(ts, attempt_id, seq_val),
                    "seq": seq_val,
                    "delta": redact_secrets(str(ch.get("text_delta", ""))),
                }
            )
        final_rows = [
            m
            for m in self.messages.values()
            if self._owned(m, s)
            and m.get("role") == "assistant"
            and m.get("run_id") in run_ids
            and str(m.get("delivery_status") or "final") in ("final", "failed")
        ]
        final_rows.sort(key=lambda r: (r["created_at"], r["id"]))
        finals = [_message_dto(r) for r in final_rows]
        final_run_ids = {f["runId"] for f in finals if f.get("runId")}
        has_active = any(
            (st["state"] not in _COMPLETED_RUN_STATES) or (rid not in final_run_ids) for rid, st in states.items()
        )
        return {"deltas": deltas, "states": states, "finals": finals, "hasActive": has_active}

    def list_notes(
        self, s: Scope, *, scope_kind: str | None, scope_id: str | None, q: str | None = None
    ) -> list[dict[str, Any]]:
        if scope_kind is not None and scope_id is not None:
            self._verify_scope_target(s, scope_kind, scope_id)
        ql = q.lower() if q else None
        rows = [
            n
            for n in self.notes.values()
            if self._owned(n, s)
            and (scope_kind is None or (n["scope_kind"] == scope_kind and n["scope_id"] == scope_id))
            and (ql is None or ql in n["title"].lower() or ql in n["body"].lower())
        ]
        rows.sort(key=lambda r: (r["updated_at"], r["created_at"]), reverse=True)
        return [_note_dto(r) for r in rows]

    def create_note(
        self,
        s: Scope,
        *,
        scope_kind: str,
        scope_id: str,
        source_message_id: str | None,
        title: str,
        body: str,
        share_scope: str,
    ) -> dict[str, Any]:
        self._verify_scope_target(s, scope_kind, scope_id)
        if source_message_id is not None:
            om = self.messages.get(source_message_id)
            if om is None or not self._owned(om, s):
                raise UiSpacesError("NOT_FOUND", 404)
        now = _now_utc()
        nid = uuid7()
        note = {
            "id": nid,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "scope_kind": scope_kind,
            "scope_id": scope_id,
            "source_message_id": source_message_id,
            "title": title,
            "body": body,
            "share_scope": share_scope,
            "revision": 1,
            "created_at": now,
            "updated_at": now,
        }
        self.notes[nid] = note
        return _note_dto(note)

    def update_note(
        self,
        s: Scope,
        note_id: str,
        *,
        title: str | None,
        body: str | None,
        share_scope: str | None,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        n = self.notes.get(note_id)
        if n is None or not self._owned(n, s):
            raise UiSpacesError("NOT_FOUND", 404)
        if expected_revision is not None and n["revision"] != expected_revision:
            raise UiSpacesError("REVISION_CONFLICT", 409)
        if title is not None:
            n["title"] = title
        if body is not None:
            n["body"] = body
        if share_scope is not None:
            n["share_scope"] = share_scope
        n["revision"] += 1
        n["updated_at"] = _now_utc()
        return _note_dto(n)

    def delete_note(self, s: Scope, note_id: str) -> None:
        n = self.notes.get(note_id)
        if n is None or not self._owned(n, s):
            raise UiSpacesError("NOT_FOUND", 404)
        del self.notes[note_id]

    def create_proposal(
        self,
        s: Scope,
        channel_id: str,
        *,
        idempotency_key: str,
        title: str,
        payload: dict[str, Any],
        message_ids: list[str],
    ) -> tuple[dict[str, Any], bool]:
        self.ensure_channel_scope(s, channel_id)
        for mid in message_ids:
            om = self.messages.get(mid)
            if om is None or not self._owned(om, s) or om["channel_id"] != channel_id:
                raise UiSpacesError("NOT_FOUND", 404)
        for existing in self.proposals.values():
            if (
                existing["tenant_id"] == s.tenant_id
                and existing["owner_user_id"] == s.user_id
                and existing["idempotency_key"] == idempotency_key
            ):
                if (
                    existing["source_channel_id"] != channel_id
                    or existing["title"] != title
                    or dict(existing.get("payload_json") or {}) != payload
                ):
                    raise UiSpacesError("IDEMPOTENCY_KEY_REUSED", 409)
                return _proposal_dto(existing), True
        pid = uuid7()
        row = {
            "id": pid,
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "source_channel_id": channel_id,
            "idempotency_key": idempotency_key,
            "title": title,
            "payload_json": payload,
            "status": "pending",
            "created_space_id": None,
            "created_at": _now_utc(),
            "resolved_at": None,
        }
        self.proposals[pid] = row
        return _proposal_dto(row), False

    def accept_proposal(self, s: Scope, proposal_id: str) -> dict[str, Any]:
        prop = self.proposals.get(proposal_id)
        if prop is None or not self._owned(prop, s):
            raise UiSpacesError("NOT_FOUND", 404)
        if prop["status"] == "dismissed":
            raise UiSpacesError("PROPOSAL_ALREADY_DISMISSED", 409)
        if prop["status"] == "accepted" and prop.get("created_space_id"):
            sp_id = str(prop["created_space_id"])
            sp = self.spaces.get(sp_id)
            def_ch = self._default_channel_for(sp_id)
            return {
                "proposal": _proposal_dto(prop),
                "createdSpaceId": sp_id,
                "defaultChannelId": def_ch,
                "space": _space_dto(sp, default_channel_id=def_ch) if sp else None,
                "idempotentReplay": True,
            }
        payload = dict(prop.get("payload_json") or {})
        space_dto, ch_dto = self.create_space(
            s,
            name=str(prop["title"])[:_MAX_NAME_LEN],
            icon=payload.get("icon"),
            accent=payload.get("accent"),
            description=str(payload.get("description") or "")[:_MAX_DESC_LEN],
            pinned=False,
        )
        sp_id = str(space_dto["id"])
        ch_id = str(ch_dto["id"])
        self.channels[ch_id]["origin_channel_id"] = prop["source_channel_id"]
        raw_msg_ids = payload.get("messageIds") or []
        src_msgs = [
            self.messages[mid]
            for mid in raw_msg_ids
            if isinstance(mid, str) and mid in self.messages and self._owned(self.messages[mid], s)
        ]
        src_msgs.sort(key=lambda r: (r["created_at"], r["id"]))
        now = _now_utc()
        for src in src_msgs:
            # Copy ONLY message content & safe UI refs; NEVER copy task_id/run_id/approvals/effects.
            cid = uuid7()
            self.messages[cid] = {
                "id": cid,
                "space_id": sp_id,
                "channel_id": ch_id,
                "thread_id": None,
                "tenant_id": s.tenant_id,
                "owner_user_id": s.user_id,
                "workspace_id": s.workspace_id,
                "role": src["role"],
                "content": src["content"],
                "task_id": None,
                "run_id": None,
                "artifact_ids_json": list(src.get("artifact_ids_json") or []),
                "ui_surface_json": src.get("ui_surface_json"),
                "proposal_id": proposal_id,
                "idempotency_key": None,
                "created_at": now,
            }
        prop["status"] = "accepted"
        prop["created_space_id"] = sp_id
        prop["resolved_at"] = now
        return {
            "proposal": _proposal_dto(prop),
            "createdSpaceId": sp_id,
            "defaultChannelId": ch_id,
            "space": space_dto,
            "idempotentReplay": False,
        }

    def dismiss_proposal(self, s: Scope, proposal_id: str) -> dict[str, Any]:
        prop = self.proposals.get(proposal_id)
        if prop is None or not self._owned(prop, s):
            raise UiSpacesError("NOT_FOUND", 404)
        if prop["status"] == "accepted":
            raise UiSpacesError("PROPOSAL_ALREADY_ACCEPTED", 409)
        if prop["status"] == "dismissed":
            return _proposal_dto(prop)
        prop["status"] = "dismissed"
        prop["resolved_at"] = _now_utc()
        return _proposal_dto(prop)

    def list_activity(self, s: Scope, *, filter_kind: str = "all", limit: int = 100) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))
        eval_now = _now_utc()
        origin_by_task: dict[str, dict[str, str | None]] = {}
        msgs = sorted(
            [m for m in self.messages.values() if self._owned(m, s) and m.get("task_id")],
            key=lambda m: m["created_at"],
            reverse=True,
        )
        for m in msgs:
            tid = str(m["task_id"])
            if tid not in origin_by_task:
                sp = self.spaces.get(m["space_id"])
                ch = self.channels.get(m["channel_id"])
                if sp is None or ch is None or sp["deleted_at"] is not None or ch["deleted_at"] is not None:
                    continue
                origin_by_task[tid] = _origin_from_space_kind(
                    str(sp["kind"]),
                    str(m["space_id"]),
                    str(m["channel_id"]),
                    str(m["thread_id"]) if m.get("thread_id") else None,
                )
        unknown_tasks: dict[str, int] = {}
        for ti in self.tool_intents:
            if ti.get("tenant_id") == s.tenant_id and ti.get("status_code") in ("UNKNOWN", "SENDING"):
                tid = str(ti["task_id"])
                unknown_tasks[tid] = unknown_tasks.get(tid, 0) + 1
        task_rows = [t for t in self.tasks if self._owned(t, s)]
        task_by_id = {str(t["id"]): t for t in task_rows}
        approval_rows = []
        for a in self.approval_records:
            if a.get("tenant_id") == s.tenant_id and a.get("owner_user_id") == s.user_id:
                t = task_by_id.get(str(a["task_id"]))
                if t is not None:
                    approval_rows.append({**a, "task_goal_revision": t.get("goal_revision", 1)})
        watch_rows = [w for w in self.watches if self._owned(w, s)]
        return _project_activity_items(
            s=s,
            filter_kind=filter_kind,
            eval_now=eval_now,
            task_rows=task_rows,
            approval_rows=approval_rows,
            watch_rows=watch_rows,
            origin_by_task=origin_by_task,
            unknown_tasks=unknown_tasks,
            limit=bounded,
        )

    def list_artifacts(
        self, s: Scope, *, scope_kind: str | None = None, scope_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 200))
        if scope_kind is not None and scope_id is not None:
            self._verify_scope_target(s, scope_kind, scope_id)
        linked_aids: set[str] = set()
        linked_tids: set[str] = set()
        origin_by_aid: dict[str, dict[str, Any]] = {}
        origin_by_tid: dict[str, dict[str, Any]] = {}
        for m in self.messages.values():
            if not self._owned(m, s):
                continue
            sp = self.spaces.get(m["space_id"])
            if sp is None or sp["deleted_at"] is not None:
                continue
            if scope_kind is not None:
                target_val = {
                    "personal_chat": m["space_id"],
                    "space": m["space_id"],
                    "channel": m["channel_id"],
                    "thread": m.get("thread_id"),
                }[scope_kind]
                if target_val != scope_id:
                    continue
            origin = {
                **_origin_from_space_kind(
                    str(sp["kind"]),
                    str(m["space_id"]),
                    str(m["channel_id"]),
                    str(m["thread_id"]) if m.get("thread_id") else None,
                ),
                "messageId": str(m["id"]),
            }
            if m.get("task_id"):
                tid = str(m["task_id"])
                linked_tids.add(tid)
                origin_by_tid.setdefault(tid, origin)
            for aid in m.get("artifact_ids_json") or []:
                linked_aids.add(str(aid))
                origin_by_aid.setdefault(str(aid), origin)
        if scope_kind is not None and not linked_aids and not linked_tids:
            return []
        items: list[dict[str, Any]] = []
        for art in self.artifacts:
            if not self._owned(art, s):
                continue
            aid = str(art["id"])
            task_id_val = str(art["task_id"]) if art.get("task_id") else None
            if (
                scope_kind is not None
                and aid not in linked_aids
                and (task_id_val is None or task_id_val not in linked_tids)
            ):
                continue
            origin = (
                origin_by_aid.get(aid)
                or (origin_by_tid.get(task_id_val) if task_id_val else None)
                or {
                    "spaceId": None,
                    "channelId": None,
                    "chatId": None,
                    "threadId": None,
                    "messageId": None,
                }
            )
            items.append(
                {
                    "id": aid,
                    "artifactKind": str(art.get("artifact_kind", "generated")),
                    "title": str(art.get("title") or art.get("file_name") or aid),
                    "format": str(art.get("format") or "bin"),
                    "mimeType": str(art.get("mime_type") or "application/octet-stream"),
                    "byteLength": int(art.get("byte_length") or 0),
                    "status": str(art.get("status") or "verified"),
                    "taskId": task_id_val,
                    "runId": str(art["run_id"]) if art.get("run_id") else None,
                    "createdAt": _iso(art["created_at"]),
                    "expiresAt": _iso_opt(art.get("expires_at")),
                    **origin,
                }
            )
        items.sort(key=lambda x: str(x["createdAt"]), reverse=True)
        return items[:bounded]


def build_ui_spaces_router(
    get_db: Callable[[], Database],
    scope_dep: Callable[..., Any],
    *,
    store: UiSpacesStore | None = None,
    model_catalog_provider: Any = None,
    task_dispatcher: Callable[..., dict[str, str]] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/ui", tags=["ui-spaces"])
    S = Annotated[Scope, Depends(scope_dep)]  # type: ignore[valid-type]

    def _store() -> UiSpacesStore:
        if store is not None:
            return store
        return PostgresUiSpacesStore(get_db())

    def _run_store(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None

    async def _dispatch_message_task(
        s: Scope,
        *,
        channel_id: str,
        content: str,
        profile: str,
        selected_model: str | None,
        idempotency_key: str | None,
    ) -> tuple[str | None, str | None, dict[str, str] | None]:
        task_idem = f"ui-msg:{s.user_id}:{channel_id}:{idempotency_key}" if idempotency_key else None
        try:
            if task_dispatcher is not None:
                res = await asyncio.to_thread(
                    task_dispatcher,
                    s,
                    content,
                    profile=profile,
                    model=selected_model,
                    idempotency_key=task_idem,
                )
            else:
                res = await asyncio.to_thread(
                    commands.submit_task,
                    get_db(),
                    s,
                    content,
                    profile=profile,
                    model=selected_model,
                    idempotency_key=task_idem,
                )
            return str(res["taskId"]), str(res["runId"]) if res.get("runId") else None, None
        except CommandError as exc:
            return None, None, {"code": exc.code, "message": exc.detail or exc.code}
        except Exception as exc:
            return None, None, {"code": "TASK_DISPATCH_UNAVAILABLE", "message": type(exc).__name__}

    async def _handle_post_message(
        *,
        s: Scope,
        channel_id: str,
        thread_id: str | None,
        body: dict[str, Any],
        header_idem_key: str | None,
    ) -> dict[str, Any]:
        raw_idem = body.get("idempotencyKey") if body.get("idempotencyKey") is not None else header_idem_key
        idem_key = _optional_str(raw_idem, field_name="idempotencyKey", max_len=_MAX_IDEM_LEN, allow_empty=False)

        raw_role = body.get("role")
        if raw_role is not None:
            if not isinstance(raw_role, str):
                raise HTTPException(422, detail={"error": "INVALID_ROLE"})
            role = raw_role.strip().lower()
            if role not in ("user", "assistant", "system"):
                raise HTTPException(422, detail={"error": "INVALID_ROLE"})
            if role != "user":
                raise HTTPException(403, detail={"error": "ROLE_FORBIDDEN"})
        else:
            role = "user"

        raw_content = body.get("content")
        if raw_content is None:
            content = ""
        elif isinstance(raw_content, str):
            content = raw_content.strip()
        else:
            raise HTTPException(422, detail={"error": "INVALID_CONTENT"})
        if len(content) > _MAX_MSG_CONTENT_LEN:
            raise HTTPException(422, detail={"error": "CONTENT_TOO_LONG"})

        raw_surface = body.get("uiSurface")
        validated_surface: dict[str, Any] | None = None
        if raw_surface is not None:
            if not isinstance(raw_surface, dict):
                raise HTTPException(422, detail={"error": "INVALID_UI_SURFACE"})
            v_res = validate_surface(raw_surface)
            if not v_res.valid or v_res.value is None:
                raise HTTPException(
                    422,
                    detail={
                        "error": "INVALID_UI_SURFACE",
                        "rejectCode": str(v_res.reject_code),
                        "message": v_res.message or "invalid uiSurface",
                    },
                )
            validated_surface = v_res.value

        if not content and validated_surface is None:
            raise HTTPException(422, detail={"error": "CONTENT_REQUIRED"})

        try:
            artifact_ids = _parse_uuid_list(body.get("artifactIds"), field_name="artifactIds")
            referenced_channel_ids = _parse_uuid_list(
                body.get("referencedChannelIds"), field_name="referencedChannelIds", max_items=10
            )
            referenced_message_ids = _parse_uuid_list(
                body.get("referencedMessageIds"), field_name="referencedMessageIds", max_items=25
            )
            dispatch_task = _strict_bool(body, "dispatchTask", default=False)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None

        profile = str(body.get("profile") or "default").strip().lower()
        if not profile or len(profile) > 64:
            raise HTTPException(422, detail={"error": "INVALID_PROFILE"})

        raw_model = body.get("model")
        if raw_model is not None and not isinstance(raw_model, str):
            raise HTTPException(422, detail={"error": "INVALID_MODEL"})

        st = _store()
        await asyncio.to_thread(_run_store, lambda: st.ensure_channel_scope(s, channel_id))
        if thread_id is not None:
            await asyncio.to_thread(_run_store, lambda: st.ensure_thread_scope(s, thread_id))

        selected_model: str | None = None
        if raw_model is not None:
            selected_model = await validate_requested_model(raw_model, s.tenant_id, provider=model_catalog_provider)

        req_hash = _canonical_message_request_sha256(
            thread_id=thread_id,
            role=role,
            content=content,
            artifact_ids=artifact_ids,
            ui_surface=validated_surface,
            dispatch_task=dispatch_task,
            profile=profile,
            selected_model=selected_model,
            referenced_channel_ids=referenced_channel_ids,
            referenced_message_ids=referenced_message_ids,
        )

        if idem_key is not None:
            existing_pair = await asyncio.to_thread(
                _run_store, lambda: st.find_message_by_idempotency_hash(s, channel_id, idem_key)
            )
            if existing_pair is not None:
                existing, stored_hash = existing_pair
                if not _message_dto_matches_request(
                    existing,
                    thread_id=thread_id,
                    role=role,
                    content=content,
                    artifact_ids=artifact_ids,
                    ui_surface=validated_surface,
                    referenced_channel_ids=referenced_channel_ids,
                    referenced_message_ids=referenced_message_ids,
                ) or (stored_hash is not None and stored_hash != req_hash):
                    raise HTTPException(409, detail={"error": "IDEMPOTENCY_KEY_REUSED"})
                return {"schemaVersion": "1.0", "message": existing, "replayed": True, "taskDispatchError": None}

        if dispatch_task:
            if not content:
                raise HTTPException(422, detail={"error": "CONTENT_REQUIRED_FOR_DISPATCH"})
            if len(content) > 20000:
                raise HTTPException(422, detail={"error": "CONTENT_TOO_LONG_FOR_DISPATCH"})

        if dispatch_task and task_dispatcher is None and isinstance(st, PostgresUiSpacesStore):
            msg_dto, replayed = await asyncio.to_thread(
                _run_store,
                lambda: st.create_message(
                    s,
                    channel_id=channel_id,
                    thread_id=thread_id,
                    role=role,
                    content=content,
                    artifact_ids=artifact_ids,
                    ui_surface=validated_surface,
                    idempotency_key=idem_key,
                    dispatch_task=True,
                    profile=profile,
                    selected_model=selected_model,
                    request_hash=req_hash,
                    referenced_channel_ids=referenced_channel_ids,
                    referenced_message_ids=referenced_message_ids,
                ),
            )
            return {
                "schemaVersion": "1.0",
                "message": msg_dto,
                "replayed": replayed,
                "taskDispatchError": None,
            }

        art_meta = (
            await asyncio.to_thread(_run_store, lambda: st.verify_artifacts_owned(s, artifact_ids))
            if artifact_ids
            else []
        )

        task_id: str | None = None
        run_id: str | None = None
        dispatch_error: dict[str, str] | None = None
        direct_refs = (
            await asyncio.to_thread(
                _run_store,
                lambda: st.resolve_direct_chat_references(
                    s,
                    referenced_channel_ids=referenced_channel_ids,
                    referenced_message_ids=referenced_message_ids,
                ),
            )
            if (referenced_channel_ids or referenced_message_ids)
            else []
        )
        if dispatch_task:
            goal_prompt = (
                content
                + _format_attached_artifacts_note(art_meta)
                + format_direct_chat_references(direct_refs, model_id=selected_model)
            )
            task_id, run_id, dispatch_error = await _dispatch_message_task(
                s,
                channel_id=channel_id,
                content=goal_prompt,
                profile=profile,
                selected_model=selected_model,
                idempotency_key=idem_key,
            )

        msg_dto, replayed = await asyncio.to_thread(
            _run_store,
            lambda: st.create_message(
                s,
                channel_id=channel_id,
                thread_id=thread_id,
                role=role,
                content=content,
                artifact_ids=artifact_ids,
                ui_surface=validated_surface,
                idempotency_key=idem_key,
                task_id=task_id,
                run_id=run_id,
                request_hash=req_hash,
                referenced_channel_ids=referenced_channel_ids,
                referenced_message_ids=referenced_message_ids,
            ),
        )
        return {
            "schemaVersion": "1.0",
            "message": msg_dto,
            "replayed": replayed,
            "taskDispatchError": dispatch_error if not replayed else None,
        }

    # ------------------------------------------------------------------ Personal Chats
    @router.get("/chats/search")
    async def search_chats(
        s: S,
        q: str,
        spaceId: str | None = None,
        excludeChannelId: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        query = q.strip()
        if not query or len(query) > 1000:
            raise HTTPException(422, detail={"error": "INVALID_QUERY"})
        try:
            sp_id = _parse_uuid(spaceId, not_found_on_path=False) if spaceId else None
            ex_ch_id = _parse_uuid(excludeChannelId, not_found_on_path=False) if excludeChannelId else None
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        lim = max(1, min(20, int(limit)))
        items = await asyncio.to_thread(
            _run_store,
            lambda: _store().search_chats(
                s,
                query=query,
                space_id=sp_id,
                exclude_channel_id=ex_ch_id,
                limit=lim,
            ),
        )
        return {"schemaVersion": "1.0", "query": query, "count": len(items), "items": items}

    @router.get("/chats")
    async def list_chats(s: S, q: str | None = None, includeArchived: bool = False) -> dict[str, Any]:
        search_q = q.strip() if isinstance(q, str) and q.strip() else None
        items = await asyncio.to_thread(
            _run_store, lambda: _store().list_chats(s, q=search_q, include_archived=includeArchived)
        )
        return {"schemaVersion": "1.0", "items": items}

    @router.post("/chats", status_code=201)
    async def create_chat(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        try:
            raw_title = body.get("title") if "title" in body else body.get("name")
            title = _require_str(
                raw_title if raw_title is not None else "新しいチャット", field_name="title", max_len=_MAX_NAME_LEN
            )
            icon = _optional_str(body.get("icon"), field_name="icon", max_len=32)
            accent = _optional_str(body.get("accent"), field_name="accent", max_len=64)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN) or ""
            pinned = _strict_bool(body, "pinned", default=False)
            recall_scope = _parse_recall_scope(body, required_default=DEFAULT_RECALL_SCOPE) or DEFAULT_RECALL_SCOPE
            _assert_safe_user_text(title, field_name="title")
            _assert_safe_user_text(desc, field_name="description")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        chat = await asyncio.to_thread(
            _run_store,
            lambda: _store().create_chat(
                s,
                title=title,
                icon=icon,
                accent=accent,
                description=desc,
                pinned=pinned,
                cross_chat_recall_scope=recall_scope,
            ),
        )
        return {"schemaVersion": "1.0", "chat": chat}

    @router.patch("/chats/{chat_id}")
    async def update_chat(chat_id: str, request: Request, s: S) -> dict[str, Any]:
        try:
            cid = _parse_uuid(chat_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            raw_title = body.get("title") if "title" in body else body.get("name")
            title = _optional_str(raw_title, field_name="title", max_len=_MAX_NAME_LEN, allow_empty=False)
            icon = _optional_str(body.get("icon"), field_name="icon", max_len=32)
            accent = _optional_str(body.get("accent"), field_name="accent", max_len=64)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN)
            pinned = _optional_bool(body, "pinned")
            archived = _optional_bool(body, "archived")
            recall_scope = _parse_recall_scope(body, required_default=None)
            expected_rev = _optional_revision(body)
            if title is not None:
                _assert_safe_user_text(title, field_name="title")
            if desc is not None:
                _assert_safe_user_text(desc, field_name="description")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        chat = await asyncio.to_thread(
            _run_store,
            lambda: _store().update_chat(
                s,
                cid,
                title=title,
                icon=icon,
                accent=accent,
                description=desc,
                pinned=pinned,
                archived=archived,
                cross_chat_recall_scope=recall_scope,
                expected_revision=expected_rev,
            ),
        )
        return {"schemaVersion": "1.0", "chat": chat}

    @router.delete("/chats/{chat_id}")
    async def delete_chat(chat_id: str, s: S) -> dict[str, Any]:
        try:
            cid = _parse_uuid(chat_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        await asyncio.to_thread(_run_store, lambda: _store().delete_chat(s, cid))
        return {"schemaVersion": "1.0", "deleted": True, "chatId": cid}

    # ------------------------------------------------------------------ Spaces & Channels
    @router.get("/spaces")
    async def list_spaces(s: S, q: str | None = None, includeArchived: bool = False) -> dict[str, Any]:
        search_q = q.strip() if isinstance(q, str) and q.strip() else None
        items = await asyncio.to_thread(
            _run_store, lambda: _store().list_spaces(s, q=search_q, include_archived=includeArchived)
        )
        return {"schemaVersion": "1.0", "items": items}

    @router.post("/spaces", status_code=201)
    async def create_space(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        try:
            name = _require_str(body.get("name"), field_name="name", max_len=_MAX_NAME_LEN)
            icon = _optional_str(body.get("icon"), field_name="icon", max_len=32)
            accent = _optional_str(body.get("accent"), field_name="accent", max_len=64)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN) or ""
            pinned = _strict_bool(body, "pinned", default=False)
            recall_scope = _parse_recall_scope(body, required_default=DEFAULT_RECALL_SCOPE) or DEFAULT_RECALL_SCOPE
            _assert_safe_user_text(name, field_name="name")
            _assert_safe_user_text(desc, field_name="description")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        space, default_channel = await asyncio.to_thread(
            _run_store,
            lambda: _store().create_space(
                s,
                name=name,
                icon=icon,
                accent=accent,
                description=desc,
                pinned=pinned,
                cross_chat_recall_scope=recall_scope,
            ),
        )
        return {"schemaVersion": "1.0", "space": space, "defaultChannel": default_channel}

    @router.patch("/spaces/{space_id}")
    async def update_space(space_id: str, request: Request, s: S) -> dict[str, Any]:
        try:
            sid = _parse_uuid(space_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            name = _optional_str(body.get("name"), field_name="name", max_len=_MAX_NAME_LEN, allow_empty=False)
            icon = _optional_str(body.get("icon"), field_name="icon", max_len=32)
            accent = _optional_str(body.get("accent"), field_name="accent", max_len=64)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN)
            pinned = _optional_bool(body, "pinned")
            archived = _optional_bool(body, "archived")
            recall_scope = _parse_recall_scope(body, required_default=None)
            expected_rev = _optional_revision(body)
            if name is not None:
                _assert_safe_user_text(name, field_name="name")
            if desc is not None:
                _assert_safe_user_text(desc, field_name="description")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        space = await asyncio.to_thread(
            _run_store,
            lambda: _store().update_space(
                s,
                sid,
                name=name,
                icon=icon,
                accent=accent,
                description=desc,
                pinned=pinned,
                archived=archived,
                cross_chat_recall_scope=recall_scope,
                expected_revision=expected_rev,
            ),
        )
        return {"schemaVersion": "1.0", "space": space}

    @router.delete("/spaces/{space_id}")
    async def delete_space(space_id: str, s: S) -> dict[str, Any]:
        try:
            sid = _parse_uuid(space_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        await asyncio.to_thread(_run_store, lambda: _store().delete_space(s, sid))
        return {"schemaVersion": "1.0", "deleted": True, "spaceId": sid}

    @router.get("/spaces/{space_id}/channels")
    async def list_channels(space_id: str, s: S, includeArchived: bool = False) -> dict[str, Any]:
        try:
            sid = _parse_uuid(space_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        items = await asyncio.to_thread(
            _run_store, lambda: _store().list_channels(s, sid, include_archived=includeArchived)
        )
        return {"schemaVersion": "1.0", "items": items}

    @router.post("/spaces/{space_id}/channels", status_code=201)
    async def create_channel(space_id: str, request: Request, s: S) -> dict[str, Any]:
        try:
            sid = _parse_uuid(space_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            name = _require_str(body.get("name"), field_name="name", max_len=_MAX_NAME_LEN)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN) or ""
            origin_ch = _parse_optional_uuid(body.get("originChannelId"), field_name="originChannelId")
            origin_msg = _parse_optional_uuid(body.get("originMessageId"), field_name="originMessageId")
            pinned = _strict_bool(body, "pinned", default=False)
            _assert_safe_user_text(name, field_name="name")
            _assert_safe_user_text(desc, field_name="description")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        ch = await asyncio.to_thread(
            _run_store,
            lambda: _store().create_channel(
                s,
                sid,
                name=name,
                description=desc,
                origin_channel_id=origin_ch,
                origin_message_id=origin_msg,
                pinned=pinned,
            ),
        )
        return {"schemaVersion": "1.0", "channel": ch}

    @router.patch("/channels/{channel_id}")
    async def update_channel(channel_id: str, request: Request, s: S) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            name = _optional_str(body.get("name"), field_name="name", max_len=_MAX_NAME_LEN, allow_empty=False)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN)
            pinned = _optional_bool(body, "pinned")
            archived = _optional_bool(body, "archived")
            deleted = _optional_bool(body, "deleted")
            expected_rev = _optional_revision(body)
            if name is not None:
                _assert_safe_user_text(name, field_name="name")
            if desc is not None:
                _assert_safe_user_text(desc, field_name="description")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        ch = await asyncio.to_thread(
            _run_store,
            lambda: _store().update_channel(
                s,
                chid,
                name=name,
                description=desc,
                pinned=pinned,
                archived=archived,
                deleted=deleted,
                expected_revision=expected_rev,
            ),
        )
        return {"schemaVersion": "1.0", "channel": ch}

    @router.delete("/channels/{channel_id}")
    async def delete_channel(channel_id: str, s: S) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        await asyncio.to_thread(
            _run_store,
            lambda: _store().update_channel(
                s, chid, name=None, description=None, pinned=None, archived=None, deleted=True, expected_revision=None
            ),
        )
        return {"schemaVersion": "1.0", "deleted": True, "channelId": chid}

    # ------------------------------------------------------------------ Messages & Threads
    @router.get("/channels/{channel_id}/messages")
    async def list_channel_messages(
        channel_id: str,
        s: S,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
            _resolve_message_page_params(limit=limit, before=before, after=after)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        view = await asyncio.to_thread(
            _run_store, lambda: _store().list_channel_messages_view(s, chid, limit=limit, before=before, after=after)
        )
        return {
            "schemaVersion": "1.0",
            "items": view["items"],
            "activeRuns": view["activeRuns"],
            "pageInfo": view["pageInfo"],
        }

    @router.post("/channels/{channel_id}/messages", status_code=201)
    async def post_channel_message(
        channel_id: str,
        request: Request,
        s: S,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        body = await _parse_json_dict(request, max_bytes=_MAX_MSG_BODY_BYTES)
        return await _handle_post_message(
            s=s, channel_id=chid, thread_id=None, body=body, header_idem_key=idempotency_key
        )

    @router.post("/channels/{channel_id}/studio-reply", status_code=201)
    async def post_studio_reply(
        channel_id: str,
        request: Request,
        s: S,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        body = await _parse_json_dict(request, max_bytes=_MAX_MSG_BODY_BYTES)

        raw_surface = body.get("uiSurface")
        if not isinstance(raw_surface, dict):
            raise HTTPException(422, detail={"error": "INVALID_UI_SURFACE"})
        v_res = validate_surface(raw_surface)
        if not v_res.valid or v_res.value is None:
            raise HTTPException(
                422,
                detail={
                    "error": "INVALID_UI_SURFACE",
                    "rejectCode": str(v_res.reject_code),
                    "message": v_res.message or "invalid uiSurface",
                },
            )
        validated_surface = v_res.value

        raw_content = body.get("content")
        if raw_content is None:
            content = ""
        elif isinstance(raw_content, str):
            content = raw_content.strip()
        else:
            raise HTTPException(422, detail={"error": "INVALID_CONTENT"})
        if len(content) > _MAX_MSG_CONTENT_LEN:
            raise HTTPException(422, detail={"error": "CONTENT_TOO_LONG"})
        if not content:
            derived = str(
                validated_surface.get("fallbackText")
                or validated_surface.get("title")
                or validated_surface.get("surfaceId")
                or "Studio UI Reply"
            ).strip()
            content = (derived or "Studio UI Reply")[:_MAX_MSG_CONTENT_LEN]

        try:
            raw_idem = body.get("idempotencyKey") if body.get("idempotencyKey") is not None else idempotency_key
            idem_key = _optional_str(raw_idem, field_name="idempotencyKey", max_len=_MAX_IDEM_LEN, allow_empty=False)
            thid = _parse_optional_uuid(body.get("threadId"), field_name="threadId")
            _parse_optional_uuid(body.get("releaseId"), field_name="releaseId")
            _parse_optional_uuid(body.get("draftId"), field_name="draftId")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None

        st = _store()
        studio_req_hash = _canonical_message_request_sha256(
            thread_id=thid,
            role="assistant",
            content=content,
            artifact_ids=[],
            ui_surface=validated_surface,
            dispatch_task=False,
            profile="default",
            selected_model=None,
        )
        msg_dto, replayed = await asyncio.to_thread(
            _run_store,
            lambda: st.create_message(
                s,
                channel_id=chid,
                thread_id=thid,
                role="assistant",
                content=content,
                artifact_ids=[],
                ui_surface=validated_surface,
                idempotency_key=idem_key,
                delivery_status="final",
                request_hash=studio_req_hash,
            ),
        )
        return {"schemaVersion": "1.0", "message": msg_dto, "replayed": replayed}

    @router.get("/channels/{channel_id}/stream")
    async def stream_channel_messages(
        channel_id: str,
        request: Request,
        s: S,
        threadId: str | None = None,
        taskId: str | None = None,
        afterSeq: int = 0,
        afterCursor: str | None = None,
        follow: bool = True,
        maxPolls: int = 40,
        last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    ) -> StreamingResponse:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
            thid = _parse_optional_uuid(threadId, field_name="threadId")
            tid = _parse_optional_uuid(taskId, field_name="taskId")
            poll_cap = max(1, min(maxPolls, 120))
            start_seq = max(0, afterSeq)
            start_cursor: str | None = None
            if afterCursor is not None and afterCursor.strip():
                _decode_stream_cursor(afterCursor)
                start_cursor = afterCursor.strip()
            elif last_event_id is not None and last_event_id.strip():
                stripped_id = last_event_id.strip()
                if stripped_id.isdigit():
                    start_seq = max(start_seq, int(stripped_id))
                else:
                    _decode_stream_cursor(stripped_id)
                    start_cursor = stripped_id
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None

        st = _store()
        initial_snap = await asyncio.to_thread(
            _run_store,
            lambda: st.poll_channel_stream(
                s,
                chid,
                thread_id=thid,
                task_id=tid,
                after_seq=start_seq,
                after_cursor=start_cursor,
            ),
        )

        def _poll_next() -> dict[str, Any]:
            res: dict[str, Any] = _run_store(
                lambda: st.poll_channel_stream(
                    s,
                    chid,
                    thread_id=thid,
                    task_id=tid,
                    after_seq=start_seq,
                    after_cursor=start_cursor,
                )
            )
            return res

        async def _sse() -> AsyncIterator[str]:
            snap = initial_snap
            polls = 0
            idle_polls = 0
            emitted_chunk_ids: set[str] = set()
            emitted_states: dict[str, str] = {}
            emitted_finals: set[str] = set()
            while True:
                emitted_any = False
                for d in snap["deltas"]:
                    cid = str(d["chunkId"])
                    if cid in emitted_chunk_ids:
                        continue
                    emitted_chunk_ids.add(cid)
                    emitted_any = True
                    yield f"id: {d['cursor']}\nevent: message.delta\ndata: {fast_json_dumps(d)}\n\n"
                for rid, st_obj in snap["states"].items():
                    if emitted_states.get(rid) != st_obj["state"]:
                        emitted_states[rid] = st_obj["state"]
                        emitted_any = True
                        yield f"event: run.state\ndata: {fast_json_dumps(st_obj)}\n\n"
                for msg in snap["finals"]:
                    mid = str(msg["id"])
                    if mid not in emitted_finals:
                        emitted_finals.add(mid)
                        emitted_any = True
                        yield f"event: message.final\ndata: {fast_json_dumps({'message': msg})}\n\n"
                polls += 1
                if not follow or not snap["hasActive"] or polls >= poll_cap:
                    break
                if await request.is_disconnected():
                    break
                idle_polls = 0 if emitted_any else min(idle_polls + 1, 3)
                await asyncio.sleep(min(0.8, 0.2 * (1 + idle_polls)))
                snap = await asyncio.to_thread(_poll_next)

        return StreamingResponse(
            _sse(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @router.get("/channels/{channel_id}/threads")
    async def list_threads(channel_id: str, s: S) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        items = await asyncio.to_thread(_run_store, lambda: _store().list_threads(s, chid))
        return {"schemaVersion": "1.0", "items": items}

    @router.post("/channels/{channel_id}/threads", status_code=201)
    async def create_thread(channel_id: str, request: Request, s: S) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            title = _require_str(body.get("title"), field_name="title", max_len=_MAX_TITLE_LEN)
            origin_msg = _parse_optional_uuid(body.get("originMessageId"), field_name="originMessageId")
            _assert_safe_user_text(title, field_name="title")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        th = await asyncio.to_thread(
            _run_store, lambda: _store().create_thread(s, chid, title=title, origin_message_id=origin_msg)
        )
        return {"schemaVersion": "1.0", "thread": th}

    @router.get("/threads/{thread_id}/messages")
    async def list_thread_messages(
        thread_id: str,
        s: S,
        limit: int = 50,
        before: str | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        try:
            thid = _parse_uuid(thread_id, not_found_on_path=True)
            _resolve_message_page_params(limit=limit, before=before, after=after)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        view = await asyncio.to_thread(
            _run_store, lambda: _store().list_thread_messages_view(s, thid, limit=limit, before=before, after=after)
        )
        return {
            "schemaVersion": "1.0",
            "items": view["items"],
            "activeRuns": view["activeRuns"],
            "pageInfo": view["pageInfo"],
        }

    @router.post("/threads/{thread_id}/messages", status_code=201)
    async def post_thread_message(
        thread_id: str,
        request: Request,
        s: S,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        try:
            thid = _parse_uuid(thread_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        th = await asyncio.to_thread(_run_store, lambda: _store().ensure_thread_scope(s, thid))
        body = await _parse_json_dict(request, max_bytes=_MAX_MSG_BODY_BYTES)
        return await _handle_post_message(
            s=s, channel_id=str(th["channel_id"]), thread_id=thid, body=body, header_idem_key=idempotency_key
        )

    # ------------------------------------------------------------------ Notes
    @router.get("/notes")
    async def list_notes(
        s: S,
        scopeKind: str | None = None,
        scopeId: str | None = None,
        q: str | None = None,
    ) -> dict[str, Any]:
        if (scopeKind is None) != (scopeId is None):
            raise HTTPException(422, detail={"error": "SCOPE_KIND_AND_ID_REQUIRED_TOGETHER"})
        sk: str | None = None
        sid: str | None = None
        if scopeKind is not None and scopeId is not None:
            sk = scopeKind.strip()
            if sk not in ("personal_chat", "space", "channel", "thread"):
                raise HTTPException(422, detail={"error": "INVALID_SCOPE_KIND"})
            try:
                sid = _parse_uuid(scopeId, field_name="scopeId")
            except UiSpacesError as exc:
                raise _to_http_exception(exc) from None
        search_q = q.strip() if isinstance(q, str) and q.strip() else None
        items = await asyncio.to_thread(
            _run_store, lambda: _store().list_notes(s, scope_kind=sk, scope_id=sid, q=search_q)
        )
        return {"schemaVersion": "1.0", "items": items}

    @router.post("/notes", status_code=201)
    async def create_note(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        try:
            scope_kind = str(body.get("scopeKind") or "").strip()
            if scope_kind not in ("personal_chat", "space", "channel", "thread"):
                raise UiSpacesError("INVALID_SCOPE_KIND", 422)
            scope_id = _parse_uuid(body.get("scopeId"), field_name="scopeId")
            source_msg = _parse_optional_uuid(body.get("sourceMessageId"), field_name="sourceMessageId")
            title = _require_str(body.get("title"), field_name="title", max_len=_MAX_TITLE_LEN)
            note_body = _optional_str(body.get("body"), field_name="body", max_len=_MAX_NOTE_BODY_LEN)
            if note_body is None:
                raise UiSpacesError("INVALID_BODY", 422)
            share_scope = str(body.get("shareScope") or "private").strip()
            if share_scope not in ("private", "space", "channel"):
                raise UiSpacesError("INVALID_SHARE_SCOPE", 422)
            _assert_safe_user_text(title, field_name="title")
            _assert_safe_user_text(note_body, field_name="body")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        note = await asyncio.to_thread(
            _run_store,
            lambda: _store().create_note(
                s,
                scope_kind=scope_kind,
                scope_id=scope_id,
                source_message_id=source_msg,
                title=title,
                body=note_body,
                share_scope=share_scope,
            ),
        )
        return {"schemaVersion": "1.0", "note": note}

    @router.patch("/notes/{note_id}")
    async def update_note(note_id: str, request: Request, s: S) -> dict[str, Any]:
        try:
            nid = _parse_uuid(note_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            title = _optional_str(body.get("title"), field_name="title", max_len=_MAX_TITLE_LEN, allow_empty=False)
            note_body = _optional_str(body.get("body"), field_name="body", max_len=_MAX_NOTE_BODY_LEN)
            share_scope: str | None = None
            if "shareScope" in body and body["shareScope"] is not None:
                share_scope = str(body["shareScope"]).strip()
                if share_scope not in ("private", "space", "channel"):
                    raise UiSpacesError("INVALID_SHARE_SCOPE", 422)
            expected_rev = _optional_revision(body)
            if title is not None:
                _assert_safe_user_text(title, field_name="title")
            if note_body is not None:
                _assert_safe_user_text(note_body, field_name="body")
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        note = await asyncio.to_thread(
            _run_store,
            lambda: _store().update_note(
                s, nid, title=title, body=note_body, share_scope=share_scope, expected_revision=expected_rev
            ),
        )
        return {"schemaVersion": "1.0", "note": note}

    @router.delete("/notes/{note_id}")
    async def delete_note(note_id: str, s: S) -> dict[str, Any]:
        try:
            nid = _parse_uuid(note_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        await asyncio.to_thread(_run_store, lambda: _store().delete_note(s, nid))
        return {"schemaVersion": "1.0", "deleted": True, "noteId": nid}

    # ------------------------------------------------------------------ Space Proposals
    @router.post("/channels/{channel_id}/proposals", status_code=201)
    async def create_proposal(
        channel_id: str,
        request: Request,
        s: S,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        try:
            chid = _parse_uuid(channel_id, not_found_on_path=True)
            body = await _parse_json_dict(request)
            raw_idem = body.get("idempotencyKey") if body.get("idempotencyKey") is not None else idempotency_key
            idem_key = (
                _optional_str(raw_idem, field_name="idempotencyKey", max_len=_MAX_IDEM_LEN, allow_empty=False)
                or f"prop:{uuid7()}"
            )
            title = _require_str(body.get("title"), field_name="title", max_len=_MAX_TITLE_LEN)
            desc = _optional_str(body.get("description"), field_name="description", max_len=_MAX_DESC_LEN) or ""
            icon = _optional_str(body.get("icon"), field_name="icon", max_len=32)
            accent = _optional_str(body.get("accent"), field_name="accent", max_len=64)
            msg_ids = _parse_uuid_list(body.get("messageIds"), field_name="messageIds")
            _assert_safe_user_text(title, field_name="title")
            _assert_safe_user_text(desc, field_name="description")
            payload = _sanitize_proposal_payload(
                body.get("payload"), title=title, description=desc, icon=icon, accent=accent, message_ids=msg_ids
            )
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        prop, replayed = await asyncio.to_thread(
            _run_store,
            lambda: _store().create_proposal(
                s, chid, idempotency_key=idem_key, title=title, payload=payload, message_ids=msg_ids
            ),
        )
        return {"schemaVersion": "1.0", "proposal": prop, "replayed": replayed}

    @router.post("/proposals/{proposal_id}/accept")
    async def accept_proposal(proposal_id: str, s: S) -> dict[str, Any]:
        try:
            pid = _parse_uuid(proposal_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        res = await asyncio.to_thread(_run_store, lambda: _store().accept_proposal(s, pid))
        return {"schemaVersion": "1.0", **res}

    @router.post("/proposals/{proposal_id}/dismiss")
    async def dismiss_proposal(proposal_id: str, s: S) -> dict[str, Any]:
        try:
            pid = _parse_uuid(proposal_id, not_found_on_path=True)
        except UiSpacesError as exc:
            raise _to_http_exception(exc) from None
        prop = await asyncio.to_thread(_run_store, lambda: _store().dismiss_proposal(s, pid))
        return {"schemaVersion": "1.0", "proposal": prop}

    # ------------------------------------------------------------------ Activity & Artifacts
    @router.get("/activity")
    async def get_activity(s: S, filter: str = "all", limit: int = 100) -> dict[str, Any]:
        flt = filter.strip().lower()
        if flt not in ("all", "running", "watch", "approval", "completed"):
            raise HTTPException(422, detail={"error": "INVALID_ACTIVITY_FILTER"})
        return await asyncio.to_thread(_run_store, lambda: _store().list_activity(s, filter_kind=flt, limit=limit))

    @router.get("/artifacts")
    async def get_artifacts(
        s: S,
        scopeKind: str | None = None,
        scopeId: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        if (scopeKind is None) != (scopeId is None):
            raise HTTPException(422, detail={"error": "SCOPE_KIND_AND_ID_REQUIRED_TOGETHER"})
        sk: str | None = None
        sid: str | None = None
        if scopeKind is not None and scopeId is not None:
            sk = scopeKind.strip()
            if sk not in ("personal_chat", "space", "channel", "thread"):
                raise HTTPException(422, detail={"error": "INVALID_SCOPE_KIND"})
            try:
                sid = _parse_uuid(scopeId, field_name="scopeId")
            except UiSpacesError as exc:
                raise _to_http_exception(exc) from None
        items = await asyncio.to_thread(
            _run_store, lambda: _store().list_artifacts(s, scope_kind=sk, scope_id=sid, limit=limit)
        )
        return {"schemaVersion": "1.0", "items": items}

    return router
