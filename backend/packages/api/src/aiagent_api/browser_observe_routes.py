"""Authenticated read-only Browser Live Observation HTTP & WebSocket relay routes.

All endpoints are gated behind `AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED` (default-off -> 503).
Observe tickets are short-lived, opaque, stored only by SHA-256 hash, never passed in URL query strings,
and strictly isolated from Human Takeover / Tool Approval / CDP authority.
"""

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from collections import deque
from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from aiagent_browser import (
    CapturedFrame,
    FrameProducerConfig,
    LiveObservationManager,
    ObserveEvent,
    PrivacyGate,
    allowed_observe_origins_from_env,
    browser_live_observe_availability_decision,
    browser_live_observe_enabled,
)
from aiagent_browser.live_observe import evaluate_browser_live_observe_production_gates
from aiagent_browser.takeover_controller import (
    CAPSOLVER_POLICY_REASON,
    TakeoverError,
    TakeoverHandoffManager,
    TakeoverInputEvent,
)
from aiagent_core import config
from aiagent_core.rpc import RpcClient
from aiagent_domain import is_uuid7, uuid7
from aiagent_domain.canonical import canonical_json, fast_json_loads, sha256_bytes, sha256_hex
from aiagent_domain.rpcwire import RpcError
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field

_OBSERVE_SUBPROTOCOL = "aiagent-observe-v1"
_TICKET_SUBPROTOCOL_PREFIX = "observe-ticket."
_ALLOWED_VIEWER_COMMANDS = frozenset({"pause", "resume", "ping", "close"})
_FORBIDDEN_QUERY_KEYS = frozenset({"ticket", "token", "auth", "authorization", "key", "secret"})
_TERMINAL_RUN_STATES = frozenset(
    {
        "CANCELLED",
        "CANCELLING",
        "PAUSED",
        "FAILED",
        "SUCCEEDED",
        "PARTIAL",
        "EXPIRED",
        "BUDGET_EXHAUSTED",
    }
)


def _hash_ticket(raw_ticket: str) -> str:
    return hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()


def _same_origin_ws(websocket: WebSocket, *, require_origin: bool) -> bool:
    from .connectivity import validate_same_origin

    return validate_same_origin(websocket, require_origin=require_origin, allow_referer=False)


def _extract_ws_ticket(websocket: WebSocket) -> tuple[str | None, bool]:
    """Extract opaque ticket from Sec-WebSocket-Protocol or X-Observe-Ticket header; never query string."""
    proto_hdr = websocket.headers.get("sec-websocket-protocol") or ""
    offered = [p.strip() for p in proto_hdr.split(",") if p.strip()]
    wants_subprotocol = _OBSERVE_SUBPROTOCOL in offered
    for item in offered:
        if item.startswith(_TICKET_SUBPROTOCOL_PREFIX):
            tok = item[len(_TICKET_SUBPROTOCOL_PREFIX) :].strip()
            if tok and len(tok) <= 256:
                return tok, wants_subprotocol
    hdr_tok = (websocket.headers.get("x-observe-ticket") or "").strip()
    if hdr_tok and len(hdr_tok) <= 256:
        return hdr_tok, wants_subprotocol
    return None, wants_subprotocol


def _encode_binary_frame(subscription_id: str, event: ObserveEvent) -> bytes:
    assert event.frame is not None
    frame = event.frame
    meta = json.dumps(
        {
            "type": "frame",
            "sessionId": frame.session_id,
            "subscriptionId": subscription_id,
            "tabId": frame.tab_id,
            "frameSeq": frame.frame_seq,
            "capturedAt": frame.captured_at,
            "width": frame.width,
            "height": frame.height,
            "mimeType": frame.mime_type,
            "sessionGeneration": frame.session_generation,
            "pageGeneration": frame.page_generation,
            "privacyState": frame.privacy_state,
            "privacyBlocked": str(frame.privacy_state or "").upper() not in ("", "CLEAR", "ALLOW", "OK", "VISIBLE"),
            "revocationEpoch": int(getattr(frame, "revocation_epoch", 0) or 0),
            "safeOrigin": frame.safe_origin,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return struct.pack(">I", len(meta)) + meta + frame.data


def _encode_status_payload(subscription_id: str, session_id: str, event: ObserveEvent) -> dict[str, Any]:
    return {
        "type": "status",
        "sessionId": session_id,
        "subscriptionId": subscription_id,
        "state": event.state,
        "reason": event.reason,
        "tabId": event.tab_id,
        "safeOrigin": event.safe_origin,
        "sessionGeneration": event.session_generation,
        "pageGeneration": event.page_generation,
        "wipeFrame": event.wipe_frame,
        "timestamp": event.timestamp,
    }


@dataclass(frozen=True, slots=True)
class ObserveAdmissionSnapshot:
    """Server-authoritative snapshot of browser session, task, run lease, and restore incarnation."""

    tenant_id: str
    owner_user_id: str
    workspace_id: str
    task_id: str
    run_id: str
    session_id: str
    state: str
    mode: str
    session_generation: int
    lease_epoch: str
    restore_incarnation: str
    current_incarnation: str
    lease_alive: bool
    task_active: bool
    scope_active: bool

    def admission_block_reason(self) -> str | None:
        if not self.scope_active:
            return "SCOPE_REVOKED"
        if str(self.restore_incarnation) != str(self.current_incarnation):
            return "RESTORE_INCARNATION_MISMATCH"
        if self.mode != "AGENT":
            return "HUMAN_TAKEOVER_ACTIVE"
        if self.state != "ACTIVE":
            return f"SESSION_{self.state}"
        if not self.task_active:
            return "TASK_NOT_ACTIVE"
        if not self.lease_alive:
            return "LEASE_EXPIRED"
        return None


AdmissionLookupFn = Callable[[str, str, str], Awaitable[ObserveAdmissionSnapshot | None]]


def pg_admission_lookup(get_db: Callable[[], Any]) -> AdmissionLookupFn:
    """Query PostgreSQL authoritative state for tenant/owner-scoped browser session admission."""

    async def _lookup(tenant_id: str, owner_user_id: str, session_id: str) -> ObserveAdmissionSnapshot | None:
        def q() -> ObserveAdmissionSnapshot | None:
            with get_db().tx(tenant=tenant_id) as c:
                row = c.execute(
                    "SELECT bs.tenant_id, bs.owner_user_id, t.workspace_id, bs.task_id, bs.run_id,"
                    " bs.id AS session_id, bs.state, bs.mode, bs.generation, bs.lease_epoch,"
                    " bs.restore_incarnation, sc.restore_incarnation AS current_incarnation,"
                    " (bs.closed_at IS NULL) AS not_closed,"
                    " (t.active_run_id = bs.run_id AND r.task_id = t.id"
                    "  AND r.lease_epoch = bs.lease_epoch AND r.lease_owner_ref IS NOT NULL"
                    "  AND r.lease_expires_at > clock_timestamp()) AS lease_alive,"
                    " (NOT r.cancel_requested AND NOT r.pause_requested"
                    "  AND r.status_code <> ALL(%s)) AS task_active,"
                    " (r.restore_incarnation = sc.restore_incarnation) AS run_incarnation_ok,"
                    " agent.scope_active(%s, %s, t.workspace_id) AS scope_active"
                    " FROM agent.browser_sessions bs"
                    " JOIN agent.tasks t ON t.tenant_id = bs.tenant_id AND t.id = bs.task_id"
                    " JOIN agent.runs r ON r.tenant_id = bs.tenant_id AND r.id = bs.run_id"
                    " JOIN agent.schema_control sc ON sc.singleton"
                    " WHERE bs.tenant_id = %s AND bs.owner_user_id = %s AND bs.id = %s",
                    (list(_TERMINAL_RUN_STATES), tenant_id, owner_user_id, tenant_id, owner_user_id, session_id),
                ).fetchone()
                if row is None:
                    return None
                if not bool(row["scope_active"]):
                    return None
                lease_alive = bool(row["lease_alive"]) and bool(row["not_closed"]) and bool(row["run_incarnation_ok"])
                return ObserveAdmissionSnapshot(
                    tenant_id=str(row["tenant_id"]),
                    owner_user_id=str(row["owner_user_id"]),
                    workspace_id=str(row["workspace_id"]),
                    task_id=str(row["task_id"]),
                    run_id=str(row["run_id"]),
                    session_id=str(row["session_id"]),
                    state=str(row["state"]),
                    mode=str(row["mode"]),
                    session_generation=int(row["generation"]),
                    lease_epoch=str(row["lease_epoch"]),
                    restore_incarnation=str(row["restore_incarnation"]),
                    current_incarnation=str(row["current_incarnation"]),
                    lease_alive=lease_alive,
                    task_active=bool(row["task_active"]),
                    scope_active=bool(row["scope_active"]),
                )

        return await asyncio.to_thread(q)

    return _lookup


@dataclass(slots=True)
class ObserveTicketRecord:
    """Server-side subscription + SHA-256 ticket binding (never stores plaintext ticket)."""

    subscription_id: str
    ticket_hash: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    task_id: str
    run_id: str
    session_id: str
    tab_id: str
    session_generation: int
    page_generation: int
    lease_epoch: str
    restore_incarnation: str
    revocation_counter: int
    expires_at_epoch: float
    expires_at_iso: str
    fps: float
    image_format: Literal["jpeg", "webp"]
    ticket_used: bool = False
    revoked: bool = False
    ended: bool = False
    revoked_reason: str | None = None

    def matches_admission(self, snap: ObserveAdmissionSnapshot, current_rev_counter: int | None) -> str | None:
        if self.revoked or self.ended:
            return self.revoked_reason or "SUBSCRIPTION_ENDED"
        if time.time() >= self.expires_at_epoch:
            return "TICKET_EXPIRED"
        if (
            snap.tenant_id != self.tenant_id
            or snap.owner_user_id != self.owner_user_id
            or snap.workspace_id != self.workspace_id
            or snap.task_id != self.task_id
            or snap.run_id != self.run_id
            or snap.session_id != self.session_id
        ):
            return "SCOPE_MISMATCH"
        if snap.lease_epoch != self.lease_epoch:
            return "LEASE_EPOCH_CHANGED"
        if snap.restore_incarnation != self.restore_incarnation or snap.current_incarnation != self.restore_incarnation:
            return "RESTORE_INCARNATION_MISMATCH"
        if snap.session_generation != self.session_generation:
            return "SESSION_GENERATION_CHANGED"
        if current_rev_counter is None or current_rev_counter != self.revocation_counter:
            return "SESSION_REVOKED"
        return snap.admission_block_reason()


class ObserveTicketRegistry:
    """In-memory short-lived ticket and idempotency registry for Browser Live Observation."""

    def __init__(self, *, ticket_ttl_seconds: int = 60, max_viewers_per_session: int = 2) -> None:
        if not (10 <= ticket_ttl_seconds <= 300):
            raise ValueError("invalid ticket_ttl_seconds")
        if not (1 <= max_viewers_per_session <= 10):
            raise ValueError("invalid max_viewers_per_session")
        self._ttl = ticket_ttl_seconds
        self._max_viewers = max_viewers_per_session
        self._by_sub: dict[str, ObserveTicketRecord] = {}
        self._idempotency: dict[tuple[str, str, str, str], tuple[str, str]] = {}
        self._lock = threading.Lock()

    def prune_expired(self) -> None:
        now = time.time()
        with self._lock:
            for sub_id, rec in list(self._by_sub.items()):
                if rec.ended or now >= rec.expires_at_epoch:
                    rec.ended = True
                    self._by_sub.pop(sub_id, None)
            for idem_key, (_, sub_id) in list(self._idempotency.items()):
                ticket = self._by_sub.get(sub_id)
                if ticket is None or ticket.ended or ticket.revoked or now >= ticket.expires_at_epoch:
                    self._idempotency.pop(idem_key, None)
            while len(self._idempotency) > 1024:
                oldest = next(iter(self._idempotency))
                self._idempotency.pop(oldest, None)

    def active_count_for_session(self, session_id: str) -> int:
        now = time.time()
        with self._lock:
            return sum(
                1
                for rec in self._by_sub.values()
                if rec.session_id == session_id and not rec.revoked and not rec.ended and now < rec.expires_at_epoch
            )

    def lookup_idempotency(
        self, tenant_id: str, user_id: str, session_id: str, idem_key: str, payload_sha: str
    ) -> ObserveTicketRecord | None:
        with self._lock:
            entry = self._idempotency.get((tenant_id, user_id, session_id, idem_key))
            if entry is None:
                return None
            saved_sha, sub_id = entry
            if saved_sha != payload_sha:
                raise HTTPException(409, detail={"error": "IDEMPOTENCY_KEY_REUSED"})
            rec = self._by_sub.get(sub_id)
            if rec is None or rec.ended or rec.revoked or rec.ticket_used or time.time() >= rec.expires_at_epoch:
                return None
            return rec

    def mint(
        self,
        snap: ObserveAdmissionSnapshot,
        *,
        tab_id: str,
        page_generation: int,
        revocation_counter: int,
        fps: float,
        image_format: Literal["jpeg", "webp"],
        idem_key: str | None = None,
        payload_sha: str | None = None,
    ) -> tuple[ObserveTicketRecord, str]:
        self.prune_expired()
        with self._lock:
            now = time.time()
            active = sum(
                1
                for r in self._by_sub.values()
                if r.session_id == snap.session_id and not r.revoked and not r.ended and now < r.expires_at_epoch
            )
            if active >= self._max_viewers:
                raise HTTPException(429, detail={"error": "OBSERVATION_CAPACITY_EXCEEDED"})
            sub_id = uuid7()
            raw_ticket = secrets.token_hex(32)
            exp = now + self._ttl
            exp_iso = datetime.fromtimestamp(exp, tz=UTC).isoformat()
            rec = ObserveTicketRecord(
                subscription_id=sub_id,
                ticket_hash=_hash_ticket(raw_ticket),
                tenant_id=snap.tenant_id,
                owner_user_id=snap.owner_user_id,
                workspace_id=snap.workspace_id,
                task_id=snap.task_id,
                run_id=snap.run_id,
                session_id=snap.session_id,
                tab_id=tab_id,
                session_generation=snap.session_generation,
                page_generation=page_generation,
                lease_epoch=snap.lease_epoch,
                restore_incarnation=snap.restore_incarnation,
                revocation_counter=revocation_counter,
                expires_at_epoch=exp,
                expires_at_iso=exp_iso,
                fps=fps,
                image_format=image_format,
            )
            self._by_sub[sub_id] = rec
            if idem_key and payload_sha:
                self._idempotency[(snap.tenant_id, snap.owner_user_id, snap.session_id, idem_key)] = (
                    payload_sha,
                    sub_id,
                )
            return rec, raw_ticket

    def rotate_ticket(self, rec: ObserveTicketRecord) -> str:
        with self._lock:
            raw_ticket = secrets.token_hex(32)
            rec.ticket_hash = _hash_ticket(raw_ticket)
            rec.ticket_used = False
            return raw_ticket

    def get_for_owner(self, subscription_id: str, tenant_id: str, user_id: str) -> ObserveTicketRecord | None:
        with self._lock:
            rec = self._by_sub.get(subscription_id)
            if rec is None or rec.tenant_id != tenant_id or rec.owner_user_id != user_id:
                return None
            return rec

    def verify_ws_ticket(self, session_id: str, subscription_id: str, raw_ticket: str) -> ObserveTicketRecord | None:
        """Verify and atomically consume a single-use short-lived WebSocket viewer ticket."""
        with self._lock:
            rec = self._by_sub.get(subscription_id)
            if rec is None or rec.session_id != session_id:
                return None
            if rec.revoked or rec.ended or rec.ticket_used or time.time() >= rec.expires_at_epoch:
                return None
            cand = _hash_ticket(raw_ticket)
            if not hmac.compare_digest(rec.ticket_hash, cand):
                return None
            rec.ticket_used = True
            return rec

    def revoke(self, subscription_id: str, *, reason: str = "VIEWER_CLOSED") -> ObserveTicketRecord | None:
        with self._lock:
            rec = self._by_sub.get(subscription_id)
            if rec is None:
                return None
            rec.revoked = True
            rec.ended = True
            rec.revoked_reason = reason
            return rec

    def revoke_session(self, session_id: str, *, reason: str = "SESSION_REVOKED") -> None:
        with self._lock:
            for rec in self._by_sub.values():
                if rec.session_id == session_id and not rec.ended:
                    rec.revoked = True
                    rec.ended = True
                    rec.revoked_reason = reason


@dataclass(slots=True)
class RelayViewerState:
    """Volatile per-viewer bounded queue on the API side when relaying over RPC from ToolGateway."""

    subscription_id: str
    session_id: str
    tenant_id: str
    owner_user_id: str
    tab_id: str
    fps: float
    image_format: Literal["jpeg", "webp"]
    paused: bool = False
    closed: bool = False
    frames_sent: int = 0
    bytes_sent: int = 0
    frames_dropped: int = 0
    last_frame_at: str | None = None
    queue: deque[ObserveEvent] = field(default_factory=deque)
    max_queue_size: int = 2
    wakeup: asyncio.Event = field(default_factory=asyncio.Event)
    stream_task: asyncio.Task[None] | None = None

    def push_frame(self, event: ObserveEvent) -> None:
        if self.closed or self.paused:
            return
        while len(self.queue) >= self.max_queue_size:
            self.queue.popleft()
            self.frames_dropped += 1
        self.queue.append(event)
        self.wakeup.set()

    def push_status_and_wipe(self, event: ObserveEvent) -> None:
        if self.closed:
            return
        if event.wipe_frame:
            self.frames_dropped += sum(1 for item in self.queue if item.kind == "frame")
            self.queue.clear()
        self.queue.append(event)
        self.wakeup.set()


def _parse_rpc_event(data: dict[str, Any]) -> ObserveEvent | None:
    kind = data.get("kind")
    if kind == "frame":
        raw_frame = data.get("frame")
        if not isinstance(raw_frame, dict):
            return None
        b64 = raw_frame.get("dataB64")
        if not isinstance(b64, str):
            return None
        try:
            raw_bytes = base64.b64decode(b64.encode("ascii"), validate=True)
        except Exception:
            return None
        frame = CapturedFrame(
            session_id=str(raw_frame["sessionId"]),
            tab_id=str(raw_frame["tabId"]),
            frame_seq=int(raw_frame["frameSeq"]),
            captured_at=str(raw_frame["capturedAt"]),
            width=int(raw_frame["width"]),
            height=int(raw_frame["height"]),
            mime_type="image/webp" if raw_frame.get("mimeType") == "image/webp" else "image/jpeg",
            session_generation=int(raw_frame["sessionGeneration"]),
            page_generation=int(raw_frame["pageGeneration"]),
            privacy_state="ALLOW",
            safe_origin=raw_frame.get("safeOrigin"),
            data=raw_bytes,
        )
        return ObserveEvent(
            kind="frame",
            state="LIVE",
            tab_id=str(data["tabId"]),
            session_generation=int(data["sessionGeneration"]),
            page_generation=int(data["pageGeneration"]),
            timestamp=str(data["timestamp"]),
            safe_origin=data.get("safeOrigin"),
            wipe_frame=False,
            frame=frame,
        )
    if kind == "status":
        return ObserveEvent(
            kind="status",
            state=data["state"],
            tab_id=str(data["tabId"]),
            session_generation=int(data["sessionGeneration"]),
            page_generation=int(data["pageGeneration"]),
            timestamp=str(data["timestamp"]),
            reason=data.get("reason"),
            safe_origin=data.get("safeOrigin"),
            wipe_frame=bool(data.get("wipeFrame", False)),
            frame=None,
        )
    return None


class RpcLiveObservationRelay:
    """Cross-process Live Observation relay speaking authenticated RPC to ToolGateway (or in-process ToolGateway)."""

    def __init__(
        self,
        client: RpcClient | None = None,
        *,
        tool_gateway: Any = None,
        default_config: FrameProducerConfig | None = None,
    ) -> None:
        if client is None and tool_gateway is None:
            raise ValueError("RpcLiveObservationRelay requires client or tool_gateway")
        self._client = client
        self._tool_gateway = tool_gateway
        self._config = default_config or FrameProducerConfig()
        self._viewers: dict[str, RelayViewerState] = {}
        self._rev_cache: dict[str, int] = {}

    @property
    def config(self) -> FrameProducerConfig:
        return self._config

    async def _call(self, method: str, body: dict[str, Any]) -> dict[str, Any]:
        if self._client is not None:
            return await self._client.call(method, body)
        gw = self._tool_gateway
        assert gw is not None
        if method == "browser.observe.status":
            res: dict[str, Any] = await gw.browser_observe_status(
                tenant_id=body["tenantId"], owner_user_id=body["ownerUserId"], session_id=body["sessionId"]
            )
            return res
        if method == "browser.observe.list_tabs":
            res = await gw.browser_observe_list_tabs(
                tenant_id=body["tenantId"], owner_user_id=body["ownerUserId"], session_id=body["sessionId"]
            )
            return res
        if method == "browser.observe.select_tab":
            res = await gw.browser_observe_select_tab(
                tenant_id=body["tenantId"],
                owner_user_id=body["ownerUserId"],
                session_id=body["sessionId"],
                tab_id=body["tabId"],
            )
            return res
        if method == "browser.observe.revoke":
            res = await gw.browser_observe_revoke(
                tenant_id=body["tenantId"],
                owner_user_id=body["ownerUserId"],
                session_id=body["sessionId"],
                reason=str(body.get("reason") or "REVOKED"),
            )
            return res
        if method == "browser.observe.reattach":
            res = await gw.browser_observe_reattach(
                tenant_id=body["tenantId"],
                owner_user_id=body["ownerUserId"],
                session_id=body["sessionId"],
                session_generation=int(body["sessionGeneration"]),
            )
            return res
        if method == "browser.takeover.input":
            extra_kw: dict[str, Any] = {}
            if body.get("workspaceId") is not None:
                extra_kw["workspace_id"] = str(body["workspaceId"])
            if body.get("leaseId") is not None:
                extra_kw["lease_id"] = str(body["leaseId"])
            if body.get("generation") is not None:
                extra_kw["generation"] = int(body["generation"])
            if body.get("sequence") is not None:
                extra_kw["sequence"] = int(body["sequence"])
            if body.get("idempotencyKey") is not None:
                extra_kw["idempotency_key"] = str(body["idempotencyKey"])
            if body.get("requestDigest") is not None:
                extra_kw["request_digest"] = str(body["requestDigest"])
            res = await gw.browser_takeover_input(
                tenant_id=str(body["tenantId"]),
                owner_user_id=str(body["ownerUserId"]),
                session_id=str(body["sessionId"]),
                event=dict(body["event"]),
                **extra_kw,
            )
            return res
        raise RpcError("FORBIDDEN_METHOD")

    async def _stream_subscribe(self, body: dict[str, Any]) -> AsyncGenerator[tuple[str, dict[str, Any]], None]:
        if self._client is not None:
            async for kind, data in self._client.stream("browser.observe.subscribe", body):
                yield kind, data
            return
        gw = self._tool_gateway
        assert gw is not None
        agen = gw.browser_observe_subscribe(
            tenant_id=body["tenantId"],
            owner_user_id=body["ownerUserId"],
            session_id=body["sessionId"],
            subscription_id=body["subscriptionId"],
            tab_id=body.get("tabId"),
            fps=body.get("fps"),
            image_format=body.get("imageFormat"),
        )
        async with contextlib.aclosing(agen):
            async for item in agen:
                if item.get("__final__") is not None:
                    yield "result", {k: v for k, v in item.items() if k != "__final__"}
                else:
                    yield "chunk", item

    async def get_status(self, session_id: str, *, tenant_id: str, owner_user_id: str) -> dict[str, Any]:
        try:
            res = await self._call(
                "browser.observe.status",
                {"tenantId": tenant_id, "ownerUserId": owner_user_id, "sessionId": session_id},
            )
        except RpcError as exc:
            reason = exc.message or exc.code or "LIVE_PRODUCER_UNAVAILABLE"
            return {"available": False, "hasSession": False, "reason": reason, "tabs": []}
        except Exception:
            return {"available": False, "hasSession": False, "reason": "LIVE_PRODUCER_UNAVAILABLE", "tabs": []}
        if isinstance(res.get("revocationCounter"), int):
            self._rev_cache[session_id] = int(res["revocationCounter"])
        return res

    async def revocation_counter_for(self, session_id: str, *, tenant_id: str, owner_user_id: str) -> int | None:
        st = await self.get_status(session_id, tenant_id=tenant_id, owner_user_id=owner_user_id)
        if not st.get("hasSession"):
            return None
        rc = st.get("revocationCounter")
        return int(rc) if isinstance(rc, int) else None

    def cached_revocation_counter_for(self, session_id: str) -> int | None:
        return self._rev_cache.get(session_id)

    async def list_tabs(self, session_id: str, *, tenant_id: str, owner_user_id: str) -> list[dict[str, Any]]:
        res = await self._call(
            "browser.observe.list_tabs",
            {"tenantId": tenant_id, "ownerUserId": owner_user_id, "sessionId": session_id},
        )
        raw_tabs = res.get("tabs")
        return list(raw_tabs) if isinstance(raw_tabs, list) else []

    async def select_tab(self, session_id: str, tab_id: str, *, tenant_id: str, owner_user_id: str) -> dict[str, Any]:
        try:
            res = await self._call(
                "browser.observe.select_tab",
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "sessionId": session_id,
                    "tabId": tab_id,
                },
            )
        except RpcError as exc:
            if exc.code == "TAB_NOT_FOUND":
                raise HTTPException(404, detail={"error": "TAB_NOT_FOUND"}) from None
            if exc.code in ("SESSION_NOT_ACTIVE", "SESSION_NOT_FOUND"):
                raise HTTPException(
                    409, detail={"error": "OBSERVATION_ADMISSION_CONFLICT", "reason": exc.code}
                ) from None
            raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"}) from None
        for viewer in list(self._viewers.values()):
            if viewer.session_id == session_id and not viewer.closed:
                viewer.tab_id = str(res["tabId"])
                viewer.push_status_and_wipe(
                    ObserveEvent(
                        kind="status",
                        state="CONNECTING",
                        tab_id=viewer.tab_id,
                        session_generation=1,
                        page_generation=int(res["pageGeneration"]),
                        timestamp=datetime.now(UTC).isoformat(),
                        reason="TAB_SWITCHED",
                        safe_origin=res.get("safeOrigin"),
                        wipe_frame=True,
                    )
                )
        return res

    def register_subscription(self, rec: ObserveTicketRecord) -> RelayViewerState:
        viewer = RelayViewerState(
            subscription_id=rec.subscription_id,
            session_id=rec.session_id,
            tenant_id=rec.tenant_id,
            owner_user_id=rec.owner_user_id,
            tab_id=rec.tab_id,
            fps=rec.fps,
            image_format=rec.image_format,
            max_queue_size=self._config.max_queue_size,
        )
        self._viewers[rec.subscription_id] = viewer
        return viewer

    def get_viewer(self, subscription_id: str) -> RelayViewerState | None:
        return self._viewers.get(subscription_id)

    def start_stream(self, subscription_id: str) -> None:
        viewer = self._viewers.get(subscription_id)
        if viewer is None or viewer.closed or viewer.paused:
            return
        if viewer.stream_task is not None and not viewer.stream_task.done():
            return
        viewer.stream_task = asyncio.create_task(self._pump_stream(viewer))

    async def _pump_stream(self, viewer: RelayViewerState) -> None:
        body: dict[str, Any] = {
            "tenantId": viewer.tenant_id,
            "ownerUserId": viewer.owner_user_id,
            "sessionId": viewer.session_id,
            "subscriptionId": viewer.subscription_id,
            "tabId": viewer.tab_id,
            "fps": viewer.fps,
            "imageFormat": viewer.image_format,
        }
        try:
            agen = self._stream_subscribe(body)
            async with contextlib.aclosing(agen):
                async for kind, data in agen:
                    if viewer.closed or viewer.paused:
                        return
                    if kind != "chunk":
                        continue
                    msg_kind = data.get("kind")
                    if msg_kind == "heartbeat":
                        continue
                    if msg_kind == "subscribed":
                        if isinstance(data.get("revocationCounter"), int):
                            self._rev_cache[viewer.session_id] = int(data["revocationCounter"])
                        continue
                    evt = _parse_rpc_event(data)
                    if evt is None:
                        continue
                    if evt.kind == "frame":
                        viewer.push_frame(evt)
                    else:
                        viewer.push_status_and_wipe(evt)
                        if evt.state == "ENDED":
                            viewer.closed = True
                            return
        except asyncio.CancelledError:
            return
        except Exception:
            if not viewer.closed and not viewer.paused:
                viewer.push_status_and_wipe(
                    ObserveEvent(
                        kind="status",
                        state="DISCONNECTED",
                        tab_id=viewer.tab_id,
                        session_generation=0,
                        page_generation=0,
                        timestamp=datetime.now(UTC).isoformat(),
                        reason="RELAY_DISCONNECTED",
                        wipe_frame=True,
                    )
                )

    async def pause_viewer(self, subscription_id: str) -> None:
        viewer = self._viewers.get(subscription_id)
        if viewer is None:
            return
        viewer.paused = True
        viewer.queue.clear()
        task = viewer.stream_task
        viewer.stream_task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task

    async def resume_viewer(self, subscription_id: str) -> None:
        viewer = self._viewers.get(subscription_id)
        if viewer is None or viewer.closed:
            return
        viewer.paused = False
        self.start_stream(subscription_id)

    async def unsubscribe(self, subscription_id: str) -> None:
        viewer = self._viewers.pop(subscription_id, None)
        if viewer is None:
            return
        viewer.closed = True
        viewer.queue.clear()
        viewer.wakeup.set()
        task = viewer.stream_task
        viewer.stream_task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task

    async def pop_event(self, subscription_id: str, *, wait_seconds: float = 0.5) -> ObserveEvent | None:
        viewer = self._viewers.get(subscription_id)
        if viewer is None:
            return None
        if viewer.queue:
            evt = viewer.queue.popleft()
            if not viewer.queue:
                viewer.wakeup.clear()
            return evt
        if viewer.closed:
            return None
        viewer.wakeup.clear()
        if viewer.queue:
            return viewer.queue.popleft()
        try:
            await asyncio.wait_for(viewer.wakeup.wait(), timeout=wait_seconds)
        except TimeoutError:
            return None
        if viewer.queue:
            evt = viewer.queue.popleft()
            if not viewer.queue:
                viewer.wakeup.clear()
            return evt
        return None

    async def revoke_session(
        self,
        session_id: str,
        *,
        reason: str = "REVOKED",
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        self._rev_cache[session_id] = self._rev_cache.get(session_id, 0) + 1
        eff_tenant = tenant_id
        eff_owner = owner_user_id
        tasks_to_cancel: list[asyncio.Task[None]] = []
        for viewer in list(self._viewers.values()):
            if viewer.session_id == session_id:
                eff_tenant = eff_tenant or viewer.tenant_id
                eff_owner = eff_owner or viewer.owner_user_id
                viewer.push_status_and_wipe(
                    ObserveEvent(
                        kind="status",
                        state="ENDED",
                        tab_id=viewer.tab_id,
                        session_generation=0,
                        page_generation=0,
                        timestamp=datetime.now(UTC).isoformat(),
                        reason=reason,
                        wipe_frame=True,
                    )
                )
                viewer.closed = True
                viewer.wakeup.set()
                if viewer.stream_task is not None and not viewer.stream_task.done():
                    viewer.stream_task.cancel()
                    tasks_to_cancel.append(viewer.stream_task)
                    viewer.stream_task = None
        for t in tasks_to_cancel:
            with contextlib.suppress(BaseException):
                await t
        if eff_tenant and eff_owner:
            with contextlib.suppress(Exception):
                res = await self._call(
                    "browser.observe.revoke",
                    {
                        "tenantId": eff_tenant,
                        "ownerUserId": eff_owner,
                        "sessionId": session_id,
                        "reason": reason,
                    },
                )
                if isinstance(res.get("revocationCounter"), int):
                    self._rev_cache[session_id] = int(res["revocationCounter"])

    async def reattach_session(
        self,
        session_id: str,
        *,
        session_generation: int,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        if not tenant_id or not owner_user_id:
            return
        with contextlib.suppress(Exception):
            res = await self._call(
                "browser.observe.reattach",
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "sessionId": session_id,
                    "sessionGeneration": session_generation,
                },
            )
            if isinstance(res.get("revocationCounter"), int):
                self._rev_cache[session_id] = int(res["revocationCounter"])

    async def forward_takeover_input(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        session_id: str,
        event: TakeoverInputEvent,
        workspace_id: str | None = None,
        lease_id: str | None = None,
        generation: int | None = None,
        sequence: int | None = None,
        idempotency_key: str | None = None,
        request_digest: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "kind": event.kind,
            "sensitive": bool(event.sensitive),
        }
        if event.x is not None:
            payload["x"] = event.x
        if event.y is not None:
            payload["y"] = event.y
        if event.selector is not None:
            payload["selector"] = event.selector
        if event.text is not None:
            payload["text"] = event.text
        if event.key is not None:
            payload["key"] = event.key
        if event.delta_x is not None:
            payload["deltaX"] = event.delta_x
        if event.delta_y is not None:
            payload["deltaY"] = event.delta_y
        if event.url is not None:
            payload["url"] = event.url
        rpc_body: dict[str, Any] = {
            "tenantId": tenant_id,
            "ownerUserId": owner_user_id,
            "sessionId": session_id,
            "event": payload,
        }
        if workspace_id is not None:
            rpc_body["workspaceId"] = workspace_id
        if lease_id is not None:
            rpc_body["leaseId"] = lease_id
        if generation is not None:
            rpc_body["generation"] = int(generation)
        if sequence is not None:
            rpc_body["sequence"] = int(sequence)
        if idempotency_key is not None:
            rpc_body["idempotencyKey"] = idempotency_key
        if request_digest is not None:
            rpc_body["requestDigest"] = request_digest
        try:
            return await self._call("browser.takeover.input", rpc_body)
        except RpcError as exc:
            if exc.code in (
                "UNSUPPORTED_INPUT_KIND",
                "FORBIDDEN_NAVIGATION_SCHEME",
                "TAKEOVER_LEASE_NOT_ACTIVE",
                "TAKEOVER_LEASE_MISMATCH",
                "TAKEOVER_LEASE_EXPIRED",
                "TAKEOVER_GENERATION_STALE",
                "TICKET_OWNER_MISMATCH",
                "TAKEOVER_INPUT_OUT_OF_ORDER",
                "IDEMPOTENCY_PAYLOAD_MISMATCH",
                "TAKEOVER_INPUT_ALREADY_FINALIZED",
                "TAKEOVER_INPUT_LIMIT_EXCEEDED",
                "TAKEOVER_AUTHORITY_UNAVAILABLE",
                "TAKEOVER_HANDBACK_PENDING",
                "TAKEOVER_INPUT_ALREADY_CLAIMED",
                "TAKEOVER_INPUT_UNKNOWN_EFFECT",
                "TAKEOVER_INPUT_REJECTED",
                "TAKEOVER_RESERVATION_REQUIRED",
                "TAKEOVER_SESSION_BUSY",
                "TAKEOVER_INPUT_IN_FLIGHT",
                "SESSION_CLOSED",
                "SESSION_NOT_FOUND",
            ):
                raise TakeoverError(exc.code, code=exc.code) from None
            raise TakeoverError("TAKEOVER_INPUT_SINK_UNAVAILABLE", code="TAKEOVER_INPUT_SINK_UNAVAILABLE") from None
        except (OSError, TimeoutError, ConnectionError):
            raise TakeoverError("TAKEOVER_INPUT_SINK_UNAVAILABLE", code="TAKEOVER_INPUT_SINK_UNAVAILABLE") from None


class BrowserObserveHub:
    """Combines LiveObservationManager / RpcLiveObservationRelay and ObserveTicketRegistry for API + Worker."""

    def __init__(
        self,
        *,
        manager: LiveObservationManager | None = None,
        relay: RpcLiveObservationRelay | None = None,
        tickets: ObserveTicketRegistry | None = None,
        takeover_manager: TakeoverHandoffManager | None = None,
        takeover_input_sink: Callable[[str, TakeoverInputEvent], Any] | None = None,
        admission_lookup: AdmissionLookupFn | None = None,
        require_ws_origin: bool = False,
        auth_check_interval_s: float = 0.4,
        ws_send_timeout_s: float = 2.0,
    ) -> None:
        self.manager = manager
        self.relay = relay
        self.tickets = tickets or ObserveTicketRegistry()
        self.takeover_manager = takeover_manager or TakeoverHandoffManager()
        self.takeover_input_sink = takeover_input_sink
        self._session_takeover_sinks: dict[str, Callable[[str, TakeoverInputEvent], Any]] = {}
        self.admission_lookup = admission_lookup
        self.require_ws_origin = require_ws_origin
        self.auth_check_interval_s = auth_check_interval_s
        self.ws_send_timeout_s = max(0.1, min(float(ws_send_timeout_s), 30.0))

    @property
    def has_backend(self) -> bool:
        return self.manager is not None or self.relay is not None

    def register_takeover_input_sink(self, session_id: str, sink: Callable[[str, TakeoverInputEvent], Any]) -> None:
        self._session_takeover_sinks[session_id] = sink

    def unregister_takeover_input_sink(self, session_id: str) -> None:
        self._session_takeover_sinks.pop(session_id, None)

    def resolve_takeover_input_sink(self, session_id: str) -> Callable[[str, TakeoverInputEvent], Any] | None:
        return self._session_takeover_sinks.get(session_id) or self.takeover_input_sink

    async def revoke_session(
        self,
        session_id: str,
        *,
        reason: str = "REVOKED",
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        self.tickets.revoke_session(session_id, reason=reason)
        if reason != "HUMAN_TAKEOVER":
            self.takeover_manager.revoke_session(session_id, reason=reason)
        if self.manager is not None:
            self.manager.revoke_session(session_id, reason=reason)
        if self.relay is not None:
            await self.relay.revoke_session(
                session_id,
                reason=reason,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
            )

    async def reattach_session(
        self,
        session_id: str,
        *,
        session_generation: int,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        if self.manager is not None:
            from aiagent_browser import State as BrowserState

            self.manager.attach_session(
                session_id,
                state=BrowserState.ACTIVE,
                mode="AGENT",
                session_generation=session_generation,
            )
        if self.relay is not None:
            await self.relay.reattach_session(
                session_id,
                session_generation=session_generation,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
            )

    async def unsubscribe(self, subscription_id: str) -> None:
        if self.manager is not None:
            self.manager.unsubscribe(subscription_id)
        if self.relay is not None:
            await self.relay.unsubscribe(subscription_id)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateObservationRequest(_StrictModel):
    tab_id: str | None = Field(default=None, alias="tabId", min_length=1, max_length=64)
    fps: float | None = Field(default=None, ge=0.2, le=5.0)
    format: Literal["jpeg", "webp"] | None = Field(default=None)


class SwitchTabRequest(_StrictModel):
    tab_id: str = Field(alias="tabId", min_length=1, max_length=64)


class IssueTakeoverTicketRequest(_StrictModel):
    reason: str = Field(default="NEEDS_LOGIN", min_length=1, max_length=64)
    ttl_seconds: int | None = Field(default=None, alias="ttlSeconds", ge=1, le=300)


class RedeemTakeoverTicketRequest(_StrictModel):
    ticket: str = Field(min_length=16, max_length=256)
    lease_ttl_seconds: int | None = Field(default=None, alias="leaseTtlSeconds", ge=1, le=3600)


class TakeoverInputRequest(_StrictModel):
    lease_id: str = Field(alias="leaseId", min_length=1, max_length=128)
    kind: Literal["click", "type", "key", "scroll", "navigate", "submit"]
    x: float | None = Field(default=None)
    y: float | None = Field(default=None)
    selector: str | None = Field(default=None, max_length=256)
    text: str | None = Field(default=None, max_length=4096)
    key: str | None = Field(default=None, max_length=64)
    delta_x: int | None = Field(default=None, alias="deltaX")
    delta_y: int | None = Field(default=None, alias="deltaY")
    url: str | None = Field(default=None, max_length=2048)
    sensitive: bool = Field(default=False)
    sequence: int | None = Field(default=None, ge=1)
    idempotency_key: str | None = Field(default=None, alias="idempotencyKey", min_length=1, max_length=128)


class TakeoverHandbackRequest(_StrictModel):
    lease_id: str | None = Field(default=None, alias="leaseId", min_length=1, max_length=128)
    storage_state_attached: bool = Field(default=False, alias="storageStateAttached")


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["Pragma"] = "no-cache"


def build_browser_observe_router(
    *,
    get_db: Callable[[], Any],
    scope_dep: Callable[..., Any],
    hub: BrowserObserveHub,
    enabled: Callable[[], bool] = browser_live_observe_enabled,
    profile: str = "production",
) -> APIRouter:
    router = APIRouter(tags=["browser-live-observation"])
    lookup_admission: AdmissionLookupFn = hub.admission_lookup or pg_admission_lookup(get_db)
    if hub.takeover_manager._db is None and get_db is not None:
        hub.takeover_manager.bind_db(get_db)

    def _is_available() -> tuple[bool, str]:
        env_profile = os.environ.get("AIAGENT_PROFILE", "").strip().lower()
        if profile == "production" or env_profile == "production":
            allowed, reason, _ = evaluate_browser_live_observe_production_gates()
            return allowed, reason
        if enabled is not browser_live_observe_enabled:
            if not enabled():
                return False, "BROWSER_LIVE_OBSERVE_DISABLED"
            return True, "OK"
        return browser_live_observe_availability_decision(profile=profile)

    def _require_enabled() -> None:
        avail, _ = _is_available()
        if not avail:
            raise HTTPException(503, detail={"error": "LIVE_OBSERVATION_UNAVAILABLE"})

    def _require_backend() -> tuple[LiveObservationManager | None, RpcLiveObservationRelay | None]:
        if hub.manager is None and hub.relay is None:
            raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
        return hub.manager, hub.relay

    def _scope_ids(scope: Any) -> tuple[str, str, str]:
        return str(scope.tenant_id), str(scope.user_id), str(scope.workspace_id)

    scope_dep_type = Annotated[Any, Depends(scope_dep)]

    @router.get("/v1/browser/sessions/{session_id}/live-observation")
    async def get_live_observation_status(session_id: str, response: Response, s: scope_dep_type) -> dict[str, Any]:
        _no_store(response)
        _require_enabled()
        if not is_uuid7(session_id):
            raise HTTPException(404)
        tenant_id, user_id, _ = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        block_reason = snap.admission_block_reason()
        tabs_payload: list[dict[str, Any]] = []
        active_tab_id = "tab-1"
        available = False
        mgr, relay = hub.manager, hub.relay
        if mgr is not None and mgr.has_session(session_id):
            available = block_reason is None
            with contextlib.suppress(Exception):
                tabs = await mgr.list_tabs(session_id)
                tabs_payload = [
                    {
                        "tabId": t.tab_id,
                        "title": t.title,
                        "safeOrigin": t.safe_origin,
                        "active": t.active,
                        "pageGeneration": t.page_generation,
                    }
                    for t in tabs
                ]
                for t in tabs:
                    if t.active:
                        active_tab_id = t.tab_id
                        break
        elif relay is not None:
            st = await relay.get_status(session_id, tenant_id=tenant_id, owner_user_id=user_id)
            if st.get("hasSession"):
                available = block_reason is None
                raw_tabs = st.get("tabs")
                if isinstance(raw_tabs, list):
                    tabs_payload = list(raw_tabs)
                if isinstance(st.get("activeTabId"), str):
                    active_tab_id = st["activeTabId"]
                for tab_item in tabs_payload:
                    if tab_item.get("active") and isinstance(tab_item.get("tabId"), str):
                        active_tab_id = tab_item["tabId"]
                        break
            elif block_reason is None:
                block_reason = str(st.get("reason") or "LIVE_PRODUCER_UNAVAILABLE")
        elif block_reason is None:
            block_reason = "BROWSER_WORKER_OBSERVE_UNWIRED"
        return {
            "schemaVersion": "1.0",
            "sessionId": snap.session_id,
            "taskId": snap.task_id,
            "runId": snap.run_id,
            "observationAvailable": available,
            "blockReason": block_reason,
            "state": snap.state,
            "mode": snap.mode,
            "sessionGeneration": snap.session_generation,
            "tabs": tabs_payload,
            "activeTabId": active_tab_id,
            "supportedTransports": [_OBSERVE_SUBPROTOCOL],
            "observeOnly": True,
        }

    @router.post("/v1/browser/sessions/{session_id}/observations", status_code=201)
    async def create_observation(
        session_id: str,
        request: Request,
        response: Response,
        s: scope_dep_type,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> dict[str, Any]:
        _no_store(response)
        _require_enabled()
        if not is_uuid7(session_id):
            raise HTTPException(404)
        raw_body = await request.body()
        if len(raw_body) > 16 * 1024:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        parsed_body: dict[str, Any] = {}
        if raw_body:
            try:
                loaded = fast_json_loads(raw_body)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
            if not isinstance(loaded, dict):
                raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
            parsed_body = loaded
        req_model = CreateObservationRequest.model_validate(parsed_body)

        tenant_id, user_id, _ = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        block_reason = snap.admission_block_reason()
        if block_reason is not None:
            raise HTTPException(409, detail={"error": "OBSERVATION_ADMISSION_CONFLICT", "reason": block_reason})

        mgr, relay = _require_backend()
        payload_sha = sha256_hex(canonical_json(parsed_body))

        if mgr is not None:
            if not mgr.has_session(session_id):
                raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
            tabs = await mgr.list_tabs(session_id)
            if not tabs:
                raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
            target_tab = next(
                (t for t in tabs if (req_model.tab_id is None and t.active) or t.tab_id == req_model.tab_id), None
            )
            if target_tab is None:
                raise HTTPException(404, detail={"error": "TAB_NOT_FOUND"})
            if req_model.tab_id is not None and not target_tab.active:
                target_tab = await mgr.select_tab(session_id, req_model.tab_id)
            rev_counter = mgr.revocation_counter_for(session_id)
            if rev_counter is None:
                raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
            chosen_fps = min(float(req_model.fps or mgr.config.fps), mgr.config.max_fps)
            chosen_fmt: Literal["jpeg", "webp"] = req_model.format or mgr.config.image_format
            target_tab_id = target_tab.tab_id
            target_page_gen = target_tab.page_generation
        else:
            assert relay is not None
            st = await relay.get_status(session_id, tenant_id=tenant_id, owner_user_id=user_id)
            if not st.get("hasSession"):
                raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
            raw_tabs = st.get("tabs")
            if not isinstance(raw_tabs, list) or not raw_tabs:
                raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
            target_tab_dict = next(
                (
                    t
                    for t in raw_tabs
                    if (req_model.tab_id is None and t.get("active")) or t.get("tabId") == req_model.tab_id
                ),
                None,
            )
            if target_tab_dict is None:
                raise HTTPException(404, detail={"error": "TAB_NOT_FOUND"})
            if req_model.tab_id is not None and not target_tab_dict.get("active"):
                target_tab_dict = await relay.select_tab(
                    session_id, req_model.tab_id, tenant_id=tenant_id, owner_user_id=user_id
                )
            raw_rev = st.get("revocationCounter")
            if not isinstance(raw_rev, int):
                raise HTTPException(503, detail={"error": "LIVE_PRODUCER_UNAVAILABLE"})
            rev_counter = raw_rev
            raw_cfg = st.get("config")
            cfg: dict[str, Any] = raw_cfg if isinstance(raw_cfg, dict) else {}
            max_fps = float(cfg.get("maxFps", relay.config.max_fps))
            default_fps = float(cfg.get("fps", relay.config.fps))
            max_viewers = int(cfg.get("maxViewersPerSession", relay.config.max_viewers_per_session))
            if int(st.get("activeViewers", 0)) >= max_viewers:
                raise HTTPException(429, detail={"error": "OBSERVATION_CAPACITY_EXCEEDED"})
            chosen_fps = min(float(req_model.fps or default_fps), max_fps)
            default_fmt_raw = cfg.get("imageFormat", relay.config.image_format)
            default_fmt: Literal["jpeg", "webp"] = "webp" if default_fmt_raw == "webp" else "jpeg"
            chosen_fmt = req_model.format or default_fmt
            target_tab_id = str(target_tab_dict["tabId"])
            target_page_gen = int(target_tab_dict["pageGeneration"])

        if idempotency_key:
            if len(idempotency_key) > 128:
                raise HTTPException(400, detail={"error": "INVALID_IDEMPOTENCY_KEY"})
            existing = hub.tickets.lookup_idempotency(tenant_id, user_id, session_id, idempotency_key, payload_sha)
            if existing is not None:
                rotated = hub.tickets.rotate_ticket(existing)
                return {
                    "schemaVersion": "1.0",
                    "subscriptionId": existing.subscription_id,
                    "sessionId": session_id,
                    "tabId": existing.tab_id,
                    "sessionGeneration": existing.session_generation,
                    "pageGeneration": existing.page_generation,
                    "transport": "ws_frames",
                    "subprotocol": _OBSERVE_SUBPROTOCOL,
                    "wsPath": f"/v1/browser/sessions/{session_id}/observations/{existing.subscription_id}/frames",
                    "ticket": rotated,
                    "expiresAt": existing.expires_at_iso,
                    "observeOnly": True,
                }

        rec, raw_ticket = hub.tickets.mint(
            snap,
            tab_id=target_tab_id,
            page_generation=target_page_gen,
            revocation_counter=rev_counter,
            fps=chosen_fps,
            image_format=chosen_fmt,
            idem_key=idempotency_key,
            payload_sha=payload_sha,
        )
        try:
            if mgr is not None:
                mgr.subscribe(
                    session_id,
                    rec.subscription_id,
                    tab_id=target_tab_id,
                    fps=chosen_fps,
                    image_format=chosen_fmt,
                )
            else:
                assert relay is not None
                relay.register_subscription(rec)
        except Exception:
            hub.tickets.revoke(rec.subscription_id, reason="SUBSCRIBE_FAILED")
            raise HTTPException(429, detail={"error": "OBSERVATION_CAPACITY_EXCEEDED"}) from None

        return {
            "schemaVersion": "1.0",
            "subscriptionId": rec.subscription_id,
            "sessionId": session_id,
            "tabId": rec.tab_id,
            "sessionGeneration": rec.session_generation,
            "pageGeneration": rec.page_generation,
            "transport": "ws_frames",
            "subprotocol": _OBSERVE_SUBPROTOCOL,
            "wsPath": f"/v1/browser/sessions/{session_id}/observations/{rec.subscription_id}/frames",
            "ticket": raw_ticket,
            "expiresAt": rec.expires_at_iso,
            "observeOnly": True,
        }

    @router.get("/v1/browser/sessions/{session_id}/observations/{subscription_id}")
    async def get_observation_subscription(
        session_id: str,
        subscription_id: str,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        _require_enabled()
        if not is_uuid7(session_id) or not is_uuid7(subscription_id):
            raise HTTPException(404)
        tenant_id, user_id, _ = _scope_ids(s)
        rec = hub.tickets.get_for_owner(subscription_id, tenant_id, user_id)
        if rec is None or rec.session_id != session_id:
            raise HTTPException(404)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        mgr, relay = _require_backend()
        if mgr is not None:
            rev_counter = mgr.revocation_counter_for(session_id)
            viewer: Any = mgr.get_viewer(subscription_id)
        else:
            assert relay is not None
            rev_counter = await relay.revocation_counter_for(session_id, tenant_id=tenant_id, owner_user_id=user_id)
            viewer = relay.get_viewer(subscription_id)
        mismatch = rec.matches_admission(snap, rev_counter)
        state_str = "ENDED" if mismatch else ("PAUSED" if viewer and viewer.paused else "LIVE")
        return {
            "schemaVersion": "1.0",
            "subscriptionId": rec.subscription_id,
            "sessionId": session_id,
            "tabId": viewer.tab_id if viewer else rec.tab_id,
            "state": state_str,
            "blockReason": mismatch,
            "expiresAt": rec.expires_at_iso,
            "lastFrameAt": viewer.last_frame_at if viewer else None,
            "framesSent": viewer.frames_sent if viewer else 0,
            "framesDropped": viewer.frames_dropped if viewer else 0,
            "bytesSent": viewer.bytes_sent if viewer else 0,
            "observeOnly": True,
        }

    @router.post("/v1/browser/sessions/{session_id}/observations/{subscription_id}/tab")
    async def switch_observation_tab(
        session_id: str,
        subscription_id: str,
        request: Request,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        _require_enabled()
        if not is_uuid7(session_id) or not is_uuid7(subscription_id):
            raise HTTPException(404)
        raw_body = await request.body()
        try:
            loaded = fast_json_loads(raw_body) if raw_body else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        req_model = SwitchTabRequest.model_validate(loaded)
        tenant_id, user_id, _ = _scope_ids(s)
        rec = hub.tickets.get_for_owner(subscription_id, tenant_id, user_id)
        if rec is None or rec.session_id != session_id:
            raise HTTPException(404)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        mgr, relay = _require_backend()
        if mgr is not None:
            mismatch = rec.matches_admission(snap, mgr.revocation_counter_for(session_id))
            if mismatch is not None:
                raise HTTPException(409, detail={"error": "OBSERVATION_ADMISSION_CONFLICT", "reason": mismatch})
            tabs = await mgr.list_tabs(session_id)
            if not any(t.tab_id == req_model.tab_id for t in tabs):
                raise HTTPException(404, detail={"error": "TAB_NOT_FOUND"})
            selected = await mgr.select_tab(session_id, req_model.tab_id)
            rec.tab_id = selected.tab_id
            rec.page_generation = selected.page_generation
            return {
                "schemaVersion": "1.0",
                "subscriptionId": subscription_id,
                "sessionId": session_id,
                "tabId": selected.tab_id,
                "safeOrigin": selected.safe_origin,
                "pageGeneration": selected.page_generation,
                "observeOnly": True,
            }
        assert relay is not None
        rev_counter = await relay.revocation_counter_for(session_id, tenant_id=tenant_id, owner_user_id=user_id)
        mismatch = rec.matches_admission(snap, rev_counter)
        if mismatch is not None:
            raise HTTPException(409, detail={"error": "OBSERVATION_ADMISSION_CONFLICT", "reason": mismatch})
        selected_dict = await relay.select_tab(session_id, req_model.tab_id, tenant_id=tenant_id, owner_user_id=user_id)
        rec.tab_id = str(selected_dict["tabId"])
        rec.page_generation = int(selected_dict["pageGeneration"])
        return {
            "schemaVersion": "1.0",
            "subscriptionId": subscription_id,
            "sessionId": session_id,
            "tabId": rec.tab_id,
            "safeOrigin": selected_dict.get("safeOrigin"),
            "pageGeneration": rec.page_generation,
            "observeOnly": True,
        }

    @router.post("/v1/browser/sessions/{session_id}/observations/{subscription_id}/close")
    async def close_observation(
        session_id: str,
        subscription_id: str,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        _require_enabled()
        if not is_uuid7(session_id) or not is_uuid7(subscription_id):
            raise HTTPException(404)
        tenant_id, user_id, _ = _scope_ids(s)
        rec = hub.tickets.get_for_owner(subscription_id, tenant_id, user_id)
        if rec is None or rec.session_id != session_id:
            raise HTTPException(404)
        hub.tickets.revoke(subscription_id, reason="VIEWER_CLOSED")
        await hub.unsubscribe(subscription_id)
        return {
            "schemaVersion": "1.0",
            "subscriptionId": subscription_id,
            "sessionId": session_id,
            "state": "ENDED",
            "observeOnly": True,
        }

    @router.websocket("/v1/browser/sessions/{session_id}/observations/{subscription_id}/frames")
    async def stream_observation_frames(websocket: WebSocket, session_id: str, subscription_id: str) -> None:
        avail, _ = _is_available()
        if not avail or (hub.manager is None and hub.relay is None):
            await websocket.close(code=1013, reason="LIVE_OBSERVATION_UNAVAILABLE")
            return
        if not is_uuid7(session_id) or not is_uuid7(subscription_id):
            await websocket.close(code=1008, reason="NOT_FOUND")
            return
        # Never accept tickets or auth tokens in URL query parameters.
        if any(k.lower() in _FORBIDDEN_QUERY_KEYS for k in websocket.query_params):
            await websocket.close(code=1008, reason="QUERY_TOKEN_FORBIDDEN")
            return

        has_session_cookie = bool(websocket.cookies.get("aiagent_session"))
        require_origin = hub.require_ws_origin or has_session_cookie or (profile == "production")
        if not _same_origin_ws(websocket, require_origin=require_origin):
            await websocket.close(code=1008, reason="ORIGIN_MISMATCH")
            return

        raw_ticket, wants_subprotocol = _extract_ws_ticket(websocket)
        if not raw_ticket:
            await websocket.close(code=1008, reason="TICKET_REQUIRED")
            return

        rec = hub.tickets.verify_ws_ticket(session_id, subscription_id, raw_ticket)
        if rec is None:
            await websocket.close(code=1008, reason="TICKET_INVALID")
            return

        # If web session cookie is present, bind WS upgrade to matching authenticated web session.
        if has_session_cookie:
            raw_cookie = websocket.cookies.get("aiagent_session") or ""
            if len(raw_cookie) > 256:
                await websocket.close(code=1008, reason="UNAUTHENTICATED")
                return
            c_hash = sha256_bytes(raw_cookie.encode("utf-8"))
            row = await asyncio.to_thread(get_db().one, "SELECT * FROM agent.resolve_web_session(%s)", (c_hash,))
            if row is None or str(row["tenant_id"]) != rec.tenant_id or str(row["user_id"]) != rec.owner_user_id:
                await websocket.close(code=1008, reason="SESSION_MISMATCH")
                return

        mgr, relay = hub.manager, hub.relay
        snap = await lookup_admission(rec.tenant_id, rec.owner_user_id, session_id)
        if snap is None:
            await websocket.close(code=1008, reason="NOT_FOUND")
            return
        if mgr is not None:
            rev_counter: int | None = mgr.revocation_counter_for(session_id)
            viewer: Any = mgr.get_viewer(subscription_id)
        else:
            assert relay is not None
            rev_counter = await relay.revocation_counter_for(
                session_id, tenant_id=rec.tenant_id, owner_user_id=rec.owner_user_id
            )
            viewer = relay.get_viewer(subscription_id)
        mismatch = rec.matches_admission(snap, rev_counter)
        if mismatch is not None:
            await websocket.close(code=1008, reason=mismatch[:100])
            return
        if viewer is None or viewer.closed:
            await websocket.close(code=1008, reason="SUBSCRIPTION_CLOSED")
            return

        if wants_subprotocol:
            await websocket.accept(subprotocol=_OBSERVE_SUBPROTOCOL)
        else:
            await websocket.accept()

        if relay is not None:
            relay.start_stream(subscription_id)

        await websocket.send_json(
            {
                "type": "status",
                "sessionId": session_id,
                "subscriptionId": subscription_id,
                "state": "CONNECTING",
                "tabId": viewer.tab_id,
                "sessionGeneration": rec.session_generation,
                "pageGeneration": rec.page_generation,
                "wipeFrame": False,
                "observeOnly": True,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )

        stop_event = asyncio.Event()
        close_reason = "ENDED"

        async def _reject_input() -> None:
            nonlocal close_reason
            close_reason = "INPUT_FORBIDDEN"
            with contextlib.suppress(Exception):
                await websocket.send_json({"type": "error", "code": "INPUT_FORBIDDEN"})
            with contextlib.suppress(Exception):
                await websocket.close(code=1008, reason="INPUT_FORBIDDEN")
            stop_event.set()

        async def _reader() -> None:
            nonlocal close_reason
            try:
                while not stop_event.is_set():
                    msg = await websocket.receive()
                    msg_type = msg.get("type")
                    if msg_type == "websocket.disconnect":
                        close_reason = "VIEWER_DISCONNECTED"
                        stop_event.set()
                        return
                    if msg.get("bytes") is not None:
                        await _reject_input()
                        return
                    text = msg.get("text")
                    if not isinstance(text, str) or len(text) > 1024:
                        await _reject_input()
                        return
                    try:
                        cmd = fast_json_loads(text)
                    except ValueError:
                        await _reject_input()
                        return
                    if not isinstance(cmd, dict):
                        await _reject_input()
                        return
                    action = cmd.get("type")
                    if action not in _ALLOWED_VIEWER_COMMANDS or set(cmd.keys()) != {"type"}:
                        await _reject_input()
                        return
                    if action == "pause":
                        if mgr is not None:
                            mgr.pause_viewer(subscription_id)
                        elif relay is not None:
                            await relay.pause_viewer(subscription_id)
                        await websocket.send_json(
                            {
                                "type": "status",
                                "sessionId": session_id,
                                "subscriptionId": subscription_id,
                                "state": "PAUSED",
                                "reason": "VIEWER_PAUSED",
                                "tabId": viewer.tab_id,
                                "wipeFrame": False,
                                "timestamp": datetime.now(UTC).isoformat(),
                            }
                        )
                    elif action == "resume":
                        if mgr is not None:
                            mgr.resume_viewer(subscription_id)
                        elif relay is not None:
                            await relay.resume_viewer(subscription_id)
                        await websocket.send_json(
                            {
                                "type": "status",
                                "sessionId": session_id,
                                "subscriptionId": subscription_id,
                                "state": "CONNECTING",
                                "reason": "VIEWER_RESUMED",
                                "tabId": viewer.tab_id,
                                "wipeFrame": False,
                                "timestamp": datetime.now(UTC).isoformat(),
                            }
                        )
                    elif action == "ping":
                        await websocket.send_json({"type": "pong", "ts": datetime.now(UTC).isoformat()})
                    elif action == "close":
                        close_reason = "VIEWER_CLOSED"
                        stop_event.set()
                        return
            except WebSocketDisconnect:
                close_reason = "VIEWER_DISCONNECTED"
                stop_event.set()
            except Exception:
                close_reason = "STREAM_ERROR"
                stop_event.set()

        async def _current_rev(*, live_rpc: bool) -> int | None:
            if mgr is not None:
                return mgr.revocation_counter_for(session_id)
            assert relay is not None
            if live_rpc:
                return await relay.revocation_counter_for(
                    session_id, tenant_id=rec.tenant_id, owner_user_id=rec.owner_user_id
                )
            return relay.cached_revocation_counter_for(session_id)

        async def _writer() -> None:
            nonlocal close_reason
            last_auth_check = 0.0
            try:
                while not stop_event.is_set():
                    now_mono = time.monotonic()
                    if now_mono - last_auth_check >= hub.auth_check_interval_s:
                        last_auth_check = now_mono
                        cur_snap = await lookup_admission(rec.tenant_id, rec.owner_user_id, session_id)
                        if cur_snap is None:
                            close_reason = "SESSION_NOT_FOUND"
                            await _send_terminal_and_close("ENDED", close_reason, wipe=True)
                            return
                        cur_mismatch = rec.matches_admission(cur_snap, await _current_rev(live_rpc=True))
                        if cur_mismatch is not None:
                            close_reason = cur_mismatch
                            await _send_terminal_and_close("ENDED", cur_mismatch, wipe=True)
                            return

                    wait_s = min(0.25, hub.auth_check_interval_s)
                    if mgr is not None:
                        evt = await mgr.pop_event(subscription_id, wait_seconds=wait_s)
                    else:
                        assert relay is not None
                        evt = await relay.pop_event(subscription_id, wait_seconds=wait_s)
                    if evt is None:
                        if viewer.closed:
                            await asyncio.sleep(0.01)
                        continue
                    if evt.kind == "status":
                        if (
                            evt.state == "CONNECTING"
                            and evt.session_generation == rec.session_generation
                            and evt.tab_id == rec.tab_id
                            and evt.page_generation > rec.page_generation
                        ):
                            rec.page_generation = evt.page_generation
                        try:
                            await asyncio.wait_for(
                                websocket.send_json(_encode_status_payload(subscription_id, session_id, evt)),
                                timeout=hub.ws_send_timeout_s,
                            )
                        except TimeoutError:
                            close_reason = "SLOW_CONSUMER"
                            await _send_terminal_and_close("ENDED", "SLOW_CONSUMER", wipe=True)
                            return
                        if evt.state in ("ENDED", "DISCONNECTED"):
                            close_reason = evt.reason or evt.state
                            with contextlib.suppress(Exception):
                                await websocket.close(
                                    code=1000 if evt.state == "ENDED" else 1013,
                                    reason=close_reason[:100],
                                )
                            stop_event.set()
                            return
                        continue

                    # Linearized final pre-send gate: re-verify live admission & revocation immediately before sending bytes.
                    cur_snap = await lookup_admission(rec.tenant_id, rec.owner_user_id, session_id)
                    if cur_snap is None:
                        await _send_terminal_and_close("ENDED", "SESSION_NOT_FOUND", wipe=True)
                        return
                    cur_mismatch = rec.matches_admission(cur_snap, await _current_rev(live_rpc=True))
                    if cur_mismatch is not None:
                        await _send_terminal_and_close("ENDED", cur_mismatch, wipe=True)
                        return
                    if (
                        viewer.closed
                        or stop_event.is_set()
                        or evt.frame is None
                        or evt.frame.session_generation != rec.session_generation
                        or evt.frame.tab_id != rec.tab_id
                        or evt.frame.page_generation != rec.page_generation
                        or evt.frame.privacy_state != "ALLOW"
                    ):
                        continue
                    payload = _encode_binary_frame(subscription_id, evt)
                    if viewer.closed or stop_event.is_set():
                        return
                    try:
                        await asyncio.wait_for(websocket.send_bytes(payload), timeout=hub.ws_send_timeout_s)
                    except TimeoutError:
                        close_reason = "SLOW_CONSUMER"
                        await _send_terminal_and_close("ENDED", "SLOW_CONSUMER", wipe=True)
                        return
                    viewer.frames_sent += 1
                    viewer.bytes_sent += len(payload)
                    viewer.last_frame_at = evt.frame.captured_at
            except WebSocketDisconnect:
                stop_event.set()
            except Exception:
                stop_event.set()

        async def _send_terminal_and_close(state_str: str, reason: str, *, wipe: bool) -> None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    websocket.send_json(
                        {
                            "type": "status",
                            "sessionId": session_id,
                            "subscriptionId": subscription_id,
                            "state": state_str,
                            "reason": reason,
                            "tabId": viewer.tab_id,
                            "wipeFrame": wipe,
                            "timestamp": datetime.now(UTC).isoformat(),
                        }
                    ),
                    timeout=0.5,
                )
            with contextlib.suppress(Exception):
                await asyncio.wait_for(websocket.close(code=1008, reason=reason[:100]), timeout=0.5)
            stop_event.set()

        reader_task = asyncio.create_task(_reader())
        writer_task = asyncio.create_task(_writer())
        try:
            await stop_event.wait()
        finally:
            stop_event.set()
            reader_task.cancel()
            writer_task.cancel()
            with contextlib.suppress(BaseException):
                await asyncio.gather(reader_task, writer_task, return_exceptions=True)
            hub.tickets.revoke(subscription_id, reason=close_reason)
            await hub.unsubscribe(subscription_id)

    def _raise_takeover_http(exc: TakeoverError) -> None:
        code = exc.code
        if code in ("TICKET_OWNER_MISMATCH", "TICKET_INVALID", "FORBIDDEN_NAVIGATION_SCHEME"):
            raise HTTPException(403, detail={"error": code}) from None
        if code in ("TICKET_EXPIRED", "TICKET_REVOKED"):
            raise HTTPException(410, detail={"error": code}) from None
        if code == "SESSION_NOT_FOUND":
            raise HTTPException(404, detail={"error": code}) from None
        if code in (
            "TICKET_REPLAYED",
            "CONCURRENT_TAKEOVER_DENIED",
            "AGENT_PAUSED_FOR_TAKEOVER",
            "TAKEOVER_LEASE_NOT_ACTIVE",
            "TAKEOVER_LEASE_MISMATCH",
            "TAKEOVER_LEASE_EXPIRED",
            "TAKEOVER_GENERATION_STALE",
            "SESSION_CLOSED",
            "TAKEOVER_INPUT_OUT_OF_ORDER",
            "IDEMPOTENCY_PAYLOAD_MISMATCH",
            "TAKEOVER_INPUT_ALREADY_FINALIZED",
            "TAKEOVER_INPUT_IN_FLIGHT",
            "TAKEOVER_INPUT_OUTCOME_UNKNOWN",
            "TAKEOVER_INPUT_UNKNOWN_EFFECT",
            "TAKEOVER_INPUT_REJECTED",
            "TAKEOVER_RESERVATION_REQUIRED",
            "TAKEOVER_INPUT_ALREADY_CLAIMED",
            "TAKEOVER_HANDBACK_PENDING",
            "TAKEOVER_EXECUTION_OWNER_MISMATCH",
            "TAKEOVER_INPUT_STATE_CONFLICT",
        ):
            raise HTTPException(409, detail={"error": code}) from None
        if code == "TAKEOVER_INPUT_LIMIT_EXCEEDED":
            raise HTTPException(429, detail={"error": code}) from None
        if code in ("TAKEOVER_INPUT_SINK_UNAVAILABLE", "TAKEOVER_AUTHORITY_UNAVAILABLE"):
            raise HTTPException(503, detail={"error": code}) from None
        raise HTTPException(422, detail={"error": code}) from None

    @router.post("/v1/browser/sessions/{session_id}/takeover/ticket", status_code=201)
    async def issue_takeover_ticket(
        session_id: str,
        request: Request,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        if not is_uuid7(session_id):
            raise HTTPException(404)
        raw_body = await request.body()
        if len(raw_body) > 16 * 1024:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        parsed_body: dict[str, Any] = {}
        if raw_body:
            try:
                loaded = fast_json_loads(raw_body)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
            if not isinstance(loaded, dict):
                raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
            parsed_body = loaded
        req_model = IssueTakeoverTicketRequest.model_validate(parsed_body)
        tenant_id, user_id, workspace_id = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        if snap.state == "CLOSED" or not snap.scope_active:
            raise HTTPException(409, detail={"error": "TAKEOVER_NOT_ALLOWED"})
        try:
            rec, raw_ticket = hub.takeover_manager.issue_ticket(
                tenant_id=tenant_id,
                owner_id=user_id,
                workspace_id=snap.workspace_id or workspace_id,
                session_id=session_id,
                reason=req_model.reason,
                ttl_seconds=req_model.ttl_seconds,
            )
        except TakeoverError as exc:
            _raise_takeover_http(exc)
        return {
            "schemaVersion": "1.0",
            "sessionId": session_id,
            "ticketId": rec.ticket_id,
            "ticket": raw_ticket,
            "audience": rec.audience,
            "reason": rec.reason,
            "expiresAt": datetime.fromtimestamp(rec.expires_at, tz=UTC).isoformat(),
            "capsolverPolicy": CAPSOLVER_POLICY_REASON,
        }

    @router.post("/v1/browser/sessions/{session_id}/takeover/redeem")
    async def redeem_takeover_ticket(
        session_id: str,
        request: Request,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        if not is_uuid7(session_id):
            raise HTTPException(404)
        raw_body = await request.body()
        if len(raw_body) > 16 * 1024:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        try:
            loaded = fast_json_loads(raw_body) if raw_body else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(loaded, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        req_model = RedeemTakeoverTicketRequest.model_validate(loaded)
        tenant_id, user_id, workspace_id = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        if snap.state == "CLOSED" or not snap.scope_active:
            raise HTTPException(409, detail={"error": "SESSION_NOT_ACTIVE"})
        eff_workspace = snap.workspace_id or workspace_id
        try:
            lease = hub.takeover_manager.redeem_ticket(
                raw_ticket=req_model.ticket,
                tenant_id=tenant_id,
                owner_id=user_id,
                workspace_id=eff_workspace,
                session_id=session_id,
                lease_ttl_seconds=req_model.lease_ttl_seconds,
            )
        except TakeoverError as exc:
            _raise_takeover_http(exc)
        await hub.revoke_session(
            session_id,
            reason="HUMAN_TAKEOVER",
            tenant_id=tenant_id,
            owner_user_id=user_id,
        )
        return {
            "schemaVersion": "1.0",
            **lease.to_safe_dict(),
            "mode": "HUMAN",
            "capsolverPolicy": CAPSOLVER_POLICY_REASON,
        }

    @router.post("/v1/browser/sessions/{session_id}/takeover/input")
    async def forward_takeover_input(
        session_id: str,
        request: Request,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        if not is_uuid7(session_id):
            raise HTTPException(404)
        raw_body = await request.body()
        if len(raw_body) > 32 * 1024:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        try:
            loaded = fast_json_loads(raw_body) if raw_body else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(loaded, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        req_model = TakeoverInputRequest.model_validate(loaded)
        tenant_id, user_id, workspace_id = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        if snap.state == "CLOSED" or not snap.scope_active:
            raise HTTPException(409, detail={"error": "SESSION_NOT_ACTIVE"})
        eff_workspace = snap.workspace_id or workspace_id
        evt = TakeoverInputEvent(
            kind=req_model.kind,
            x=req_model.x,
            y=req_model.y,
            selector=req_model.selector,
            text=req_model.text,
            key=req_model.key,
            delta_x=req_model.delta_x,
            delta_y=req_model.delta_y,
            url=req_model.url,
            sensitive=req_model.sensitive,
            sequence=req_model.sequence,
            idempotency_key=req_model.idempotency_key,
        )
        resolved_sink = hub.resolve_takeover_input_sink(session_id)
        try:
            if resolved_sink is not None:
                res = await asyncio.to_thread(
                    hub.takeover_manager.forward_human_input,
                    lease_id=req_model.lease_id,
                    tenant_id=tenant_id,
                    owner_id=user_id,
                    workspace_id=eff_workspace,
                    session_id=session_id,
                    event=evt,
                    sink=resolved_sink,
                )
            elif hub.relay is not None:
                # R17-02: Authorize, sequence-check, and reserve receipt BEFORE RPC side effect!
                resv = await asyncio.to_thread(
                    hub.takeover_manager.reserve_human_input,
                    lease_id=req_model.lease_id,
                    tenant_id=tenant_id,
                    owner_id=user_id,
                    workspace_id=eff_workspace,
                    session_id=session_id,
                    event=evt,
                )
                if resv.get("deduplicated"):
                    res = dict(resv["cachedResult"])
                else:
                    try:
                        rpc_res = await hub.relay.forward_takeover_input(
                            tenant_id=tenant_id,
                            owner_user_id=user_id,
                            workspace_id=eff_workspace,
                            session_id=session_id,
                            lease_id=req_model.lease_id,
                            generation=int(resv["generation"]),
                            sequence=int(resv["sequence"]),
                            idempotency_key=str(resv["idempotencyKey"]),
                            request_digest=str(resv["requestDigest"]),
                            event=evt,
                        )
                    except TakeoverError as exc:
                        final_status = (
                            "REJECTED"
                            if exc.code
                            in (
                                "UNSUPPORTED_INPUT_KIND",
                                "FORBIDDEN_NAVIGATION_SCHEME",
                                "TAKEOVER_LEASE_NOT_ACTIVE",
                                "TAKEOVER_LEASE_MISMATCH",
                                "TAKEOVER_LEASE_EXPIRED",
                                "TAKEOVER_GENERATION_STALE",
                                "TICKET_OWNER_MISMATCH",
                                "SESSION_CLOSED",
                                "SESSION_NOT_FOUND",
                            )
                            else "UNKNOWN"
                        )
                        await asyncio.to_thread(
                            hub.takeover_manager.finalize_human_input,
                            tenant_id=tenant_id,
                            owner_id=user_id,
                            workspace_id=eff_workspace,
                            session_id=session_id,
                            lease_id=req_model.lease_id,
                            idempotency_key=str(resv["idempotencyKey"]),
                            request_digest=str(resv["requestDigest"]),
                            event=evt,
                            input_count=int(resv["inputCount"]),
                            status=final_status,
                            sink_result=None,
                        )
                        raise
                    except Exception:
                        await asyncio.to_thread(
                            hub.takeover_manager.finalize_human_input,
                            tenant_id=tenant_id,
                            owner_id=user_id,
                            workspace_id=eff_workspace,
                            session_id=session_id,
                            lease_id=req_model.lease_id,
                            idempotency_key=str(resv["idempotencyKey"]),
                            request_digest=str(resv["requestDigest"]),
                            event=evt,
                            input_count=int(resv["inputCount"]),
                            status="UNKNOWN",
                            sink_result=None,
                        )
                        raise
                    res = await asyncio.to_thread(
                        hub.takeover_manager.finalize_human_input,
                        tenant_id=tenant_id,
                        owner_id=user_id,
                        workspace_id=eff_workspace,
                        session_id=session_id,
                        lease_id=req_model.lease_id,
                        idempotency_key=str(resv["idempotencyKey"]),
                        request_digest=str(resv["requestDigest"]),
                        event=evt,
                        input_count=int(resv["inputCount"]),
                        status="APPLIED",
                        sink_result=rpc_res,
                    )
            else:
                raise TakeoverError("TAKEOVER_INPUT_SINK_UNAVAILABLE", code="TAKEOVER_INPUT_SINK_UNAVAILABLE")
        except TakeoverError as exc:
            _raise_takeover_http(exc)
        return {"schemaVersion": "1.0", **res}

    @router.post("/v1/browser/sessions/{session_id}/takeover/handback")
    async def handback_takeover_control(
        session_id: str,
        request: Request,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        if not is_uuid7(session_id):
            raise HTTPException(404)
        raw_body = await request.body()
        if len(raw_body) > 16 * 1024:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        parsed_body: dict[str, Any] = {}
        if raw_body:
            try:
                loaded = fast_json_loads(raw_body)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
            if not isinstance(loaded, dict):
                raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
            parsed_body = loaded
        req_model = TakeoverHandbackRequest.model_validate(parsed_body)
        tenant_id, user_id, workspace_id = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        if snap.state == "CLOSED" or not snap.scope_active:
            raise HTTPException(409, detail={"error": "SESSION_NOT_ACTIVE"})
        eff_workspace = snap.workspace_id or workspace_id
        try:
            res = hub.takeover_manager.handback(
                lease_id=req_model.lease_id,
                tenant_id=tenant_id,
                owner_id=user_id,
                workspace_id=eff_workspace,
                session_id=session_id,
                storage_state_attached=req_model.storage_state_attached,
            )
        except TakeoverError as exc:
            _raise_takeover_http(exc)
        await hub.reattach_session(
            session_id,
            session_generation=int(res.get("generation") or 1),
            tenant_id=tenant_id,
            owner_user_id=user_id,
        )
        return {"schemaVersion": "1.0", **res}

    @router.get("/v1/browser/sessions/{session_id}/takeover/status")
    async def get_takeover_status(
        session_id: str,
        response: Response,
        s: scope_dep_type,
    ) -> dict[str, Any]:
        _no_store(response)
        if not is_uuid7(session_id):
            raise HTTPException(404)
        tenant_id, user_id, _ = _scope_ids(s)
        snap = await lookup_admission(tenant_id, user_id, session_id)
        if snap is None:
            raise HTTPException(404)
        return {"schemaVersion": "1.0", **hub.takeover_manager.status_snapshot(session_id, tenant_id=tenant_id)}

    return router


def build_default_observe_hub(tool_gateway: Any = None, *, profile: str = "production") -> BrowserObserveHub:
    """Resolve in-process LiveObservationManager or cross-process RpcLiveObservationRelay when enabled."""
    mgr: LiveObservationManager | None = None
    relay: RpcLiveObservationRelay | None = None
    if browser_live_observe_availability_decision(profile=profile)[0]:
        if tool_gateway is not None:
            executors = getattr(tool_gateway, "_executors", None) or getattr(tool_gateway, "executors", None)
            if isinstance(executors, dict):
                for ex in executors.values():
                    live_obs = getattr(ex, "live_observer", None)
                    if live_obs is not None:
                        mgr = live_obs
                        break
                    if hasattr(ex, "attach_live_observer") and hasattr(ex, "_worker"):
                        origins = allowed_observe_origins_from_env()
                        try:
                            mgr = ex.attach_live_observer(
                                allowed_origins=origins,
                                allow_insecure_http=(profile != "production"),
                                producer_config=FrameProducerConfig(),
                            )
                            break
                        except Exception:
                            mgr = None
            if mgr is None and hasattr(tool_gateway, "browser_observe_status"):
                relay = RpcLiveObservationRelay(tool_gateway=tool_gateway)
        if mgr is None and relay is None:
            endpoint = (os.environ.get("AIAGENT_TOOL_GATEWAY_ENDPOINT") or "").strip()
            rpc_key = config.secret("AIAGENT_API_TOOL_GATEWAY_RPC_KEY", required=False) or config.secret(
                "AIAGENT_API_TOOL_RPC_KEY", required=False
            )
            if endpoint and rpc_key is not None:
                try:
                    key_bytes = bytes.fromhex(rpc_key.reveal().strip())
                except ValueError:
                    key_bytes = b""
                if len(key_bytes) >= 32:
                    relay = RpcLiveObservationRelay(client=RpcClient(endpoint, "api", key_bytes))
    wired_sink: Callable[[str, TakeoverInputEvent], Any] | None = None
    if tool_gateway is not None:
        executors = getattr(tool_gateway, "_executors", None) or getattr(tool_gateway, "executors", None)
        if isinstance(executors, dict):
            for ex in executors.values():
                candidate = getattr(ex, "forward_takeover_input", None)
                if callable(candidate):
                    wired_sink = candidate
                    break
    if relay is None and wired_sink is None and browser_live_observe_availability_decision(profile=profile)[0]:
        if tool_gateway is not None and hasattr(tool_gateway, "browser_takeover_input"):
            relay = RpcLiveObservationRelay(tool_gateway=tool_gateway)
        else:
            endpoint = (os.environ.get("AIAGENT_TOOL_GATEWAY_ENDPOINT") or "").strip()
            try:
                rpc_key = config.secret("AIAGENT_API_TOOL_GATEWAY_RPC_KEY", required=False) or config.secret(
                    "AIAGENT_API_TOOL_RPC_KEY", required=False
                )
            except config.ConfigError:
                rpc_key = None
            if endpoint and rpc_key is not None:
                try:
                    key_bytes = bytes.fromhex(rpc_key.reveal().strip())
                except ValueError:
                    key_bytes = b""
                if len(key_bytes) >= 32:
                    relay = RpcLiveObservationRelay(client=RpcClient(endpoint, "api", key_bytes))
    return BrowserObserveHub(
        manager=mgr,
        relay=relay,
        tickets=ObserveTicketRegistry(),
        takeover_input_sink=wired_sink,
        require_ws_origin=(profile == "production"),
    )


__all__ = [
    "AdmissionLookupFn",
    "BrowserObserveHub",
    "ObserveAdmissionSnapshot",
    "ObserveTicketRecord",
    "ObserveTicketRegistry",
    "PrivacyGate",
    "RelayViewerState",
    "RpcLiveObservationRelay",
    "TakeoverHandoffManager",
    "allowed_observe_origins_from_env",
    "browser_live_observe_availability_decision",
    "browser_live_observe_enabled",
    "build_browser_observe_router",
    "build_default_observe_hub",
    "evaluate_browser_live_observe_production_gates",
    "pg_admission_lookup",
]
