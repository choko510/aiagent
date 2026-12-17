"""Strict Observe vs Human Takeover session controller, One-time Handoff Tickets & Exclusive Control Lease (R10).

Implements:
- Legacy `BrowserSessionControl` (BE-28, BE-29) for session-level observe/takeover transitions.
- `TakeoverHandoffManager` (SPEC-GAP-0038, HND-003, HND-007, HND-008, HND-017..023):
  - Cryptographically random one-time handoff tickets (`secrets.token_urlsafe(32)`), stored ONLY as SHA-256 hash,
    strictly bound to `(tenant_id, owner_id, workspace_id, session_id)`, short TTL (default 120s, max 300s),
    single-use (`TICKET_REPLAYED`), explicit revocation (`TICKET_REVOKED`), expiration (`TICKET_EXPIRED`),
    and cross-tenant/cross-owner rejection (`TICKET_OWNER_MISMATCH`).
  - Exclusive control lease: pauses Agent (`AGENT_PAUSED_FOR_TAKEOVER`), rejects concurrent takeovers
    (`CONCURRENT_TAKEOVER_DENIED`), forwards bounded human input events (`click`, `type`, `key`, `scroll`,
    `navigate`, `submit`) without exposing credentials/cookies to LLM or audit logs, and cleanly hands back control.
  - Explicit CapSolver fail-closed policy (`CAPSOLVER_DISABLED_BY_POLICY`): routes detected CAPTCHA/login
    challenges to manual human takeover (`NEEDS_LOGIN` / `CAPTCHA_CHALLENGE`) without automatic bypass.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import urlsplit

CAPSOLVER_POLICY_REASON = "CAPSOLVER_DISABLED_BY_POLICY"
TAKEOVER_AUDIENCE = "browser-takeover"
ALLOWED_TAKEOVER_INPUT_KINDS: frozenset[str] = frozenset({"click", "type", "key", "scroll", "navigate", "submit"})

_SENSITIVE_AUDIT_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "cookie",
        "cookies",
        "set-cookie",
        "set_cookie",
        "authorization",
        "auth",
        "otp",
        "totp",
        "mfa",
        "pin",
        "cvv",
        "cvc",
        "text",
        "ticket",
        "raw_ticket",
        "storage_state",
        "storagestate",
        "credential",
        "credentials",
    }
)

_SENSITIVE_VALUE_RE = re.compile(
    r"(?:bearer\s+\S+|cookie\s*[:=]\s*\S+|set-cookie\s*[:=]\s*\S+|password\s*[:=]\s*\S+|sessionid\s*=\s*\S+)",
    re.IGNORECASE,
)


class ObservationMode(StrEnum):
    NONE = "none"
    OBSERVE = "observe"
    TAKEOVER = "takeover"


class TakeoverState(StrEnum):
    """Canonical Human Takeover authority states aligned with PostgreSQL browser_sessions."""

    AGENT = "AGENT"
    TAKEOVER_REQUESTED = "TAKEOVER_REQUESTED"
    HUMAN = "HUMAN"
    HANDBACK_PENDING = "HANDBACK_PENDING"
    PAUSED = "PAUSED"
    REVOKED = "REVOKED"
    CLOSED = "CLOSED"


class TakeoverError(PermissionError):
    """Raised on unauthorized viewer, origin violation, ticket failure, or agent action during human takeover."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code: str = code or message


SENSITIVE_URL_TOKENS: tuple[str, ...] = ("/login", "/signin", "/oauth", "/checkout", "/payment", "/billing", "/2fa")


def evaluate_capsolver_policy(*, origin: str | None = None, challenge_kind: str = "captcha") -> tuple[bool, str]:
    """Fail-closed CapSolver policy (HND-017..023).

    CapSolver is explicitly kept DISABLED by safety/ToS policy; all CAPTCHA and login challenges
    must route to manual human takeover (`NEEDS_LOGIN` / `CAPTCHA_CHALLENGE`) or safe stop.
    """
    del origin, challenge_kind
    return False, CAPSOLVER_POLICY_REASON


@dataclass(frozen=True, slots=True)
class ChallengeRouteDecision:
    """Routing decision for detected login/2FA/CAPTCHA challenges."""

    challenge_kind: Literal["login", "two_factor", "captcha", "access_denied"]
    route: Literal["HUMAN_TAKEOVER"]
    takeover_reason: Literal["NEEDS_LOGIN", "CAPTCHA_CHALLENGE"]
    capsolver_allowed: bool = False
    capsolver_reason: str = CAPSOLVER_POLICY_REASON


def classify_challenge_route(
    challenge_kind: Literal["login", "two_factor", "captcha", "access_denied"],
    *,
    origin: str | None = None,
) -> ChallengeRouteDecision:
    """Deterministically route detected challenges to manual Human Takeover (never auto-bypass)."""
    allowed, policy_reason = evaluate_capsolver_policy(origin=origin, challenge_kind=challenge_kind)
    takeover_reason: Literal["NEEDS_LOGIN", "CAPTCHA_CHALLENGE"] = (
        "CAPTCHA_CHALLENGE" if challenge_kind == "captcha" else "NEEDS_LOGIN"
    )
    return ChallengeRouteDecision(
        challenge_kind=challenge_kind,
        route="HUMAN_TAKEOVER",
        takeover_reason=takeover_reason,
        capsolver_allowed=allowed,
        capsolver_reason=policy_reason,
    )


def _hash_takeover_ticket(raw_ticket: str) -> str:
    return hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()


MAX_LEASE_TTL_SECONDS = 1800


def compute_input_request_digest(event: TakeoverInputEvent, *, digest_key_hex: str | None = None) -> str:
    """Compute a deterministic keyed HMAC-SHA256 (when lease key is provided) or SHA-256 digest of a takeover input payload.

    Using a per-lease 256-bit random HMAC key prevents offline dictionary/brute-force attacks against low-entropy
    passwords or OTP codes even if receipt rows are read (R18-06).
    """
    payload = {
        "kind": event.kind,
        "x": event.x,
        "y": event.y,
        "selector": event.selector,
        "text": event.text,
        "key": event.key,
        "delta_x": event.delta_x,
        "delta_y": event.delta_y,
        "url": event.url,
        "sensitive": bool(event.sensitive),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if isinstance(digest_key_hex, str) and len(digest_key_hex) == 64 and digest_key_hex != ("0" * 64):
        try:
            key_bytes = bytes.fromhex(digest_key_hex)
            return hmac.new(key_bytes, raw, hashlib.sha256).hexdigest()
        except ValueError:
            pass
    return hashlib.sha256(raw).hexdigest()


def _now_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, tz=UTC).isoformat()


def _sanitize_url_for_audit(raw_url: str | None) -> str | None:
    if not raw_url or not isinstance(raw_url, str):
        return None
    try:
        parts = urlsplit(raw_url.strip())
    except ValueError:
        return "[REDACTED_URL]"
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return "[REDACTED_URL]"
    default_port = 443 if scheme == "https" else 80
    try:
        port = parts.port
    except ValueError:
        return "[REDACTED_URL]"
    host_part = f"{host}:{port}" if port is not None and port != default_port else host
    # Strip userinfo, query string, and fragment to prevent token/credential leakage.
    return f"{scheme}://{host_part}{parts.path or '/'}"


def scrub_takeover_audit_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively scrub credentials, cookies, tokens, typed text, and raw tickets from audit/API dicts."""
    cleaned: dict[str, Any] = {}
    for key, val in payload.items():
        low_key = str(key).strip().lower()
        if low_key in _SENSITIVE_AUDIT_KEYS or any(
            tok in low_key for tok in ("password", "passwd", "secret", "cookie", "token", "otp", "credential")
        ):
            cleaned[str(key)] = "[REDACTED]"
            continue
        if isinstance(val, Mapping):
            cleaned[str(key)] = scrub_takeover_audit_payload(val)
        elif isinstance(val, str):
            if _SENSITIVE_VALUE_RE.search(val):
                cleaned[str(key)] = "[REDACTED]"
            else:
                cleaned[str(key)] = val
        elif isinstance(val, (list, tuple)):
            out_list: list[Any] = []
            for item in val:
                if isinstance(item, Mapping):
                    out_list.append(scrub_takeover_audit_payload(item))
                elif isinstance(item, str) and _SENSITIVE_VALUE_RE.search(item):
                    out_list.append("[REDACTED]")
                else:
                    out_list.append(item)
            cleaned[str(key)] = out_list
        else:
            cleaned[str(key)] = val
    return cleaned


@dataclass(frozen=True, slots=True)
class TakeoverInputEvent:
    """Single bounded human input event forwarded during an exclusive Takeover lease."""

    kind: Literal["click", "type", "key", "scroll", "navigate", "submit"]
    x: float | None = None
    y: float | None = None
    selector: str | None = None
    text: str | None = None
    key: str | None = None
    delta_x: int | None = None
    delta_y: int | None = None
    url: str | None = None
    sensitive: bool = False
    sequence: int | None = None
    idempotency_key: str | None = None

    def to_safe_audit_dict(self) -> dict[str, Any]:
        """Return strictly redacted metadata for audit logs (never includes typed text or credentials)."""
        detail: dict[str, Any] = {
            "kind": self.kind,
            "sensitive": bool(self.sensitive or self.text is not None),
        }
        if self.x is not None:
            detail["x"] = float(self.x)
        if self.y is not None:
            detail["y"] = float(self.y)
        if self.selector is not None:
            detail["selector"] = self.selector[:128]
        if self.text is not None:
            detail["textMasked"] = True
            detail["charCount"] = len(self.text)
        if self.key is not None:
            is_single_char = len(self.key) == 1
            detail["key"] = "[REDACTED]" if (self.sensitive or is_single_char) else self.key[:32]
        if self.delta_x is not None:
            detail["deltaX"] = int(self.delta_x)
        if self.delta_y is not None:
            detail["deltaY"] = int(self.delta_y)
        if self.url is not None:
            detail["safeUrl"] = _sanitize_url_for_audit(self.url)
        return detail


@dataclass(slots=True)
class TakeoverTicketRecord:
    """Server-side one-time handoff ticket metadata (stores SHA-256 hash ONLY, never plaintext ticket)."""

    ticket_id: str
    ticket_hash: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    session_id: str
    audience: str
    reason: str
    issued_at: float
    expires_at: float
    consumed: bool = False
    consumed_at: float | None = None
    revoked: bool = False
    revoked_at: float | None = None
    revoked_reason: str | None = None

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "ticketId": self.ticket_id,
            "tenantId": self.tenant_id,
            "ownerId": self.owner_id,
            "workspaceId": self.workspace_id,
            "sessionId": self.session_id,
            "audience": self.audience,
            "reason": self.reason,
            "issuedAt": _now_iso(self.issued_at),
            "expiresAt": _now_iso(self.expires_at),
            "consumed": self.consumed,
            "revoked": self.revoked,
        }


@dataclass(slots=True)
class TakeoverLease:
    """Exclusive human control lease that pauses Agent execution until handback or revocation."""

    lease_id: str
    ticket_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    session_id: str
    reason: str
    acquired_at: float
    expires_at: float
    agent_paused: bool = True
    active: bool = True
    input_count: int = 0
    generation: int = 1
    storage_state_attached: bool = False

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "leaseId": self.lease_id,
            "ticketId": self.ticket_id,
            "sessionId": self.session_id,
            "reason": self.reason,
            "acquiredAt": _now_iso(self.acquired_at),
            "expiresAt": _now_iso(self.expires_at),
            "agentPaused": self.agent_paused,
            "active": self.active,
            "inputCount": self.input_count,
            "generation": self.generation,
            "storageStateAttached": self.storage_state_attached,
        }


@dataclass(frozen=True, slots=True)
class TakeoverAuditEvent:
    """Credential-free audit record for Human Takeover & Login Handoff lifecycle."""

    event_type: str
    session_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    timestamp: str
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "eventType": self.event_type,
            "sessionId": self.session_id,
            "tenantId": self.tenant_id,
            "ownerId": self.owner_id,
            "workspaceId": self.workspace_id,
            "timestamp": self.timestamp,
            "detail": dict(self.detail),
        }


class TakeoverHandoffManager:
    """Cryptographically sound One-time Handoff Ticket & Exclusive Control Lease manager (R10)."""

    def __init__(
        self,
        *,
        default_ticket_ttl_s: int = 120,
        max_ticket_ttl_s: int = 300,
        default_lease_ttl_s: int = 1800,
        max_inputs_per_lease: int = 500,
        clock: Callable[[], float] | None = None,
        db: Any = None,
    ) -> None:
        if not (1 <= default_ticket_ttl_s <= max_ticket_ttl_s <= 300):
            raise ValueError("ticket TTL must satisfy 1 <= default_ticket_ttl_s <= max_ticket_ttl_s <= 300")
        if default_lease_ttl_s <= 0:
            raise ValueError("default_lease_ttl_s must be positive")
        if max_inputs_per_lease <= 0:
            raise ValueError("max_inputs_per_lease must be positive")
        self._default_ticket_ttl_s = default_ticket_ttl_s
        self._max_ticket_ttl_s = max_ticket_ttl_s
        self._default_lease_ttl_s = default_lease_ttl_s
        self._max_inputs_per_lease = max_inputs_per_lease
        self._clock: Callable[[], float] = clock or time.time
        self._db: Any = db
        self._lock = threading.RLock()
        self._tickets_by_id: dict[str, TakeoverTicketRecord] = {}
        self._active_leases: dict[str, TakeoverLease] = {}
        self._paused_sessions: dict[str, tuple[str, str, str, int]] = {}
        self._session_states: dict[str, TakeoverState] = {}
        self._session_generations: dict[str, int] = {}
        self._last_input_seq: dict[str, int] = {}
        self._input_idem_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self._audit: list[TakeoverAuditEvent] = []

    def bind_db(self, db: Any) -> None:
        """Attach a PostgreSQL Database handle (or zero-arg getter) for durable authority."""
        self._db = db

    def _resolve_db(self) -> Any:
        if self._db is None:
            return None
        return self._db() if callable(self._db) else self._db

    @staticmethod
    def _is_uuid_like(val: str) -> bool:
        return bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", val))

    def _query_pg_session_state(self, session_id: str, tenant_id: str | None = None) -> dict[str, Any] | None:
        db = self._resolve_db()
        if db is None or not self._is_uuid_like(session_id):
            return None
        if tenant_id is not None and not self._is_uuid_like(tenant_id):
            return None
        try:
            with db.tx(tenant=tenant_id) as c:
                if tenant_id:
                    row = c.execute(
                        "SELECT state, mode, generation, closed_at, takeover_reason"
                        " FROM agent.browser_sessions WHERE tenant_id=%s AND id=%s",
                        (tenant_id, session_id),
                    ).fetchone()
                else:
                    row = c.execute(
                        "SELECT state, mode, generation, closed_at, takeover_reason"
                        " FROM agent.browser_sessions WHERE id=%s",
                        (session_id,),
                    ).fetchone()
                return dict(row) if row is not None else None
        except Exception:
            return None

    def _record_audit(
        self,
        *,
        event_type: str,
        session_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        detail: Mapping[str, Any] | None = None,
    ) -> None:
        now = self._clock()
        self._audit.append(
            TakeoverAuditEvent(
                event_type=event_type,
                session_id=session_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                timestamp=_now_iso(now),
                detail=scrub_takeover_audit_payload(detail or {}),
            )
        )

    def _expire_stale_lease_locked(self, session_id: str) -> TakeoverLease | None:
        lease = self._active_leases.get(session_id)
        if lease is None:
            return None
        if not lease.active or self._clock() >= lease.expires_at:
            lease.active = False
            # R16-04: Expired human control lease MUST NOT auto-resume AGENT; hold in PAUSED until explicit handback.
            lease.agent_paused = True
            self._active_leases.pop(session_id, None)
            self._paused_sessions[session_id] = (
                lease.tenant_id,
                lease.owner_id,
                lease.workspace_id,
                lease.generation,
            )
            self._session_states[session_id] = TakeoverState.PAUSED
            self._record_audit(
                event_type="lease_expired_paused",
                session_id=lease.session_id,
                tenant_id=lease.tenant_id,
                owner_id=lease.owner_id,
                workspace_id=lease.workspace_id,
                detail={"leaseId": lease.lease_id, "agentPaused": True, "state": TakeoverState.PAUSED.value},
            )
            return None
        return lease

    def _use_pg_authority(self, tenant_id: str, session_id: str, owner_id: str | None = None) -> Any:
        db = self._resolve_db()
        if db is None:
            return None
        if not (self._is_uuid_like(tenant_id) and self._is_uuid_like(session_id)):
            return None
        if owner_id is not None and not self._is_uuid_like(owner_id):
            return None
        return db

    def issue_ticket(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        reason: str = "NEEDS_LOGIN",
        ttl_seconds: int | None = None,
    ) -> tuple[TakeoverTicketRecord, str]:
        """Issue a cryptographically random one-time handoff ticket stored only as SHA-256 hash."""
        if not all(isinstance(v, str) and v.strip() for v in (tenant_id, owner_id, workspace_id, session_id)):
            raise TakeoverError("INVALID_TICKET_SCOPE", code="INVALID_TICKET_SCOPE")
        eff_ttl = self._default_ticket_ttl_s if ttl_seconds is None else int(ttl_seconds)
        if eff_ttl <= 0 or eff_ttl > self._max_ticket_ttl_s:
            raise TakeoverError("INVALID_TICKET_TTL", code="INVALID_TICKET_TTL")

        raw_ticket = secrets.token_urlsafe(32)
        ticket_hash = _hash_takeover_ticket(raw_ticket)
        ticket_id = f"tk_{secrets.token_hex(12)}"
        clean_reason = (reason.strip() or "NEEDS_LOGIN")[:64]

        with self._lock:
            now = self._clock()
            db = self._use_pg_authority(tenant_id, session_id, owner_id)
            if db is not None:
                if not self._is_uuid_like(workspace_id):
                    raise TakeoverError("INVALID_TICKET_SCOPE", code="INVALID_TICKET_SCOPE")
                try:
                    with db.tx(tenant=tenant_id) as c:
                        c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                        srow = c.execute(
                            "SELECT state, mode, closed_at FROM agent.browser_sessions"
                            " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                            (tenant_id, owner_id, session_id),
                        ).fetchone()
                        if srow is None:
                            raise TakeoverError("SESSION_NOT_FOUND", code="SESSION_NOT_FOUND")
                        if srow["closed_at"] is not None or srow["state"] == "CLOSED":
                            raise TakeoverError("SESSION_CLOSED", code="SESSION_CLOSED")
                        c.execute(
                            "INSERT INTO agent.browser_takeover_tickets "
                            "(tenant_id, ticket_hash, ticket_id, owner_user_id, workspace_id, session_id, reason, issued_at, expires_at) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, to_timestamp(%s), to_timestamp(%s))",
                            (
                                tenant_id,
                                ticket_hash,
                                ticket_id,
                                owner_id,
                                workspace_id,
                                session_id,
                                clean_reason,
                                now,
                                now + eff_ttl,
                            ),
                        )
                except TakeoverError:
                    raise
                except Exception as exc:
                    raise TakeoverError(
                        "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                    ) from exc

            rec = TakeoverTicketRecord(
                ticket_id=ticket_id,
                ticket_hash=ticket_hash,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                session_id=session_id,
                audience=TAKEOVER_AUDIENCE,
                reason=clean_reason,
                issued_at=now,
                expires_at=now + eff_ttl,
            )
            self._tickets_by_id[ticket_id] = rec
            if self._session_states.get(session_id, TakeoverState.AGENT) == TakeoverState.AGENT:
                self._session_states[session_id] = TakeoverState.TAKEOVER_REQUESTED
            self._record_audit(
                event_type="ticket_issued",
                session_id=session_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                detail={"ticketId": ticket_id, "reason": clean_reason, "ttlSeconds": eff_ttl},
            )
            return rec, raw_ticket

    def redeem_ticket(
        self,
        *,
        raw_ticket: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        lease_ttl_seconds: int | None = None,
    ) -> TakeoverLease:
        """Atomically verify and consume a one-time handoff ticket, acquiring an exclusive control lease."""
        if not isinstance(raw_ticket, str) or not raw_ticket.strip():
            raise TakeoverError("TICKET_INVALID", code="TICKET_INVALID")
        eff_lease_ttl = self._default_lease_ttl_s if lease_ttl_seconds is None else int(lease_ttl_seconds)
        if eff_lease_ttl <= 0 or eff_lease_ttl > MAX_LEASE_TTL_SECONDS:
            raise TakeoverError("INVALID_LEASE_TTL", code="INVALID_LEASE_TTL")
        cand_hash = _hash_takeover_ticket(raw_ticket.strip())

        with self._lock:
            now = self._clock()
            db = self._use_pg_authority(tenant_id, session_id, owner_id)
            if db is not None:
                if not self._is_uuid_like(workspace_id):
                    raise TakeoverError("INVALID_TICKET_SCOPE", code="INVALID_TICKET_SCOPE")
                lease_id = f"lease_{secrets.token_hex(12)}"
                try:
                    with db.tx(tenant=tenant_id) as c:
                        c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                        srow = c.execute(
                            "SELECT state, mode, generation, closed_at FROM agent.browser_sessions"
                            " WHERE tenant_id=%s AND id=%s FOR UPDATE",
                            (tenant_id, session_id),
                        ).fetchone()
                        if srow is None:
                            raise TakeoverError("SESSION_NOT_FOUND", code="SESSION_NOT_FOUND")
                        if srow["closed_at"] is not None or srow["state"] == "CLOSED":
                            raise TakeoverError("SESSION_CLOSED", code="SESSION_CLOSED")

                        trow = c.execute(
                            "SELECT ticket_id, owner_user_id, workspace_id, session_id, reason, "
                            "EXTRACT(EPOCH FROM expires_at) AS expires_epoch, consumed_at, revoked_at "
                            "FROM agent.browser_takeover_tickets "
                            "WHERE tenant_id=%s AND ticket_hash=%s FOR UPDATE",
                            (tenant_id, cand_hash),
                        ).fetchone()
                        if trow is None:
                            raise TakeoverError("TICKET_INVALID", code="TICKET_INVALID")
                        if (
                            str(trow["owner_user_id"]) != owner_id
                            or str(trow["workspace_id"]) != workspace_id
                            or str(trow["session_id"]) != session_id
                        ):
                            self._record_audit(
                                event_type="ticket_owner_mismatch",
                                session_id=session_id,
                                tenant_id=tenant_id,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                detail={"ticketId": str(trow["ticket_id"])},
                            )
                            raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                        if trow["revoked_at"] is not None:
                            raise TakeoverError("TICKET_REVOKED", code="TICKET_REVOKED")
                        if trow["consumed_at"] is not None:
                            self._record_audit(
                                event_type="ticket_replayed",
                                session_id=session_id,
                                tenant_id=tenant_id,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                detail={"ticketId": str(trow["ticket_id"])},
                            )
                            raise TakeoverError("TICKET_REPLAYED", code="TICKET_REPLAYED")
                        if now >= float(trow["expires_epoch"]):
                            raise TakeoverError("TICKET_EXPIRED", code="TICKET_EXPIRED")

                        lrow = c.execute(
                            "SELECT lease_id, EXTRACT(EPOCH FROM expires_at) AS expires_epoch "
                            "FROM agent.browser_takeover_leases "
                            "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL AND control_state='HUMAN' "
                            "FOR UPDATE",
                            (tenant_id, session_id),
                        ).fetchone()
                        if lrow is not None:
                            if now < float(lrow["expires_epoch"]):
                                self._record_audit(
                                    event_type="concurrent_takeover_denied",
                                    session_id=session_id,
                                    tenant_id=tenant_id,
                                    owner_id=owner_id,
                                    workspace_id=workspace_id,
                                    detail={"ticketId": str(trow["ticket_id"]), "activeLeaseId": str(lrow["lease_id"])},
                                )
                                raise TakeoverError("CONCURRENT_TAKEOVER_DENIED", code="CONCURRENT_TAKEOVER_DENIED")
                            c.execute(
                                "UPDATE agent.browser_takeover_leases "
                                "SET control_state='PAUSED', revoked_at=to_timestamp(%s) "
                                "WHERE tenant_id=%s AND lease_id=%s",
                                (now, tenant_id, str(lrow["lease_id"])),
                            )

                        try:
                            n_row = c.execute(
                                "INSERT INTO agent.human_takeover_nonces (nonce, tenant_id, session_id, expires_at) "
                                "VALUES (%s, %s, %s, to_timestamp(%s)) "
                                "ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
                                (f"tk:{cand_hash}", tenant_id, session_id, float(trow["expires_epoch"])),
                            ).fetchone()
                        except Exception as exc:
                            raise TakeoverError(
                                "TAKEOVER_NONCE_PERSISTENCE_FAILED", code="TAKEOVER_NONCE_PERSISTENCE_FAILED"
                            ) from exc
                        if n_row is None:
                            raise TakeoverError("TICKET_REPLAYED", code="TICKET_REPLAYED")

                        c.execute(
                            "UPDATE agent.browser_takeover_tickets SET consumed_at=to_timestamp(%s) "
                            "WHERE tenant_id=%s AND ticket_hash=%s AND consumed_at IS NULL",
                            (now, tenant_id, cand_hash),
                        )

                        if srow["mode"] == "AGENT":
                            st_row = c.execute(
                                "SELECT generation FROM agent.browser_session_takeover_start(%s,%s,%s,%s)",
                                (tenant_id, session_id, owner_id, str(trow["reason"])),
                            ).fetchone()
                            if st_row is None:
                                raise TakeoverError("TAKEOVER_NOT_ALLOWED", code="TAKEOVER_NOT_ALLOWED")
                            next_gen = int(st_row["generation"])
                        else:
                            g_row = c.execute(
                                "UPDATE agent.browser_sessions SET generation = generation + 1, updated_at = to_timestamp(%s) "
                                "WHERE tenant_id=%s AND id=%s RETURNING generation",
                                (now, tenant_id, session_id),
                            ).fetchone()
                            next_gen = int(g_row["generation"])

                        digest_key_hex = secrets.token_hex(32)
                        c.execute(
                            "INSERT INTO agent.browser_takeover_leases "
                            "(tenant_id, lease_id, session_id, owner_user_id, workspace_id, ticket_hash, "
                            "generation, control_state, digest_key_hex, granted_at, expires_at, last_sequence, input_count, max_inputs) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, 'HUMAN', %s, to_timestamp(%s), to_timestamp(%s), 0, 0, %s)",
                            (
                                tenant_id,
                                lease_id,
                                session_id,
                                owner_id,
                                workspace_id,
                                cand_hash,
                                next_gen,
                                digest_key_hex,
                                now,
                                now + eff_lease_ttl,
                                self._max_inputs_per_lease,
                            ),
                        )
                        ticket_id_str = str(trow["ticket_id"])
                        reason_str = str(trow["reason"])
                except TakeoverError:
                    raise
                except Exception as exc:
                    raise TakeoverError(
                        "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                    ) from exc

                self._session_generations[session_id] = next_gen
                self._paused_sessions.pop(session_id, None)
                self._last_input_seq.pop(lease_id, None)
                self._session_states[session_id] = TakeoverState.HUMAN
                lease = TakeoverLease(
                    lease_id=lease_id,
                    ticket_id=ticket_id_str,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    session_id=session_id,
                    reason=reason_str,
                    acquired_at=now,
                    expires_at=now + eff_lease_ttl,
                    agent_paused=True,
                    active=True,
                    generation=next_gen,
                )
                self._active_leases[session_id] = lease
                self._record_audit(
                    event_type="takeover_acquired",
                    session_id=session_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    detail={
                        "ticketId": ticket_id_str,
                        "leaseId": lease.lease_id,
                        "reason": reason_str,
                        "generation": next_gen,
                    },
                )
                return lease

            matched: TakeoverTicketRecord | None = None
            for rec in self._tickets_by_id.values():
                if hmac.compare_digest(rec.ticket_hash, cand_hash):
                    matched = rec
                    break
            if matched is None:
                raise TakeoverError("TICKET_INVALID", code="TICKET_INVALID")
            if (
                matched.tenant_id != tenant_id
                or matched.owner_id != owner_id
                or matched.workspace_id != workspace_id
                or matched.session_id != session_id
            ):
                self._record_audit(
                    event_type="ticket_owner_mismatch",
                    session_id=session_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    detail={"ticketId": matched.ticket_id},
                )
                raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
            if matched.revoked:
                raise TakeoverError("TICKET_REVOKED", code="TICKET_REVOKED")
            if matched.consumed:
                self._record_audit(
                    event_type="ticket_replayed",
                    session_id=session_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    detail={"ticketId": matched.ticket_id},
                )
                raise TakeoverError("TICKET_REPLAYED", code="TICKET_REPLAYED")
            if now >= matched.expires_at:
                raise TakeoverError("TICKET_EXPIRED", code="TICKET_EXPIRED")

            existing_lease = self._expire_stale_lease_locked(session_id)
            if existing_lease is not None:
                self._record_audit(
                    event_type="concurrent_takeover_denied",
                    session_id=session_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    detail={"ticketId": matched.ticket_id, "activeLeaseId": existing_lease.lease_id},
                )
                raise TakeoverError("CONCURRENT_TAKEOVER_DENIED", code="CONCURRENT_TAKEOVER_DENIED")

            matched.consumed = True
            matched.consumed_at = now
            next_gen = self._session_generations.get(session_id, 0) + 1
            self._session_generations[session_id] = next_gen
            self._paused_sessions.pop(session_id, None)
            self._last_input_seq.pop(session_id, None)
            self._session_states[session_id] = TakeoverState.HUMAN
            lease = TakeoverLease(
                lease_id=f"lease_{secrets.token_hex(12)}",
                ticket_id=matched.ticket_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                session_id=session_id,
                reason=matched.reason,
                acquired_at=now,
                expires_at=now + eff_lease_ttl,
                agent_paused=True,
                active=True,
                generation=next_gen,
            )
            self._active_leases[session_id] = lease
            self._record_audit(
                event_type="takeover_acquired",
                session_id=session_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                detail={
                    "ticketId": matched.ticket_id,
                    "leaseId": lease.lease_id,
                    "reason": matched.reason,
                    "generation": next_gen,
                },
            )
            return lease

    def revoke_ticket(self, ticket_id: str, *, reason: str = "REVOKED") -> bool:
        with self._lock:
            rec = self._tickets_by_id.get(ticket_id)
            if rec is None:
                return False
            now = self._clock()
            db = self._use_pg_authority(rec.tenant_id, rec.session_id, rec.owner_id)
            if db is not None:
                try:
                    with db.tx(tenant=rec.tenant_id) as c:
                        c.execute(
                            "UPDATE agent.browser_takeover_tickets SET revoked_at=to_timestamp(%s) "
                            "WHERE tenant_id=%s AND ticket_hash=%s AND revoked_at IS NULL",
                            (now, rec.tenant_id, rec.ticket_hash),
                        )
                except Exception as exc:
                    raise TakeoverError(
                        "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                    ) from exc
            rec.revoked = True
            rec.revoked_at = now
            rec.revoked_reason = reason
            self._record_audit(
                event_type="ticket_revoked",
                session_id=rec.session_id,
                tenant_id=rec.tenant_id,
                owner_id=rec.owner_id,
                workspace_id=rec.workspace_id,
                detail={"ticketId": ticket_id, "reason": reason},
            )
            return True

    def revoke_session(self, session_id: str, *, tenant_id: str | None = None, reason: str = "SESSION_REVOKED") -> None:
        with self._lock:
            now = self._clock()
            eff_tenant = tenant_id
            lease = self._active_leases.pop(session_id, None)
            if eff_tenant is None and lease is not None:
                eff_tenant = lease.tenant_id
            for rec in self._tickets_by_id.values():
                if rec.session_id == session_id:
                    if eff_tenant is None:
                        eff_tenant = rec.tenant_id
                    if not rec.revoked:
                        rec.revoked = True
                        rec.revoked_at = now
                        rec.revoked_reason = reason
            if eff_tenant is not None:
                db = self._use_pg_authority(eff_tenant, session_id)
                if db is not None:
                    try:
                        with db.tx(tenant=eff_tenant) as c:
                            c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                            c.execute(
                                "UPDATE agent.browser_takeover_tickets SET revoked_at=to_timestamp(%s) "
                                "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                                (now, eff_tenant, session_id),
                            )
                            c.execute(
                                "UPDATE agent.browser_takeover_leases "
                                "SET control_state='REVOKED', revoked_at=to_timestamp(%s) "
                                "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                                (now, eff_tenant, session_id),
                            )
                            c.execute(
                                "UPDATE agent.browser_sessions "
                                "SET state='PAUSED', generation = generation + 1, updated_at=to_timestamp(%s) "
                                "WHERE tenant_id=%s AND id=%s AND closed_at IS NULL",
                                (now, eff_tenant, session_id),
                            )
                    except Exception as exc:
                        raise TakeoverError(
                            "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                        ) from exc
            self._session_states[session_id] = TakeoverState.REVOKED
            self._paused_sessions.pop(session_id, None)
            if lease is not None:
                lease.active = False
                lease.agent_paused = True
                self._record_audit(
                    event_type="takeover_revoked",
                    session_id=session_id,
                    tenant_id=lease.tenant_id,
                    owner_id=lease.owner_id,
                    workspace_id=lease.workspace_id,
                    detail={"leaseId": lease.lease_id, "reason": reason},
                )

    def get_ticket_record(self, ticket_id: str) -> TakeoverTicketRecord | None:
        with self._lock:
            return self._tickets_by_id.get(ticket_id)

    def get_active_lease(self, session_id: str) -> TakeoverLease | None:
        with self._lock:
            return self._expire_stale_lease_locked(session_id)

    def is_agent_paused(self, session_id: str, *, tenant_id: str | None = None) -> bool:
        with self._lock:
            if tenant_id is not None:
                db = self._use_pg_authority(tenant_id, session_id)
                if db is not None:
                    pg = self._query_pg_session_state(session_id, tenant_id=tenant_id)
                    if pg is not None:
                        if pg.get("closed_at") is not None or pg.get("state") == "CLOSED":
                            return True
                        return bool(pg.get("mode") == "HUMAN" or pg.get("state") in ("PAUSED", "NEEDS_LOGIN"))
            lease = self._expire_stale_lease_locked(session_id)
            if lease is not None and lease.agent_paused:
                return True
            if session_id in self._paused_sessions:
                return True
            state = self._session_states.get(session_id)
            if state in (TakeoverState.HUMAN, TakeoverState.PAUSED, TakeoverState.REVOKED, TakeoverState.CLOSED):
                return True
            pg = self._query_pg_session_state(session_id, tenant_id=tenant_id)
            if pg is not None:
                if pg.get("closed_at") is not None or pg.get("state") == "CLOSED":
                    return True
                if pg.get("mode") == "HUMAN" or pg.get("state") in ("PAUSED", "NEEDS_LOGIN"):
                    return True
            return False

    def assert_agent_allowed(self, session_id: str, *, tenant_id: str | None = None) -> None:
        """Block all Agent actions while Human Takeover, pause, or revocation is active."""
        if self.is_agent_paused(session_id, tenant_id=tenant_id):
            raise TakeoverError("AGENT_PAUSED_FOR_TAKEOVER", code="AGENT_PAUSED_FOR_TAKEOVER")

    def reserve_human_input(
        self,
        *,
        lease_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        event: TakeoverInputEvent,
        expected_generation: int | None = None,
    ) -> dict[str, Any]:
        """Atomically authorize, sequence-check, and reserve an input receipt BEFORE any browser side effect (R17-02)."""
        if event.kind not in ALLOWED_TAKEOVER_INPUT_KINDS:
            raise TakeoverError("UNSUPPORTED_INPUT_KIND", code="UNSUPPORTED_INPUT_KIND")
        if event.kind == "navigate" and event.url is not None:
            try:
                scheme = urlsplit(event.url.strip()).scheme.lower()
            except ValueError:
                scheme = ""
            if scheme not in ("http", "https"):
                raise TakeoverError("FORBIDDEN_NAVIGATION_SCHEME", code="FORBIDDEN_NAVIGATION_SCHEME")

        req_digest = compute_input_request_digest(event)
        with self._lock:
            now = self._clock()
            db = self._use_pg_authority(tenant_id, session_id, owner_id)
            if db is not None:
                try:
                    with db.tx(tenant=tenant_id) as c:
                        c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                        srow = c.execute(
                            "SELECT state, mode, generation, closed_at FROM agent.browser_sessions "
                            "WHERE tenant_id=%s AND id=%s FOR UPDATE",
                            (tenant_id, session_id),
                        ).fetchone()
                        if srow is None:
                            raise TakeoverError("SESSION_NOT_FOUND", code="SESSION_NOT_FOUND")
                        if srow["closed_at"] is not None or srow["state"] == "CLOSED":
                            raise TakeoverError("SESSION_CLOSED", code="SESSION_CLOSED")
                        if srow["mode"] != "HUMAN":
                            raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")

                        lrow = c.execute(
                            "SELECT lease_id, session_id, owner_user_id, workspace_id, generation, control_state, digest_key_hex, "
                            "EXTRACT(EPOCH FROM expires_at) AS expires_epoch, revoked_at, last_sequence, input_count, max_inputs "
                            "FROM agent.browser_takeover_leases "
                            "WHERE tenant_id=%s AND lease_id=%s FOR UPDATE",
                            (tenant_id, lease_id),
                        ).fetchone()
                        if lrow is None:
                            raise TakeoverError("TAKEOVER_LEASE_MISMATCH", code="TAKEOVER_LEASE_MISMATCH")
                        if (
                            str(lrow["session_id"]) != session_id
                            or str(lrow["owner_user_id"]) != owner_id
                            or str(lrow["workspace_id"]) != workspace_id
                        ):
                            raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                        if lrow["revoked_at"] is not None:
                            raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
                        if str(lrow["control_state"]) == "HANDBACK_PENDING":
                            raise TakeoverError("TAKEOVER_HANDBACK_PENDING", code="TAKEOVER_HANDBACK_PENDING")
                        if str(lrow["control_state"]) != "HUMAN":
                            raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
                        req_digest = compute_input_request_digest(
                            event, digest_key_hex=str(lrow.get("digest_key_hex") or "")
                        )
                        lease_gen = int(lrow["generation"])
                        if lease_gen != int(srow["generation"]):
                            raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")
                        if expected_generation is not None and int(expected_generation) != lease_gen:
                            raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")
                        if now >= float(lrow["expires_epoch"]):
                            c.execute(
                                "UPDATE agent.browser_takeover_leases "
                                "SET control_state='PAUSED', revoked_at=to_timestamp(%s) "
                                "WHERE tenant_id=%s AND lease_id=%s",
                                (now, tenant_id, lease_id),
                            )
                            raise TakeoverError("TAKEOVER_LEASE_EXPIRED", code="TAKEOVER_LEASE_EXPIRED")

                        last_seq = int(lrow["last_sequence"])
                        cur_count = int(lrow["input_count"])
                        max_inputs = int(lrow["max_inputs"])
                        eff_seq = int(event.sequence) if event.sequence is not None else (last_seq + 1)
                        idem_key = (
                            event.idempotency_key.strip()[:128]
                            if isinstance(event.idempotency_key, str) and event.idempotency_key.strip()
                            else f"auto:{lease_id}:{eff_seq}:{secrets.token_hex(6)}"
                        )

                        rrow = c.execute(
                            "SELECT sequence_no, request_digest, status, result_summary_json "
                            "FROM agent.browser_takeover_input_receipts "
                            "WHERE tenant_id=%s AND lease_id=%s AND idempotency_key=%s FOR UPDATE",
                            (tenant_id, lease_id, idem_key),
                        ).fetchone()
                        if rrow is not None:
                            if str(rrow["request_digest"]) != req_digest:
                                raise TakeoverError("IDEMPOTENCY_PAYLOAD_MISMATCH", code="IDEMPOTENCY_PAYLOAD_MISMATCH")
                            st = str(rrow["status"])
                            if st == "APPLIED":
                                summary = dict(rrow["result_summary_json"] or {})
                                summary["deduplicated"] = True
                                return {
                                    "deduplicated": True,
                                    "cachedResult": summary,
                                    "leaseId": lease_id,
                                    "generation": lease_gen,
                                    "sequence": int(rrow["sequence_no"]),
                                    "idempotencyKey": idem_key,
                                    "requestDigest": req_digest,
                                }
                            if st in ("SENDING", "EXECUTING", "UNKNOWN"):
                                raise TakeoverError(
                                    "TAKEOVER_INPUT_UNKNOWN_EFFECT", code="TAKEOVER_INPUT_UNKNOWN_EFFECT"
                                )
                            raise TakeoverError("TAKEOVER_INPUT_REJECTED", code="TAKEOVER_INPUT_REJECTED")

                        if cur_count >= max_inputs:
                            raise TakeoverError("TAKEOVER_INPUT_LIMIT_EXCEEDED", code="TAKEOVER_INPUT_LIMIT_EXCEEDED")
                        if eff_seq <= last_seq:
                            raise TakeoverError("TAKEOVER_INPUT_OUT_OF_ORDER", code="TAKEOVER_INPUT_OUT_OF_ORDER")

                        new_count = cur_count + 1
                        c.execute(
                            "INSERT INTO agent.browser_takeover_input_receipts "
                            "(tenant_id, lease_id, idempotency_key, session_id, owner_user_id, generation, sequence_no, "
                            "input_kind, request_digest, status, result_summary_json, created_at, updated_at) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'SENDING', '{}'::jsonb, to_timestamp(%s), to_timestamp(%s))",
                            (
                                tenant_id,
                                lease_id,
                                idem_key,
                                session_id,
                                owner_id,
                                lease_gen,
                                eff_seq,
                                event.kind,
                                req_digest,
                                now,
                                now,
                            ),
                        )
                        c.execute(
                            "UPDATE agent.browser_takeover_leases "
                            "SET last_sequence=%s, input_count=%s "
                            "WHERE tenant_id=%s AND lease_id=%s",
                            (eff_seq, new_count, tenant_id, lease_id),
                        )
                        return {
                            "deduplicated": False,
                            "leaseId": lease_id,
                            "generation": lease_gen,
                            "sequence": eff_seq,
                            "idempotencyKey": idem_key,
                            "requestDigest": req_digest,
                            "inputCount": new_count,
                        }
                except TakeoverError:
                    raise
                except Exception as exc:
                    raise TakeoverError(
                        "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                    ) from exc

            lease = self._expire_stale_lease_locked(session_id)
            if lease is None:
                raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
            if lease.lease_id != lease_id:
                raise TakeoverError("TAKEOVER_LEASE_MISMATCH", code="TAKEOVER_LEASE_MISMATCH")
            if lease.tenant_id != tenant_id or lease.owner_id != owner_id or lease.workspace_id != workspace_id:
                raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
            if expected_generation is not None and int(expected_generation) != lease.generation:
                raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")

            prev_seq = self._last_input_seq.get(lease.lease_id, 0)
            eff_seq = int(event.sequence) if event.sequence is not None else (prev_seq + 1)
            idem_key = (
                event.idempotency_key.strip()[:128]
                if isinstance(event.idempotency_key, str) and event.idempotency_key.strip()
                else f"auto:{lease.lease_id}:{eff_seq}:{secrets.token_hex(6)}"
            )
            idem_k = (lease.lease_id, idem_key)
            cached = self._input_idem_cache.get(idem_k)
            if cached is not None:
                if cached.get("_requestDigest") and cached["_requestDigest"] != req_digest:
                    raise TakeoverError("IDEMPOTENCY_PAYLOAD_MISMATCH", code="IDEMPOTENCY_PAYLOAD_MISMATCH")
                if cached.get("_status") in ("SENDING", "UNKNOWN"):
                    raise TakeoverError("TAKEOVER_INPUT_UNKNOWN_EFFECT", code="TAKEOVER_INPUT_UNKNOWN_EFFECT")
                clean = {k: v for k, v in cached.items() if not k.startswith("_")}
                return {
                    "deduplicated": True,
                    "cachedResult": {**clean, "deduplicated": True},
                    "leaseId": lease.lease_id,
                    "generation": lease.generation,
                    "sequence": eff_seq,
                    "idempotencyKey": idem_key,
                    "requestDigest": req_digest,
                }
            if lease.input_count >= self._max_inputs_per_lease:
                raise TakeoverError("TAKEOVER_INPUT_LIMIT_EXCEEDED", code="TAKEOVER_INPUT_LIMIT_EXCEEDED")
            if event.sequence is not None and eff_seq <= prev_seq:
                raise TakeoverError("TAKEOVER_INPUT_OUT_OF_ORDER", code="TAKEOVER_INPUT_OUT_OF_ORDER")
            lease.input_count += 1
            self._last_input_seq[lease.lease_id] = eff_seq
            self._input_idem_cache[idem_k] = {"_status": "SENDING", "_requestDigest": req_digest}
            return {
                "deduplicated": False,
                "leaseId": lease.lease_id,
                "generation": lease.generation,
                "sequence": eff_seq,
                "idempotencyKey": idem_key,
                "requestDigest": req_digest,
                "inputCount": lease.input_count,
            }

    def finalize_human_input(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        lease_id: str,
        idempotency_key: str,
        request_digest: str,
        event: TakeoverInputEvent,
        input_count: int,
        status: str,
        sink_result: Any = None,
        expected_generation: int | None = None,
        execution_owner: str | None = None,
    ) -> dict[str, Any]:
        """Record durable final status (APPLIED/REJECTED/UNKNOWN) with CAS state/digest/generation/owner guards (R18-01).

        Never overwrites an already-terminal APPLIED receipt with a late UNKNOWN/REJECTED transition.
        """
        if status not in ("APPLIED", "REJECTED", "UNKNOWN"):
            status = "UNKNOWN"
        out: dict[str, Any] = {
            "accepted": status == "APPLIED",
            "status": status,
            "sessionId": session_id,
            "leaseId": lease_id,
            "kind": event.kind,
            "inputCount": input_count,
            "masked": bool(event.text is not None or event.sensitive),
            "agentPaused": True,
        }
        if isinstance(sink_result, Mapping):
            if isinstance(sink_result.get("safeUrl"), str):
                out["safeUrl"] = _sanitize_url_for_audit(sink_result["safeUrl"])
            if isinstance(sink_result.get("executed"), bool):
                out["executed"] = sink_result["executed"]
        safe_summary = scrub_takeover_audit_payload(out)
        with self._lock:
            now = self._clock()
            db = self._use_pg_authority(tenant_id, session_id, owner_id)
            if db is not None:
                try:
                    with db.tx(tenant=tenant_id) as c:
                        rrow = c.execute(
                            "SELECT generation, request_digest, status, execution_owner, result_summary_json "
                            "FROM agent.browser_takeover_input_receipts "
                            "WHERE tenant_id=%s AND lease_id=%s AND idempotency_key=%s FOR UPDATE",
                            (tenant_id, lease_id, idempotency_key),
                        ).fetchone()
                        if rrow is None:
                            raise TakeoverError("TAKEOVER_RESERVATION_REQUIRED", code="TAKEOVER_RESERVATION_REQUIRED")
                        if str(rrow["request_digest"]) != request_digest:
                            raise TakeoverError("IDEMPOTENCY_PAYLOAD_MISMATCH", code="IDEMPOTENCY_PAYLOAD_MISMATCH")
                        if expected_generation is not None and int(rrow["generation"]) != int(expected_generation):
                            raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")

                        cur_status = str(rrow["status"])
                        cur_owner = str(rrow["execution_owner"]) if rrow["execution_owner"] is not None else None

                        # Monotonic terminal-state guard: NEVER downgrade APPLIED (or flip an already terminal state)
                        if cur_status == "APPLIED":
                            return dict(rrow["result_summary_json"] or safe_summary)
                        if cur_status in ("REJECTED", "UNKNOWN"):
                            return dict(rrow["result_summary_json"] or safe_summary)

                        # Owner check when receipt has been atomically claimed by a Gateway worker
                        if cur_status == "EXECUTING":
                            if execution_owner is not None:
                                if cur_owner is not None and cur_owner != execution_owner:
                                    raise TakeoverError(
                                        "TAKEOVER_EXECUTION_OWNER_MISMATCH",
                                        code="TAKEOVER_EXECUTION_OWNER_MISMATCH",
                                    )
                            elif status == "UNKNOWN":
                                # API-side timeout while Gateway holds an active EXECUTING claim:
                                # do NOT clobber the active claim (Gateway may still commit APPLIED, and EXECUTING
                                # already blocks duplicate retries as TAKEOVER_INPUT_UNKNOWN_EFFECT).
                                return safe_summary

                        upd = c.execute(
                            "UPDATE agent.browser_takeover_input_receipts "
                            "SET status=%s, result_summary_json=%s::jsonb, updated_at=to_timestamp(%s) "
                            "WHERE tenant_id=%s AND lease_id=%s AND idempotency_key=%s "
                            "AND status=%s AND request_digest=%s",
                            (
                                status,
                                json.dumps(safe_summary),
                                now,
                                tenant_id,
                                lease_id,
                                idempotency_key,
                                cur_status,
                                request_digest,
                            ),
                        )
                        if upd.rowcount != 1:
                            raise TakeoverError("TAKEOVER_INPUT_STATE_CONFLICT", code="TAKEOVER_INPUT_STATE_CONFLICT")
                except TakeoverError:
                    raise
                except Exception as exc:
                    raise TakeoverError(
                        "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                    ) from exc
            else:
                existing = self._input_idem_cache.get((lease_id, idempotency_key))
                if existing is not None and existing.get("_status") == "APPLIED":
                    return {k: v for k, v in existing.items() if not k.startswith("_")}
                self._input_idem_cache[(lease_id, idempotency_key)] = {
                    **safe_summary,
                    "_status": status,
                    "_requestDigest": request_digest,
                }
            safe_detail = event.to_safe_audit_dict()
            safe_detail["leaseId"] = lease_id
            safe_detail["inputCount"] = input_count
            safe_detail["status"] = status
            self._record_audit(
                event_type="human_input_forwarded" if status == "APPLIED" else f"human_input_{status.lower()}",
                session_id=session_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                detail=safe_detail,
            )
            return safe_summary

    def claim_gateway_input_execution(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        lease_id: str,
        generation: int,
        sequence: int,
        idempotency_key: str,
        request_digest: str,
        execution_owner: str,
        event: TakeoverInputEvent | None = None,
    ) -> dict[str, Any]:
        """Atomically claim exclusive Gateway execution rights (SENDING -> EXECUTING) on a reserved input (R18-01).

        Guarantees at-most-once browser side-effect execution even when duplicate RPCs arrive concurrently across
        multiple Gateway workers.
        """
        db = self._use_pg_authority(tenant_id, session_id, owner_id)
        if db is None:
            return {
                "claimed": True,
                "alreadyApplied": False,
                "executionOwner": execution_owner,
                "generation": int(generation),
                "inputCount": int(sequence),
            }
        now = self._clock()
        try:
            with db.tx(tenant=tenant_id) as c:
                c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                srow = c.execute(
                    "SELECT state, mode, generation, closed_at FROM agent.browser_sessions "
                    "WHERE tenant_id=%s AND id=%s",
                    (tenant_id, session_id),
                ).fetchone()
                if srow is None or srow["closed_at"] is not None or srow["state"] == "CLOSED":
                    raise TakeoverError("SESSION_CLOSED", code="SESSION_CLOSED")
                if srow["mode"] != "HUMAN" or int(srow["generation"]) != int(generation):
                    raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")

                lrow = c.execute(
                    "SELECT session_id, owner_user_id, workspace_id, generation, control_state, digest_key_hex, "
                    "input_count, EXTRACT(EPOCH FROM expires_at) AS expires_epoch, revoked_at "
                    "FROM agent.browser_takeover_leases "
                    "WHERE tenant_id=%s AND lease_id=%s FOR UPDATE",
                    (tenant_id, lease_id),
                ).fetchone()
                if lrow is None or lrow["revoked_at"] is not None:
                    raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
                if str(lrow["control_state"]) == "HANDBACK_PENDING":
                    raise TakeoverError("TAKEOVER_HANDBACK_PENDING", code="TAKEOVER_HANDBACK_PENDING")
                if str(lrow["control_state"]) != "HUMAN":
                    raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
                if (
                    str(lrow["session_id"]) != session_id
                    or str(lrow["owner_user_id"]) != owner_id
                    or str(lrow["workspace_id"]) != workspace_id
                ):
                    raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                if int(lrow["generation"]) != int(generation):
                    raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")
                if now >= float(lrow["expires_epoch"]):
                    raise TakeoverError("TAKEOVER_LEASE_EXPIRED", code="TAKEOVER_LEASE_EXPIRED")

                if event is not None:
                    expected_digest = compute_input_request_digest(
                        event, digest_key_hex=str(lrow.get("digest_key_hex") or "")
                    )
                    if expected_digest != request_digest:
                        raise TakeoverError("IDEMPOTENCY_PAYLOAD_MISMATCH", code="IDEMPOTENCY_PAYLOAD_MISMATCH")

                rrow = c.execute(
                    "SELECT generation, sequence_no, request_digest, status, execution_owner, result_summary_json "
                    "FROM agent.browser_takeover_input_receipts "
                    "WHERE tenant_id=%s AND lease_id=%s AND idempotency_key=%s FOR UPDATE",
                    (tenant_id, lease_id, idempotency_key),
                ).fetchone()
                if rrow is None:
                    raise TakeoverError("TAKEOVER_RESERVATION_REQUIRED", code="TAKEOVER_RESERVATION_REQUIRED")
                if str(rrow["request_digest"]) != request_digest or int(rrow["sequence_no"]) != int(sequence):
                    raise TakeoverError("IDEMPOTENCY_PAYLOAD_MISMATCH", code="IDEMPOTENCY_PAYLOAD_MISMATCH")
                if int(rrow["generation"]) != int(generation):
                    raise TakeoverError("TAKEOVER_GENERATION_STALE", code="TAKEOVER_GENERATION_STALE")

                st = str(rrow["status"])
                if st == "APPLIED":
                    return {
                        "claimed": False,
                        "alreadyApplied": True,
                        "cachedResult": dict(rrow["result_summary_json"] or {}),
                        "executionOwner": rrow["execution_owner"],
                        "generation": int(generation),
                        "inputCount": int(lrow["input_count"]),
                    }
                if st == "EXECUTING":
                    raise TakeoverError("TAKEOVER_INPUT_ALREADY_CLAIMED", code="TAKEOVER_INPUT_ALREADY_CLAIMED")
                if st == "UNKNOWN":
                    raise TakeoverError("TAKEOVER_INPUT_UNKNOWN_EFFECT", code="TAKEOVER_INPUT_UNKNOWN_EFFECT")
                if st == "REJECTED":
                    raise TakeoverError("TAKEOVER_INPUT_REJECTED", code="TAKEOVER_INPUT_REJECTED")

                upd = c.execute(
                    "UPDATE agent.browser_takeover_input_receipts "
                    "SET status='EXECUTING', execution_owner=%s, claimed_at=to_timestamp(%s), updated_at=to_timestamp(%s) "
                    "WHERE tenant_id=%s AND lease_id=%s AND idempotency_key=%s "
                    "AND status='SENDING' AND generation=%s AND request_digest=%s",
                    (
                        execution_owner,
                        now,
                        now,
                        tenant_id,
                        lease_id,
                        idempotency_key,
                        int(generation),
                        request_digest,
                    ),
                )
                if upd.rowcount != 1:
                    raise TakeoverError("TAKEOVER_INPUT_ALREADY_CLAIMED", code="TAKEOVER_INPUT_ALREADY_CLAIMED")
                return {
                    "claimed": True,
                    "alreadyApplied": False,
                    "executionOwner": execution_owner,
                    "generation": int(generation),
                    "inputCount": int(lrow["input_count"]),
                }
        except TakeoverError:
            raise
        except Exception as exc:
            raise TakeoverError("TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE") from exc

    def verify_gateway_input_authority(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        lease_id: str,
        generation: int,
        sequence: int,
        idempotency_key: str,
        request_digest: str,
        execution_owner: str | None = None,
        event: TakeoverInputEvent | None = None,
    ) -> dict[str, Any]:
        """Gateway-side pre-execution verification and atomic execution claim against PostgreSQL (R17-02 / R18-01)."""
        owner = execution_owner or f"gw:{secrets.token_hex(8)}"
        return self.claim_gateway_input_execution(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            session_id=session_id,
            lease_id=lease_id,
            generation=generation,
            sequence=sequence,
            idempotency_key=idempotency_key,
            request_digest=request_digest,
            execution_owner=owner,
            event=event,
        )

    def forward_human_input(
        self,
        *,
        lease_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        event: TakeoverInputEvent,
        sink: Callable[[str, TakeoverInputEvent], Any] | None = None,
        expected_generation: int | None = None,
    ) -> dict[str, Any]:
        """Forward a bounded human input event with pre-side-effect authorization & receipt reservation (R17-02)."""
        if event.kind not in ALLOWED_TAKEOVER_INPUT_KINDS:
            raise TakeoverError("UNSUPPORTED_INPUT_KIND", code="UNSUPPORTED_INPUT_KIND")
        if event.kind == "navigate" and event.url is not None:
            try:
                scheme = urlsplit(event.url.strip()).scheme.lower()
            except ValueError:
                scheme = ""
            if scheme not in ("http", "https"):
                raise TakeoverError("FORBIDDEN_NAVIGATION_SCHEME", code="FORBIDDEN_NAVIGATION_SCHEME")
        if sink is None:
            raise TakeoverError("TAKEOVER_INPUT_SINK_UNAVAILABLE", code="TAKEOVER_INPUT_SINK_UNAVAILABLE")
        resv = self.reserve_human_input(
            lease_id=lease_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            session_id=session_id,
            event=event,
            expected_generation=expected_generation,
        )
        if resv.get("deduplicated"):
            return dict(resv["cachedResult"])
        try:
            sink_result = sink(session_id, event)
        except Exception:
            self.finalize_human_input(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                session_id=session_id,
                lease_id=lease_id,
                idempotency_key=str(resv["idempotencyKey"]),
                request_digest=str(resv["requestDigest"]),
                event=event,
                input_count=int(resv["inputCount"]),
                status="UNKNOWN",
                sink_result=None,
            )
            raise
        return self.finalize_human_input(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            session_id=session_id,
            lease_id=lease_id,
            idempotency_key=str(resv["idempotencyKey"]),
            request_digest=str(resv["requestDigest"]),
            event=event,
            input_count=int(resv["inputCount"]),
            status="APPLIED",
            sink_result=sink_result,
        )

    def handback(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        session_id: str,
        lease_id: str | None = None,
        storage_state_attached: bool = False,
    ) -> dict[str, Any]:
        """Release exclusive human control lease (or paused takeover state) and durably resume AGENT."""
        with self._lock:
            now = self._clock()
            db = self._use_pg_authority(tenant_id, session_id, owner_id)
            if db is not None:
                try:
                    with db.tx(tenant=tenant_id) as c:
                        c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                        srow = c.execute(
                            "SELECT state, mode, generation, closed_at, owner_user_id FROM agent.browser_sessions "
                            "WHERE tenant_id=%s AND id=%s FOR UPDATE",
                            (tenant_id, session_id),
                        ).fetchone()
                        if srow is None:
                            raise TakeoverError("SESSION_NOT_FOUND", code="SESSION_NOT_FOUND")
                        if str(srow["owner_user_id"]) != owner_id:
                            raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                        if srow["closed_at"] is not None or srow["state"] == "CLOSED":
                            raise TakeoverError("SESSION_CLOSED", code="SESSION_CLOSED")

                        lrow = c.execute(
                            "SELECT lease_id, owner_user_id, workspace_id, input_count, control_state, revoked_at "
                            "FROM agent.browser_takeover_leases "
                            "WHERE tenant_id=%s AND session_id=%s "
                            "ORDER BY generation DESC LIMIT 1 FOR UPDATE",
                            (tenant_id, session_id),
                        ).fetchone()
                        if lease_id is not None:
                            if lrow is None or str(lrow["lease_id"]) != lease_id:
                                raise TakeoverError("TAKEOVER_LEASE_MISMATCH", code="TAKEOVER_LEASE_MISMATCH")
                            if lrow["revoked_at"] is not None or str(lrow["control_state"]) not in (
                                "HUMAN",
                                "HANDBACK_PENDING",
                            ):
                                raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
                            if str(lrow["workspace_id"]) != workspace_id:
                                raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                        elif srow["mode"] != "HUMAN" and srow["state"] not in ("PAUSED", "NEEDS_LOGIN"):
                            raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")

                        eff_lease_id = str(lrow["lease_id"]) if lrow is not None else None
                        eff_input_count = int(lrow["input_count"]) if lrow is not None else 0
                        # R18-02: Never return to AGENT while a human input is still in-flight (SENDING/EXECUTING).
                        if eff_lease_id is not None and lrow is not None and lrow["revoked_at"] is None:
                            inflight = c.execute(
                                "SELECT count(*) AS cnt FROM agent.browser_takeover_input_receipts "
                                "WHERE tenant_id=%s AND lease_id=%s AND status IN ('SENDING', 'EXECUTING')",
                                (tenant_id, eff_lease_id),
                            ).fetchone()
                            if inflight is not None and int(inflight["cnt"]) > 0:
                                c.execute(
                                    "UPDATE agent.browser_takeover_leases "
                                    "SET control_state='HANDBACK_PENDING' "
                                    "WHERE tenant_id=%s AND lease_id=%s AND revoked_at IS NULL",
                                    (tenant_id, eff_lease_id),
                                )
                                handback_blocked_inflight = True
                            else:
                                handback_blocked_inflight = False
                        else:
                            handback_blocked_inflight = False
                        if not handback_blocked_inflight:
                            c.execute(
                                "UPDATE agent.browser_takeover_leases "
                                "SET control_state='AGENT', revoked_at=COALESCE(revoked_at, to_timestamp(%s)) "
                                "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                                (now, tenant_id, session_id),
                            )
                            if srow["mode"] == "HUMAN":
                                crow = c.execute(
                                    "SELECT generation FROM agent.browser_session_takeover_complete(%s,%s,%s)",
                                    (tenant_id, session_id, owner_id),
                                ).fetchone()
                                eff_gen = int(crow["generation"]) if crow is not None else (int(srow["generation"]) + 1)
                            else:
                                grow = c.execute(
                                    "UPDATE agent.browser_sessions SET mode='AGENT', state='ACTIVE', generation=generation+1, updated_at=to_timestamp(%s) "
                                    "WHERE tenant_id=%s AND id=%s RETURNING generation",
                                    (now, tenant_id, session_id),
                                ).fetchone()
                                eff_gen = int(grow["generation"])
                    if handback_blocked_inflight:
                        raise TakeoverError("TAKEOVER_INPUT_IN_FLIGHT", code="TAKEOVER_INPUT_IN_FLIGHT")
                except TakeoverError:
                    raise
                except Exception as exc:
                    raise TakeoverError(
                        "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                    ) from exc

                self._active_leases.pop(session_id, None)
                self._paused_sessions.pop(session_id, None)
                self._session_states[session_id] = TakeoverState.AGENT
                self._session_generations[session_id] = eff_gen
                self._record_audit(
                    event_type="takeover_handback",
                    session_id=session_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    detail={
                        "leaseId": eff_lease_id,
                        "inputCount": eff_input_count,
                        "storageStateAttached": bool(storage_state_attached),
                        "generation": eff_gen,
                    },
                )
                return {
                    "sessionId": session_id,
                    "leaseId": eff_lease_id,
                    "agentPaused": False,
                    "mode": "AGENT",
                    "state": TakeoverState.AGENT.value,
                    "storageStateAttached": bool(storage_state_attached),
                    "generation": eff_gen,
                }

            lease = self._expire_stale_lease_locked(session_id)
            paused = self._paused_sessions.get(session_id)
            if lease is not None:
                if lease_id is not None and lease.lease_id != lease_id:
                    raise TakeoverError("TAKEOVER_LEASE_MISMATCH", code="TAKEOVER_LEASE_MISMATCH")
                if lease.tenant_id != tenant_id or lease.owner_id != owner_id or lease.workspace_id != workspace_id:
                    raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                eff_lease_id = lease.lease_id
                eff_input_count = lease.input_count
                eff_gen = lease.generation + 1
            elif paused is not None:
                p_tenant, p_owner, p_ws, p_gen = paused
                if p_tenant != tenant_id or p_owner != owner_id or p_ws != workspace_id:
                    raise TakeoverError("TICKET_OWNER_MISMATCH", code="TICKET_OWNER_MISMATCH")
                if lease_id is not None:
                    raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")
                eff_lease_id = None
                eff_input_count = 0
                eff_gen = p_gen + 1
            else:
                raise TakeoverError("TAKEOVER_LEASE_NOT_ACTIVE", code="TAKEOVER_LEASE_NOT_ACTIVE")

            if lease is not None:
                lease.active = False
                lease.agent_paused = False
                lease.storage_state_attached = bool(storage_state_attached)
                self._active_leases.pop(session_id, None)
            self._paused_sessions.pop(session_id, None)
            self._session_states[session_id] = TakeoverState.AGENT
            self._session_generations[session_id] = eff_gen
            self._record_audit(
                event_type="takeover_handback",
                session_id=session_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                detail={
                    "leaseId": eff_lease_id,
                    "inputCount": eff_input_count,
                    "storageStateAttached": bool(storage_state_attached),
                    "generation": eff_gen,
                },
            )
            return {
                "sessionId": session_id,
                "leaseId": eff_lease_id,
                "agentPaused": False,
                "mode": "AGENT",
                "state": TakeoverState.AGENT.value,
                "storageStateAttached": bool(storage_state_attached),
                "generation": eff_gen,
            }

    def status_snapshot(self, session_id: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Return safe, secret-free takeover status for API/UI inspection (durable across restarts)."""
        with self._lock:
            now = self._clock()
            if tenant_id is not None:
                db = self._use_pg_authority(tenant_id, session_id)
                if db is not None:
                    try:
                        with db.tx(tenant=tenant_id) as c:
                            srow = c.execute(
                                "SELECT state, mode, generation, closed_at FROM agent.browser_sessions "
                                "WHERE tenant_id=%s AND id=%s",
                                (tenant_id, session_id),
                            ).fetchone()
                            if srow is not None:
                                if srow["closed_at"] is not None or srow["state"] == "CLOSED":
                                    return {
                                        "sessionId": session_id,
                                        "agentPaused": True,
                                        "mode": str(srow["mode"]),
                                        "state": TakeoverState.CLOSED.value,
                                        "activeLeaseId": None,
                                        "generation": int(srow["generation"]),
                                        "inputCount": 0,
                                        "capsolverEnabled": False,
                                        "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                                    }
                                lrow = c.execute(
                                    "SELECT lease_id, generation, control_state, input_count, "
                                    "EXTRACT(EPOCH FROM expires_at) AS expires_epoch, revoked_at "
                                    "FROM agent.browser_takeover_leases "
                                    "WHERE tenant_id=%s AND session_id=%s "
                                    "ORDER BY generation DESC LIMIT 1",
                                    (tenant_id, session_id),
                                ).fetchone()
                                if (
                                    lrow is not None
                                    and lrow["revoked_at"] is None
                                    and str(lrow["control_state"]) == "HUMAN"
                                ):
                                    if now >= float(lrow["expires_epoch"]):
                                        c.execute(
                                            "UPDATE agent.browser_takeover_leases "
                                            "SET control_state='PAUSED', revoked_at=to_timestamp(%s) "
                                            "WHERE tenant_id=%s AND lease_id=%s",
                                            (now, tenant_id, str(lrow["lease_id"])),
                                        )
                                        return {
                                            "sessionId": session_id,
                                            "agentPaused": True,
                                            "mode": "HUMAN",
                                            "state": TakeoverState.PAUSED.value,
                                            "activeLeaseId": None,
                                            "generation": int(lrow["generation"]),
                                            "inputCount": int(lrow["input_count"]),
                                            "capsolverEnabled": False,
                                            "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                                        }
                                    return {
                                        "sessionId": session_id,
                                        "agentPaused": True,
                                        "mode": "HUMAN",
                                        "state": TakeoverState.HUMAN.value,
                                        "activeLeaseId": str(lrow["lease_id"]),
                                        "generation": int(lrow["generation"]),
                                        "inputCount": int(lrow["input_count"]),
                                        "capsolverEnabled": False,
                                        "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                                    }
                                if str(srow["mode"]) == "HUMAN" or str(srow["state"]) in ("PAUSED", "NEEDS_LOGIN"):
                                    st_val = (
                                        TakeoverState.REVOKED.value
                                        if lrow is not None and str(lrow["control_state"]) == "REVOKED"
                                        else TakeoverState.PAUSED.value
                                    )
                                    return {
                                        "sessionId": session_id,
                                        "agentPaused": True,
                                        "mode": str(srow["mode"]),
                                        "state": st_val,
                                        "activeLeaseId": None,
                                        "generation": int(srow["generation"]),
                                        "inputCount": int(lrow["input_count"]) if lrow is not None else 0,
                                        "capsolverEnabled": False,
                                        "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                                    }
                                trow = c.execute(
                                    "SELECT 1 FROM agent.browser_takeover_tickets "
                                    "WHERE tenant_id=%s AND session_id=%s AND consumed_at IS NULL AND revoked_at IS NULL "
                                    "AND expires_at > to_timestamp(%s) LIMIT 1",
                                    (tenant_id, session_id, now),
                                ).fetchone()
                                return {
                                    "sessionId": session_id,
                                    "agentPaused": False,
                                    "mode": "AGENT",
                                    "state": TakeoverState.TAKEOVER_REQUESTED.value
                                    if trow
                                    else TakeoverState.AGENT.value,
                                    "activeLeaseId": None,
                                    "generation": int(srow["generation"]),
                                    "inputCount": 0,
                                    "capsolverEnabled": False,
                                    "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                                }
                    except Exception as exc:
                        raise TakeoverError(
                            "TAKEOVER_AUTHORITY_UNAVAILABLE", code="TAKEOVER_AUTHORITY_UNAVAILABLE"
                        ) from exc

            lease = self._expire_stale_lease_locked(session_id)
            if lease is not None:
                return {
                    "sessionId": session_id,
                    "agentPaused": True,
                    "mode": "HUMAN",
                    "state": TakeoverState.HUMAN.value,
                    "activeLeaseId": lease.lease_id,
                    "generation": lease.generation,
                    "inputCount": lease.input_count,
                    "capsolverEnabled": False,
                    "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                }
            if session_id in self._paused_sessions:
                _, _, _, gen = self._paused_sessions[session_id]
                return {
                    "sessionId": session_id,
                    "agentPaused": True,
                    "mode": "HUMAN",
                    "state": TakeoverState.PAUSED.value,
                    "activeLeaseId": None,
                    "generation": gen,
                    "inputCount": 0,
                    "capsolverEnabled": False,
                    "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                }
            local_state = self._session_states.get(session_id)
            if local_state == TakeoverState.REVOKED:
                return {
                    "sessionId": session_id,
                    "agentPaused": True,
                    "mode": "AGENT",
                    "state": TakeoverState.REVOKED.value,
                    "activeLeaseId": None,
                    "generation": self._session_generations.get(session_id, 0),
                    "inputCount": 0,
                    "capsolverEnabled": False,
                    "capsolverPolicy": CAPSOLVER_POLICY_REASON,
                }
            return {
                "sessionId": session_id,
                "agentPaused": False,
                "mode": "AGENT",
                "state": (local_state or TakeoverState.AGENT).value,
                "activeLeaseId": None,
                "generation": self._session_generations.get(session_id, 0),
                "inputCount": 0,
                "capsolverEnabled": False,
                "capsolverPolicy": CAPSOLVER_POLICY_REASON,
            }

    def audit_log(self, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = self._audit if session_id is None else [e for e in self._audit if e.session_id == session_id]
            return [e.to_dict() for e in items]


@dataclass(slots=True)
class BrowserSessionControl:
    session_id: str
    tenant_id: str
    owner_id: str
    allowed_origins: frozenset[str]
    mode: ObservationMode = ObservationMode.NONE
    active_viewer_id: str | None = None
    agent_paused: bool = False
    revoked: bool = False
    frame_cache_generation: int = 0
    audit_events: list[str] = field(default_factory=list)

    def _check_access(self, *, tenant_id: str, viewer_id: str, origin: str) -> None:
        if self.revoked:
            raise TakeoverError("browser session has been revoked")
        if tenant_id != self.tenant_id or viewer_id != self.owner_id:
            raise TakeoverError("viewer unauthorized for browser session")
        if origin not in self.allowed_origins:
            raise TakeoverError(f"origin {origin!r} not in allowed_origins")

    def start_observe(self, *, tenant_id: str, viewer_id: str, origin: str) -> dict[str, object]:
        self._check_access(tenant_id=tenant_id, viewer_id=viewer_id, origin=origin)
        if self.mode != ObservationMode.TAKEOVER:
            self.mode = ObservationMode.OBSERVE
            self.active_viewer_id = viewer_id
            # Observe-only does NOT pause the agent
            self.agent_paused = False
            self.audit_events.append(f"observe_start:{viewer_id}")
        return self.to_api_projection()

    def start_takeover(self, *, tenant_id: str, viewer_id: str, origin: str) -> dict[str, object]:
        self._check_access(tenant_id=tenant_id, viewer_id=viewer_id, origin=origin)
        self.mode = ObservationMode.TAKEOVER
        self.active_viewer_id = viewer_id
        self.agent_paused = True
        self.frame_cache_generation += 1
        self.audit_events.append(f"takeover_start:{viewer_id}")
        return self.to_api_projection()

    def release_takeover(self, *, tenant_id: str, viewer_id: str, origin: str) -> dict[str, object]:
        self._check_access(tenant_id=tenant_id, viewer_id=viewer_id, origin=origin)
        if self.mode == ObservationMode.TAKEOVER:
            self.mode = ObservationMode.OBSERVE
            self.agent_paused = False
            self.frame_cache_generation += 1
            self.audit_events.append(f"takeover_release:{viewer_id}")
        return self.to_api_projection()

    def revoke_and_disconnect(self, reason: str = "revoked") -> None:
        self.revoked = True
        self.mode = ObservationMode.NONE
        self.active_viewer_id = None
        self.agent_paused = True
        self.frame_cache_generation += 1
        self.audit_events.append(f"revoke:{reason}")

    def assert_agent_may_act(self) -> None:
        if self.revoked:
            raise TakeoverError("agent blocked: session revoked")
        if self.mode == ObservationMode.TAKEOVER or self.agent_paused:
            raise TakeoverError("agent blocked during active human takeover")

    @staticmethod
    def should_mask_frame(current_url: str, *, has_password_input: bool = False) -> bool:
        if has_password_input:
            return True
        low = current_url.lower()
        return any(tok in low for tok in SENSITIVE_URL_TOKENS)

    def to_api_projection(self) -> dict[str, object]:
        return {
            "sessionId": self.session_id,
            "mode": self.mode.value,
            "agentPaused": self.agent_paused,
            "revoked": self.revoked,
            "frameCacheGeneration": self.frame_cache_generation,
        }
