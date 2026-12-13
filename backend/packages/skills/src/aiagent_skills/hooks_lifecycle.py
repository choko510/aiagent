"""Bounded Runtime Hook Lifecycle & Audit Receipts backed by PostgreSQL (CAMP-B R8 / SPEC-GAP-0026).

Enforces:
- Priority floor (>= 30) so hooks can never preempt mandatory runtime guards
  (run_fence, policy_guard, resource_governor, budget_guard, approval_guard).
- Bounded timeout (50..5000 ms) and concurrency (1..8).
- CAS revision updates, revocation fail-closed semantics, circuit breaker,
  recursion/re-entrancy and duplicate-event guards.
- Secret redaction before audit digest computation and persisted audit receipts.
- Composition Root restoration into CAMP-A MiddlewareChain across all MiddlewarePhase values.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Collection, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from aiagent_core.db import Database
from aiagent_domain.ids import utc_instant
from aiagent_domain.middleware_contract import (
    HookRegistration,
    MiddlewareChainProtocol,
    MiddlewareContext,
    MiddlewareDecision,
    MiddlewarePhase,
)

from .errors import RevisionConflict, SkillError, SkillNotAvailable

MIN_HOOK_PRIORITY = 30
MAX_HOOK_PRIORITY = 1000
MIN_TIMEOUT_MS = 50
MAX_TIMEOUT_MS = 5000
MIN_MAX_CONCURRENCY = 1
MAX_MAX_CONCURRENCY = 8

VALID_AUTHORITY_SCOPES: frozenset[str] = frozenset({"workspace", "tenant", "operator"})
VALID_SOURCE_KINDS: frozenset[str] = frozenset({"skill", "plugin", "recipe", "operator"})
MANDATORY_GUARD_NAMES: frozenset[str] = frozenset(
    {
        "run_fence",
        "policy_guard",
        "resource_governor",
        "budget_guard",
        "approval_guard",
    }
)
VALID_PHASE_VALUES: frozenset[str] = frozenset(p.value for p in MiddlewarePhase)

_SECRET_KEY_RE = re.compile(
    r"(secret|token|password|passwd|pwd|cookie|authorization|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|credential|bearer|session[_-]?id|jwt|dsn|connection[_-]?string)",
    re.IGNORECASE,
)
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN\s+[A-Z ]*PRIVATE KEY-----[\s\S]*?-----END\s+[A-Z ]*PRIVATE KEY-----"),
    re.compile(r"postgres(?:ql)?://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE),
    re.compile(r"(?:^|[;\s])(?:session|sid|csrftoken|auth_token)=[^;\s]+", re.IGNORECASE),
)

_ACTIVE_HOOK_STACK: ContextVar[tuple[str, ...]] = ContextVar("camp_b_active_hook_stack", default=())


class HookLifecycleError(SkillError):
    code = "HOOK_LIFECYCLE_ERROR"


class HookValidationError(HookLifecycleError, ValueError):
    code = "HOOK_VALIDATION_ERROR"


class HookRevisionConflict(RevisionConflict):
    code = "HOOK_STALE_REVISION"


class HookNotFoundError(SkillNotAvailable):
    code = "HOOK_NOT_FOUND"


class HookSecurityError(PermissionError):
    """Raised when a hook violates priority, revocation, or recursion safety invariants."""


@dataclass(frozen=True)
class HookRecord:
    tenant_id: str
    hook_id: str
    owner_user_id: str
    workspace_id: str
    authority_scope: str
    source_kind: str
    source_id: str
    source_version: str
    phases: tuple[MiddlewarePhase, ...]
    priority: int
    timeout_ms: int
    max_concurrency: int
    budget_micro_usd: int
    fail_closed: bool
    enabled: bool
    revoked: bool
    revoked_at: str | None
    circuit_breaker_failures: int
    circuit_breaker_open_until: str | None
    revision: int
    handler_spec: dict[str, Any]
    created_at: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True)
class HookAuditReceipt:
    tenant_id: str
    receipt_id: str
    hook_id: str
    owner_user_id: str
    workspace_id: str
    run_id: str
    phase: str
    decision_allow: bool
    reason: str
    latency_ms: int
    redacted_context_digest: str
    created_at: str | None = None


def _redact_value(value: Any, *, key_hint: str | None = None) -> Any:
    if key_hint is not None and _SECRET_KEY_RE.search(key_hint):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _redact_value(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    if isinstance(value, str):
        redacted = value
        for pattern in _SECRET_VALUE_PATTERNS:
            redacted = pattern.sub("[REDACTED]", redacted)
        return redacted
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return _redact_value(str(value))


def compute_redacted_context_digest(summary: dict[str, Any]) -> str:
    """Compute a deterministic 64-hex SHA-256 digest of a redacted context summary."""
    payload = {k: v for k, v in summary.items() if k != "redacted_context_digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def redact_middleware_context(ctx: MiddlewareContext) -> dict[str, Any]:
    """Return a redacted typed summary dict for a MiddlewareContext with a 64-hex SHA-256 digest."""
    summary: dict[str, Any] = {
        "run_id": ctx.run_id,
        "tenant_id": ctx.tenant_id,
        "phase": ctx.phase.value if isinstance(ctx.phase, MiddlewarePhase) else str(ctx.phase),
        "tool_name": ctx.tool_name,
        "tool_args": _redact_value(ctx.tool_args),
        "tool_result": _redact_value(ctx.tool_result) if ctx.tool_result is not None else None,
        "spent_micro_usd": int(ctx.spent_micro_usd),
        "budget_micro_usd": int(ctx.budget_micro_usd) if ctx.budget_micro_usd is not None else None,
        "error": _redact_value(ctx.error) if ctx.error is not None else None,
        "metadata": _redact_value(ctx.metadata),
        "goal_revision": int(ctx.goal_revision),
        "lease_epoch": int(ctx.lease_epoch),
        "model_name": ctx.model_name,
        "resource_pressure_ok": bool(ctx.resource_pressure_ok),
        "approval_required": bool(ctx.approval_required),
        "approval_granted": bool(ctx.approval_granted),
    }
    summary["redacted_context_digest"] = compute_redacted_context_digest(summary)
    return summary


def _normalize_phases(phases: Collection[MiddlewarePhase | str]) -> tuple[MiddlewarePhase, ...]:
    if not phases:
        raise HookValidationError("hook must subscribe to at least one MiddlewarePhase")
    resolved: list[MiddlewarePhase] = []
    seen: set[MiddlewarePhase] = set()
    for p in phases:
        phase = p if isinstance(p, MiddlewarePhase) else MiddlewarePhase(str(p))
        if phase not in seen:
            seen.add(phase)
            resolved.append(phase)
    return tuple(resolved)


def _validate_hook_params(
    *,
    hook_id: str,
    authority_scope: str,
    source_kind: str,
    source_id: str,
    source_version: str,
    phases: Collection[MiddlewarePhase | str],
    priority: int,
    timeout_ms: int,
    max_concurrency: int,
    budget_micro_usd: int,
) -> tuple[MiddlewarePhase, ...]:
    hid = hook_id.strip()
    if not hid or len(hid) > 128:
        raise HookValidationError("hook_id must be 1..128 characters")
    if hid.lower() in MANDATORY_GUARD_NAMES or hid.lower().startswith("guard:"):
        raise HookValidationError(f"hook_id {hid!r} collides with mandatory runtime guard")
    if authority_scope not in VALID_AUTHORITY_SCOPES:
        raise HookValidationError(f"invalid authority_scope: {authority_scope!r}")
    if source_kind not in VALID_SOURCE_KINDS:
        raise HookValidationError(f"invalid source_kind: {source_kind!r}")
    if not source_id.strip() or len(source_id.strip()) > 128:
        raise HookValidationError("source_id must be 1..128 characters")
    if not source_version.strip() or len(source_version.strip()) > 64:
        raise HookValidationError("source_version must be 1..64 characters")
    if priority < MIN_HOOK_PRIORITY or priority > MAX_HOOK_PRIORITY:
        raise HookValidationError(
            f"hook priority={priority} out of bounds ({MIN_HOOK_PRIORITY}..{MAX_HOOK_PRIORITY}); "
            "hooks cannot preempt mandatory guards"
        )
    if timeout_ms < MIN_TIMEOUT_MS or timeout_ms > MAX_TIMEOUT_MS:
        raise HookValidationError(f"timeout_ms={timeout_ms} out of bounds ({MIN_TIMEOUT_MS}..{MAX_TIMEOUT_MS})")
    if max_concurrency < MIN_MAX_CONCURRENCY or max_concurrency > MAX_MAX_CONCURRENCY:
        raise HookValidationError(
            f"max_concurrency={max_concurrency} out of bounds ({MIN_MAX_CONCURRENCY}..{MAX_MAX_CONCURRENCY})"
        )
    if budget_micro_usd < 0:
        raise HookValidationError("budget_micro_usd must be >= 0")
    try:
        return _normalize_phases(phases)
    except ValueError as exc:
        raise HookValidationError(f"invalid MiddlewarePhase: {exc}") from exc


def _row_to_dict(row: Any, cur: psycopg.Cursor[Any]) -> dict[str, Any]:
    if isinstance(row, dict):
        return row
    cols = [d.name for d in (cur.description or ())]
    return dict(zip(cols, row, strict=False))


def _ts_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str):
        return val
    return utc_instant(val)


def _parse_iso_dt(val: str | datetime | None) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo is not None else val.replace(tzinfo=UTC)
    s = val.replace("Z", "+00:00")
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _row_to_hook_record(row: dict[str, Any]) -> HookRecord:
    raw_phases = row.get("phases_json") or []
    if isinstance(raw_phases, str):
        raw_phases = json.loads(raw_phases)
    phases = tuple(MiddlewarePhase(str(p)) for p in raw_phases)
    handler_spec = row.get("handler_spec_json") or {}
    if isinstance(handler_spec, str):
        handler_spec = json.loads(handler_spec)
    return HookRecord(
        tenant_id=str(row["tenant_id"]),
        hook_id=str(row["hook_id"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        authority_scope=str(row["authority_scope"]),
        source_kind=str(row["source_kind"]),
        source_id=str(row["source_id"]),
        source_version=str(row["source_version"]),
        phases=phases,
        priority=int(row["priority"]),
        timeout_ms=int(row["timeout_ms"]),
        max_concurrency=int(row["max_concurrency"]),
        budget_micro_usd=int(row["budget_micro_usd"]),
        fail_closed=bool(row["fail_closed"]),
        enabled=bool(row["enabled"]),
        revoked=bool(row["revoked"]),
        revoked_at=_ts_str(row.get("revoked_at")),
        circuit_breaker_failures=int(row["circuit_breaker_failures"]),
        circuit_breaker_open_until=_ts_str(row.get("circuit_breaker_open_until")),
        revision=int(row["revision"]),
        handler_spec=dict(handler_spec),
        created_at=_ts_str(row.get("created_at")),
        updated_at=_ts_str(row.get("updated_at")),
    )


def _row_to_audit_receipt(row: dict[str, Any]) -> HookAuditReceipt:
    return HookAuditReceipt(
        tenant_id=str(row["tenant_id"]),
        receipt_id=str(row["receipt_id"]),
        hook_id=str(row["hook_id"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        run_id=str(row["run_id"]),
        phase=str(row["phase"]),
        decision_allow=bool(row["decision_allow"]),
        reason=str(row.get("reason") or ""),
        latency_ms=int(row["latency_ms"]),
        redacted_context_digest=str(row["redacted_context_digest"]),
        created_at=_ts_str(row.get("created_at")),
    )


class PostgresHookRegistry:
    """Durable PostgreSQL registry for bounded runtime hooks and audit receipts."""

    def __init__(self, db: Database | psycopg.Connection[Any]) -> None:
        self._db = db

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        if isinstance(self._db, Database):
            with self._db.tx(tenant_id) as conn:
                yield conn
        else:
            conn = self._db
            if conn.autocommit:
                with conn.transaction():
                    conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                    yield conn
            else:
                conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                yield conn

    def register_hook(
        self,
        *,
        tenant_id: str,
        hook_id: str,
        owner_user_id: str,
        workspace_id: str,
        source_kind: str,
        source_id: str,
        phases: Collection[MiddlewarePhase | str],
        authority_scope: str = "workspace",
        source_version: str = "1",
        priority: int = 50,
        timeout_ms: int = 2000,
        max_concurrency: int = 2,
        budget_micro_usd: int = 0,
        fail_closed: bool = True,
        enabled: bool = True,
        handler_spec: dict[str, Any] | None = None,
    ) -> HookRecord:
        norm_phases = _validate_hook_params(
            hook_id=hook_id,
            authority_scope=authority_scope,
            source_kind=source_kind,
            source_id=source_id,
            source_version=source_version,
            phases=phases,
            priority=priority,
            timeout_ms=timeout_ms,
            max_concurrency=max_concurrency,
            budget_micro_usd=budget_micro_usd,
        )
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                INSERT INTO agent.runtime_hook_registrations (
                    tenant_id, hook_id, owner_user_id, workspace_id,
                    authority_scope, source_kind, source_id, source_version,
                    phases_json, priority, timeout_ms, max_concurrency,
                    budget_micro_usd, fail_closed, enabled, revoked,
                    revision, handler_spec_json
                )
                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s::jsonb, %s, %s, %s,
                    %s, %s, %s, false,
                    1, %s::jsonb
                )
                RETURNING *
                """,
                (
                    tenant_id,
                    hook_id.strip(),
                    owner_user_id,
                    workspace_id,
                    authority_scope,
                    source_kind,
                    source_id.strip(),
                    source_version.strip(),
                    json.dumps([p.value for p in norm_phases]),
                    int(priority),
                    int(timeout_ms),
                    int(max_concurrency),
                    int(budget_micro_usd),
                    bool(fail_closed),
                    bool(enabled),
                    json.dumps(handler_spec or {}),
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return _row_to_hook_record(_row_to_dict(row, cur))

    def get_hook(self, tenant_id: str, hook_id: str) -> HookRecord | None:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                "SELECT * FROM agent.runtime_hook_registrations WHERE tenant_id = %s AND hook_id = %s",
                (tenant_id, hook_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return _row_to_hook_record(_row_to_dict(row, cur))

    def update_hook(
        self,
        tenant_id: str,
        hook_id: str,
        *,
        expected_revision: int,
        phases: Collection[MiddlewarePhase | str] | None = None,
        priority: int | None = None,
        timeout_ms: int | None = None,
        max_concurrency: int | None = None,
        budget_micro_usd: int | None = None,
        fail_closed: bool | None = None,
        enabled: bool | None = None,
        handler_spec: dict[str, Any] | None = None,
    ) -> HookRecord:
        existing = self.get_hook(tenant_id, hook_id)
        if existing is None:
            raise HookNotFoundError(f"hook {hook_id!r} not found")
        if existing.revoked:
            raise HookSecurityError(f"cannot update revoked hook {hook_id!r}")

        new_phases = existing.phases if phases is None else phases
        new_priority = existing.priority if priority is None else priority
        new_timeout = existing.timeout_ms if timeout_ms is None else timeout_ms
        new_conc = existing.max_concurrency if max_concurrency is None else max_concurrency
        new_budget = existing.budget_micro_usd if budget_micro_usd is None else budget_micro_usd
        norm_phases = _validate_hook_params(
            hook_id=existing.hook_id,
            authority_scope=existing.authority_scope,
            source_kind=existing.source_kind,
            source_id=existing.source_id,
            source_version=existing.source_version,
            phases=new_phases,
            priority=new_priority,
            timeout_ms=new_timeout,
            max_concurrency=new_conc,
            budget_micro_usd=new_budget,
        )
        new_fail_closed = existing.fail_closed if fail_closed is None else bool(fail_closed)
        new_enabled = existing.enabled if enabled is None else bool(enabled)
        new_handler_spec = existing.handler_spec if handler_spec is None else handler_spec

        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.runtime_hook_registrations
                SET phases_json = %s::jsonb,
                    priority = %s,
                    timeout_ms = %s,
                    max_concurrency = %s,
                    budget_micro_usd = %s,
                    fail_closed = %s,
                    enabled = %s,
                    handler_spec_json = %s::jsonb,
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND hook_id = %s
                  AND revision = %s
                  AND revoked = false
                RETURNING *
                """,
                (
                    json.dumps([p.value for p in norm_phases]),
                    int(new_priority),
                    int(new_timeout),
                    int(new_conc),
                    int(new_budget),
                    new_fail_closed,
                    new_enabled,
                    json.dumps(new_handler_spec),
                    tenant_id,
                    hook_id,
                    int(expected_revision),
                ),
            )
            row = cur.fetchone()
            if row is None:
                raise HookRevisionConflict(
                    f"CAS conflict updating hook {hook_id!r} at expected_revision={expected_revision}"
                )
            return _row_to_hook_record(_row_to_dict(row, cur))

    def disable_hook(self, tenant_id: str, hook_id: str, *, expected_revision: int) -> HookRecord:
        existing = self.get_hook(tenant_id, hook_id)
        if existing is None:
            raise HookNotFoundError(f"hook {hook_id!r} not found")
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.runtime_hook_registrations
                SET enabled = false,
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND hook_id = %s
                  AND revision = %s
                RETURNING *
                """,
                (tenant_id, hook_id, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise HookRevisionConflict(
                    f"CAS conflict disabling hook {hook_id!r} at expected_revision={expected_revision}"
                )
            return _row_to_hook_record(_row_to_dict(row, cur))

    def revoke_hook(self, tenant_id: str, hook_id: str, *, expected_revision: int) -> HookRecord:
        existing = self.get_hook(tenant_id, hook_id)
        if existing is None:
            raise HookNotFoundError(f"hook {hook_id!r} not found")
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.runtime_hook_registrations
                SET revoked = true,
                    enabled = false,
                    revoked_at = COALESCE(revoked_at, now()),
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND hook_id = %s
                  AND revision = %s
                RETURNING *
                """,
                (tenant_id, hook_id, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise HookRevisionConflict(
                    f"CAS conflict revoking hook {hook_id!r} at expected_revision={expected_revision}"
                )
            return _row_to_hook_record(_row_to_dict(row, cur))

    def list_hooks(
        self,
        tenant_id: str,
        *,
        workspace_id: str | None = None,
        include_disabled: bool = False,
        include_revoked: bool = False,
    ) -> list[HookRecord]:
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if workspace_id is not None:
            clauses.append("workspace_id = %s")
            params.append(workspace_id)
        if not include_disabled and not include_revoked:
            clauses.append("enabled = true AND revoked = false")
        elif not include_disabled and include_revoked:
            clauses.append("(enabled = true OR revoked = true)")
        elif include_disabled and not include_revoked:
            clauses.append("revoked = false")
        sql = (
            "SELECT * FROM agent.runtime_hook_registrations "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY priority ASC, hook_id ASC"
        )
        with self._tx(tenant_id) as conn:
            cur = conn.execute(sql, tuple(params))
            rows = cur.fetchall()
            return [_row_to_hook_record(_row_to_dict(r, cur)) for r in rows]

    def record_circuit_breaker_failure(
        self,
        tenant_id: str,
        hook_id: str,
        *,
        threshold: int = 3,
        cooldown_seconds: float = 30.0,
    ) -> HookRecord | None:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.runtime_hook_registrations
                SET circuit_breaker_failures = circuit_breaker_failures + 1,
                    circuit_breaker_open_until = CASE
                        WHEN circuit_breaker_failures + 1 >= %s
                        THEN now() + (%s * interval '1 second')
                        ELSE circuit_breaker_open_until
                    END,
                    updated_at = now()
                WHERE tenant_id = %s AND hook_id = %s
                RETURNING *
                """,
                (max(1, int(threshold)), max(1.0, float(cooldown_seconds)), tenant_id, hook_id),
            )
            row = cur.fetchone()
            return _row_to_hook_record(_row_to_dict(row, cur)) if row is not None else None

    def reset_circuit_breaker(self, tenant_id: str, hook_id: str) -> None:
        with self._tx(tenant_id) as conn:
            conn.execute(
                """
                UPDATE agent.runtime_hook_registrations
                SET circuit_breaker_failures = 0,
                    circuit_breaker_open_until = NULL,
                    updated_at = now()
                WHERE tenant_id = %s AND hook_id = %s
                  AND (circuit_breaker_failures > 0 OR circuit_breaker_open_until IS NOT NULL)
                """,
                (tenant_id, hook_id),
            )

    def write_audit_receipt(self, receipt: HookAuditReceipt) -> HookAuditReceipt:
        with self._tx(receipt.tenant_id) as conn:
            cur = conn.execute(
                """
                INSERT INTO agent.runtime_hook_audit_receipts (
                    tenant_id, receipt_id, hook_id, owner_user_id, workspace_id,
                    run_id, phase, decision_allow, reason, latency_ms, redacted_context_digest
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    receipt.tenant_id,
                    receipt.receipt_id,
                    receipt.hook_id,
                    receipt.owner_user_id,
                    receipt.workspace_id,
                    receipt.run_id,
                    receipt.phase,
                    bool(receipt.decision_allow),
                    receipt.reason,
                    max(0, int(receipt.latency_ms)),
                    receipt.redacted_context_digest,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return _row_to_audit_receipt(_row_to_dict(row, cur))

    def list_audit_receipts(
        self,
        tenant_id: str,
        *,
        run_id: str | None = None,
        hook_id: str | None = None,
    ) -> list[HookAuditReceipt]:
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if run_id is not None:
            clauses.append("run_id = %s")
            params.append(run_id)
        if hook_id is not None:
            clauses.append("hook_id = %s")
            params.append(hook_id)
        sql = (
            "SELECT * FROM agent.runtime_hook_audit_receipts "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at ASC, receipt_id ASC"
        )
        with self._tx(tenant_id) as conn:
            cur = conn.execute(sql, tuple(params))
            rows = cur.fetchall()
            return [_row_to_audit_receipt(_row_to_dict(r, cur)) for r in rows]


HookCallback = Callable[[MiddlewareContext, dict[str, Any]], Awaitable[MiddlewareDecision]]


class ManagedRuntimeHookExtension:
    """CAMP-A RuntimeHookExtension with concurrency cap, timeout, circuit breaker, recursion/dup guard, revocation, and audit receipts."""

    def __init__(
        self,
        record: HookRecord,
        handler: HookCallback,
        *,
        registry: PostgresHookRegistry | None = None,
        circuit_breaker_threshold: int = 3,
        circuit_breaker_cooldown_s: float = 30.0,
        max_recursion_depth: int = 2,
        max_seen_events: int = 1024,
    ) -> None:
        if record.priority < MIN_HOOK_PRIORITY:
            raise HookValidationError(f"hook {record.hook_id!r} priority {record.priority} < {MIN_HOOK_PRIORITY}")
        self._record = record
        self._handler = handler
        self._registry = registry
        self._cb_threshold = max(1, int(circuit_breaker_threshold))
        self._cb_cooldown_s = max(0.5, float(circuit_breaker_cooldown_s))
        self._max_recursion_depth = max(1, int(max_recursion_depth))
        self._semaphore = asyncio.Semaphore(record.max_concurrency)
        self._consecutive_failures = record.circuit_breaker_failures
        self._open_until: datetime | None = _parse_iso_dt(record.circuit_breaker_open_until)
        self._max_seen_events = max(1, int(max_seen_events))
        self._seen_events: OrderedDict[tuple[str, str, str], None] = OrderedDict()
        self._active_count = 0
        self.peak_concurrency = 0

    @property
    def hook_id(self) -> str:
        return self._record.hook_id

    @property
    def phases(self) -> frozenset[MiddlewarePhase]:
        return frozenset(self._record.phases)

    @property
    def priority(self) -> int:
        return self._record.priority

    @property
    def is_circuit_open(self) -> bool:
        return self._open_until is not None and datetime.now(UTC) < self._open_until

    def _emit_receipt(
        self,
        ctx: MiddlewareContext,
        redacted_digest: str,
        decision: MiddlewareDecision,
        latency_ms: int,
    ) -> None:
        if self._registry is None:
            return
        try:
            self._registry.write_audit_receipt(
                HookAuditReceipt(
                    tenant_id=self._record.tenant_id,
                    receipt_id=str(uuid.uuid4()),
                    hook_id=self._record.hook_id,
                    owner_user_id=self._record.owner_user_id,
                    workspace_id=self._record.workspace_id,
                    run_id=ctx.run_id,
                    phase=ctx.phase.value if isinstance(ctx.phase, MiddlewarePhase) else str(ctx.phase),
                    decision_allow=decision.allow,
                    reason=decision.reason,
                    latency_ms=max(0, latency_ms),
                    redacted_context_digest=redacted_digest,
                )
            )
        except Exception:
            # Audit write failure must not crash the supervisor or other runs.
            pass

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._cb_threshold:
            self._open_until = datetime.now(UTC) + timedelta(seconds=self._cb_cooldown_s)
        if self._registry is not None:
            try:
                updated = self._registry.record_circuit_breaker_failure(
                    self._record.tenant_id,
                    self._record.hook_id,
                    threshold=self._cb_threshold,
                    cooldown_seconds=self._cb_cooldown_s,
                )
                if updated is not None:
                    self._consecutive_failures = updated.circuit_breaker_failures
                    self._open_until = _parse_iso_dt(updated.circuit_breaker_open_until)
            except Exception:
                pass

    def _record_success(self) -> None:
        if self._consecutive_failures > 0 or self._open_until is not None:
            self._consecutive_failures = 0
            self._open_until = None
            if self._registry is not None:
                try:
                    self._registry.reset_circuit_breaker(self._record.tenant_id, self._record.hook_id)
                except Exception:
                    pass

    async def on_phase(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        started = time.monotonic()
        mw_name = f"hook:{self._record.hook_id}"
        # 0. Strict Tenant & Workspace isolation (R16-04 / B-04)
        if ctx.tenant_id != self._record.tenant_id:
            return MiddlewareDecision(allow=True, middleware_name=mw_name, reason="tenant_scope_skip")
        if (
            self._record.authority_scope == "workspace"
            and ctx.workspace_id is not None
            and ctx.workspace_id != self._record.workspace_id
        ):
            return MiddlewareDecision(allow=True, middleware_name=mw_name, reason="workspace_scope_skip")
        redacted = redact_middleware_context(ctx)
        redacted_digest = str(redacted["redacted_context_digest"])

        # 1. Live revocation check (fail-closed)
        live_record = self._record
        if self._registry is not None:
            try:
                fetched = self._registry.get_hook(self._record.tenant_id, self._record.hook_id)
                if fetched is not None:
                    live_record = fetched
                    self._record = fetched
                    if fetched.circuit_breaker_open_until is not None:
                        self._open_until = _parse_iso_dt(fetched.circuit_breaker_open_until)
            except Exception:
                if live_record.fail_closed:
                    decision = MiddlewareDecision(
                        allow=False,
                        middleware_name=mw_name,
                        reason="hook_revocation_check_failed",
                    )
                    self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
                    return decision

        if live_record.revoked:
            decision = MiddlewareDecision(
                allow=False,
                middleware_name=mw_name,
                reason=f"hook {self._record.hook_id!r} is revoked",
            )
            self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
            return decision

        if not live_record.enabled:
            decision = MiddlewareDecision(allow=True, middleware_name=mw_name, reason="hook_disabled")
            self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
            return decision

        if self.phases and ctx.phase not in self.phases:
            return MiddlewareDecision(allow=True, middleware_name=mw_name)

        # 2. Circuit breaker check (isolates failing hook without crashing supervisor/other runs)
        if self.is_circuit_open:
            decision = MiddlewareDecision(
                allow=not live_record.fail_closed,
                middleware_name=mw_name,
                reason=f"hook {self._record.hook_id!r} circuit_breaker_open",
            )
            self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
            return decision

        # 3. Recursion / re-entrancy guard
        stack = _ACTIVE_HOOK_STACK.get()
        if self._record.hook_id in stack:
            decision = MiddlewareDecision(
                allow=False,
                middleware_name=mw_name,
                reason=f"re-entrant hook invocation blocked: {self._record.hook_id!r}",
            )
            self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
            return decision
        if len(stack) >= self._max_recursion_depth:
            decision = MiddlewareDecision(
                allow=False,
                middleware_name=mw_name,
                reason=f"hook recursion depth {len(stack) + 1} exceeds max_recursion_depth={self._max_recursion_depth}",
            )
            self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
            return decision

        # 4. Duplicate-event guard when event_id is present in metadata
        event_id = ctx.metadata.get("event_id")
        if event_id is not None:
            dedup_key = (ctx.run_id, ctx.phase.value, str(event_id))
            if dedup_key in self._seen_events:
                self._seen_events.move_to_end(dedup_key)
                decision = MiddlewareDecision(
                    allow=True,
                    middleware_name=mw_name,
                    reason=f"duplicate_event_skipped:{event_id}",
                )
                self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
                return decision
            self._seen_events[dedup_key] = None
            while len(self._seen_events) > self._max_seen_events:
                self._seen_events.popitem(last=False)

        # 5. Bounded concurrency semaphore + timeout + error isolation
        timeout_s = max(MIN_TIMEOUT_MS, live_record.timeout_ms) / 1000.0
        token = _ACTIVE_HOOK_STACK.set((*stack, self._record.hook_id))
        acquired = False
        try:
            try:
                await asyncio.wait_for(self._semaphore.acquire(), timeout=timeout_s)
                acquired = True
            except TimeoutError:
                self._record_failure()
                decision = MiddlewareDecision(
                    allow=not live_record.fail_closed,
                    middleware_name=mw_name,
                    reason=f"hook {self._record.hook_id!r} concurrency slot timed out",
                )
                self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
                return decision

            self._active_count += 1
            self.peak_concurrency = max(self.peak_concurrency, self._active_count)

            safe_ctx = replace(
                ctx,
                tool_args=dict(redacted["tool_args"]) if isinstance(redacted.get("tool_args"), dict) else {},
                tool_result=redacted.get("tool_result"),
                error=str(redacted.get("error")) if redacted.get("error") is not None else None,
                metadata=dict(redacted["metadata"]) if isinstance(redacted.get("metadata"), dict) else {},
            )
            try:
                decision = await asyncio.wait_for(self._handler(safe_ctx, redacted), timeout=timeout_s)
                self._record_success()
            except TimeoutError:
                self._record_failure()
                decision = MiddlewareDecision(
                    allow=not live_record.fail_closed,
                    middleware_name=mw_name,
                    reason=f"hook {self._record.hook_id!r} timed out after {live_record.timeout_ms}ms",
                )
            except Exception as exc:
                self._record_failure()
                decision = MiddlewareDecision(
                    allow=not live_record.fail_closed,
                    middleware_name=mw_name,
                    reason=f"hook {self._record.hook_id!r} failed: {type(exc).__name__}",
                )
        finally:
            if acquired:
                self._active_count = max(0, self._active_count - 1)
                self._semaphore.release()
            _ACTIVE_HOOK_STACK.reset(token)

        self._emit_receipt(ctx, redacted_digest, decision, int((time.monotonic() - started) * 1000))
        return decision


async def _revoked_noop_handler(ctx: MiddlewareContext, redacted: dict[str, Any]) -> MiddlewareDecision:
    return MiddlewareDecision(allow=False, middleware_name="hook:revoked", reason="hook is revoked")


def restore_hooks_into_chain(
    conn: Database | psycopg.Connection[Any],
    chain: MiddlewareChainProtocol,
    *,
    tenant_id: str,
    workspace_id: str,
    handler_resolver: Callable[[HookRecord], HookCallback | None],
    circuit_breaker_threshold: int = 3,
    circuit_breaker_cooldown_s: float = 30.0,
) -> list[HookRegistration]:
    """Composition Root loader restoring active and revoked hooks from PG into a MiddlewareChain."""
    registry = PostgresHookRegistry(conn)
    records = registry.list_hooks(
        tenant_id,
        workspace_id=workspace_id,
        include_disabled=False,
        include_revoked=True,
    )
    restored: list[HookRegistration] = []
    for record in records:
        if record.revoked:
            handler: HookCallback = _revoked_noop_handler
        else:
            resolved = handler_resolver(record)
            if resolved is None:
                if record.fail_closed:

                    async def _missing_handler(
                        ctx: MiddlewareContext,
                        _redacted: dict[str, Any],
                        *,
                        _hid: str = record.hook_id,
                    ) -> MiddlewareDecision:
                        return MiddlewareDecision(
                            allow=False,
                            middleware_name=f"hook:{_hid}",
                            reason=f"hook handler missing for {_hid!r}",
                        )

                    handler = _missing_handler
                else:
                    continue
            else:
                handler = resolved

        ext = ManagedRuntimeHookExtension(
            record,
            handler,
            registry=registry,
            circuit_breaker_threshold=circuit_breaker_threshold,
            circuit_breaker_cooldown_s=circuit_breaker_cooldown_s,
        )
        reg = HookRegistration(
            hook_id=record.hook_id,
            extension=ext,
            phases=frozenset(record.phases),
            priority=record.priority,
            enabled=record.enabled,
            source=f"{record.source_kind}:{record.source_id}",
            timeout_s=record.timeout_ms / 1000.0,
            fail_closed=record.fail_closed,
            revoked=record.revoked,
            authority_scope=record.authority_scope,
        )
        chain.register_hook(reg)
        restored.append(reg)
    return restored


class TrustedHookHandlerRegistry:
    """Trusted resolver mapping persisted HookRecords to approved executable handlers (R16-04 / B-04).

    Never fabricates an allow=True audit-only stub for unknown hooks. Unregistered handlers
    return None so fail-closed hooks deny execution rather than silently passing.
    """

    def __init__(self) -> None:
        self._by_key: dict[tuple[str, str, str], HookCallback] = {}
        self._by_hook_id: dict[str, HookCallback] = {}

    def register(
        self,
        *,
        hook_id: str,
        handler: HookCallback,
        source_kind: str | None = None,
        source_id: str | None = None,
    ) -> None:
        if source_kind and source_id:
            self._by_key[(source_kind, source_id, hook_id)] = handler
        else:
            self._by_hook_id[hook_id] = handler

    def unregister(
        self,
        *,
        hook_id: str,
        source_kind: str | None = None,
        source_id: str | None = None,
    ) -> bool:
        removed = False
        if source_kind and source_id:
            removed = self._by_key.pop((source_kind, source_id, hook_id), None) is not None or removed
        removed = self._by_hook_id.pop(hook_id, None) is not None or removed
        return removed

    def resolve(self, record: HookRecord) -> HookCallback | None:
        cb = self._by_key.get((record.source_kind, record.source_id, record.hook_id))
        if cb is not None:
            return cb
        return self._by_hook_id.get(record.hook_id)


DEFAULT_TRUSTED_HOOK_HANDLERS = TrustedHookHandlerRegistry()
