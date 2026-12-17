"""Atomic Connector Quota, Cost Ledger, Cooldown & DSAR Anti-Bypass (CAMP-F / R1).

Provides multi-dimensional, fail-closed quota enforcement for external connectors:
- Scope dimensions: ``tenant_id``, ``owner_user_id``, ``workspace_id``, ``provider_id``,
  ``operation_id``, and ``credential_scope_key`` (shared API key pool enforcement across
  tenants/workspaces so tenant RLS alone cannot bypass global pool limits).
- Distinct accounting for ``call_count``, ``provider_units`` (e.g. Keepa tokens), and
  ``cost_micro_usd``.
- Atomic pre-reservation (``RESERVED``) -> ``SETTLED`` | ``UNKNOWN_CONSUMED`` | ``RELEASED``
  (release permitted ONLY for confirmed pre-send failures).
- Persistent HTTP 429 ``Retry-After`` cooldowns surviving worker restarts.
- Optional ``run_budget`` advisory lock coordination matching ``PostgresSearchBudgetReserver``
  lock ordering (``pg_advisory_xact_lock(hashtext('run_budget:' || tenant_id || ':' || root_run_id))``).
- Minimal non-PII ``connector_quota_erasure_ledger`` retention across DSAR/erasure to prevent
  quota bypass via user deletion.
"""

from __future__ import annotations

import json
import math
import os
import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal, Protocol, runtime_checkable

from .contracts import ConnectorError

QuotaReservationState = Literal["RESERVED", "SETTLED", "UNKNOWN_CONSUMED", "RELEASED"]
BillingTier = Literal["free", "commercial"]
VALID_RESERVATION_STATES: frozenset[str] = frozenset({"RESERVED", "SETTLED", "UNKNOWN_CONSUMED", "RELEASED"})
COMMERCIAL_PROVIDER_IDS: frozenset[str] = frozenset(
    {"amazon_keepa", "keepa", "amazon_creators", "amadeus", "amadeus_hotel", "hotel_research", "rakuten_travel"}
)


class QuotaError(ConnectorError):
    """Base fail-closed error for connector quota enforcement."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        http_status: int = 429,
        retryable: bool = False,
    ) -> None:
        super().__init__(code, detail, http_status=http_status, retryable=retryable)


class QuotaPolicyError(QuotaError):
    """Raised when a quota policy or request has unknown, negative, or unbounded ceilings."""

    def __init__(self, code: str = "QUOTA_CEILING_UNKNOWN", detail: str = "") -> None:
        super().__init__(code, detail, http_status=403, retryable=False)


class QuotaExceededError(QuotaError):
    """Raised when a reservation would exceed calls, provider units, or cost ceiling."""

    def __init__(self, code: str = "QUOTA_EXCEEDED", detail: str = "") -> None:
        super().__init__(code, detail, http_status=429, retryable=True)


class QuotaCooldownError(QuotaError):
    """Raised when a persistent 429 Retry-After cooldown is active for the target scope."""

    def __init__(
        self,
        detail: str = "",
        *,
        retry_after_at: datetime | None = None,
    ) -> None:
        super().__init__("QUOTA_COOLDOWN_ACTIVE", detail, http_status=429, retryable=True)
        self.retry_after_at = retry_after_at


class QuotaStateError(QuotaError):
    """Raised on invalid reservation state transitions or unconfirmed release attempts."""

    def __init__(self, code: str = "QUOTA_INVALID_STATE_TRANSITION", detail: str = "") -> None:
        super().__init__(code, detail, http_status=409, retryable=False)


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _window_start_for(now: datetime, window_seconds: int) -> datetime:
    if not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or window_seconds <= 0:
        raise QuotaPolicyError("QUOTA_INVALID_WINDOW", "window_seconds must be a positive integer")
    epoch_s = int(now.timestamp())
    aligned = epoch_s - (epoch_s % window_seconds)
    return datetime.fromtimestamp(aligned, tz=UTC)


def _validate_non_negative_int(value: Any, *, field_name: str, allow_none: bool = False) -> int | None:
    if value is None:
        if allow_none:
            return None
        raise QuotaPolicyError("QUOTA_CEILING_UNKNOWN", f"{field_name} must be a known non-negative integer")
    if isinstance(value, bool):
        raise QuotaPolicyError("QUOTA_INVALID_VALUE", f"{field_name} must be an integer, not bool")
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise QuotaPolicyError("QUOTA_CEILING_UNBOUNDED", f"{field_name} must be finite")
        raise QuotaPolicyError("QUOTA_INVALID_VALUE", f"{field_name} must be an integer")
    if not isinstance(value, int):
        raise QuotaPolicyError("QUOTA_INVALID_VALUE", f"{field_name} must be an integer")
    if value < 0:
        raise QuotaPolicyError("QUOTA_NEGATIVE_VALUE", f"{field_name} must be >= 0")
    return value


def _normalize_required_str(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise QuotaPolicyError("QUOTA_INVALID_SCOPE", f"{field_name} must be a non-empty string")
    return value.strip()


ANON_CREDENTIAL_SCOPE_KEY = "__anonymous__"


def _normalize_optional_str(value: str | None) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _db_cred_scope(value: str | None) -> str:
    norm = _normalize_optional_str(value)
    return norm if norm else ANON_CREDENTIAL_SCOPE_KEY


def _cooldown_key(
    *,
    tenant_id: str,
    provider_id: str,
    operation_id: str | None,
    credential_scope_key: str,
) -> str:
    op = _normalize_optional_str(operation_id) or "*"
    cred = _normalize_optional_str(credential_scope_key)
    if cred and cred != ANON_CREDENTIAL_SCOPE_KEY:
        return f"cred:{cred}|prov:{provider_id}|op:{op}"
    return f"tenant:{tenant_id}|prov:{provider_id}|op:{op}"


def _row_val(row: Any, key: str, idx: int = 0) -> Any:
    if row is None:
        return None
    if isinstance(row, dict):
        return row.get(key)
    return row[idx]


@dataclass(frozen=True, slots=True)
class ConnectorQuotaPolicy:
    """Quota and monetary ceiling policy for a connector provider/operation window."""

    provider_id: str
    window_seconds: int = 60
    operation_id: str | None = None
    max_calls: int | None = None
    max_units: int | None = None
    max_cost_micro_usd: int | None = None
    require_known_ceiling: bool = True
    enforce_credential_pool: bool = True
    billing_tier: BillingTier = "free"
    cost_per_call_micro_usd: int = 0
    cost_per_unit_micro_usd: int = 0
    contract_ceiling_known: bool = True
    credential_pool_id: str | None = None

    def validate(self) -> None:
        """Fail closed if window, ceilings, or commercial billing terms are invalid or unknown."""
        _normalize_required_str(self.provider_id, field_name="provider_id")
        if (
            not isinstance(self.window_seconds, int)
            or isinstance(self.window_seconds, bool)
            or self.window_seconds <= 0
        ):
            raise QuotaPolicyError("QUOTA_INVALID_WINDOW", "window_seconds must be a positive integer")
        if self.billing_tier not in ("free", "commercial"):
            raise QuotaPolicyError("QUOTA_INVALID_BILLING_TIER", f"unsupported billing_tier: {self.billing_tier!r}")
        _validate_non_negative_int(self.cost_per_call_micro_usd, field_name="cost_per_call_micro_usd")
        _validate_non_negative_int(self.cost_per_unit_micro_usd, field_name="cost_per_unit_micro_usd")
        if self.billing_tier == "commercial":
            if not self.contract_ceiling_known:
                raise QuotaPolicyError(
                    "QUOTA_COMMERCIAL_CONTRACT_UNKNOWN",
                    f"commercial quota ceiling is unknown for provider {self.provider_id}",
                )
            if self.cost_per_call_micro_usd <= 0 and self.cost_per_unit_micro_usd <= 0:
                raise QuotaPolicyError(
                    "QUOTA_COMMERCIAL_UNIT_COST_REQUIRED",
                    f"commercial provider {self.provider_id} requires positive unit or call cost",
                )
        allow_none = (not self.require_known_ceiling) and (self.billing_tier != "commercial")
        _validate_non_negative_int(self.max_calls, field_name="max_calls", allow_none=allow_none)
        _validate_non_negative_int(self.max_units, field_name="max_units", allow_none=allow_none)
        _validate_non_negative_int(self.max_cost_micro_usd, field_name="max_cost_micro_usd", allow_none=allow_none)


def estimate_cost_micro_usd(policy: ConnectorQuotaPolicy, *, calls: int, units: int) -> int:
    """Compute exact cost in micro-USD from a validated quota policy."""
    c = _validate_non_negative_int(calls, field_name="calls") or 0
    u = _validate_non_negative_int(units, field_name="units") or 0
    return (c * policy.cost_per_call_micro_usd) + (u * policy.cost_per_unit_micro_usd)


def load_quota_policies_from_env(
    env: Mapping[str, str] | None = None,
) -> dict[tuple[str, str] | str, ConnectorQuotaPolicy]:
    """Load server-managed commercial/free quota policies from AIAGENT_CONNECTOR_QUOTA_POLICIES_JSON."""
    eff_env = os.environ if env is None else env
    raw = str(eff_env.get("AIAGENT_CONNECTOR_QUOTA_POLICIES_JSON", "")).strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise QuotaPolicyError(
            "QUOTA_POLICY_ENV_INVALID", f"invalid AIAGENT_CONNECTOR_QUOTA_POLICIES_JSON: {exc}"
        ) from exc
    entries: list[dict[str, Any]]
    if isinstance(parsed, list):
        entries = [e for e in parsed if isinstance(e, dict)]
    elif isinstance(parsed, dict):
        entries = []
        for k, v in parsed.items():
            if isinstance(v, dict):
                entries.append({"provider_id": str(k), **v})
    else:
        raise QuotaPolicyError(
            "QUOTA_POLICY_ENV_INVALID", "AIAGENT_CONNECTOR_QUOTA_POLICIES_JSON must be JSON object or list"
        )
    out: dict[tuple[str, str] | str, ConnectorQuotaPolicy] = {}
    for entry in entries:
        pid = _normalize_required_str(str(entry.get("provider_id") or ""), field_name="provider_id")
        op_raw = entry.get("operation_id")
        op_id = _normalize_optional_str(str(op_raw)) or None if op_raw is not None else None
        tier_raw = (
            str(entry.get("billing_tier") or ("commercial" if pid in COMMERCIAL_PROVIDER_IDS else "free"))
            .strip()
            .lower()
        )
        policy = ConnectorQuotaPolicy(
            provider_id=pid,
            operation_id=op_id,
            window_seconds=int(entry.get("window_seconds", 60)),
            max_calls=entry.get("max_calls"),
            max_units=entry.get("max_units"),
            max_cost_micro_usd=entry.get("max_cost_micro_usd"),
            require_known_ceiling=bool(entry.get("require_known_ceiling", True)),
            enforce_credential_pool=bool(entry.get("enforce_credential_pool", True)),
            billing_tier="commercial" if tier_raw == "commercial" else "free",
            cost_per_call_micro_usd=int(entry.get("cost_per_call_micro_usd", 0)),
            cost_per_unit_micro_usd=int(entry.get("cost_per_unit_micro_usd", 0)),
            contract_ceiling_known=bool(entry.get("contract_ceiling_known", True)),
            credential_pool_id=_normalize_optional_str(entry.get("credential_pool_id")) or None,
        )
        policy.validate()
        key: tuple[str, str] | str = (pid, op_id) if op_id is not None else pid
        out[key] = policy
    return out


@dataclass(frozen=True, slots=True)
class QuotaReservation:
    """Immutable snapshot of a connector quota reservation record."""

    reservation_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    provider_id: str
    operation_id: str
    credential_scope_key: str
    run_id: str | None
    window_start: datetime
    window_seconds: int
    reserved_calls: int
    reserved_units: int
    reserved_cost_micro_usd: int
    state: QuotaReservationState = "RESERVED"
    settled_calls: int | None = None
    settled_units: int | None = None
    settled_cost_micro_usd: int | None = None
    reason_code: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    settled_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class QuotaSettlement:
    """Outcome of settling, marking unknown-consumed, or releasing a reservation."""

    reservation_id: str
    state: QuotaReservationState
    settled_calls: int
    settled_units: int
    settled_cost_micro_usd: int
    reason_code: str = ""
    settled_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, slots=True)
class QuotaStatus:
    """Current quota window utilization, remaining headroom, and active cooldown."""

    tenant_id: str
    provider_id: str
    operation_id: str | None
    credential_scope_key: str
    window_start: datetime
    window_seconds: int
    used_calls: int
    used_units: int
    used_cost_micro_usd: int
    max_calls: int | None
    max_units: int | None
    max_cost_micro_usd: int | None
    cooldown_until: datetime | None = None

    @property
    def remaining_calls(self) -> int | None:
        return None if self.max_calls is None else max(0, self.max_calls - self.used_calls)

    @property
    def remaining_units(self) -> int | None:
        return None if self.max_units is None else max(0, self.max_units - self.used_units)

    @property
    def remaining_cost_micro_usd(self) -> int | None:
        return None if self.max_cost_micro_usd is None else max(0, self.max_cost_micro_usd - self.used_cost_micro_usd)


@dataclass(frozen=True, slots=True)
class ErasureLedgerEntry:
    """Minimal non-PII consumption summary retained across DSAR erasure."""

    erasure_summary_id: str
    tenant_id: str
    provider_id: str
    credential_scope_key: str
    window_start: datetime
    window_seconds: int
    consumed_calls: int
    consumed_units: int
    consumed_cost_micro_usd: int
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    operation_id: str = "*"


@runtime_checkable
class ConnectorQuotaLedger(Protocol):
    """Protocol for atomic connector quota reservation, settlement, cooldown, and erasure accounting."""

    def reserve(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation_id: str,
        credential_scope_key: str = "",
        run_id: str | None = None,
        root_run_id: str | None = None,
        requested_calls: int = 1,
        requested_units: int = 0,
        requested_cost_micro_usd: int = 0,
        now: datetime | None = None,
    ) -> QuotaReservation: ...

    def settle(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        actual_calls: int | None = None,
        actual_units: int | None = None,
        actual_cost_micro_usd: int | None = None,
        reason_code: str = "OK",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement: ...

    def mark_unknown_consumed(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        reason_code: str = "POST_SEND_AMBIGUOUS",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement: ...

    def release(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        confirmed_pre_send_failure: bool,
        reason_code: str = "PRE_SEND_FAILURE",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement: ...

    def record_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        retry_after_seconds: float | int | None = None,
        retry_after_at: datetime | None = None,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        reason_code: str = "HTTP_429_RETRY_AFTER",
        now: datetime | None = None,
    ) -> datetime: ...

    def check_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> datetime | None: ...

    def status(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> QuotaStatus: ...

    def erase_user_reservations(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        now: datetime | None = None,
    ) -> list[ErasureLedgerEntry]: ...


def _effective_consumption(res: QuotaReservation) -> tuple[int, int, int]:
    """Compute effective consumed (calls, units, cost_micro_usd) for a reservation."""
    if res.state == "RELEASED":
        return 0, 0, 0
    if res.state == "SETTLED":
        return (
            res.settled_calls if res.settled_calls is not None else res.reserved_calls,
            res.settled_units if res.settled_units is not None else res.reserved_units,
            res.settled_cost_micro_usd if res.settled_cost_micro_usd is not None else res.reserved_cost_micro_usd,
        )
    # Both RESERVED and UNKNOWN_CONSUMED count full reserved amounts (fail-closed)
    return res.reserved_calls, res.reserved_units, res.reserved_cost_micro_usd


class InMemoryConnectorQuotaLedger:
    """Thread-safe in-memory connector quota ledger for unit tests and local/dev profiles."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._reservations: dict[str, QuotaReservation] = {}
        self._cooldowns: dict[str, datetime] = {}
        self._erasure_entries: list[ErasureLedgerEntry] = []
        self._erased_users: set[tuple[str, str]] = set()

    def mark_user_erasure_started(self, *, tenant_id: str, owner_user_id: str) -> None:
        with self._lock:
            self._erased_users.add(
                (
                    _normalize_required_str(tenant_id, field_name="tenant_id"),
                    _normalize_required_str(owner_user_id, field_name="owner_user_id"),
                )
            )

    def _matches_bucket(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None,
        credential_scope_key: str,
        window_start: datetime,
        window_seconds: int,
        row_tenant_id: str,
        row_provider_id: str,
        row_operation_id: str | None,
        row_cred_key: str,
        row_window_start: datetime,
        row_window_seconds: int,
    ) -> bool:
        if row_provider_id != provider_id:
            return False
        if row_window_start != window_start or row_window_seconds != window_seconds:
            return False
        if (
            policy.operation_id is not None
            and row_operation_id is not None
            and row_operation_id not in ("*", policy.operation_id)
        ):
            return False
        cred = _normalize_optional_str(credential_scope_key)
        if cred and cred != ANON_CREDENTIAL_SCOPE_KEY and policy.enforce_credential_pool:
            # Shared credential pool spans across all tenants/workspaces sharing credential_scope_key
            return row_cred_key == cred
        return row_tenant_id == tenant_id

    def _sum_usage_locked(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None,
        credential_scope_key: str,
        window_start: datetime,
    ) -> tuple[int, int, int]:
        calls = 0
        units = 0
        cost = 0
        for res in self._reservations.values():
            if self._matches_bucket(
                policy=policy,
                tenant_id=tenant_id,
                provider_id=provider_id,
                operation_id=operation_id,
                credential_scope_key=credential_scope_key,
                window_start=window_start,
                window_seconds=policy.window_seconds,
                row_tenant_id=res.tenant_id,
                row_provider_id=res.provider_id,
                row_operation_id=res.operation_id,
                row_cred_key=res.credential_scope_key,
                row_window_start=res.window_start,
                row_window_seconds=res.window_seconds,
            ):
                c, u, m = _effective_consumption(res)
                calls += c
                units += u
                cost += m

        for entry in self._erasure_entries:
            if self._matches_bucket(
                policy=policy,
                tenant_id=tenant_id,
                provider_id=provider_id,
                operation_id=operation_id,
                credential_scope_key=credential_scope_key,
                window_start=window_start,
                window_seconds=policy.window_seconds,
                row_tenant_id=entry.tenant_id,
                row_provider_id=entry.provider_id,
                row_operation_id=entry.operation_id,
                row_cred_key=entry.credential_scope_key,
                row_window_start=entry.window_start,
                row_window_seconds=entry.window_seconds,
            ):
                calls += entry.consumed_calls
                units += entry.consumed_units
                cost += entry.consumed_cost_micro_usd
        return calls, units, cost

    def _check_cooldown_locked(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None,
        credential_scope_key: str,
        now: datetime,
    ) -> datetime | None:
        candidate_keys = [
            _cooldown_key(
                tenant_id=tenant_id,
                provider_id=provider_id,
                operation_id=operation_id,
                credential_scope_key="",
            ),
            _cooldown_key(
                tenant_id=tenant_id,
                provider_id=provider_id,
                operation_id=None,
                credential_scope_key="",
            ),
        ]
        cred = _normalize_optional_str(credential_scope_key)
        if cred and cred != ANON_CREDENTIAL_SCOPE_KEY:
            candidate_keys.extend(
                [
                    _cooldown_key(
                        tenant_id=tenant_id,
                        provider_id=provider_id,
                        operation_id=operation_id,
                        credential_scope_key=cred,
                    ),
                    _cooldown_key(
                        tenant_id=tenant_id,
                        provider_id=provider_id,
                        operation_id=None,
                        credential_scope_key=cred,
                    ),
                ]
            )
        latest: datetime | None = None
        for key in candidate_keys:
            until = self._cooldowns.get(key)
            if until is not None and until > now and (latest is None or until > latest):
                latest = until
        return latest

    def reserve(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation_id: str,
        credential_scope_key: str = "",
        run_id: str | None = None,
        root_run_id: str | None = None,
        requested_calls: int = 1,
        requested_units: int = 0,
        requested_cost_micro_usd: int = 0,
        now: datetime | None = None,
    ) -> QuotaReservation:
        del root_run_id  # advisory lock coordination applies to Postgres
        policy.validate()
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        owner = _normalize_required_str(owner_user_id, field_name="owner_user_id")
        workspace = _normalize_required_str(workspace_id, field_name="workspace_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        operation = _normalize_required_str(operation_id, field_name="operation_id")
        cred = _db_cred_scope(credential_scope_key)
        if policy.provider_id != provider:
            raise QuotaPolicyError("QUOTA_POLICY_PROVIDER_MISMATCH", "policy.provider_id mismatches provider_id")
        if policy.operation_id is not None and policy.operation_id != operation:
            raise QuotaPolicyError("QUOTA_POLICY_OPERATION_MISMATCH", "policy.operation_id mismatches operation_id")

        req_calls = _validate_non_negative_int(requested_calls, field_name="requested_calls") or 0
        req_units = _validate_non_negative_int(requested_units, field_name="requested_units") or 0
        req_cost = _validate_non_negative_int(requested_cost_micro_usd, field_name="requested_cost_micro_usd") or 0

        ts = _utc_now(now)
        window_start = _window_start_for(ts, policy.window_seconds)

        with self._lock:
            if (tenant, owner) in self._erased_users:
                raise QuotaError(
                    "USER_ERASURE_ACTIVE",
                    "new quota reservations are blocked after user erasure starts",
                    http_status=403,
                )
            active_cooldown = self._check_cooldown_locked(
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation,
                credential_scope_key=cred,
                now=ts,
            )
            if active_cooldown is not None:
                raise QuotaCooldownError(
                    f"cooldown active until {active_cooldown.isoformat()}",
                    retry_after_at=active_cooldown,
                )

            used_calls, used_units, used_cost = self._sum_usage_locked(
                policy=policy,
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation,
                credential_scope_key=cred,
                window_start=window_start,
            )

            if policy.max_calls is not None and used_calls + req_calls > policy.max_calls:
                raise QuotaExceededError(
                    "QUOTA_CALLS_EXCEEDED",
                    f"calls {used_calls + req_calls} exceeds ceiling {policy.max_calls}",
                )
            if policy.max_units is not None and used_units + req_units > policy.max_units:
                raise QuotaExceededError(
                    "QUOTA_UNITS_EXCEEDED",
                    f"units {used_units + req_units} exceeds ceiling {policy.max_units}",
                )
            if policy.max_cost_micro_usd is not None and used_cost + req_cost > policy.max_cost_micro_usd:
                raise QuotaExceededError(
                    "QUOTA_COST_EXCEEDED",
                    f"cost_micro_usd {used_cost + req_cost} exceeds ceiling {policy.max_cost_micro_usd}",
                )

            reservation = QuotaReservation(
                reservation_id=str(uuid.uuid4()),
                tenant_id=tenant,
                owner_user_id=owner,
                workspace_id=workspace,
                provider_id=provider,
                operation_id=operation,
                credential_scope_key=cred,
                run_id=_normalize_optional_str(run_id) or None,
                window_start=window_start,
                window_seconds=policy.window_seconds,
                reserved_calls=req_calls,
                reserved_units=req_units,
                reserved_cost_micro_usd=req_cost,
                state="RESERVED",
                created_at=ts,
                updated_at=ts,
            )
            self._reservations[reservation.reservation_id] = reservation
            return reservation

    def settle(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        actual_calls: int | None = None,
        actual_units: int | None = None,
        actual_cost_micro_usd: int | None = None,
        reason_code: str = "OK",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        del root_run_id
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        ts = _utc_now(now)
        with self._lock:
            existing = self._reservations.get(reservation_id)
            if existing is None or existing.tenant_id != tenant:
                raise QuotaStateError("QUOTA_RESERVATION_NOT_FOUND", f"reservation {reservation_id} not found")
            if existing.state != "RESERVED":
                raise QuotaStateError(
                    "QUOTA_INVALID_STATE_TRANSITION",
                    f"cannot settle reservation in state {existing.state}",
                )
            calls = (
                existing.reserved_calls
                if actual_calls is None
                else (_validate_non_negative_int(actual_calls, field_name="actual_calls") or 0)
            )
            units = (
                existing.reserved_units
                if actual_units is None
                else (_validate_non_negative_int(actual_units, field_name="actual_units") or 0)
            )
            cost = (
                existing.reserved_cost_micro_usd
                if actual_cost_micro_usd is None
                else (_validate_non_negative_int(actual_cost_micro_usd, field_name="actual_cost_micro_usd") or 0)
            )
            updated = QuotaReservation(
                reservation_id=existing.reservation_id,
                tenant_id=existing.tenant_id,
                owner_user_id=existing.owner_user_id,
                workspace_id=existing.workspace_id,
                provider_id=existing.provider_id,
                operation_id=existing.operation_id,
                credential_scope_key=existing.credential_scope_key,
                run_id=existing.run_id,
                window_start=existing.window_start,
                window_seconds=existing.window_seconds,
                reserved_calls=existing.reserved_calls,
                reserved_units=existing.reserved_units,
                reserved_cost_micro_usd=existing.reserved_cost_micro_usd,
                state="SETTLED",
                settled_calls=calls,
                settled_units=units,
                settled_cost_micro_usd=cost,
                reason_code=reason_code,
                created_at=existing.created_at,
                updated_at=ts,
                settled_at=ts,
            )
            self._reservations[reservation_id] = updated
            return QuotaSettlement(
                reservation_id=reservation_id,
                state="SETTLED",
                settled_calls=calls,
                settled_units=units,
                settled_cost_micro_usd=cost,
                reason_code=reason_code,
                settled_at=ts,
            )

    def mark_unknown_consumed(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        reason_code: str = "POST_SEND_AMBIGUOUS",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        del root_run_id
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        ts = _utc_now(now)
        with self._lock:
            existing = self._reservations.get(reservation_id)
            if existing is None or existing.tenant_id != tenant:
                raise QuotaStateError("QUOTA_RESERVATION_NOT_FOUND", f"reservation {reservation_id} not found")
            if existing.state != "RESERVED":
                raise QuotaStateError(
                    "QUOTA_INVALID_STATE_TRANSITION",
                    f"cannot mark unknown_consumed from state {existing.state}",
                )
            updated = QuotaReservation(
                reservation_id=existing.reservation_id,
                tenant_id=existing.tenant_id,
                owner_user_id=existing.owner_user_id,
                workspace_id=existing.workspace_id,
                provider_id=existing.provider_id,
                operation_id=existing.operation_id,
                credential_scope_key=existing.credential_scope_key,
                run_id=existing.run_id,
                window_start=existing.window_start,
                window_seconds=existing.window_seconds,
                reserved_calls=existing.reserved_calls,
                reserved_units=existing.reserved_units,
                reserved_cost_micro_usd=existing.reserved_cost_micro_usd,
                state="UNKNOWN_CONSUMED",
                settled_calls=existing.reserved_calls,
                settled_units=existing.reserved_units,
                settled_cost_micro_usd=existing.reserved_cost_micro_usd,
                reason_code=reason_code,
                created_at=existing.created_at,
                updated_at=ts,
                settled_at=ts,
            )
            self._reservations[reservation_id] = updated
            return QuotaSettlement(
                reservation_id=reservation_id,
                state="UNKNOWN_CONSUMED",
                settled_calls=existing.reserved_calls,
                settled_units=existing.reserved_units,
                settled_cost_micro_usd=existing.reserved_cost_micro_usd,
                reason_code=reason_code,
                settled_at=ts,
            )

    def release(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        confirmed_pre_send_failure: bool,
        reason_code: str = "PRE_SEND_FAILURE",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        del root_run_id
        if confirmed_pre_send_failure is not True:
            raise QuotaStateError(
                "RELEASE_REQUIRES_CONFIRMED_PRE_SEND_FAILURE",
                "release is permitted only for confirmed pre-send failures; use mark_unknown_consumed otherwise",
            )
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        ts = _utc_now(now)
        with self._lock:
            existing = self._reservations.get(reservation_id)
            if existing is None or existing.tenant_id != tenant:
                raise QuotaStateError("QUOTA_RESERVATION_NOT_FOUND", f"reservation {reservation_id} not found")
            if existing.state != "RESERVED":
                raise QuotaStateError(
                    "QUOTA_INVALID_STATE_TRANSITION",
                    f"cannot release reservation in state {existing.state}",
                )
            updated = QuotaReservation(
                reservation_id=existing.reservation_id,
                tenant_id=existing.tenant_id,
                owner_user_id=existing.owner_user_id,
                workspace_id=existing.workspace_id,
                provider_id=existing.provider_id,
                operation_id=existing.operation_id,
                credential_scope_key=existing.credential_scope_key,
                run_id=existing.run_id,
                window_start=existing.window_start,
                window_seconds=existing.window_seconds,
                reserved_calls=existing.reserved_calls,
                reserved_units=existing.reserved_units,
                reserved_cost_micro_usd=existing.reserved_cost_micro_usd,
                state="RELEASED",
                settled_calls=0,
                settled_units=0,
                settled_cost_micro_usd=0,
                reason_code=reason_code,
                created_at=existing.created_at,
                updated_at=ts,
                settled_at=ts,
            )
            self._reservations[reservation_id] = updated
            return QuotaSettlement(
                reservation_id=reservation_id,
                state="RELEASED",
                settled_calls=0,
                settled_units=0,
                settled_cost_micro_usd=0,
                reason_code=reason_code,
                settled_at=ts,
            )

    def record_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        retry_after_seconds: float | int | None = None,
        retry_after_at: datetime | None = None,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        reason_code: str = "HTTP_429_RETRY_AFTER",
        now: datetime | None = None,
    ) -> datetime:
        del reason_code
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        ts = _utc_now(now)
        if retry_after_at is not None:
            target = _utc_now(retry_after_at)
        elif retry_after_seconds is not None:
            if isinstance(retry_after_seconds, bool) or retry_after_seconds <= 0:
                raise QuotaPolicyError("QUOTA_INVALID_RETRY_AFTER", "retry_after_seconds must be > 0")
            target = ts + timedelta(seconds=float(retry_after_seconds))
        else:
            raise QuotaPolicyError("QUOTA_INVALID_RETRY_AFTER", "retry_after_seconds or retry_after_at is required")

        key = _cooldown_key(
            tenant_id=tenant,
            provider_id=provider,
            operation_id=operation_id,
            credential_scope_key=credential_scope_key,
        )
        with self._lock:
            existing = self._cooldowns.get(key)
            if existing is None or target > existing:
                self._cooldowns[key] = target
                return target
            return existing

    def check_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> datetime | None:
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        ts = _utc_now(now)
        with self._lock:
            return self._check_cooldown_locked(
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=credential_scope_key,
                now=ts,
            )

    def status(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> QuotaStatus:
        policy.validate()
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        cred = _normalize_optional_str(credential_scope_key)
        ts = _utc_now(now)
        window_start = _window_start_for(ts, policy.window_seconds)
        with self._lock:
            used_calls, used_units, used_cost = self._sum_usage_locked(
                policy=policy,
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=cred,
                window_start=window_start,
            )
            cooldown_until = self._check_cooldown_locked(
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=cred,
                now=ts,
            )
            return QuotaStatus(
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=cred,
                window_start=window_start,
                window_seconds=policy.window_seconds,
                used_calls=used_calls,
                used_units=used_units,
                used_cost_micro_usd=used_cost,
                max_calls=policy.max_calls,
                max_units=policy.max_units,
                max_cost_micro_usd=policy.max_cost_micro_usd,
                cooldown_until=cooldown_until,
            )

    def erase_user_reservations(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        now: datetime | None = None,
    ) -> list[ErasureLedgerEntry]:
        """Replace PII-bearing user reservation rows with non-PII erasure ledger totals."""
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        owner = _normalize_required_str(owner_user_id, field_name="owner_user_id")
        ts = _utc_now(now)
        with self._lock:
            self._erased_users.add((tenant, owner))
            grouped: dict[tuple[str, str, str, datetime, int], list[int]] = {}
            to_delete: list[str] = []
            for res_id, res in self._reservations.items():
                if res.tenant_id == tenant and res.owner_user_id == owner:
                    to_delete.append(res_id)
                    c, u, m = _effective_consumption(res)
                    if c == 0 and u == 0 and m == 0:
                        continue
                    bucket = (
                        res.provider_id,
                        res.operation_id,
                        res.credential_scope_key,
                        res.window_start,
                        res.window_seconds,
                    )
                    totals = grouped.setdefault(bucket, [0, 0, 0])
                    totals[0] += c
                    totals[1] += u
                    totals[2] += m
            for res_id in to_delete:
                self._reservations.pop(res_id, None)
            created: list[ErasureLedgerEntry] = []
            for (prov, op_id, cred, win_start, win_sec), (c, u, m) in grouped.items():
                entry = ErasureLedgerEntry(
                    erasure_summary_id=str(uuid.uuid4()),
                    tenant_id=tenant,
                    provider_id=prov,
                    credential_scope_key=cred,
                    window_start=win_start,
                    window_seconds=win_sec,
                    consumed_calls=c,
                    consumed_units=u,
                    consumed_cost_micro_usd=m,
                    created_at=ts,
                    operation_id=op_id,
                )
                self._erasure_entries.append(entry)
                created.append(entry)
            return created


class PostgresConnectorQuotaLedger:
    """PostgreSQL-backed atomic connector quota ledger (migration 0075).

    Tables:
    - ``agent.connector_quota_reservations``
    - ``agent.connector_quota_cooldowns``
    - ``agent.connector_quota_erasure_ledger``

    Lock ordering (matches ``PostgresSearchBudgetReserver``):
    1. When ``root_run_id`` is provided, acquire
       ``pg_advisory_xact_lock(hashtext('run_budget:' || tenant_id || ':' || root_run_id))`` first.
    2. Then acquire the connector quota pool advisory lock ``pg_advisory_xact_lock(hashtext(pool_lock_key))``.
    """

    def __init__(self, db: Any) -> None:
        self._db = db

    def _tx(self, tenant_id: str) -> Any:
        if hasattr(self._db, "tx"):
            return self._db.tx(tenant_id)
        if hasattr(self._db, "conn"):
            return self._db.conn()
        raise QuotaError("QUOTA_DB_UNAVAILABLE", "database handle does not expose tx() or conn()", http_status=503)

    @staticmethod
    def _pool_lock_keys(
        *,
        tenant_id: str,
        provider_id: str,
        credential_scope_key: str,
        window_start: datetime,
        window_seconds: int,
        enforce_credential_pool: bool,
    ) -> list[str]:
        """Compute deterministic window lock keys unifying tenant, credential pool, provider, and operation."""
        cred = _db_cred_scope(credential_scope_key)
        win_ts = int(window_start.timestamp())
        keys = [f"connector_quota:tenant:{tenant_id}:{provider_id}:{win_ts}:{window_seconds}"]
        if enforce_credential_pool and cred != ANON_CREDENTIAL_SCOPE_KEY:
            keys.append(f"connector_quota:pool:{cred}:{provider_id}:{win_ts}:{window_seconds}")
        return sorted(set(keys))

    @classmethod
    def _acquire_locks(
        cls,
        conn: Any,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None,
        credential_scope_key: str,
        window_start: datetime,
        window_seconds: int = 60,
        enforce_credential_pool: bool = True,
        root_run_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        del operation_id  # Window locks serialize both provider-wide and operation-specific policies
        if root_run_id:
            # 1. Unified lock ordering matching PostgresSearchBudgetReserver & ModelGateway
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext('run_budget:' || %s || ':' || %s))",
                (tenant_id, root_run_id),
            )
        if owner_user_id:
            # 2. User erasure barrier lock (serializes reserve vs erase_user_reservations_in_tx)
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s))",
                (f"connector_quota_erasure:{tenant_id}:{owner_user_id}",),
            )
        # 3. Deterministic sorted pool/tenant window locks
        for pool_key in cls._pool_lock_keys(
            tenant_id=tenant_id,
            provider_id=provider_id,
            credential_scope_key=credential_scope_key,
            window_start=window_start,
            window_seconds=window_seconds,
            enforce_credential_pool=enforce_credential_pool,
        ):
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (pool_key,))

    @staticmethod
    def _check_user_erasure_active(conn: Any, *, tenant_id: str, owner_user_id: str) -> None:
        """Fail closed if a privacy erasure job or tombstone is active or unverifiable (R16-04 / R17-04)."""
        try:
            uuid.UUID(owner_user_id)
        except ValueError:
            return
        try:
            reg = conn.execute(
                "SELECT "
                "(to_regclass('agent.privacy_jobs') IS NOT NULL) AS pj_exists, "
                "(to_regclass('agent.privacy_jobs') IS NOT NULL "
                " AND has_table_privilege(current_user, 'agent.privacy_jobs', 'SELECT')) AS pj_priv, "
                "(to_regclass('agent.privacy_erasure_tombstones') IS NOT NULL) AS pt_exists, "
                "(to_regclass('agent.privacy_erasure_tombstones') IS NOT NULL "
                " AND has_table_privilege(current_user, 'agent.privacy_erasure_tombstones', 'SELECT')) AS pt_priv"
            ).fetchone()
        except Exception as exc:
            raise QuotaError(
                "ERASURE_CHECK_UNAVAILABLE",
                f"unable to verify user erasure state: {exc}",
                http_status=503,
            ) from exc
        if reg is None:
            raise QuotaError(
                "ERASURE_CHECK_UNAVAILABLE",
                "unable to verify user erasure state",
                http_status=503,
            )
        pj_exists = bool(_row_val(reg, "pj_exists", 0))
        pj_priv = bool(_row_val(reg, "pj_priv", 1))
        pt_exists = bool(_row_val(reg, "pt_exists", 2))
        pt_priv = bool(_row_val(reg, "pt_priv", 3))
        if (pj_exists and not pj_priv) or (pt_exists and not pt_priv):
            raise QuotaError(
                "ERASURE_CHECK_PRIVILEGE_DENIED",
                "missing SELECT privilege on privacy erasure tables; failing closed",
                http_status=503,
            )
        if pj_priv:
            try:
                jrow = conn.execute(
                    "SELECT id FROM agent.privacy_jobs "
                    "WHERE tenant_id = %s AND kind = 'erasure' AND subject_type = 'user' AND subject_id = %s::uuid "
                    "AND status IN ('queued', 'running', 'partial', 'retryable', 'completed') LIMIT 1",
                    (tenant_id, owner_user_id),
                ).fetchone()
            except Exception as exc:
                raise QuotaError(
                    "ERASURE_CHECK_UNAVAILABLE",
                    f"privacy_jobs query failed: {exc}",
                    http_status=503,
                ) from exc
            if jrow is not None:
                raise QuotaError(
                    "USER_ERASURE_ACTIVE",
                    "new quota reservations are blocked after user erasure starts",
                    http_status=403,
                )
        if pt_priv:
            try:
                trow = conn.execute(
                    "SELECT id FROM agent.privacy_erasure_tombstones "
                    "WHERE tenant_id = %s AND subject_type = 'user' AND subject_id = %s::uuid LIMIT 1",
                    (tenant_id, owner_user_id),
                ).fetchone()
            except Exception as exc:
                raise QuotaError(
                    "ERASURE_CHECK_UNAVAILABLE",
                    f"privacy_erasure_tombstones query failed: {exc}",
                    http_status=503,
                ) from exc
            if trow is not None:
                raise QuotaError(
                    "USER_ERASURE_ACTIVE",
                    "new quota reservations are blocked after user erasure tombstone",
                    http_status=403,
                )

    @staticmethod
    def _check_root_run_budget(
        conn: Any,
        *,
        tenant_id: str,
        root_run_id: str | None,
        requested_cost_micro_usd: int,
    ) -> None:
        """Enforce CAMP-A root run max_cost_micro_usd consistency under run_budget advisory lock (R17-03)."""
        if requested_cost_micro_usd <= 0 or not root_run_id:
            return
        try:
            uuid.UUID(root_run_id)
        except ValueError:
            return
        try:
            can_read_runs = conn.execute(
                "SELECT (to_regclass('agent.runs') IS NOT NULL "
                " AND has_table_privilege(current_user, 'agent.runs', 'SELECT')) AS ok"
            ).fetchone()
        except Exception:
            return
        if not can_read_runs or not _row_val(can_read_runs, "ok", 0):
            return
        rrow = conn.execute(
            "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id = %s AND id = %s::uuid",
            (tenant_id, root_run_id),
        ).fetchone()
        if rrow is None:
            return
        cap_raw = _row_val(rrow, "max_cost_micro_usd", 0)
        if cap_raw is None:
            return
        cap = int(cap_raw)
        spend_row = conn.execute(
            "SELECT COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_cost_micro_usd, reserved_cost_micro_usd) "
            "  ELSE reserved_cost_micro_usd END), 0)::bigint AS spent "
            "FROM agent.connector_quota_reservations "
            "WHERE tenant_id = %s AND run_id = %s::uuid",
            (tenant_id, root_run_id),
        ).fetchone()
        spent = int(_row_val(spend_row, "spent", 0) or 0)
        # W4-I02 / E-FINAL-02: Consult canonical unified_root_budget_state so Dev, Model, and
        # Connector reservations and UNKNOWN states are enforced under the same root run cap.
        try:
            fn_ok = conn.execute(
                "SELECT to_regprocedure('agent.unified_root_budget_state(uuid,uuid)') IS NOT NULL AS ok"
            ).fetchone()
            if fn_ok is not None and bool(_row_val(fn_ok, "ok", 0)):
                urow = conn.execute(
                    "SELECT dev_reserved_micro_usd, dev_settled_micro_usd, dev_unknown_count,"
                    "       connector_reserved_micro_usd, connector_settled_micro_usd, connector_unknown_count,"
                    "       model_unknown_count, cost_usage_settled_micro_usd"
                    "  FROM agent.unified_root_budget_state(%s::uuid, %s::uuid)",
                    (tenant_id, root_run_id),
                ).fetchone()
                if urow is not None:
                    if (
                        int(_row_val(urow, "dev_unknown_count", 2) or 0) > 0
                        or int(_row_val(urow, "connector_unknown_count", 5) or 0) > 0
                        or int(_row_val(urow, "model_unknown_count", 6) or 0) > 0
                    ):
                        raise QuotaExceededError(
                            "RUN_BUDGET_UNKNOWN_SETTLEMENT",
                            "root run has active UNKNOWN budget settlement; new paid connector calls blocked",
                        )
                    dev_res = max(0, int(_row_val(urow, "dev_reserved_micro_usd", 0) or 0))
                    dev_set = max(0, int(_row_val(urow, "dev_settled_micro_usd", 1) or 0))
                    conn_res = max(0, int(_row_val(urow, "connector_reserved_micro_usd", 3) or 0))
                    conn_set = max(0, int(_row_val(urow, "connector_settled_micro_usd", 4) or 0))
                    cost_set = max(0, int(_row_val(urow, "cost_usage_settled_micro_usd", 7) or 0))
                    unified_committed = max(cost_set, dev_set) + conn_set + dev_res + conn_res
                    spent = max(spent, unified_committed)
        except QuotaExceededError:
            raise
        except Exception as exc:
            raise QuotaExceededError(
                "RUN_BUDGET_UNAVAILABLE",
                f"unified root budget state check failed (fail-closed): {type(exc).__name__}",
            ) from exc
        if spent + requested_cost_micro_usd > cap:
            raise QuotaExceededError(
                "RUN_BUDGET_EXCEEDED",
                f"connector cost {spent + requested_cost_micro_usd} exceeds root run budget {cap}",
            )

    @staticmethod
    def _query_active_cooldown(
        conn: Any,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None,
        credential_scope_key: str,
        now: datetime,
    ) -> datetime | None:
        keys = [
            _cooldown_key(
                tenant_id=tenant_id,
                provider_id=provider_id,
                operation_id=operation_id,
                credential_scope_key="",
            ),
            _cooldown_key(
                tenant_id=tenant_id,
                provider_id=provider_id,
                operation_id=None,
                credential_scope_key="",
            ),
        ]
        cred = _db_cred_scope(credential_scope_key)
        if cred != ANON_CREDENTIAL_SCOPE_KEY:
            keys.extend(
                [
                    _cooldown_key(
                        tenant_id=tenant_id,
                        provider_id=provider_id,
                        operation_id=operation_id,
                        credential_scope_key=cred,
                    ),
                    _cooldown_key(
                        tenant_id=tenant_id,
                        provider_id=provider_id,
                        operation_id=None,
                        credential_scope_key=cred,
                    ),
                ]
            )
        row = conn.execute(
            "SELECT MAX(retry_after_at) AS retry_after_at "
            "FROM agent.connector_quota_cooldowns "
            "WHERE cooldown_key = ANY(%s) AND retry_after_at > %s",
            (keys, now),
        ).fetchone()
        until = _row_val(row, "retry_after_at", 0)
        if until is None:
            return None
        return _utc_now(until)

    @staticmethod
    def _query_window_usage(
        conn: Any,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        provider_id: str,
        credential_scope_key: str,
        window_start: datetime,
    ) -> tuple[int, int, int]:
        cred = _db_cred_scope(credential_scope_key)
        use_global_pool = bool(policy.enforce_credential_pool and cred != ANON_CREDENTIAL_SCOPE_KEY)

        if use_global_pool:
            res_where = "provider_id = %s AND credential_scope_key = %s AND window_start = %s AND window_seconds = %s"
            res_params: list[Any] = [provider_id, cred, window_start, policy.window_seconds]
            era_where = "provider_id = %s AND credential_scope_key = %s AND window_start = %s AND window_seconds = %s"
            era_params: list[Any] = [provider_id, cred, window_start, policy.window_seconds]
        else:
            res_where = "tenant_id = %s AND provider_id = %s AND window_start = %s AND window_seconds = %s"
            res_params = [tenant_id, provider_id, window_start, policy.window_seconds]
            era_where = "tenant_id = %s AND provider_id = %s AND window_start = %s AND window_seconds = %s"
            era_params = [tenant_id, provider_id, window_start, policy.window_seconds]

        if policy.operation_id is not None:
            res_where += " AND operation_id = %s"
            res_params.append(policy.operation_id)
            era_where += " AND (operation_id = %s OR operation_id = '*')"
            era_params.append(policy.operation_id)

        res_row = conn.execute(
            "SELECT "
            "COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_calls, reserved_calls) "
            "  ELSE reserved_calls END), 0)::bigint AS used_calls, "
            "COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_units, reserved_units) "
            "  ELSE reserved_units END), 0)::bigint AS used_units, "
            "COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_cost_micro_usd, reserved_cost_micro_usd) "
            "  ELSE reserved_cost_micro_usd END), 0)::bigint AS used_cost "
            f"FROM agent.connector_quota_reservations WHERE {res_where}",
            tuple(res_params),
        ).fetchone()

        era_row = conn.execute(
            "SELECT "
            "COALESCE(SUM(consumed_calls), 0)::bigint AS used_calls, "
            "COALESCE(SUM(consumed_units), 0)::bigint AS used_units, "
            "COALESCE(SUM(consumed_cost_micro_usd), 0)::bigint AS used_cost "
            f"FROM agent.connector_quota_erasure_ledger WHERE {era_where}",
            tuple(era_params),
        ).fetchone()

        used_calls = int(_row_val(res_row, "used_calls", 0) or 0) + int(_row_val(era_row, "used_calls", 0) or 0)
        used_units = int(_row_val(res_row, "used_units", 1) or 0) + int(_row_val(era_row, "used_units", 1) or 0)
        used_cost = int(_row_val(res_row, "used_cost", 2) or 0) + int(_row_val(era_row, "used_cost", 2) or 0)
        return used_calls, used_units, used_cost

    def reserve(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation_id: str,
        credential_scope_key: str = "",
        run_id: str | None = None,
        root_run_id: str | None = None,
        requested_calls: int = 1,
        requested_units: int = 0,
        requested_cost_micro_usd: int = 0,
        now: datetime | None = None,
    ) -> QuotaReservation:
        policy.validate()
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        owner = _normalize_required_str(owner_user_id, field_name="owner_user_id")
        workspace = _normalize_required_str(workspace_id, field_name="workspace_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        operation = _normalize_required_str(operation_id, field_name="operation_id")
        cred = _db_cred_scope(credential_scope_key)
        if policy.provider_id != provider:
            raise QuotaPolicyError("QUOTA_POLICY_PROVIDER_MISMATCH", "policy.provider_id mismatches provider_id")
        if policy.operation_id is not None and policy.operation_id != operation:
            raise QuotaPolicyError("QUOTA_POLICY_OPERATION_MISMATCH", "policy.operation_id mismatches operation_id")

        req_calls = _validate_non_negative_int(requested_calls, field_name="requested_calls") or 0
        req_units = _validate_non_negative_int(requested_units, field_name="requested_units") or 0
        req_cost = _validate_non_negative_int(requested_cost_micro_usd, field_name="requested_cost_micro_usd") or 0

        ts = _utc_now(now)
        window_start = _window_start_for(ts, policy.window_seconds)
        reservation_id = str(uuid.uuid4())
        raw_run_id = _normalize_optional_str(run_id) or None
        clean_run_id: str | None = None
        if raw_run_id is not None:
            try:
                clean_run_id = str(uuid.UUID(raw_run_id))
            except ValueError:
                clean_run_id = None

        eff_root_run_id = _normalize_optional_str(root_run_id) or clean_run_id
        with self._tx(tenant) as conn:
            if eff_root_run_id is not None and not _normalize_optional_str(root_run_id):
                cur_rid = eff_root_run_id
                seen_rids = {cur_rid}
                for _ in range(16):
                    prow = conn.execute(
                        "SELECT parent_run_id FROM agent.subagent_delegations"
                        " WHERE tenant_id = %s::uuid AND child_run_id = %s::uuid LIMIT 1",
                        (tenant, cur_rid),
                    ).fetchone()
                    if prow is None:
                        break
                    prid = str(_row_val(prow, "parent_run_id", 0) or "")
                    if not prid or prid in seen_rids:
                        break
                    seen_rids.add(prid)
                    cur_rid = prid
                eff_root_run_id = cur_rid
            self._acquire_locks(
                conn,
                tenant_id=tenant,
                provider_id=provider,
                operation_id=policy.operation_id,
                credential_scope_key=cred,
                window_start=window_start,
                window_seconds=policy.window_seconds,
                enforce_credential_pool=policy.enforce_credential_pool,
                root_run_id=eff_root_run_id,
                owner_user_id=owner,
            )

            self._check_user_erasure_active(conn, tenant_id=tenant, owner_user_id=owner)
            self._check_root_run_budget(
                conn,
                tenant_id=tenant,
                root_run_id=eff_root_run_id,
                requested_cost_micro_usd=req_cost,
            )

            active_cooldown = self._query_active_cooldown(
                conn,
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation,
                credential_scope_key=cred,
                now=ts,
            )
            if active_cooldown is not None:
                raise QuotaCooldownError(
                    f"cooldown active until {active_cooldown.isoformat()}",
                    retry_after_at=active_cooldown,
                )

            used_calls, used_units, used_cost = self._query_window_usage(
                conn,
                policy=policy,
                tenant_id=tenant,
                provider_id=provider,
                credential_scope_key=cred,
                window_start=window_start,
            )

            if policy.max_calls is not None and used_calls + req_calls > policy.max_calls:
                raise QuotaExceededError(
                    "QUOTA_CALLS_EXCEEDED",
                    f"calls {used_calls + req_calls} exceeds ceiling {policy.max_calls}",
                )
            if policy.max_units is not None and used_units + req_units > policy.max_units:
                raise QuotaExceededError(
                    "QUOTA_UNITS_EXCEEDED",
                    f"units {used_units + req_units} exceeds ceiling {policy.max_units}",
                )
            if policy.max_cost_micro_usd is not None and used_cost + req_cost > policy.max_cost_micro_usd:
                raise QuotaExceededError(
                    "QUOTA_COST_EXCEEDED",
                    f"cost_micro_usd {used_cost + req_cost} exceeds ceiling {policy.max_cost_micro_usd}",
                )

            conn.execute(
                "INSERT INTO agent.connector_quota_reservations ("
                "reservation_id, tenant_id, owner_user_id, workspace_id, provider_id, operation_id, "
                "credential_scope_key, run_id, window_start, window_seconds, "
                "reserved_calls, reserved_units, reserved_cost_micro_usd, "
                "settled_calls, settled_units, settled_cost_micro_usd, "
                "state, reason_code, created_at, updated_at, settled_at"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NULL, NULL, NULL, 'RESERVED', NULL, %s, %s, NULL)",
                (
                    reservation_id,
                    tenant,
                    owner,
                    workspace,
                    provider,
                    operation,
                    cred,
                    clean_run_id,
                    window_start,
                    policy.window_seconds,
                    req_calls,
                    req_units,
                    req_cost,
                    ts,
                    ts,
                ),
            )

        return QuotaReservation(
            reservation_id=reservation_id,
            tenant_id=tenant,
            owner_user_id=owner,
            workspace_id=workspace,
            provider_id=provider,
            operation_id=operation,
            credential_scope_key=cred,
            run_id=clean_run_id,
            window_start=window_start,
            window_seconds=policy.window_seconds,
            reserved_calls=req_calls,
            reserved_units=req_units,
            reserved_cost_micro_usd=req_cost,
            state="RESERVED",
            created_at=ts,
            updated_at=ts,
        )

    def _transition(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        target_state: QuotaReservationState,
        actual_calls: int | None,
        actual_units: int | None,
        actual_cost_micro_usd: int | None,
        reason_code: str,
        root_run_id: str | None,
        now: datetime | None,
    ) -> QuotaSettlement:
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        ts = _utc_now(now)
        with self._tx(tenant) as conn:
            if root_run_id:
                conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtext('run_budget:' || %s || ':' || %s))",
                    (tenant, root_run_id),
                )
            row = conn.execute(
                "SELECT state, reserved_calls, reserved_units, reserved_cost_micro_usd "
                "FROM agent.connector_quota_reservations "
                "WHERE reservation_id = %s AND tenant_id = %s FOR UPDATE",
                (reservation_id, tenant),
            ).fetchone()
            if row is None:
                raise QuotaStateError("QUOTA_RESERVATION_NOT_FOUND", f"reservation {reservation_id} not found")
            current_state = str(_row_val(row, "state", 0) or "")
            if current_state != "RESERVED":
                raise QuotaStateError(
                    "QUOTA_INVALID_STATE_TRANSITION",
                    f"cannot transition reservation from {current_state} to {target_state}",
                )
            res_calls = int(_row_val(row, "reserved_calls", 1) or 0)
            res_units = int(_row_val(row, "reserved_units", 2) or 0)
            res_cost = int(_row_val(row, "reserved_cost_micro_usd", 3) or 0)

            if target_state == "RELEASED":
                s_calls, s_units, s_cost = 0, 0, 0
            elif target_state == "UNKNOWN_CONSUMED":
                s_calls, s_units, s_cost = res_calls, res_units, res_cost
            else:
                s_calls = (
                    res_calls
                    if actual_calls is None
                    else (_validate_non_negative_int(actual_calls, field_name="actual_calls") or 0)
                )
                s_units = (
                    res_units
                    if actual_units is None
                    else (_validate_non_negative_int(actual_units, field_name="actual_units") or 0)
                )
                s_cost = (
                    res_cost
                    if actual_cost_micro_usd is None
                    else (_validate_non_negative_int(actual_cost_micro_usd, field_name="actual_cost_micro_usd") or 0)
                )

            conn.execute(
                "UPDATE agent.connector_quota_reservations "
                "SET state = %s, settled_calls = %s, settled_units = %s, settled_cost_micro_usd = %s, "
                "reason_code = %s, updated_at = %s, settled_at = %s "
                "WHERE reservation_id = %s AND tenant_id = %s AND state = 'RESERVED'",
                (target_state, s_calls, s_units, s_cost, reason_code, ts, ts, reservation_id, tenant),
            )
            return QuotaSettlement(
                reservation_id=reservation_id,
                state=target_state,
                settled_calls=s_calls,
                settled_units=s_units,
                settled_cost_micro_usd=s_cost,
                reason_code=reason_code,
                settled_at=ts,
            )

    def settle(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        actual_calls: int | None = None,
        actual_units: int | None = None,
        actual_cost_micro_usd: int | None = None,
        reason_code: str = "OK",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        return self._transition(
            reservation_id,
            tenant_id=tenant_id,
            target_state="SETTLED",
            actual_calls=actual_calls,
            actual_units=actual_units,
            actual_cost_micro_usd=actual_cost_micro_usd,
            reason_code=reason_code,
            root_run_id=root_run_id,
            now=now,
        )

    def mark_unknown_consumed(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        reason_code: str = "POST_SEND_AMBIGUOUS",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        return self._transition(
            reservation_id,
            tenant_id=tenant_id,
            target_state="UNKNOWN_CONSUMED",
            actual_calls=None,
            actual_units=None,
            actual_cost_micro_usd=None,
            reason_code=reason_code,
            root_run_id=root_run_id,
            now=now,
        )

    def release(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        confirmed_pre_send_failure: bool,
        reason_code: str = "PRE_SEND_FAILURE",
        root_run_id: str | None = None,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        if confirmed_pre_send_failure is not True:
            raise QuotaStateError(
                "RELEASE_REQUIRES_CONFIRMED_PRE_SEND_FAILURE",
                "release is permitted only for confirmed pre-send failures; use mark_unknown_consumed otherwise",
            )
        return self._transition(
            reservation_id,
            tenant_id=tenant_id,
            target_state="RELEASED",
            actual_calls=0,
            actual_units=0,
            actual_cost_micro_usd=0,
            reason_code=reason_code,
            root_run_id=root_run_id,
            now=now,
        )

    def record_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        retry_after_seconds: float | int | None = None,
        retry_after_at: datetime | None = None,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        reason_code: str = "HTTP_429_RETRY_AFTER",
        now: datetime | None = None,
    ) -> datetime:
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        cred = _db_cred_scope(credential_scope_key)
        op = _normalize_optional_str(operation_id) or "*"
        ts = _utc_now(now)
        if retry_after_at is not None:
            target = _utc_now(retry_after_at)
        elif retry_after_seconds is not None:
            if isinstance(retry_after_seconds, bool) or retry_after_seconds <= 0:
                raise QuotaPolicyError("QUOTA_INVALID_RETRY_AFTER", "retry_after_seconds must be > 0")
            target = ts + timedelta(seconds=float(retry_after_seconds))
        else:
            raise QuotaPolicyError("QUOTA_INVALID_RETRY_AFTER", "retry_after_seconds or retry_after_at is required")

        key = _cooldown_key(
            tenant_id=tenant,
            provider_id=provider,
            operation_id=operation_id,
            credential_scope_key=cred,
        )
        with self._tx(tenant) as conn:
            row = conn.execute(
                "INSERT INTO agent.connector_quota_cooldowns ("
                "cooldown_key, tenant_id, provider_id, operation_id, credential_scope_key, "
                "retry_after_at, reason_code, updated_at"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (cooldown_key) DO UPDATE SET "
                "retry_after_at = GREATEST(agent.connector_quota_cooldowns.retry_after_at, EXCLUDED.retry_after_at), "
                "reason_code = EXCLUDED.reason_code, "
                "updated_at = EXCLUDED.updated_at "
                "RETURNING retry_after_at",
                (key, tenant, provider, op, cred, target, reason_code, ts),
            ).fetchone()
            returned = _row_val(row, "retry_after_at", 0)
            return _utc_now(returned) if returned is not None else target

    def check_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> datetime | None:
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        ts = _utc_now(now)
        with self._tx(tenant) as conn:
            return self._query_active_cooldown(
                conn,
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=credential_scope_key,
                now=ts,
            )

    def status(
        self,
        *,
        policy: ConnectorQuotaPolicy,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> QuotaStatus:
        policy.validate()
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        provider = _normalize_required_str(provider_id, field_name="provider_id")
        cred = _normalize_optional_str(credential_scope_key)
        ts = _utc_now(now)
        window_start = _window_start_for(ts, policy.window_seconds)
        with self._tx(tenant) as conn:
            used_calls, used_units, used_cost = self._query_window_usage(
                conn,
                policy=policy,
                tenant_id=tenant,
                provider_id=provider,
                credential_scope_key=cred,
                window_start=window_start,
            )
            cooldown_until = self._query_active_cooldown(
                conn,
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=cred,
                now=ts,
            )
            return QuotaStatus(
                tenant_id=tenant,
                provider_id=provider,
                operation_id=operation_id,
                credential_scope_key=cred,
                window_start=window_start,
                window_seconds=policy.window_seconds,
                used_calls=used_calls,
                used_units=used_units,
                used_cost_micro_usd=used_cost,
                max_calls=policy.max_calls,
                max_units=policy.max_units,
                max_cost_micro_usd=policy.max_cost_micro_usd,
                cooldown_until=cooldown_until,
            )

    @classmethod
    def erase_subject_reservations_in_tx(
        cls,
        conn: Any,
        *,
        tenant_id: str,
        subject_type: str,
        subject_id: str,
        now: datetime | None = None,
    ) -> list[ErasureLedgerEntry]:
        """Atomic, lock-ordered quota erasure for user, workspace, or tenant subjects (R16-04 / R17-04)."""
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        stype = _normalize_required_str(subject_type, field_name="subject_type").lower()
        sid = _normalize_required_str(subject_id, field_name="subject_id")
        if stype not in ("user", "workspace", "tenant"):
            raise QuotaError("INVALID_ERASURE_SUBJECT", f"unsupported subject_type {subject_type!r}", http_status=400)
        ts = _utc_now(now)
        created: list[ErasureLedgerEntry] = []

        if stype == "user":
            where_sql = "tenant_id = %s AND owner_user_id = %s"
            where_params: tuple[Any, ...] = (tenant, sid)
            barrier_owners = [sid]
        elif stype == "workspace":
            where_sql = "tenant_id = %s AND workspace_id = %s"
            where_params = (tenant, sid)
            owner_rows = conn.execute(
                f"SELECT DISTINCT owner_user_id FROM agent.connector_quota_reservations WHERE {where_sql} ORDER BY owner_user_id",
                where_params,
            ).fetchall()
            barrier_owners = [
                str(_row_val(r, "owner_user_id", 0)) for r in owner_rows if _row_val(r, "owner_user_id", 0)
            ]
        else:
            where_sql = "tenant_id = %s"
            where_params = (tenant,)
            owner_rows = conn.execute(
                f"SELECT DISTINCT owner_user_id FROM agent.connector_quota_reservations WHERE {where_sql} ORDER BY owner_user_id",
                where_params,
            ).fetchall()
            barrier_owners = [
                str(_row_val(r, "owner_user_id", 0)) for r in owner_rows if _row_val(r, "owner_user_id", 0)
            ]

        # 1. Acquire user erasure barrier locks FIRST in deterministic order (matches reserve() lock order: erasure -> pool -> rows).
        for owner in sorted(set(barrier_owners)):
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s))",
                (f"connector_quota_erasure:{tenant}:{owner}",),
            )

        # 2. Discover all affected (provider, credential_scope_key, window_start, window_seconds) buckets
        # and acquire every pool/tenant window lock in strict lexicographical order before row locking.
        bucket_rows = conn.execute(
            "SELECT DISTINCT provider_id, credential_scope_key, window_start, window_seconds "
            f"FROM agent.connector_quota_reservations WHERE {where_sql}",
            where_params,
        ).fetchall()
        lock_keys: set[str] = set()
        for brow in bucket_rows:
            b_prov = str(_row_val(brow, "provider_id", 0))
            b_cred = _db_cred_scope(str(_row_val(brow, "credential_scope_key", 1) or ""))
            b_win_start = _utc_now(_row_val(brow, "window_start", 2))
            b_win_sec = int(_row_val(brow, "window_seconds", 3))
            lock_keys.update(
                cls._pool_lock_keys(
                    tenant_id=tenant,
                    provider_id=b_prov,
                    credential_scope_key=b_cred,
                    window_start=b_win_start,
                    window_seconds=b_win_sec,
                    enforce_credential_pool=(b_cred != ANON_CREDENTIAL_SCOPE_KEY),
                )
            )
        for lk in sorted(lock_keys):
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lk,))

        # 3. Lock affected reservation rows deterministically to serialize against concurrent settle/release/unknown.
        conn.execute(
            "SELECT reservation_id FROM agent.connector_quota_reservations "
            f"WHERE {where_sql} ORDER BY reservation_id FOR UPDATE",
            where_params,
        ).fetchall()

        rows = conn.execute(
            "SELECT provider_id, operation_id, credential_scope_key, window_start, window_seconds, "
            "COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_calls, reserved_calls) "
            "  ELSE reserved_calls END), 0)::bigint AS consumed_calls, "
            "COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_units, reserved_units) "
            "  ELSE reserved_units END), 0)::bigint AS consumed_units, "
            "COALESCE(SUM(CASE "
            "  WHEN state = 'RELEASED' THEN 0 "
            "  WHEN state = 'SETTLED' THEN COALESCE(settled_cost_micro_usd, reserved_cost_micro_usd) "
            "  ELSE reserved_cost_micro_usd END), 0)::bigint AS consumed_cost_micro_usd "
            "FROM agent.connector_quota_reservations "
            f"WHERE {where_sql} "
            "GROUP BY provider_id, operation_id, credential_scope_key, window_start, window_seconds "
            "ORDER BY provider_id, operation_id, credential_scope_key, window_start, window_seconds",
            where_params,
        ).fetchall()

        for row in rows:
            c = int(_row_val(row, "consumed_calls", 5) or 0)
            u = int(_row_val(row, "consumed_units", 6) or 0)
            m = int(_row_val(row, "consumed_cost_micro_usd", 7) or 0)
            if c == 0 and u == 0 and m == 0:
                continue
            summary_id = str(uuid.uuid4())
            prov = str(_row_val(row, "provider_id", 0))
            op_id = str(_row_val(row, "operation_id", 1) or "*")
            cred = _db_cred_scope(str(_row_val(row, "credential_scope_key", 2) or ""))
            win_start = _utc_now(_row_val(row, "window_start", 3))
            win_sec = int(_row_val(row, "window_seconds", 4))
            conn.execute(
                "INSERT INTO agent.connector_quota_erasure_ledger ("
                "erasure_summary_id, tenant_id, provider_id, operation_id, credential_scope_key, "
                "window_start, window_seconds, consumed_calls, consumed_units, "
                "consumed_cost_micro_usd, created_at"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (summary_id, tenant, prov, op_id, cred, win_start, win_sec, c, u, m, ts),
            )
            created.append(
                ErasureLedgerEntry(
                    erasure_summary_id=summary_id,
                    tenant_id=tenant,
                    provider_id=prov,
                    credential_scope_key=cred,
                    window_start=win_start,
                    window_seconds=win_sec,
                    consumed_calls=c,
                    consumed_units=u,
                    consumed_cost_micro_usd=m,
                    created_at=ts,
                    operation_id=op_id,
                )
            )

        conn.execute(
            f"DELETE FROM agent.connector_quota_reservations WHERE {where_sql}",
            where_params,
        )
        return created

    @classmethod
    def erase_user_reservations_in_tx(
        cls,
        conn: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        now: datetime | None = None,
    ) -> list[ErasureLedgerEntry]:
        """Atomic, lock-ordered user quota erasure delegating to erase_subject_reservations_in_tx."""
        return cls.erase_subject_reservations_in_tx(
            conn,
            tenant_id=tenant_id,
            subject_type="user",
            subject_id=owner_user_id,
            now=now,
        )

    def erase_user_reservations(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        now: datetime | None = None,
    ) -> list[ErasureLedgerEntry]:
        """Persist minimal non-PII consumption totals into connector_quota_erasure_ledger before deleting PII rows."""
        tenant = _normalize_required_str(tenant_id, field_name="tenant_id")
        with self._tx(tenant) as conn:
            return self.erase_user_reservations_in_tx(
                conn,
                tenant_id=tenant,
                owner_user_id=owner_user_id,
                now=now,
            )


__all__ = [
    "COMMERCIAL_PROVIDER_IDS",
    "VALID_RESERVATION_STATES",
    "BillingTier",
    "ConnectorQuotaLedger",
    "ConnectorQuotaPolicy",
    "ErasureLedgerEntry",
    "InMemoryConnectorQuotaLedger",
    "PostgresConnectorQuotaLedger",
    "QuotaCooldownError",
    "QuotaError",
    "QuotaExceededError",
    "QuotaPolicyError",
    "QuotaReservation",
    "QuotaReservationState",
    "QuotaSettlement",
    "QuotaStateError",
    "QuotaStatus",
    "estimate_cost_micro_usd",
    "load_quota_policies_from_env",
]


class CampFQuotaPort:
    """Canonical CAMP-F Quota Port adapter backed by PostgresConnectorQuotaLedger (R8-02 / R8-07).

    Provides per-operation reserve/settle/release/cooldown and backward-compatible check_and_consume
    without introducing any duplicate budget or quota authority.
    """

    # Explicitly free operations allowed to carry 0 micro-USD cost even on mixed providers (R9-04).
    EXPLICIT_FREE_OPERATIONS: ClassVar[frozenset[str]] = frozenset(
        {
            "gmail.history.list",
            "gmail.messages.get",
            "gmail.profile.get",
            "gmail.oauth.refresh",
            "telegram.getUpdates",
            "telegram.sendMessage",
            "telegram.setWebhook",
            "telegram.deleteWebhook",
            "x_monitor.twifork",
            "x_monitor.twscrape",
            "x.local_cache_read",
        }
    )

    DEFAULT_CHANNEL_POLICIES: ClassVar[dict[str, ConnectorQuotaPolicy]] = {
        "google_gmail": ConnectorQuotaPolicy(
            provider_id="google_gmail",
            window_seconds=60,
            max_calls=120,
            max_units=600,
            max_cost_micro_usd=0,
            billing_tier="free",
        ),
        "telegram_bot": ConnectorQuotaPolicy(
            provider_id="telegram_bot",
            window_seconds=60,
            max_calls=180,
            max_units=180,
            max_cost_micro_usd=0,
            billing_tier="free",
        ),
        "official_x_api": ConnectorQuotaPolicy(
            provider_id="official_x_api",
            window_seconds=900,
            max_calls=60,
            max_units=600,
            max_cost_micro_usd=500_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=5_000,
            contract_ceiling_known=True,
        ),
        "twifork": ConnectorQuotaPolicy(
            provider_id="twifork",
            window_seconds=900,
            max_calls=120,
            max_units=1200,
            max_cost_micro_usd=0,
            billing_tier="free",
        ),
        "twscrape": ConnectorQuotaPolicy(
            provider_id="twscrape",
            window_seconds=900,
            max_calls=60,
            max_units=600,
            max_cost_micro_usd=0,
            billing_tier="free",
        ),
        "x_research": ConnectorQuotaPolicy(
            provider_id="x_research",
            window_seconds=900,
            max_calls=120,
            max_units=1200,
            max_cost_micro_usd=500_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=2_500,
            contract_ceiling_known=True,
        ),
    }

    def __init__(
        self,
        ledger: ConnectorQuotaLedger,
        *,
        policies: Mapping[str, ConnectorQuotaPolicy] | None = None,
        profile: str | None = None,
        allow_unknown_provider_fallback: bool = False,
    ) -> None:
        self._ledger = ledger
        self._policies: dict[str, ConnectorQuotaPolicy] = dict(self.DEFAULT_CHANNEL_POLICIES)
        if policies:
            self._policies.update(policies)
        self._profile = (
            (profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "development")).strip().lower()
        )
        self._allow_unknown_provider_fallback = bool(allow_unknown_provider_fallback)

    @property
    def ledger(self) -> ConnectorQuotaLedger:
        return self._ledger

    def policy_for(self, provider_id: str) -> ConnectorQuotaPolicy:
        if provider_id in self._policies:
            return self._policies[provider_id]
        # R9-04: Never silently fall back to a free quota policy for unknown providers in production!
        if self._profile == "production" or not self._allow_unknown_provider_fallback:
            raise QuotaPolicyError(
                "UNKNOWN_QUOTA_PROVIDER_POLICY",
                f"no registered CAMP-F quota policy for provider {provider_id!r}",
            )
        return ConnectorQuotaPolicy(
            provider_id=provider_id,
            window_seconds=60,
            max_calls=60,
            max_units=300,
            max_cost_micro_usd=0,
            billing_tier="free",
        )

    def reserve_operation(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation_id: str,
        units: int = 1,
        cost_micro_usd: int = 0,
        root_run_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> QuotaReservation:
        pol = self.policy_for(provider_id)
        if (
            pol.billing_tier == "commercial"
            and int(cost_micro_usd) <= 0
            and operation_id not in self.EXPLICIT_FREE_OPERATIONS
        ):
            raise QuotaPolicyError(
                "QUOTA_COMMERCIAL_ZERO_COST_FORBIDDEN",
                f"commercial provider {provider_id!r} operation {operation_id!r} requires positive cost_micro_usd",
            )
        return self._ledger.reserve(
            policy=pol,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            provider_id=provider_id,
            operation_id=operation_id,
            credential_scope_key=credential_scope_key,
            root_run_id=root_run_id,
            requested_calls=1,
            requested_units=max(0, int(units)),
            requested_cost_micro_usd=max(0, int(cost_micro_usd)),
            now=now,
        )

    def settle(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        actual_units: int = 1,
        actual_cost_micro_usd: int = 0,
        unknown_outcome: bool = False,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        if unknown_outcome:
            return self._ledger.mark_unknown_consumed(
                reservation_id,
                tenant_id=tenant_id,
                now=now,
            )
        return self._ledger.settle(
            reservation_id,
            tenant_id=tenant_id,
            actual_calls=1,
            actual_units=max(0, int(actual_units)),
            actual_cost_micro_usd=max(0, int(actual_cost_micro_usd)),
            now=now,
        )

    def release(
        self,
        reservation_id: str,
        *,
        tenant_id: str,
        pre_send_confirmed: bool = True,
        now: datetime | None = None,
    ) -> QuotaSettlement:
        return self._ledger.release(
            reservation_id,
            tenant_id=tenant_id,
            confirmed_pre_send_failure=pre_send_confirmed,
            now=now,
        )

    def record_cooldown(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        operation_id: str | None,
        retry_after_seconds: int,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> None:
        self._ledger.record_cooldown(
            tenant_id=tenant_id,
            provider_id=provider_id,
            operation_id=operation_id,
            credential_scope_key=credential_scope_key,
            retry_after_seconds=max(1, int(retry_after_seconds)),
            now=now,
        )

    def check_and_consume(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        provider: str,
        units: int = 1,
        workspace_id: str = "",
        operation_id: str = "poll",
        cost_micro_usd: int = 0,
        root_run_id: str | None = None,
        credential_scope_key: str = "",
        now: datetime | None = None,
    ) -> tuple[bool, int | None]:
        ws = workspace_id or owner_user_id
        try:
            res = self.reserve_operation(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=ws,
                provider_id=provider,
                operation_id=operation_id,
                units=units,
                cost_micro_usd=cost_micro_usd,
                root_run_id=root_run_id,
                credential_scope_key=credential_scope_key,
                now=now,
            )
            self.settle(
                res.reservation_id,
                tenant_id=tenant_id,
                actual_units=units,
                actual_cost_micro_usd=cost_micro_usd,
                now=now,
            )
            return True, None
        except QuotaCooldownError as exc:
            retry_s = 60
            if exc.retry_after_at is not None:
                delta = int((exc.retry_after_at - _utc_now(now)).total_seconds())
                retry_s = max(1, delta)
            return False, retry_s
        except QuotaError:
            return False, 60
