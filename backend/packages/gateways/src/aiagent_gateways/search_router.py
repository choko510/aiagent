"""Canonical Unified Multi-provider Search Router (CAMP-D R1/R2/R3).

Implements:
- R1 (Production Search Provider Authority — SPEC-GAP-0034, SRCH-017, SRCH-021):
  Fail-closed ConfigurationError / CapabilityUnavailableError when no real search provider
  is configured in non-test profiles; never fabricates mock results.
- R2 (Unified Multi-provider Search Router — SPEC-GAP-0035, SRCH-001..021):
  Multi-provider contract supporting SearXNG JSON API and Brave Search API (plus extensible
  adapter registry), priority ordering, authorized-provider-only fallback, optional parallel
  fanout, quota tracking (daily/minute), health & circuit breaker, 429 Retry-After respect,
  error classification, and filters_unverified reporting over Sentinel egress / SSRF protection.
- R3 (Search Fusion & Evidence Quality — SRCH-007..010):
  URL validation (rejecting javascript:/data:/file:, private/loopback/link-local IPs, userinfo,
  and suspicious redirect traps), conservative URL canonicalization (stripping tracking params,
  fragment, lowercasing scheme/host), deduplication with Reciprocal Rank Fusion (rrf_score),
  source_diversity, result_provenance, and explicit content_kind="search_snippet", fetched=False.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import os
import re
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Literal, Protocol
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from aiagent_core import config
from aiagent_core.config import Secret, secret
from aiagent_core.logging import redact as redact_secrets
from aiagent_domain import uuid7
from aiagent_sentinel.netpolicy import EgressDenied, is_public, normalize_host

from .executors import Destination, ExecutorFailed, ExecutorUnknown

DEFAULT_BRAVE_SEARCH_URL = "https://api.search.brave.com/res/v1/web/search"
DEFAULT_SEARCH_TIMEOUT_S = 15.0
MAX_QUERY_LENGTH = 400
MAX_RESULTS_PER_CALL = 20
DEFAULT_RESULT_COUNT = 10
RRF_K = 60

Freshness = Literal["day", "week", "month", "year"]
HealthStatus = Literal["healthy", "degraded", "unhealthy"]
ErrorClassification = Literal[
    "auth_error",
    "quota_exceeded",
    "rate_limited_429",
    "timeout",
    "upstream_5xx",
    "network_error",
    "config_error",
    "egress_denied",
    "protocol_error",
]

VALID_FRESHNESS: frozenset[str] = frozenset({"day", "week", "month", "year"})
_BRAVE_FRESHNESS_MAP: dict[str, str] = {"day": "pd", "week": "pw", "month": "pm", "year": "py"}
_LOCALE_RE = re.compile(r"^[a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{2,4})?$")
_REGION_RE = re.compile(r"^[a-zA-Z]{2}$")

_TRACKING_PARAM_EXACT: frozenset[str] = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "mc_eid",
        "mc_cid",
        "ref",
        "ref_src",
        "ref_url",
        "igshid",
        "yclid",
        "spm",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
    }
)
_SUSPICIOUS_REDIRECT_TOKENS: tuple[str, ...] = (
    "http://",
    "https://",
    "//",
    "javascript:",
    "data:",
    "file:",
    "vbscript:",
    "blob:",
)
_MAX_REDIRECT_UNQUOTE_PASSES = 3
_DISALLOWED_HOST_SUFFIXES: tuple[str, ...] = (".local", ".internal", ".localhost", ".localdomain", ".arpa")

_RETRYABLE_ERROR_CLASSES: frozenset[ErrorClassification] = frozenset(
    {"rate_limited_429", "timeout", "upstream_5xx", "network_error"}
)


class ConfigurationError(ExecutorFailed):
    """Raised when search provider configuration is missing or invalid (fail-closed)."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "search_configuration_error",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details: dict[str, Any] = details or {}


class CapabilityUnavailableError(ExecutorFailed):
    """Raised when search capability is unavailable (unconfigured or all providers failed)."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "search_capability_unavailable",
        attempts: list[dict[str, Any]] | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.attempts: list[dict[str, Any]] = attempts or []
        self.details: dict[str, Any] = details or {}


class ProviderError(Exception):
    """Classified error from a single search provider attempt."""

    def __init__(
        self,
        provider_id: str,
        error_class: ErrorClassification,
        message: str,
        *,
        status_code: int | None = None,
        retry_after_s: float | None = None,
    ) -> None:
        super().__init__(f"{provider_id}:{error_class}:{message}")
        self.provider_id = provider_id
        self.error_class = error_class
        self.message = message
        self.status_code = status_code
        self.retry_after_s = retry_after_s

    @property
    def retryable(self) -> bool:
        return self.error_class in _RETRYABLE_ERROR_CLASSES


@dataclass(frozen=True, slots=True)
class SearchRequest:
    """Validated search query request honoring SRCH-001/SRCH-002."""

    query: str
    locale: str | None = None
    region: str | None = None
    freshness: Freshness | None = None
    result_count: int = DEFAULT_RESULT_COUNT
    timeout_s: float | None = None
    fanout: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.query, str):
            raise ConfigurationError("invalid_query: query must be a string", code="invalid_query")
        stripped = self.query.strip()
        if not stripped:
            raise ConfigurationError("invalid_query: query must be non-empty", code="invalid_query")
        if len(stripped) > MAX_QUERY_LENGTH:
            raise ConfigurationError(
                f"invalid_query: query exceeds {MAX_QUERY_LENGTH} characters",
                code="invalid_query",
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
            raise ConfigurationError("invalid_query: query contains control characters", code="invalid_query")
        object.__setattr__(self, "query", stripped)

        if self.locale is not None:
            loc = self.locale.strip()
            if not loc:
                object.__setattr__(self, "locale", None)
            elif not _LOCALE_RE.fullmatch(loc):
                raise ConfigurationError("invalid_query: malformed locale", code="invalid_locale")
            else:
                object.__setattr__(self, "locale", loc)

        if self.region is not None:
            reg = self.region.strip().upper()
            if not reg:
                object.__setattr__(self, "region", None)
            elif not _REGION_RE.fullmatch(reg):
                raise ConfigurationError("invalid_query: region must be 2-letter ISO code", code="invalid_region")
            else:
                object.__setattr__(self, "region", reg)

        if self.freshness is not None:
            fr = str(self.freshness).strip().lower()
            if fr not in VALID_FRESHNESS:
                raise ConfigurationError(
                    "invalid_query: freshness must be one of day, week, month, year",
                    code="invalid_freshness",
                )
            object.__setattr__(self, "freshness", fr)

        if not isinstance(self.result_count, int) or self.result_count < 1:
            raise ConfigurationError("invalid_query: result_count must be >= 1", code="invalid_result_count")
        object.__setattr__(self, "result_count", min(self.result_count, MAX_RESULTS_PER_CALL))

        if self.timeout_s is not None and (not isinstance(self.timeout_s, (int, float)) or self.timeout_s <= 0):
            raise ConfigurationError("invalid_query: timeout_s must be > 0", code="invalid_timeout")


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    """Declared search provider capabilities (SRCH-003)."""

    supported_filters: frozenset[str] = frozenset()
    verified_filters: frozenset[str] = frozenset()
    supports_pagination: bool = True
    max_results_per_call: int = MAX_RESULTS_PER_CALL
    requires_credential: bool = False
    official_api: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "supported_filters": sorted(self.supported_filters),
            "verified_filters": sorted(self.verified_filters),
            "supports_pagination": self.supports_pagination,
            "max_results_per_call": self.max_results_per_call,
            "requires_credential": self.requires_credential,
            "official_api": self.official_api,
        }


@dataclass(slots=True)
class QuotaConfig:
    """Per-provider daily and per-minute request budget."""

    daily_limit: int | None = None
    per_minute_limit: int | None = None
    quota_scope: Literal["tenant", "provider_account"] = "provider_account"

    def to_dict(self) -> dict[str, Any]:
        return {
            "daily_limit": self.daily_limit,
            "per_minute_limit": self.per_minute_limit,
            "quota_scope": self.quota_scope,
        }


class QuotaTracker:
    """In-memory per-provider sliding-minute & UTC-day quota enforcer."""

    def __init__(self, quota: QuotaConfig) -> None:
        self.quota = quota
        self._minute_timestamps: deque[float] = deque()
        self._day_key: str = ""
        self._day_count: int = 0

    def _prune(self, now_mono: float, utc_day: str) -> None:
        cutoff = now_mono - 60.0
        while self._minute_timestamps and self._minute_timestamps[0] <= cutoff:
            self._minute_timestamps.popleft()
        if self._day_key != utc_day:
            self._day_key = utc_day
            self._day_count = 0

    def try_reserve(self, *, now_mono: float | None = None, now_utc: datetime | None = None) -> tuple[bool, str | None]:
        t_mono = time.monotonic() if now_mono is None else now_mono
        utc_day = (datetime.now(UTC) if now_utc is None else now_utc).strftime("%Y-%m-%d")
        self._prune(t_mono, utc_day)
        if self.quota.daily_limit is not None and self._day_count >= self.quota.daily_limit:
            return False, "daily_quota_exceeded"
        if self.quota.per_minute_limit is not None and len(self._minute_timestamps) >= self.quota.per_minute_limit:
            return False, "minute_quota_exceeded"
        self._minute_timestamps.append(t_mono)
        self._day_count += 1
        return True, None

    def snapshot(self) -> dict[str, Any]:
        t_mono = time.monotonic()
        utc_day = datetime.now(UTC).strftime("%Y-%m-%d")
        self._prune(t_mono, utc_day)
        return {
            "daily_limit": self.quota.daily_limit,
            "daily_used": self._day_count,
            "per_minute_limit": self.quota.per_minute_limit,
            "minute_used": len(self._minute_timestamps),
        }


@dataclass(frozen=True, slots=True)
class SearchExecutionContext:
    """Authoritative run/security context propagated through canonical Search Router (R16-01)."""

    tenant_id: str = "default"
    owner_user_id: str = "default"
    workspace_id: str = "default"
    task_id: str = ""
    run_id: str = ""
    goal_revision: str = "0"
    lease_epoch: str = "0"
    budget_reserver: Any = None
    permit_validator: Any = None


def is_explicit_searxng_service_url(url: str) -> bool:
    """Return True ONLY for the explicitly configured internal SearXNG service destination (R16-03).

    Never loosens general private-IP / SSRF restrictions for arbitrary internal hosts.
    """
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"}:
        return False
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    allowed_raw = os.environ.get("AIAGENT_SEARXNG_INTERNAL_HOST", "searxng:8080").strip().lower()
    allowed_host, _, allowed_port_str = allowed_raw.partition(":")
    allowed_port = int(allowed_port_str) if allowed_port_str.isdigit() else 8080
    return bool(host and host == allowed_host and port == allowed_port)


class PostgresQuotaTracker(QuotaTracker):
    """Atomic multi-process quota enforcer backed by PostgreSQL advisory locks + agent.cost_usage_records (R16-02/R17-03).

    Reuses the existing agent.cost_usage_records table (0001_core.up.sql) without creating a duplicate billing table.
    Supports both provider_account (cross-tenant shared API key) and tenant-scoped quotas, and fails closed when
    require_durable=True (production) if DB or task authority is missing.
    """

    def __init__(
        self,
        quota: QuotaConfig,
        *,
        db: Any,
        provider_id: str,
        require_durable: bool = False,
    ) -> None:
        super().__init__(quota)
        self._db = db
        self._provider_id = provider_id
        self._require_durable = bool(require_durable)

    def try_reserve(
        self,
        *,
        now_mono: float | None = None,
        now_utc: datetime | None = None,
        tenant_id: str = "00000000-0000-0000-0000-000000000000",
        task_id: str | None = None,
        run_id: str | None = None,
        cost_usd: float = 0.0,
        logical_call_id: str | None = None,
    ) -> tuple[bool, str | None]:
        has_hard_limit = self.quota.daily_limit is not None or self.quota.per_minute_limit is not None
        if self._db is None or not task_id:
            if self._require_durable or (self._db is not None and has_hard_limit):
                raise ConfigurationError(
                    f"durable_quota_context_required: provider {self._provider_id} requires PostgreSQL DB and task_id",
                    code="durable_quota_context_required",
                )
            return super().try_reserve(now_mono=now_mono, now_utc=now_utc)
        now_dt = datetime.now(UTC) if now_utc is None else now_utc
        day_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        minute_start = now_dt.replace(second=0, microsecond=0)
        scope = self.quota.quota_scope
        if scope == "tenant":
            lock_key = f"search_quota:tenant:{tenant_id}:{self._provider_id}:{day_start.strftime('%Y-%m-%d')}"
        else:
            lock_key = f"search_quota:acct:{self._provider_id}:{day_start.strftime('%Y-%m-%d')}"
        usage_id = uuid7()
        usage_key = f"search_quota:{self._provider_id}:{usage_id}"
        eff_run_id = run_id if run_id else None
        cost_micro_usd = max(0, round(cost_usd * 1_000_000))
        with self._db.tx(tenant=tenant_id) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
            if self.quota.daily_limit is not None:
                if scope == "tenant":
                    row = conn.execute(
                        "SELECT count(*) AS cnt FROM agent.cost_usage_records "
                        "WHERE tenant_id = %s AND provider_key = %s AND metering_kind_code = 'SEARCH_QUOTA' AND measured_at >= %s",
                        (tenant_id, self._provider_id, day_start),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT count(*) AS cnt FROM agent.cost_usage_records "
                        "WHERE provider_key = %s AND metering_kind_code = 'SEARCH_QUOTA' AND measured_at >= %s",
                        (self._provider_id, day_start),
                    ).fetchone()
                day_cnt = int(row["cnt"] if isinstance(row, dict) else row[0])
                if day_cnt >= self.quota.daily_limit:
                    return False, "daily_quota_exceeded"
            if self.quota.per_minute_limit is not None:
                if scope == "tenant":
                    row = conn.execute(
                        "SELECT count(*) AS cnt FROM agent.cost_usage_records "
                        "WHERE tenant_id = %s AND provider_key = %s AND metering_kind_code = 'SEARCH_QUOTA' AND measured_at >= %s",
                        (tenant_id, self._provider_id, minute_start),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT count(*) AS cnt FROM agent.cost_usage_records "
                        "WHERE provider_key = %s AND metering_kind_code = 'SEARCH_QUOTA' AND measured_at >= %s",
                        (self._provider_id, minute_start),
                    ).fetchone()
                min_cnt = int(row["cnt"] if isinstance(row, dict) else row[0])
                if min_cnt >= self.quota.per_minute_limit:
                    return False, "minute_quota_exceeded"
            conn.execute(
                "INSERT INTO agent.cost_usage_records "
                "(tenant_id, id, task_id, run_id, usage_key, metering_kind_code, usage_kind, "
                "provider_key, logical_call_id, input_units, output_units, estimated_cost_micro_usd, measured_at) "
                "VALUES (%s, %s, %s, %s, %s, 'SEARCH_QUOTA', 'MEASURED', %s, %s, 1, 0, %s, %s)",
                (
                    tenant_id,
                    usage_id,
                    task_id,
                    eff_run_id,
                    usage_key,
                    self._provider_id,
                    logical_call_id,
                    cost_micro_usd,
                    now_dt,
                ),
            )
        return True, None


def _parse_cost_micro_usd(cost_usd: Any) -> int | None:
    """Convert USD cost to non-negative micro-USD, failing closed (None) on unknown/negative/non-finite values."""
    if cost_usd is None or isinstance(cost_usd, bool):
        return None
    try:
        val = float(cost_usd)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val) or val < 0.0:
        return None
    return round(val * 1_000_000)


class PostgresSearchBudgetReserver:
    """Atomic monetary budget reserver for paid search providers backed by CAMP-K PostgreSQL Cost Ledger (R18-03/W2-06).

    Separates monetary budget enforcement (SEARCH_BUDGET) from call-count quotas (SEARCH_QUOTA) and enforces
    the unified root/parent run max_cost_micro_usd across Model + Search + Vision + Child runs under the
    shared ``run_budget:{tenant_id}:{root_run_id}`` advisory lock before any paid HTTP request is dispatched.
    """

    def __init__(self, db: Any) -> None:
        self._db = db

    @staticmethod
    def _row_val(row: Any, key: str, idx: int = 0) -> Any:
        if row is None:
            return None
        return row.get(key) if isinstance(row, dict) else row[idx]

    @classmethod
    def _table_readable(cls, conn: Any, qualified_name: str) -> bool:
        rows = conn.execute(
            "SELECT (to_regclass(%s) IS NOT NULL AND has_table_privilege(current_user, %s, 'SELECT')) AS ok",
            (qualified_name, qualified_name),
        ).fetchall()
        return bool(cls._row_val(rows[0] if rows else None, "ok"))

    @classmethod
    def _runs_has_parent_run_id(cls, conn: Any) -> bool:
        rows = conn.execute(
            "SELECT 1 AS ok FROM information_schema.columns "
            "WHERE table_schema = 'agent' AND table_name = 'runs' AND column_name = 'parent_run_id' LIMIT 1"
        ).fetchall()
        return bool(rows)

    @classmethod
    def _resolve_root_run(cls, conn: Any, tenant_id: str, run_id: str) -> tuple[str, list[str], bool, bool]:
        has_subagent_tbl = cls._table_readable(conn, "agent.subagent_delegations")
        has_runs_tbl = cls._table_readable(conn, "agent.runs")
        has_parent_col = has_runs_tbl and cls._runs_has_parent_run_id(conn)
        ancestors: list[str] = [str(run_id)]
        seen: set[str] = {str(run_id)}
        cur = str(run_id)
        for _ in range(16):
            parent_id: str | None = None
            if has_subagent_tbl:
                prows = conn.execute(
                    "SELECT parent_run_id::text AS parent_run_id FROM agent.subagent_delegations "
                    "WHERE tenant_id = %s AND child_run_id = %s LIMIT 1",
                    (tenant_id, cur),
                ).fetchall()
                raw_p = cls._row_val(prows[0] if prows else None, "parent_run_id")
                if raw_p:
                    parent_id = str(raw_p)
            if parent_id is None and has_parent_col:
                prows = conn.execute(
                    "SELECT parent_run_id::text AS parent_run_id FROM agent.runs "
                    "WHERE tenant_id = %s AND id = %s AND parent_run_id IS NOT NULL LIMIT 1",
                    (tenant_id, cur),
                ).fetchall()
                raw_p = cls._row_val(prows[0] if prows else None, "parent_run_id")
                if raw_p:
                    parent_id = str(raw_p)
            if not parent_id or parent_id in seen:
                break
            seen.add(parent_id)
            ancestors.append(parent_id)
            cur = parent_id
        return cur, ancestors, has_subagent_tbl, has_parent_col

    @classmethod
    def _collect_run_tree(
        cls,
        conn: Any,
        tenant_id: str,
        root_run_id: str,
        has_subagent_tbl: bool,
        has_parent_col: bool,
    ) -> tuple[list[str], list[dict[str, Any]], dict[str, list[str]]]:
        tree_ids: list[str] = [root_run_id]
        visited: set[str] = {root_run_id}
        children_map: dict[str, list[str]] = {}
        delegations: list[dict[str, Any]] = []
        frontier: list[str] = [root_run_id]
        for _ in range(16):
            if not frontier:
                break
            next_frontier: list[str] = []
            if has_subagent_tbl:
                drows = conn.execute(
                    "SELECT parent_run_id::text AS parent_run_id, child_run_id::text AS child_run_id, "
                    "COALESCE(reserved_micro_usd, 0)::bigint AS reserved_micro_usd, "
                    "COALESCE(spent_micro_usd, 0)::bigint AS spent_micro_usd, "
                    "status, settled_at "
                    "FROM agent.subagent_delegations "
                    "WHERE tenant_id = %s AND parent_run_id = ANY(%s::uuid[])",
                    (tenant_id, frontier),
                ).fetchall()
                for dr in drows:
                    p_id = str(cls._row_val(dr, "parent_run_id", 0) or "")
                    c_id_raw = cls._row_val(dr, "child_run_id", 1)
                    c_id = str(c_id_raw) if c_id_raw is not None else None
                    delegations.append(
                        {
                            "parent_run_id": p_id,
                            "child_run_id": c_id,
                            "reserved_micro_usd": max(0, int(cls._row_val(dr, "reserved_micro_usd", 2) or 0)),
                            "spent_micro_usd": max(0, int(cls._row_val(dr, "spent_micro_usd", 3) or 0)),
                            "status": str(cls._row_val(dr, "status", 4) or ""),
                            "settled_at": cls._row_val(dr, "settled_at", 5),
                        }
                    )
                    if c_id and c_id not in visited:
                        visited.add(c_id)
                        tree_ids.append(c_id)
                        next_frontier.append(c_id)
                        children_map.setdefault(p_id, []).append(c_id)
            if has_parent_col:
                crows = conn.execute(
                    "SELECT parent_run_id::text AS parent_run_id, id::text AS child_run_id "
                    "FROM agent.runs "
                    "WHERE tenant_id = %s AND parent_run_id = ANY(%s::uuid[])",
                    (tenant_id, frontier),
                ).fetchall()
                for cr in crows:
                    p_id = str(cls._row_val(cr, "parent_run_id", 0) or "")
                    c_id = str(cls._row_val(cr, "child_run_id", 1) or "")
                    if c_id and c_id not in visited:
                        visited.add(c_id)
                        tree_ids.append(c_id)
                        next_frontier.append(c_id)
                        children_map.setdefault(p_id, []).append(c_id)
            frontier = next_frontier
        return tree_ids, delegations, children_map

    # Conservative upper-bound micro-USD per 1M reserved tokens for in-flight model_attempts ($15 / 1M tokens)
    _CONSERVATIVE_INFLIGHT_MICRO_USD_PER_1M_TOKENS: int = 15_000_000

    @classmethod
    def _compute_tree_spend(
        cls,
        conn: Any,
        tenant_id: str,
        root_run_id: str,
        current_run_id: str,
        ancestor_run_ids: list[str],
        tree_ids: list[str],
        delegations: list[dict[str, Any]],
        children_map: dict[str, list[str]],
    ) -> tuple[int, int, bool]:
        actual_by_run: dict[str, int] = {r: 0 for r in tree_ids}
        has_unresolved_cost = False
        if cls._table_readable(conn, "agent.cost_usage_records"):
            urows = conn.execute(
                "SELECT run_id::text AS run_id, "
                "COALESCE(SUM(CASE WHEN usage_kind <> 'UNKNOWN' AND estimated_cost_micro_usd IS NOT NULL "
                "THEN estimated_cost_micro_usd ELSE 0 END), 0)::bigint AS spent, "
                "BOOL_OR(usage_kind = 'UNKNOWN' OR estimated_cost_micro_usd IS NULL) AS has_unknown "
                "FROM agent.cost_usage_records "
                "WHERE tenant_id = %s AND run_id = ANY(%s::uuid[]) "
                "GROUP BY run_id",
                (tenant_id, tree_ids),
            ).fetchall()
            for ur in urows:
                rid = str(cls._row_val(ur, "run_id", 0) or "")
                if rid:
                    actual_by_run[rid] = actual_by_run.get(rid, 0) + max(0, int(cls._row_val(ur, "spent", 1) or 0))
                if bool(cls._row_val(ur, "has_unknown", 2)):
                    has_unresolved_cost = True
        if cls._table_readable(conn, "agent.model_attempts"):
            mrows = conn.execute(
                "SELECT run_id::text AS run_id, "
                "COALESCE(SUM(CASE WHEN status_code IN ('RESERVED', 'STREAMING') "
                "THEN GREATEST(0, COALESCE(tokens_reserved, 0)) ELSE 0 END), 0)::bigint AS inflight_tokens, "
                "BOOL_OR(status_code = 'FAILED' AND usage_quality = 'UNKNOWN') AS has_unknown_attempt "
                "FROM agent.model_attempts "
                "WHERE tenant_id = %s AND run_id = ANY(%s::uuid[]) "
                "AND admitted = true AND cached = false "
                "AND (status_code IN ('RESERVED', 'STREAMING') "
                "OR (status_code = 'FAILED' AND usage_quality = 'UNKNOWN')) "
                "GROUP BY run_id",
                (tenant_id, tree_ids),
            ).fetchall()
            for mr in mrows:
                rid = str(cls._row_val(mr, "run_id", 0) or "")
                inflight_tokens = max(0, int(cls._row_val(mr, "inflight_tokens", 1) or 0))
                if rid and inflight_tokens > 0:
                    inflight_micro = max(
                        1,
                        (inflight_tokens * cls._CONSERVATIVE_INFLIGHT_MICRO_USD_PER_1M_TOKENS + 999_999) // 1_000_000,
                    )
                    actual_by_run[rid] = actual_by_run.get(rid, 0) + inflight_micro
                if bool(cls._row_val(mr, "has_unknown_attempt", 2)):
                    has_unresolved_cost = True
        if cls._table_readable(conn, "agent.background_cost_reservations"):
            brows = conn.execute(
                "SELECT run_id::text AS run_id, COALESCE(SUM("
                "CASE "
                "WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, reserved_micro_usd) "
                "WHEN status IN ('RESERVED', 'UNKNOWN') THEN reserved_micro_usd "
                "ELSE 0 END"
                "), 0)::bigint AS bg_spent "
                "FROM agent.background_cost_reservations "
                "WHERE tenant_id = %s AND run_id = ANY(%s::uuid[]) "
                "AND (status = 'RESERVED' OR (status IN ('SETTLED', 'UNKNOWN') AND task_id IS NULL)) "
                "GROUP BY run_id",
                (tenant_id, tree_ids),
            ).fetchall()
            for br in brows:
                rid = str(cls._row_val(br, "run_id", 0) or "")
                if rid:
                    actual_by_run[rid] = actual_by_run.get(rid, 0) + max(0, int(cls._row_val(br, "bg_spent", 1) or 0))

        def _subtree_nodes(start: str) -> set[str]:
            nodes: set[str] = {start}
            stack = [start]
            while stack:
                n = stack.pop()
                for ch in children_map.get(n, ()):
                    if ch not in nodes:
                        nodes.add(ch)
                        stack.append(ch)
            return nodes

        def _subtree_actual(start: str) -> int:
            return sum(actual_by_run.get(n, 0) for n in _subtree_nodes(start))

        anc_set = set(ancestor_run_ids)

        def _unspent_for_scope(scope_nodes: set[str]) -> int:
            extra = 0
            for d in delegations:
                if d["parent_run_id"] not in scope_nodes:
                    continue
                c_id = d["child_run_id"]
                if c_id is not None and c_id in anc_set:
                    continue
                is_active = d["status"] in ("queued", "running", "paused") and d["settled_at"] is None
                committed_d = max(d["reserved_micro_usd"], d["spent_micro_usd"]) if is_active else d["spent_micro_usd"]
                child_actual = _subtree_actual(c_id) if c_id is not None else 0
                if committed_d > child_actual:
                    extra += committed_d - child_actual
            return extra

        root_nodes = set(tree_ids)
        root_total = sum(actual_by_run.values()) + _unspent_for_scope(root_nodes)
        if current_run_id == root_run_id:
            return root_total, root_total, has_unresolved_cost
        cur_nodes = _subtree_nodes(current_run_id)
        cur_total = sum(actual_by_run.get(n, 0) for n in cur_nodes) + _unspent_for_scope(cur_nodes)
        return root_total, cur_total, has_unresolved_cost

    def can_afford(
        self, provider_id: str, cost_usd: float, exec_ctx: SearchExecutionContext
    ) -> tuple[bool, str | None]:
        """Read-only pre-flight check against unified root/parent run max_cost_micro_usd."""
        del provider_id
        micro_usd = _parse_cost_micro_usd(cost_usd)
        if micro_usd is None:
            return False, "unknown_search_cost"
        if micro_usd == 0:
            return True, None
        tenant_id = (exec_ctx.tenant_id or "").strip()
        task_id = (exec_ctx.task_id or "").strip()
        run_id = (exec_ctx.run_id or "").strip() or None
        if self._db is None or not tenant_id or not task_id:
            return False, "budget_context_required"
        if run_id is None:
            return True, None
        try:
            with self._db.tx(tenant=tenant_id) as c:
                c.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                rrow = c.execute(
                    "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND id=%s",
                    (tenant_id, run_id),
                ).fetchone()
                if rrow is None:
                    return False, "run_not_found"
                current_cap_raw = self._row_val(rrow, "max_cost_micro_usd")
                current_cap = int(current_cap_raw) if current_cap_raw is not None else None
                root_run_id, ancestor_run_ids, has_subagent_tbl, has_parent_col = self._resolve_root_run(
                    c, tenant_id, run_id
                )
                c.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"run_budget:{tenant_id}:{root_run_id}",),
                )
                if root_run_id != run_id:
                    root_row = c.execute(
                        "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND id=%s",
                        (tenant_id, root_run_id),
                    ).fetchone()
                    root_cap_raw = self._row_val(root_row, "max_cost_micro_usd")
                    root_cap = int(root_cap_raw) if root_cap_raw is not None else None
                else:
                    root_cap = current_cap
                if root_cap is not None or (run_id != root_run_id and current_cap is not None):
                    tree_ids, delegations, children_map = self._collect_run_tree(
                        c, tenant_id, root_run_id, has_subagent_tbl, has_parent_col
                    )
                    root_total, cur_total, has_unresolved_cost = self._compute_tree_spend(
                        c,
                        tenant_id,
                        root_run_id,
                        run_id,
                        ancestor_run_ids,
                        tree_ids,
                        delegations,
                        children_map,
                    )
                    if has_unresolved_cost:
                        return False, "unresolved_unknown_cost"
                    if root_cap is not None and root_total + micro_usd > root_cap:
                        return False, "run_budget_exceeded"
                    if run_id != root_run_id and current_cap is not None and cur_total + micro_usd > current_cap:
                        return False, "run_budget_exceeded"
                return True, None
        except Exception as exc:
            return False, f"budget_store_unavailable:{type(exc).__name__}"

    def __call__(
        self,
        provider_id: str,
        cost_usd: float,
        exec_ctx: SearchExecutionContext,
    ) -> tuple[bool, str | None]:
        cost_micro_usd = _parse_cost_micro_usd(cost_usd)
        if cost_micro_usd is None:
            return False, "unknown_search_cost"
        if cost_micro_usd == 0:
            return True, None
        if self._db is None or not exec_ctx.task_id or not exec_ctx.tenant_id:
            return False, "budget_authority_missing"
        now_dt = datetime.now(UTC)
        usage_id = uuid7()
        usage_key = f"search_budget:{provider_id}:{usage_id}"
        eff_run_id = (exec_ctx.run_id or "").strip() or None
        with self._db.tx(tenant=exec_ctx.tenant_id) as conn:
            conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (exec_ctx.tenant_id,))
            if eff_run_id is not None:
                root_run_id, ancestor_run_ids, has_subagent_tbl, has_parent_col = self._resolve_root_run(
                    conn, exec_ctx.tenant_id, eff_run_id
                )
                # Unified run-level advisory lock shared with ModelGateway & VisionCostGuard (W2-06)
                conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"run_budget:{exec_ctx.tenant_id}:{root_run_id}",),
                )
                rrow = conn.execute(
                    "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND id=%s",
                    (exec_ctx.tenant_id, eff_run_id),
                ).fetchone()
                cur_cap_raw = self._row_val(rrow, "max_cost_micro_usd")
                current_cap = int(cur_cap_raw) if cur_cap_raw is not None else None
                if root_run_id != eff_run_id:
                    root_row = conn.execute(
                        "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND id=%s",
                        (exec_ctx.tenant_id, root_run_id),
                    ).fetchone()
                    root_cap_raw = self._row_val(root_row, "max_cost_micro_usd")
                    root_cap = int(root_cap_raw) if root_cap_raw is not None else None
                else:
                    root_cap = current_cap
                if root_cap is not None or (eff_run_id != root_run_id and current_cap is not None):
                    tree_ids, delegations, children_map = self._collect_run_tree(
                        conn, exec_ctx.tenant_id, root_run_id, has_subagent_tbl, has_parent_col
                    )
                    root_total, cur_total, has_unresolved_cost = self._compute_tree_spend(
                        conn,
                        exec_ctx.tenant_id,
                        root_run_id,
                        eff_run_id,
                        ancestor_run_ids,
                        tree_ids,
                        delegations,
                        children_map,
                    )
                    if has_unresolved_cost:
                        return False, "unresolved_unknown_cost"
                    if root_cap is not None and root_total + cost_micro_usd > root_cap:
                        return False, "run_budget_exceeded"
                    if (
                        eff_run_id != root_run_id
                        and current_cap is not None
                        and cur_total + cost_micro_usd > current_cap
                    ):
                        return False, "run_budget_exceeded"
            else:
                lock_key = f"search_budget:{exec_ctx.tenant_id}:{exec_ctx.task_id}"
                conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
                rrow = conn.execute(
                    "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND task_id=%s "
                    "ORDER BY attempt_no DESC LIMIT 1",
                    (exec_ctx.tenant_id, exec_ctx.task_id),
                ).fetchone()
                cap_raw = self._row_val(rrow, "max_cost_micro_usd")
                if cap_raw is not None:
                    cap_micro_usd = int(cap_raw)
                    srow = conn.execute(
                        "SELECT COALESCE(SUM(CASE WHEN usage_kind <> 'UNKNOWN' AND estimated_cost_micro_usd IS NOT NULL "
                        "THEN estimated_cost_micro_usd ELSE 0 END), 0)::bigint AS spent, "
                        "BOOL_OR(usage_kind = 'UNKNOWN' OR estimated_cost_micro_usd IS NULL) AS has_unknown "
                        "FROM agent.cost_usage_records "
                        "WHERE tenant_id=%s AND task_id=%s",
                        (exec_ctx.tenant_id, exec_ctx.task_id),
                    ).fetchone()
                    if bool(self._row_val(srow, "has_unknown", 1)):
                        return False, "unresolved_unknown_cost"
                    spent = int(self._row_val(srow, "spent") or 0)
                    if self._table_readable(conn, "agent.model_attempts"):
                        mrow = conn.execute(
                            "SELECT COALESCE(SUM(CASE WHEN status_code IN ('RESERVED', 'STREAMING') "
                            "THEN GREATEST(0, COALESCE(tokens_reserved, 0)) ELSE 0 END), 0)::bigint AS inflight_tokens, "
                            "BOOL_OR(status_code = 'FAILED' AND usage_quality = 'UNKNOWN') AS has_unknown_attempt "
                            "FROM agent.model_attempts "
                            "WHERE tenant_id=%s AND task_id=%s AND admitted = true AND cached = false "
                            "AND (status_code IN ('RESERVED', 'STREAMING') "
                            "OR (status_code = 'FAILED' AND usage_quality = 'UNKNOWN'))",
                            (exec_ctx.tenant_id, exec_ctx.task_id),
                        ).fetchone()
                        if bool(self._row_val(mrow, "has_unknown_attempt", 1)):
                            return False, "unresolved_unknown_cost"
                        inflight_tokens = max(0, int(self._row_val(mrow, "inflight_tokens", 0) or 0))
                        if inflight_tokens > 0:
                            spent += max(
                                1,
                                (inflight_tokens * self._CONSERVATIVE_INFLIGHT_MICRO_USD_PER_1M_TOKENS + 999_999)
                                // 1_000_000,
                            )
                    if spent + cost_micro_usd > cap_micro_usd:
                        return False, "run_budget_exceeded"
            conn.execute(
                "INSERT INTO agent.cost_usage_records "
                "(tenant_id, id, task_id, run_id, usage_key, metering_kind_code, usage_kind, "
                "provider_key, logical_call_id, input_units, output_units, estimated_cost_micro_usd, measured_at) "
                "VALUES (%s, %s, %s, %s, %s, 'SEARCH_BUDGET', 'MEASURED', %s, %s, 1, 0, %s, %s)",
                (
                    exec_ctx.tenant_id,
                    usage_id,
                    exec_ctx.task_id,
                    eff_run_id,
                    usage_key,
                    provider_id,
                    f"{eff_run_id or exec_ctx.task_id}:{provider_id}:budget:{usage_id[:8]}",
                    cost_micro_usd,
                    now_dt,
                ),
            )
        return True, None


@dataclass(slots=True)
class ProviderHealth:
    """Per-provider health and circuit breaker state (SRCH-025)."""

    failure_threshold: int = 3
    cooldown_seconds: float = 30.0
    status: HealthStatus = "healthy"
    consecutive_failures: int = 0
    last_error_class: ErrorClassification | None = None
    circuit_open_until: float | None = None
    retry_after_until: float | None = None

    def is_available(self, now_mono: float | None = None) -> tuple[bool, str | None]:
        t = time.monotonic() if now_mono is None else now_mono
        if self.circuit_open_until is not None:
            if t < self.circuit_open_until:
                return False, "circuit_open"
            # Cooldown expired: allow half-open probe
            self.circuit_open_until = None
            self.status = "degraded"
        if self.retry_after_until is not None:
            if t < self.retry_after_until:
                return False, "retry_after_cooldown"
            self.retry_after_until = None
        return True, None

    def record_success(self) -> None:
        self.status = "healthy"
        self.consecutive_failures = 0
        self.last_error_class = None
        self.circuit_open_until = None
        self.retry_after_until = None

    def record_failure(
        self,
        error_class: ErrorClassification,
        *,
        retry_after_s: float | None = None,
        now_mono: float | None = None,
    ) -> None:
        if error_class == "egress_denied":
            # Policy block is not provider unhealthiness; never trip or increment circuit breaker.
            return
        t = time.monotonic() if now_mono is None else now_mono
        self.last_error_class = error_class
        if error_class == "rate_limited_429":
            self.status = "degraded"
            if retry_after_s is not None and retry_after_s > 0:
                self.retry_after_until = t + retry_after_s
            return
        if error_class in ("auth_error", "config_error"):
            self.consecutive_failures += 1
            self.status = "unhealthy"
            self.circuit_open_until = t + self.cooldown_seconds
            return
        self.consecutive_failures += 1
        if self.consecutive_failures >= self.failure_threshold:
            self.status = "unhealthy"
            self.circuit_open_until = t + self.cooldown_seconds
        else:
            self.status = "degraded"

    def to_dict(self) -> dict[str, Any]:
        t = time.monotonic()
        circuit_open = self.circuit_open_until is not None and t < self.circuit_open_until
        return {
            "status": self.status,
            "consecutive_failures": self.consecutive_failures,
            "last_error_class": self.last_error_class,
            "circuit_open": circuit_open,
        }


@dataclass(slots=True)
class ProviderConfig:
    """Configuration for a single search provider in UnifiedSearchRouter."""

    provider_id: str
    kind: str
    endpoint_url: str
    priority: int = 100
    enabled: bool = True
    authorized: bool = True
    api_key: Secret | None = None
    cost_per_request_usd: float = 0.0
    quota: QuotaConfig = field(default_factory=QuotaConfig)
    timeout_s: float = DEFAULT_SEARCH_TIMEOUT_S
    max_retries: int = 1
    source_provenance: str = ""
    capabilities: ProviderCapabilities = field(default_factory=ProviderCapabilities)
    failure_threshold: int = 3
    cooldown_seconds: float = 30.0

    def __post_init__(self) -> None:
        self.kind = self.kind.strip().lower()
        self.endpoint_url = self.endpoint_url.strip().rstrip("/")
        if not self.source_provenance:
            if self.kind == "brave":
                self.source_provenance = "official_brave_search_api"
            elif self.kind == "searxng":
                self.source_provenance = "searxng_json_api"
            else:
                self.source_provenance = f"search_provider:{self.kind}"
        if self.kind == "brave" and not self.capabilities.supported_filters:
            self.capabilities = BRAVE_CAPABILITIES
        elif self.kind == "searxng" and not self.capabilities.supported_filters:
            self.capabilities = SEARXNG_CAPABILITIES

    @property
    def credential_configured(self) -> bool:
        if self.capabilities.requires_credential:
            return self.api_key is not None
        return True

    def destination(self) -> Destination:
        from .web_fetch import parse_safe_http_url

        parsed = parse_safe_http_url(self.endpoint_url)
        return Destination(parsed.scheme, parsed.host, parsed.port, "GET")

    def contract_summary(
        self, *, health: ProviderHealth | None = None, quota_tracker: QuotaTracker | None = None
    ) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "kind": self.kind,
            "priority": self.priority,
            "enabled": self.enabled,
            "authorized": self.authorized,
            "credential_configured": self.credential_configured,
            "supported_filters": sorted(self.capabilities.supported_filters),
            "capabilities": self.capabilities.to_dict(),
            "quota": quota_tracker.snapshot() if quota_tracker is not None else self.quota.to_dict(),
            "cost_per_request_usd": self.cost_per_request_usd,
            "source_provenance": self.source_provenance,
            "health": health.to_dict() if health is not None else {"status": "healthy"},
        }


SEARXNG_CAPABILITIES = ProviderCapabilities(
    supported_filters=frozenset({"locale", "freshness"}),
    verified_filters=frozenset({"locale"}),
    supports_pagination=True,
    max_results_per_call=20,
    requires_credential=False,
    official_api=False,
)

BRAVE_CAPABILITIES = ProviderCapabilities(
    supported_filters=frozenset({"locale", "region", "freshness"}),
    verified_filters=frozenset({"locale", "region", "freshness"}),
    supports_pagination=True,
    max_results_per_call=20,
    requires_credential=True,
    official_api=True,
)


@dataclass(frozen=True, slots=True)
class RawSearchHit:
    """Single hit parsed from a provider response prior to URL vetting & fusion."""

    provider_id: str
    source_provenance: str
    original_rank: int
    raw_url: str
    title: str
    snippet: str
    retrieved_at: str
    published_at: str | None = None


class SearchProviderAdapter(Protocol):
    """Extensible adapter contract for search providers."""

    def build_request(
        self,
        request: SearchRequest,
        cfg: ProviderConfig,
    ) -> tuple[str, dict[str, str], list[str], list[str]]:
        """Return (url, headers, filters_applied, filters_unverified)."""
        ...

    def parse_response(
        self,
        body: bytes,
        request: SearchRequest,
        cfg: ProviderConfig,
        observed_at: str,
    ) -> list[RawSearchHit]:
        """Parse provider response bytes into bounded RawSearchHit records."""
        ...


class SearXNGAdapter:
    """Adapter for SearXNG JSON API (/search?q=...&format=json)."""

    def build_request(
        self,
        request: SearchRequest,
        cfg: ProviderConfig,
    ) -> tuple[str, dict[str, str], list[str], list[str]]:
        q = quote(request.query, safe="")
        sep = "&" if "?" in cfg.endpoint_url else "?"
        params: list[str] = [f"q={q}", "format=json"]
        filters_applied: list[str] = []
        filters_unverified: list[str] = []

        if request.locale is not None:
            params.append(f"language={quote(request.locale, safe='')}")
            filters_applied.append("locale")
        if request.freshness is not None:
            params.append(f"time_range={quote(request.freshness, safe='')}")
            filters_applied.append("freshness")
            # SearXNG forwards time_range to upstream engines, which may ignore it (SRCH-003).
            filters_unverified.append("freshness")
        if request.region is not None:
            # SearXNG does not provide a uniform native region filter across upstream engines.
            filters_unverified.append("region")

        query_url = f"{cfg.endpoint_url}{sep}{'&'.join(params)}"
        headers: dict[str, str] = {"accept": "application/json"}
        if cfg.api_key is not None:
            headers["Authorization"] = "Bearer " + cfg.api_key.reveal()
        return query_url, headers, filters_applied, filters_unverified

    def parse_response(
        self,
        body: bytes,
        request: SearchRequest,
        cfg: ProviderConfig,
        observed_at: str,
    ) -> list[RawSearchHit]:
        try:
            data = json.loads(body.decode("utf-8", "strict"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProviderError(cfg.provider_id, "protocol_error", "invalid_json") from exc
        if not isinstance(data, dict):
            raise ProviderError(cfg.provider_id, "protocol_error", "non_object_response")
        raw_items = data.get("results", [])
        if not isinstance(raw_items, list):
            raise ProviderError(cfg.provider_id, "protocol_error", "invalid_results_list")
        hits: list[RawSearchHit] = []
        cap = cfg.capabilities.max_results_per_call
        for idx, it in enumerate(raw_items[:cap], start=1):
            if not isinstance(it, dict):
                continue
            raw_url = str(it.get("url") or "").strip()
            if not raw_url:
                continue
            title = str(it.get("title") or "").strip()
            snippet = str(it.get("content") or it.get("description") or it.get("snippet") or "").strip()
            pub_raw = it.get("publishedDate") or it.get("pubdate") or it.get("published_at")
            published_at = str(pub_raw).strip()[:64] if isinstance(pub_raw, str) and pub_raw.strip() else None
            hits.append(
                RawSearchHit(
                    provider_id=cfg.provider_id,
                    source_provenance=cfg.source_provenance,
                    original_rank=idx,
                    raw_url=raw_url,
                    title=title,
                    snippet=snippet,
                    retrieved_at=observed_at,
                    published_at=published_at,
                )
            )
        return hits


class BraveSearchAdapter:
    """Adapter for Brave Web Search API (/res/v1/web/search)."""

    def build_request(
        self,
        request: SearchRequest,
        cfg: ProviderConfig,
    ) -> tuple[str, dict[str, str], list[str], list[str]]:
        if cfg.api_key is None:
            raise ProviderError(cfg.provider_id, "auth_error", "missing_brave_api_key")
        q = quote(request.query, safe="")
        sep = "&" if "?" in cfg.endpoint_url else "?"
        count = min(request.result_count, cfg.capabilities.max_results_per_call)
        params: list[str] = [f"q={q}", f"count={count}"]
        filters_applied: list[str] = []
        filters_unverified: list[str] = []

        if request.locale is not None:
            lang = request.locale.replace("_", "-").split("-", 1)[0].lower()
            params.append(f"search_lang={quote(lang, safe='')}")
            filters_applied.append("locale")
        if request.region is not None:
            params.append(f"country={quote(request.region.upper(), safe='')}")
            filters_applied.append("region")
        if request.freshness is not None:
            brave_fresh = _BRAVE_FRESHNESS_MAP[request.freshness]
            params.append(f"freshness={brave_fresh}")
            filters_applied.append("freshness")

        query_url = f"{cfg.endpoint_url}{sep}{'&'.join(params)}"
        headers: dict[str, str] = {
            "accept": "application/json",
            "X-Subscription-Token": cfg.api_key.reveal(),
        }
        return query_url, headers, filters_applied, filters_unverified

    def parse_response(
        self,
        body: bytes,
        request: SearchRequest,
        cfg: ProviderConfig,
        observed_at: str,
    ) -> list[RawSearchHit]:
        try:
            data = json.loads(body.decode("utf-8", "strict"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProviderError(cfg.provider_id, "protocol_error", "invalid_json") from exc
        if not isinstance(data, dict):
            raise ProviderError(cfg.provider_id, "protocol_error", "non_object_response")
        web_section = data.get("web")
        if web_section is None:
            raw_items: Any = []
        elif isinstance(web_section, dict):
            raw_items = web_section.get("results", [])
        else:
            raise ProviderError(cfg.provider_id, "protocol_error", "invalid_web_section")
        if not isinstance(raw_items, list):
            raise ProviderError(cfg.provider_id, "protocol_error", "invalid_results_list")
        hits: list[RawSearchHit] = []
        cap = cfg.capabilities.max_results_per_call
        for idx, it in enumerate(raw_items[:cap], start=1):
            if not isinstance(it, dict):
                continue
            raw_url = str(it.get("url") or "").strip()
            if not raw_url:
                continue
            title = str(it.get("title") or "").strip()
            snippet = str(it.get("description") or it.get("snippet") or it.get("content") or "").strip()
            pub_raw = it.get("page_age") or it.get("age") or it.get("published")
            published_at = str(pub_raw).strip()[:64] if isinstance(pub_raw, str) and pub_raw.strip() else None
            hits.append(
                RawSearchHit(
                    provider_id=cfg.provider_id,
                    source_provenance=cfg.source_provenance,
                    original_rank=idx,
                    raw_url=raw_url,
                    title=title,
                    snippet=snippet,
                    retrieved_at=observed_at,
                    published_at=published_at,
                )
            )
        return hits


_ADAPTER_REGISTRY: dict[str, SearchProviderAdapter] = {
    "searxng": SearXNGAdapter(),
    "brave": BraveSearchAdapter(),
}


def register_provider_adapter(kind: str, adapter: SearchProviderAdapter) -> None:
    """Register a custom authorized search provider adapter."""
    normalized = kind.strip().lower()
    if not normalized:
        raise ValueError("adapter kind must be non-empty")
    _ADAPTER_REGISTRY[normalized] = adapter


def get_provider_adapter(kind: str) -> SearchProviderAdapter:
    normalized = kind.strip().lower()
    adapter = _ADAPTER_REGISTRY.get(normalized)
    if adapter is None:
        raise ConfigurationError(f"unsupported_search_provider_kind:{normalized}", code="unsupported_provider_kind")
    return adapter


def _is_disallowed_host(host: str) -> bool:
    if host in ("localhost", "localhost."):
        return True
    if any(host.endswith(sfx) for sfx in _DISALLOWED_HOST_SUFFIXES):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not is_public(ip_obj)


def _has_suspicious_redirect_target(query: str) -> bool:
    """Reject open-redirect query parameters across all keys with iterative unquoting (up to 3 passes)."""
    if not query:
        return False
    for _k, v in parse_qsl(query, keep_blank_values=True):
        candidate = v
        for _ in range(_MAX_REDIRECT_UNQUOTE_PASSES + 1):
            val = candidate.strip()
            if val:
                low = val.lower()
                if any(tok in low for tok in _SUSPICIOUS_REDIRECT_TOKENS) or "://" in val:
                    return True
            decoded = unquote(candidate)
            if decoded == candidate:
                break
            candidate = decoded
    return False


def validate_hit_url(url: str) -> tuple[bool, str | None]:
    """Validate a search hit URL against SRCH-009 safety rules.

    Rejects non-http(s) schemes (javascript:, data:, file:, etc.), userinfo, control chars,
    private/loopback/link-local/reserved IPs, localhost/.local/.internal hosts, and suspicious
    redirect traps.
    """
    if not isinstance(url, str):
        return False, "non_string_url"
    s = url.strip()
    if not s or len(s) > 2048:
        return False, "invalid_length"
    if any(c in s for c in ("\\", "\r", "\n", "\0")) or any(ord(c) < 32 or ord(c) == 127 for c in s):
        return False, "control_chars"
    try:
        parsed = urlsplit(s)
    except ValueError:
        return False, "malformed_url"
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return False, f"disallowed_scheme:{scheme or 'empty'}"
    if parsed.username is not None or parsed.password is not None:
        return False, "userinfo_disallowed"
    if not parsed.hostname:
        return False, "missing_host"
    try:
        host = normalize_host(parsed.hostname)
    except EgressDenied as exc:
        return False, f"egress_denied:{exc.code}"
    if _is_disallowed_host(host):
        return False, "private_or_internal_host"
    try:
        port = parsed.port
    except ValueError:
        return False, "invalid_port"
    if port is not None and not (1 <= port <= 65535):
        return False, "invalid_port"
    if _has_suspicious_redirect_target(parsed.query):
        return False, "suspicious_redirect_trap"
    return True, None


def canonicalize_url(url: str) -> str:
    """Normalize URL for conservative deduplication (SRCH-010/SRCH-011).

    - Lowercases scheme and host.
    - Removes default port (:80 for http, :443 for https).
    - Strips fragment (#...).
    - Strips explicit tracking parameters (utm_*, fbclid, gclid, mc_eid, ref, etc.)
      while preserving semantic query params sorted deterministically.
    """
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = normalize_host(parsed.hostname or "")
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    host_net = f"[{host}]" if ":" in host else host
    netloc = host_net if (port is None or port == default_port) else f"{host_net}:{port}"

    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    kept_params: list[tuple[str, str]] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        kl = k.lower()
        if kl.startswith("utm_") or kl in _TRACKING_PARAM_EXACT:
            continue
        kept_params.append((k, v))
    kept_params.sort(key=lambda kv: (kv[0], kv[1]))
    query = urlencode(kept_params, doseq=True)

    return urlunsplit((scheme, netloc, path, query, ""))


def parse_retry_after(header_value: str | None) -> float | None:
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date) into bounded seconds."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        if math.isfinite(secs) and secs >= 0:
            return secs
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = (dt - datetime.now(UTC)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError, OverflowError):
        return None


def _extract_header(headers: tuple[tuple[str, str], ...], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


def _classify_http_status(
    status: int, *, backend_kind: str, retry_after_s: float | None = None
) -> tuple[ErrorClassification, str]:
    if status == 401:
        return "auth_error", "http_401"
    if status == 403:
        if backend_kind == "searxng":
            return "config_error", "http_403_searxng_json_disabled_or_forbidden"
        return "auth_error", "http_403"
    if status == 429:
        suffix = f"_retry_after_{retry_after_s:.1f}s" if retry_after_s is not None else ""
        return "rate_limited_429", f"http_429{suffix}"
    if status == 408:
        return "timeout", "http_408"
    if status >= 500:
        return "upstream_5xx", f"http_{status}"
    return "protocol_error", f"http_{status}"


def _classify_exception(exc: Exception, provider_id: str) -> ProviderError:
    if isinstance(exc, ProviderError):
        return exc
    msg = str(exc)
    low = msg.lower()
    if "egress_denied" in low or "egress_proxy_required" in low or "redirect_permit_unavailable" in low:
        return ProviderError(provider_id, "egress_denied", msg)
    if isinstance(exc, TimeoutError) or "timeout" in low:
        return ProviderError(provider_id, "timeout", msg or "timeout")
    if isinstance(exc, ExecutorFailed):
        if low in ("connect", "dns_failed") or "connect" in low:
            return ProviderError(provider_id, "network_error", msg)
        if low.startswith("http_"):
            try:
                code = int(low.split("_", 1)[1])
            except ValueError:
                return ProviderError(provider_id, "protocol_error", msg)
            err_cls, detail = _classify_http_status(code, backend_kind="")
            return ProviderError(provider_id, err_cls, detail, status_code=code)
        return ProviderError(provider_id, "protocol_error", msg)
    if isinstance(exc, ExecutorUnknown):
        if low.startswith("http_"):
            try:
                code = int(low.split("_", 1)[1])
            except ValueError:
                return ProviderError(provider_id, "upstream_5xx", msg)
            err_cls, detail = _classify_http_status(code, backend_kind="")
            return ProviderError(provider_id, err_cls, detail, status_code=code)
        if "timeout" in low:
            return ProviderError(provider_id, "timeout", msg)
        return ProviderError(provider_id, "network_error", msg or type(exc).__name__)
    return ProviderError(provider_id, "network_error", type(exc).__name__)


def fuse_search_hits(
    raw_hits: list[RawSearchHit],
    *,
    freshness: Freshness | None = None,
    result_limit: int = DEFAULT_RESULT_COUNT,
) -> tuple[list[dict[str, Any]], int, float]:
    """Validate hit URLs, canonicalize & deduplicate, compute RRF scores and source_diversity.

    Returns (fused_results, rejected_url_count, source_diversity).
    """
    rejected_count = 0
    groups: dict[str, dict[str, Any]] = {}

    for hit in raw_hits:
        ok, _ = validate_hit_url(hit.raw_url)
        if not ok:
            rejected_count += 1
            continue
        canon = canonicalize_url(hit.raw_url)
        safe_canon = redact_secrets(canon)[:1024]
        safe_raw = redact_secrets(hit.raw_url)[:1024]
        safe_title = redact_secrets(hit.title)[:240]
        safe_snippet = redact_secrets(hit.snippet)[:1024]
        date_basis = "provider_claim" if hit.published_at else "unknown"
        prov_entry: dict[str, Any] = {
            "provider_id": hit.provider_id,
            "source_provenance": hit.source_provenance,
            "original_rank": hit.original_rank,
            "raw_url": safe_raw,
            "retrieved_at": hit.retrieved_at,
            "published_at": hit.published_at,
            "date_basis": date_basis,
        }
        rrf_contrib = 1.0 / (RRF_K + hit.original_rank)

        existing = groups.get(safe_canon)
        if existing is None:
            groups[safe_canon] = {
                "title": safe_title,
                "url": safe_raw,
                "canonical_url": safe_canon,
                "snippet": safe_snippet,
                "content_kind": "search_snippet",
                "fetched": False,
                "published_at": hit.published_at,
                "date_basis": date_basis,
                "source_provider": hit.provider_id,
                "source_providers": [hit.provider_id],
                "freshness": freshness,
                "rrf_score": rrf_contrib,
                "min_rank": hit.original_rank,
                "result_provenance": [prov_entry],
                "_provider_ranks": {hit.provider_id: hit.original_rank},
            }
        else:
            existing["result_provenance"].append(prov_entry)
            # Only add RRF contribution once per distinct provider per canonical URL
            if hit.provider_id not in existing["_provider_ranks"]:
                existing["_provider_ranks"][hit.provider_id] = hit.original_rank
                existing["source_providers"].append(hit.provider_id)
                existing["rrf_score"] += rrf_contrib
            if hit.original_rank < existing["min_rank"]:
                existing["min_rank"] = hit.original_rank
                existing["source_provider"] = hit.provider_id
            if not existing["title"] and safe_title:
                existing["title"] = safe_title
            if len(safe_snippet) > len(existing["snippet"]):
                existing["snippet"] = safe_snippet
            if existing["published_at"] is None and hit.published_at is not None:
                existing["published_at"] = hit.published_at
                existing["date_basis"] = "provider_claim"

    ranked = sorted(
        groups.values(),
        key=lambda g: (-round(float(g["rrf_score"]), 9), int(g["min_rank"]), str(g["canonical_url"])),
    )[:result_limit]

    results: list[dict[str, Any]] = []
    hosts: set[str] = set()
    for g in ranked:
        parsed_host = urlsplit(str(g["canonical_url"])).hostname or ""
        if parsed_host:
            hosts.add(parsed_host.lower())
        results.append(
            {
                "title": g["title"],
                "url": g["url"],
                "canonical_url": g["canonical_url"],
                "snippet": g["snippet"],
                "content_kind": "search_snippet",
                "fetched": False,
                "published_at": g["published_at"],
                "date_basis": g["date_basis"],
                "source_provider": g["source_provider"],
                "source_providers": list(g["source_providers"]),
                "freshness": g["freshness"],
                "rrf_score": round(float(g["rrf_score"]), 6),
                "result_provenance": g["result_provenance"],
            }
        )

    source_diversity = round(len(hosts) / len(results), 4) if results else 0.0
    return results, rejected_count, source_diversity


class UnifiedSearchRouter:
    """Canonical multi-provider search router with failover, fanout, quota, health, and fusion."""

    def __init__(
        self,
        providers: list[ProviderConfig],
        *,
        proxy: str | None = None,
        resolver: Any = None,
        allow_private_addrs: frozenset[str] = frozenset(),
        verify: bool | ssl.SSLContext = True,
        require_proxy: bool = False,
        default_fanout: bool = False,
        max_retry_after_sleep_s: float = 5.0,
        db: Any = None,
        require_durable_quota: bool = False,
    ) -> None:
        self._providers: list[ProviderConfig] = sorted(providers, key=lambda p: (p.priority, p.provider_id))
        self._db = db
        self._require_durable_quota = bool(require_durable_quota)
        self._health: dict[str, ProviderHealth] = {
            p.provider_id: ProviderHealth(
                failure_threshold=p.failure_threshold,
                cooldown_seconds=p.cooldown_seconds,
            )
            for p in self._providers
        }
        self._quotas: dict[str, QuotaTracker] = {
            p.provider_id: (
                PostgresQuotaTracker(
                    p.quota,
                    db=db,
                    provider_id=p.provider_id,
                    require_durable=self._require_durable_quota,
                )
                if (db is not None or self._require_durable_quota)
                else QuotaTracker(p.quota)
            )
            for p in self._providers
        }
        self.proxy = proxy
        self.resolver = resolver
        self.allow_private_addrs = allow_private_addrs
        self.verify = verify
        self.require_proxy = require_proxy
        self.default_fanout = default_fanout
        self.max_retry_after_sleep_s = max_retry_after_sleep_s

    @property
    def providers(self) -> tuple[ProviderConfig, ...]:
        return tuple(self._providers)

    def primary_destination(self) -> Destination | None:
        for p in self._providers:
            if p.enabled and p.authorized and p.credential_configured:
                return p.destination()
        return None

    def provider_status(self) -> list[dict[str, Any]]:
        return [
            p.contract_summary(
                health=self._health[p.provider_id],
                quota_tracker=self._quotas[p.provider_id],
            )
            for p in self._providers
        ]

    def _eligible_providers(self) -> tuple[list[ProviderConfig], list[dict[str, Any]]]:
        eligible: list[ProviderConfig] = []
        skipped: list[dict[str, Any]] = []
        for p in self._providers:
            if not p.enabled:
                skipped.append(
                    {
                        "provider_id": p.provider_id,
                        "source_provenance": p.source_provenance,
                        "status": "skipped",
                        "error_class": "config_error",
                        "reason": "provider_disabled",
                    }
                )
                continue
            if not p.authorized:
                skipped.append(
                    {
                        "provider_id": p.provider_id,
                        "source_provenance": p.source_provenance,
                        "status": "skipped",
                        "error_class": "auth_error",
                        "reason": "provider_unauthorized",
                    }
                )
                continue
            if not p.credential_configured:
                skipped.append(
                    {
                        "provider_id": p.provider_id,
                        "source_provenance": p.source_provenance,
                        "status": "skipped",
                        "error_class": "auth_error",
                        "reason": "credential_not_configured",
                    }
                )
                continue
            health_ok, health_reason = self._health[p.provider_id].is_available()
            if not health_ok:
                skipped.append(
                    {
                        "provider_id": p.provider_id,
                        "source_provenance": p.source_provenance,
                        "status": "skipped",
                        "error_class": self._health[p.provider_id].last_error_class or "upstream_5xx",
                        "reason": health_reason,
                    }
                )
                continue
            eligible.append(p)
        return eligible, skipped

    async def _call_single_provider(
        self,
        cfg: ProviderConfig,
        request: SearchRequest,
        *,
        primary_dest: Destination | None,
        primary_permit: str | None,
        permit_issuer: Any = None,
        exec_ctx: SearchExecutionContext | None = None,
    ) -> tuple[list[RawSearchHit], dict[str, Any]]:
        from .web_fetch import HARD_MAX_FETCH_BYTES, safe_http_get

        adapter = get_provider_adapter(cfg.kind)
        health = self._health[cfg.provider_id]
        tracker = self._quotas[cfg.provider_id]
        timeout_s = request.timeout_s if request.timeout_s is not None else cfg.timeout_s
        deadline_mono = time.monotonic() + timeout_s
        t0 = time.monotonic()

        query_url, headers, filters_applied, filters_unverified = adapter.build_request(request, cfg)
        dest = cfg.destination()

        if cfg.cost_per_request_usd is None or float(cfg.cost_per_request_usd) < 0:
            raise ConfigurationError(
                f"unknown_provider_cost: provider {cfg.provider_id} must declare non-negative cost_per_request_usd",
                code="unknown_provider_cost",
            )
        permit_to_use: str | None = primary_permit
        if self.proxy:
            if dest != primary_dest:
                if permit_issuer is None:
                    raise ProviderError(cfg.provider_id, "egress_denied", "permit_issuer_unavailable_for_provider")
                try:
                    permit_to_use = await permit_issuer(dest)
                except Exception as exc:
                    raise ProviderError(cfg.provider_id, "egress_denied", str(exc)) from exc
            if not permit_to_use:
                if permit_issuer is not None:
                    try:
                        permit_to_use = await permit_issuer(dest)
                    except Exception as exc:
                        raise ProviderError(cfg.provider_id, "egress_denied", str(exc)) from exc
                if not permit_to_use:
                    raise ProviderError(cfg.provider_id, "egress_denied", "missing_egress_permit")
            if exec_ctx is not None and exec_ctx.permit_validator is not None:
                valid_ok, valid_reason = exec_ctx.permit_validator(permit_to_use, dest)
                if not valid_ok:
                    raise ProviderError(cfg.provider_id, "egress_denied", valid_reason or "invalid_or_expired_permit")
        retries = 0
        total_cost = 0.0
        while True:
            remaining_s = deadline_mono - time.monotonic()
            if remaining_s <= 0:
                err = ProviderError(cfg.provider_id, "timeout", "deadline_exceeded")
                health.record_failure(err.error_class)
                raise err
            parsed_cost_micro = _parse_cost_micro_usd(cfg.cost_per_request_usd)
            if parsed_cost_micro is None:
                raise ProviderError(cfg.provider_id, "quota_exceeded", "unknown_search_cost")
            req_cost_usd = float(cfg.cost_per_request_usd)
            has_budget_reserver = exec_ctx is not None and exec_ctx.budget_reserver is not None
            if isinstance(tracker, PostgresQuotaTracker) and self._require_durable_quota:
                _chk_tenant = exec_ctx.tenant_id if exec_ctx is not None else ""
                _chk_task = exec_ctx.task_id if exec_ctx is not None else ""
                if not _chk_tenant or not _chk_task:
                    raise ConfigurationError(
                        "durable_quota_context_required: tenant_id and task_id are required for durable search quota",
                        code="durable_quota_context_required",
                    )
            # R18-03: Fail closed when a paid provider is invoked in durable/production mode without a budget_reserver.
            if req_cost_usd > 0.0 and not has_budget_reserver and self._require_durable_quota:
                raise ConfigurationError(
                    f"paid_search_budget_reserver_required: provider {cfg.provider_id} requires budget_reserver",
                    code="paid_search_budget_reserver_required",
                )
            # Step 1 (R18-03): Read-only pre-flight budget check so over-budget calls do not burn provider quota.
            if req_cost_usd > 0.0 and has_budget_reserver and exec_ctx is not None:
                can_afford = getattr(exec_ctx.budget_reserver, "can_afford", None)
                if callable(can_afford):
                    aff_ok, aff_reason = await asyncio.to_thread(can_afford, cfg.provider_id, req_cost_usd, exec_ctx)
                    if not aff_ok:
                        raise ProviderError(cfg.provider_id, "quota_exceeded", aff_reason or "run_budget_exceeded")
            # Step 2: Durable call-count quota check (cost_usd=0 when budget_reserver owns monetary billing).
            if isinstance(tracker, PostgresQuotaTracker):
                eff_tenant = exec_ctx.tenant_id if exec_ctx is not None else ""
                eff_task = exec_ctx.task_id if exec_ctx is not None else ""
                eff_run = (exec_ctx.run_id or None) if exec_ctx is not None else None
                call_id = f"{eff_run or eff_task}:{cfg.provider_id}:r{retries}" if (eff_run or eff_task) else None
                quota_cost_usd = 0.0 if has_budget_reserver else req_cost_usd
                quota_ok, quota_reason = await asyncio.to_thread(
                    tracker.try_reserve,
                    tenant_id=eff_tenant,
                    task_id=eff_task or None,
                    run_id=eff_run,
                    cost_usd=quota_cost_usd,
                    logical_call_id=call_id,
                )
            else:
                quota_ok, quota_reason = tracker.try_reserve()
            if not quota_ok:
                err = ProviderError(cfg.provider_id, "quota_exceeded", quota_reason or "quota_exceeded")
                raise err
            # Step 3 (R18-03): Atomic monetary budget reservation ONLY for requests admitted by provider quota.
            if req_cost_usd > 0.0 and has_budget_reserver and exec_ctx is not None:
                b_ok, b_reason = await asyncio.to_thread(
                    exec_ctx.budget_reserver, cfg.provider_id, req_cost_usd, exec_ctx
                )
                if not b_ok:
                    raise ProviderError(cfg.provider_id, "quota_exceeded", b_reason or "budget_reservation_denied")

            remaining_s = deadline_mono - time.monotonic()
            if remaining_s <= 0:
                err = ProviderError(cfg.provider_id, "timeout", "deadline_exceeded")
                health.record_failure(err.error_class)
                raise err

            total_cost += cfg.cost_per_request_usd
            try:
                resp = await safe_http_get(
                    query_url,
                    resolver=self.resolver,
                    allow_private_addrs=self.allow_private_addrs,
                    proxy=self.proxy,
                    proxy_permit=permit_to_use,
                    permit_issuer=permit_issuer,
                    extra_headers=headers,
                    max_bytes=HARD_MAX_FETCH_BYTES,
                    timeout_s=remaining_s,
                    verify=self.verify,
                    max_redirects=0,
                    require_proxy=self.require_proxy,
                    return_http_errors=True,
                )
            except Exception as exc:
                err = _classify_exception(exc, cfg.provider_id)
                if err.error_class != "egress_denied":
                    health.record_failure(err.error_class)
                raise err from exc

            if resp.status >= 400:
                retry_after_s = parse_retry_after(_extract_header(resp.response_headers, "retry-after"))
                err_cls, detail = _classify_http_status(resp.status, backend_kind=cfg.kind, retry_after_s=retry_after_s)
                err = ProviderError(
                    cfg.provider_id,
                    err_cls,
                    detail,
                    status_code=resp.status,
                    retry_after_s=retry_after_s,
                )
                if err_cls == "rate_limited_429" and retries < cfg.max_retries:
                    wait_s = retry_after_s if retry_after_s is not None else 0.25
                    rem_after = deadline_mono - time.monotonic()
                    if wait_s <= self.max_retry_after_sleep_s and wait_s < rem_after:
                        retries += 1
                        if wait_s > 0:
                            await asyncio.sleep(wait_s)
                        continue
                health.record_failure(err.error_class, retry_after_s=retry_after_s)
                raise err

            raw_hits = adapter.parse_response(resp.body, request, cfg, resp.observed_at)
            health.record_success()
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            attempt_meta: dict[str, Any] = {
                "provider_id": cfg.provider_id,
                "source_provenance": cfg.source_provenance,
                "status": "ok",
                "error_class": None,
                "latency_ms": latency_ms,
                "raw_hit_count": len(raw_hits),
                "cost_usd": round(total_cost, 6),
                "filters_applied": filters_applied,
                "filters_unverified": filters_unverified,
                "retries": retries,
                "observed_at": resp.observed_at,
            }
            return raw_hits, attempt_meta

    async def search(
        self,
        request: SearchRequest,
        *,
        permit: str | None = None,
        permit_issuer: Any = None,
        exec_ctx: SearchExecutionContext | None = None,
    ) -> dict[str, Any]:
        """Execute search across configured providers with failover or optional parallel fanout."""
        if not self._providers:
            raise CapabilityUnavailableError(
                "search_provider_unconfigured: configure AIAGENT_SEARCH_URL (SearXNG) or AIAGENT_BRAVE_SEARCH_API_KEY",
                code="search_provider_unconfigured",
            )
        if self.require_proxy and not self.proxy:
            raise ConfigurationError(
                "search_proxy_required: production search requires AIAGENT_EGRESS_PROXY (no direct HTTP fallback)",
                code="search_proxy_required",
            )

        eligible, attempts = self._eligible_providers()
        if not eligible:
            raise CapabilityUnavailableError(
                "search_providers_unavailable: no authorized, configured, healthy search providers available",
                code="search_providers_unavailable",
                attempts=attempts,
            )

        primary_dest = self.primary_destination()
        use_fanout = (request.fanout or self.default_fanout) and len(eligible) > 1
        all_raw_hits: list[RawSearchHit] = []
        providers_used: list[str] = []
        filters_applied: list[str] = []
        filters_unverified: list[str] = []
        total_cost = 0.0
        observed_at = datetime.now(UTC).isoformat()
        had_failure = False

        if use_fanout:
            tasks = [
                self._call_single_provider(
                    cfg,
                    request,
                    primary_dest=primary_dest,
                    primary_permit=permit,
                    permit_issuer=permit_issuer,
                    exec_ctx=exec_ctx,
                )
                for cfg in eligible
            ]
            outcomes = await asyncio.gather(*tasks, return_exceptions=True)
            for cfg, outcome in zip(eligible, outcomes, strict=True):
                if isinstance(outcome, BaseException):
                    had_failure = True
                    pe = (
                        outcome
                        if isinstance(outcome, ProviderError)
                        else _classify_exception(Exception(str(outcome)), cfg.provider_id)
                    )
                    attempts.append(
                        {
                            "provider_id": cfg.provider_id,
                            "source_provenance": cfg.source_provenance,
                            "status": "error",
                            "error_class": pe.error_class,
                            "reason": redact_secrets(pe.message)[:200],
                            "status_code": pe.status_code,
                            "retry_after_s": pe.retry_after_s,
                        }
                    )
                    if pe.error_class == "egress_denied":
                        raise CapabilityUnavailableError(
                            f"egress_denied:{pe.message}",
                            code="egress_denied",
                            attempts=attempts,
                        ) from pe
                    continue
                hits, meta = outcome
                all_raw_hits.extend(hits)
                providers_used.append(cfg.provider_id)
                attempts.append(meta)
                total_cost += float(meta["cost_usd"])
                observed_at = str(meta["observed_at"])
                for f in meta["filters_applied"]:
                    if f not in filters_applied:
                        filters_applied.append(f)
                for f in meta["filters_unverified"]:
                    if f not in filters_unverified:
                        filters_unverified.append(f)
        else:
            for cfg in eligible:
                try:
                    hits, meta = await self._call_single_provider(
                        cfg,
                        request,
                        primary_dest=primary_dest,
                        primary_permit=permit,
                        permit_issuer=permit_issuer,
                        exec_ctx=exec_ctx,
                    )
                except ProviderError as pe:
                    had_failure = True
                    attempts.append(
                        {
                            "provider_id": cfg.provider_id,
                            "source_provenance": cfg.source_provenance,
                            "status": "error",
                            "error_class": pe.error_class,
                            "reason": redact_secrets(pe.message)[:200],
                            "status_code": pe.status_code,
                            "retry_after_s": pe.retry_after_s,
                        }
                    )
                    # SRCH-013: Never bypass egress/policy denial by falling back to another provider.
                    if pe.error_class == "egress_denied":
                        raise CapabilityUnavailableError(
                            f"egress_denied:{pe.message}",
                            code="egress_denied",
                            attempts=attempts,
                        ) from pe
                    continue

                all_raw_hits.extend(hits)
                providers_used.append(cfg.provider_id)
                attempts.append(meta)
                total_cost += float(meta["cost_usd"])
                observed_at = str(meta["observed_at"])
                for f in meta["filters_applied"]:
                    if f not in filters_applied:
                        filters_applied.append(f)
                for f in meta["filters_unverified"]:
                    if f not in filters_unverified:
                        filters_unverified.append(f)
                break

        if not providers_used:
            # SRCH-017: Never return 0 hits when all providers failed.
            last_err = attempts[-1].get("error_class", "unavailable") if attempts else "unavailable"
            raise CapabilityUnavailableError(
                f"all_search_providers_failed:{last_err}",
                code="all_search_providers_failed",
                attempts=attempts,
            )

        results, rejected_url_count, source_diversity = fuse_search_hits(
            all_raw_hits,
            freshness=request.freshness,
            result_limit=request.result_count,
        )

        if had_failure and providers_used:
            status = "partial"
        elif results:
            status = "results"
        else:
            status = "no_hits_in_searched_scope"

        return {
            "trustBoundary": "UNTRUSTED_SEARCH_RESULTS",
            "backend": providers_used[0],
            "observedAt": observed_at,
            "status": status,
            "content_kind": "search_snippet",
            "fetched": False,
            "providers_used": providers_used,
            "provider_attempts": attempts,
            "filters_applied": filters_applied,
            "filters_unverified": filters_unverified,
            "source_diversity": source_diversity,
            "rejected_url_count": rejected_url_count,
            "total_estimated_cost_usd": round(total_cost, 6),
            "results": results,
        }


def _parse_optional_int(env_name: str) -> int | None:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return None
    try:
        val = int(raw)
    except ValueError as exc:
        raise ConfigurationError(
            f"invalid_quota_config: {env_name} must be a non-negative integer", code="invalid_quota_config"
        ) from exc
    if val < 0:
        raise ConfigurationError(f"invalid_quota_config: {env_name} must be >= 0", code="invalid_quota_config")
    return val


def build_router_from_env(
    *,
    proxy: str | None = None,
    resolver: Any = None,
    allow_private_addrs: frozenset[str] = frozenset(),
    verify: bool | ssl.SSLContext = True,
    require_proxy: bool = False,
    db: Any = None,
    require_durable_quota: bool = False,
) -> UnifiedSearchRouter:
    """Build UnifiedSearchRouter from environment variables.

    Supported deployment modes (R4):
    - Mode (a) / (b): SearXNG via AIAGENT_SEARCH_URL (self-hosted compose or external URL)
    - Mode (c): Official Brave Search API via AIAGENT_BRAVE_SEARCH_API_KEY (+ optional AIAGENT_BRAVE_SEARCH_URL)
    - Multi-provider priority ordering via AIAGENT_SEARCH_PROVIDERS (e.g. "brave,searxng" or "searxng,brave")
    """
    timeout_raw = os.environ.get("AIAGENT_SEARCH_TIMEOUT_SECONDS", "").strip()
    timeout_s = DEFAULT_SEARCH_TIMEOUT_S
    if timeout_raw:
        try:
            parsed_t = float(timeout_raw)
            if parsed_t > 0:
                timeout_s = parsed_t
        except ValueError:
            pass

    fanout = os.environ.get("AIAGENT_SEARCH_FANOUT", "0").strip().lower() in {"1", "true", "yes", "on"}
    providers_env = os.environ.get("AIAGENT_SEARCH_PROVIDERS", "").strip()
    backend_kind = os.environ.get("AIAGENT_SEARCH_BACKEND", "searxng").strip().lower() or "searxng"
    search_url = os.environ.get("AIAGENT_SEARCH_URL", "").strip()
    generic_api_key = secret("AIAGENT_SEARCH_API_KEY", required=False)
    brave_api_key = secret("AIAGENT_BRAVE_SEARCH_API_KEY", required=False)
    brave_url = os.environ.get("AIAGENT_BRAVE_SEARCH_URL", "").strip() or DEFAULT_BRAVE_SEARCH_URL

    if providers_env:
        order = [p.strip().lower() for p in providers_env.split(",") if p.strip()]
    else:
        order = []
        if search_url:
            order.append(backend_kind)
        if brave_api_key is not None and "brave" not in order:
            order.append("brave")

    configs: list[ProviderConfig] = []
    seen: set[str] = set()
    for idx, kind in enumerate(order, start=1):
        if kind in seen:
            continue
        seen.add(kind)
        priority = idx * 10
        if kind == "searxng":
            if not search_url:
                continue
            provenance = "self_hosted_searxng" if "searxng" in search_url.lower() else "external_searxng"
            configs.append(
                ProviderConfig(
                    provider_id="searxng",
                    kind="searxng",
                    endpoint_url=search_url,
                    priority=priority,
                    api_key=generic_api_key,
                    cost_per_request_usd=0.0,
                    quota=QuotaConfig(
                        daily_limit=_parse_optional_int("AIAGENT_SEARXNG_DAILY_QUOTA"),
                        per_minute_limit=_parse_optional_int("AIAGENT_SEARXNG_MINUTE_QUOTA"),
                    ),
                    timeout_s=timeout_s,
                    source_provenance=provenance,
                    capabilities=SEARXNG_CAPABILITIES,
                )
            )
        elif kind == "brave":
            key = brave_api_key or (generic_api_key if backend_kind == "brave" else None)
            endpoint = (
                search_url
                if (search_url and backend_kind == "brave" and not os.environ.get("AIAGENT_BRAVE_SEARCH_URL"))
                else brave_url
            )
            if key is None:
                continue
            configs.append(
                ProviderConfig(
                    provider_id="brave",
                    kind="brave",
                    endpoint_url=endpoint,
                    priority=priority,
                    api_key=key,
                    cost_per_request_usd=0.005,
                    quota=QuotaConfig(
                        daily_limit=_parse_optional_int("AIAGENT_BRAVE_DAILY_QUOTA"),
                        per_minute_limit=_parse_optional_int("AIAGENT_BRAVE_MINUTE_QUOTA"),
                    ),
                    timeout_s=timeout_s,
                    source_provenance="official_brave_search_api",
                    capabilities=BRAVE_CAPABILITIES,
                )
            )
        elif kind in _ADAPTER_REGISTRY and search_url:
            configs.append(
                ProviderConfig(
                    provider_id=kind,
                    kind=kind,
                    endpoint_url=search_url,
                    priority=priority,
                    api_key=generic_api_key,
                    timeout_s=timeout_s,
                )
            )

    return UnifiedSearchRouter(
        configs,
        proxy=proxy,
        resolver=resolver,
        allow_private_addrs=allow_private_addrs,
        verify=verify,
        require_proxy=require_proxy,
        default_fanout=fanout,
        db=db,
        require_durable_quota=require_durable_quota,
    )


def search_executor_from_env(
    *,
    proxy: str | None = None,
    allow_private_addrs: frozenset[str] = frozenset(),
    allow_mock: bool = False,
    db: Any = None,
) -> Any:
    """Resolve the search executor for ToolGateway (R1 fail-closed authority).

    - If one or more real providers are configured via env, returns SearchRouterExecutor backed
      by UnifiedSearchRouter.
    - If no real provider is configured:
      - In explicit `AIAGENT_PROFILE=test` (or `allow_mock=True`), returns MockSearchExecutor.
      - In `production`, `development`, or any non-test profile, returns a fail-closed
        SearchRouterExecutor with zero providers that raises CapabilityUnavailableError on execute()
        — NEVER returning fake mock results.
    """
    from .executors import MockSearchExecutor
    from .web_fetch import SearchRouterExecutor

    is_prod = config.profile() == "production"
    router = build_router_from_env(
        proxy=proxy,
        allow_private_addrs=allow_private_addrs,
        require_proxy=is_prod,
        db=db,
        require_durable_quota=is_prod,
    )
    if router.providers:
        return SearchRouterExecutor(router=router, proxy=proxy, allow_private_addrs=allow_private_addrs)
    explicit_dev_mock = (
        config.profile() == "development" and os.environ.get("AIAGENT_SEARCH_BACKEND", "").strip().lower() == "mock"
    )
    if allow_mock or config.profile() == "test" or explicit_dev_mock:
        return MockSearchExecutor(allow_mock=True)
    return SearchRouterExecutor(router=router, proxy=proxy, allow_private_addrs=allow_private_addrs)
