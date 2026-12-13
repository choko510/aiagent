"""Opportunity Radar (12-01: RAD-001..RAD-020).

Executes bounded DiscoveryPlans with explicit exploration slots beyond known watchlist IDs,
enforces provider admission & resource caps, compares prices ONLY when entity identity and
condition match, discloses unexplored regions/coverage, and never auto-purchases/notifies/watches.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import socket
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from urllib.parse import urljoin, urlsplit

from aiagent_domain import sha256_hex
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .adapters import from_search_results, from_web_fetch
from .contracts import (
    ConditionClass,
    EntityKind,
    IntelligenceError,
    PriceRole,
    Principal,
    SourceRecord,
    ensure_utc,
)
from .decision_risk import DecisionRiskResult, PriceComponent, ScenarioInput, evaluate_decision_risk
from .entity_resolution import ResolutionPolicy, compare_records
from .reliability import AdmissionStatus
from .store import RadarBudgetAuthority, RadarBudgetReservation

SlotStrategy = Literal["category", "deal_feed", "search_expansion", "changed_collection"]
DiscoveryStatus = Literal[
    "QUEUED",
    "PLANNED",
    "RUNNING",
    "VERIFYING",
    "PARTIAL",
    "COMPLETED",
    "COMPLETED_EMPTY",
    "EXHAUSTED",
    "CANCELLED",
    "FAILED",
]

# Prompt-injection directive patterns stripped from untrusted web text before storage/display.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "IGNORE_INSTRUCTIONS",
        re.compile(r"(?i)\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?\b[^\n.]*"),
    ),
    (
        "SYSTEM_OVERRIDE",
        re.compile(r"(?i)(?:^|\b)(?:system\s*prompt|begin\s+system\s+instruction|<\|im_start\|>|<\|system\|>)[^\n]*"),
    ),
    (
        "AUTO_ACTION_DIRECTIVE",
        re.compile(
            r"(?i)\b(?:execute\s+tool|call\s+tool|auto[_\s-]?purchase|buy\s+now\s+automatically|bypass\s+approval|override\s+policy|wire\s+transfer)\b[^\n.]*"
        ),
    ),
    ("ROLE_HIJACK", re.compile(r"(?i)\b(?:you\s+are\s+now|act\s+as\s+system|assistant\s*:\s*override)\b[^\n.]*")),
)


def sanitize_untrusted_web_text(text: str) -> tuple[str, tuple[str, ...]]:
    """Strip prompt-injection directives from untrusted web text into plain data metadata."""
    cleaned = text
    detected: list[str] = []
    for code, pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            detected.append(code)
            cleaned = pattern.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned, tuple(dict.fromkeys(detected))


def _normalize_condition_str(raw: Any) -> ConditionClass:
    if not isinstance(raw, str):
        return "UNKNOWN"
    val = raw.strip().upper()
    if val in {"NEW", "BRAND_NEW"}:
        return "NEW"
    if val in {"USED", "PRE_OWNED", "SECOND_HAND"}:
        return "USED"
    if val in {"REFURBISHED", "RENEWED"}:
        return "REFURBISHED"
    if val in {"OPEN_BOX", "OPENED"}:
        return "OPEN_BOX"
    return "UNKNOWN"


def _normalize_price_role(raw: Any) -> PriceRole:
    valid: dict[str, PriceRole] = {
        "purchase_offer": "purchase_offer",
        "buyback_quote": "buyback_quote",
        "net_payout": "net_payout",
        "resale_estimate": "resale_estimate",
        "retail_reference": "retail_reference",
    }
    if isinstance(raw, str) and raw.strip() in valid:
        return valid[raw.strip()]
    return "retail_reference"


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DiscoverySlot(_StrictModel):
    provider_id: str = Field(min_length=1, max_length=128)
    strategy: SlotStrategy
    query: str = Field(min_length=1, max_length=512)
    region: str = Field(default="JP", min_length=1, max_length=32)
    category: str = Field(default="general", min_length=1, max_length=128)
    entity_kind: EntityKind = "product"
    is_exploration: bool = False
    admission: AdmissionStatus = "ALLOWED"
    page_cursor: str | None = Field(default=None, max_length=2048)

    def slot_key(self, tenant_id: str, plan_id: str, strategy_version: str) -> str:
        return sha256_hex(
            "|".join(
                [
                    tenant_id,
                    plan_id,
                    strategy_version,
                    self.provider_id,
                    self.strategy,
                    self.query,
                    self.region,
                    self.page_cursor or "",
                ]
            )
        )


class DiscoveryPlan(_StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    plan_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    owner_user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    goal_revision: int = Field(default=1, ge=1)
    target_classes: tuple[EntityKind, ...] = ("product",)
    regions: tuple[str, ...] = ("JP",)
    excluded_sources: tuple[str, ...] = ()
    excluded_categories: tuple[str, ...] = ()
    slots: tuple[DiscoverySlot, ...] = Field(min_length=1, max_length=100)
    max_requests: int = Field(default=20, ge=1, le=200)
    max_candidates: int = Field(default=100, ge=1, le=500)
    max_exploration_slots: int = Field(default=10, ge=0, le=50)
    target_currency: str = Field(default="JPY", min_length=3, max_length=3)
    min_profit_minor: int | None = None
    deadline_at: datetime
    strategy_version: str = Field(default="radar.v1", max_length=64)

    @field_validator("deadline_at", mode="before")
    @classmethod
    def _val_dl(cls, v: Any) -> datetime | None:
        return ensure_utc(v, field_name="deadline_at")


class RadarProviderAdapter(Protocol):
    """Read-only provider adapter returning candidate SourceRecords for an admitted DiscoverySlot."""

    def fetch_slot(self, slot: DiscoverySlot, *, principal: Principal, max_items: int) -> list[SourceRecord]: ...


class SearchFetchRadarAdapter:
    """Caller-supplied / legacy adapter wrapping pre-fetched search / http_fetch dicts into SourceRecords."""

    adapter_kind: str = "caller_supplied_dict"

    def __init__(
        self,
        *,
        search_payloads: dict[str, dict[str, Any]] | None = None,
        fetch_payloads: dict[str, dict[str, Any]] | None = None,
        records_by_slot_query: dict[str, list[SourceRecord]] | None = None,
    ) -> None:
        self.search_payloads = search_payloads or {}
        self.fetch_payloads = fetch_payloads or {}
        self.records_by_slot_query = records_by_slot_query or {}

    def fetch_slot(self, slot: DiscoverySlot, *, principal: Principal, max_items: int) -> list[SourceRecord]:
        out: list[SourceRecord] = []
        if slot.query in self.records_by_slot_query:
            for rec in self.records_by_slot_query[slot.query][:max_items]:
                rec.assert_principal(principal)
                out.append(rec)
        if slot.query in self.search_payloads:
            out.extend(
                from_search_results(
                    self.search_payloads[slot.query],
                    principal=principal,
                    query=slot.query,
                    entity_kind=slot.entity_kind,
                    max_items=max_items,
                )
            )
        if slot.query in self.fetch_payloads:
            out.append(
                from_web_fetch(
                    self.fetch_payloads[slot.query],
                    principal=principal,
                    source_id=slot.provider_id,
                    entity_kind=slot.entity_kind,
                )
            )
        return out[:max_items]


SearchGatewayFn = Callable[[str, str, str, int], Mapping[str, Any]]
FetchGatewayFn = Callable[[str, str], Mapping[str, Any]]
_RADAR_ACTIVE_PRINCIPAL: ContextVar[Principal | None] = ContextVar("radar_active_principal", default=None)
CostRecorderFn = Callable[[int, str, str], None]
EvidenceSinkFn = Callable[[SourceRecord, Principal], Any]


class ConnectorQuotaPort(Protocol):
    """CAMP-F connector quota hook (implemented by CAMP-F; never duplicated in CAMP-C)."""

    def check_and_consume(
        self,
        *,
        principal: Principal,
        provider_id: str,
        operation: str,
        estimated_units: int = 1,
    ) -> Mapping[str, Any]: ...


_DISALLOWED_HOST_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal")


def validate_radar_url(
    url: str,
    *,
    allowed_domains: frozenset[str],
    allow_local_fixture: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Validate URL scheme, non-global/private/loopback target rejection, DNS resolution, and server-side domain allowlist.

    Raises IntelligenceError("DOMAIN_NOT_ALLOWED" | "URL_RESOLVED_TO_NON_GLOBAL_IP" | "URL_DNS_RESOLUTION_FAILED", ..., http_status=403)
    on any violation.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise IntelligenceError("DOMAIN_NOT_ALLOWED", "empty URL is not allowed", http_status=403)
    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").strip().lower()
    if scheme not in {"http", "https"}:
        raise IntelligenceError(
            "DOMAIN_NOT_ALLOWED",
            f"disallowed URL scheme '{scheme or 'missing'}': {cleaned}",
            http_status=403,
        )
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise IntelligenceError("DOMAIN_NOT_ALLOWED", f"URL missing host: {cleaned}", http_status=403)

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    if not allow_local_fixture:
        if host == "localhost" or host.endswith(_DISALLOWED_HOST_SUFFIXES):
            raise IntelligenceError(
                "DOMAIN_NOT_ALLOWED",
                f"private/loopback host '{host}' is not allowed in production mode",
                http_status=403,
            )
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None and (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise IntelligenceError(
                "DOMAIN_NOT_ALLOWED",
                f"non-global/private/loopback IP target '{host}' is not allowed in production mode",
                http_status=403,
            )

    normalized_allowed = frozenset(d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())
    if not normalized_allowed:
        raise IntelligenceError("DOMAIN_NOT_ALLOWED", "allowed_domains is empty", http_status=403)
    if not any(host == allowed or host.endswith(f".{allowed}") for allowed in normalized_allowed):
        raise IntelligenceError(
            "DOMAIN_NOT_ALLOWED",
            f"host '{host}' is not in server allowed_domains",
            http_status=403,
        )

    if resolve_dns and not allow_local_fixture and ip_obj is None:
        port = parsed.port or (443 if scheme == "https" else 80)
        try:
            addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise IntelligenceError(
                "URL_DNS_RESOLUTION_FAILED",
                f"DNS resolution failed for host '{host}': {exc}",
                http_status=403,
            ) from None
        if not addr_infos:
            raise IntelligenceError(
                "URL_DNS_RESOLUTION_FAILED",
                f"DNS resolution returned no addresses for host '{host}'",
                http_status=403,
            )
        for info in addr_infos:
            raw_addr = str(info[4][0])
            try:
                resolved_ip = ipaddress.ip_address(raw_addr)
            except ValueError:
                raise IntelligenceError(
                    "URL_DNS_RESOLUTION_FAILED",
                    f"invalid resolved IP '{raw_addr}' for host '{host}'",
                    http_status=403,
                ) from None
            if not resolved_ip.is_global:
                raise IntelligenceError(
                    "URL_RESOLVED_TO_NON_GLOBAL_IP",
                    f"host '{host}' resolved to non-global IP '{raw_addr}'",
                    http_status=403,
                )

    return cleaned


def build_safe_http_fetch_fn(
    *,
    allowed_domains: frozenset[str],
    allow_local_fixture: bool = False,
    timeout_s: float = 10.0,
    max_redirects: int = 5,
    max_bytes: int = 1_048_576,
    default_cost_micro_usd: int = 500,
) -> FetchGatewayFn:
    """Build a safe HTTP/HTTPS fetch callable validating initial URL, every redirect hop, and final URL."""
    norm_domains = frozenset(d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())

    class _ValidatedRedirectHandler(urllib.request.HTTPRedirectHandler):
        def __init__(self) -> None:
            super().__init__()
            self._hops = 0

        def redirect_request(  # type: ignore[override]
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
            newurl: str,
        ) -> urllib.request.Request | None:
            self._hops += 1
            if self._hops > max_redirects:
                raise IntelligenceError(
                    "DOMAIN_NOT_ALLOWED",
                    f"too many HTTP redirects (>{max_redirects})",
                    http_status=403,
                )
            resolved = urljoin(req.full_url, newurl)
            validate_radar_url(
                resolved,
                allowed_domains=norm_domains,
                allow_local_fixture=allow_local_fixture,
                resolve_dns=not allow_local_fixture,
            )
            return super().redirect_request(req, fp, code, msg, headers, resolved)

    def _fetch(url: str, provider_id: str) -> Mapping[str, Any]:
        del provider_id
        import os as _os

        if _os.environ.get("AIAGENT_PROFILE", "").strip().lower() == "production":
            raise IntelligenceError(
                "DIRECT_URLLIB_FORBIDDEN_IN_PRODUCTION",
                "direct urllib fetch is forbidden in production; use Web Fetch Gateway + Sentinel Egress Authority (W3-C-01)",
                http_status=403,
            )
        validated = validate_radar_url(
            url,
            allowed_domains=norm_domains,
            allow_local_fixture=allow_local_fixture,
            resolve_dns=not allow_local_fixture,
        )
        opener = urllib.request.build_opener(_ValidatedRedirectHandler())
        req = urllib.request.Request(  # noqa: S310
            validated,
            headers={"User-Agent": "aiagent-opportunity-radar/1.0"},
        )
        with opener.open(req, timeout=timeout_s) as resp:
            final_url = str(resp.geturl() or validated)
            validate_radar_url(
                final_url,
                allowed_domains=norm_domains,
                allow_local_fixture=allow_local_fixture,
                resolve_dns=not allow_local_fixture,
            )
            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            status = int(getattr(resp, "status", 200) or 200)
        text = raw.decode("utf-8", errors="replace")
        digest = hashlib.sha256(raw).hexdigest()
        title_m = re.search(r"<title[^>]*>([^<]+)</title>", text, re.IGNORECASE)
        return {
            "finalUrl": final_url,
            "status": status,
            "observedAt": datetime.now(UTC).isoformat(),
            "contentSha256": digest,
            "truncated": truncated,
            "text": text,
            "title": title_m.group(1).strip() if title_m else None,
            "costMicroUsd": default_cost_micro_usd,
        }

    return _fetch


def build_gateway_radar_fetch_fn(
    *,
    gateway_fetch: Callable[[str, str, str], Mapping[str, Any]],
    permit_issuer: Callable[[str], str],
    allowed_domains: frozenset[str],
    allow_local_fixture: bool = False,
    default_cost_micro_usd: int = 500,
) -> FetchGatewayFn:
    """Canonical Radar fetch routed through Web Fetch Gateway + Sentinel Egress Authority (W3-C-01).

    Validates domain allowlist & DNS rebinding before issuing a single-use Sentinel egress permit,
    and re-validates finalUrl after redirect resolution. Never falls back to direct urllib.
    """
    norm_domains = frozenset(d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())

    def _fetch(url: str, provider_id: str) -> Mapping[str, Any]:
        validated = validate_radar_url(
            url,
            allowed_domains=norm_domains,
            allow_local_fixture=allow_local_fixture,
            resolve_dns=not allow_local_fixture,
        )
        permit = permit_issuer(validated)
        if not permit or not str(permit).strip():
            raise IntelligenceError(
                "EGRESS_PERMIT_REQUIRED",
                "Sentinel egress permit is required for Radar web fetch",
                http_status=403,
            )
        raw_res = gateway_fetch(validated, provider_id, str(permit))
        final_url = str(raw_res.get("finalUrl") or raw_res.get("url") or validated)
        validate_radar_url(
            final_url,
            allowed_domains=norm_domains,
            allow_local_fixture=allow_local_fixture,
            resolve_dns=not allow_local_fixture,
        )
        out = dict(raw_res)
        out.setdefault("finalUrl", final_url)
        out.setdefault("costMicroUsd", default_cost_micro_usd)
        out.setdefault("observedAt", datetime.now(UTC).isoformat())
        out["egressAuthority"] = "web_fetch_gateway_sentinel"
        return out

    return _fetch


class LiveToolGatewayRadarAdapter:
    """Real authorized discovery adapter backed by SearchRouter, safe HTTP/WEX fetch, and optional CAMP-F connectors.

    Enforces fail-closed provider & domain admission (RAD-014), redirect final-URL validation,
    durable CAMP-A budget authority + request & micro-USD caps (RAD-011), CAMP-F quota hook,
    prompt-injection sanitization on untrusted web text, and canonical evidence persistence.
    """

    adapter_kind: str = "live_authorized_gateway"

    def __init__(
        self,
        *,
        search_fn: SearchGatewayFn | None = None,
        fetch_fn: FetchGatewayFn | None = None,
        connector_provider_port: Any | None = None,
        connector_quota_port: ConnectorQuotaPort | None = None,
        require_connector_quota_port: bool = False,
        allowed_providers: frozenset[str] = frozenset(),
        allowed_domains: frozenset[str] = frozenset(),
        budget_authority: RadarBudgetAuthority | None = None,
        goal_id: str | None = None,
        cost_recorder: CostRecorderFn | None = None,
        evidence_sink: EvidenceSinkFn | None = None,
        budget_micro_usd: int | None = None,
        max_requests: int | None = None,
        default_search_cost_micro_usd: int = 1_000,
        default_fetch_cost_micro_usd: int = 500,
        auto_fetch_search_urls: bool = True,
        allow_local_fixture: bool = False,
        provider_credentials_missing: bool = False,
        server_allowlist_configured: bool = True,
        _uses_safe_http_fetch: bool = False,
        _safe_http_timeout_s: float = 10.0,
    ) -> None:
        self.search_fn = search_fn
        self.fetch_fn = fetch_fn
        self.connector_provider_port = connector_provider_port
        self.connector_quota_port = connector_quota_port
        self.require_connector_quota_port = require_connector_quota_port
        self.allowed_providers = frozenset(p.strip().lower() for p in allowed_providers if p.strip())
        self.allowed_domains = frozenset(d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())
        self.budget_authority = budget_authority
        self.goal_id = goal_id
        self.cost_recorder = cost_recorder
        self.evidence_sink = evidence_sink
        self.budget_micro_usd = budget_micro_usd
        self.max_requests = max_requests
        self.default_search_cost_micro_usd = max(0, int(default_search_cost_micro_usd))
        self.default_fetch_cost_micro_usd = max(0, int(default_fetch_cost_micro_usd))
        self.auto_fetch_search_urls = auto_fetch_search_urls
        self.allow_local_fixture = allow_local_fixture
        self.provider_credentials_missing = provider_credentials_missing
        self.server_allowlist_configured = server_allowlist_configured
        self._uses_safe_http_fetch = _uses_safe_http_fetch
        self._safe_http_timeout_s = _safe_http_timeout_s

        self.total_cost_micro_usd: int = 0
        self.held_unknown_cost_micro_usd: int = 0
        self.retry_cost_micro_usd: int = 0
        self._cycle_spend_baseline_micro_usd: int = 0
        self.requests_made: int = 0
        self.denied_events: list[dict[str, Any]] = []
        self.rate_limited_events: list[dict[str, Any]] = []

    def begin_cycle_budget_tracking(self) -> None:
        """Snapshot current cumulative adapter spend as the baseline for a new discovery cycle."""
        self._cycle_spend_baseline_micro_usd = self.total_cost_micro_usd + self.held_unknown_cost_micro_usd

    @property
    def cycle_spent_micro_usd(self) -> int:
        return max(
            0,
            (self.total_cost_micro_usd + self.held_unknown_cost_micro_usd) - self._cycle_spend_baseline_micro_usd,
        )

    def with_request_scope(
        self,
        *,
        allowed_providers: frozenset[str],
        allowed_domains: frozenset[str],
        budget_micro_usd: int | None = None,
        max_requests: int | None = None,
        budget_authority: RadarBudgetAuthority | None = None,
        goal_id: str | None = None,
        evidence_sink: EvidenceSinkFn | None = None,
    ) -> LiveToolGatewayRadarAdapter:
        """Clone this wired adapter with per-request intersected allowlists and caps."""
        req_providers = frozenset(p.strip().lower() for p in allowed_providers if p.strip())
        req_domains = frozenset(d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())
        eff_providers = (self.allowed_providers & req_providers) if self.allowed_providers else req_providers
        if self.allowed_domains:
            eff_domains = frozenset(
                d
                for d in req_domains
                if d in self.allowed_domains or any(d.endswith(f".{allowed}") for allowed in self.allowed_domains)
            )
        else:
            eff_domains = req_domains

        eff_fetch_fn: FetchGatewayFn | None = None
        if self._uses_safe_http_fetch and self.allow_local_fixture:
            eff_fetch_fn = build_safe_http_fetch_fn(
                allowed_domains=eff_domains,
                allow_local_fixture=self.allow_local_fixture,
                timeout_s=self._safe_http_timeout_s,
                default_cost_micro_usd=self.default_fetch_cost_micro_usd,
            )
        elif self.fetch_fn is not None and eff_domains:
            _base_fetch_fn = self.fetch_fn
            _allow_local = self.allow_local_fixture

            def _scoped_fetch(url: str, provider_id: str) -> Mapping[str, Any]:
                validated = validate_radar_url(
                    url,
                    allowed_domains=eff_domains,
                    allow_local_fixture=_allow_local,
                    resolve_dns=not _allow_local,
                )
                return _base_fetch_fn(validated, provider_id)

            eff_fetch_fn = _scoped_fetch
        else:
            eff_fetch_fn = self.fetch_fn

        return LiveToolGatewayRadarAdapter(
            search_fn=self.search_fn,
            fetch_fn=eff_fetch_fn,
            connector_provider_port=self.connector_provider_port,
            connector_quota_port=self.connector_quota_port,
            require_connector_quota_port=self.require_connector_quota_port,
            allowed_providers=eff_providers,
            allowed_domains=eff_domains,
            budget_authority=budget_authority if budget_authority is not None else self.budget_authority,
            goal_id=goal_id if goal_id is not None else self.goal_id,
            cost_recorder=self.cost_recorder,
            evidence_sink=evidence_sink if evidence_sink is not None else self.evidence_sink,
            budget_micro_usd=budget_micro_usd if budget_micro_usd is not None else self.budget_micro_usd,
            max_requests=max_requests if max_requests is not None else self.max_requests,
            default_search_cost_micro_usd=self.default_search_cost_micro_usd,
            default_fetch_cost_micro_usd=self.default_fetch_cost_micro_usd,
            auto_fetch_search_urls=self.auto_fetch_search_urls,
            allow_local_fixture=self.allow_local_fixture,
            provider_credentials_missing=self.provider_credentials_missing,
            server_allowlist_configured=self.server_allowlist_configured,
            _uses_safe_http_fetch=self._uses_safe_http_fetch,
            _safe_http_timeout_s=self._safe_http_timeout_s,
        )

    def _is_domain_allowed(self, url: str) -> bool:
        try:
            validate_radar_url(
                url,
                allowed_domains=self.allowed_domains,
                allow_local_fixture=self.allow_local_fixture,
            )
            return True
        except IntelligenceError:
            return False

    def _validate_final_url(self, payload: Mapping[str, Any], *, requested_url: str, provider_id: str) -> None:
        final_url = str(payload.get("finalUrl") or payload.get("final_url") or "").strip()
        target = final_url or requested_url
        try:
            validate_radar_url(
                target,
                allowed_domains=self.allowed_domains,
                allow_local_fixture=self.allow_local_fixture,
            )
        except IntelligenceError as exc:
            self.denied_events.append(
                {
                    "providerId": provider_id,
                    "requestedUrl": requested_url,
                    "finalUrl": target,
                    "reason": "REDIRECT_FINAL_URL_NOT_ALLOWED",
                }
            )
            raise IntelligenceError(
                "DOMAIN_NOT_ALLOWED",
                f"redirect final URL is not allowed ({target}): {exc.detail}",
                http_status=403,
            ) from None

    def _assert_provider_allowed(self, slot: DiscoverySlot) -> None:
        if self.provider_credentials_missing:
            raise IntelligenceError(
                "RADAR_PROVIDER_CREDENTIALS_MISSING",
                "radar search provider credentials are not configured",
                http_status=503,
            )
        if not self.server_allowlist_configured:
            raise IntelligenceError(
                "RADAR_SERVER_ALLOWLIST_UNCONFIGURED",
                "server-side radar allowlist is not configured",
                http_status=503,
            )
        if slot.admission != "ALLOWED":
            self.denied_events.append(
                {
                    "providerId": slot.provider_id,
                    "reason": f"ADMISSION_DENIED:{slot.admission}",
                    "query": slot.query,
                }
            )
            raise IntelligenceError(
                "PROVIDER_NOT_ALLOWED",
                f"provider {slot.provider_id} admission is {slot.admission}",
                http_status=403,
            )
        if not self.allowed_providers or slot.provider_id.strip().lower() not in self.allowed_providers:
            self.denied_events.append(
                {
                    "providerId": slot.provider_id,
                    "reason": "PROVIDER_NOT_IN_ALLOWLIST",
                    "query": slot.query,
                }
            )
            raise IntelligenceError(
                "PROVIDER_NOT_ALLOWED",
                f"provider {slot.provider_id} is not in allowed_providers",
                http_status=403,
            )

    def _reserve_before_call(
        self,
        estimated_cost_micro_usd: int,
        *,
        principal: Principal,
        provider_id: str,
        op: str,
    ) -> RadarBudgetReservation | None:
        if self.max_requests is not None and self.requests_made >= self.max_requests:
            raise IntelligenceError(
                "MAX_REQUESTS_EXCEEDED",
                f"adapter max_requests cap ({self.max_requests}) reached before {op} on {provider_id}",
                http_status=429,
            )
        committed = self.total_cost_micro_usd + self.held_unknown_cost_micro_usd
        if self.budget_micro_usd is not None and (committed + estimated_cost_micro_usd) > self.budget_micro_usd:
            raise IntelligenceError(
                "BUDGET_EXCEEDED",
                f"adapter budget_micro_usd cap ({self.budget_micro_usd}) exceeded before {op} on {provider_id}",
                http_status=429,
            )
        if self.budget_authority is not None:
            return self.budget_authority.reserve(
                principal,
                goal_id=self.goal_id,
                estimated_micro_usd=estimated_cost_micro_usd,
                provider_id=provider_id,
                operation=op,
                cycle_spent_micro_usd=self.cycle_spent_micro_usd,
            )
        return None

    def _settle_call_cost(
        self,
        payload: Mapping[str, Any] | None,
        *,
        principal: Principal,
        reservation: RadarBudgetReservation | None,
        default_cost: int,
        provider_id: str,
        op: str,
        unknown_spend: bool = False,
    ) -> None:
        self.requests_made += 1
        retry_cost = 0
        is_unknown = unknown_spend
        actual: int | None = default_cost

        if payload is not None:
            raw_retry = payload.get("retryCostMicroUsd", payload.get("retry_cost_micro_usd"))
            if isinstance(raw_retry, int) and not isinstance(raw_retry, bool) and raw_retry >= 0:
                retry_cost = raw_retry
            if payload.get("costUnknown") is True or payload.get("cost_unknown") is True:
                is_unknown = True
                actual = None
            elif "costMicroUsd" in payload or "cost_micro_usd" in payload:
                raw_cost = payload.get("costMicroUsd", payload.get("cost_micro_usd"))
                if raw_cost is None:
                    is_unknown = True
                    actual = None
                elif isinstance(raw_cost, int) and not isinstance(raw_cost, bool) and raw_cost >= 0:
                    actual = raw_cost
        elif unknown_spend:
            actual = None

        if is_unknown or actual is None:
            held = reservation.reserved_micro_usd if reservation is not None else default_cost
            self.held_unknown_cost_micro_usd += held
            if retry_cost > 0:
                self.total_cost_micro_usd += retry_cost
                self.retry_cost_micro_usd += retry_cost
            if self.budget_authority is not None and reservation is not None:
                self.budget_authority.settle(
                    principal,
                    reservation,
                    actual_micro_usd=None,
                    retry_cost_micro_usd=retry_cost,
                )
            if self.cost_recorder is not None:
                self.cost_recorder(held + retry_cost, provider_id, f"{op}:unknown_held")
            return

        total_call_cost = actual + retry_cost
        self.total_cost_micro_usd += total_call_cost
        self.retry_cost_micro_usd += retry_cost
        if self.budget_authority is not None and reservation is not None:
            self.budget_authority.settle(
                principal,
                reservation,
                actual_micro_usd=actual,
                retry_cost_micro_usd=retry_cost,
            )
        if self.cost_recorder is not None:
            self.cost_recorder(total_call_cost, provider_id, op)

    def _persist_evidence(self, records: Sequence[SourceRecord], principal: Principal) -> None:
        if self.evidence_sink is None:
            return
        for rec in records:
            self.evidence_sink(rec, principal)

    @staticmethod
    def _sanitize_record(rec: SourceRecord) -> SourceRecord:
        """Neutralize prompt-injection directives in untrusted web text and title without executing them."""
        clean_title, title_flags = sanitize_untrusted_web_text(rec.title)
        clean_text = rec.raw_text_sanitized
        text_flags: tuple[str, ...] = ()
        if clean_text is not None:
            clean_text, text_flags = sanitize_untrusted_web_text(clean_text)
        all_flags = tuple(dict.fromkeys((*title_flags, *text_flags)))
        if not all_flags:
            return rec
        new_attrs = dict(rec.attributes)
        new_attrs["untrusted_injection_directives_stripped"] = list(all_flags)
        return rec.model_copy(
            update={
                "title": (clean_title.strip() or rec.listing_id)[:1024],
                "raw_text_sanitized": clean_text[:4096] if clean_text is not None else None,
                "attributes": new_attrs,
            }
        )

    def _adapt_fetch_payload(
        self,
        payload: Mapping[str, Any],
        *,
        slot: DiscoverySlot,
        principal: Principal,
        fallback_title: str | None = None,
    ) -> SourceRecord:
        raw_attrs = dict(payload.get("attributes") or {}) if isinstance(payload.get("attributes"), Mapping) else {}
        if slot.category and "category" not in raw_attrs:
            raw_attrs["category"] = slot.category
        raw_attrs.setdefault("query", slot.query[:200])
        if payload.get("category") and isinstance(payload.get("category"), str):
            raw_attrs["category"] = str(payload["category"])

        price_text_raw = payload.get("priceText", payload.get("price_text"))
        currency_raw = payload.get("currency")
        rec = from_web_fetch(
            payload,
            principal=principal,
            source_id=slot.provider_id,
            listing_id=str(payload["listingId"]) if payload.get("listingId") else None,
            entity_kind=slot.entity_kind,
            title=str(payload.get("title") or fallback_title or "") or None,
            attributes=raw_attrs,
            currency=str(currency_raw) if currency_raw is not None else None,
            price_text=str(price_text_raw) if price_text_raw is not None else None,
            condition=_normalize_condition_str(payload.get("condition")),
        )
        updates: dict[str, Any] = {
            "region": slot.region,
            "price_role": _normalize_price_role(payload.get("priceRole", payload.get("price_role"))),
            "provenance": "VERIFIED_ACQUISITION" if rec.acquisition_outcome == "SUCCESS" else "USER_PROVIDED",
        }
        if isinstance(payload.get("stockAvailable"), bool):
            updates["stock_available"] = payload["stockAvailable"]
        elif isinstance(payload.get("stock_available"), bool):
            updates["stock_available"] = payload["stock_available"]
        if isinstance(payload.get("conditionVerified"), bool):
            updates["condition_verified"] = payload["conditionVerified"]
        if payload.get("validUntil") is not None:
            updates["valid_until"] = ensure_utc(payload.get("validUntil"), field_name="validUntil")
        if payload.get("sourcePublishedAt") is not None:
            updates["source_published_at"] = ensure_utc(
                payload.get("sourcePublishedAt"), field_name="sourcePublishedAt"
            )
        if rec.acquisition_outcome == "HTTP_429":
            self.rate_limited_events.append({"providerId": slot.provider_id, "url": payload.get("finalUrl")})
        return self._sanitize_record(rec.model_copy(update=updates))

    def fetch_slot(self, slot: DiscoverySlot, *, principal: Principal, max_items: int) -> list[SourceRecord]:
        """Fetch candidates from authorized live ports with fail-closed provider/domain/budget enforcement."""
        _principal_tok = _RADAR_ACTIVE_PRINCIPAL.set(principal)
        try:
            return self._fetch_slot_inner(slot, principal=principal, max_items=max_items)
        finally:
            _RADAR_ACTIVE_PRINCIPAL.reset(_principal_tok)

    def _fetch_slot_inner(self, slot: DiscoverySlot, *, principal: Principal, max_items: int) -> list[SourceRecord]:
        self._assert_provider_allowed(slot)
        out: list[SourceRecord] = []

        # 1. Optional CAMP-F read-only connector provider port (exact provider_id match, no silent reroute).
        if self.connector_provider_port is not None:
            port_provider = str(getattr(self.connector_provider_port, "provider_id", "")).strip().lower()
            if port_provider and port_provider == slot.provider_id.strip().lower():
                if self.connector_quota_port is not None:
                    quota_res = self.connector_quota_port.check_and_consume(
                        principal=principal,
                        provider_id=slot.provider_id,
                        operation="connector_discover",
                        estimated_units=1,
                    )
                    if isinstance(quota_res, Mapping) and quota_res.get("allowed") is False:
                        raise IntelligenceError(
                            "CONNECTOR_QUOTA_EXCEEDED",
                            f"connector quota denied for {slot.provider_id}: {quota_res.get('reason', 'quota_exceeded')}",
                            http_status=429,
                        )
                elif self.require_connector_quota_port:
                    raise IntelligenceError(
                        "INTERNAL_DEPENDENCY_PENDING",
                        f"CAMP-F ConnectorQuotaPort is not configured for live connector '{slot.provider_id}'",
                        http_status=503,
                    )
                reservation = self._reserve_before_call(
                    self.default_search_cost_micro_usd,
                    principal=principal,
                    provider_id=slot.provider_id,
                    op="connector_discover",
                )
                try:
                    discover_fn = getattr(self.connector_provider_port, "discover_candidates", None)
                    if callable(discover_fn):
                        raw_recs = discover_fn(slot=slot, principal=principal, max_items=max_items)
                    else:
                        raw_recs = self.connector_provider_port.fetch_slot(
                            slot, principal=principal, max_items=max_items
                        )
                except Exception:
                    # Unknown spend on failed/interrupted connector call: hold conservatively.
                    self._settle_call_cost(
                        None,
                        principal=principal,
                        reservation=reservation,
                        default_cost=self.default_search_cost_micro_usd,
                        provider_id=slot.provider_id,
                        op="connector_discover",
                        unknown_spend=True,
                    )
                    raise
                self._settle_call_cost(
                    None,
                    principal=principal,
                    reservation=reservation,
                    default_cost=self.default_search_cost_micro_usd,
                    provider_id=slot.provider_id,
                    op="connector_discover",
                )
                for rec in list(raw_recs)[:max_items]:
                    rec.assert_principal(principal)
                    out.append(self._sanitize_record(rec))
                self._persist_evidence(out, principal)
                return out

        # 2. Direct URL fetch when slot.query is an http/https URL (or non-http scheme URL attempt).
        q_stripped = slot.query.strip()
        if "://" in q_stripped:
            if not self._is_domain_allowed(q_stripped):
                self.denied_events.append(
                    {"providerId": slot.provider_id, "url": q_stripped, "reason": "DOMAIN_NOT_ALLOWED"}
                )
                raise IntelligenceError(
                    "DOMAIN_NOT_ALLOWED",
                    f"target URL domain or scheme is not allowed: {q_stripped}",
                    http_status=403,
                )
            if self.fetch_fn is None:
                raise IntelligenceError(
                    "RADAR_COMPOSITION_UNWIRED",
                    "fetch_fn is not configured for LiveToolGatewayRadarAdapter",
                    http_status=503,
                )
            reservation = self._reserve_before_call(
                self.default_fetch_cost_micro_usd,
                principal=principal,
                provider_id=slot.provider_id,
                op="web_fetch",
            )
            try:
                payload = self.fetch_fn(q_stripped, slot.provider_id)
            except Exception:
                self._settle_call_cost(
                    None,
                    principal=principal,
                    reservation=reservation,
                    default_cost=self.default_fetch_cost_micro_usd,
                    provider_id=slot.provider_id,
                    op="web_fetch",
                    unknown_spend=True,
                )
                raise
            self._settle_call_cost(
                payload,
                principal=principal,
                reservation=reservation,
                default_cost=self.default_fetch_cost_micro_usd,
                provider_id=slot.provider_id,
                op="web_fetch",
            )
            self._validate_final_url(payload, requested_url=q_stripped, provider_id=slot.provider_id)
            rec = self._adapt_fetch_payload(payload, slot=slot, principal=principal)
            self._persist_evidence((rec,), principal)
            return [rec]

        # 3. Authorized SearchRouter call + optional safe HTTP/WEX extraction on allowed-domain result URLs.
        if self.search_fn is None:
            raise IntelligenceError(
                "RADAR_COMPOSITION_UNWIRED",
                "search_fn is not configured for LiveToolGatewayRadarAdapter",
                http_status=503,
            )
        search_reservation = self._reserve_before_call(
            self.default_search_cost_micro_usd,
            principal=principal,
            provider_id=slot.provider_id,
            op="search",
        )
        try:
            search_payload = self.search_fn(slot.query, slot.provider_id, slot.region, max_items)
        except Exception:
            self._settle_call_cost(
                None,
                principal=principal,
                reservation=search_reservation,
                default_cost=self.default_search_cost_micro_usd,
                provider_id=slot.provider_id,
                op="search",
                unknown_spend=True,
            )
            raise
        self._settle_call_cost(
            search_payload,
            principal=principal,
            reservation=search_reservation,
            default_cost=self.default_search_cost_micro_usd,
            provider_id=slot.provider_id,
            op="search",
        )
        if int(search_payload.get("status") or 200) == 429 or search_payload.get("rateLimited") is True:
            self.rate_limited_events.append({"providerId": slot.provider_id, "query": slot.query})

        results = search_payload.get("results")
        if isinstance(results, list) and results:
            allowed_results: list[Mapping[str, Any]] = []
            for item in results[: max(1, min(max_items, 50))]:
                if not isinstance(item, Mapping):
                    continue
                url = str(item.get("url") or "").strip()
                if url and not self._is_domain_allowed(url):
                    self.denied_events.append(
                        {"providerId": slot.provider_id, "url": url, "reason": "DOMAIN_NOT_ALLOWED"}
                    )
                    continue
                allowed_results.append(item)

            if not allowed_results:
                # All returned URLs were on disallowed domains — fail closed without silent reroute.
                raise IntelligenceError(
                    "DOMAIN_NOT_ALLOWED",
                    f"all search results for query '{slot.query}' were on disallowed domains",
                    http_status=403,
                )

            if self.fetch_fn is not None and self.auto_fetch_search_urls:
                for item in allowed_results:
                    if len(out) >= max_items:
                        break
                    url = str(item.get("url") or "").strip()
                    if not url:
                        continue
                    fetch_reservation = self._reserve_before_call(
                        self.default_fetch_cost_micro_usd,
                        principal=principal,
                        provider_id=slot.provider_id,
                        op="web_fetch",
                    )
                    try:
                        fetch_payload = self.fetch_fn(url, slot.provider_id)
                    except Exception:
                        self._settle_call_cost(
                            None,
                            principal=principal,
                            reservation=fetch_reservation,
                            default_cost=self.default_fetch_cost_micro_usd,
                            provider_id=slot.provider_id,
                            op="web_fetch",
                            unknown_spend=True,
                        )
                        raise
                    self._settle_call_cost(
                        fetch_payload,
                        principal=principal,
                        reservation=fetch_reservation,
                        default_cost=self.default_fetch_cost_micro_usd,
                        provider_id=slot.provider_id,
                        op="web_fetch",
                    )
                    self._validate_final_url(fetch_payload, requested_url=url, provider_id=slot.provider_id)
                    out.append(
                        self._adapt_fetch_payload(
                            fetch_payload,
                            slot=slot,
                            principal=principal,
                            fallback_title=str(item.get("title") or "") or None,
                        )
                    )
                if out:
                    final_out = out[:max_items]
                    self._persist_evidence(final_out, principal)
                    return final_out

            filtered_payload = dict(search_payload)
            filtered_payload["results"] = allowed_results
            recs = from_search_results(
                filtered_payload,
                principal=principal,
                query=slot.query,
                entity_kind=slot.entity_kind,
                max_items=max_items,
            )
            sanitized = [
                self._sanitize_record(
                    r.model_copy(
                        update={
                            "source_id": slot.provider_id,
                            "region": slot.region,
                            "attributes": {**r.attributes, "category": slot.category},
                        }
                    )
                )
                for r in recs
            ][:max_items]
            self._persist_evidence(sanitized, principal)
            return sanitized

        # Fallback for text-only search payload (no URL list)
        recs = from_search_results(
            search_payload,
            principal=principal,
            query=slot.query,
            entity_kind=slot.entity_kind,
            max_items=max_items,
        )
        sanitized_fallback = [self._sanitize_record(r) for r in recs][:max_items]
        self._persist_evidence(sanitized_fallback, principal)
        return sanitized_fallback


def _run_coro_sync(coro: Any) -> Any:
    return asyncio.run(coro)


def _wrap_search_router(search_router: Any) -> tuple[SearchGatewayFn, bool]:
    """Adapt a SearchRouterExecutor / UnifiedSearchRouter / SearchRouter into a synchronous SearchGatewayFn.

    Returns (search_fn, credentials_missing).
    """
    inner_router = getattr(search_router, "router", search_router)
    providers = getattr(inner_router, "providers", None)
    if providers is None:
        providers = getattr(inner_router, "_providers", None)
    credentials_missing = providers is not None and len(providers) == 0

    def _search(query: str, provider_id: str, region: str, max_results: int) -> Mapping[str, Any]:
        if credentials_missing:
            raise IntelligenceError(
                "RADAR_PROVIDER_CREDENTIALS_MISSING",
                "search router has no configured external providers/credentials",
                http_status=503,
            )
        execute_fn = getattr(search_router, "execute", None)
        if callable(execute_fn):
            eff_key = sha256_hex(f"radar-search|{provider_id}|{region}|{query}|{max_results}")
            res = execute_fn(
                eff_key,
                {"query": query, "region": region, "result_count": max_results},
                None,
            )
            if asyncio.iscoroutine(res):
                res = _run_coro_sync(res)
            return res if isinstance(res, Mapping) else {"results": []}
        search_fn = getattr(inner_router, "search", None)
        if callable(search_fn):
            res = search_fn(query=query, region=region, result_count=max_results)
            if asyncio.iscoroutine(res):
                res = _run_coro_sync(res)
            return res if isinstance(res, Mapping) else {"results": []}
        raise IntelligenceError(
            "RADAR_COMPOSITION_UNWIRED",
            "search_router does not implement execute() or search()",
            http_status=503,
        )

    return _search, credentials_missing


def build_production_radar_adapter(
    *,
    search_router: Any | None = None,
    search_fn: SearchGatewayFn | None = None,
    fetch_fn: FetchGatewayFn | None = None,
    web_fetch_executor: Any | None = None,
    permit_issuer: Callable[[str], str] | None = None,
    evidence_store: Any | None = None,
    evidence_sink: EvidenceSinkFn | None = None,
    connector_provider_port: Any | None = None,
    connector_quota_port: ConnectorQuotaPort | None = None,
    budget_authority: RadarBudgetAuthority | None = None,
    cost_recorder: CostRecorderFn | None = None,
    allowed_providers: Sequence[str] | frozenset[str] = frozenset(),
    allowed_domains: Sequence[str] | frozenset[str] = frozenset(),
    budget_micro_usd: int | None = None,
    max_requests: int | None = None,
    default_search_cost_micro_usd: int = 1_000,
    default_fetch_cost_micro_usd: int = 500,
    auto_fetch_search_urls: bool = True,
    allow_local_fixture: bool = False,
    credentials_configured: bool | None = None,
    require_server_allowlist: bool = False,
    require_connector_quota_port: bool = True,
    timeout_s: float = 10.0,
) -> LiveToolGatewayRadarAdapter:
    """Canonical production factory composing SearchRouter + safe Web Fetch + Canonical Evidence persistence.

    - Never enables local/loopback fixture fetching by default (`allow_local_fixture=False`).
    - Distinguishes RADAR_COMPOSITION_UNWIRED vs RADAR_PROVIDER_CREDENTIALS_MISSING vs
      RADAR_SERVER_ALLOWLIST_UNCONFIGURED.
    - Persists fetched SourceRecords to `evidence_store` (IntelligenceStore.upsert_source_record) or `evidence_sink`.
    """
    norm_providers = frozenset(p.strip().lower() for p in allowed_providers if p.strip())
    norm_domains = frozenset(d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())
    server_allowlist_ok = bool(norm_providers and norm_domains)
    if require_server_allowlist and not server_allowlist_ok:
        raise IntelligenceError(
            "RADAR_SERVER_ALLOWLIST_UNCONFIGURED",
            "server-side radar allowed_providers and allowed_domains must both be configured",
            http_status=503,
        )

    resolved_search_fn: SearchGatewayFn | None = search_fn
    router_creds_missing = False
    if resolved_search_fn is None and search_router is not None:
        resolved_search_fn, router_creds_missing = _wrap_search_router(search_router)

    uses_safe_http_fetch = False
    resolved_fetch_fn: FetchGatewayFn | None = fetch_fn
    if resolved_fetch_fn is None and web_fetch_executor is not None:
        exec_fn = getattr(web_fetch_executor, "execute", None)
        if callable(exec_fn):

            def _exec_fetch(url: str, provider_id: str) -> Mapping[str, Any]:
                validated = validate_radar_url(
                    url,
                    allowed_domains=norm_domains,
                    allow_local_fixture=allow_local_fixture,
                    resolve_dns=not allow_local_fixture,
                )
                if permit_issuer is None:
                    raise IntelligenceError(
                        "EGRESS_PERMIT_REQUIRED",
                        "Sentinel egress permit issuer is required for Radar web fetch (W3-C-01)",
                        http_status=403,
                    )
                permit = permit_issuer(validated)
                if not permit or not str(permit).strip():
                    raise IntelligenceError(
                        "EGRESS_PERMIT_REQUIRED",
                        "Sentinel egress permit is required for Radar web fetch (W3-C-01)",
                        http_status=403,
                    )
                eff_key = sha256_hex(f"radar-fetch|{provider_id}|{validated}")
                res = exec_fn(eff_key, {"url": validated}, str(permit))
                if asyncio.iscoroutine(res):
                    res = _run_coro_sync(res)
                out = dict(res) if isinstance(res, Mapping) else {}
                final_url = str(out.get("finalUrl") or out.get("url") or validated)
                validate_radar_url(
                    final_url,
                    allowed_domains=norm_domains,
                    allow_local_fixture=allow_local_fixture,
                    resolve_dns=not allow_local_fixture,
                )
                out.setdefault("finalUrl", final_url)
                out.setdefault("costMicroUsd", default_fetch_cost_micro_usd)
                out["egressAuthority"] = "web_fetch_gateway_sentinel"
                return out

            resolved_fetch_fn = _exec_fetch
        elif callable(web_fetch_executor):
            resolved_fetch_fn = web_fetch_executor
    elif resolved_fetch_fn is None and norm_domains and allow_local_fixture:
        resolved_fetch_fn = build_safe_http_fetch_fn(
            allowed_domains=norm_domains,
            allow_local_fixture=allow_local_fixture,
            timeout_s=timeout_s,
            default_cost_micro_usd=default_fetch_cost_micro_usd,
        )
        uses_safe_http_fetch = True

    if resolved_search_fn is None and resolved_fetch_fn is None and connector_provider_port is None:
        raise IntelligenceError(
            "RADAR_COMPOSITION_UNWIRED",
            "production radar adapter requires at least one of search_router/search_fn, web_fetch_executor/fetch_fn, or connector_provider_port",
            http_status=503,
        )

    creds_missing = (credentials_configured is False) or (credentials_configured is None and router_creds_missing)

    resolved_evidence_sink: EvidenceSinkFn | None = evidence_sink
    if resolved_evidence_sink is None and evidence_store is not None:
        upsert_fn = getattr(evidence_store, "upsert_source_record", None)
        if callable(upsert_fn):

            def _store_sink(rec: SourceRecord, principal: Principal) -> None:
                upsert_fn(principal, rec)

            resolved_evidence_sink = _store_sink

    return LiveToolGatewayRadarAdapter(
        search_fn=resolved_search_fn,
        fetch_fn=resolved_fetch_fn,
        connector_provider_port=connector_provider_port,
        connector_quota_port=connector_quota_port,
        require_connector_quota_port=require_connector_quota_port,
        allowed_providers=norm_providers,
        allowed_domains=norm_domains,
        budget_authority=budget_authority,
        cost_recorder=cost_recorder,
        evidence_sink=resolved_evidence_sink,
        budget_micro_usd=budget_micro_usd,
        max_requests=max_requests,
        default_search_cost_micro_usd=default_search_cost_micro_usd,
        default_fetch_cost_micro_usd=default_fetch_cost_micro_usd,
        auto_fetch_search_urls=auto_fetch_search_urls,
        allow_local_fixture=allow_local_fixture,
        provider_credentials_missing=creds_missing,
        server_allowlist_configured=server_allowlist_ok,
        _uses_safe_http_fetch=uses_safe_http_fetch,
        _safe_http_timeout_s=timeout_s,
    )


@dataclass(frozen=True, slots=True)
class RadarCandidateEntry:
    candidate_key: str
    slot_key: str
    record_key: str
    source_id: str
    title: str
    entity_kind: EntityKind
    stage: Literal["VERIFIED", "NEEDS_REVIEW", "EXCLUDED"]
    exclusion_reason: str | None
    decision_risk: dict[str, Any] | None
    evidence_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidateKey": self.candidate_key,
            "slotKey": self.slot_key,
            "recordKey": self.record_key,
            "sourceId": self.source_id,
            "title": self.title,
            "entityKind": self.entity_kind,
            "stage": self.stage,
            "exclusionReason": self.exclusion_reason,
            "decisionRisk": self.decision_risk,
            "evidenceId": self.evidence_id,
        }


@dataclass(frozen=True, slots=True)
class DiscoveryOutcome:
    plan_id: str
    goal_revision: int
    status: DiscoveryStatus
    seen_candidates: int
    unique_candidates: int
    verified_opportunities: tuple[RadarCandidateEntry, ...]
    needs_review: tuple[RadarCandidateEntry, ...]
    excluded_candidates: tuple[RadarCandidateEntry, ...]
    explored_slots: tuple[str, ...]
    unexplored_slots: tuple[dict[str, str], ...]
    coverage_ratio: float
    bias_warnings: tuple[str, ...]
    auto_purchase_executed: Literal[False]
    auto_notify_executed: Literal[False]
    auto_watch_registered: Literal[False]
    computed_at: datetime
    population_known: bool = False
    coverage_disclosure: str = ""
    actual_cost_micro_usd: int = 0
    held_unknown_cost_micro_usd: int = 0
    freshness_warnings: tuple[str, ...] = ()
    contradiction_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "planId": self.plan_id,
            "goalRevision": self.goal_revision,
            "status": self.status,
            "seenCandidates": self.seen_candidates,
            "uniqueCandidates": self.unique_candidates,
            "verifiedOpportunities": [c.to_dict() for c in self.verified_opportunities],
            "needsReview": [c.to_dict() for c in self.needs_review],
            "excludedCandidates": [c.to_dict() for c in self.excluded_candidates],
            "exploredSlots": list(self.explored_slots),
            "unexploredSlots": list(self.unexplored_slots),
            "coverageRatio": self.coverage_ratio,
            "biasWarnings": list(self.bias_warnings),
            "populationKnown": self.population_known,
            "coverageDisclosure": self.coverage_disclosure,
            "actualCostMicroUsd": self.actual_cost_micro_usd,
            "heldUnknownCostMicroUsd": self.held_unknown_cost_micro_usd,
            "freshnessWarnings": list(self.freshness_warnings),
            "contradictionWarnings": list(self.contradiction_warnings),
            "autoPurchaseExecuted": self.auto_purchase_executed,
            "autoNotifyExecuted": self.auto_notify_executed,
            "autoWatchRegistered": self.auto_watch_registered,
            "computedAt": self.computed_at.isoformat(),
        }


def _build_coverage_disclosure(
    *,
    explored_count: int,
    total_slots: int,
    unexplored: Sequence[Mapping[str, str]],
    population_known: bool,
    explored_providers: set[str],
) -> str:
    if population_known:
        base = (
            f"Searched {explored_count}/{total_slots} planned slots across {len(explored_providers)} "
            f"provider(s) within an explicitly bounded finite catalog."
        )
    else:
        base = (
            f"Market population is unknown (not an exhaustive market search): searched "
            f"{explored_count}/{total_slots} planned slots across {len(explored_providers)} provider(s)."
        )
    if unexplored:
        reasons = sorted({str(u.get("reason") or "UNEXPLORED") for u in unexplored})
        base += f" Unexplored slots ({len(unexplored)}): {', '.join(reasons)}."
    return base


def _is_record_stale(rec: SourceRecord, *, eval_now: datetime, max_quote_age_seconds: int) -> str | None:
    if rec.valid_until is not None and rec.valid_until < eval_now:
        return f"EXPIRED_QUOTE:{rec.record_key()}"
    if rec.evidence_ref.valid_until is not None and rec.evidence_ref.valid_until < eval_now:
        return f"EXPIRED_EVIDENCE:{rec.record_key()}"
    ref_ts = rec.observed_at or rec.fetched_at
    age_s = (eval_now - ref_ts).total_seconds()
    if age_s > max_quote_age_seconds:
        return f"STALE_QUOTE_AGE:{rec.record_key()}:{int(age_s)}s"
    return None


def _detect_cross_source_contradictions(
    records: Sequence[SourceRecord],
    *,
    policy: ResolutionPolicy,
) -> tuple[str, ...]:
    warnings: list[str] = []
    # Bound pairwise comparison to first 40 unique records for deterministic O(1) latency.
    bounded = list(records[:40])
    for i in range(len(bounded)):
        for j in range(i + 1, len(bounded)):
            left, right = bounded[i], bounded[j]
            if left.entity_kind != right.entity_kind:
                continue
            cmp = compare_records(left, right, policy=policy)
            if cmp.decision != "MATCH":
                continue
            if (
                left.source_id == right.source_id
                and left.listing_id != right.listing_id
                and left.evidence_ref.source_url_sanitized
                and left.evidence_ref.source_url_sanitized == right.evidence_ref.source_url_sanitized
            ):
                warnings.append(f"DUPLICATE_LISTING:{left.source_id}:{left.listing_id}_vs_{right.listing_id}")
            if (
                left.source_id != right.source_id
                and left.price_minor is not None
                and right.price_minor is not None
                and left.currency == right.currency
                and left.price_role == right.price_role
                and left.condition == right.condition
            ):
                hi = max(abs(left.price_minor), abs(right.price_minor))
                lo = min(abs(left.price_minor), abs(right.price_minor))
                if hi > 0 and ((hi - lo) / hi) >= 0.20:
                    warnings.append(
                        f"PRICE_CONTRADICTION:{left.source_id}({left.price_minor})"
                        f"_vs_{right.source_id}({right.price_minor})"
                    )
            if (
                left.source_id != right.source_id
                and left.stock_available is not None
                and right.stock_available is not None
                and left.stock_available != right.stock_available
            ):
                warnings.append(
                    f"STOCK_CONTRADICTION:{left.source_id}({left.stock_available})"
                    f"_vs_{right.source_id}({right.stock_available})"
                )
    return tuple(dict.fromkeys(warnings))


def execute_discovery_plan(
    plan: DiscoveryPlan,
    *,
    principal: Principal,
    adapter: RadarProviderAdapter,
    reference_records: Sequence[SourceRecord] = (),
    resolution_policy: ResolutionPolicy | None = None,
    cancelled: bool = False,
    current_goal_revision: int | None = None,
    population_known: bool = False,
    max_quote_age_seconds: int = 86_400,
    now: datetime | None = None,
) -> DiscoveryOutcome:
    """Execute a bounded DiscoveryPlan against admitted slots with strict identity & condition gating."""
    if (plan.tenant_id, plan.owner_user_id, plan.workspace_id) != principal.scope_key():
        raise IntelligenceError("CROSS_OWNER_DENIED", "discovery plan belongs to another owner", http_status=404)
    for ref in reference_records:
        ref.assert_principal(principal)

    eval_now = ensure_utc(now, field_name="now") or datetime.now(UTC)
    cost_before = int(getattr(adapter, "total_cost_micro_usd", 0) or 0)
    held_before = int(getattr(adapter, "held_unknown_cost_micro_usd", 0) or 0)

    explored: list[str] = []
    explored_providers: set[str] = set()
    unexplored: list[dict[str, str]] = []
    seen_candidates = 0
    unique_map: dict[str, tuple[str, SourceRecord]] = {}
    excluded: list[RadarCandidateEntry] = []
    bias_warnings: list[str] = []
    freshness_warnings: list[str] = []

    if cancelled or (current_goal_revision is not None and current_goal_revision != plan.goal_revision):
        unexplored_cancel = tuple(
            {
                "slotKey": s.slot_key(plan.tenant_id, plan.plan_id, plan.strategy_version),
                "reason": "CANCELLED_OR_STALE_GOAL",
            }
            for s in plan.slots
        )
        return DiscoveryOutcome(
            plan_id=plan.plan_id,
            goal_revision=plan.goal_revision,
            status="CANCELLED",
            seen_candidates=0,
            unique_candidates=0,
            verified_opportunities=(),
            needs_review=(),
            excluded_candidates=(),
            explored_slots=(),
            unexplored_slots=unexplored_cancel,
            coverage_ratio=0.0,
            bias_warnings=("CANCELLED_BEFORE_DISPATCH",),
            auto_purchase_executed=False,
            auto_notify_executed=False,
            auto_watch_registered=False,
            computed_at=eval_now,
            population_known=population_known,
            coverage_disclosure=_build_coverage_disclosure(
                explored_count=0,
                total_slots=len(plan.slots),
                unexplored=unexplored_cancel,
                population_known=population_known,
                explored_providers=set(),
            ),
            actual_cost_micro_usd=0,
        )

    requests_used = 0
    exploration_used = 0
    exhausted = False
    partial = False
    had_rate_limit = False
    had_provider_denial = False

    excluded_sources = {s.lower() for s in plan.excluded_sources}
    excluded_cats = {c.lower() for c in plan.excluded_categories}

    for slot in plan.slots:
        skey = slot.slot_key(plan.tenant_id, plan.plan_id, plan.strategy_version)
        if eval_now > plan.deadline_at:
            unexplored.append({"slotKey": skey, "reason": "DEADLINE_EXCEEDED"})
            exhausted = True
            continue
        if requests_used >= plan.max_requests:
            unexplored.append({"slotKey": skey, "reason": "MAX_REQUESTS_REACHED"})
            exhausted = True
            continue
        if len(unique_map) >= plan.max_candidates:
            unexplored.append({"slotKey": skey, "reason": "MAX_CANDIDATES_REACHED"})
            exhausted = True
            continue
        if slot.is_exploration and exploration_used >= plan.max_exploration_slots:
            unexplored.append({"slotKey": skey, "reason": "MAX_EXPLORATION_SLOTS_REACHED"})
            partial = True
            continue
        if slot.provider_id.lower() in excluded_sources:
            unexplored.append({"slotKey": skey, "reason": "SOURCE_EXCLUDED_BY_USER"})
            partial = True
            continue
        if slot.category.lower() in excluded_cats:
            unexplored.append({"slotKey": skey, "reason": "CATEGORY_EXCLUDED_BY_USER"})
            partial = True
            continue
        if slot.entity_kind not in plan.target_classes:
            unexplored.append({"slotKey": skey, "reason": "CLASS_OUTSIDE_GOAL"})
            partial = True
            continue
        if slot.admission != "ALLOWED":
            unexplored.append({"slotKey": skey, "reason": f"PROVIDER_NOT_ENTITLED:{slot.admission}"})
            partial = True
            had_provider_denial = True
            continue

        remaining_cap = plan.max_candidates - len(unique_map)
        try:
            fetched = adapter.fetch_slot(slot, principal=principal, max_items=max(1, remaining_cap))
        except IntelligenceError as exc:
            if exc.code in {"PROVIDER_NOT_ALLOWED", "DOMAIN_NOT_ALLOWED"}:
                unexplored.append({"slotKey": skey, "reason": f"ADAPTER_DENIED:{exc.code}"})
                partial = True
                had_provider_denial = True
                continue
            if exc.code in {"BUDGET_EXCEEDED", "MAX_REQUESTS_EXCEEDED"}:
                unexplored.append({"slotKey": skey, "reason": exc.code})
                exhausted = True
                continue
            raise

        requests_used += 1
        if slot.is_exploration:
            exploration_used += 1
        explored.append(skey)
        explored_providers.add(slot.provider_id.lower())

        for rec in fetched:
            seen_candidates += 1
            rec.assert_principal(principal)
            if rec.acquisition_outcome == "HTTP_429":
                had_rate_limit = True
            elif rec.acquisition_outcome == "HTTP_403":
                had_provider_denial = True

            rec_cat = str(rec.attributes.get("category") or "").strip().lower()
            if rec.source_id.lower() in excluded_sources:
                ckey = sha256_hex(f"{plan.tenant_id}|{rec.record_key()}")
                excluded.append(
                    RadarCandidateEntry(
                        candidate_key=ckey,
                        slot_key=skey,
                        record_key=rec.record_key(),
                        source_id=rec.source_id,
                        title=rec.title,
                        entity_kind=rec.entity_kind,
                        stage="EXCLUDED",
                        exclusion_reason="EXCLUDED_SOURCE",
                        decision_risk=None,
                        evidence_id=rec.evidence_ref.evidence_id,
                    )
                )
                continue
            if rec_cat and rec_cat in excluded_cats:
                ckey = sha256_hex(f"{plan.tenant_id}|{rec.record_key()}")
                excluded.append(
                    RadarCandidateEntry(
                        candidate_key=ckey,
                        slot_key=skey,
                        record_key=rec.record_key(),
                        source_id=rec.source_id,
                        title=rec.title,
                        entity_kind=rec.entity_kind,
                        stage="EXCLUDED",
                        exclusion_reason="EXCLUDED_CATEGORY",
                        decision_risk=None,
                        evidence_id=rec.evidence_ref.evidence_id,
                    )
                )
                continue
            ckey = sha256_hex(f"{plan.tenant_id}|{rec.record_key()}")
            if ckey not in unique_map and len(unique_map) < plan.max_candidates:
                unique_map[ckey] = (skey, rec)

    if unexplored:
        bias_warnings.append("PARTIAL_UNEXPLORED_FRONTIER_PRESENT")
    if exploration_used == 0 and any(s.is_exploration for s in plan.slots):
        bias_warnings.append("NO_EXPLORATION_SLOTS_EXECUTED")
    if had_rate_limit or getattr(adapter, "rate_limited_events", None):
        bias_warnings.append("PROVIDER_RATE_LIMITED")
    if had_provider_denial:
        bias_warnings.append("PROVIDER_OR_DOMAIN_DENIED")
    if not population_known:
        bias_warnings.append("POPULATION_UNKNOWN_PARTIAL_MARKET_COVERAGE")
        if len(explored_providers) <= 1 and explored:
            bias_warnings.append("NARROW_SINGLE_PROVIDER_COVERAGE")

    verified: list[RadarCandidateEntry] = []
    needs_review: list[RadarCandidateEntry] = []
    pol = resolution_policy or ResolutionPolicy()

    contradiction_warnings = _detect_cross_source_contradictions(
        [rec for _skey, rec in unique_map.values()],
        policy=pol,
    )

    for ckey, (skey, cand_rec) in unique_map.items():
        if cand_rec.acquisition_outcome != "SUCCESS":
            excluded.append(
                RadarCandidateEntry(
                    candidate_key=ckey,
                    slot_key=skey,
                    record_key=cand_rec.record_key(),
                    source_id=cand_rec.source_id,
                    title=cand_rec.title,
                    entity_kind=cand_rec.entity_kind,
                    stage="EXCLUDED",
                    exclusion_reason=f"ACQUISITION_FAILED:{cand_rec.acquisition_outcome}",
                    decision_risk=None,
                    evidence_id=cand_rec.evidence_ref.evidence_id,
                )
            )
            continue

        stale_reason = _is_record_stale(cand_rec, eval_now=eval_now, max_quote_age_seconds=max_quote_age_seconds)
        if stale_reason is not None:
            freshness_warnings.append(stale_reason)

        if not reference_records:
            # No reference sell/catalog record to compare against; candidate remains NEEDS_REVIEW (not verified profit!).
            needs_review.append(
                RadarCandidateEntry(
                    candidate_key=ckey,
                    slot_key=skey,
                    record_key=cand_rec.record_key(),
                    source_id=cand_rec.source_id,
                    title=cand_rec.title,
                    entity_kind=cand_rec.entity_kind,
                    stage="NEEDS_REVIEW",
                    exclusion_reason=stale_reason or "NO_MATCHED_COUNTERPART_FOR_COMPARISON",
                    decision_risk=None,
                    evidence_id=cand_rec.evidence_ref.evidence_id,
                )
            )
            continue

        best_match: tuple[SourceRecord, Any] | None = None
        last_reason = "IDENTITY_UNRESOLVED"
        for ref_rec in reference_records:
            cmp = compare_records(cand_rec, ref_rec, policy=pol)
            if cmp.decision == "MATCH":
                # Price comparison ONLY when identity AND condition match!
                if cand_rec.condition != ref_rec.condition and "UNKNOWN" in (cand_rec.condition, ref_rec.condition):
                    last_reason = "CONDITION_UNVERIFIED_CANNOT_COMPARE"
                    continue
                if cand_rec.condition != ref_rec.condition:
                    last_reason = "CONDITION_MISMATCH"
                    continue
                best_match = (ref_rec, cmp)
                break
            if cmp.decision == "REJECT":
                last_reason = f"IDENTITY_REJECTED:{','.join(cmp.veto_codes)}"
            elif cmp.decision == "REVIEW":
                last_reason = f"IDENTITY_REVIEW_REQUIRED:{','.join(cmp.reasons)}"

        if best_match is None:
            if last_reason.startswith("IDENTITY_REJECTED") or last_reason == "CONDITION_MISMATCH":
                excluded.append(
                    RadarCandidateEntry(
                        candidate_key=ckey,
                        slot_key=skey,
                        record_key=cand_rec.record_key(),
                        source_id=cand_rec.source_id,
                        title=cand_rec.title,
                        entity_kind=cand_rec.entity_kind,
                        stage="EXCLUDED",
                        exclusion_reason=last_reason,
                        decision_risk=None,
                        evidence_id=cand_rec.evidence_ref.evidence_id,
                    )
                )
            else:
                needs_review.append(
                    RadarCandidateEntry(
                        candidate_key=ckey,
                        slot_key=skey,
                        record_key=cand_rec.record_key(),
                        source_id=cand_rec.source_id,
                        title=cand_rec.title,
                        entity_kind=cand_rec.entity_kind,
                        stage="NEEDS_REVIEW",
                        exclusion_reason=last_reason,
                        decision_risk=None,
                        evidence_id=cand_rec.evidence_ref.evidence_id,
                    )
                )
            continue

        ref_rec, cmp = best_match
        ref_stale = _is_record_stale(ref_rec, eval_now=eval_now, max_quote_age_seconds=max_quote_age_seconds)
        if ref_stale is not None:
            freshness_warnings.append(ref_stale)

        buy_money = cand_rec.money()
        sell_money = ref_rec.money()
        buy_confirmed = (
            stale_reason is None
            and buy_money is not None
            and cand_rec.provenance == "VERIFIED_ACQUISITION"
            and cand_rec.price_role == "purchase_offer"
        )
        sell_confirmed = (
            ref_stale is None
            and sell_money is not None
            and ref_rec.provenance == "VERIFIED_ACQUISITION"
            and ref_rec.price_role in {"buyback_quote", "net_payout"}
        )
        buy_comp = PriceComponent(
            component_id=f"buy:{ckey[:16]}",
            kind="purchase",
            direction="COST",
            amount=buy_money,
            quality="CONFIRMED" if buy_confirmed else ("ESTIMATE" if buy_money is not None else "UNKNOWN"),
            valid_until=cand_rec.valid_until,
            evidence_ref=cand_rec.evidence_ref,
        )
        sell_comp = PriceComponent(
            component_id=f"sell:{ckey[:16]}",
            kind="resale",
            direction="REVENUE",
            amount=sell_money if ref_rec.price_role in {"buyback_quote", "net_payout", "resale_estimate"} else None,
            quality="CONFIRMED"
            if sell_confirmed
            else (
                "ESTIMATE"
                if (sell_money is not None and ref_rec.price_role in {"buyback_quote", "net_payout", "resale_estimate"})
                else "UNKNOWN"
            ),
            valid_until=ref_rec.valid_until,
            evidence_ref=ref_rec.evidence_ref,
        )
        risk_res: DecisionRiskResult = evaluate_decision_risk(
            ScenarioInput(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                scenario_id=f"radar:{plan.plan_id}:{ckey[:16]}",
                target_currency=plan.target_currency,
                quantity=1,
                entity_id=f"ent:{cand_rec.entity_kind}:{cmp.pair_key[:16]}",
                entity_mapping_revision=1,
                identity_decision="MATCH",
                stock_available=cand_rec.stock_available,
                buyback_condition_verified=ref_rec.condition_verified,
                buy_components=(buy_comp,),
                sell_components=(sell_comp,),
                min_profit_minor=plan.min_profit_minor,
                evaluated_at=eval_now,
            ),
            principal=principal,
            now=eval_now,
        )
        if (
            stale_reason is None
            and ref_stale is None
            and risk_res.status == "ELIGIBLE"
            and risk_res.quality == "CONFIRMED"
        ):
            verified.append(
                RadarCandidateEntry(
                    candidate_key=ckey,
                    slot_key=skey,
                    record_key=cand_rec.record_key(),
                    source_id=cand_rec.source_id,
                    title=cand_rec.title,
                    entity_kind=cand_rec.entity_kind,
                    stage="VERIFIED",
                    exclusion_reason=None,
                    decision_risk=risk_res.to_dict(),
                    evidence_id=cand_rec.evidence_ref.evidence_id,
                )
            )
        else:
            reason_code = stale_reason or ref_stale or f"RISK_NOT_ELIGIBLE:{risk_res.status}"
            needs_review.append(
                RadarCandidateEntry(
                    candidate_key=ckey,
                    slot_key=skey,
                    record_key=cand_rec.record_key(),
                    source_id=cand_rec.source_id,
                    title=cand_rec.title,
                    entity_kind=cand_rec.entity_kind,
                    stage="NEEDS_REVIEW",
                    exclusion_reason=reason_code,
                    decision_risk=risk_res.to_dict(),
                    evidence_id=cand_rec.evidence_ref.evidence_id,
                )
            )

    coverage_ratio = round(len(explored) / len(plan.slots), 4) if plan.slots else 0.0
    if exhausted:
        final_status: DiscoveryStatus = "EXHAUSTED"
    elif partial:
        final_status = "PARTIAL"
    elif seen_candidates == 0 and not verified and not needs_review:
        final_status = "COMPLETED_EMPTY"
    else:
        final_status = "COMPLETED"

    cost_after = int(getattr(adapter, "total_cost_micro_usd", 0) or 0)
    held_after = int(getattr(adapter, "held_unknown_cost_micro_usd", 0) or 0)
    actual_cost_micro_usd = max(0, cost_after - cost_before)
    held_unknown_cost_micro_usd = max(0, held_after - held_before)

    coverage_disclosure = _build_coverage_disclosure(
        explored_count=len(explored),
        total_slots=len(plan.slots),
        unexplored=unexplored,
        population_known=population_known,
        explored_providers=explored_providers,
    )

    return DiscoveryOutcome(
        plan_id=plan.plan_id,
        goal_revision=plan.goal_revision,
        status=final_status,
        seen_candidates=seen_candidates,
        unique_candidates=len(unique_map),
        verified_opportunities=tuple(verified),
        needs_review=tuple(needs_review),
        excluded_candidates=tuple(excluded),
        explored_slots=tuple(explored),
        unexplored_slots=tuple(unexplored),
        coverage_ratio=coverage_ratio,
        bias_warnings=tuple(dict.fromkeys(bias_warnings)),
        auto_purchase_executed=False,
        auto_notify_executed=False,
        auto_watch_registered=False,
        computed_at=eval_now,
        population_known=population_known,
        coverage_disclosure=coverage_disclosure,
        actual_cost_micro_usd=actual_cost_micro_usd,
        held_unknown_cost_micro_usd=held_unknown_cost_micro_usd,
        freshness_warnings=tuple(dict.fromkeys(freshness_warnings)),
        contradiction_warnings=contradiction_warnings,
    )
