"""Model Router, capability/consent evaluation, circuit breaker, pricing, and catalog projection for ModelGateway."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .providers import Capability


@dataclass(frozen=True, slots=True)
class Route:
    provider: str
    provider_model: str
    weight: int = 1
    revision: str = "1"
    enabled: bool = True
    capability_override: Capability | None = None
    provider_hard_cap_verified: bool = False


@dataclass(frozen=True, slots=True)
class RouteRates:
    """Optional micro-USD per 1M tokens for metered usage reporting (never fabricated when unconfigured)."""

    input_micro_usd_per_1m: int
    output_micro_usd_per_1m: int
    currency: str = "USD"
    cached_input_micro_usd_per_1m: int | None = None
    reasoning_micro_usd_per_1m: int | None = None
    observed_at: str | None = None
    source: str | None = None

    def estimate_micro_usd(
        self,
        input_tokens: int | None,
        output_tokens: int | None,
        *,
        cached_input_tokens: int | None = None,
        reasoning_tokens: int | None = None,
    ) -> int | None:
        if input_tokens is None or output_tokens is None:
            return None
        total = input_tokens * self.input_micro_usd_per_1m + output_tokens * self.output_micro_usd_per_1m
        if cached_input_tokens and self.cached_input_micro_usd_per_1m is not None:
            # Conservative metering: if cached rate is specified separately, adjust or charge cached units explicitly.
            total += max(0, cached_input_tokens) * self.cached_input_micro_usd_per_1m
        if reasoning_tokens and self.reasoning_micro_usd_per_1m is not None:
            total += max(0, reasoning_tokens) * self.reasoning_micro_usd_per_1m
        return total // 1_000_000

    def to_projection(self) -> dict[str, Any]:
        return {
            "configured": True,
            "currency": self.currency,
            "inputMicroUsdPer1M": self.input_micro_usd_per_1m,
            "outputMicroUsdPer1M": self.output_micro_usd_per_1m,
            "cachedInputMicroUsdPer1M": self.cached_input_micro_usd_per_1m,
            "reasoningMicroUsdPer1M": self.reasoning_micro_usd_per_1m,
            "observedAt": self.observed_at,
            "source": self.source,
        }


class RouteBreaker:
    """In-memory per-(provider, model, connection_id) circuit breaker to skip flapping routes before fallback exhaustion."""

    def __init__(self, *, threshold: int = 3, cooldown_s: float = 30.0) -> None:
        self.threshold = max(1, threshold)
        self.cooldown_s = max(0.1, cooldown_s)
        self._failures: dict[tuple[str, str, str | None], int] = {}
        self._open_until: dict[tuple[str, str, str | None], float] = {}

    @staticmethod
    def _key(route: Route, connection_id: str | None = None) -> tuple[str, str, str | None]:
        return (route.provider, route.provider_model, connection_id)

    def is_open(self, route: Route, *, connection_id: str | None = None) -> bool:
        key = self._key(route, connection_id)
        until = self._open_until.get(key)
        if until is None:
            return False
        if time.monotonic() >= until:
            # Cooldown expired: allow half-open probe.
            self._open_until.pop(key, None)
            self._failures[key] = max(0, self.threshold - 1)
            return False
        return True

    def state(self, route: Route, *, connection_id: str | None = None) -> str:
        return "open" if self.is_open(route, connection_id=connection_id) else "closed"

    def record_success(self, route: Route, *, connection_id: str | None = None) -> None:
        key = self._key(route, connection_id)
        self._failures.pop(key, None)
        self._open_until.pop(key, None)

    def record_failure(self, route: Route, *, connection_id: str | None = None) -> None:
        key = self._key(route, connection_id)
        count = self._failures.get(key, 0) + 1
        self._failures[key] = count
        if count >= self.threshold:
            self._open_until[key] = time.monotonic() + self.cooldown_s


def select_ordered_routes(
    usable_routes: list[Route],
    breaker: RouteBreaker,
    *,
    connection_id: str | None = None,
) -> list[Route]:
    """Order routes with closed circuit breakers before open ones, weighted descending within each tier."""
    closed = sorted(
        (r for r in usable_routes if not breaker.is_open(r, connection_id=connection_id)),
        key=lambda r: -max(1, r.weight),
    )
    if closed:
        return closed
    open_routes = sorted(usable_routes, key=lambda r: -max(1, r.weight))
    return open_routes[:1]


def resolve_route_capability(route: Route, provider: Any) -> Capability:
    if route.capability_override is not None:
        return route.capability_override
    return provider.capability(route.provider_model)  # type: ignore[no-any-return]


_VERIFIED_CAPABILITY_STATUSES: frozenset[str] = frozenset({"VERIFIED", "VERIFIED_PROBE", "VERIFIED_FIXTURE"})


def is_capability_verified(cap: Capability) -> bool:
    """Return True only when a Capability is explicitly verified via allowlisted status and provenance."""
    status = (cap.verification_status or "").strip().upper()
    if not bool(cap.verified) or status not in _VERIFIED_CAPABILITY_STATUSES:
        return False
    return not (status != "VERIFIED_FIXTURE" and not (cap.observed_at or "").strip())


def capability_provenance_summary(cap: Capability) -> dict[str, Any]:
    """Return a structured provenance and verification summary for a Capability record."""
    return {
        "provider": cap.provider,
        "externalRecipient": cap.external_recipient,
        "verified": cap.verified,
        "verificationStatus": cap.verification_status,
        "isVerified": is_capability_verified(cap),
        "observedAt": cap.observed_at,
        "source": cap.source,
        "version": cap.version,
        "costState": cap.cost_state,
    }


def route_rejection_reason(
    route: Route,
    providers: dict[str, Any],
    consent: set[tuple[str, str]],
    *,
    tenant_id: str,
    requires_tools: bool,
    context_chars: int,
    requires_structured_output: bool = False,
    requires_image: bool = False,
    requires_reasoning: bool = False,
    requires_streaming: bool = False,
    requested_max_output_tokens: int | None = None,
    route_rate: RouteRates | None = None,
    require_known_rates: bool = False,
    require_provider_hard_cap: bool = False,
    require_verified_capability: bool = False,
) -> str | None:
    """Verify route enablement, capabilities, verification provenance, context/output bounds, consent, and rate requirements."""
    if not route.enabled:
        return "MODEL_DISABLED"
    provider = providers.get(route.provider)
    if provider is None:
        return "MODEL_POLICY"
    cap = resolve_route_capability(route, provider)
    if require_verified_capability and not is_capability_verified(cap):
        return "CAPABILITY_UNVERIFIED"
    if requires_tools and not cap.tools:
        return "CAPABILITY"
    if requires_structured_output and not cap.structured_output:
        return "CAPABILITY"
    if requires_image and not cap.image:
        return "CAPABILITY"
    if requires_reasoning and not cap.reasoning:
        return "CAPABILITY"
    if requires_streaming and not cap.streaming:
        return "CAPABILITY"
    if requested_max_output_tokens is not None and requested_max_output_tokens > cap.max_output_tokens:
        return "CAPABILITY"
    if context_chars > cap.max_context_chars:
        return "CONTEXT_TOO_LARGE"
    if cap.external_recipient and (tenant_id, cap.provider) not in consent and ("*", cap.provider) not in consent:
        return "RECIPIENT_CONSENT"
    if require_known_rates and cap.external_recipient and route_rate is None:
        return "PRICE_UNKNOWN"
    if require_provider_hard_cap and cap.external_recipient and not route.provider_hard_cap_verified:
        return "PROVIDER_HARD_CAP_UNVERIFIED"
    return None


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    """Non-secret operator metadata for a configured provider."""

    provider_id: str
    kind: str
    endpoint_host: str
    endpoint_scheme: str
    external_recipient: bool
    enabled: bool = True
    has_credential: bool = False
    proxy_configured: bool = False
    revision: str = "1"
    supports_models_api: bool = False

    def passive_health(self, *, profile: str) -> tuple[str, str]:
        if not self.enabled:
            return "DISABLED", "PROVIDER_DISABLED"
        if self.kind != "fake" and not self.has_credential and self.kind != "openai_compat":
            return "UNWIRED", "CREDENTIAL_MISSING"
        if self.external_recipient and profile == "production" and not self.proxy_configured:
            return "UNWIRED", "EGRESS_PROXY_REQUIRED"
        if self.kind == "fake":
            return ("DISABLED", "FAKE_DISABLED_IN_PRODUCTION") if profile == "production" else ("READY_DEV", "OK")
        return ("READY_FOR_ACTIVATION" if profile == "production" else "READY_DEV"), "OK"


@dataclass(frozen=True, slots=True)
class ModelCatalogEntry:
    """Non-secret logical model registration entry."""

    logical_model: str
    enabled: bool = True
    revision: str = "1"
    require_known_rate: bool = False
    require_provider_hard_cap: bool = False
    default_for_profiles: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ModelCatalog:
    """Immutable snapshot of registered providers, logical models, routes, and rate metadata."""

    revision: str
    providers_meta: dict[str, ProviderMetadata] = field(default_factory=dict)
    models_meta: dict[str, ModelCatalogEntry] = field(default_factory=dict)

    def resolve_rate(
        self,
        logical_model: str,
        route: Route,
        route_rates: dict[str, RouteRates],
    ) -> RouteRates | None:
        return (
            route_rates.get(f"{logical_model}@{route.provider}:{route.provider_model}")
            or route_rates.get(f"{route.provider}:{route.provider_model}")
            or route_rates.get(logical_model)
        )

    def project_providers(
        self, *, profile: str, routes: dict[str, list[Route]], breaker: RouteBreaker
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for pid in sorted(self.providers_meta):
            meta = self.providers_meta[pid]
            status, reason = meta.passive_health(profile=profile)
            open_routes = [
                r.provider_model for rlist in routes.values() for r in rlist if r.provider == pid and breaker.is_open(r)
            ]
            if open_routes and status in ("READY_DEV", "READY_FOR_ACTIVATION"):
                status = "DEGRADED"
                reason = "CIRCUIT_BREAKER_OPEN"
            out.append(
                {
                    "providerId": meta.provider_id,
                    "kind": meta.kind,
                    "endpointScheme": meta.endpoint_scheme,
                    "endpointHost": meta.endpoint_host,
                    "externalRecipient": meta.external_recipient,
                    "enabled": meta.enabled,
                    "hasCredential": meta.has_credential,
                    "proxyConfigured": meta.proxy_configured,
                    "revision": meta.revision,
                    "supportsModelsApi": meta.supports_models_api,
                    "status": status,
                    "reason": reason,
                    "breakerOpenModels": sorted(set(open_routes)),
                }
            )
        return out

    def project_for_user(
        self,
        *,
        tenant_id: str,
        profile: str,
        providers: dict[str, Any],
        routes: dict[str, list[Route]],
        consent: set[tuple[str, str]],
        route_rates: dict[str, RouteRates],
        breaker: RouteBreaker,
        require_known_rates: bool = False,
        require_verified_capability: bool = False,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for logical_model in sorted(set(routes) | set(self.models_meta)):
            entry = self.models_meta.get(logical_model, ModelCatalogEntry(logical_model=logical_model))
            model_routes = routes.get(logical_model, [])
            route_views: list[dict[str, Any]] = []
            primary_cap: Capability | None = None
            primary_rate: RouteRates | None = None
            usable_count = 0
            first_rej: str | None = None
            for r in model_routes:
                prov = providers.get(r.provider)
                cap = resolve_route_capability(r, prov) if prov is not None else None
                rate = self.resolve_rate(logical_model, r, route_rates)
                if primary_cap is None and cap is not None:
                    primary_cap = cap
                if primary_rate is None and rate is not None:
                    primary_rate = rate
                rej = (
                    "MODEL_DISABLED"
                    if not entry.enabled
                    else route_rejection_reason(
                        r,
                        providers,
                        consent,
                        tenant_id=tenant_id,
                        requires_tools=False,
                        context_chars=0,
                        route_rate=rate,
                        require_known_rates=require_known_rates or entry.require_known_rate,
                        require_provider_hard_cap=entry.require_provider_hard_cap,
                        require_verified_capability=require_verified_capability,
                    )
                )
                if rej is None:
                    usable_count += 1
                elif first_rej is None:
                    first_rej = rej
                route_views.append(
                    {
                        "provider": r.provider,
                        "providerModel": r.provider_model,
                        "weight": r.weight,
                        "enabled": r.enabled,
                        "revision": r.revision,
                        "breakerState": breaker.state(r),
                        "externalRecipient": bool(cap.external_recipient) if cap is not None else True,
                        "providerHardCapVerified": r.provider_hard_cap_verified,
                        "rejectionReason": rej,
                    }
                )
            if not entry.enabled:
                status, reason = "DISABLED", "MODEL_DISABLED"
            elif not model_routes:
                status, reason = "UNWIRED", "NO_ROUTES"
            elif usable_count == 0:
                status = "DISABLED" if first_rej in ("MODEL_DISABLED", "RECIPIENT_CONSENT") else "UNWIRED"
                reason = first_rej or "MODEL_POLICY"
            elif all(breaker.is_open(r) for r in model_routes if r.enabled):
                status, reason = "DEGRADED", "CIRCUIT_BREAKER_OPEN"
            else:
                is_fake_only = all(r.provider == "fake" for r in model_routes)
                if is_fake_only and profile == "production":
                    status, reason = "DISABLED", "FAKE_DISABLED_IN_PRODUCTION"
                elif profile == "production":
                    status, reason = "READY_FOR_ACTIVATION", "OK"
                else:
                    status, reason = "READY_DEV", "OK"

            cap_view = (
                {
                    "text": primary_cap.text,
                    "tools": primary_cap.tools,
                    "streaming": primary_cap.streaming,
                    "structuredOutput": primary_cap.structured_output,
                    "image": primary_cap.image,
                    "reasoning": primary_cap.reasoning,
                    "embedding": primary_cap.embedding,
                    "maxContextChars": primary_cap.max_context_chars,
                    "maxContextTokens": primary_cap.max_context_tokens,
                    "maxOutputTokens": primary_cap.max_output_tokens,
                    "outputLimitParam": primary_cap.output_limit_param,
                    "thinkingParam": primary_cap.thinking_param,
                    "verified": primary_cap.verified,
                    "verificationStatus": primary_cap.verification_status,
                    "observedAt": primary_cap.observed_at,
                    "source": primary_cap.source,
                    "version": primary_cap.version,
                    "costState": primary_cap.cost_state,
                }
                if primary_cap is not None
                else None
            )
            items.append(
                {
                    "model": logical_model,
                    "enabled": entry.enabled,
                    "revision": entry.revision,
                    "status": status,
                    "reason": reason,
                    "selectable": status in ("READY_DEV", "READY_FOR_ACTIVATION", "DEGRADED"),
                    "externalRecipient": bool(primary_cap.external_recipient) if primary_cap is not None else True,
                    "capabilities": cap_view,
                    "rate": primary_rate.to_projection() if primary_rate is not None else {"configured": False},
                    "routes": route_views,
                }
            )
        return items
