"""Unified XProviderPort, Registry, Circuit Breaker, Rate-Limit Budget, Router, and Official X API adapter."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from aiagent_connectors.x_v2.contracts import (
    WRITE_CAPABILITIES,
    XCapability,
    XCapabilityHealth,
    XConnectionState,
    XConnectionStatus,
    XCoverageReport,
    XErrorCode,
    XExecutionContext,
    XPostObservation,
    XProviderError,
    XProviderId,
    XPublicMetrics,
    XQueryResult,
    XResearchQuery,
    build_evidence_refs,
    dedupe_posts_preserving_relations,
    filter_posts_utc_half_open,
    is_fallback_forbidden,
)


@runtime_checkable
class XProviderPort(Protocol):
    """Common interface implemented by TwiFork, twscrape, and Official X API adapters."""

    @property
    def provider_id(self) -> XProviderId: ...

    @property
    def provider_version(self) -> str: ...

    @property
    def requires_written_permission(self) -> bool: ...

    def supported_capabilities(self) -> frozenset[XCapability]: ...

    async def verify_session(self, ctx: XExecutionContext) -> XConnectionStatus: ...

    async def execute(self, query: XResearchQuery, ctx: XExecutionContext) -> XQueryResult: ...


@dataclass(slots=True)
class _CircuitState:
    health: XCapabilityHealth = XCapabilityHealth.HEALTHY
    consecutive_failures: int = 0
    opened_until: float = 0.0
    last_error_code: str | None = None


class CapabilityCircuitBreaker:
    """Per-(tenant, provider, capability) circuit breaker and health tracker (R1 / R9)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._cooldown_s = cooldown_s
        self._clock = clock
        self._states: dict[tuple[str, XProviderId, XCapability], _CircuitState] = {}

    def _get(self, provider_id: XProviderId, capability: XCapability, tenant_id: str = "global") -> _CircuitState:
        key = (tenant_id, provider_id, capability)
        st = self._states.get(key)
        if st is None:
            st = _CircuitState()
            self._states[key] = st
        return st

    def is_open(self, provider_id: XProviderId, capability: XCapability, tenant_id: str = "global") -> bool:
        st = self._get(provider_id, capability, tenant_id=tenant_id)
        if st.health == XCapabilityHealth.DISABLED:
            return True
        return bool(st.opened_until > 0.0 and self._clock() < st.opened_until)

    def record_success(self, provider_id: XProviderId, capability: XCapability, tenant_id: str = "global") -> None:
        st = self._get(provider_id, capability, tenant_id=tenant_id)
        st.consecutive_failures = 0
        st.opened_until = 0.0
        st.last_error_code = None
        if st.health != XCapabilityHealth.DISABLED:
            st.health = XCapabilityHealth.HEALTHY

    def record_failure(
        self,
        provider_id: XProviderId,
        capability: XCapability,
        code: XErrorCode,
        tenant_id: str = "global",
    ) -> None:
        st = self._get(provider_id, capability, tenant_id=tenant_id)
        st.consecutive_failures += 1
        st.last_error_code = code.value
        if code in {XErrorCode.PROVIDER_CHANGED, XErrorCode.PARSE_ERROR}:
            st.health = XCapabilityHealth.PROVIDER_CHANGED
            st.opened_until = self._clock() + self._cooldown_s
        elif st.consecutive_failures >= self._failure_threshold:
            st.health = XCapabilityHealth.DEGRADED
            st.opened_until = self._clock() + self._cooldown_s
        else:
            st.health = XCapabilityHealth.DEGRADED

    def set_health(
        self,
        provider_id: XProviderId,
        capability: XCapability,
        health: XCapabilityHealth,
        tenant_id: str = "global",
    ) -> None:
        st = self._get(provider_id, capability, tenant_id=tenant_id)
        st.health = health

    def health_map(
        self,
        provider_id: XProviderId,
        capabilities: frozenset[XCapability],
        tenant_id: str = "global",
    ) -> dict[str, XCapabilityHealth]:
        out: dict[str, XCapabilityHealth] = {}
        for cap in sorted(capabilities, key=lambda c: c.value):
            st = self._states.get((tenant_id, provider_id, cap))
            out[cap.value] = st.health if st is not None else XCapabilityHealth.HEALTHY
        return out


@dataclass(slots=True)
class XRateLimitBudget:
    """Per-tenant, per-provider bounded rate-limit and usage tracker."""

    max_requests_per_window: int = 30
    window_s: float = 900.0
    clock: Callable[[], float] = time.monotonic
    _history: dict[tuple[str, XProviderId], list[float]] = field(default_factory=dict)
    _cooldown_until: dict[tuple[str, XProviderId], float] = field(default_factory=dict)

    def check_and_consume(self, tenant_id: str, provider_id: XProviderId) -> None:
        now = self.clock()
        key = (tenant_id, provider_id)
        cd = self._cooldown_until.get(key, 0.0)
        if now < cd:
            raise XProviderError(
                XErrorCode.RATE_LIMITED,
                f"Provider {provider_id} is in rate-limit cooldown for tenant {tenant_id}",
                provider_id=provider_id,
                rate_limit_reset=int(cd),
            )
        events = [ts for ts in self._history.get(key, []) if now - ts < self.window_s]
        if len(events) >= self.max_requests_per_window:
            self._history[key] = events
            raise XProviderError(
                XErrorCode.BUDGET_EXCEEDED,
                f"Tenant {tenant_id} exceeded request budget ({self.max_requests_per_window}/{int(self.window_s)}s)",
                provider_id=provider_id,
            )
        events.append(now)
        self._history[key] = events

    def record_upstream_rate_limit(self, tenant_id: str, provider_id: XProviderId, cooldown_s: float = 900.0) -> None:
        self._cooldown_until[(tenant_id, provider_id)] = self.clock() + max(1.0, cooldown_s)

    def usage_snapshot(self, tenant_id: str, provider_id: XProviderId) -> dict[str, Any]:
        now = self.clock()
        key = (tenant_id, provider_id)
        events = [ts for ts in self._history.get(key, []) if now - ts < self.window_s]
        cd = self._cooldown_until.get(key, 0.0)
        return {
            "requests_in_window": len(events),
            "max_requests_per_window": self.max_requests_per_window,
            "window_s": self.window_s,
            "in_cooldown": now < cd,
            "cooldown_remaining_s": max(0.0, cd - now),
        }


class XProviderRegistry:
    """Registry for X providers, capability discovery, tenant enablement, and health."""

    def __init__(
        self,
        *,
        circuit_breaker: CapabilityCircuitBreaker | None = None,
        rate_budget: XRateLimitBudget | None = None,
        config_store: Any = None,
    ) -> None:
        self._lock = threading.Lock()
        self._providers: dict[XProviderId, XProviderPort] = {}
        self._lazy_factories: dict[XProviderId, Callable[[], XProviderPort]] = {}
        self._lazy_capabilities: dict[XProviderId, frozenset[XCapability]] = {}
        self._provider_order: list[XProviderId] = []
        self._enabled_by_tenant: dict[str, set[XProviderId]] = {}
        self._default_enabled: set[XProviderId] = {"twifork", "official_x_api"}
        self._config_store = config_store
        self.circuit_breaker = circuit_breaker or CapabilityCircuitBreaker()
        self.rate_budget = rate_budget or XRateLimitBudget()

    def register(self, provider: XProviderPort, *, enabled_by_default: bool | None = None) -> None:
        with self._lock:
            pid = provider.provider_id
            self._providers[pid] = provider
            self._lazy_factories.pop(pid, None)
            self._lazy_capabilities.pop(pid, None)
            if pid not in self._provider_order:
                self._provider_order.append(pid)
            if enabled_by_default is True:
                self._default_enabled.add(pid)
            elif enabled_by_default is False:
                self._default_enabled.discard(pid)

    def register_lazy(
        self,
        provider_id: XProviderId,
        factory: Callable[[], XProviderPort],
        *,
        capabilities: frozenset[XCapability],
        enabled_by_default: bool | None = None,
    ) -> None:
        """Register a provider factory that materializes on first get() without eager heavy imports."""
        with self._lock:
            self._providers.pop(provider_id, None)
            self._lazy_factories[provider_id] = factory
            self._lazy_capabilities[provider_id] = capabilities
            if provider_id not in self._provider_order:
                self._provider_order.append(provider_id)
            if enabled_by_default is True:
                self._default_enabled.add(provider_id)
            elif enabled_by_default is False:
                self._default_enabled.discard(provider_id)

    def get(self, provider_id: XProviderId) -> XProviderPort | None:
        provider = self._providers.get(provider_id)
        if provider is not None:
            return provider
        if provider_id not in self._lazy_factories:
            return None
        with self._lock:
            provider = self._providers.get(provider_id)
            if provider is not None:
                return provider
            factory = self._lazy_factories.get(provider_id)
            if factory is None:
                return None
            provider = factory()
            self._providers[provider_id] = provider
            self._lazy_factories.pop(provider_id, None)
            self._lazy_capabilities.pop(provider_id, None)
            return provider

    def list_providers(self) -> tuple[XProviderId, ...]:
        return tuple(self._provider_order)

    def set_tenant_provider_enabled(
        self,
        tenant_id: str,
        provider_id: XProviderId,
        enabled: bool,
        *,
        actor_user_id: str | None = None,
        workspace_id: str | None = None,
        expected_version: int | None = None,
    ) -> int:
        if self._config_store is not None:
            state = self._config_store.set_provider_enabled(
                tenant_id,
                provider_id,
                enabled,
                actor_user_id=actor_user_id,
                workspace_id=workspace_id,
                expected_version=expected_version,
            )
            return int(state.version)
        current = self._enabled_by_tenant.setdefault(tenant_id, set(self._default_enabled))
        if enabled:
            current.add(provider_id)
        else:
            current.discard(provider_id)
        return 1

    def get_tenant_provider_config_version(self, tenant_id: str, provider_id: XProviderId) -> int:
        if self._config_store is not None:
            st = self._config_store.get_provider_enabled(tenant_id, provider_id)
            return int(st.version) if st is not None else 0
        return 0

    def is_enabled(self, tenant_id: str, provider_id: XProviderId) -> bool:
        if provider_id not in self._providers and provider_id not in self._lazy_factories:
            return False
        if self._config_store is not None:
            st = self._config_store.get_provider_enabled(tenant_id, provider_id)
            if st is not None:
                return bool(st.enabled)
            return provider_id in self._default_enabled
        enabled_set = self._enabled_by_tenant.get(tenant_id, self._default_enabled)
        return provider_id in enabled_set

    def discover_capabilities(self, provider_id: XProviderId) -> frozenset[XCapability]:
        provider = self._providers.get(provider_id)
        if provider is not None:
            return provider.supported_capabilities()
        return self._lazy_capabilities.get(provider_id, frozenset())

    def capability_matrix(self, tenant_id: str = "global") -> dict[str, dict[str, str]]:
        matrix: dict[str, dict[str, str]] = {}
        for pid in self._provider_order:
            caps = self.discover_capabilities(pid)
            health = self.circuit_breaker.health_map(pid, caps, tenant_id=tenant_id)
            matrix[pid] = {cap.value: health[cap.value].value for cap in sorted(caps, key=lambda c: c.value)}
        return matrix


class XProviderRouter:
    """Policy-enforcing, purpose-aware router across TwiFork, twscrape, and Official X API."""

    def __init__(self, registry: XProviderRegistry, *, permission_authority: Any = None) -> None:
        self._registry = registry
        self._permission_authority = permission_authority

    def _candidate_order(self, query: XResearchQuery, tenant_id: str) -> list[XProviderId]:
        if query.preferred_provider is not None:
            return [query.preferred_provider]

        if query.purpose == "deep_research":
            order: list[XProviderId] = ["twscrape", "twifork", "official_x_api"]
        elif query.purpose == "monitoring":
            order = ["twifork", "twscrape", "official_x_api"]
        else:
            order = ["twifork", "official_x_api", "twscrape"]

        return [pid for pid in order if self._registry.is_enabled(tenant_id, pid)]

    def _assert_policy_gates(
        self,
        provider: XProviderPort,
        query: XResearchQuery,
        ctx: XExecutionContext,
    ) -> int | None:
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED, "Execution cancelled before dispatch", provider_id=provider.provider_id
            )

        if query.transport_kind == "x_filtered_stream":
            raise XProviderError(
                XErrorCode.UNSUPPORTED_TRANSPORT,
                "x_filtered_stream is unsupported; polling must never be disguised as filtered streaming",
                provider_id=provider.provider_id,
                capability=query.capability,
            )

        perm_rev: int | None = ctx.permission_revision
        if provider.requires_written_permission:
            if self._permission_authority is not None:
                # X-P03: Never trust caller-supplied written_permission_attested; verify trusted admin record.
                perm_rec = self._permission_authority.assert_permitted(
                    tenant_id=ctx.tenant_id,
                    owner_id=ctx.owner_id,
                    workspace_id=ctx.workspace_id,
                    provider_id=provider.provider_id,
                    purpose=query.purpose,
                    require_write=query.capability in WRITE_CAPABILITIES,
                )
                perm_rev = int(getattr(perm_rec, "policy_revision", 1))
            elif not ctx.written_permission_attested:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Provider {provider.provider_id} requires verified X written permission (fail-closed)",
                    provider_id=provider.provider_id,
                    capability=query.capability,
                )

        if not ctx.user_consent_attested:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "User consent for X connector access is required",
                provider_id=provider.provider_id,
                capability=query.capability,
            )

        if query.capability in WRITE_CAPABILITIES:
            if not ctx.write_scope_granted:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Write capability {query.capability.value} requires explicit write_scope_granted",
                    provider_id=provider.provider_id,
                    capability=query.capability,
                )
        elif not ctx.read_scope_granted:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                f"Read capability {query.capability.value} requires explicit read_scope_granted",
                provider_id=provider.provider_id,
                capability=query.capability,
            )
        return perm_rev

    async def execute(self, query: XResearchQuery, ctx: XExecutionContext) -> XQueryResult:
        """Select a permitted provider and execute query with strict no-bypass failover rules."""
        ctx.check_run_fence()
        candidates = self._candidate_order(query, ctx.tenant_id)
        if not candidates:
            raise XProviderError(
                XErrorCode.UNSUPPORTED_CAPABILITY,
                f"No enabled X provider available for tenant={ctx.tenant_id}",
                capability=query.capability,
            )

        last_error: XProviderError | None = None
        for idx, pid in enumerate(candidates):
            provider = self._registry.get(pid)
            if provider is None or not self._registry.is_enabled(ctx.tenant_id, pid):
                if query.preferred_provider is not None:
                    raise XProviderError(
                        XErrorCode.UNSUPPORTED_CAPABILITY,
                        f"Requested provider {pid!r} is not enabled or registered",
                        provider_id=pid,
                        capability=query.capability,
                    )
                continue

            if query.capability not in provider.supported_capabilities():
                last_error = XProviderError(
                    XErrorCode.UNSUPPORTED_CAPABILITY,
                    f"Provider {pid} does not support capability {query.capability.value}",
                    provider_id=pid,
                    capability=query.capability,
                )
                if query.preferred_provider is not None or query.capability in WRITE_CAPABILITIES:
                    raise last_error
                continue

            perm_rev = self._assert_policy_gates(provider, query, ctx)

            if self._registry.circuit_breaker.is_open(pid, query.capability, tenant_id=ctx.tenant_id):
                last_error = XProviderError(
                    XErrorCode.CIRCUIT_OPEN,
                    f"Circuit open for {pid}:{query.capability.value}",
                    provider_id=pid,
                    capability=query.capability,
                )
                if query.preferred_provider is not None or query.capability in WRITE_CAPABILITIES:
                    raise last_error
                continue

            self._registry.rate_budget.check_and_consume(ctx.tenant_id, pid)

            try:
                updates: dict[str, Any] = {}
                if provider.requires_written_permission and self._permission_authority is not None:
                    updates["written_permission_attested"] = True
                if perm_rev is not None and ctx.permission_revision != perm_rev:
                    updates["permission_revision"] = perm_rev
                eff_ctx = ctx.model_copy(update=updates) if updates else ctx
                result = await asyncio.wait_for(
                    provider.execute(query, eff_ctx),
                    timeout=query.budget.timeout_s,
                )
                # R17-03: Re-verify RunFence BEFORE returning/committing provider result.
                eff_ctx.check_run_fence()
            except TimeoutError as exc:
                self._registry.circuit_breaker.record_failure(
                    pid, query.capability, XErrorCode.TIMEOUT, tenant_id=ctx.tenant_id
                )
                raise XProviderError(
                    XErrorCode.TIMEOUT,
                    f"X provider {pid} timed out after {query.budget.timeout_s}s",
                    provider_id=pid,
                    capability=query.capability,
                    retryable=True,
                ) from exc
            except asyncio.CancelledError:
                raise XProviderError(
                    XErrorCode.CANCELLED,
                    f"X provider {pid} execution cancelled",
                    provider_id=pid,
                    capability=query.capability,
                ) from None
            except XProviderError as exc:
                if exc.code == XErrorCode.RATE_LIMITED:
                    self._registry.rate_budget.record_upstream_rate_limit(ctx.tenant_id, pid)
                elif exc.code in {XErrorCode.PROVIDER_CHANGED, XErrorCode.PARSE_ERROR, XErrorCode.UPSTREAM_ERROR}:
                    self._registry.circuit_breaker.record_failure(
                        pid, query.capability, exc.code, tenant_id=ctx.tenant_id
                    )

                # Strict no-bypass rule: NEVER fail over on 403/429/auth/policy/captcha/write errors!
                if (
                    query.preferred_provider is not None
                    or is_fallback_forbidden(exc.code, query.capability)
                    or idx == len(candidates) - 1
                ):
                    raise
                last_error = exc
                continue

            ctx.check_run_fence()
            self._registry.circuit_breaker.record_success(pid, query.capability, tenant_id=ctx.tenant_id)
            return result

        if last_error is not None:
            raise last_error
        raise XProviderError(
            XErrorCode.UNSUPPORTED_CAPABILITY,
            f"No provider could satisfy capability {query.capability.value}",
            capability=query.capability,
        )


class OfficialXApiV2Provider:
    """Backward-compatible wrapper around existing XResearchReadonlyAdapter (Official X API v2)."""

    def __init__(
        self,
        *,
        transport_fetch: Callable[[XResearchQuery, XExecutionContext], Any] | None = None,
        version: str = "v2-existing",
    ) -> None:
        from aiagent_connectors.adapters import XResearchReadonlyAdapter

        self._legacy = XResearchReadonlyAdapter()
        self._transport_fetch = transport_fetch
        self._version = version

    @property
    def provider_id(self) -> XProviderId:
        return "official_x_api"

    @property
    def provider_version(self) -> str:
        return self._version

    @property
    def requires_written_permission(self) -> bool:
        # Official API relies on X Developer OAuth2 contract, not scraping written permission.
        return False

    def supported_capabilities(self) -> frozenset[XCapability]:
        return frozenset({XCapability.SESSION_VERIFY, XCapability.SEARCH_POSTS})

    async def verify_session(self, ctx: XExecutionContext) -> XConnectionStatus:
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED,
                "Official X API session verification cancelled",
                provider_id="official_x_api",
                capability=XCapability.SESSION_VERIFY,
            )
        if not ctx.credential_ref:
            return XConnectionStatus(
                provider_id="official_x_api",
                state=XConnectionState.LOGIN_REQUIRED,
                reason_code="oauth2_credential_missing",
            )
        return XConnectionStatus(
            provider_id="official_x_api",
            state=XConnectionState.CONNECTED_READ_ONLY,
            read_enabled=True,
            write_enabled=False,
            last_validated_at=datetime.now(UTC).isoformat(),
        )

    async def execute(self, query: XResearchQuery, ctx: XExecutionContext) -> XQueryResult:
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED,
                "Official X API execution cancelled",
                provider_id="official_x_api",
                capability=query.capability,
            )
        if query.capability == XCapability.SESSION_VERIFY:
            await self.verify_session(ctx)
            return XQueryResult(
                coverage=XCoverageReport(
                    complete=True,
                    partial=False,
                    returned_count=0,
                    pages_read=0,
                    provider_id="official_x_api",
                    provider_version=self._version,
                    source_query_kind="official_v2_session_verify",
                )
            )
        if query.capability != XCapability.SEARCH_POSTS:
            raise XProviderError(
                XErrorCode.UNSUPPORTED_CAPABILITY,
                f"official_x_api only supports search_posts (got {query.capability.value})",
                provider_id="official_x_api",
                capability=query.capability,
            )
        if not ctx.credential_ref:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Official X API OAuth2 credential_ref is required",
                provider_id="official_x_api",
                capability=query.capability,
            )
        if self._transport_fetch is None:
            raise XProviderError(
                XErrorCode.UNSUPPORTED_TRANSPORT,
                "Official X API transport_fetch is not bound",
                provider_id="official_x_api",
                capability=query.capability,
            )

        raw_payload = self._transport_fetch(query, ctx)
        if hasattr(raw_payload, "__await__"):
            raw_payload = await raw_payload
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED,
                "Official X API execution cancelled",
                provider_id="official_x_api",
                capability=query.capability,
            )

        retrieved_at = datetime.now(UTC).isoformat()
        data_items = raw_payload.get("data", []) if isinstance(raw_payload, dict) else []
        meta = raw_payload.get("meta", {}) if isinstance(raw_payload, dict) else {}
        next_token = meta.get("next_token") if isinstance(meta, dict) else None

        posts: list[XPostObservation] = []
        for item in data_items:
            if not isinstance(item, dict):
                continue
            post_id = str(item.get("id", ""))
            author_id = str(item.get("author_id", ""))
            if not post_id or not author_id:
                continue
            raw_pub = item.get("public_metrics")
            pub: dict[str, Any] = raw_pub if isinstance(raw_pub, dict) else {}
            missing: list[str] = []
            text = item.get("text")
            if text is None:
                missing.append("text")
            created_at = item.get("created_at")
            if created_at is None:
                missing.append("created_at")
            metrics = XPublicMetrics(
                reply_count=pub.get("reply_count"),
                repost_count=pub.get("retweet_count"),
                like_count=pub.get("like_count"),
                quote_count=pub.get("quote_count"),
                bookmark_count=pub.get("bookmark_count"),
                view_count=pub.get("impression_count"),
            )
            posts.append(
                XPostObservation(
                    post_id=post_id,
                    author_user_id=author_id,
                    text=text,
                    created_at=created_at,
                    retrieved_at=retrieved_at,
                    source_url=f"https://x.com/i/web/status/{post_id}",
                    metrics=metrics,
                    provider_id="official_x_api",
                    provider_version=self._version,
                    missing_fields=tuple(missing),
                    provenance={"untrusted_input": True, "source_query_kind": "official_v2_search_recent"},
                )
            )

        deduped, deduped_count = dedupe_posts_preserving_relations(posts)
        filtered, _ = filter_posts_utc_half_open(deduped, start_time=query.start_time, end_time=query.end_time)
        capped = filtered[: query.budget.max_posts]
        truncated_reason = "max_posts_reached" if len(filtered) > len(capped) else None
        coverage = XCoverageReport(
            time_from=query.start_time,
            time_to=query.end_time,
            complete=truncated_reason is None and next_token is None,
            partial=truncated_reason is not None or next_token is not None,
            returned_count=len(capped),
            deduped_count=deduped_count,
            pages_read=1,
            truncated_reason=truncated_reason,
            next_cursor=str(next_token) if next_token else None,
            provider_id="official_x_api",
            provider_version=self._version,
            source_query_kind="official_v2_search_recent",
        )
        return XQueryResult(
            posts=capped,
            coverage=coverage,
            evidence_refs=build_evidence_refs(capped),
        )
