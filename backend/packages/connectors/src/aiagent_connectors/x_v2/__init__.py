"""X Connector 2.0 unified dual-provider architecture (TwiFork + twscrape + Official X API)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aiagent_connectors.x_v2.auth_lifecycle import (
        MonitoringStopEvent,
        XAccountLifecycleManager,
        XBrowserHandoffService,
        XCredentialLease,
        extract_x_session_cookies_from_storage_state,
        reject_manual_credential_input,
    )
    from aiagent_connectors.x_v2.contracts import (
        HARD_MAX_X_DEADLINE_S,
        HARD_MAX_X_PAGES,
        HARD_MAX_X_POSTS,
        WRITE_CAPABILITIES,
        XCapability,
        XCapabilityHealth,
        XConnectionState,
        XConnectionStatus,
        XCoverageReport,
        XErrorCode,
        XExecutionContext,
        XMediaItem,
        XPostObservation,
        XProviderError,
        XProviderId,
        XPublicMetrics,
        XQueryBudget,
        XQueryResult,
        XReferencedPost,
        XResearchQuery,
        XTrendItem,
        XUserProfile,
        build_evidence_refs,
        dedupe_posts_preserving_relations,
        filter_posts_utc_half_open,
        is_fallback_forbidden,
        is_valid_x_snowflake_id,
    )
    from aiagent_connectors.x_v2.port import (
        CapabilityCircuitBreaker,
        OfficialXApiV2Provider,
        XProviderPort,
        XProviderRegistry,
        XProviderRouter,
        XRateLimitBudget,
    )
    from aiagent_connectors.x_v2.sentinel_transport import (
        ALLOWED_X_EGRESS_HOSTS,
        SentinelAuditRecord,
        SentinelEgressPolicy,
        SentinelHttpxTransport,
    )
    from aiagent_connectors.x_v2.twifork_adapter import TwiForkProvider
    from aiagent_connectors.x_v2.twscrape_adapter import (
        InMemorySingleAccountPool,
        SentinelBoundAccount,
        SentinelTwscrapeHttpClient,
        SingleAccountPoolExhausted,
        TwscrapeProvider,
    )

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # auth_lifecycle
    "MonitoringStopEvent": ("aiagent_connectors.x_v2.auth_lifecycle", "MonitoringStopEvent"),
    "XAccountLifecycleManager": ("aiagent_connectors.x_v2.auth_lifecycle", "XAccountLifecycleManager"),
    "XBrowserHandoffService": ("aiagent_connectors.x_v2.auth_lifecycle", "XBrowserHandoffService"),
    "XCredentialLease": ("aiagent_connectors.x_v2.auth_lifecycle", "XCredentialLease"),
    "extract_x_session_cookies_from_storage_state": (
        "aiagent_connectors.x_v2.auth_lifecycle",
        "extract_x_session_cookies_from_storage_state",
    ),
    "reject_manual_credential_input": ("aiagent_connectors.x_v2.auth_lifecycle", "reject_manual_credential_input"),
    # contracts
    "HARD_MAX_X_DEADLINE_S": ("aiagent_connectors.x_v2.contracts", "HARD_MAX_X_DEADLINE_S"),
    "HARD_MAX_X_PAGES": ("aiagent_connectors.x_v2.contracts", "HARD_MAX_X_PAGES"),
    "HARD_MAX_X_POSTS": ("aiagent_connectors.x_v2.contracts", "HARD_MAX_X_POSTS"),
    "WRITE_CAPABILITIES": ("aiagent_connectors.x_v2.contracts", "WRITE_CAPABILITIES"),
    "XCapability": ("aiagent_connectors.x_v2.contracts", "XCapability"),
    "XCapabilityHealth": ("aiagent_connectors.x_v2.contracts", "XCapabilityHealth"),
    "XConnectionState": ("aiagent_connectors.x_v2.contracts", "XConnectionState"),
    "XConnectionStatus": ("aiagent_connectors.x_v2.contracts", "XConnectionStatus"),
    "XCoverageReport": ("aiagent_connectors.x_v2.contracts", "XCoverageReport"),
    "XErrorCode": ("aiagent_connectors.x_v2.contracts", "XErrorCode"),
    "XExecutionContext": ("aiagent_connectors.x_v2.contracts", "XExecutionContext"),
    "XMediaItem": ("aiagent_connectors.x_v2.contracts", "XMediaItem"),
    "XPostObservation": ("aiagent_connectors.x_v2.contracts", "XPostObservation"),
    "XProviderError": ("aiagent_connectors.x_v2.contracts", "XProviderError"),
    "XProviderId": ("aiagent_connectors.x_v2.contracts", "XProviderId"),
    "XPublicMetrics": ("aiagent_connectors.x_v2.contracts", "XPublicMetrics"),
    "XQueryBudget": ("aiagent_connectors.x_v2.contracts", "XQueryBudget"),
    "XQueryResult": ("aiagent_connectors.x_v2.contracts", "XQueryResult"),
    "XReferencedPost": ("aiagent_connectors.x_v2.contracts", "XReferencedPost"),
    "XResearchQuery": ("aiagent_connectors.x_v2.contracts", "XResearchQuery"),
    "XTrendItem": ("aiagent_connectors.x_v2.contracts", "XTrendItem"),
    "XUserProfile": ("aiagent_connectors.x_v2.contracts", "XUserProfile"),
    "build_evidence_refs": ("aiagent_connectors.x_v2.contracts", "build_evidence_refs"),
    "dedupe_posts_preserving_relations": (
        "aiagent_connectors.x_v2.contracts",
        "dedupe_posts_preserving_relations",
    ),
    "filter_posts_utc_half_open": ("aiagent_connectors.x_v2.contracts", "filter_posts_utc_half_open"),
    "is_fallback_forbidden": ("aiagent_connectors.x_v2.contracts", "is_fallback_forbidden"),
    "is_valid_x_snowflake_id": ("aiagent_connectors.x_v2.contracts", "is_valid_x_snowflake_id"),
    # port
    "CapabilityCircuitBreaker": ("aiagent_connectors.x_v2.port", "CapabilityCircuitBreaker"),
    "OfficialXApiV2Provider": ("aiagent_connectors.x_v2.port", "OfficialXApiV2Provider"),
    "XProviderPort": ("aiagent_connectors.x_v2.port", "XProviderPort"),
    "XProviderRegistry": ("aiagent_connectors.x_v2.port", "XProviderRegistry"),
    "XProviderRouter": ("aiagent_connectors.x_v2.port", "XProviderRouter"),
    "XRateLimitBudget": ("aiagent_connectors.x_v2.port", "XRateLimitBudget"),
    # sentinel_transport
    "ALLOWED_X_EGRESS_HOSTS": ("aiagent_connectors.x_v2.sentinel_transport", "ALLOWED_X_EGRESS_HOSTS"),
    "SentinelAuditRecord": ("aiagent_connectors.x_v2.sentinel_transport", "SentinelAuditRecord"),
    "SentinelEgressPolicy": ("aiagent_connectors.x_v2.sentinel_transport", "SentinelEgressPolicy"),
    "SentinelHttpxTransport": ("aiagent_connectors.x_v2.sentinel_transport", "SentinelHttpxTransport"),
    # optional adapters
    "TwiForkProvider": ("aiagent_connectors.x_v2.twifork_adapter", "TwiForkProvider"),
    "InMemorySingleAccountPool": ("aiagent_connectors.x_v2.twscrape_adapter", "InMemorySingleAccountPool"),
    "SentinelBoundAccount": ("aiagent_connectors.x_v2.twscrape_adapter", "SentinelBoundAccount"),
    "SentinelTwscrapeHttpClient": ("aiagent_connectors.x_v2.twscrape_adapter", "SentinelTwscrapeHttpClient"),
    "SingleAccountPoolExhausted": ("aiagent_connectors.x_v2.twscrape_adapter", "SingleAccountPoolExhausted"),
    "TwscrapeProvider": ("aiagent_connectors.x_v2.twscrape_adapter", "TwscrapeProvider"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "ALLOWED_X_EGRESS_HOSTS",
    "HARD_MAX_X_DEADLINE_S",
    "HARD_MAX_X_PAGES",
    "HARD_MAX_X_POSTS",
    "WRITE_CAPABILITIES",
    "CapabilityCircuitBreaker",
    "InMemorySingleAccountPool",
    "MonitoringStopEvent",
    "OfficialXApiV2Provider",
    "SentinelAuditRecord",
    "SentinelBoundAccount",
    "SentinelEgressPolicy",
    "SentinelHttpxTransport",
    "SentinelTwscrapeHttpClient",
    "SingleAccountPoolExhausted",
    "TwiForkProvider",
    "TwscrapeProvider",
    "XAccountLifecycleManager",
    "XBrowserHandoffService",
    "XCapability",
    "XCapabilityHealth",
    "XConnectionState",
    "XConnectionStatus",
    "XCoverageReport",
    "XCredentialLease",
    "XErrorCode",
    "XExecutionContext",
    "XMediaItem",
    "XPostObservation",
    "XProviderError",
    "XProviderId",
    "XProviderPort",
    "XProviderRegistry",
    "XProviderRouter",
    "XPublicMetrics",
    "XQueryBudget",
    "XQueryResult",
    "XRateLimitBudget",
    "XReferencedPost",
    "XResearchQuery",
    "XTrendItem",
    "XUserProfile",
    "build_evidence_refs",
    "dedupe_posts_preserving_relations",
    "extract_x_session_cookies_from_storage_state",
    "filter_posts_utc_half_open",
    "is_fallback_forbidden",
    "is_valid_x_snowflake_id",
    "reject_manual_credential_input",
]
