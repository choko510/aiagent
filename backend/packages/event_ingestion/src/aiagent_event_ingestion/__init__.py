"""Event-driven Agent ingress, deterministic filtering, durable inbox, and fenced Task dispatch (AI-08 / 13-01)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .adapters import (
        ConnectorPollPort,
        GitHubWebhookAdapter,
        GmailConnectorPollAdapter,
        PollCoordinator,
        XConnectorPollAdapter,
        normalize_external_event,
    )
    from .contracts import (
        ALLOWED_EVENT_PROFILES,
        MAX_EXCERPT_BYTES,
        MAX_WEBHOOK_BODY_BYTES,
        BudgetCap,
        CursorState,
        DispatchReceipt,
        EventConflictError,
        EventForbiddenError,
        EventIngestionError,
        EventNotFoundError,
        EventPayloadTooLargeError,
        EventRateLimitError,
        EventSignatureError,
        EventUnavailableError,
        EventUnsupportedMediaTypeError,
        EventValidationError,
        FilterPredicate,
        FilterRules,
        IngressReceipt,
        NormalizedExternalEvent,
        ProviderKind,
        RoutingDecision,
        Subscription,
        SubscriptionStatus,
        TransportKind,
        build_bounded_task_goal,
        compute_dispatch_idempotency_key,
        evaluate_filter_rules,
        event_ingestion_availability_decision,
        event_ingestion_enabled,
    )
    from .gmail_client import (
        GatewayGmailReadClient,
        GmailAuthGrant,
        GmailCredentialResolver,
        GmailHistoryResponse,
        VaultGmailCredentialResolver,
        build_default_connector_pollers,
    )
    from .hmac_verify import (
        KeyCandidate,
        SecretEncryptionRing,
        VerifiedWebhook,
        load_secret_ring_from_env,
        sign_github_body,
        sign_standard_webhook,
        verify_webhook_request,
    )
    from .service import (
        EventIngestionService,
        WebhookIngressResult,
    )
    from .service_worker import (
        EventWorkerSupervisor,
        WorkerHealthSnapshot,
        WorkerMode,
        read_worker_health,
    )
    from .store import (
        EventIngestionStore,
        InMemoryEventIngestionStore,
        PostgresEventIngestionStore,
    )
    from .worker import EventIngestionWorker

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "ConnectorPollPort": (".adapters", "ConnectorPollPort"),
    "GitHubWebhookAdapter": (".adapters", "GitHubWebhookAdapter"),
    "GmailConnectorPollAdapter": (".adapters", "GmailConnectorPollAdapter"),
    "PollCoordinator": (".adapters", "PollCoordinator"),
    "XConnectorPollAdapter": (".adapters", "XConnectorPollAdapter"),
    "normalize_external_event": (".adapters", "normalize_external_event"),
    "ALLOWED_EVENT_PROFILES": (".contracts", "ALLOWED_EVENT_PROFILES"),
    "MAX_EXCERPT_BYTES": (".contracts", "MAX_EXCERPT_BYTES"),
    "MAX_WEBHOOK_BODY_BYTES": (".contracts", "MAX_WEBHOOK_BODY_BYTES"),
    "BudgetCap": (".contracts", "BudgetCap"),
    "CursorState": (".contracts", "CursorState"),
    "DispatchReceipt": (".contracts", "DispatchReceipt"),
    "EventConflictError": (".contracts", "EventConflictError"),
    "EventForbiddenError": (".contracts", "EventForbiddenError"),
    "EventIngestionError": (".contracts", "EventIngestionError"),
    "EventNotFoundError": (".contracts", "EventNotFoundError"),
    "EventPayloadTooLargeError": (".contracts", "EventPayloadTooLargeError"),
    "EventRateLimitError": (".contracts", "EventRateLimitError"),
    "EventSignatureError": (".contracts", "EventSignatureError"),
    "EventUnavailableError": (".contracts", "EventUnavailableError"),
    "EventUnsupportedMediaTypeError": (".contracts", "EventUnsupportedMediaTypeError"),
    "EventValidationError": (".contracts", "EventValidationError"),
    "FilterPredicate": (".contracts", "FilterPredicate"),
    "FilterRules": (".contracts", "FilterRules"),
    "IngressReceipt": (".contracts", "IngressReceipt"),
    "NormalizedExternalEvent": (".contracts", "NormalizedExternalEvent"),
    "ProviderKind": (".contracts", "ProviderKind"),
    "RoutingDecision": (".contracts", "RoutingDecision"),
    "Subscription": (".contracts", "Subscription"),
    "SubscriptionStatus": (".contracts", "SubscriptionStatus"),
    "TransportKind": (".contracts", "TransportKind"),
    "build_bounded_task_goal": (".contracts", "build_bounded_task_goal"),
    "compute_dispatch_idempotency_key": (".contracts", "compute_dispatch_idempotency_key"),
    "evaluate_filter_rules": (".contracts", "evaluate_filter_rules"),
    "event_ingestion_availability_decision": (".contracts", "event_ingestion_availability_decision"),
    "event_ingestion_enabled": (".contracts", "event_ingestion_enabled"),
    "KeyCandidate": (".hmac_verify", "KeyCandidate"),
    "SecretEncryptionRing": (".hmac_verify", "SecretEncryptionRing"),
    "VerifiedWebhook": (".hmac_verify", "VerifiedWebhook"),
    "load_secret_ring_from_env": (".hmac_verify", "load_secret_ring_from_env"),
    "sign_github_body": (".hmac_verify", "sign_github_body"),
    "sign_standard_webhook": (".hmac_verify", "sign_standard_webhook"),
    "verify_webhook_request": (".hmac_verify", "verify_webhook_request"),
    "EventIngestionService": (".service", "EventIngestionService"),
    "WebhookIngressResult": (".service", "WebhookIngressResult"),
    "EventWorkerSupervisor": (".service_worker", "EventWorkerSupervisor"),
    "WorkerHealthSnapshot": (".service_worker", "WorkerHealthSnapshot"),
    "WorkerMode": (".service_worker", "WorkerMode"),
    "read_worker_health": (".service_worker", "read_worker_health"),
    "EventIngestionStore": (".store", "EventIngestionStore"),
    "InMemoryEventIngestionStore": (".store", "InMemoryEventIngestionStore"),
    "PostgresEventIngestionStore": (".store", "PostgresEventIngestionStore"),
    "EventIngestionWorker": (".worker", "EventIngestionWorker"),
    "GatewayGmailReadClient": (".gmail_client", "GatewayGmailReadClient"),
    "GmailAuthGrant": (".gmail_client", "GmailAuthGrant"),
    "GmailCredentialResolver": (".gmail_client", "GmailCredentialResolver"),
    "GmailHistoryResponse": (".gmail_client", "GmailHistoryResponse"),
    "VaultGmailCredentialResolver": (".gmail_client", "VaultGmailCredentialResolver"),
    "build_default_connector_pollers": (".gmail_client", "build_default_connector_pollers"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "ALLOWED_EVENT_PROFILES",
    "MAX_EXCERPT_BYTES",
    "MAX_WEBHOOK_BODY_BYTES",
    "BudgetCap",
    "ConnectorPollPort",
    "CursorState",
    "DispatchReceipt",
    "EventConflictError",
    "EventForbiddenError",
    "EventIngestionError",
    "EventIngestionService",
    "EventIngestionStore",
    "EventIngestionWorker",
    "EventNotFoundError",
    "EventPayloadTooLargeError",
    "EventRateLimitError",
    "EventSignatureError",
    "EventUnavailableError",
    "EventUnsupportedMediaTypeError",
    "EventValidationError",
    "EventWorkerSupervisor",
    "FilterPredicate",
    "FilterRules",
    "GatewayGmailReadClient",
    "GitHubWebhookAdapter",
    "GmailAuthGrant",
    "GmailConnectorPollAdapter",
    "GmailCredentialResolver",
    "GmailHistoryResponse",
    "InMemoryEventIngestionStore",
    "IngressReceipt",
    "KeyCandidate",
    "NormalizedExternalEvent",
    "PollCoordinator",
    "PostgresEventIngestionStore",
    "ProviderKind",
    "RoutingDecision",
    "SecretEncryptionRing",
    "Subscription",
    "SubscriptionStatus",
    "TransportKind",
    "VaultGmailCredentialResolver",
    "VerifiedWebhook",
    "WebhookIngressResult",
    "WorkerHealthSnapshot",
    "WorkerMode",
    "XConnectorPollAdapter",
    "build_bounded_task_goal",
    "build_default_connector_pollers",
    "compute_dispatch_idempotency_key",
    "evaluate_filter_rules",
    "event_ingestion_availability_decision",
    "event_ingestion_enabled",
    "load_secret_ring_from_env",
    "normalize_external_event",
    "read_worker_health",
    "sign_github_body",
    "sign_standard_webhook",
    "verify_webhook_request",
]
