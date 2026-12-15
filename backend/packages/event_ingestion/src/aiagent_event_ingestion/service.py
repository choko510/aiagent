"""Application service for AI-08 Event-driven Agent (subscription lifecycle, webhook ingress, dry-run)."""

from __future__ import annotations

import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from aiagent_domain import sha256_hex, uuid7

from .adapters import infer_github_event_type, normalize_external_event
from .contracts import (
    MAX_WEBHOOK_BODY_BYTES,
    BudgetCap,
    DispatchReceipt,
    EventConflictError,
    EventNotFoundError,
    EventPayloadTooLargeError,
    EventValidationError,
    FilterRules,
    IngressReceipt,
    NormalizedExternalEvent,
    ProviderKind,
    RoutingDecision,
    Subscription,
    TransportKind,
    build_bounded_task_goal,
    evaluate_filter_rules,
)
from .hmac_verify import verify_webhook_request
from .store import EventIngestionStore
from .worker import EventIngestionWorker


@dataclass(frozen=True, slots=True)
class WebhookIngressResult:
    status: Literal["accepted", "duplicate", "conflict"]
    subscription_id: str
    receipt: IngressReceipt
    dispatched: DispatchReceipt | None = None


def _minimized_payload(event: NormalizedExternalEvent) -> dict[str, Any]:
    return {
        "native_event_id": event.native_event_id,
        "event_type": event.event_type,
        "post_kind": event.post_kind,
        "actor_stable_id": event.actor_stable_id,
        "source_url": event.source_url,
        "title": event.title,
        "content_excerpt": event.content_excerpt,
        "references": list(event.references),
        "coverage": event.coverage,
        "metadata": dict(event.metadata),
    }


class EventIngestionService:
    """Owner-scoped subscription control and signature-verified webhook ingress."""

    def __init__(
        self,
        store: EventIngestionStore,
        *,
        worker: EventIngestionWorker | None = None,
    ) -> None:
        self.store = store
        self.worker = worker or EventIngestionWorker(store)

    def create_subscription(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider: ProviderKind,
        transport: TransportKind = "signed_webhook",
        provider_stable_identity: str,
        display_hint: str | None = None,
        event_types: list[str] | None = None,
        filter_rules: FilterRules | None = None,
        goal_template: str,
        profile: str = "default",
        budget_cap: BudgetCap | None = None,
        purpose: str = "",
        consent_ref: str | None = None,
        notification_binding_id: str | None = None,
        notification_policy: Mapping[str, Any] | None = None,
        now: datetime | None = None,
    ) -> tuple[Subscription, str | None]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        sub_id = uuid7()
        sub_ref = f"ev_{secrets.token_urlsafe(24)}"
        signing_secret = secrets.token_hex(32) if transport == "signed_webhook" else None
        sub = Subscription(
            subscription_id=sub_id,
            subscription_ref=sub_ref,
            revision=1,
            generation=1,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            provider=provider,
            transport=transport,
            provider_stable_identity=provider_stable_identity,
            display_hint=display_hint,
            event_types=list(event_types or []),
            filter_rules=filter_rules or FilterRules(),
            goal_template=goal_template,
            profile=profile,
            budget_cap=budget_cap or BudgetCap(),
            purpose=purpose,
            consent_ref=consent_ref,
            notification_binding_id=notification_binding_id,
            notification_policy=dict(notification_policy or {}),
            status="disabled",
            eligibility_state="ok",
            secret_version=1,
            created_at=eval_now,
            updated_at=eval_now,
        )
        created = self.store.create_subscription(sub, signing_secret=signing_secret)
        return created, signing_secret

    def list_subscriptions(self, *, tenant_id: str, owner_user_id: str, limit: int = 100) -> list[Subscription]:
        return self.store.list_subscriptions(tenant_id, owner_user_id, limit=limit)

    def get_subscription(self, *, tenant_id: str, owner_user_id: str, subscription_id: str) -> Subscription:
        sub = self.store.get_subscription(tenant_id, owner_user_id, subscription_id)
        if sub is None:
            raise EventNotFoundError()
        return sub

    def update_subscription(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        expected_revision: int | None = None,
        event_types: list[str] | None = None,
        filter_rules: FilterRules | None = None,
        goal_template: str | None = None,
        profile: str | None = None,
        budget_cap: BudgetCap | None = None,
        display_hint: str | None = None,
        purpose: str | None = None,
    ) -> Subscription:
        return self.store.update_subscription(
            tenant_id,
            owner_user_id,
            subscription_id,
            expected_revision=expected_revision,
            event_types=event_types,
            filter_rules=filter_rules,
            goal_template=goal_template,
            profile=profile,
            budget_cap=budget_cap,
            display_hint=display_hint,
            purpose=purpose,
        )

    def transition_status(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        action: Literal["enable", "pause", "resume", "revoke"],
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription:
        return self.store.transition_subscription_status(
            tenant_id,
            owner_user_id,
            subscription_id,
            action=action,
            expected_revision=expected_revision,
            now=now,
        )

    def rotate_secret(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        grace_seconds: int = 3600,
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> tuple[Subscription, str]:
        new_secret = secrets.token_hex(32)
        updated = self.store.rotate_subscription_secret(
            tenant_id,
            owner_user_id,
            subscription_id,
            new_secret=new_secret,
            grace_seconds=grace_seconds,
            expected_revision=expected_revision,
            now=now,
        )
        return updated, new_secret

    def list_ingress_receipts(
        self, *, tenant_id: str, owner_user_id: str, subscription_id: str, limit: int = 50
    ) -> list[IngressReceipt]:
        return self.store.list_ingress_receipts(tenant_id, owner_user_id, subscription_id, limit=limit)

    def list_dispatch_receipts(
        self, *, tenant_id: str, owner_user_id: str, subscription_id: str, limit: int = 50
    ) -> list[DispatchReceipt]:
        return self.store.list_dispatch_receipts(tenant_id, owner_user_id, subscription_id, limit=limit)

    def ingest_webhook(
        self,
        subscription_ref: str,
        *,
        raw_body: bytes,
        headers: Mapping[str, str],
        now: datetime | None = None,
        tolerance_seconds: int = 300,
        require_timestamp: bool = False,
        dispatch_immediately: bool = False,
    ) -> WebhookIngressResult:
        if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
            raise EventPayloadTooLargeError("PAYLOAD_TOO_LARGE")

        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        resolved = self.store.resolve_subscription_ref(subscription_ref)
        if resolved is None:
            raise EventNotFoundError("SUBSCRIPTION_NOT_FOUND")
        sub, cur_key, prev_key = resolved
        if sub.transport != "signed_webhook":
            raise EventConflictError("SUBSCRIPTION_NOT_WEBHOOK")

        verified = verify_webhook_request(
            provider=sub.provider,
            raw_body=raw_body,
            headers=headers,
            current_key=cur_key,
            previous_key=prev_key,
            now=eval_now,
            tolerance_seconds=tolerance_seconds,
            require_timestamp=require_timestamp,
        )

        # Reject disabled/paused/revoked subscriptions after authenticating signature/headers; never enqueue.
        if sub.status != "enabled":
            raise EventConflictError(f"SUBSCRIPTION_{sub.status.upper()}")

        try:
            parsed = json.loads(raw_body.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise EventValidationError("INVALID_JSON_PAYLOAD") from exc
        if not isinstance(parsed, dict):
            raise EventValidationError("JSON_OBJECT_REQUIRED")

        effective_event_type = verified.event_type
        if sub.provider == "github":
            inferred = infer_github_event_type(parsed)
            if verified.event_type != inferred:
                raise EventValidationError("GITHUB_EVENT_PAYLOAD_MISMATCH")
            effective_event_type = inferred
        elif sub.provider == "webhook":
            # Generic webhooks must not trust unsigned event-type HTTP headers for routing (M2 / R2-03).
            effective_event_type = "webhook.event"

        event = normalize_external_event(
            parsed,
            subscription=sub,
            delivery_id=verified.delivery_id,
            event_type=effective_event_type,
            received_at=eval_now,
            source_timestamp=verified.source_timestamp,
        )
        receipt = IngressReceipt(
            receipt_id=uuid7(),
            tenant_id=sub.tenant_id,
            subscription_id=sub.subscription_id,
            subscription_generation=sub.generation,
            subscription_revision=sub.revision,
            restore_incarnation=1,
            provider=sub.provider,
            transport=sub.transport,
            delivery_id=verified.delivery_id,
            body_sha256=verified.body_sha256,
            signature_key_version=verified.signature_key_version,
            content_type=verified.content_type,
            payload_bytes=len(raw_body),
            minimized_payload=_minimized_payload(event),
            state="pending",
            attempts=0,
            max_attempts=5,
            next_retry_at=eval_now,
            source_created_at=event.source_created_at,
            fetched_at=event.fetched_at,
            received_at=eval_now,
            committed_at=eval_now,
        )
        stored, outcome = self.store.record_ingress_receipt(
            receipt,
            max_events_per_day=sub.budget_cap.max_events_per_day,
            now=eval_now,
        )
        dispatched: DispatchReceipt | None = None
        if outcome == "accepted" and dispatch_immediately:
            dispatched = self.worker.process_one(
                tenant_id=sub.tenant_id,
                subscription_id=sub.subscription_id,
                now=eval_now,
            )
        return WebhookIngressResult(
            status=outcome,
            subscription_id=sub.subscription_id,
            receipt=stored,
            dispatched=dispatched,
        )

    def ingest_normalized_event(
        self,
        sub: Subscription,
        event: NormalizedExternalEvent,
        *,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> Literal["accepted", "duplicate", "conflict"]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        if sub.status != "enabled":
            return "conflict"
        canonical_body = json.dumps(_minimized_payload(event), ensure_ascii=False, sort_keys=True)
        receipt = IngressReceipt(
            receipt_id=uuid7(),
            tenant_id=sub.tenant_id,
            subscription_id=sub.subscription_id,
            subscription_generation=sub.generation,
            subscription_revision=sub.revision,
            restore_incarnation=1,
            provider=sub.provider,
            transport=sub.transport,
            delivery_id=event.native_event_id,
            body_sha256=sha256_hex(canonical_body),
            signature_key_version=None,
            content_type="application/json",
            payload_bytes=min(MAX_WEBHOOK_BODY_BYTES, len(canonical_body.encode("utf-8"))),
            minimized_payload=_minimized_payload(event),
            state="pending",
            attempts=0,
            max_attempts=5,
            next_retry_at=eval_now,
            source_created_at=event.source_created_at,
            fetched_at=event.fetched_at,
            received_at=eval_now,
            committed_at=eval_now,
        )
        _, outcome = self.store.record_ingress_receipt(
            receipt,
            max_events_per_day=sub.budget_cap.max_events_per_day,
            expected_generation=expected_generation,
            expected_lease_owner=expected_lease_owner,
            expected_lease_epoch=expected_lease_epoch,
            expected_restore_incarnation=expected_restore_incarnation,
            now=now,
        )
        return outcome

    def dry_run_subscription(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        payload: dict[str, Any],
        event_type: str = "push",
        delivery_id: str = "dry-run-1",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        sub = self.get_subscription(tenant_id=tenant_id, owner_user_id=owner_user_id, subscription_id=subscription_id)
        event = normalize_external_event(
            payload,
            subscription=sub,
            delivery_id=delivery_id,
            event_type=event_type,
            received_at=eval_now,
        )
        decision: RoutingDecision = evaluate_filter_rules(sub, event, now=eval_now)
        bounded_goal = build_bounded_task_goal(sub, event) if decision.decision == "dispatch" else None
        return {
            "dryRun": True,
            "subscriptionStatus": sub.status,
            "decision": decision.model_dump(mode="json"),
            "wouldDispatch": decision.decision == "dispatch" and sub.status == "enabled",
            "previewGoal": bounded_goal,
            "normalizedEvent": event.model_dump(mode="json"),
        }
