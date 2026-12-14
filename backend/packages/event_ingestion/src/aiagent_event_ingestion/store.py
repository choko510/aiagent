"""Durable PostgreSQL and InMemory inbox/subscription/dispatch stores for AI-08."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

import psycopg
from aiagent_core import commands, control
from aiagent_core.db import Database, Row
from aiagent_domain import uuid7
from psycopg.types.json import Jsonb

from .contracts import (
    BudgetCap,
    CursorState,
    DispatchReceipt,
    EligibilityState,
    EventConflictError,
    EventNotFoundError,
    EventRateLimitError,
    EventValidationError,
    FilterRules,
    IngressReceipt,
    NormalizedExternalEvent,
    Subscription,
    SubscriptionStatus,
    build_bounded_task_goal,
    compute_dispatch_idempotency_key,
    evaluate_filter_rules,
)
from .hmac_verify import KeyCandidate, SecretEncryptionRing, load_secret_ring_from_env

TaskSubmitter = Callable[..., dict[str, str]]


@dataclass(frozen=True, slots=True)
class _EncryptedSecretSlot:
    version: int
    nonce: bytes
    ciphertext: bytes
    key_id: str
    sha256: str
    expires_at: datetime | None = None


class EventIngestionStore(Protocol):
    def create_subscription(
        self,
        sub: Subscription,
        *,
        signing_secret: str | None,
    ) -> Subscription: ...

    def get_subscription(self, tenant_id: str, owner_user_id: str, subscription_id: str) -> Subscription | None: ...

    def list_subscriptions(self, tenant_id: str, owner_user_id: str, *, limit: int = 100) -> list[Subscription]: ...

    def resolve_subscription_ref(
        self, subscription_ref: str
    ) -> tuple[Subscription, KeyCandidate | None, KeyCandidate | None] | None: ...

    def update_subscription(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        expected_revision: int | None = None,
        event_types: list[str] | None = None,
        filter_rules: FilterRules | None = None,
        goal_template: str | None = None,
        profile: str | None = None,
        budget_cap: BudgetCap | None = None,
        display_hint: str | None = None,
        purpose: str | None = None,
    ) -> Subscription: ...

    def transition_subscription_status(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        action: Literal["enable", "pause", "resume", "revoke"],
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription: ...

    def rotate_subscription_secret(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        new_secret: str,
        grace_seconds: int = 3600,
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription: ...

    def update_cursor_state(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        cursor: CursorState,
        eligibility_state: EligibilityState | None = None,
        last_error_code: str | None = None,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> bool: ...

    def record_ingress_receipt(
        self,
        receipt: IngressReceipt,
        *,
        max_events_per_day: int,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> tuple[IngressReceipt, Literal["accepted", "duplicate", "conflict"]]: ...

    def list_ingress_receipts(
        self, tenant_id: str, owner_user_id: str, subscription_id: str, *, limit: int = 50
    ) -> list[IngressReceipt]: ...

    def list_dispatch_receipts(
        self, tenant_id: str, owner_user_id: str, subscription_id: str, *, limit: int = 50
    ) -> list[DispatchReceipt]: ...

    def claim_next_receipt(
        self,
        *,
        worker_id: str,
        lease_seconds: float,
        max_attempts: int,
        tenant_id: str | None = None,
        subscription_id: str | None = None,
        now: datetime | None = None,
    ) -> IngressReceipt | None: ...

    def nack_receipt(
        self,
        tenant_id: str,
        receipt_id: str,
        *,
        lease_epoch: int,
        expected_claim_owner: str | None = None,
        error_code: str,
        retryable: bool,
        backoff_seconds: float,
        now: datetime | None = None,
    ) -> str: ...

    def settle_receipt_tx(
        self,
        receipt: IngressReceipt,
        *,
        expected_lease_epoch: int,
        expected_claim_owner: str | None = None,
        now: datetime | None = None,
    ) -> DispatchReceipt | None: ...


def _utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _event_from_receipt(receipt: IngressReceipt) -> NormalizedExternalEvent:
    p = receipt.minimized_payload
    return NormalizedExternalEvent(
        schema_version="1.0",
        receipt_id=receipt.receipt_id,
        subscription_id=receipt.subscription_id,
        subscription_generation=receipt.subscription_generation,
        provider=receipt.provider,
        transport=receipt.transport,
        native_event_id=str(p.get("native_event_id") or receipt.delivery_id),
        event_type=str(p.get("event_type") or "event"),
        post_kind=p.get("post_kind", "resource_changed"),
        actor_stable_id=str(p.get("actor_stable_id") or ""),
        source_created_at=receipt.source_created_at,
        fetched_at=receipt.fetched_at,
        received_at=receipt.received_at,
        source_url=p.get("source_url"),
        title=str(p.get("title") or ""),
        content_excerpt=str(p.get("content_excerpt") or ""),
        references=list(p.get("references") or []),
        coverage=p.get("coverage", "complete"),
        metadata=dict(p.get("metadata") or {}),
    )


class InMemoryEventIngestionStore:
    """Thread-safe in-memory store with identical fencing, generation, CAS, and idempotency semantics."""

    def __init__(
        self,
        *,
        key_ring: SecretEncryptionRing | None = None,
        task_submitter: TaskSubmitter | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._ring = key_ring or load_secret_ring_from_env(profile="test")
        self._task_submitter = task_submitter
        self._subs: dict[tuple[str, str], Subscription] = {}
        self._ref_index: dict[str, tuple[str, str]] = {}
        self._secrets: dict[tuple[str, str], tuple[_EncryptedSecretSlot | None, _EncryptedSecretSlot | None]] = {}
        self._receipts: dict[tuple[str, str], IngressReceipt] = {}
        self._receipt_dedup: dict[tuple[str, str, str, str], str] = {}
        self._dispatches: dict[tuple[str, str], DispatchReceipt] = {}
        self._dispatch_dedup: dict[tuple[str, str, int, str, str], str] = {}
        self.conflict_audits: list[dict[str, Any]] = []
        self.submitted_tasks: list[dict[str, Any]] = []
        self.restore_incarnation: int = 1
        self.revoked_scopes: set[tuple[str, str, str]] = set()
        self.duplicate_count: int = 0
        self._duplicate_by_sub: dict[tuple[str, str], int] = {}

    def known_tenants(self) -> list[str]:
        with self._lock:
            tids = {tid for (tid, _) in self._subs}
            tids.update(tid for (tid, _) in self._receipts)
            return sorted(tids)

    def receipt_stats(
        self,
        *,
        tenant_id: str | None = None,
        subscription_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        eval_now = _utc(now)
        with self._lock:
            pending = 0
            retry_waiting = 0
            dead_letter = 0
            oldest_pending_at: datetime | None = None
            for r in self._receipts.values():
                if tenant_id is not None and r.tenant_id != tenant_id:
                    continue
                if subscription_id is not None and r.subscription_id != subscription_id:
                    continue
                if r.state == "pending":
                    pending += 1
                    if r.attempts > 0:
                        retry_waiting += 1
                    if oldest_pending_at is None or r.received_at < oldest_pending_at:
                        oldest_pending_at = r.received_at
                elif r.state == "dead_letter":
                    dead_letter += 1
            if subscription_id is not None and tenant_id is not None:
                dup_cnt = self._duplicate_by_sub.get((tenant_id, subscription_id), 0)
            elif tenant_id is not None:
                dup_cnt = sum(v for (tid, _), v in self._duplicate_by_sub.items() if tid == tenant_id)
            else:
                dup_cnt = self.duplicate_count
            lag = max(0.0, (eval_now - oldest_pending_at).total_seconds()) if oldest_pending_at else 0.0
            return {
                "pendingCount": pending,
                "retryCount": retry_waiting,
                "deadLetterCount": dead_letter,
                "duplicateCount": dup_cnt,
                "lagSeconds": round(lag, 3),
            }

    def bump_restore_incarnation(self) -> int:
        with self._lock:
            self.restore_incarnation += 1
            return self.restore_incarnation

    def revoke_scope(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> None:
        with self._lock:
            self.revoked_scopes.add((tenant_id, owner_user_id, workspace_id))

    def _scope_ok(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> bool:
        return (tenant_id, owner_user_id, workspace_id) not in self.revoked_scopes

    def create_subscription(self, sub: Subscription, *, signing_secret: str | None) -> Subscription:
        with self._lock:
            if not self._scope_ok(sub.tenant_id, sub.owner_user_id, sub.workspace_id):
                raise EventValidationError("SCOPE_REVOKED")
            if sub.subscription_ref in self._ref_index:
                raise EventConflictError("SUBSCRIPTION_REF_EXISTS")
            created = sub.model_copy(update={"status": "disabled", "revision": 1, "generation": 1, "secret_version": 1})
            key = (created.tenant_id, created.subscription_id)
            self._subs[key] = created
            self._ref_index[created.subscription_ref] = key
            cur_slot: _EncryptedSecretSlot | None = None
            if signing_secret is not None:
                nonce, ct, kid, h = self._ring.encrypt_secret(
                    signing_secret,
                    tenant_id=created.tenant_id,
                    subscription_id=created.subscription_id,
                    secret_version=1,
                )
                cur_slot = _EncryptedSecretSlot(1, nonce, ct, kid, h)
            self._secrets[key] = (cur_slot, None)
            return created.model_copy(deep=True)

    def get_subscription(self, tenant_id: str, owner_user_id: str, subscription_id: str) -> Subscription | None:
        with self._lock:
            sub = self._subs.get((tenant_id, subscription_id))
            if sub is None or sub.owner_user_id != owner_user_id:
                return None
            return sub.model_copy(deep=True)

    def list_subscriptions(self, tenant_id: str, owner_user_id: str, *, limit: int = 100) -> list[Subscription]:
        with self._lock:
            items = [
                s.model_copy(deep=True)
                for (tid, _), s in self._subs.items()
                if tid == tenant_id and s.owner_user_id == owner_user_id
            ]
            items.sort(key=lambda s: s.created_at, reverse=True)
            return items[:limit]

    def _decrypt_slot(self, sub: Subscription, slot: _EncryptedSecretSlot | None) -> KeyCandidate | None:
        if slot is None:
            return None
        plain = self._ring.decrypt_secret(
            nonce=slot.nonce,
            ciphertext=slot.ciphertext,
            key_id=slot.key_id,
            expected_sha256=slot.sha256,
            tenant_id=sub.tenant_id,
            subscription_id=sub.subscription_id,
            secret_version=slot.version,
        )
        return KeyCandidate(key_version=slot.version, secret=plain.encode("utf-8"), expires_at=slot.expires_at)

    def resolve_subscription_ref(
        self, subscription_ref: str
    ) -> tuple[Subscription, KeyCandidate | None, KeyCandidate | None] | None:
        with self._lock:
            key = self._ref_index.get(subscription_ref)
            if key is None:
                return None
            sub = self._subs.get(key)
            if sub is None or not self._scope_ok(sub.tenant_id, sub.owner_user_id, sub.workspace_id):
                return None
            cur_slot, prev_slot = self._secrets.get(key, (None, None))
            return sub.model_copy(deep=True), self._decrypt_slot(sub, cur_slot), self._decrypt_slot(sub, prev_slot)

    def update_subscription(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        expected_revision: int | None = None,
        event_types: list[str] | None = None,
        filter_rules: FilterRules | None = None,
        goal_template: str | None = None,
        profile: str | None = None,
        budget_cap: BudgetCap | None = None,
        display_hint: str | None = None,
        purpose: str | None = None,
    ) -> Subscription:
        with self._lock:
            key = (tenant_id, subscription_id)
            sub = self._subs.get(key)
            if sub is None or sub.owner_user_id != owner_user_id:
                raise EventNotFoundError()
            if sub.status == "revoked":
                raise EventConflictError("SUBSCRIPTION_REVOKED")
            if expected_revision is not None and sub.revision != expected_revision:
                raise EventConflictError("REVISION_CONFLICT")
            updates: dict[str, Any] = {
                "revision": sub.revision + 1,
                "updated_at": _utc(),
            }
            if event_types is not None:
                updates["event_types"] = list(event_types)
            if filter_rules is not None:
                updates["filter_rules"] = filter_rules
            if goal_template is not None:
                updates["goal_template"] = goal_template
            if profile is not None:
                updates["profile"] = profile
            if budget_cap is not None:
                updates["budget_cap"] = budget_cap
            if display_hint is not None:
                updates["display_hint"] = display_hint
            if purpose is not None:
                updates["purpose"] = purpose
            updated = sub.model_validate({**sub.model_dump(), **updates})
            self._subs[key] = updated
            return updated.model_copy(deep=True)

    def transition_subscription_status(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        action: Literal["enable", "pause", "resume", "revoke"],
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription:
        eval_now = _utc(now)
        with self._lock:
            key = (tenant_id, subscription_id)
            sub = self._subs.get(key)
            if sub is None or sub.owner_user_id != owner_user_id:
                raise EventNotFoundError()
            if expected_revision is not None and sub.revision != expected_revision:
                raise EventConflictError("REVISION_CONFLICT")
            if sub.status == "revoked":
                if action == "revoke":
                    return sub.model_copy(deep=True)
                raise EventConflictError("SUBSCRIPTION_REVOKED")
            if action in ("enable", "resume"):
                if not self._scope_ok(sub.tenant_id, sub.owner_user_id, sub.workspace_id):
                    raise EventConflictError("SCOPE_REVOKED")
                new_status: SubscriptionStatus = "enabled"
                new_gen = sub.generation + (1 if sub.status == "paused" else 0)
            elif action == "pause":
                new_status = "paused"
                new_gen = sub.generation + 1
            elif action == "revoke":
                new_status = "revoked"
                new_gen = sub.generation + 1
            else:
                raise EventValidationError("UNKNOWN_ACTION")

            updated = sub.model_copy(
                update={
                    "status": new_status,
                    "revision": sub.revision + 1,
                    "generation": new_gen,
                    "updated_at": eval_now,
                    "revoked_at": eval_now if new_status == "revoked" else None,
                }
            )
            self._subs[key] = updated
            return updated.model_copy(deep=True)

    def rotate_subscription_secret(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        new_secret: str,
        grace_seconds: int = 3600,
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription:
        eval_now = _utc(now)
        with self._lock:
            key = (tenant_id, subscription_id)
            sub = self._subs.get(key)
            if sub is None or sub.owner_user_id != owner_user_id:
                raise EventNotFoundError()
            if sub.status == "revoked":
                raise EventConflictError("SUBSCRIPTION_REVOKED")
            if expected_revision is not None and sub.revision != expected_revision:
                raise EventConflictError("REVISION_CONFLICT")
            cur_slot, _ = self._secrets.get(key, (None, None))
            next_ver = sub.secret_version + 1
            nonce, ct, kid, h = self._ring.encrypt_secret(
                new_secret,
                tenant_id=tenant_id,
                subscription_id=subscription_id,
                secret_version=next_ver,
            )
            new_cur = _EncryptedSecretSlot(next_ver, nonce, ct, kid, h)
            prev_exp = (
                eval_now + timedelta(seconds=grace_seconds) if cur_slot is not None and grace_seconds > 0 else None
            )
            new_prev = (
                _EncryptedSecretSlot(
                    cur_slot.version,
                    cur_slot.nonce,
                    cur_slot.ciphertext,
                    cur_slot.key_id,
                    cur_slot.sha256,
                    expires_at=prev_exp,
                )
                if cur_slot is not None and prev_exp is not None
                else None
            )
            self._secrets[key] = (new_cur, new_prev)
            updated = sub.model_copy(
                update={
                    "secret_version": next_ver,
                    "revision": sub.revision + 1,
                    "previous_secret_expires_at": prev_exp,
                    "updated_at": eval_now,
                }
            )
            self._subs[key] = updated
            return updated.model_copy(deep=True)

    def update_cursor_state(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        cursor: CursorState,
        eligibility_state: EligibilityState | None = None,
        last_error_code: str | None = None,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> bool:
        del expected_lease_owner, expected_lease_epoch, expected_restore_incarnation
        eval_now = _utc(now)
        with self._lock:
            key = (tenant_id, subscription_id)
            sub = self._subs.get(key)
            if sub is None:
                return False
            if expected_generation is not None and (
                sub.status != "enabled" or int(sub.generation) != int(expected_generation)
            ):
                return False
            updates: dict[str, Any] = {
                "cursor_state": cursor,
                "updated_at": eval_now,
                "last_error_code": last_error_code,
            }
            if eligibility_state is not None:
                updates["eligibility_state"] = eligibility_state
            self._subs[key] = sub.model_copy(update=updates)
            return True

    def record_ingress_receipt(
        self,
        receipt: IngressReceipt,
        *,
        max_events_per_day: int,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> tuple[IngressReceipt, Literal["accepted", "duplicate", "conflict"]]:
        del expected_generation, expected_lease_owner, expected_lease_epoch, expected_restore_incarnation
        eval_now = _utc(now)
        with self._lock:
            dedup_key = (receipt.tenant_id, receipt.subscription_id, receipt.provider, receipt.delivery_id)
            existing_id = self._receipt_dedup.get(dedup_key)
            if existing_id is not None:
                existing = self._receipts[(receipt.tenant_id, existing_id)]
                if existing.body_sha256 == receipt.body_sha256:
                    self.duplicate_count += 1
                    skey = (receipt.tenant_id, receipt.subscription_id)
                    self._duplicate_by_sub[skey] = self._duplicate_by_sub.get(skey, 0) + 1
                    return existing.model_copy(deep=True), "duplicate"
                self.conflict_audits.append(
                    {
                        "tenantId": receipt.tenant_id,
                        "subscriptionId": receipt.subscription_id,
                        "provider": receipt.provider,
                        "deliveryId": receipt.delivery_id,
                        "expectedSha256": existing.body_sha256,
                        "receivedSha256": receipt.body_sha256,
                        "recordedAt": eval_now.isoformat(),
                    }
                )
                return existing.model_copy(deep=True), "conflict"

            # GitHub webhooks do not include a signed provider delivery ID, so conservatively deduplicate
            # identical signed payloads per subscription persistently (no expiring 600s replay window).
            if receipt.provider == "github":
                for r in self._receipts.values():
                    if (
                        r.tenant_id == receipt.tenant_id
                        and r.subscription_id == receipt.subscription_id
                        and r.provider == "github"
                        and r.body_sha256 == receipt.body_sha256
                    ):
                        self.duplicate_count += 1
                        skey = (receipt.tenant_id, receipt.subscription_id)
                        self._duplicate_by_sub[skey] = self._duplicate_by_sub.get(skey, 0) + 1
                        return r.model_copy(deep=True), "duplicate"

            day_start = eval_now.replace(hour=0, minute=0, second=0, microsecond=0)
            day_count = sum(
                1
                for r in self._receipts.values()
                if r.tenant_id == receipt.tenant_id
                and r.subscription_id == receipt.subscription_id
                and r.committed_at >= day_start
            )
            if day_count >= max_events_per_day:
                raise EventRateLimitError("DAILY_EVENT_CAP_EXCEEDED")

            stored = receipt.model_copy(
                update={"restore_incarnation": self.restore_incarnation, "committed_at": eval_now}
            )
            self._receipts[(stored.tenant_id, stored.receipt_id)] = stored
            self._receipt_dedup[dedup_key] = stored.receipt_id
            sub_key = (stored.tenant_id, stored.subscription_id)
            if sub_key in self._subs:
                self._subs[sub_key] = self._subs[sub_key].model_copy(
                    update={"last_delivery_at": eval_now, "updated_at": eval_now}
                )
            return stored.model_copy(deep=True), "accepted"

    def list_ingress_receipts(
        self, tenant_id: str, owner_user_id: str, subscription_id: str, *, limit: int = 50
    ) -> list[IngressReceipt]:
        with self._lock:
            sub = self._subs.get((tenant_id, subscription_id))
            if sub is None or sub.owner_user_id != owner_user_id:
                raise EventNotFoundError()
            rows = [
                r.model_copy(deep=True)
                for r in self._receipts.values()
                if r.tenant_id == tenant_id and r.subscription_id == subscription_id
            ]
            rows.sort(key=lambda r: r.committed_at, reverse=True)
            return rows[:limit]

    def list_dispatch_receipts(
        self, tenant_id: str, owner_user_id: str, subscription_id: str, *, limit: int = 50
    ) -> list[DispatchReceipt]:
        with self._lock:
            sub = self._subs.get((tenant_id, subscription_id))
            if sub is None or sub.owner_user_id != owner_user_id:
                raise EventNotFoundError()
            rows = [
                d.model_copy(deep=True)
                for d in self._dispatches.values()
                if d.tenant_id == tenant_id and d.subscription_id == subscription_id
            ]
            rows.sort(key=lambda d: d.dispatched_at, reverse=True)
            return rows[:limit]

    def claim_next_receipt(
        self,
        *,
        worker_id: str,
        lease_seconds: float,
        max_attempts: int,
        tenant_id: str | None = None,
        subscription_id: str | None = None,
        now: datetime | None = None,
    ) -> IngressReceipt | None:
        eval_now = _utc(now)
        with self._lock:
            for key, rec in list(self._receipts.items()):
                if tenant_id is not None and rec.tenant_id != tenant_id:
                    continue
                if subscription_id is not None and rec.subscription_id != subscription_id:
                    continue
                eff_max = min(max_attempts, rec.max_attempts)
                if (
                    rec.state == "leased"
                    and rec.lease_expires_at is not None
                    and rec.lease_expires_at <= eval_now
                    and rec.attempts >= eff_max
                ):
                    self._receipts[key] = rec.model_copy(
                        update={
                            "state": "dead_letter",
                            "claim_owner": None,
                            "lease_expires_at": None,
                            "dead_lettered_at": eval_now,
                            "last_error_code": "ATTEMPTS_EXHAUSTED_LEASE_EXPIRED",
                        }
                    )

            candidates: list[IngressReceipt] = []
            for rec in self._receipts.values():
                if tenant_id is not None and rec.tenant_id != tenant_id:
                    continue
                if subscription_id is not None and rec.subscription_id != subscription_id:
                    continue
                eff_max = min(max_attempts, rec.max_attempts)
                if rec.attempts >= eff_max:
                    continue
                if (rec.state == "pending" and rec.next_retry_at <= eval_now) or (
                    rec.state == "leased" and rec.lease_expires_at is not None and rec.lease_expires_at <= eval_now
                ):
                    candidates.append(rec)

            if not candidates:
                return None
            candidates.sort(key=lambda r: (r.next_retry_at, r.received_at, r.receipt_id))
            chosen = candidates[0]
            claimed = chosen.model_copy(
                update={
                    "state": "leased",
                    "claim_owner": worker_id,
                    "lease_epoch": chosen.lease_epoch + 1,
                    "lease_expires_at": eval_now + timedelta(seconds=lease_seconds),
                    "attempts": chosen.attempts + 1,
                }
            )
            self._receipts[(chosen.tenant_id, chosen.receipt_id)] = claimed
            return claimed.model_copy(deep=True)

    def nack_receipt(
        self,
        tenant_id: str,
        receipt_id: str,
        *,
        lease_epoch: int,
        expected_claim_owner: str | None = None,
        error_code: str,
        retryable: bool,
        backoff_seconds: float,
        now: datetime | None = None,
    ) -> str:
        eval_now = _utc(now)
        with self._lock:
            key = (tenant_id, receipt_id)
            rec = self._receipts.get(key)
            if (
                rec is None
                or rec.state != "leased"
                or rec.lease_epoch != lease_epoch
                or (expected_claim_owner is not None and rec.claim_owner != expected_claim_owner)
                or rec.lease_expires_at is None
                or rec.lease_expires_at <= eval_now
            ):
                return "STALE"
            if not retryable or rec.attempts >= rec.max_attempts:
                self._receipts[key] = rec.model_copy(
                    update={
                        "state": "dead_letter",
                        "claim_owner": None,
                        "lease_expires_at": None,
                        "dead_lettered_at": eval_now,
                        "last_error_code": error_code,
                    }
                )
                return "DEAD_LETTER"
            self._receipts[key] = rec.model_copy(
                update={
                    "state": "pending",
                    "claim_owner": None,
                    "lease_expires_at": None,
                    "next_retry_at": eval_now + timedelta(seconds=max(0.0, backoff_seconds)),
                    "last_error_code": error_code,
                }
            )
            return "RETRY"

    def settle_receipt_tx(
        self,
        receipt: IngressReceipt,
        *,
        expected_lease_epoch: int,
        expected_claim_owner: str | None = None,
        now: datetime | None = None,
    ) -> DispatchReceipt | None:
        eval_now = _utc(now)
        with self._lock:
            rkey = (receipt.tenant_id, receipt.receipt_id)
            cur_rec = self._receipts.get(rkey)
            if (
                cur_rec is None
                or cur_rec.state != "leased"
                or cur_rec.lease_epoch != expected_lease_epoch
                or (expected_claim_owner is not None and cur_rec.claim_owner != expected_claim_owner)
                or cur_rec.lease_expires_at is None
                or cur_rec.lease_expires_at <= eval_now
            ):
                return None

            sub = self._subs.get((cur_rec.tenant_id, cur_rec.subscription_id))
            if sub is None:
                return self._finalize_non_dispatch(
                    cur_rec, sub=None, decision="blocked", reason_code="SUBSCRIPTION_NOT_FOUND", now=eval_now
                )

            if sub.status != "enabled":
                return self._finalize_non_dispatch(
                    cur_rec, sub=sub, decision="blocked", reason_code=f"SUBSCRIPTION_{sub.status.upper()}", now=eval_now
                )
            if sub.generation != cur_rec.subscription_generation:
                return self._finalize_non_dispatch(
                    cur_rec, sub=sub, decision="blocked", reason_code="GENERATION_MISMATCH", now=eval_now
                )
            if not self._scope_ok(sub.tenant_id, sub.owner_user_id, sub.workspace_id):
                return self._finalize_non_dispatch(
                    cur_rec, sub=sub, decision="blocked", reason_code="SCOPE_REVOKED", now=eval_now
                )
            if cur_rec.restore_incarnation != self.restore_incarnation:
                return self._finalize_non_dispatch(
                    cur_rec, sub=sub, decision="blocked", reason_code="RESTORE_FENCED", now=eval_now
                )

            event = _event_from_receipt(cur_rec)
            routing = evaluate_filter_rules(sub, event, now=eval_now)
            if routing.decision != "dispatch":
                final_decision: Literal["filtered_out", "blocked", "quarantined"] = (
                    "blocked"
                    if routing.decision == "blocked"
                    else ("quarantined" if routing.decision == "quarantined" else "filtered_out")
                )
                return self._finalize_non_dispatch(
                    cur_rec, sub=sub, decision=final_decision, reason_code=routing.reason_code, now=eval_now
                )

            # Check daily task cap.
            day_start = eval_now.replace(hour=0, minute=0, second=0, microsecond=0)
            today_dispatches = sum(
                1
                for d in self._dispatches.values()
                if d.tenant_id == sub.tenant_id
                and d.subscription_id == sub.subscription_id
                and d.decision == "dispatch"
                and d.dispatched_at >= day_start
            )
            if today_dispatches >= sub.budget_cap.max_tasks_per_day:
                return self._finalize_non_dispatch(
                    cur_rec, sub=sub, decision="blocked", reason_code="DAILY_TASK_BUDGET_EXCEEDED", now=eval_now
                )

            idem_key = compute_dispatch_idempotency_key(
                tenant_id=sub.tenant_id,
                subscription_id=sub.subscription_id,
                subscription_generation=sub.generation,
                provider=cur_rec.provider,
                delivery_id=cur_rec.delivery_id,
            )
            dd_key = (sub.tenant_id, sub.subscription_id, sub.generation, cur_rec.provider, cur_rec.delivery_id)
            if dd_key in self._dispatch_dedup:
                existing_d = self._dispatches[(sub.tenant_id, self._dispatch_dedup[dd_key])]
                self._receipts[rkey] = cur_rec.model_copy(
                    update={"state": "dispatched", "claim_owner": None, "lease_expires_at": None}
                )
                return existing_d.model_copy(deep=True)

            goal_text = build_bounded_task_goal(sub, event)
            trigger_key = f"event:{sub.subscription_id}:g{sub.generation}:{cur_rec.provider}:{cur_rec.delivery_id}"
            if self._task_submitter is not None:
                task_out = self._task_submitter(
                    tenant_id=sub.tenant_id,
                    owner_user_id=sub.owner_user_id,
                    workspace_id=sub.workspace_id,
                    goal=goal_text,
                    profile=sub.profile,
                    trigger_key=trigger_key,
                    token_budget=sub.budget_cap.token_budget_per_task,
                    max_tool_calls=sub.budget_cap.max_tool_calls_per_task,
                )
            else:
                task_out = {"taskId": uuid7(), "runId": uuid7()}
                self.submitted_tasks.append(
                    {
                        "taskId": task_out["taskId"],
                        "runId": task_out["runId"],
                        "tenantId": sub.tenant_id,
                        "ownerUserId": sub.owner_user_id,
                        "workspaceId": sub.workspace_id,
                        "goal": goal_text,
                        "profile": sub.profile,
                        "triggerKey": trigger_key,
                        "idempotencyKey": idem_key,
                    }
                )

            dispatch = DispatchReceipt(
                dispatch_id=uuid7(),
                tenant_id=sub.tenant_id,
                subscription_id=sub.subscription_id,
                subscription_generation=sub.generation,
                subscription_revision=sub.revision,
                receipt_id=cur_rec.receipt_id,
                provider=cur_rec.provider,
                delivery_id=cur_rec.delivery_id,
                idempotency_key=idem_key,
                decision="dispatch",
                reason_code=routing.reason_code,
                task_id=task_out["taskId"],
                run_id=task_out["runId"],
                restore_incarnation=self.restore_incarnation,
                dispatched_at=eval_now,
            )
            self._dispatches[(sub.tenant_id, dispatch.dispatch_id)] = dispatch
            self._dispatch_dedup[dd_key] = dispatch.dispatch_id
            self._receipts[rkey] = cur_rec.model_copy(
                update={"state": "dispatched", "claim_owner": None, "lease_expires_at": None, "last_error_code": None}
            )
            self._subs[(sub.tenant_id, sub.subscription_id)] = sub.model_copy(
                update={"last_dispatch_at": eval_now, "last_error_code": None, "updated_at": eval_now}
            )
            return dispatch.model_copy(deep=True)

    def _finalize_non_dispatch(
        self,
        rec: IngressReceipt,
        *,
        sub: Subscription | None,
        decision: Literal["filtered_out", "blocked", "quarantined"],
        reason_code: str,
        now: datetime,
    ) -> DispatchReceipt:
        idem_key = compute_dispatch_idempotency_key(
            tenant_id=rec.tenant_id,
            subscription_id=rec.subscription_id,
            subscription_generation=rec.subscription_generation,
            provider=rec.provider,
            delivery_id=rec.delivery_id,
        )
        dispatch = DispatchReceipt(
            dispatch_id=uuid7(),
            tenant_id=rec.tenant_id,
            subscription_id=rec.subscription_id,
            subscription_generation=rec.subscription_generation,
            subscription_revision=rec.subscription_revision,
            receipt_id=rec.receipt_id,
            provider=rec.provider,
            delivery_id=rec.delivery_id,
            idempotency_key=idem_key,
            decision=decision,
            reason_code=reason_code,
            task_id=None,
            run_id=None,
            restore_incarnation=self.restore_incarnation,
            dispatched_at=now,
        )
        self._dispatches[(rec.tenant_id, dispatch.dispatch_id)] = dispatch
        self._receipts[(rec.tenant_id, rec.receipt_id)] = rec.model_copy(
            update={"state": decision, "claim_owner": None, "lease_expires_at": None, "last_error_code": reason_code}
        )
        if sub is not None:
            self._subs[(sub.tenant_id, sub.subscription_id)] = sub.model_copy(
                update={
                    "last_error_code": reason_code if decision != "filtered_out" else sub.last_error_code,
                    "updated_at": now,
                }
            )
        return dispatch.model_copy(deep=True)


def _row_to_subscription(row: Row) -> Subscription:
    cursor_raw = row.get("cursor_json")
    return Subscription(
        subscription_id=str(row["id"]),
        subscription_ref=str(row["subscription_ref"]),
        revision=int(row["revision"]),
        generation=int(row["generation"]),
        tenant_id=str(row["tenant_id"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        provider=row["provider"],
        transport=row["transport"],
        provider_stable_identity=str(row["provider_stable_identity"]),
        display_hint=row.get("display_hint"),
        event_types=list(row.get("event_types_json") or []),
        filter_rules=FilterRules.model_validate(dict(row.get("filter_rules_json") or {})),
        goal_template=str(row["goal_template"]),
        profile=str(row["profile_code"]),
        budget_cap=BudgetCap.model_validate(dict(row.get("budget_cap_json") or {})),
        purpose=str(row.get("purpose") or ""),
        consent_ref=row.get("consent_ref"),
        notification_binding_id=str(row["notification_binding_id"])
        if row.get("notification_binding_id") is not None
        else None,
        notification_policy=dict(row.get("notification_policy_json") or {}),
        status=row["status"],
        eligibility_state=row["eligibility_state"],
        secret_version=int(row["secret_version"]),
        previous_secret_expires_at=row.get("prev_secret_expires_at"),
        cursor_state=CursorState.model_validate(dict(cursor_raw)) if isinstance(cursor_raw, dict) else None,
        last_delivery_at=row.get("last_delivery_at"),
        last_dispatch_at=row.get("last_dispatch_at"),
        last_error_code=row.get("last_error_code"),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        revoked_at=row.get("revoked_at"),
    )


def _row_to_receipt(row: Row) -> IngressReceipt:
    return IngressReceipt(
        receipt_id=str(row["id"]),
        tenant_id=str(row["tenant_id"]),
        subscription_id=str(row["subscription_id"]),
        subscription_generation=int(row["subscription_generation"]),
        subscription_revision=int(row["subscription_revision"]),
        restore_incarnation=int(row["restore_incarnation"]),
        provider=row["provider"],
        transport=row["transport"],
        delivery_id=str(row["delivery_id"]),
        body_sha256=str(row["body_sha256"]),
        signature_key_version=int(row["signature_key_version"])
        if row.get("signature_key_version") is not None
        else None,
        content_type=str(row["content_type"]),
        payload_bytes=int(row["payload_bytes"]),
        minimized_payload=dict(row.get("minimized_payload_json") or {}),
        state=row["state"],
        claim_owner=row.get("claim_owner"),
        lease_epoch=int(row["lease_epoch"]),
        lease_expires_at=row.get("lease_expires_at"),
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        next_retry_at=row["next_retry_at"],
        dead_lettered_at=row.get("dead_lettered_at"),
        last_error_code=row.get("last_error_code"),
        source_created_at=row.get("source_created_at"),
        fetched_at=row.get("fetched_at"),
        received_at=row["received_at"],
        committed_at=row["committed_at"],
    )


def _row_to_dispatch(row: Row) -> DispatchReceipt:
    return DispatchReceipt(
        dispatch_id=str(row["id"]),
        tenant_id=str(row["tenant_id"]),
        subscription_id=str(row["subscription_id"]),
        subscription_generation=int(row["subscription_generation"]),
        subscription_revision=int(row["subscription_revision"]),
        receipt_id=str(row["receipt_id"]),
        provider=row["provider"],
        delivery_id=str(row["delivery_id"]),
        idempotency_key=str(row["idempotency_key"]),
        decision=row["decision"],
        reason_code=str(row["reason_code"]),
        task_id=str(row["task_id"]) if row.get("task_id") is not None else None,
        run_id=str(row["run_id"]) if row.get("run_id") is not None else None,
        restore_incarnation=int(row["restore_incarnation"]),
        dispatched_at=row["dispatched_at"],
    )


_SUBSCRIPTION_PUBLIC_COLS = (
    "tenant_id, id, owner_user_id, workspace_id, subscription_ref, provider, transport,"
    " provider_stable_identity, display_hint, event_types_json, filter_rules_json,"
    " goal_template, profile_code, budget_cap_json, purpose, consent_ref, notification_binding_id, notification_policy_json,"
    " status, eligibility_state, revision, generation, secret_version, prev_secret_expires_at,"
    " cursor_json, last_delivery_at, last_dispatch_at, last_error_code,"
    " created_at, updated_at, revoked_at"
)


class PostgresEventIngestionStore:
    """Durable PostgreSQL store using RLS, FOR UPDATE SKIP LOCKED inbox, and single-TX Task dispatch."""

    def __init__(self, db: Database, *, key_ring: SecretEncryptionRing | None = None) -> None:
        self._db = db
        self._ring = key_ring
        self._dup_lock = threading.Lock()
        self._duplicate_by_sub: dict[tuple[str, str], int] = {}

    def _inc_dup(self, tenant_id: str, subscription_id: str) -> None:
        with self._dup_lock:
            k = (tenant_id, subscription_id)
            self._duplicate_by_sub[k] = self._duplicate_by_sub.get(k, 0) + 1

    def _get_ring(self) -> SecretEncryptionRing:
        return self._ring or load_secret_ring_from_env()

    def create_subscription(self, sub: Subscription, *, signing_secret: str | None) -> Subscription:
        ring = self._get_ring()
        nonce: bytes | None = None
        ct: bytes | None = None
        kid: str | None = None
        sec_hash: str | None = None
        if signing_secret is not None:
            nonce, ct, kid, sec_hash = ring.encrypt_secret(
                signing_secret,
                tenant_id=sub.tenant_id,
                subscription_id=sub.subscription_id,
                secret_version=1,
            )
        with self._db.tx(tenant=sub.tenant_id) as c:
            if not control.scope_active(c, sub.tenant_id, sub.owner_user_id, sub.workspace_id):
                raise EventValidationError("SCOPE_REVOKED")
            row = c.execute(
                "INSERT INTO agent.event_subscriptions(tenant_id, id, owner_user_id, workspace_id,"
                " subscription_ref, provider, transport, provider_stable_identity, display_hint,"
                " event_types_json, filter_rules_json, goal_template, profile_code, budget_cap_json,"
                " purpose, consent_ref, notification_binding_id, notification_policy_json,"
                " status, eligibility_state, revision, generation, secret_version,"
                " secret_nonce, secret_ciphertext, secret_key_id, secret_sha256)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'disabled','ok',1,1,1,%s,%s,%s,%s)"
                " RETURNING *",
                (
                    sub.tenant_id,
                    sub.subscription_id,
                    sub.owner_user_id,
                    sub.workspace_id,
                    sub.subscription_ref,
                    sub.provider,
                    sub.transport,
                    sub.provider_stable_identity,
                    sub.display_hint,
                    Jsonb(list(sub.event_types)),
                    Jsonb(sub.filter_rules.model_dump(mode="json")),
                    sub.goal_template,
                    sub.profile,
                    Jsonb(sub.budget_cap.model_dump(mode="json")),
                    sub.purpose,
                    sub.consent_ref,
                    sub.notification_binding_id,
                    Jsonb(dict(sub.notification_policy)),
                    nonce,
                    ct,
                    kid,
                    sec_hash,
                ),
            ).fetchone()
        assert row is not None
        return _row_to_subscription(row)

    def get_subscription(self, tenant_id: str, owner_user_id: str, subscription_id: str) -> Subscription | None:
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                f"SELECT {_SUBSCRIPTION_PUBLIC_COLS} FROM agent.event_subscriptions"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (tenant_id, subscription_id, owner_user_id),
            ).fetchone()
        return _row_to_subscription(row) if row is not None else None

    def list_subscriptions(self, tenant_id: str, owner_user_id: str, *, limit: int = 100) -> list[Subscription]:
        with self._db.tx(tenant=tenant_id) as c:
            rows = c.execute(
                f"SELECT {_SUBSCRIPTION_PUBLIC_COLS} FROM agent.event_subscriptions"
                " WHERE tenant_id=%s AND owner_user_id=%s ORDER BY created_at DESC LIMIT %s",
                (tenant_id, owner_user_id, max(1, min(limit, 200))),
            ).fetchall()
        return [_row_to_subscription(r) for r in rows]

    def receipt_stats(
        self,
        *,
        tenant_id: str,
        subscription_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        del now
        with self._db.tx(tenant=tenant_id) as c:
            sub_filter = " AND subscription_id=%s" if subscription_id is not None else ""
            params: tuple[Any, ...] = (tenant_id, subscription_id) if subscription_id is not None else (tenant_id,)
            row = c.execute(
                "SELECT"
                " count(*) FILTER (WHERE state='pending')::int AS pending_count,"
                " count(*) FILTER (WHERE state='pending' AND attempts > 0)::int AS retry_count,"
                " count(*) FILTER (WHERE state='dead_letter')::int AS dead_letter_count,"
                " COALESCE(EXTRACT(EPOCH FROM (now() - min(received_at) FILTER (WHERE state='pending'))), 0.0)::double precision AS lag_seconds"
                f" FROM agent.event_ingress_receipts WHERE tenant_id=%s{sub_filter}",
                params,
            ).fetchone()
        assert row is not None
        with self._dup_lock:
            if subscription_id is not None:
                dup_cnt = self._duplicate_by_sub.get((tenant_id, subscription_id), 0)
            else:
                dup_cnt = sum(v for (tid, _), v in self._duplicate_by_sub.items() if tid == tenant_id)
        return {
            "pendingCount": int(row["pending_count"]),
            "retryCount": int(row["retry_count"]),
            "deadLetterCount": int(row["dead_letter_count"]),
            "duplicateCount": dup_cnt,
            "lagSeconds": round(max(0.0, float(row["lag_seconds"])), 3),
        }

    def resolve_subscription_ref(
        self, subscription_ref: str
    ) -> tuple[Subscription, KeyCandidate | None, KeyCandidate | None] | None:
        with self._db.conn() as c:
            resolved = c.execute(
                "SELECT tenant_id, subscription_id FROM agent.resolve_event_subscription_ref(%s)",
                (subscription_ref,),
            ).fetchone()
        if resolved is None:
            return None
        tid = str(resolved["tenant_id"])
        sid = str(resolved["subscription_id"])
        with self._db.tx(tenant=tid) as c:
            row = c.execute(
                "SELECT * FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s",
                (tid, sid),
            ).fetchone()
        if row is None:
            return None
        sub = _row_to_subscription(row)
        ring = self._get_ring()
        cur_key: KeyCandidate | None = None
        prev_key: KeyCandidate | None = None
        if row.get("secret_ciphertext") is not None and row.get("secret_nonce") is not None:
            plain = ring.decrypt_secret(
                nonce=bytes(row["secret_nonce"]),
                ciphertext=bytes(row["secret_ciphertext"]),
                key_id=str(row["secret_key_id"]),
                expected_sha256=str(row["secret_sha256"]),
                tenant_id=tid,
                subscription_id=sid,
                secret_version=int(row["secret_version"]),
            )
            cur_key = KeyCandidate(key_version=int(row["secret_version"]), secret=plain.encode("utf-8"))
        if (
            row.get("prev_secret_ciphertext") is not None
            and row.get("prev_secret_nonce") is not None
            and row.get("prev_secret_version") is not None
        ):
            p_plain = ring.decrypt_secret(
                nonce=bytes(row["prev_secret_nonce"]),
                ciphertext=bytes(row["prev_secret_ciphertext"]),
                key_id=str(row["prev_secret_key_id"]),
                expected_sha256=str(row["prev_secret_sha256"]),
                tenant_id=tid,
                subscription_id=sid,
                secret_version=int(row["prev_secret_version"]),
            )
            prev_key = KeyCandidate(
                key_version=int(row["prev_secret_version"]),
                secret=p_plain.encode("utf-8"),
                expires_at=row.get("prev_secret_expires_at"),
            )
        return sub, cur_key, prev_key

    def update_subscription(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        expected_revision: int | None = None,
        event_types: list[str] | None = None,
        filter_rules: FilterRules | None = None,
        goal_template: str | None = None,
        profile: str | None = None,
        budget_cap: BudgetCap | None = None,
        display_hint: str | None = None,
        purpose: str | None = None,
    ) -> Subscription:
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "SELECT pg_advisory_xact_lock(hashtext('event_sub:' || %s || ':' || %s))",
                (tenant_id, subscription_id),
            )
            row = c.execute(
                "SELECT * FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s AND owner_user_id=%s FOR UPDATE",
                (tenant_id, subscription_id, owner_user_id),
            ).fetchone()
            if row is None:
                raise EventNotFoundError()
            if row["status"] == "revoked":
                raise EventConflictError("SUBSCRIPTION_REVOKED")
            if expected_revision is not None and int(row["revision"]) != expected_revision:
                raise EventConflictError("REVISION_CONFLICT")
            cur_sub = _row_to_subscription(row)
            next_sub = cur_sub.model_validate(
                {
                    **cur_sub.model_dump(),
                    "event_types": list(event_types) if event_types is not None else cur_sub.event_types,
                    "filter_rules": filter_rules if filter_rules is not None else cur_sub.filter_rules,
                    "goal_template": goal_template if goal_template is not None else cur_sub.goal_template,
                    "profile": profile if profile is not None else cur_sub.profile,
                    "budget_cap": budget_cap if budget_cap is not None else cur_sub.budget_cap,
                    "display_hint": display_hint if display_hint is not None else cur_sub.display_hint,
                    "purpose": purpose if purpose is not None else cur_sub.purpose,
                }
            )
            updated = c.execute(
                "UPDATE agent.event_subscriptions SET event_types_json=%s, filter_rules_json=%s, goal_template=%s,"
                " profile_code=%s, budget_cap_json=%s, display_hint=%s, purpose=%s,"
                " revision=revision+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s RETURNING *",
                (
                    Jsonb(list(next_sub.event_types)),
                    Jsonb(next_sub.filter_rules.model_dump(mode="json")),
                    next_sub.goal_template,
                    next_sub.profile,
                    Jsonb(next_sub.budget_cap.model_dump(mode="json")),
                    next_sub.display_hint,
                    next_sub.purpose,
                    tenant_id,
                    subscription_id,
                    owner_user_id,
                ),
            ).fetchone()
        assert updated is not None
        return _row_to_subscription(updated)

    def transition_subscription_status(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        action: Literal["enable", "pause", "resume", "revoke"],
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription:
        del now
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "SELECT pg_advisory_xact_lock(hashtext('event_sub:' || %s || ':' || %s))",
                (tenant_id, subscription_id),
            )
            row = c.execute(
                "SELECT * FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s AND owner_user_id=%s FOR UPDATE",
                (tenant_id, subscription_id, owner_user_id),
            ).fetchone()
            if row is None:
                raise EventNotFoundError()
            if expected_revision is not None and int(row["revision"]) != expected_revision:
                raise EventConflictError("REVISION_CONFLICT")
            if row["status"] == "revoked":
                if action == "revoke":
                    return _row_to_subscription(row)
                raise EventConflictError("SUBSCRIPTION_REVOKED")

            if action in ("enable", "resume"):
                if not control.scope_active(c, tenant_id, owner_user_id, str(row["workspace_id"])):
                    raise EventConflictError("SCOPE_REVOKED")
                new_status: SubscriptionStatus = "enabled"
                gen_inc = 1 if row["status"] == "paused" else 0
                revoked_sql = "NULL"
            elif action == "pause":
                new_status = "paused"
                gen_inc = 1
                revoked_sql = "NULL"
            elif action == "revoke":
                new_status = "revoked"
                gen_inc = 1
                revoked_sql = "now()"
            else:
                raise EventValidationError("UNKNOWN_ACTION")

            updated = c.execute(
                f"UPDATE agent.event_subscriptions SET status=%s, revision=revision+1, generation=generation+%s,"
                f" revoked_at={revoked_sql}, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s RETURNING *",
                (new_status, gen_inc, tenant_id, subscription_id, owner_user_id),
            ).fetchone()
        assert updated is not None
        return _row_to_subscription(updated)

    def rotate_subscription_secret(
        self,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        *,
        new_secret: str,
        grace_seconds: int = 3600,
        expected_revision: int | None = None,
        now: datetime | None = None,
    ) -> Subscription:
        del now
        ring = self._get_ring()
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s AND owner_user_id=%s FOR UPDATE",
                (tenant_id, subscription_id, owner_user_id),
            ).fetchone()
            if row is None:
                raise EventNotFoundError()
            if row["status"] == "revoked":
                raise EventConflictError("SUBSCRIPTION_REVOKED")
            if expected_revision is not None and int(row["revision"]) != expected_revision:
                raise EventConflictError("REVISION_CONFLICT")

            next_ver = int(row["secret_version"]) + 1
            nonce, ct, kid, sec_hash = ring.encrypt_secret(
                new_secret,
                tenant_id=tenant_id,
                subscription_id=subscription_id,
                secret_version=next_ver,
            )
            if row.get("secret_ciphertext") is not None and grace_seconds > 0:
                updated = c.execute(
                    "UPDATE agent.event_subscriptions"
                    " SET prev_secret_version=secret_version, prev_secret_nonce=secret_nonce,"
                    " prev_secret_ciphertext=secret_ciphertext, prev_secret_key_id=secret_key_id,"
                    " prev_secret_sha256=secret_sha256,"
                    " prev_secret_expires_at=now() + make_interval(secs => %s),"
                    " secret_version=%s, secret_nonce=%s, secret_ciphertext=%s, secret_key_id=%s, secret_sha256=%s,"
                    " revision=revision+1, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s RETURNING *",
                    (
                        grace_seconds,
                        next_ver,
                        nonce,
                        ct,
                        kid,
                        sec_hash,
                        tenant_id,
                        subscription_id,
                        owner_user_id,
                    ),
                ).fetchone()
            else:
                updated = c.execute(
                    "UPDATE agent.event_subscriptions"
                    " SET prev_secret_version=NULL, prev_secret_nonce=NULL, prev_secret_ciphertext=NULL,"
                    " prev_secret_key_id=NULL, prev_secret_sha256=NULL, prev_secret_expires_at=NULL,"
                    " secret_version=%s, secret_nonce=%s, secret_ciphertext=%s, secret_key_id=%s, secret_sha256=%s,"
                    " revision=revision+1, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s RETURNING *",
                    (next_ver, nonce, ct, kid, sec_hash, tenant_id, subscription_id, owner_user_id),
                ).fetchone()
        assert updated is not None
        return _row_to_subscription(updated)

    def claim_poll_lease(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        owner: str,
        lease_seconds: int = 60,
        now: datetime | None = None,
    ) -> int | None:
        """Atomically claim a bounded durable poll lease using real DB clock when now is None (R1/R2/R9-02)."""
        bounded_secs = max(5, min(int(lease_seconds), 600))
        with self._db.tx(tenant=tenant_id) as c:
            if now is None:
                row = c.execute(
                    "UPDATE agent.event_subscriptions"
                    " SET poll_lease_owner=%s,"
                    "     poll_lease_expires_at=now() + make_interval(secs => %s),"
                    "     poll_lease_epoch=poll_lease_epoch+1,"
                    "     updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND status='enabled' AND transport='connector_poll'"
                    "   AND (poll_lease_expires_at IS NULL OR poll_lease_expires_at <= now() OR poll_lease_owner=%s)"
                    " RETURNING poll_lease_epoch",
                    (owner[:128], bounded_secs, tenant_id, subscription_id, owner[:128]),
                ).fetchone()
            else:
                eval_now = now.astimezone(UTC)
                exp = eval_now + timedelta(seconds=bounded_secs)
                row = c.execute(
                    "UPDATE agent.event_subscriptions"
                    " SET poll_lease_owner=%s, poll_lease_expires_at=%s, poll_lease_epoch=poll_lease_epoch+1, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND status='enabled' AND transport='connector_poll'"
                    "   AND (poll_lease_expires_at IS NULL OR poll_lease_expires_at <= %s OR poll_lease_owner=%s)"
                    " RETURNING poll_lease_epoch",
                    (owner[:128], exp, tenant_id, subscription_id, eval_now, owner[:128]),
                ).fetchone()
        return int(row["poll_lease_epoch"]) if row is not None else None

    def get_restore_incarnation(self) -> int:
        with self._db.conn() as c:
            row = c.execute("SELECT restore_incarnation FROM agent.schema_control WHERE singleton").fetchone()
        return int(row["restore_incarnation"]) if row is not None else 0

    def renew_poll_lease(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        owner: str,
        lease_epoch: int,
        lease_seconds: int = 60,
        now: datetime | None = None,
    ) -> bool:
        bounded_secs = max(5, min(int(lease_seconds), 600))
        with self._db.tx(tenant=tenant_id) as c:
            if now is None:
                row = c.execute(
                    "UPDATE agent.event_subscriptions"
                    " SET poll_lease_expires_at=now() + make_interval(secs => %s), updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND status='enabled'"
                    "   AND poll_lease_owner=%s AND poll_lease_epoch=%s"
                    "   AND poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > now()"
                    " RETURNING poll_lease_epoch",
                    (bounded_secs, tenant_id, subscription_id, owner[:128], lease_epoch),
                ).fetchone()
            else:
                eval_now = now.astimezone(UTC)
                exp = eval_now + timedelta(seconds=bounded_secs)
                row = c.execute(
                    "UPDATE agent.event_subscriptions"
                    " SET poll_lease_expires_at=%s, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND status='enabled'"
                    "   AND poll_lease_owner=%s AND poll_lease_epoch=%s"
                    "   AND poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > %s"
                    " RETURNING poll_lease_epoch",
                    (exp, tenant_id, subscription_id, owner[:128], lease_epoch, eval_now),
                ).fetchone()
        return row is not None

    def verify_poll_lease_active(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> tuple[bool, str]:
        """Verify subscription status, generation, lease owner/epoch/expiry, and restore incarnation against real DB clock (R9-02)."""
        with self._db.tx(tenant=tenant_id) as c:
            if expected_restore_incarnation is not None:
                inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control WHERE singleton").fetchone()
                cur_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 0
                if cur_inc != int(expected_restore_incarnation):
                    return False, "RESTORE_INCARNATION_MISMATCH"
            if now is None:
                row = c.execute(
                    "SELECT status, generation, poll_lease_owner, poll_lease_expires_at, poll_lease_epoch,"
                    "       (poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > now()) AS lease_live"
                    " FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s",
                    (tenant_id, subscription_id),
                ).fetchone()
            else:
                eval_now = now.astimezone(UTC)
                row = c.execute(
                    "SELECT status, generation, poll_lease_owner, poll_lease_expires_at, poll_lease_epoch,"
                    "       (poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > %s) AS lease_live"
                    " FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s",
                    (eval_now, tenant_id, subscription_id),
                ).fetchone()
        if row is None:
            return False, "SUBSCRIPTION_NOT_FOUND"
        if str(row["status"]) != "enabled":
            return False, f"SUBSCRIPTION_{str(row['status']).upper()}"
        if expected_generation is not None and int(row["generation"]) != int(expected_generation):
            return False, "SUBSCRIPTION_GENERATION_MISMATCH"
        if expected_lease_owner is not None and str(row.get("poll_lease_owner") or "") != expected_lease_owner[:128]:
            return False, "POLL_LEASE_OWNER_MISMATCH"
        if expected_lease_epoch is not None and int(row.get("poll_lease_epoch") or 0) != int(expected_lease_epoch):
            return False, "POLL_LEASE_EPOCH_MISMATCH"
        if expected_lease_owner is not None and not bool(row.get("lease_live")):
            return False, "POLL_LEASE_EXPIRED"
        return True, "OK"

    def release_poll_lease(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        owner: str,
        lease_epoch: int,
    ) -> None:
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "UPDATE agent.event_subscriptions"
                " SET poll_lease_owner=NULL, poll_lease_expires_at=NULL, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s AND poll_lease_owner=%s AND poll_lease_epoch=%s",
                (tenant_id, subscription_id, owner[:128], lease_epoch),
            )

    def update_cursor_state(
        self,
        tenant_id: str,
        subscription_id: str,
        *,
        cursor: CursorState,
        eligibility_state: EligibilityState | None = None,
        last_error_code: str | None = None,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> bool:
        """CAS-fenced cursor update verified against real DB clock (R9-02).

        Rejects cursor update if lease is NULL or expired, or if subscription was paused/revoked/restored.
        """
        with self._db.tx(tenant=tenant_id) as c:
            if expected_restore_incarnation is not None:
                inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control WHERE singleton").fetchone()
                cur_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 0
                if cur_inc != int(expected_restore_incarnation):
                    return False

            clauses = ["tenant_id=%s", "id=%s"]
            params: list[Any] = [Jsonb(cursor.model_dump(mode="json"))]
            set_sql = "cursor_json=%s, last_error_code=%s, updated_at=now()"
            if eligibility_state is not None:
                set_sql = "cursor_json=%s, eligibility_state=%s, last_error_code=%s, updated_at=now()"
                params.append(eligibility_state)
            params.append(last_error_code)
            params.extend([tenant_id, subscription_id])

            fenced = any(
                x is not None
                for x in (expected_generation, expected_lease_owner, expected_lease_epoch, expected_restore_incarnation)
            )
            if fenced:
                clauses.append("status='enabled'")
            if expected_generation is not None:
                clauses.append("generation=%s")
                params.append(int(expected_generation))
            if expected_lease_owner is not None:
                clauses.append("poll_lease_owner=%s")
                params.append(expected_lease_owner[:128])
                if now is None:
                    clauses.append("poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > now()")
                else:
                    clauses.append("poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > %s")
                    params.append(now.astimezone(UTC))
            if expected_lease_epoch is not None:
                clauses.append("poll_lease_epoch=%s")
                params.append(int(expected_lease_epoch))

            row = c.execute(
                f"UPDATE agent.event_subscriptions SET {set_sql} WHERE {' AND '.join(clauses)} RETURNING id",
                tuple(params),
            ).fetchone()
        return row is not None

    def record_ingress_receipt(
        self,
        receipt: IngressReceipt,
        *,
        max_events_per_day: int,
        expected_generation: int | None = None,
        expected_lease_owner: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> tuple[IngressReceipt, Literal["accepted", "duplicate", "conflict"]]:
        """Atomically verify subscription authority/lease/incarnation and persist ingress receipt in ONE tx (R9-02)."""
        with self._db.tx(tenant=receipt.tenant_id) as c:
            if now is None:
                sub_row = c.execute(
                    "SELECT status, generation, poll_lease_owner, poll_lease_epoch, poll_lease_expires_at,"
                    "       (poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > now()) AS lease_live"
                    " FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s FOR UPDATE",
                    (receipt.tenant_id, receipt.subscription_id),
                ).fetchone()
            else:
                sub_row = c.execute(
                    "SELECT status, generation, poll_lease_owner, poll_lease_epoch, poll_lease_expires_at,"
                    "       (poll_lease_expires_at IS NOT NULL AND poll_lease_expires_at > %s) AS lease_live"
                    " FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s FOR UPDATE",
                    (now.astimezone(UTC), receipt.tenant_id, receipt.subscription_id),
                ).fetchone()

            fenced = any(
                x is not None
                for x in (expected_generation, expected_lease_owner, expected_lease_epoch, expected_restore_incarnation)
            )
            if sub_row is None or str(sub_row["status"]) != "enabled":
                return receipt, "conflict"
            if expected_generation is not None and int(sub_row["generation"]) != int(expected_generation):
                return receipt, "conflict"
            if expected_lease_owner is not None:
                if str(sub_row.get("poll_lease_owner") or "") != expected_lease_owner[:128]:
                    return receipt, "conflict"
                if not bool(sub_row.get("lease_live")):
                    return receipt, "conflict"
            if expected_lease_epoch is not None and int(sub_row.get("poll_lease_epoch") or 0) != int(
                expected_lease_epoch
            ):
                return receipt, "conflict"

            inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
            restore_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 1
            if expected_restore_incarnation is not None and restore_inc != int(expected_restore_incarnation):
                return receipt, "conflict"
            if fenced and int(receipt.subscription_generation) != int(sub_row["generation"]):
                return receipt, "conflict"

            existing = c.execute(
                "SELECT * FROM agent.event_ingress_receipts"
                " WHERE tenant_id=%s AND subscription_id=%s AND provider=%s AND delivery_id=%s",
                (receipt.tenant_id, receipt.subscription_id, receipt.provider, receipt.delivery_id),
            ).fetchone()
            if existing is not None:
                ex_rec = _row_to_receipt(existing)
                if ex_rec.body_sha256 == receipt.body_sha256:
                    self._inc_dup(receipt.tenant_id, receipt.subscription_id)
                    return ex_rec, "duplicate"
                c.execute(
                    "INSERT INTO agent.audit_records(tenant_id, id, subject_ref, action_code, target_type, target_ref,"
                    " redacted_detail_json) VALUES (%s,%s,%s,'EVENT_INGRESS_CONFLICT_QUARANTINE','event_subscription',%s,%s)",
                    (
                        receipt.tenant_id,
                        uuid7(),
                        f"provider:{receipt.provider}",
                        receipt.subscription_id,
                        Jsonb(
                            {
                                "deliveryIdHash": hashlib.sha256(receipt.delivery_id.encode("utf-8")).hexdigest(),
                                "expectedSha256": ex_rec.body_sha256,
                                "receivedSha256": receipt.body_sha256,
                            }
                        ),
                    ),
                )
                return ex_rec, "conflict"

            if receipt.provider == "github":
                replay = c.execute(
                    "SELECT * FROM agent.event_ingress_receipts"
                    " WHERE tenant_id=%s AND subscription_id=%s AND provider='github' AND body_sha256=%s"
                    " LIMIT 1",
                    (receipt.tenant_id, receipt.subscription_id, receipt.body_sha256),
                ).fetchone()
                if replay is not None:
                    self._inc_dup(receipt.tenant_id, receipt.subscription_id)
                    return _row_to_receipt(replay), "duplicate"

            cnt = c.execute(
                "SELECT count(*) AS n FROM agent.event_ingress_receipts"
                " WHERE tenant_id=%s AND subscription_id=%s AND committed_at >= date_trunc('day', now() AT TIME ZONE 'UTC')",
                (receipt.tenant_id, receipt.subscription_id),
            ).fetchone()
            if cnt is not None and int(cnt["n"]) >= max_events_per_day:
                raise EventRateLimitError("DAILY_EVENT_CAP_EXCEEDED")

            inserted = c.execute(
                "INSERT INTO agent.event_ingress_receipts(tenant_id, id, subscription_id, subscription_generation,"
                " subscription_revision, restore_incarnation, provider, transport, delivery_id, body_sha256,"
                " signature_key_version, content_type, payload_bytes, minimized_payload_json, state, max_attempts,"
                " source_created_at, fetched_at, received_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s,%s,%s)"
                " ON CONFLICT DO NOTHING RETURNING *",
                (
                    receipt.tenant_id,
                    receipt.receipt_id,
                    receipt.subscription_id,
                    receipt.subscription_generation,
                    receipt.subscription_revision,
                    restore_inc,
                    receipt.provider,
                    receipt.transport,
                    receipt.delivery_id,
                    receipt.body_sha256,
                    receipt.signature_key_version,
                    receipt.content_type,
                    receipt.payload_bytes,
                    Jsonb(receipt.minimized_payload),
                    receipt.max_attempts,
                    receipt.source_created_at,
                    receipt.fetched_at,
                    receipt.received_at,
                ),
            ).fetchone()
            if inserted is None:
                # Concurrent insert raced on either delivery_id or event_ingress_github_body_uniq_idx.
                raced = c.execute(
                    "SELECT * FROM agent.event_ingress_receipts"
                    " WHERE tenant_id=%s AND subscription_id=%s AND provider=%s AND delivery_id=%s",
                    (receipt.tenant_id, receipt.subscription_id, receipt.provider, receipt.delivery_id),
                ).fetchone()
                if raced is not None:
                    ex_rec = _row_to_receipt(raced)
                    return ex_rec, ("duplicate" if ex_rec.body_sha256 == receipt.body_sha256 else "conflict")
                if receipt.provider == "github":
                    raced_body = c.execute(
                        "SELECT * FROM agent.event_ingress_receipts"
                        " WHERE tenant_id=%s AND subscription_id=%s AND provider='github' AND body_sha256=%s"
                        " LIMIT 1",
                        (receipt.tenant_id, receipt.subscription_id, receipt.body_sha256),
                    ).fetchone()
                    if raced_body is not None:
                        return _row_to_receipt(raced_body), "duplicate"
                raise RuntimeError("INGRESS_CONFLICT_UNRESOLVED")

            c.execute(
                "UPDATE agent.event_subscriptions SET last_delivery_at=now(), updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (receipt.tenant_id, receipt.subscription_id),
            )
            return _row_to_receipt(inserted), "accepted"

    def list_ingress_receipts(
        self, tenant_id: str, owner_user_id: str, subscription_id: str, *, limit: int = 50
    ) -> list[IngressReceipt]:
        with self._db.tx(tenant=tenant_id) as c:
            sub = c.execute(
                "SELECT 1 FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (tenant_id, subscription_id, owner_user_id),
            ).fetchone()
            if sub is None:
                raise EventNotFoundError()
            rows = c.execute(
                "SELECT * FROM agent.event_ingress_receipts WHERE tenant_id=%s AND subscription_id=%s"
                " ORDER BY committed_at DESC LIMIT %s",
                (tenant_id, subscription_id, max(1, min(limit, 200))),
            ).fetchall()
        return [_row_to_receipt(r) for r in rows]

    def list_dispatch_receipts(
        self, tenant_id: str, owner_user_id: str, subscription_id: str, *, limit: int = 50
    ) -> list[DispatchReceipt]:
        with self._db.tx(tenant=tenant_id) as c:
            sub = c.execute(
                "SELECT 1 FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (tenant_id, subscription_id, owner_user_id),
            ).fetchone()
            if sub is None:
                raise EventNotFoundError()
            rows = c.execute(
                "SELECT * FROM agent.event_dispatch_receipts WHERE tenant_id=%s AND subscription_id=%s"
                " ORDER BY dispatched_at DESC LIMIT %s",
                (tenant_id, subscription_id, max(1, min(limit, 200))),
            ).fetchall()
        return [_row_to_dispatch(r) for r in rows]

    def claim_next_receipt(
        self,
        *,
        worker_id: str,
        lease_seconds: float,
        max_attempts: int,
        tenant_id: str | None = None,
        subscription_id: str | None = None,
        now: datetime | None = None,
    ) -> IngressReceipt | None:
        del now
        with self._db.tx(tenant=tenant_id) as c:
            # First move expired poisoned leases to dead_letter.
            c.execute(
                "UPDATE agent.event_ingress_receipts SET state='dead_letter', claim_owner=NULL, lease_expires_at=NULL,"
                " dead_lettered_at=now(), last_error_code='ATTEMPTS_EXHAUSTED_LEASE_EXPIRED', updated_at=now()"
                " WHERE state='leased' AND lease_expires_at <= now() AND attempts >= LEAST(max_attempts, %s)"
                + (" AND tenant_id=%s" if tenant_id is not None else "")
                + (" AND subscription_id=%s" if subscription_id is not None else ""),
                tuple(x for x in (max_attempts, tenant_id, subscription_id) if x is not None),
            )
            filters = [
                "((state='pending' AND next_retry_at <= now()) OR (state='leased' AND lease_expires_at <= now()))",
                "attempts < LEAST(max_attempts, %s)",
            ]
            params: list[Any] = [max_attempts]
            if tenant_id is not None:
                filters.append("tenant_id = %s")
                params.append(tenant_id)
            if subscription_id is not None:
                filters.append("subscription_id = %s")
                params.append(subscription_id)
            where_sql = " AND ".join(filters)
            row = c.execute(
                f"WITH cand AS ("
                f" SELECT tenant_id, id FROM agent.event_ingress_receipts"
                f" WHERE {where_sql}"
                f" ORDER BY next_retry_at, received_at, id LIMIT 1 FOR UPDATE SKIP LOCKED"
                f") UPDATE agent.event_ingress_receipts r"
                f" SET state='leased', claim_owner=%s, lease_epoch=r.lease_epoch+1,"
                f" lease_expires_at=now() + make_interval(secs => %s), attempts=r.attempts+1, updated_at=now()"
                f" FROM cand WHERE r.tenant_id=cand.tenant_id AND r.id=cand.id RETURNING r.*",
                (*params, worker_id, lease_seconds),
            ).fetchone()
        return _row_to_receipt(row) if row is not None else None

    def nack_receipt(
        self,
        tenant_id: str,
        receipt_id: str,
        *,
        lease_epoch: int,
        expected_claim_owner: str | None = None,
        error_code: str,
        retryable: bool,
        backoff_seconds: float,
        now: datetime | None = None,
    ) -> str:
        del now
        owner_clause = " AND claim_owner=%s" if expected_claim_owner is not None else ""
        owner_params: tuple[Any, ...] = (expected_claim_owner,) if expected_claim_owner is not None else ()
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT attempts, max_attempts FROM agent.event_ingress_receipts"
                f" WHERE tenant_id=%s AND id=%s AND state='leased' AND lease_epoch=%s{owner_clause}"
                " AND lease_expires_at > clock_timestamp() FOR UPDATE",
                (tenant_id, receipt_id, lease_epoch, *owner_params),
            ).fetchone()
            if row is None:
                return "STALE"
            if not retryable or int(row["attempts"]) >= int(row["max_attempts"]):
                cur = c.execute(
                    "UPDATE agent.event_ingress_receipts SET state='dead_letter', claim_owner=NULL,"
                    " lease_expires_at=NULL, dead_lettered_at=now(), last_error_code=%s, updated_at=now()"
                    f" WHERE tenant_id=%s AND id=%s AND state='leased' AND lease_epoch=%s{owner_clause}"
                    " AND lease_expires_at > clock_timestamp()",
                    (error_code, tenant_id, receipt_id, lease_epoch, *owner_params),
                )
                return "DEAD_LETTER" if cur.rowcount == 1 else "STALE"
            cur = c.execute(
                "UPDATE agent.event_ingress_receipts SET state='pending', claim_owner=NULL, lease_expires_at=NULL,"
                " next_retry_at=now() + make_interval(secs => %s), last_error_code=%s, updated_at=now()"
                f" WHERE tenant_id=%s AND id=%s AND state='leased' AND lease_epoch=%s{owner_clause}"
                " AND lease_expires_at > clock_timestamp()",
                (max(0.0, backoff_seconds), error_code, tenant_id, receipt_id, lease_epoch, *owner_params),
            )
            return "RETRY" if cur.rowcount == 1 else "STALE"

    def settle_receipt_tx(
        self,
        receipt: IngressReceipt,
        *,
        expected_lease_epoch: int,
        expected_claim_owner: str | None = None,
        now: datetime | None = None,
    ) -> DispatchReceipt | None:
        eval_now = _utc(now)
        with self._db.tx(tenant=receipt.tenant_id) as c:
            sub_row = c.execute(
                f"SELECT {_SUBSCRIPTION_PUBLIC_COLS} FROM agent.event_subscriptions WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (receipt.tenant_id, receipt.subscription_id),
            ).fetchone()
            rec_row = c.execute(
                "SELECT *, (lease_expires_at > clock_timestamp()) AS lease_valid"
                " FROM agent.event_ingress_receipts WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (receipt.tenant_id, receipt.receipt_id),
            ).fetchone()
            if (
                rec_row is None
                or rec_row["state"] != "leased"
                or int(rec_row["lease_epoch"]) != expected_lease_epoch
                or (expected_claim_owner is not None and str(rec_row.get("claim_owner") or "") != expected_claim_owner)
                or not bool(rec_row["lease_valid"])
            ):
                return None

            cur_rec = _row_to_receipt(rec_row)
            inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
            current_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 1

            if sub_row is None:
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    "SUBSCRIPTION_NOT_FOUND",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )

            sub = _row_to_subscription(sub_row)
            if sub.status != "enabled":
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    f"SUBSCRIPTION_{sub.status.upper()}",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )
            if sub.generation != cur_rec.subscription_generation:
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    "GENERATION_MISMATCH",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )
            if not control.scope_active(c, sub.tenant_id, sub.owner_user_id, sub.workspace_id):
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    "SCOPE_REVOKED",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )
            if cur_rec.restore_incarnation != current_inc:
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    "RESTORE_FENCED",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )

            event = _event_from_receipt(cur_rec)
            routing = evaluate_filter_rules(sub, event, now=eval_now)
            if routing.decision != "dispatch":
                d_kind: Literal["filtered_out", "blocked", "quarantined"] = (
                    "blocked"
                    if routing.decision == "blocked"
                    else ("quarantined" if routing.decision == "quarantined" else "filtered_out")
                )
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    d_kind,
                    routing.reason_code,
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )

            day_cnt = c.execute(
                "SELECT count(*) AS n FROM agent.event_dispatch_receipts"
                " WHERE tenant_id=%s AND subscription_id=%s AND decision='dispatch'"
                " AND dispatched_at >= date_trunc('day', now() AT TIME ZONE 'UTC')",
                (sub.tenant_id, sub.subscription_id),
            ).fetchone()
            if day_cnt is not None and int(day_cnt["n"]) >= sub.budget_cap.max_tasks_per_day:
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    "DAILY_TASK_BUDGET_EXCEEDED",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )

            active_cnt = c.execute(
                "SELECT count(*) AS n FROM agent.tasks"
                " WHERE tenant_id=%s AND owner_user_id=%s AND trigger_key LIKE %s"
                " AND status_code NOT IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')",
                (sub.tenant_id, sub.owner_user_id, f"event:{sub.subscription_id}:%"),
            ).fetchone()
            if active_cnt is not None and int(active_cnt["n"]) >= sub.budget_cap.max_concurrent_tasks:
                return self._pg_finalize_non_dispatch(
                    c,
                    cur_rec,
                    expected_lease_epoch,
                    "blocked",
                    "CONCURRENT_TASK_LIMIT_EXCEEDED",
                    current_inc,
                    expected_claim_owner=expected_claim_owner,
                )

            owner_clause = " AND claim_owner=%s" if expected_claim_owner is not None else ""
            owner_params: tuple[Any, ...] = (expected_claim_owner,) if expected_claim_owner is not None else ()

            idem_key = compute_dispatch_idempotency_key(
                tenant_id=sub.tenant_id,
                subscription_id=sub.subscription_id,
                subscription_generation=sub.generation,
                provider=cur_rec.provider,
                delivery_id=cur_rec.delivery_id,
            )
            existing_disp = c.execute(
                "SELECT * FROM agent.event_dispatch_receipts"
                " WHERE tenant_id=%s AND (idempotency_key=%s OR (subscription_id=%s AND subscription_generation=%s"
                " AND provider=%s AND delivery_id=%s))",
                (sub.tenant_id, idem_key, sub.subscription_id, sub.generation, cur_rec.provider, cur_rec.delivery_id),
            ).fetchone()
            if existing_disp is not None:
                upd_dup = c.execute(
                    "UPDATE agent.event_ingress_receipts SET state='dispatched', claim_owner=NULL, lease_expires_at=NULL,"
                    f" updated_at=now() WHERE tenant_id=%s AND id=%s AND state='leased' AND lease_epoch=%s{owner_clause}"
                    " AND lease_expires_at > clock_timestamp()",
                    (sub.tenant_id, cur_rec.receipt_id, expected_lease_epoch, *owner_params),
                )
                if upd_dup.rowcount != 1:
                    raise RuntimeError("INGRESS_LEASE_LOST")
                return _row_to_dispatch(existing_disp)

            goal_text = build_bounded_task_goal(sub, event)
            trigger_key = f"event:{sub.subscription_id}:g{sub.generation}:{cur_rec.provider}:{cur_rec.delivery_id}"
            task_out = commands.create_task_tx(
                c,
                tenant_id=sub.tenant_id,
                owner_user_id=sub.owner_user_id,
                workspace_id=sub.workspace_id,
                goal=goal_text,
                profile=sub.profile,
                actor={"type": "service", "id": "event_ingestion"},
                trigger_key=trigger_key,
                token_budget=sub.budget_cap.token_budget_per_task,
                max_tool_calls=sub.budget_cap.max_tool_calls_per_task,
            )
            disp_id = uuid7()
            disp_row = c.execute(
                "INSERT INTO agent.event_dispatch_receipts(tenant_id, id, subscription_id, subscription_generation,"
                " subscription_revision, receipt_id, provider, delivery_id, idempotency_key, decision, reason_code,"
                " task_id, run_id, restore_incarnation)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'dispatch',%s,%s,%s,%s) RETURNING *",
                (
                    sub.tenant_id,
                    disp_id,
                    sub.subscription_id,
                    sub.generation,
                    sub.revision,
                    cur_rec.receipt_id,
                    cur_rec.provider,
                    cur_rec.delivery_id,
                    idem_key,
                    routing.reason_code,
                    task_out["taskId"],
                    task_out["runId"],
                    current_inc,
                ),
            ).fetchone()
            upd = c.execute(
                "UPDATE agent.event_ingress_receipts SET state='dispatched', claim_owner=NULL, lease_expires_at=NULL,"
                " last_error_code=NULL, updated_at=now()"
                f" WHERE tenant_id=%s AND id=%s AND state='leased' AND lease_epoch=%s{owner_clause}"
                " AND lease_expires_at > clock_timestamp()",
                (sub.tenant_id, cur_rec.receipt_id, expected_lease_epoch, *owner_params),
            )
            if upd.rowcount != 1:
                raise RuntimeError("INGRESS_LEASE_LOST")
            c.execute(
                "UPDATE agent.event_subscriptions SET last_dispatch_at=now(), last_error_code=NULL, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (sub.tenant_id, sub.subscription_id),
            )
            assert disp_row is not None
            return _row_to_dispatch(disp_row)

    def _pg_finalize_non_dispatch(
        self,
        c: psycopg.Connection[Row],
        rec: IngressReceipt,
        expected_lease_epoch: int,
        decision: Literal["filtered_out", "blocked", "quarantined"],
        reason_code: str,
        current_inc: int,
        *,
        expected_claim_owner: str | None = None,
    ) -> DispatchReceipt | None:
        idem_key = compute_dispatch_idempotency_key(
            tenant_id=rec.tenant_id,
            subscription_id=rec.subscription_id,
            subscription_generation=rec.subscription_generation,
            provider=rec.provider,
            delivery_id=rec.delivery_id,
        )
        owner_clause = " AND claim_owner=%s" if expected_claim_owner is not None else ""
        owner_params: tuple[Any, ...] = (expected_claim_owner,) if expected_claim_owner is not None else ()
        upd = c.execute(
            "UPDATE agent.event_ingress_receipts SET state=%s, claim_owner=NULL, lease_expires_at=NULL,"
            " last_error_code=%s, updated_at=now()"
            f" WHERE tenant_id=%s AND id=%s AND state='leased' AND lease_epoch=%s{owner_clause}"
            " AND lease_expires_at > clock_timestamp()",
            (decision, reason_code, rec.tenant_id, rec.receipt_id, expected_lease_epoch, *owner_params),
        )
        if upd.rowcount != 1:
            raise RuntimeError("INGRESS_LEASE_LOST")
        disp_row = c.execute(
            "INSERT INTO agent.event_dispatch_receipts(tenant_id, id, subscription_id, subscription_generation,"
            " subscription_revision, receipt_id, provider, delivery_id, idempotency_key, decision, reason_code,"
            " task_id, run_id, restore_incarnation)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,NULL,%s)"
            " ON CONFLICT (tenant_id, receipt_id) DO NOTHING RETURNING *",
            (
                rec.tenant_id,
                uuid7(),
                rec.subscription_id,
                rec.subscription_generation,
                rec.subscription_revision,
                rec.receipt_id,
                rec.provider,
                rec.delivery_id,
                idem_key,
                decision,
                reason_code,
                current_inc,
            ),
        ).fetchone()
        if decision != "filtered_out":
            c.execute(
                "UPDATE agent.event_subscriptions SET last_error_code=%s, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (reason_code, rec.tenant_id, rec.subscription_id),
            )
        if disp_row is None:
            disp_row = c.execute(
                "SELECT * FROM agent.event_dispatch_receipts WHERE tenant_id=%s AND receipt_id=%s",
                (rec.tenant_id, rec.receipt_id),
            ).fetchone()
        return _row_to_dispatch(disp_row) if disp_row is not None else None
