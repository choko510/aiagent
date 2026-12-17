"""Notification Intelligence with deterministic priority, IANA TZ quiet hours, compatible digest flush, dedup, and zero required-notification loss (BE-21 / R10)."""

from __future__ import annotations

import hashlib
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from zoneinfo import ZoneInfo

from aiagent_core import control, events, notifications
from aiagent_domain import sha256_hex, uuid7
from psycopg.types.json import Jsonb


class NotificationIntent(StrEnum):
    REQUIRED_ALERT = "required_alert"
    ACTION_APPROVAL = "action_approval"
    OPPORTUNITY = "opportunity"
    DIGEST_UPDATE = "digest_update"
    LOW_PRIORITY = "low_priority"


class DeliveryAction(StrEnum):
    DELIVER_NOW = "deliver_now"
    DEFER_DIGEST = "defer_digest"
    SUPPRESS = "suppress"


@dataclass(frozen=True, slots=True)
class NotificationCandidate:
    notification_id: str
    tenant_id: str
    destination_id: str
    dedup_key: str
    intent: NotificationIntent
    title: str
    body: str
    created_epoch: float
    expires_epoch: float | None = None
    user_required: bool = False
    learned_suppress_score: float = 0.0
    timezone_id: str | None = None
    locale: str = "en"
    trust_level: str = "standard"
    purpose: str = "general"
    policy_version: int = 1
    workspace_id: str | None = None
    binding_id: str | None = None


@dataclass(frozen=True, slots=True)
class NotificationDecision:
    notification_id: str
    destination_id: str
    action: DeliveryAction
    priority: int
    suppression_reason: str | None = None
    flush_after_utc: datetime | None = None


_BASE_PRIORITY: dict[NotificationIntent, int] = {
    NotificationIntent.REQUIRED_ALERT: 100,
    NotificationIntent.ACTION_APPROVAL: 90,
    NotificationIntent.OPPORTUNITY: 60,
    NotificationIntent.DIGEST_UPDATE: 40,
    NotificationIntent.LOW_PRIORITY: 20,
}

_PERMANENT_REJECTION_CODES: frozenset[str] = frozenset(
    {
        "NOTIFICATION_CONSENT_REQUIRED",
        "BINDING_NOT_FOUND",
        "SCOPE_REVOKED",
        "UNAPPROVED_DESTINATION",
    }
)

_SOURCE_KIND_MAP: dict[str, str] = {
    "watch": "watch",
    "change": "watch",
    "task": "task",
    "goal": "task",
    "campaign": "campaign",
    "system": "system",
}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _validate_quiet_hours(quiet_start_hour: int, quiet_end_hour: int) -> None:
    if not (0 <= quiet_start_hour <= 23 and 0 <= quiet_end_hour <= 23):
        raise ValueError("quiet_start_hour and quiet_end_hour must be in 0..23")


def is_in_quiet_hours_tz(now_utc: datetime, tz_name: str, quiet_start_hour: int, quiet_end_hour: int) -> bool:
    """Return True if now_utc falls inside the [quiet_start_hour, quiet_end_hour) window in tz_name (NIR-004)."""
    _validate_quiet_hours(quiet_start_hour, quiet_end_hour)
    if quiet_start_hour == quiet_end_hour:
        return False
    tz = ZoneInfo(tz_name)
    local_now = _ensure_utc(now_utc).astimezone(tz)
    hr = local_now.hour
    if quiet_start_hour > quiet_end_hour:
        return hr >= quiet_start_hour or hr < quiet_end_hour
    return quiet_start_hour <= hr < quiet_end_hour


def compute_quiet_window_exit_utc(
    now_utc: datetime, tz_name: str, quiet_start_hour: int, quiet_end_hour: int
) -> datetime:
    """Compute the UTC instant when the active quiet window exits in tz_name (handles midnight wrap, DST, leap days)."""
    utc_now = _ensure_utc(now_utc)
    if not is_in_quiet_hours_tz(utc_now, tz_name, quiet_start_hour, quiet_end_hour):
        return utc_now
    tz = ZoneInfo(tz_name)
    local_now = utc_now.astimezone(tz)
    target_date = local_now.date()
    if quiet_start_hour > quiet_end_hour and local_now.hour >= quiet_start_hour:
        target_date = target_date + timedelta(days=1)
    end_local = datetime(
        target_date.year,
        target_date.month,
        target_date.day,
        quiet_end_hour,
        0,
        0,
        tzinfo=tz,
        fold=0,
    )
    exit_utc = end_local.astimezone(UTC)
    if exit_utc <= utc_now:
        exit_utc = end_local.replace(fold=1).astimezone(UTC)
    return exit_utc


def _enqueue_notification_safe_tx(
    conn: Any,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    binding_id: str,
    semantic_event_key: str,
    source_kind: str,
    source_ref: str,
    title: str,
    summary_text: str,
    priority: str,
    delivery_purpose: str,
    now_utc: datetime,
    evidence_urls: list[str] | None = None,
    observed_at: datetime | None = None,
) -> dict[str, Any]:
    """Call enqueue_notification_tx, or use SECURITY DEFINER functions when role has SELECT-only on bindings."""
    priv = conn.execute(
        "SELECT has_table_privilege(current_user, 'agent.notification_bindings', 'SELECT') AS can_sel,"
        " has_table_privilege(current_user, 'agent.notification_bindings', 'UPDATE') AS can_upd,"
        " has_table_privilege(current_user, 'agent.notification_intents', 'INSERT') AS can_ins"
    ).fetchone()
    # PostgreSQL SELECT ... FOR SHARE requires UPDATE privilege, and aiagent_relay has no direct
    # table privileges on notification_bindings/notification_intents (BE-P1-3). Fall back to the
    # Migration 0045 SECURITY DEFINER helpers whenever any required direct privilege is absent.
    needs_definer = bool(priv is not None and (not priv["can_sel"] or not priv["can_ins"] or not priv["can_upd"]))
    if not needs_definer:
        return notifications.enqueue_notification_tx(
            conn,
            tenant_id=tenant_id,
            user_id=user_id,
            workspace_id=workspace_id,
            binding_id=binding_id,
            semantic_event_key=semantic_event_key,
            source_kind=source_kind,
            source_ref=source_ref,
            title=title,
            summary_text=summary_text,
            priority=priority,
            delivery_purpose=delivery_purpose,
            evidence_urls=evidence_urls,
            observed_at=observed_at,
            now_utc=now_utc,
        )

    conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
    b = conn.execute(
        "SELECT * FROM agent.verify_notification_binding_for_enqueue(%s,%s,%s,%s)",
        (tenant_id, binding_id, user_id, workspace_id),
    ).fetchone()
    if b is None:
        raise notifications.NotificationError("BINDING_NOT_FOUND", http_status=404)
    if not b["consent_granted"] or b["opted_out_at"] is not None or b["revoked_at"] is not None:
        raise notifications.NotificationError("NOTIFICATION_CONSENT_REQUIRED", http_status=403)

    inc_row = conn.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
    assert inc_row is not None
    incarnation = int(inc_row["restore_incarnation"])

    quiet_until = (
        None
        if priority == "critical"
        else notifications.compute_quiet_until(
            now_utc,
            timezone_id=str(b["timezone_id"]),
            quiet_start_hour=b["quiet_start_hour"],
            quiet_end_hour=b["quiet_end_hour"],
        )
    )
    init_status = "DEFERRED_QUIET_HOURS" if quiet_until is not None else "QUEUED"
    not_before = quiet_until or now_utc
    intent_id = uuid7()
    row = conn.execute(
        "SELECT * FROM agent.insert_notification_intent_tx("
        "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            tenant_id,
            intent_id,
            user_id,
            workspace_id,
            binding_id,
            int(b["binding_version"]),
            int(b["consent_version"]),
            semantic_event_key.strip(),
            delivery_purpose,
            source_kind,
            source_ref[:200],
            Jsonb(list(evidence_urls or [])),
            observed_at or now_utc,
            priority,
            title.strip()[:200],
            summary_text.strip()[:4000],
            init_status,
            not_before,
            not_before,
            incarnation,
        ),
    ).fetchone()
    assert row is not None
    if str(row["id"]) != intent_id:
        return {"id": str(row["id"]), "status": str(row["status"]), "deduplicated": True}

    outbox_payload = {
        "schemaVersion": "1.0",
        "intentId": intent_id,
        "bindingId": binding_id,
        "sourceKind": source_kind,
        "sourceRef": source_ref[:200],
        "status": init_status,
    }
    ev_id = events.append_event(
        conn,
        tenant_id=tenant_id,
        aggregate_type="notification",
        aggregate_id=intent_id,
        kind="notification.queued",
        payload={"intentId": intent_id, "bindingId": binding_id, "status": init_status, "priority": priority},
        actor={"type": "user", "id": user_id},
        owner_user_id=user_id,
        correlation_id=intent_id,
    )
    conn.execute(
        "INSERT INTO agent.outbox_messages(tenant_id, id, topic, dedupe_key, event_id, safe_payload_json,"
        " payload_sha256, restore_incarnation, next_attempt_at)"
        " VALUES (%s,%s,'notification',%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
        (
            tenant_id,
            uuid7(),
            f"notify:{intent_id}",
            ev_id,
            Jsonb(outbox_payload),
            sha256_hex(outbox_payload),
            incarnation,
            not_before,
        ),
    )
    return {"id": str(row["id"]), "status": str(row["status"]), "deduplicated": False}


class NotificationIntelligenceEngine:
    """Routes notifications per destination while strictly preserving user-required alerts."""

    def __init__(self, *, quiet_start_hour: int = 23, quiet_end_hour: int = 7, suppress_threshold: float = 0.8) -> None:
        _validate_quiet_hours(quiet_start_hour, quiet_end_hour)
        self._quiet_start = quiet_start_hour
        self._quiet_end = quiet_end_hour
        self._suppress_threshold = suppress_threshold
        self._seen_by_dest: dict[str, set[str]] = {}
        self._digest_queues: dict[str, list[NotificationCandidate]] = {}
        self.audit_log: list[NotificationDecision] = []

    @property
    def quiet_start_hour(self) -> int:
        return self._quiet_start

    @property
    def quiet_end_hour(self) -> int:
        return self._quiet_end

    def _in_quiet_hours(self, local_hour: int) -> bool:
        if self._quiet_start == self._quiet_end:
            return False
        if self._quiet_start > self._quiet_end:
            return local_hour >= self._quiet_start or local_hour < self._quiet_end
        return self._quiet_start <= local_hour < self._quiet_end

    def evaluate(
        self,
        candidate: NotificationCandidate,
        *,
        now_epoch: float | None = None,
        local_hour: int | None = None,
        now_utc: datetime | None = None,
        timezone_id: str | None = None,
    ) -> NotificationDecision:
        prio = _BASE_PRIORITY[candidate.intent]
        dest_scope = f"{candidate.tenant_id}|{candidate.destination_id}"

        if now_utc is not None:
            effective_now_utc = _ensure_utc(now_utc)
            effective_now_epoch = now_epoch if now_epoch is not None else effective_now_utc.timestamp()
        elif now_epoch is not None:
            effective_now_epoch = now_epoch
            effective_now_utc = datetime.fromtimestamp(now_epoch, tz=UTC)
        else:
            effective_now_utc = datetime.now(UTC)
            effective_now_epoch = effective_now_utc.timestamp()

        # Hard invariant: user-designated required alerts are NEVER suppressed or deferred by learning or quiet hours.
        if candidate.user_required or candidate.intent == NotificationIntent.REQUIRED_ALERT:
            dec = NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.DELIVER_NOW,
                priority=max(prio, 100),
                suppression_reason=None,
                flush_after_utc=None,
            )
            self.audit_log.append(dec)
            return dec

        if candidate.expires_epoch is not None and effective_now_epoch >= candidate.expires_epoch:
            dec = NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.SUPPRESS,
                priority=prio,
                suppression_reason="expired",
            )
            self.audit_log.append(dec)
            return dec

        seen = self._seen_by_dest.setdefault(dest_scope, set())
        if candidate.dedup_key in seen:
            dec = NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.SUPPRESS,
                priority=prio,
                suppression_reason="duplicate_for_destination",
            )
            self.audit_log.append(dec)
            return dec
        seen.add(candidate.dedup_key)

        # Hard invariant: ACTION_APPROVAL is NEVER suppressed or deferred by learned suppression or quiet hours.
        if candidate.intent == NotificationIntent.ACTION_APPROVAL:
            dec = NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.DELIVER_NOW,
                priority=prio,
                suppression_reason=None,
                flush_after_utc=None,
            )
            self.audit_log.append(dec)
            return dec

        if candidate.learned_suppress_score >= self._suppress_threshold:
            dec = NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.SUPPRESS,
                priority=prio,
                suppression_reason="learned_low_value",
            )
            self.audit_log.append(dec)
            return dec

        effective_tz = timezone_id or candidate.timezone_id
        if effective_tz is not None:
            in_quiet = is_in_quiet_hours_tz(effective_now_utc, effective_tz, self._quiet_start, self._quiet_end)
            flush_after = (
                compute_quiet_window_exit_utc(effective_now_utc, effective_tz, self._quiet_start, self._quiet_end)
                if in_quiet
                else None
            )
        else:
            hr = local_hour if local_hour is not None else effective_now_utc.hour
            in_quiet = self._in_quiet_hours(hr)
            flush_after = (
                compute_quiet_window_exit_utc(effective_now_utc, "UTC", self._quiet_start, self._quiet_end)
                if in_quiet
                else None
            )

        if in_quiet:
            self._digest_queues.setdefault(dest_scope, []).append(candidate)
            dec = NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.DEFER_DIGEST,
                priority=prio,
                suppression_reason="quiet_hours_digest",
                flush_after_utc=flush_after,
            )
            self.audit_log.append(dec)
            return dec

        dec = NotificationDecision(
            notification_id=candidate.notification_id,
            destination_id=candidate.destination_id,
            action=DeliveryAction.DELIVER_NOW,
            priority=prio,
            flush_after_utc=None,
        )
        self.audit_log.append(dec)
        return dec

    def flush_digest(self, *, tenant_id: str, destination_id: str) -> list[NotificationCandidate]:
        return self._digest_queues.pop(f"{tenant_id}|{destination_id}", [])


class PostgresNotificationDigestStore:
    """PostgreSQL-backed durable notification intelligence & digest queue (Migration 0053 / 0075, R10)."""

    def __init__(self, conn: Any, *, engine: NotificationIntelligenceEngine | None = None) -> None:
        self._conn = conn
        self._engine = engine or NotificationIntelligenceEngine()

    def enqueue(
        self,
        *,
        candidate: NotificationCandidate,
        owner_user_id: str,
        now_epoch: float | None = None,
        local_hour: int | None = None,
        now_utc: datetime | None = None,
        timezone_id: str | None = None,
        workspace_id: str | None = None,
        binding_id: str | None = None,
        locale: str | None = None,
        trust_level: str | None = None,
        purpose: str | None = None,
        policy_version: int | None = None,
    ) -> NotificationDecision:
        eff_tz = timezone_id or candidate.timezone_id or "UTC"
        eff_ws = workspace_id if workspace_id is not None else candidate.workspace_id
        eff_binding = binding_id if binding_id is not None else candidate.binding_id
        eff_locale = locale if locale is not None else candidate.locale
        eff_trust = trust_level if trust_level is not None else candidate.trust_level
        eff_purpose = purpose if purpose is not None else candidate.purpose
        eff_policy_ver = policy_version if policy_version is not None else candidate.policy_version

        dec = self._engine.evaluate(
            candidate,
            now_epoch=now_epoch,
            local_hour=local_hour,
            now_utc=now_utc,
            timezone_id=timezone_id or candidate.timezone_id,
        )
        nid = str(uuid.uuid4())
        ins = self._conn.execute(
            """
            INSERT INTO agent.notification_digest_queue (
              tenant_id, id, owner_user_id, workspace_id, binding_id, destination_id, dedup_key, intent,
              title, body, user_required, action, priority, suppression_reason,
              timezone_id, quiet_start_hour, quiet_end_hour, locale, trust_level, purpose,
              flush_after_at, policy_version
            ) VALUES (
              %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s,
              %s, %s, %s, %s, %s, %s,
              %s, %s, %s, %s, %s, %s,
              %s, %s
            )
            ON CONFLICT (tenant_id, destination_id, dedup_key) DO NOTHING
            RETURNING id::text
            """,
            (
                candidate.tenant_id,
                nid,
                owner_user_id,
                eff_ws,
                eff_binding,
                candidate.destination_id,
                candidate.dedup_key,
                candidate.intent.value,
                candidate.title,
                candidate.body,
                candidate.user_required,
                dec.action.value,
                dec.priority,
                dec.suppression_reason,
                eff_tz,
                self._engine.quiet_start_hour,
                self._engine.quiet_end_hour,
                eff_locale,
                eff_trust,
                eff_purpose,
                dec.flush_after_utc,
                eff_policy_ver,
            ),
        ).fetchone()
        if (
            ins is None
            and not candidate.user_required
            and candidate.intent not in (NotificationIntent.REQUIRED_ALERT, NotificationIntent.ACTION_APPROVAL)
        ):
            return NotificationDecision(
                notification_id=candidate.notification_id,
                destination_id=candidate.destination_id,
                action=DeliveryAction.SUPPRESS,
                priority=dec.priority,
                suppression_reason="duplicate_in_pg_outbox",
            )
        return dec

    def flush_pending_digest(self, *, tenant_id: str, destination_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            UPDATE agent.notification_digest_queue
               SET flushed_at = now()
             WHERE tenant_id = %s::uuid
               AND destination_id = %s
               AND action = 'defer_digest'
               AND flushed_at IS NULL
            RETURNING id::text, title, body, intent, priority
            """,
            (tenant_id, destination_id),
        ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def flush_due_digests_to_outbox(
        conn: Any,
        *,
        now_utc: datetime | None = None,
        batch: int = 50,
        owner_user_id: str | None = None,
        workspace_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Claim due defer_digest rows, re-verify latest binding/consent/quiet-hours, group strictly, and enqueue."""
        effective_now = _ensure_utc(now_utc) if now_utc is not None else datetime.now(UTC)
        bounded = max(1, min(batch, 500))
        extra_clauses: list[str] = []
        params: list[Any] = [effective_now]
        if owner_user_id is not None:
            extra_clauses.append("AND owner_user_id = %s::uuid")
            params.append(owner_user_id)
        if workspace_id is not None:
            extra_clauses.append("AND workspace_id = %s::uuid")
            params.append(workspace_id)
        params.append(bounded)
        extra_sql = " ".join(extra_clauses)
        claimed = conn.execute(
            f"""
            SELECT id::text, tenant_id::text, owner_user_id::text,
                   workspace_id::text, binding_id::text, destination_id,
                   dedup_key, intent, title, body, priority,
                   locale, trust_level, purpose, timezone_id, flush_after_at,
                   policy_version
              FROM agent.notification_digest_queue
             WHERE action = 'defer_digest'
               AND flushed_at IS NULL
               AND (flush_after_at IS NULL OR flush_after_at <= %s)
               {extra_sql}
             ORDER BY created_at ASC, id ASC
             LIMIT %s
             FOR UPDATE SKIP LOCKED
            """,
            tuple(params),
        ).fetchall()

        if not claimed:
            return []

        # Strictly forbid grouping across policy_version, timezone_id, owner_user_id,
        # workspace_id, binding_id, destination_id, locale, trust_level, or purpose.
        groups: dict[
            tuple[str, str, str | None, str | None, str, str, str, str, str, int],
            list[dict[str, Any]],
        ] = defaultdict(list)
        for r in claimed:
            row = dict(r)
            key = (
                str(row["tenant_id"]),
                str(row["owner_user_id"]),
                str(row["workspace_id"]) if row["workspace_id"] is not None else None,
                str(row["binding_id"]) if row["binding_id"] is not None else None,
                str(row["destination_id"]),
                str(row["locale"]),
                str(row["trust_level"]),
                str(row["purpose"]),
                str(row["timezone_id"]),
                int(row.get("policy_version") or 1),
            )
            groups[key].append(row)

        results: list[dict[str, Any]] = []
        for group_key, items in groups.items():
            (
                tenant_id,
                owner_user_id,
                workspace_id,
                binding_id,
                destination_id,
                locale,
                trust_level,
                purpose,
                timezone_id,
                policy_version,
            ) = group_key
            item_ids = sorted(str(it["id"]) for it in items)
            digest_hash = hashlib.sha256("|".join(item_ids).encode("utf-8")).hexdigest()[:32]
            semantic_event_key = f"digest:{purpose}:{locale}:v{policy_version}:{digest_hash}"

            if not binding_id or not workspace_id:
                conn.execute(
                    """
                    UPDATE agent.notification_digest_queue
                       SET flushed_at = now(),
                           suppression_reason = 'UNAPPROVED_DESTINATION'
                     WHERE tenant_id = %s::uuid
                       AND id = ANY(%s::uuid[])
                    """,
                    (tenant_id, item_ids),
                )
                results.append(
                    {
                        "status": "rejected",
                        "reason": "UNAPPROVED_DESTINATION",
                        "tenantId": tenant_id,
                        "ownerUserId": owner_user_id,
                        "destinationId": destination_id,
                        "timezoneId": timezone_id,
                        "policyVersion": policy_version,
                        "itemCount": len(items),
                        "itemIds": item_ids,
                    }
                )
                continue

            if len(items) == 1:
                digest_title = str(items[0]["title"])[:200]
                digest_summary = str(items[0]["body"])[:4000]
            else:
                digest_title = f"Digest ({len(items)} updates): {items[0]['title']}"[:200]
                digest_summary = "\n".join(f"- {it['title']}: {it['body']}" for it in items)[:4000]

            latest_tz = timezone_id
            redeferred_result: dict[str, Any] | None = None
            enqueued: dict[str, Any] | None = None

            try:
                with conn.transaction():
                    if not control.scope_active(conn, tenant_id, owner_user_id, workspace_id):
                        raise notifications.NotificationError("SCOPE_REVOKED", http_status=403)

                    # Re-verify latest consent, binding validity, timezone, and quiet hours via SECURITY DEFINER
                    # helper (BE-P1-3: zero direct SELECT on notification_bindings for aiagent_relay).
                    conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                    binding_row = conn.execute(
                        "SELECT * FROM agent.verify_notification_binding_for_enqueue(%s,%s,%s,%s)",
                        (tenant_id, binding_id, owner_user_id, workspace_id),
                    ).fetchone()
                    if binding_row is None:
                        raise notifications.NotificationError("BINDING_NOT_FOUND", http_status=404)
                    if (
                        not binding_row["consent_granted"]
                        or binding_row["opted_out_at"] is not None
                        or binding_row["revoked_at"] is not None
                    ):
                        raise notifications.NotificationError("NOTIFICATION_CONSENT_REQUIRED", http_status=403)

                    latest_tz = str(binding_row["timezone_id"] or timezone_id or "UTC")
                    latest_qs = binding_row["quiet_start_hour"]
                    latest_qe = binding_row["quiet_end_hour"]
                    if (
                        latest_qs is not None
                        and latest_qe is not None
                        and is_in_quiet_hours_tz(effective_now, latest_tz, int(latest_qs), int(latest_qe))
                    ):
                        next_flush_utc = compute_quiet_window_exit_utc(
                            effective_now, latest_tz, int(latest_qs), int(latest_qe)
                        )
                        conn.execute(
                            """
                            UPDATE agent.notification_digest_queue
                               SET flush_after_at = %s,
                                   timezone_id = %s,
                                   quiet_start_hour = %s,
                                   quiet_end_hour = %s
                             WHERE tenant_id = %s::uuid
                               AND id = ANY(%s::uuid[])
                            """,
                            (next_flush_utc, latest_tz, int(latest_qs), int(latest_qe), tenant_id, item_ids),
                        )
                        redeferred_result = {
                            "status": "deferred_quiet_hours",
                            "reason": "QUIET_HOURS_REDEFERRED",
                            "flushAfterUtc": next_flush_utc.isoformat(),
                            "tenantId": tenant_id,
                            "ownerUserId": owner_user_id,
                            "workspaceId": workspace_id,
                            "bindingId": binding_id,
                            "destinationId": destination_id,
                            "locale": locale,
                            "trustLevel": trust_level,
                            "purpose": purpose,
                            "timezoneId": latest_tz,
                            "policyVersion": policy_version,
                            "itemCount": len(items),
                            "itemIds": item_ids,
                        }
                    else:
                        enqueued = _enqueue_notification_safe_tx(
                            conn,
                            tenant_id=tenant_id,
                            user_id=owner_user_id,
                            workspace_id=workspace_id,
                            binding_id=binding_id,
                            semantic_event_key=semantic_event_key,
                            source_kind="system",
                            source_ref=f"digest:{digest_hash}",
                            title=digest_title,
                            summary_text=digest_summary,
                            priority="standard",
                            delivery_purpose="digest",
                            now_utc=effective_now,
                        )
            except notifications.NotificationError as exc:
                if exc.code in _PERMANENT_REJECTION_CODES:
                    conn.execute(
                        """
                        UPDATE agent.notification_digest_queue
                           SET flushed_at = now(),
                               suppression_reason = %s
                         WHERE tenant_id = %s::uuid
                           AND id = ANY(%s::uuid[])
                        """,
                        (exc.code, tenant_id, item_ids),
                    )
                    results.append(
                        {
                            "status": "rejected",
                            "reason": exc.code,
                            "tenantId": tenant_id,
                            "ownerUserId": owner_user_id,
                            "workspaceId": workspace_id,
                            "bindingId": binding_id,
                            "destinationId": destination_id,
                            "timezoneId": timezone_id,
                            "policyVersion": policy_version,
                            "itemCount": len(items),
                            "itemIds": item_ids,
                        }
                    )
                else:
                    results.append(
                        {
                            "status": "deferred_retry",
                            "reason": exc.code,
                            "tenantId": tenant_id,
                            "ownerUserId": owner_user_id,
                            "workspaceId": workspace_id,
                            "bindingId": binding_id,
                            "destinationId": destination_id,
                            "timezoneId": timezone_id,
                            "policyVersion": policy_version,
                            "itemCount": len(items),
                            "itemIds": item_ids,
                        }
                    )
                continue
            except Exception as exc:
                # Transient operational/DB error: savepoint rolled back, do NOT mark flushed_at.
                results.append(
                    {
                        "status": "deferred_retry",
                        "reason": f"TRANSIENT_ERROR:{type(exc).__name__}",
                        "tenantId": tenant_id,
                        "ownerUserId": owner_user_id,
                        "workspaceId": workspace_id,
                        "bindingId": binding_id,
                        "destinationId": destination_id,
                        "timezoneId": timezone_id,
                        "policyVersion": policy_version,
                        "itemCount": len(items),
                        "itemIds": item_ids,
                    }
                )
                continue

            if redeferred_result is not None:
                results.append(redeferred_result)
                continue

            assert enqueued is not None
            notif_id = str(enqueued["id"])
            conn.execute(
                """
                UPDATE agent.notification_digest_queue
                   SET flushed_at = now(),
                       flushed_notification_id = %s::uuid
                 WHERE tenant_id = %s::uuid
                   AND id = ANY(%s::uuid[])
                """,
                (notif_id, tenant_id, item_ids),
            )
            results.append(
                {
                    "status": "enqueued",
                    "notificationId": notif_id,
                    "deduplicated": bool(enqueued.get("deduplicated", False)),
                    "semanticEventKey": semantic_event_key,
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "workspaceId": workspace_id,
                    "bindingId": binding_id,
                    "destinationId": destination_id,
                    "locale": locale,
                    "trustLevel": trust_level,
                    "purpose": purpose,
                    "timezoneId": latest_tz,
                    "policyVersion": policy_version,
                    "itemCount": len(items),
                    "itemIds": item_ids,
                }
            )
        return results


def route_notification_tx(
    conn: Any,
    *,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    binding_id: str | None,
    destination_id: str,
    dedup_key: str,
    intent: NotificationIntent | str,
    title: str,
    body: str,
    timezone_id: str | None = None,
    local_hour: int | None = None,
    quiet_start_hour: int = 23,
    quiet_end_hour: int = 7,
    user_required: bool = False,
    learned_suppress_score: float = 0.0,
    locale: str = "en",
    trust_level: str = "standard",
    purpose: str = "general",
    source_kind: str = "system",
    source_ref: str = "",
    evidence_urls: list[str] | None = None,
    observed_at: datetime | None = None,
    now_utc: datetime | None = None,
    policy_version: int = 1,
    require_binding: bool = True,
) -> dict[str, Any]:
    """Unified notification routing entry point: Authority Check -> Savepoint(Digest Store + Notification Outbox)."""
    intent_enum = intent if isinstance(intent, NotificationIntent) else NotificationIntent(str(intent))
    effective_now = _ensure_utc(now_utc) if now_utc is not None else datetime.now(UTC)
    notification_id = str(uuid.uuid4())
    base_priority = _BASE_PRIORITY[intent_enum]
    if user_required or intent_enum == NotificationIntent.REQUIRED_ALERT:
        base_priority = max(base_priority, 100)

    # C-P0 #2: Strictly enforce binding presence, active scope, and binding consent BEFORE inserting
    # into agent.notification_digest_queue (even during quiet hours) using BE-P1-3-safe SECURITY DEFINER helper.
    normalized_binding_id = binding_id.strip() if isinstance(binding_id, str) else ""
    if require_binding and not normalized_binding_id:
        return {
            "action": DeliveryAction.SUPPRESS.value,
            "deliveryStatus": "REJECTED",
            "errorCode": "UNAPPROVED_DESTINATION",
            "priority": base_priority,
            "suppressionReason": "unapproved_destination",
            "flushAfterUtc": None,
            "enqueuedNotificationId": None,
            "delivered": False,
        }

    if not control.scope_active(conn, tenant_id, owner_user_id, workspace_id):
        return {
            "action": DeliveryAction.SUPPRESS.value,
            "deliveryStatus": "REJECTED",
            "errorCode": "SCOPE_REVOKED",
            "priority": base_priority,
            "suppressionReason": "scope_revoked",
            "flushAfterUtc": None,
            "enqueuedNotificationId": None,
            "delivered": False,
        }

    if normalized_binding_id:
        conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
        binding_row = conn.execute(
            "SELECT * FROM agent.verify_notification_binding_for_enqueue(%s,%s,%s,%s)",
            (tenant_id, normalized_binding_id, owner_user_id, workspace_id),
        ).fetchone()
        if binding_row is None:
            return {
                "action": DeliveryAction.SUPPRESS.value,
                "deliveryStatus": "REJECTED",
                "errorCode": "BINDING_NOT_FOUND",
                "priority": base_priority,
                "suppressionReason": "BINDING_NOT_FOUND",
                "flushAfterUtc": None,
                "enqueuedNotificationId": None,
                "delivered": False,
            }
        if (
            not binding_row["consent_granted"]
            or binding_row["opted_out_at"] is not None
            or binding_row["revoked_at"] is not None
        ):
            return {
                "action": DeliveryAction.SUPPRESS.value,
                "deliveryStatus": "REJECTED",
                "errorCode": "NOTIFICATION_CONSENT_REQUIRED",
                "priority": base_priority,
                "suppressionReason": "NOTIFICATION_CONSENT_REQUIRED",
                "flushAfterUtc": None,
                "enqueuedNotificationId": None,
                "delivered": False,
            }

    # C-P2 #7: Honor explicit local_hour when timezone_id is omitted; default to "UTC" otherwise.
    eval_tz: str | None = None if (local_hour is not None and timezone_id is None) else (timezone_id or "UTC")
    eff_binding_id: str | None = normalized_binding_id or None

    engine = NotificationIntelligenceEngine(
        quiet_start_hour=quiet_start_hour,
        quiet_end_hour=quiet_end_hour,
    )
    cand = NotificationCandidate(
        notification_id=notification_id,
        tenant_id=tenant_id,
        destination_id=destination_id,
        dedup_key=dedup_key,
        intent=intent_enum,
        title=title,
        body=body,
        created_epoch=effective_now.timestamp(),
        user_required=user_required,
        learned_suppress_score=learned_suppress_score,
        timezone_id=eval_tz,
        locale=locale,
        trust_level=trust_level,
        purpose=purpose,
        policy_version=policy_version,
        workspace_id=workspace_id,
        binding_id=eff_binding_id,
    )

    is_critical = user_required or intent_enum in (
        NotificationIntent.REQUIRED_ALERT,
        NotificationIntent.ACTION_APPROVAL,
    )
    outbox_priority = (
        "critical" if is_critical else ("low" if intent_enum == NotificationIntent.LOW_PRIORITY else "standard")
    )
    eff_source_kind = _SOURCE_KIND_MAP.get(source_kind, "system")

    # Single savepoint wraps digest queue insert + outbox enqueue so any rejection rolls back
    # the notification_digest_queue dedup row and never poisons future retries.
    try:
        with conn.transaction():
            dec = PostgresNotificationDigestStore(conn, engine=engine).enqueue(
                candidate=cand,
                owner_user_id=owner_user_id,
                local_hour=local_hour,
                now_utc=effective_now,
                timezone_id=eval_tz,
                workspace_id=workspace_id,
                binding_id=eff_binding_id,
                locale=locale,
                trust_level=trust_level,
                purpose=purpose,
                policy_version=policy_version,
            )

            if dec.action == DeliveryAction.DEFER_DIGEST:
                return {
                    "action": dec.action.value,
                    "deliveryStatus": "DEFERRED_DIGEST",
                    "priority": dec.priority,
                    "suppressionReason": dec.suppression_reason,
                    "flushAfterUtc": dec.flush_after_utc.isoformat() if dec.flush_after_utc else None,
                    "enqueuedNotificationId": None,
                    "delivered": False,
                }

            if dec.action == DeliveryAction.SUPPRESS:
                return {
                    "action": dec.action.value,
                    "deliveryStatus": "SUPPRESSED",
                    "priority": dec.priority,
                    "suppressionReason": dec.suppression_reason,
                    "flushAfterUtc": None,
                    "enqueuedNotificationId": None,
                    "delivered": False,
                }

            if not eff_binding_id:
                raise notifications.NotificationError("UNAPPROVED_DESTINATION", http_status=403)

            res = _enqueue_notification_safe_tx(
                conn,
                tenant_id=tenant_id,
                user_id=owner_user_id,
                workspace_id=workspace_id,
                binding_id=eff_binding_id,
                semantic_event_key=dedup_key,
                source_kind=eff_source_kind,
                source_ref=source_ref or notification_id,
                title=title,
                summary_text=body,
                priority=outbox_priority,
                delivery_purpose=purpose or "alert",
                evidence_urls=evidence_urls,
                observed_at=observed_at,
                now_utc=effective_now,
            )
    except notifications.NotificationError as exc:
        return {
            "action": DeliveryAction.SUPPRESS.value,
            "deliveryStatus": "REJECTED",
            "errorCode": exc.code,
            "priority": base_priority,
            "suppressionReason": exc.code,
            "flushAfterUtc": None,
            "enqueuedNotificationId": None,
            "delivered": False,
        }

    return {
        "action": dec.action.value,
        "deliveryStatus": str(res["status"]),
        "priority": dec.priority,
        "suppressionReason": dec.suppression_reason,
        "flushAfterUtc": None,
        "enqueuedNotificationId": str(res["id"]),
        "deduplicated": bool(res.get("deduplicated", False)),
        "delivered": False,
    }


def _minimize_external_notification_summary(text: str, *, max_len: int = 400) -> str:
    """Redact credentials, bearer tokens, emails, and query strings before external notification egress (R8-06)."""
    import re

    from aiagent_core.logging import redact as redact_secrets

    cleaned = redact_secrets(text or "")
    cleaned = re.sub(r"bot\d{5,}:[A-Za-z0-9_-]{10,}", "bot[REDACTED]", cleaned)
    cleaned = re.sub(
        r"([?&](?:token|key|secret|access_token|refresh_token|api_key|sig|signature)=)[^&\s]+",
        r"\1[REDACTED]",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len]


def notify_event_task_terminal(
    db: Any,
    *,
    tenant_id: str,
    task_id: str,
    run_id: str,
    terminal_status: str,
    summary_text: str = "",
    error_code: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any] | None:
    """Atomically route a terminal notification for an event-triggered Task through CAMP-C unified outbox (R5/R8-06).

    Verifies subscription status, subscription generation, and restore_incarnation under FOR UPDATE row lock,
    routes into the unified CAMP-C outbox, and atomically stamps event_dispatch_receipts.terminal_notified_at
    in the same transaction so restarts or reconcile sweeps never emit duplicates.
    """
    if not hasattr(db, "tx"):
        return None
    eff_now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    with db.tx(tenant=tenant_id) as conn:
        d_row = conn.execute(
            """
            SELECT d.id::text AS receipt_id,
                   d.subscription_id::text,
                   d.subscription_generation,
                   d.provider,
                   d.delivery_id,
                   d.restore_incarnation,
                   d.terminal_notified_at,
                   d.terminal_status AS recorded_terminal_status,
                   d.terminal_notification_intent_id::text AS recorded_intent_id
              FROM agent.event_dispatch_receipts d
             WHERE d.tenant_id = %s::uuid
               AND d.task_id = %s::uuid
               AND d.decision = 'dispatch'
             LIMIT 1
               FOR UPDATE
            """,
            (tenant_id, task_id),
        ).fetchone()
        if d_row is None:
            return None

        receipt_id = str(d_row["receipt_id"])
        if d_row.get("terminal_notified_at") is not None:
            return {
                "routed": True,
                "deduplicated": True,
                "alreadyNotified": True,
                "terminalStatus": d_row.get("recorded_terminal_status"),
                "enqueuedNotificationId": d_row.get("recorded_intent_id"),
            }

        sub_id_lock = str(d_row["subscription_id"])
        # R9-02 commit fence: serialize with subscription pause/revoke/binding updates (BE-P1-3 safe).
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtext('event_sub:' || %s || ':' || %s))",
            (tenant_id, sub_id_lock),
        )
        s_row = conn.execute(
            """
            SELECT owner_user_id::text,
                   workspace_id::text,
                   status AS sub_status,
                   generation AS sub_generation,
                   display_hint,
                   notification_binding_id::text,
                   notification_policy_json
              FROM agent.event_subscriptions
             WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (tenant_id, sub_id_lock),
        ).fetchone()
        if s_row is None:
            conn.execute(
                """
                UPDATE agent.event_dispatch_receipts
                   SET terminal_notified_at = %s,
                       terminal_status = 'SKIPPED_SUBSCRIPTION_MISSING'
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eff_now, tenant_id, receipt_id),
            )
            return {"routed": False, "skippedReason": "SUBSCRIPTION_NOT_FOUND"}

        row = {**dict(d_row), **dict(s_row)}

        sub_status = str(row["sub_status"] or "")
        if sub_status != "enabled":
            skip_code = f"SKIPPED_SUBSCRIPTION_{sub_status.upper() or 'INACTIVE'}"[:64]
            conn.execute(
                """
                UPDATE agent.event_dispatch_receipts
                   SET terminal_notified_at = %s,
                       terminal_status = %s
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eff_now, skip_code, tenant_id, receipt_id),
            )
            return {"routed": False, "skippedReason": f"SUBSCRIPTION_{sub_status.upper() or 'INACTIVE'}"}

        sub_gen = int(row["subscription_generation"])
        cur_sub_gen = int(row["sub_generation"])
        if cur_sub_gen != sub_gen:
            conn.execute(
                """
                UPDATE agent.event_dispatch_receipts
                   SET terminal_notified_at = %s,
                       terminal_status = 'SKIPPED_STALE_GENERATION'
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eff_now, tenant_id, receipt_id),
            )
            return {"routed": False, "skippedReason": "SUBSCRIPTION_GENERATION_MISMATCH"}

        inc_row = conn.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
        cur_incarnation = int(inc_row["restore_incarnation"]) if inc_row is not None else 1
        if int(row["restore_incarnation"]) != cur_incarnation:
            conn.execute(
                """
                UPDATE agent.event_dispatch_receipts
                   SET terminal_notified_at = %s,
                       terminal_status = 'SKIPPED_RESTORE_INCARNATION'
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eff_now, tenant_id, receipt_id),
            )
            return {"routed": False, "skippedReason": "RESTORE_INCARNATION_MISMATCH"}

        owner_user_id = str(row["owner_user_id"])
        workspace_id = str(row["workspace_id"])
        explicit_binding_id = str(row["notification_binding_id"]) if row.get("notification_binding_id") else None
        binding_id = explicit_binding_id
        conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
        if explicit_binding_id:
            # R9-02: Verify explicit binding is still consented & active; never fall back to another binding if revoked!
            ok_bind = conn.execute(
                "SELECT id, consent_granted, opted_out_at, revoked_at"
                " FROM agent.verify_notification_binding_for_enqueue(%s::uuid, %s::uuid, %s::uuid, %s::uuid)",
                (tenant_id, explicit_binding_id, owner_user_id, workspace_id),
            ).fetchone()
            if (
                ok_bind is None
                or not bool(ok_bind["consent_granted"])
                or ok_bind["opted_out_at"] is not None
                or ok_bind["revoked_at"] is not None
            ):
                conn.execute(
                    """
                    UPDATE agent.event_dispatch_receipts
                       SET terminal_notified_at = %s,
                           terminal_status = 'SKIPPED_BINDING_REVOKED'
                     WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (eff_now, tenant_id, receipt_id),
                )
                return {"routed": False, "skippedReason": "BINDING_REVOKED_OR_UNCONSENTED"}
        else:
            b_row = conn.execute(
                "SELECT id::text FROM agent.list_consented_notification_binding_ids(%s::uuid, %s::uuid, %s::uuid) LIMIT 1",
                (tenant_id, owner_user_id, workspace_id),
            ).fetchone()
            if b_row is not None:
                binding_id = str(b_row["id"])
        if not binding_id:
            conn.execute(
                """
                UPDATE agent.event_dispatch_receipts
                   SET terminal_notified_at = %s,
                       terminal_status = 'SKIPPED_NO_BINDING'
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                """,
                (eff_now, tenant_id, receipt_id),
            )
            return {"routed": False, "skippedReason": "NO_CONSENTED_BINDING"}

        policy = dict(row.get("notification_policy_json") or {})
        tz_id = str(policy.get("timezoneId") or "UTC")
        quiet_start = int(policy.get("quietStartHour", 23))
        quiet_end = int(policy.get("quietEndHour", 7))
        locale = str(policy.get("locale") or "en")
        purpose = str(policy.get("purpose") or "event_task_terminal")
        policy_version = max(1, int(policy.get("policyVersion", 1)))
        user_required = bool(policy.get("userRequired", False))
        raw_intent = str(policy.get("intent") or "").strip().lower()
        if raw_intent in {"required_alert", "action_approval", "opportunity", "digest_update", "low_priority"}:
            intent_str = raw_intent
        elif user_required or terminal_status in ("FAILED", "PARTIAL", "BUDGET_EXHAUSTED"):
            intent_str = NotificationIntent.REQUIRED_ALERT.value
        else:
            intent_str = NotificationIntent.DIGEST_UPDATE.value

        sub_id = str(row["subscription_id"])
        provider = str(row["provider"])
        delivery_id = str(row["delivery_id"])
        dedup_key = f"event-task-terminal:{sub_id}:g{sub_gen}:i{cur_incarnation}:{provider}:{delivery_id}:{task_id}:{terminal_status}"
        label = _minimize_external_notification_summary(str(row.get("display_hint") or provider), max_len=80)
        title = f"[{provider}] Event task {terminal_status.lower()}: {label}"[:200]
        safe_summary = _minimize_external_notification_summary(
            summary_text or error_code or f"Task {task_id} finished with {terminal_status}",
            max_len=400,
        )
        body = f"Source: {provider} | Task: {task_id} | Status: {terminal_status}. {safe_summary}"[:600]

        routed = route_notification_tx(
            conn,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            binding_id=binding_id,
            destination_id=binding_id,
            dedup_key=dedup_key,
            intent=intent_str,
            title=title,
            body=body,
            timezone_id=tz_id,
            quiet_start_hour=quiet_start,
            quiet_end_hour=quiet_end,
            user_required=user_required,
            locale=locale,
            purpose=purpose,
            policy_version=policy_version,
            source_kind="event",
            source_ref=f"{provider}:{delivery_id}:{task_id}"[:256],
            now_utc=eff_now,
            require_binding=True,
        )
        intent_uuid = routed.get("enqueuedNotificationId")
        conn.execute(
            """
            UPDATE agent.event_dispatch_receipts
               SET terminal_notified_at = %s,
                   terminal_status = %s,
                   terminal_notification_intent_id = %s::uuid
             WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (eff_now, terminal_status[:64], intent_uuid, tenant_id, receipt_id),
        )
        return {
            "routed": True,
            "dedupKey": dedup_key,
            "subscriptionId": sub_id,
            "provider": provider,
            "deliveryId": delivery_id,
            **routed,
        }


def reconcile_unnotified_event_tasks(
    db: Any,
    *,
    batch: int = 50,
    now_utc: datetime | None = None,
) -> dict[str, int]:
    """Reconcile terminal event-triggered tasks whose worker crashed before emitting notification (R8-06).

    Uses narrow SECURITY DEFINER helper agent.list_unnotified_terminal_event_tasks (BE-P1-3 safe) and
    atomically routes + stamps each receipt via notify_event_task_terminal.
    """
    if not hasattr(db, "tx"):
        return {"scanned": 0, "routed": 0, "skipped": 0, "errors": 0}
    eff_now = (now_utc or datetime.now(UTC)).astimezone(UTC)
    with db.tx() as conn:
        rows = conn.execute(
            "SELECT tenant_id::text, task_id::text, run_id::text, terminal_status, result_summary, error_code"
            " FROM agent.list_unnotified_terminal_event_tasks(%s)",
            (max(1, min(int(batch), 200)),),
        ).fetchall()
    scanned = len(rows)
    routed_cnt = 0
    skipped_cnt = 0
    errors_cnt = 0
    for r in rows:
        try:
            res = notify_event_task_terminal(
                db,
                tenant_id=str(r["tenant_id"]),
                task_id=str(r["task_id"]),
                run_id=str(r.get("run_id") or r["task_id"]),
                terminal_status=str(r["terminal_status"]),
                summary_text=str(r.get("result_summary") or ""),
                error_code=str(r["error_code"]) if r.get("error_code") else None,
                now_utc=eff_now,
            )
            if res and res.get("routed"):
                routed_cnt += 1
            else:
                skipped_cnt += 1
        except Exception:
            errors_cnt += 1
    return {"scanned": scanned, "routed": routed_cnt, "skipped": skipped_cnt, "errors": errors_cnt}
