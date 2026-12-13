"""Durable & concurrent Change Intelligence stores (AI-07 / 13-02).

Provides:
- InMemoryChangeStore: thread-safe store for deterministic unit/race/E2E testing
  with CAS, idempotency, watch/owner/restore fencing, and pluggable Outbox sink.
- PostgresChangeStore: PostgreSQL RLS-scoped repository using row locking,
  CAS (`expected_version`), immutable `agent.watch_change_decisions`, and atomic
  `notifications.enqueue_notification_tx` in the same DB transaction.
"""

from __future__ import annotations

import html
import threading
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from .change_intelligence import (
    ChangeAccessError,
    ChangeBaseline,
    ChangeDecision,
    ChangePolicy,
    ChangeSeriesKey,
    ChangeSnapshot,
    ChangeValidationError,
    ChangeVersionConflict,
    FieldDiff,
    FieldObservation,
    MoneyValue,
    ObservationProvenance,
    StockValue,
    StructuredAttributesValue,
    ValidityPeriodValue,
    evaluate_change,
    field_value_from_wire,
    parse_utc_iso,
)


def _new_id() -> str:
    try:
        from aiagent_domain import uuid7

        return uuid7()
    except ImportError:
        return str(uuid.uuid4())


def baseline_to_wire(b: ChangeBaseline) -> dict[str, Any]:
    return {
        "tenantId": b.tenant_id,
        "ownerUserId": b.owner_user_id,
        "watchId": b.watch_id,
        "seriesDigest": b.series_digest,
        "seriesKey": b.series_key.to_wire(),
        "watchDefinitionRevision": b.watch_definition_revision,
        "version": b.version,
        "snapshotId": b.snapshot_id,
        "observationId": b.observation_id,
        "sourceAt": b.source_at.astimezone(UTC).isoformat() if b.source_at else None,
        "observedAt": b.observed_at.astimezone(UTC).isoformat(),
        "retrievedAt": b.retrieved_at.astimezone(UTC).isoformat(),
        "etagHash": b.etag_hash,
        "evidenceRef": b.evidence_ref,
        "fields": {k: v.to_wire() for k, v in b.fields.items()},
        "lastNotifiedAt": b.last_notified_at.astimezone(UTC).isoformat() if b.last_notified_at else None,
        "lastNotifiedFields": {k: v.to_wire() for k, v in b.last_notified_fields.items()},
        "pendingDebounceCount": b.pending_debounce_count,
        "pendingDebounceDigest": b.pending_debounce_digest,
        "rebaselinedFromVersion": b.rebaselined_from_version,
        "restoreIncarnation": b.restore_incarnation,
    }


def baseline_from_wire(data: dict[str, Any], *, series_key: ChangeSeriesKey | None = None) -> ChangeBaseline:
    sk = series_key or ChangeSeriesKey.from_wire(dict(data["seriesKey"]))
    raw_fields = dict(data.get("fields") or {})
    raw_notified = dict(data.get("lastNotifiedFields") or {})
    return ChangeBaseline(
        tenant_id=str(data["tenantId"]),
        owner_user_id=str(data["ownerUserId"]),
        watch_id=str(data["watchId"]),
        series_digest=str(data["seriesDigest"]),
        series_key=sk,
        watch_definition_revision=int(data["watchDefinitionRevision"]),
        version=int(data["version"]),
        snapshot_id=str(data["snapshotId"]),
        observation_id=str(data["observationId"]),
        source_at=parse_utc_iso(str(data["sourceAt"]), field_name="sourceAt") if data.get("sourceAt") else None,
        observed_at=parse_utc_iso(str(data["observedAt"]), field_name="observedAt"),
        retrieved_at=parse_utc_iso(str(data["retrievedAt"]), field_name="retrievedAt"),
        etag_hash=str(data["etagHash"]) if data.get("etagHash") else None,
        evidence_ref=str(data["evidenceRef"]) if data.get("evidenceRef") else None,
        fields={k: FieldObservation.from_wire(v) for k, v in raw_fields.items()},
        last_notified_at=(
            parse_utc_iso(str(data["lastNotifiedAt"]), field_name="lastNotifiedAt")
            if data.get("lastNotifiedAt")
            else None
        ),
        last_notified_fields={k: FieldObservation.from_wire(v) for k, v in raw_notified.items()},
        pending_debounce_count=int(data.get("pendingDebounceCount", 0)),
        pending_debounce_digest=str(data["pendingDebounceDigest"]) if data.get("pendingDebounceDigest") else None,
        rebaselined_from_version=(
            int(data["rebaselinedFromVersion"]) if data.get("rebaselinedFromVersion") is not None else None
        ),
        restore_incarnation=int(data.get("restoreIncarnation", 1)),
    )


def decision_from_wire(data: dict[str, Any]) -> ChangeDecision:
    diffs: list[FieldDiff] = []
    for item in data.get("changedFields") or ():
        kind = item["kind"]
        diffs.append(
            FieldDiff(
                field_path=str(item["fieldPath"]),
                kind=kind,
                classification=str(item["classification"]),
                before=field_value_from_wire(kind, item.get("before")),
                after=field_value_from_wire(kind, item.get("after")),
                delta_minor_units=str(item["deltaMinorUnits"]) if item.get("deltaMinorUnits") is not None else None,
                relative_bps=int(item["relativeBps"]) if item.get("relativeBps") is not None else None,
                evidence_refs=tuple(str(x) for x in item.get("evidenceRefs", ())),
            )
        )
    return ChangeDecision(
        decision_id=str(data["decisionId"]),
        tenant_id=str(data["tenantId"]),
        owner_user_id=str(data["ownerUserId"]),
        watch_id=str(data["watchId"]),
        watch_definition_revision=int(data["watchDefinitionRevision"]),
        series_digest=str(data["seriesDigest"]),
        observation_id=str(data["observationId"]),
        previous_snapshot_id=str(data["previousSnapshotId"]) if data.get("previousSnapshotId") else None,
        current_snapshot_id=str(data["currentSnapshotId"]),
        outcome=data["outcome"],
        should_notify=bool(data["shouldNotify"]),
        changed_fields=tuple(diffs),
        noise_fields=tuple(str(x) for x in data.get("noiseFields", ())),
        reason_codes=tuple(str(x) for x in data.get("reasonCodes", ())),
        evidence_refs=tuple(str(x) for x in data.get("evidenceRefs", ())),
        baseline_updated=bool(data["baselineUpdated"]),
        new_baseline_version=int(data["newBaselineVersion"]) if data.get("newBaselineVersion") is not None else None,
        semantic_event_key=str(data["semanticEventKey"]) if data.get("semanticEventKey") else None,
        evaluated_at=parse_utc_iso(str(data["evaluatedAt"]), field_name="evaluatedAt"),
        source_at=parse_utc_iso(str(data["sourceAt"]), field_name="sourceAt") if data.get("sourceAt") else None,
        retrieved_at=parse_utc_iso(str(data["retrievedAt"]), field_name="retrievedAt"),
        observed_at=parse_utc_iso(str(data["observedAt"]), field_name="observedAt") if data.get("observedAt") else None,
        freshness_status=data["freshnessStatus"],
        error_code=str(data["errorCode"]) if data.get("errorCode") else None,
        deduplicated=bool(data.get("deduplicated", False)),
        schema_version=str(data.get("schemaVersion", "1.0")),
    )


def format_change_notification(
    watch_id: str,
    decision: ChangeDecision,
    *,
    snapshot: ChangeSnapshot | None = None,
) -> tuple[str, str, list[str]]:
    """Build sanitized notification title, plain summary, and evidence URLs."""
    summary_parts: list[str] = []
    for d in decision.changed_fields[:10]:
        if isinstance(d.before, MoneyValue) and isinstance(d.after, MoneyValue):
            summary_parts.append(
                f"{d.field_path}: {d.before.minor_units} -> {d.after.minor_units} {d.after.currency}"
                f" (delta {d.delta_minor_units})"
            )
        elif isinstance(d.before, StockValue) and isinstance(d.after, StockValue):
            summary_parts.append(f"{d.field_path}: {d.before.availability} -> {d.after.availability}")
        elif isinstance(d.before, ValidityPeriodValue) and isinstance(d.after, ValidityPeriodValue):
            vu = d.after.valid_until.isoformat() if d.after.valid_until else "none"
            summary_parts.append(f"{d.field_path}: valid_until={vu}")
        elif isinstance(d.after, StructuredAttributesValue):
            summary_parts.append(f"{d.field_path}: attributes updated")
        else:
            summary_parts.append(f"{d.field_path}: {d.classification}")
    safe_summary = html.escape("; ".join(summary_parts) or f"Watch {watch_id} change detected", quote=False)
    safe_title = html.escape(f"Watch {watch_id} change ({decision.outcome})", quote=False)[:200]
    urls: list[str] = []
    if snapshot and snapshot.source_url_redacted:
        urls.append(snapshot.source_url_redacted)
    for ref in decision.evidence_refs:
        if ref.startswith(("http://", "https://")) and ref not in urls:
            urls.append(ref)
    return safe_title, safe_summary[:4000], urls[:16]


@dataclass(frozen=True)
class WatchRegistration:
    tenant_id: str
    watch_id: str
    owner_user_id: str
    workspace_id: str
    revision: int = 1
    active: bool = True
    owner_active: bool = True
    timezone_id: str = "UTC"
    local_hour: int = 9
    local_minute: int = 0
    start_utc: str = "2026-01-01T00:00:00Z"
    max_occurrences: int = 5
    target_url: str | None = None
    profile_code: str = "default"
    auto_dispatch_enabled: bool = False
    notification_binding_ids: tuple[str, ...] = ()
    change_policy: dict[str, Any] | None = None


class OutboxSink(Protocol):
    def emit(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        watch_id: str,
        semantic_event_key: str,
        title: str,
        summary_text: str,
        evidence_urls: list[str],
        observed_at: datetime | None,
        decision: ChangeDecision,
    ) -> dict[str, Any]: ...


class ChangeStore(Protocol):
    def preview(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        rebaseline: bool = False,
    ) -> dict[str, Any]: ...

    def evaluate_and_record(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        expected_version: int | None = None,
        rebaseline: bool = False,
        binding_ids: Sequence[str] = (),
        all_consented_bindings: bool = False,
    ) -> dict[str, Any]: ...

    def get_watch_detail(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        watch_id: str,
        limit: int = 20,
        now: datetime | None = None,
    ) -> dict[str, Any] | None: ...


class InMemoryChangeStore:
    """Thread-safe in-memory store enforcing CAS, watch/owner fencing, idempotency, and Outbox handoff."""

    def __init__(self, *, outbox_sink: OutboxSink | None = None) -> None:
        self._lock = threading.Lock()
        self._watches: dict[tuple[str, str], WatchRegistration] = {}
        self._baselines: dict[tuple[str, str, str], ChangeBaseline] = {}
        self._policies: dict[tuple[str, str, str], ChangePolicy] = {}
        self._decisions: list[ChangeDecision] = []
        self._idem: dict[tuple[str, str, str, int], tuple[ChangeDecision, str]] = {}
        self._notifications: list[dict[str, Any]] = []
        self._restore_incarnation = 1
        self._outbox_sink = outbox_sink

    def register_watch(self, reg: WatchRegistration) -> None:
        with self._lock:
            self._watches[(reg.tenant_id, reg.watch_id)] = reg

    def set_watch_active(self, tenant_id: str, watch_id: str, active: bool) -> None:
        with self._lock:
            key = (tenant_id, watch_id)
            if key not in self._watches:
                raise ChangeAccessError("WATCH_NOT_FOUND", http_status=404)
            w = self._watches[key]
            self._watches[key] = WatchRegistration(
                tenant_id=w.tenant_id,
                watch_id=w.watch_id,
                owner_user_id=w.owner_user_id,
                workspace_id=w.workspace_id,
                revision=w.revision,
                active=active,
                owner_active=w.owner_active,
                timezone_id=w.timezone_id,
                local_hour=w.local_hour,
                local_minute=w.local_minute,
                start_utc=w.start_utc,
                max_occurrences=w.max_occurrences,
            )

    def revoke_owner(self, tenant_id: str, watch_id: str) -> None:
        with self._lock:
            key = (tenant_id, watch_id)
            if key not in self._watches:
                raise ChangeAccessError("WATCH_NOT_FOUND", http_status=404)
            w = self._watches[key]
            self._watches[key] = WatchRegistration(
                tenant_id=w.tenant_id,
                watch_id=w.watch_id,
                owner_user_id=w.owner_user_id,
                workspace_id=w.workspace_id,
                revision=w.revision,
                active=w.active,
                owner_active=False,
                timezone_id=w.timezone_id,
                local_hour=w.local_hour,
                local_minute=w.local_minute,
                start_utc=w.start_utc,
                max_occurrences=w.max_occurrences,
            )

    def bump_restore_incarnation(self) -> int:
        with self._lock:
            self._restore_incarnation += 1
            return self._restore_incarnation

    @property
    def notifications(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._notifications)

    def _get_owned_watch(self, tenant_id: str, owner_user_id: str, watch_id: str) -> WatchRegistration:
        w = self._watches.get((tenant_id, watch_id))
        if w is None or w.owner_user_id != owner_user_id:
            raise ChangeAccessError("WATCH_NOT_FOUND", http_status=404)
        return w

    def _find_latest_baseline(self, tenant_id: str, watch_id: str, series_digest: str) -> ChangeBaseline | None:
        exact = self._baselines.get((tenant_id, watch_id, series_digest))
        if exact is not None:
            return exact
        # If there is an existing baseline for this watch under a different series scope,
        # return it so evaluate_change emits an explicit scope_mismatch instead of silently resetting!
        for (t, wid, _), b in self._baselines.items():
            if t == tenant_id and wid == watch_id:
                return b
        return None

    def preview(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        rebaseline: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            w = self._get_owned_watch(tenant_id, owner_user_id, watch_id)
            series_digest = snapshot.series_key.digest()
            baseline = self._find_latest_baseline(tenant_id, watch_id, series_digest)
            decision = evaluate_change(
                snapshot,
                baseline,
                policy,
                now=now,
                decision_id=_new_id(),
                watch_active=w.active,
                watch_definition_revision=w.revision,
                owner_active=w.owner_active,
                current_restore_incarnation=self._restore_incarnation,
                rebaseline=rebaseline,
            )
            return {
                "preview": True,
                "emittedNotifications": 0,
                "decision": decision.to_wire(),
                "currentBaseline": baseline_to_wire(baseline) if baseline else None,
            }

    def evaluate_and_record(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        expected_version: int | None = None,
        rebaseline: bool = False,
        binding_ids: Sequence[str] = (),
        all_consented_bindings: bool = False,
    ) -> dict[str, Any]:
        del all_consented_bindings
        if not rebaseline and snapshot.provenance != "SERVER_OBSERVATION":
            raise ChangeAccessError("UNVERIFIED_OBSERVATION_FORBIDDEN", http_status=403)
        snap_digest = snapshot.snapshot_digest()
        with self._lock:
            w = self._get_owned_watch(tenant_id, owner_user_id, watch_id)
            if w.workspace_id != workspace_id:
                raise ChangeAccessError("WATCH_NOT_FOUND", http_status=404)

            idem_key = (tenant_id, watch_id, snapshot.observation_id, snapshot.watch_definition_revision)
            prior_entry = self._idem.get(idem_key)
            if prior_entry is not None:
                prior, prior_digest = prior_entry
                if prior_digest != snap_digest:
                    raise ChangeVersionConflict("OBSERVATION_DIGEST_CONFLICT")
                dup = ChangeDecision(
                    **{
                        **prior.__dict__,
                        "should_notify": False,
                        "deduplicated": True,
                    }
                )
                return {
                    "decision": dup.to_wire(),
                    "baseline": None,
                    "notifications": [],
                }

            series_digest = snapshot.series_key.digest()
            baseline = self._find_latest_baseline(tenant_id, watch_id, series_digest)
            current_ver = baseline.version if baseline is not None else 0
            if expected_version is not None and current_ver != expected_version:
                raise ChangeVersionConflict()

            decision = evaluate_change(
                snapshot,
                baseline,
                policy,
                now=now,
                decision_id=_new_id(),
                watch_active=w.active,
                watch_definition_revision=w.revision,
                owner_active=w.owner_active,
                current_restore_incarnation=self._restore_incarnation,
                rebaseline=rebaseline,
            )

            if decision.baseline_updated and decision.next_baseline is not None:
                self._baselines[(tenant_id, watch_id, series_digest)] = decision.next_baseline
                self._policies[(tenant_id, watch_id, series_digest)] = policy

            self._decisions.append(decision)
            self._idem[idem_key] = (decision, snap_digest)

            emitted: list[dict[str, Any]] = []
            if decision.should_notify and decision.semantic_event_key and not rebaseline:
                title, summary, urls = format_change_notification(watch_id, decision, snapshot=snapshot)
                targets = list(binding_ids) if binding_ids else ["default-sink"]
                for bid in targets:
                    if self._outbox_sink is not None:
                        item = self._outbox_sink.emit(
                            tenant_id=tenant_id,
                            owner_user_id=owner_user_id,
                            workspace_id=workspace_id,
                            watch_id=watch_id,
                            semantic_event_key=f"{decision.semantic_event_key}:{bid}",
                            title=title,
                            summary_text=summary,
                            evidence_urls=urls,
                            observed_at=snapshot.observed_at,
                            decision=decision,
                        )
                    else:
                        item = {
                            "id": _new_id(),
                            "bindingId": bid,
                            "semanticEventKey": decision.semantic_event_key,
                            "sourceKind": "watch",
                            "sourceRef": watch_id,
                            "title": title,
                            "summaryText": summary,
                            "evidenceUrls": urls,
                            "status": "QUEUED",
                            "observedAt": (snapshot.observed_at or now).astimezone(UTC).isoformat(),
                            "createdAt": now.astimezone(UTC).isoformat(),
                        }
                    self._notifications.append(item)
                    emitted.append(item)

            active_baseline = self._baselines.get((tenant_id, watch_id, series_digest)) or baseline
            return {
                "decision": decision.to_wire(),
                "baseline": baseline_to_wire(active_baseline) if active_baseline else None,
                "notifications": emitted,
            }

    def get_watch_detail(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        watch_id: str,
        limit: int = 20,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        from .watch import DailyWatch, next_daily

        eval_now = now or datetime.now(UTC)
        with self._lock:
            w = self._watches.get((tenant_id, watch_id))
            if w is None or w.owner_user_id != owner_user_id:
                return None
            dw = DailyWatch(
                watch_id=w.watch_id,
                tenant_id=w.tenant_id,
                revision=w.revision,
                timezone_id=w.timezone_id,
                local_hour=w.local_hour,
                local_minute=w.local_minute,
                start_utc=w.start_utc,
                max_occurrences=w.max_occurrences,
            )
            next_run = next_daily(dw, eval_now) if w.active else None
            series = [
                {
                    **baseline_to_wire(b),
                    "policy": self._policies.get((t, wid, sd), ChangePolicy()).to_wire(),
                }
                for (t, wid, sd), b in self._baselines.items()
                if t == tenant_id and wid == watch_id
            ]
            history = [d for d in reversed(self._decisions) if d.tenant_id == tenant_id and d.watch_id == watch_id][
                :limit
            ]
            last_success = next(
                (d for d in history if d.outcome in ("seed", "changed", "unchanged")),
                None,
            )
            last_failure = next(
                (
                    d
                    for d in history
                    if d.outcome in ("unavailable", "unauthorized", "stale", "extraction_failed", "blocked")
                ),
                None,
            )
            notifs = [n for n in reversed(self._notifications) if n.get("sourceRef") == watch_id][:limit]
            return {
                "schemaVersion": "1.0",
                "watch": {
                    "watchId": w.watch_id,
                    "active": w.active,
                    "revision": w.revision,
                    "timezoneId": w.timezone_id,
                    "localHour": w.local_hour,
                    "localMinute": w.local_minute,
                    "nextRunUtc": next_run.isoformat() if next_run else None,
                    "targetUrl": w.target_url,
                    "profileCode": w.profile_code,
                    "autoDispatchEnabled": w.auto_dispatch_enabled,
                    "notificationBindingIds": list(w.notification_binding_ids),
                    "changePolicy": dict(w.change_policy or {}),
                },
                "series": series,
                "latestDecision": history[0].to_wire() if history else None,
                "lastSuccessfulObservation": last_success.to_wire() if last_success else None,
                "lastFailedCheck": last_failure.to_wire() if last_failure else None,
                "history": [d.to_wire() for d in history],
                "notifications": notifs,
            }


class PostgresChangeStore:
    """PostgreSQL RLS-scoped Change Intelligence store with atomic Watch + Outbox TX."""

    def __init__(self, db: Any) -> None:
        self._db = db

    def _load_watch_tx(self, c: Any, tenant_id: str, owner_user_id: str, watch_id: str) -> dict[str, Any]:
        row = c.execute(
            "SELECT watch_id, owner_user_id, workspace_id, revision, max_occurrences,"
            " timezone_id, local_hour, local_minute, start_utc, active,"
            " target_url, source_config_json, extraction_spec_json, change_policy_json,"
            " notification_binding_ids_json, profile_code, auto_dispatch_enabled"
            " FROM agent.automation_watches"
            " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s FOR UPDATE",
            (tenant_id, watch_id, owner_user_id),
        ).fetchone()
        if row is None:
            raise ChangeAccessError("WATCH_NOT_FOUND", http_status=404)
        return dict(row)

    def _load_baseline_tx(
        self, c: Any, tenant_id: str, watch_id: str, series_digest: str, *, for_update: bool
    ) -> tuple[ChangeBaseline | None, ChangePolicy]:
        lock_sql = " FOR UPDATE" if for_update else ""
        row = c.execute(
            "SELECT * FROM agent.watch_change_baselines"
            f" WHERE tenant_id=%s AND watch_id=%s AND series_digest=%s{lock_sql}",
            (tenant_id, watch_id, series_digest),
        ).fetchone()
        if row is None:
            other = c.execute(
                "SELECT * FROM agent.watch_change_baselines"
                f" WHERE tenant_id=%s AND watch_id=%s ORDER BY updated_at DESC LIMIT 1{lock_sql}",
                (tenant_id, watch_id),
            ).fetchone()
            if other is None:
                return None, ChangePolicy()
            row = other
        b = self._row_to_baseline(row)
        p = ChangePolicy.from_wire(dict(row["policy_json"]))
        return b, p

    @staticmethod
    def _row_to_baseline(row: Any) -> ChangeBaseline:
        sk = ChangeSeriesKey.from_wire(dict(row["series_scope_json"]))
        raw_fields = dict(row["fields_json"] or {})
        raw_notified = dict(row["last_notified_fields_json"] or {})
        return ChangeBaseline(
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            watch_id=str(row["watch_id"]),
            series_digest=str(row["series_digest"]),
            series_key=sk,
            watch_definition_revision=int(row["watch_definition_revision"]),
            version=int(row["version"]),
            snapshot_id=str(row["snapshot_id"]),
            observation_id=str(row["observation_id"]),
            source_at=row["source_at"],
            observed_at=row["observed_at"],
            retrieved_at=row["retrieved_at"],
            etag_hash=row["etag_hash"],
            evidence_ref=row["evidence_ref"],
            fields={k: FieldObservation.from_wire(v) for k, v in raw_fields.items()},
            last_notified_at=row["last_notified_at"],
            last_notified_fields={k: FieldObservation.from_wire(v) for k, v in raw_notified.items()},
            pending_debounce_count=int(row["pending_debounce_count"]),
            pending_debounce_digest=row["pending_debounce_digest"],
            rebaselined_from_version=(
                int(row["rebaselined_from_version"]) if row["rebaselined_from_version"] is not None else None
            ),
            restore_incarnation=int(row["restore_incarnation"]),
        )

    def preview(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        rebaseline: bool = False,
    ) -> dict[str, Any]:
        from aiagent_core import control

        with self._db.tx(tenant=tenant_id) as c:
            w = self._load_watch_tx(c, tenant_id, owner_user_id, watch_id)
            owner_ok = control.scope_active(c, tenant_id, owner_user_id, str(w["workspace_id"]))
            inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
            inc = int(inc_row["restore_incarnation"]) if inc_row else 1
            baseline, _ = self._load_baseline_tx(c, tenant_id, watch_id, snapshot.series_key.digest(), for_update=False)
            decision = evaluate_change(
                snapshot,
                baseline,
                policy,
                now=now,
                decision_id=_new_id(),
                watch_active=bool(w["active"]),
                watch_definition_revision=int(w["revision"]),
                owner_active=owner_ok,
                current_restore_incarnation=inc,
                rebaseline=rebaseline,
            )
            return {
                "preview": True,
                "emittedNotifications": 0,
                "decision": decision.to_wire(),
                "currentBaseline": baseline_to_wire(baseline) if baseline else None,
            }

    def evaluate_and_record_tx(
        self,
        c: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        expected_version: int | None = None,
        rebaseline: bool = False,
        binding_ids: Sequence[str] = (),
        all_consented_bindings: bool = False,
    ) -> dict[str, Any]:
        from aiagent_core import control, notifications
        from psycopg.types.json import Jsonb

        if not rebaseline and snapshot.provenance != "SERVER_OBSERVATION":
            raise ChangeAccessError("UNVERIFIED_OBSERVATION_FORBIDDEN", http_status=403)
        snap_digest = snapshot.snapshot_digest()

        w = self._load_watch_tx(c, tenant_id, owner_user_id, watch_id)
        if str(w["workspace_id"]) != workspace_id:
            raise ChangeAccessError("WATCH_NOT_FOUND", http_status=404)
        owner_ok = control.scope_active(c, tenant_id, owner_user_id, workspace_id)
        inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
        inc = int(inc_row["restore_incarnation"]) if inc_row else 1

        # Idempotency check on (tenant_id, watch_id, observation_id, watch_definition_revision)
        existing_dec = c.execute(
            "SELECT decision_json, snapshot_digest FROM agent.watch_change_decisions"
            " WHERE tenant_id=%s AND watch_id=%s AND observation_id=%s AND watch_definition_revision=%s",
            (tenant_id, watch_id, snapshot.observation_id, snapshot.watch_definition_revision),
        ).fetchone()
        if existing_dec is not None:
            stored_dig = (
                str(existing_dec["snapshot_digest"]).strip()
                if existing_dec.get("snapshot_digest") is not None
                else None
            )
            if stored_dig is not None and stored_dig != snap_digest:
                raise ChangeVersionConflict("OBSERVATION_DIGEST_CONFLICT")
            dec_obj = decision_from_wire(dict(existing_dec["decision_json"]))
            dup = ChangeDecision(**{**dec_obj.__dict__, "should_notify": False, "deduplicated": True})
            return {"decision": dup.to_wire(), "baseline": None, "notifications": []}

        series_digest = snapshot.series_key.digest()
        baseline, _ = self._load_baseline_tx(c, tenant_id, watch_id, series_digest, for_update=True)
        current_ver = baseline.version if baseline is not None else 0
        if expected_version is not None and current_ver != expected_version:
            raise ChangeVersionConflict()

        decision_id = _new_id()
        decision = evaluate_change(
            snapshot,
            baseline,
            policy,
            now=now,
            decision_id=decision_id,
            watch_active=bool(w["active"]),
            watch_definition_revision=int(w["revision"]),
            owner_active=owner_ok,
            current_restore_incarnation=inc,
            rebaseline=rebaseline,
        )

        if decision.baseline_updated and decision.next_baseline is not None:
            nb = decision.next_baseline
            fields_json = Jsonb({k: v.to_wire() for k, v in nb.fields.items()})
            notified_fields_json = Jsonb({k: v.to_wire() for k, v in nb.last_notified_fields.items()})
            if baseline is None or baseline.series_digest != series_digest:
                c.execute(
                    "INSERT INTO agent.watch_change_baselines("
                    " tenant_id, watch_id, series_digest, owner_user_id, workspace_id,"
                    " watch_definition_revision, version, series_scope_json, policy_json,"
                    " snapshot_id, observation_id, source_at, observed_at, retrieved_at,"
                    " etag_hash, evidence_ref, fields_json, last_notified_at, last_notified_fields_json,"
                    " pending_debounce_count, pending_debounce_digest, rebaselined_from_version, restore_incarnation)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        tenant_id,
                        watch_id,
                        series_digest,
                        owner_user_id,
                        workspace_id,
                        nb.watch_definition_revision,
                        nb.version,
                        Jsonb(nb.series_key.to_wire()),
                        Jsonb(policy.to_wire()),
                        nb.snapshot_id,
                        nb.observation_id,
                        nb.source_at,
                        nb.observed_at,
                        nb.retrieved_at,
                        nb.etag_hash,
                        nb.evidence_ref,
                        fields_json,
                        nb.last_notified_at,
                        notified_fields_json,
                        nb.pending_debounce_count,
                        nb.pending_debounce_digest,
                        nb.rebaselined_from_version,
                        nb.restore_incarnation,
                    ),
                )
            else:
                upd = c.execute(
                    "UPDATE agent.watch_change_baselines"
                    " SET version=%s, watch_definition_revision=%s, policy_json=%s,"
                    " snapshot_id=%s, observation_id=%s, source_at=%s, observed_at=%s, retrieved_at=%s,"
                    " etag_hash=%s, evidence_ref=%s, fields_json=%s, last_notified_at=%s,"
                    " last_notified_fields_json=%s, pending_debounce_count=%s, pending_debounce_digest=%s,"
                    " rebaselined_from_version=%s, restore_incarnation=%s, updated_at=now()"
                    " WHERE tenant_id=%s AND watch_id=%s AND series_digest=%s AND version=%s"
                    " RETURNING version",
                    (
                        nb.version,
                        nb.watch_definition_revision,
                        Jsonb(policy.to_wire()),
                        nb.snapshot_id,
                        nb.observation_id,
                        nb.source_at,
                        nb.observed_at,
                        nb.retrieved_at,
                        nb.etag_hash,
                        nb.evidence_ref,
                        fields_json,
                        nb.last_notified_at,
                        notified_fields_json,
                        nb.pending_debounce_count,
                        nb.pending_debounce_digest,
                        nb.rebaselined_from_version,
                        nb.restore_incarnation,
                        tenant_id,
                        watch_id,
                        series_digest,
                        baseline.version,
                    ),
                ).fetchone()
                if upd is None:
                    raise ChangeVersionConflict()

        dec_wire = decision.to_wire()
        ins = c.execute(
            "INSERT INTO agent.watch_change_decisions("
            " tenant_id, id, watch_id, series_digest, owner_user_id, workspace_id,"
            " watch_definition_revision, observation_id, previous_snapshot_id, current_snapshot_id,"
            " outcome, should_notify, baseline_updated, new_baseline_version, semantic_event_key,"
            " freshness_status, source_at, retrieved_at, observed_at, evaluated_at,"
            " changed_fields_json, noise_fields_json, reason_codes_json, evidence_refs_json,"
            " decision_json, error_code, snapshot_digest)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
            " ON CONFLICT (tenant_id, watch_id, observation_id, watch_definition_revision) DO NOTHING"
            " RETURNING id",
            (
                tenant_id,
                decision.decision_id,
                watch_id,
                series_digest,
                owner_user_id,
                workspace_id,
                decision.watch_definition_revision,
                decision.observation_id,
                decision.previous_snapshot_id,
                decision.current_snapshot_id,
                decision.outcome,
                decision.should_notify,
                decision.baseline_updated,
                decision.new_baseline_version,
                decision.semantic_event_key,
                decision.freshness_status,
                decision.source_at,
                decision.retrieved_at,
                decision.observed_at,
                decision.evaluated_at,
                Jsonb([d.to_wire() for d in decision.changed_fields]),
                Jsonb(list(decision.noise_fields)),
                Jsonb(list(decision.reason_codes)),
                Jsonb(list(decision.evidence_refs)),
                Jsonb(dec_wire),
                decision.error_code,
                snap_digest,
            ),
        ).fetchone()
        if ins is None:
            raise ChangeVersionConflict("DUPLICATE_OBSERVATION_RACE")

        emitted: list[dict[str, Any]] = []
        if decision.should_notify and decision.semantic_event_key and not rebaseline:
            priv_row = c.execute(
                "SELECT has_table_privilege(current_user, 'agent.notification_bindings', 'SELECT') AS direct_priv"
            ).fetchone()
            direct_priv = bool(priv_row["direct_priv"]) if priv_row is not None else False
            target_bindings = list(binding_ids)
            if not target_bindings and all_consented_bindings:
                if direct_priv:
                    brows = c.execute(
                        "SELECT id FROM agent.notification_bindings"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        " AND consent_granted=true AND opted_out_at IS NULL AND revoked_at IS NULL",
                        (tenant_id, owner_user_id, workspace_id),
                    ).fetchall()
                else:
                    brows = c.execute(
                        "SELECT id FROM agent.list_consented_notification_binding_ids(%s,%s,%s)",
                        (tenant_id, owner_user_id, workspace_id),
                    ).fetchall()
                target_bindings = [str(b["id"]) for b in brows]
            if target_bindings:
                title, summary, urls = format_change_notification(watch_id, decision, snapshot=snapshot)
                for bid in target_bindings:
                    try:
                        from aiagent_event_ingestion.notification_intelligence import (
                            NotificationIntent,
                            route_notification_tx,
                        )

                        bind_tz = str(w.get("timezone_id") or "UTC")
                        bind_qs = 23
                        bind_qe = 7
                        brow = (
                            c.execute(
                                "SELECT quiet_start_hour, quiet_end_hour FROM agent.notification_bindings"
                                " WHERE tenant_id = %s::uuid AND id = %s::uuid",
                                (tenant_id, bid),
                            ).fetchone()
                            if direct_priv
                            else None
                        )
                        if brow is not None:
                            if brow["quiet_start_hour"] is not None:
                                bind_qs = int(brow["quiet_start_hour"])
                            if brow["quiet_end_hour"] is not None:
                                bind_qe = int(brow["quiet_end_hour"])
                        routed = route_notification_tx(
                            c,
                            tenant_id=tenant_id,
                            owner_user_id=owner_user_id,
                            workspace_id=workspace_id,
                            binding_id=bid,
                            destination_id=bid,
                            dedup_key=decision.semantic_event_key,
                            intent=NotificationIntent.OPPORTUNITY,
                            title=title,
                            body=summary,
                            timezone_id=bind_tz,
                            quiet_start_hour=bind_qs,
                            quiet_end_hour=bind_qe,
                            source_kind="watch",
                            source_ref=watch_id,
                            evidence_urls=list(urls),
                            observed_at=snapshot.observed_at if snapshot is not None else now,
                            now_utc=now,
                        )
                        emitted.append(routed)
                    except ImportError:
                        emitted.append(
                            notifications.enqueue_notification_tx(
                                c,
                                tenant_id=tenant_id,
                                user_id=owner_user_id,
                                workspace_id=workspace_id,
                                binding_id=bid,
                                semantic_event_key=decision.semantic_event_key,
                                source_kind="watch",
                                source_ref=watch_id,
                                title=title,
                                summary_text=summary,
                                evidence_urls=urls,
                                observed_at=snapshot.observed_at,
                                now_utc=now,
                            )
                        )

        active_baseline = decision.next_baseline if decision.next_baseline is not None else baseline
        return {
            "decision": dec_wire,
            "baseline": baseline_to_wire(active_baseline) if active_baseline else None,
            "notifications": emitted,
        }

    def evaluate_and_record(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        watch_id: str,
        snapshot: ChangeSnapshot,
        policy: ChangePolicy,
        now: datetime,
        expected_version: int | None = None,
        rebaseline: bool = False,
        binding_ids: Sequence[str] = (),
        all_consented_bindings: bool = False,
    ) -> dict[str, Any]:
        with self._db.tx(tenant=tenant_id) as c:
            return self.evaluate_and_record_tx(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                watch_id=watch_id,
                snapshot=snapshot,
                policy=policy,
                now=now,
                expected_version=expected_version,
                rebaseline=rebaseline,
                binding_ids=binding_ids,
                all_consented_bindings=all_consented_bindings,
            )

    def get_watch_detail(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        watch_id: str,
        limit: int = 20,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        from aiagent_core.notifications import _format_intent_row

        from .change_adapters import redact_source_url
        from .watch import DailyWatch, next_watch_run

        bounded = max(1, min(limit, 100))
        eval_now = now or datetime.now(UTC)
        with self._db.tx(tenant=tenant_id) as c:
            wrow = c.execute(
                "SELECT watch_id, timezone_id, local_hour, local_minute, start_utc, max_occurrences, revision, active,"
                " target_url, source_config_json, extraction_spec_json, change_policy_json,"
                " notification_binding_ids_json, profile_code, auto_dispatch_enabled"
                " FROM agent.automation_watches"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s",
                (tenant_id, watch_id, owner_user_id),
            ).fetchone()
            if wrow is None:
                return None

            src_cfg = dict(wrow.get("source_config_json") or {})
            lifecycle = str(src_cfg.get("lifecycleState") or ("active" if bool(wrow["active"]) else "paused"))
            exp_dt = (
                parse_utc_iso(str(src_cfg["expiresAt"]), field_name="expiresAt") if src_cfg.get("expiresAt") else None
            )
            iv_raw = src_cfg.get("intervalMinutes")
            iv_m = int(iv_raw) if isinstance(iv_raw, int) and not isinstance(iv_raw, bool) else None
            dw = DailyWatch(
                watch_id=str(wrow["watch_id"]),
                tenant_id=tenant_id,
                revision=int(wrow["revision"]),
                timezone_id=str(wrow.get("timezone_id") or "UTC"),
                local_hour=int(wrow.get("local_hour", 9)),
                local_minute=int(wrow.get("local_minute", 0)),
                start_utc=wrow["start_utc"].isoformat().replace("+00:00", "Z"),
                max_occurrences=int(wrow["max_occurrences"]),
            )
            next_run = (
                next_watch_run(dw, eval_now, interval_minutes=iv_m, expires_at=exp_dt) if bool(wrow["active"]) else None
            )

            brows = c.execute(
                "SELECT * FROM agent.watch_change_baselines"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s ORDER BY updated_at DESC",
                (tenant_id, watch_id, owner_user_id),
            ).fetchall()
            series = [
                {
                    **baseline_to_wire(self._row_to_baseline(r)),
                    "policy": ChangePolicy.from_wire(dict(r["policy_json"])).to_wire(),
                }
                for r in brows
            ]

            drows = c.execute(
                "SELECT decision_json FROM agent.watch_change_decisions"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s"
                " ORDER BY evaluated_at DESC, id DESC LIMIT %s",
                (tenant_id, watch_id, owner_user_id, bounded),
            ).fetchall()
            history = [dict(r["decision_json"]) for r in drows]

            srow = c.execute(
                "SELECT decision_json FROM agent.watch_change_decisions"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s"
                " AND outcome IN ('seed','changed','unchanged')"
                " ORDER BY evaluated_at DESC, id DESC LIMIT 1",
                (tenant_id, watch_id, owner_user_id),
            ).fetchone()
            frow = c.execute(
                "SELECT decision_json FROM agent.watch_change_decisions"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s"
                " AND outcome IN ('unavailable','unauthorized','stale','extraction_failed','blocked')"
                " ORDER BY evaluated_at DESC, id DESC LIMIT 1",
                (tenant_id, watch_id, owner_user_id),
            ).fetchone()

            nrows = c.execute(
                "SELECT * FROM agent.notification_intents"
                " WHERE tenant_id=%s AND owner_user_id=%s AND source_kind='watch' AND source_ref=%s"
                " ORDER BY created_at DESC LIMIT %s",
                (tenant_id, owner_user_id, watch_id, bounded),
            ).fetchall()
            notifs = [_format_intent_row(r) for r in nrows]

            return {
                "schemaVersion": "1.0",
                "watch": {
                    "watchId": str(wrow["watch_id"]),
                    "active": bool(wrow["active"]),
                    "lifecycleState": lifecycle,
                    "revision": int(wrow["revision"]),
                    "timezoneId": str(wrow.get("timezone_id") or "UTC"),
                    "localHour": int(wrow.get("local_hour", 9)),
                    "localMinute": int(wrow.get("local_minute", 0)),
                    "nextRunUtc": next_run.isoformat() if next_run else None,
                    "targetUrl": redact_source_url(wrow.get("target_url")),
                    "sourceConfig": src_cfg,
                    "extractionSpec": dict(wrow.get("extraction_spec_json") or {}),
                    "changePolicy": dict(wrow.get("change_policy_json") or {}),
                    "notificationBindingIds": [str(x) for x in (wrow.get("notification_binding_ids_json") or [])],
                    "profileCode": str(wrow.get("profile_code") or "default"),
                    "autoDispatchEnabled": bool(wrow.get("auto_dispatch_enabled", False)),
                },
                "series": series,
                "latestDecision": history[0] if history else None,
                "lastSuccessfulObservation": dict(srow["decision_json"]) if srow else None,
                "lastFailedCheck": dict(frow["decision_json"]) if frow else None,
                "history": history,
                "notifications": notifs,
            }


def build_snapshot_from_dict(
    *,
    watch_id: str,
    watch_definition_revision: int,
    tenant_id: str,
    owner_user_id: str,
    body: dict[str, Any],
    default_now: datetime,
    provenance: ObservationProvenance = "USER_PROVIDED",
) -> tuple[ChangeSnapshot, ChangePolicy]:
    """Parse API/worker payload into validated ChangeSnapshot and ChangePolicy."""
    from .change_adapters import DefaultEntityMappingAdapter, DefaultExtractionAdapter, redact_source_url

    if not isinstance(body, dict):
        raise ChangeValidationError("INVALID_PAYLOAD")
    schema_version = str(body.get("schemaVersion") or "1.0")
    snapshot_id = str(body.get("snapshotId") or _new_id()).strip()
    observation_id = str(body.get("observationId") or snapshot_id).strip()
    target_id = str(body.get("targetId") or f"watch:{watch_id}").strip()

    entity_adapter = DefaultEntityMappingAdapter()
    entity_res = entity_adapter.resolve(
        tenant_id=tenant_id,
        target_id=target_id,
        raw_attributes={
            "entityId": body.get("entityId"),
            "mappingRevision": body.get("mappingRevision"),
        },
    )
    entity_mapping_ref = str(body.get("entityMappingRef") or entity_res.to_series_ref()).strip()
    locale = str(body.get("locale") or "ja-JP").strip()
    region = str(body.get("region") or "JP").strip()
    session_profile = str(body.get("sessionProfile") or "anonymous").strip()
    condition = str(body.get("condition") or "default").strip()
    currency = str(body.get("currency") or "JPY").strip().upper()
    extractor_revision = str(body.get("extractorRevision") or "v1").strip()

    series_key = ChangeSeriesKey(
        tenant_id=tenant_id,
        owner_user_id=owner_user_id,
        target_id=target_id,
        entity_mapping_ref=entity_mapping_ref,
        locale=locale,
        region=region,
        session_profile=session_profile,
        condition=condition,
        currency=currency,
        extractor_revision=extractor_revision,
    )

    retrieved_at = (
        parse_utc_iso(str(body["retrievedAt"]), field_name="retrievedAt") if body.get("retrievedAt") else default_now
    )
    source_at = parse_utc_iso(str(body["sourceAt"]), field_name="sourceAt") if body.get("sourceAt") else None
    observed_at = (
        parse_utc_iso(str(body["observedAt"]), field_name="observedAt") if body.get("observedAt") else retrieved_at
    )
    status = str(body.get("status") or "ok")
    if status not in ("ok", "not_modified", "unavailable", "unauthorized", "stale", "extraction_failed"):
        raise ChangeValidationError(f"INVALID_SNAPSHOT_STATUS:{status}")

    policy_raw = body.get("policy")
    policy = ChangePolicy.from_wire(policy_raw) if isinstance(policy_raw, dict) else ChangePolicy()
    max_freshness = int(body.get("maxFreshnessSeconds", policy.max_freshness_seconds))
    restore_inc = int(body.get("restoreIncarnation", 1))
    evidence_ref = str(body["evidenceRef"]).strip() if body.get("evidenceRef") else None
    source_url = redact_source_url(str(body["sourceUrl"])) if body.get("sourceUrl") else None
    etag_hash = str(body["etagHash"]).strip() if body.get("etagHash") else None
    error_code = str(body["errorCode"]).strip() if body.get("errorCode") else None

    if "rawPayload" in body and body["rawPayload"] is not None:
        extractor = DefaultExtractionAdapter()
        snap = extractor.extract(
            snapshot_id=snapshot_id,
            observation_id=observation_id,
            watch_id=watch_id,
            watch_definition_revision=watch_definition_revision,
            series_key=series_key,
            raw_payload=str(body["rawPayload"]),
            content_type=str(body.get("contentType") or "text/html"),
            retrieved_at=retrieved_at,
            source_url=source_url,
            source_at=source_at,
            evidence_ref=evidence_ref,
            etag_hash=etag_hash,
            fetch_status=status,  # type: ignore[arg-type]
            error_code=error_code,
            max_freshness_seconds=max_freshness,
            restore_incarnation=restore_inc,
        )
        snap = ChangeSnapshot(**{**snap.__dict__, "schema_version": schema_version, "provenance": provenance})
        return snap, policy

    raw_fields = body.get("fields") or []
    if not isinstance(raw_fields, list):
        raise ChangeValidationError("FIELDS_MUST_BE_LIST")
    fields = tuple(FieldObservation.from_wire(f) for f in raw_fields)
    noise_fields = tuple(str(x) for x in (body.get("noiseFields") or ()))

    snap = ChangeSnapshot(
        schema_version=schema_version,
        snapshot_id=snapshot_id,
        observation_id=observation_id,
        watch_id=watch_id,
        watch_definition_revision=watch_definition_revision,
        series_key=series_key,
        status=status,  # type: ignore[arg-type]
        retrieved_at=retrieved_at,
        observed_at=observed_at if status == "ok" else None,
        source_at=source_at,
        evidence_ref=evidence_ref,
        source_url_redacted=source_url,
        etag_hash=etag_hash,
        fields=fields,
        noise_fields=noise_fields,
        error_code=error_code,
        max_freshness_seconds=max_freshness,
        restore_incarnation=restore_inc,
        provenance=provenance,
    )
    return snap, policy


__all__ = [
    "ChangeStore",
    "InMemoryChangeStore",
    "OutboxSink",
    "PostgresChangeStore",
    "WatchRegistration",
    "baseline_from_wire",
    "baseline_to_wire",
    "build_snapshot_from_dict",
    "decision_from_wire",
    "format_change_notification",
]
