"""R13 (X-P09): PostgreSQL-backed Approval Store & Effect Ledger bridge for X Controlled Writes.

Connects `XControlledWriteController` to the authoritative PostgreSQL tables:
- `agent.tool_intents`
- `agent.approval_records`
- `agent.tool_attempts`
- `agent.side_effect_records`
- `agent.runs` & `agent.tasks` (live RunFence `lease_epoch` and `goal_revision` verification)

Security & idempotency invariants:
- Fail-closed if any required fence (`owner_user_id`, `request_sha256`, `expected_goal_revision`,
  `run_lease_epoch`) is missing or mismatched.
- `verify_and_reserve_write_tx(...)` locks `agent.approval_records` and `agent.tool_intents`
  `FOR UPDATE`, verifies DB-backed `decision_code == 'APPROVED'`, checks `agent.side_effect_records`
  for `effect_key` (`CONFIRMED`/`RECONCILED_SENT` -> idempotent replay; `SENDING`/`UNKNOWN` ->
  raises `XErrorCode.UNKNOWN_EFFECT` and NEVER auto-resends), and atomically parks `SENDING` in
  `tool_intents`, `tool_attempts`, and `side_effect_records` BEFORE external network dispatch.
- `reconcile_unknown_tx(...)` transitions `UNKNOWN`/`SENDING` to `RECONCILED_SENT` or
  `RECONCILED_NOT_SENT` strictly from verified reconciliation evidence.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from aiagent_core.db import Database
from aiagent_domain import uuid7
from psycopg.types.json import Jsonb

from aiagent_connectors.x_v2.contracts import (
    XCapability,
    XErrorCode,
    XProviderError,
    XProviderId,
)
from aiagent_connectors.x_v2.write_controller import (
    XEffectLedger,
    XEffectState,
    XWriteAction,
    XWriteEffectRecord,
    XWriteReceipt,
)

ReservationStatus = Literal["RESERVED", "IDEMPOTENT_REPLAY"]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class XWriteReservation:
    """Result of `verify_and_reserve_write_tx` before external network dispatch."""

    status: ReservationStatus
    tenant_id: str
    tool_intent_id: str
    approval_id: str
    effect_key: str
    request_sha256: str
    attempt_id: str | None = None
    side_effect_id: str | None = None
    fence_token: int | None = None
    external_receipt_ref: str | None = None
    result_json: dict[str, Any] | None = None


class PostgresXApprovalEffectBridge:
    """PostgreSQL bridge for hash-bound X write approvals, Effect Ledger, and UNKNOWN reconciliation."""

    def __init__(
        self,
        db: Database,
        *,
        provider_id: XProviderId = "twifork",
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._db = db
        self._provider_id: XProviderId = provider_id
        self._clock = clock

    def verify_and_reserve_write_tx(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        approval_id: str,
        tool_intent_id: str,
        effect_key: str,
        request_sha256: str,
        expected_goal_revision: int | None,
        run_lease_epoch: int | None,
        worker_ref: str = "x_write_bridge",
        egress_permit_ref: str | None = None,
        capability: XCapability | None = None,
    ) -> XWriteReservation:
        """Verify DB-backed approval & fences `FOR UPDATE` and atomically reserve `SENDING`."""
        # Fail closed if any required fence is missing.
        if not tenant_id or not owner_user_id or not approval_id or not tool_intent_id or not effect_key:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "Missing required tenant/owner/approval/intent/effect identifiers (fail-closed)",
                provider_id=self._provider_id,
                capability=capability,
            )
        if not request_sha256 or len(request_sha256) != 64:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "Invalid or missing 64-hex request_sha256 binding (fail-closed)",
                provider_id=self._provider_id,
                capability=capability,
            )
        if expected_goal_revision is None or expected_goal_revision < 1:
            raise XProviderError(
                XErrorCode.STALE_RUN_FENCE,
                "Missing expected_goal_revision fence for write reservation (fail-closed)",
                provider_id=self._provider_id,
                capability=capability,
            )
        if run_lease_epoch is None or run_lease_epoch < 0:
            raise XProviderError(
                XErrorCode.STALE_RUN_FENCE,
                "Missing run_lease_epoch fence for write reservation (fail-closed)",
                provider_id=self._provider_id,
                capability=capability,
            )

        now = self._clock().astimezone(UTC)
        with self._db.tx(tenant=tenant_id) as c:
            # 1. Check existing Effect Ledger row by effect_key FIRST (idempotent replay / UNKNOWN guard).
            existing_effect = c.execute(
                "SELECT id, tool_intent_id, request_sha256, outcome_code, attempt_fence, external_receipt_ref"
                " FROM agent.side_effect_records"
                " WHERE tenant_id=%s AND effect_key=%s FOR UPDATE",
                (tenant_id, effect_key),
            ).fetchone()
            if existing_effect is not None:
                if str(existing_effect["request_sha256"]) != request_sha256:
                    raise XProviderError(
                        XErrorCode.BLOCKED_POLICY,
                        f"Effect key {effect_key!r} reused with mismatched request_sha256",
                        provider_id=self._provider_id,
                        capability=capability,
                    )
                outcome = str(existing_effect["outcome_code"])
                if outcome in ("CONFIRMED", "RECONCILED_SENT"):
                    intent_snap = c.execute(
                        "SELECT result_json FROM agent.tool_intents WHERE tenant_id=%s AND id=%s",
                        (tenant_id, existing_effect["tool_intent_id"]),
                    ).fetchone()
                    raw_res = intent_snap["result_json"] if intent_snap is not None else None
                    res_dict = raw_res if isinstance(raw_res, dict) else None
                    return XWriteReservation(
                        status="IDEMPOTENT_REPLAY",
                        tenant_id=tenant_id,
                        tool_intent_id=str(existing_effect["tool_intent_id"]),
                        approval_id=approval_id,
                        effect_key=effect_key,
                        request_sha256=request_sha256,
                        side_effect_id=str(existing_effect["id"]),
                        fence_token=int(existing_effect["attempt_fence"]),
                        external_receipt_ref=(
                            str(existing_effect["external_receipt_ref"])
                            if existing_effect.get("external_receipt_ref") is not None
                            else None
                        ),
                        result_json=res_dict,
                    )
                if outcome in ("SENDING", "UNKNOWN"):
                    raise XProviderError(
                        XErrorCode.UNKNOWN_EFFECT,
                        f"Side effect {effect_key!r} is in {outcome} state; automatic resend is forbidden until reconciled",
                        provider_id=self._provider_id,
                        capability=capability,
                    )

            # 2. Lock approval_records and tool_intents FOR UPDATE.
            approval_row = c.execute(
                "SELECT id, tool_intent_id, task_id, run_id, owner_user_id, request_sha256,"
                "       goal_revision, decision_code, expires_at"
                " FROM agent.approval_records"
                " WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (tenant_id, approval_id),
            ).fetchone()
            if approval_row is None:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Approval record {approval_id!r} not found in database",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if str(approval_row["tool_intent_id"]) != tool_intent_id:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Approval {approval_id!r} is bound to a different tool_intent_id",
                    provider_id=self._provider_id,
                    capability=capability,
                )

            intent_row = c.execute(
                "SELECT id, task_id, run_id, request_sha256, goal_revision, status_code"
                " FROM agent.tool_intents"
                " WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (tenant_id, tool_intent_id),
            ).fetchone()
            if intent_row is None:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Tool intent {tool_intent_id!r} not found in database",
                    provider_id=self._provider_id,
                    capability=capability,
                )

            # 3. Verify genuine DB-backed approval, owner, hash, expiry, goal_revision, and run_lease_epoch.
            if str(approval_row["owner_user_id"]) != owner_user_id:
                raise XProviderError(
                    XErrorCode.TENANT_ISOLATION_VIOLATION,
                    "Approval owner_user_id does not match caller",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if str(approval_row["decision_code"]) != "APPROVED":
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Approval {approval_id!r} is not APPROVED (decision_code={approval_row['decision_code']!r})",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if (
                str(approval_row["request_sha256"]) != request_sha256
                or str(intent_row["request_sha256"]) != request_sha256
            ):
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    "Approval or tool_intent request_sha256 mismatch (payload mutated after approval)",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if now >= _as_utc(approval_row["expires_at"]):
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Approval {approval_id!r} has expired",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if (
                int(approval_row["goal_revision"]) != expected_goal_revision
                or int(intent_row["goal_revision"]) != expected_goal_revision
            ):
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    "Approval or tool_intent goal_revision does not match expected_goal_revision",
                    provider_id=self._provider_id,
                    capability=capability,
                )

            # Check live task & run fences.
            run_row = c.execute(
                "SELECT r.status_code AS run_status, r.lease_epoch, t.goal_revision AS task_goal,"
                "       t.status_code AS task_status"
                " FROM agent.runs r"
                " JOIN agent.tasks t ON t.tenant_id=r.tenant_id AND t.id=r.task_id"
                " WHERE r.tenant_id=%s AND r.id=%s FOR UPDATE OF r",
                (tenant_id, intent_row["run_id"]),
            ).fetchone()
            if run_row is None:
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    "Associated run not found for tool_intent",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if int(run_row["lease_epoch"]) != run_lease_epoch:
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    f"Stale run_lease_epoch={run_lease_epoch} != live={run_row['lease_epoch']}",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if int(run_row["task_goal"]) != expected_goal_revision:
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    f"Stale goal_revision={expected_goal_revision} != live task goal={run_row['task_goal']}",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if str(run_row["run_status"]) in ("CANCELLED", "FAILED", "SUCCEEDED", "EXPIRED"):
                raise XProviderError(
                    XErrorCode.CANCELLED,
                    f"Run is in terminal state {run_row['run_status']!r}",
                    provider_id=self._provider_id,
                    capability=capability,
                )

            # Guard against duplicate/in-flight intent state.
            intent_status = str(intent_row["status_code"])
            if intent_status in ("SENDING", "UNKNOWN"):
                raise XProviderError(
                    XErrorCode.UNKNOWN_EFFECT,
                    f"Tool intent {tool_intent_id!r} is already in {intent_status} state; reconcile first",
                    provider_id=self._provider_id,
                    capability=capability,
                )
            if intent_status not in ("PENDING_APPROVAL", "FAILED"):
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Tool intent {tool_intent_id!r} cannot transition to SENDING from {intent_status!r}",
                    provider_id=self._provider_id,
                    capability=capability,
                )

            # 4. Atomically transition tool_intents -> SENDING and insert tool_attempts + side_effect_records.
            attempt_agg = c.execute(
                "SELECT COALESCE(MAX(attempt_no), 0) AS max_no, COALESCE(MAX(fence_token), 0) AS max_fence"
                " FROM agent.tool_attempts WHERE tenant_id=%s AND tool_intent_id=%s",
                (tenant_id, tool_intent_id),
            ).fetchone()
            next_attempt_no = int(attempt_agg["max_no"]) + 1 if attempt_agg is not None else 1
            next_fence_token = int(attempt_agg["max_fence"]) + 1 if attempt_agg is not None else 1
            attempt_id = uuid7()

            c.execute(
                "UPDATE agent.tool_intents"
                " SET status_code='SENDING', record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (tenant_id, tool_intent_id),
            )
            c.execute(
                "INSERT INTO agent.tool_attempts("
                " tenant_id, id, tool_intent_id, attempt_no, fence_token, worker_ref, run_lease_epoch, status_code"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, 'SENDING')",
                (
                    tenant_id,
                    attempt_id,
                    tool_intent_id,
                    next_attempt_no,
                    next_fence_token,
                    worker_ref,
                    run_lease_epoch,
                ),
            )

            if existing_effect is None:
                side_effect_id = uuid7()
                c.execute(
                    "INSERT INTO agent.side_effect_records("
                    " tenant_id, id, tool_intent_id, effect_key, request_sha256,"
                    " outcome_code, attempt_fence, egress_permit_ref"
                    ") VALUES (%s, %s, %s, %s, %s, 'SENDING', %s, %s)",
                    (
                        tenant_id,
                        side_effect_id,
                        tool_intent_id,
                        effect_key,
                        request_sha256,
                        next_fence_token,
                        egress_permit_ref,
                    ),
                )
            else:
                side_effect_id = str(existing_effect["id"])
                c.execute(
                    "UPDATE agent.side_effect_records"
                    " SET outcome_code='SENDING', attempt_fence=%s, egress_permit_ref=%s, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s",
                    (next_fence_token, egress_permit_ref, tenant_id, side_effect_id),
                )

            return XWriteReservation(
                status="RESERVED",
                tenant_id=tenant_id,
                tool_intent_id=tool_intent_id,
                approval_id=approval_id,
                effect_key=effect_key,
                request_sha256=request_sha256,
                attempt_id=attempt_id,
                side_effect_id=side_effect_id,
                fence_token=next_fence_token,
            )

    def commit_write_tx(
        self,
        *,
        tenant_id: str,
        tool_intent_id: str,
        fence_token: int,
        external_receipt_ref: str | None = None,
        result_json: dict[str, Any] | None = None,
    ) -> None:
        """Atomically settle a reserved `SENDING` write as `CONFIRMED`."""
        with self._db.tx(tenant=tenant_id) as c:
            se = c.execute(
                "SELECT id, outcome_code, attempt_fence FROM agent.side_effect_records"
                " WHERE tenant_id=%s AND tool_intent_id=%s FOR UPDATE",
                (tenant_id, tool_intent_id),
            ).fetchone()
            if se is None or int(se["attempt_fence"]) != fence_token:
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    f"Cannot commit tool_intent {tool_intent_id!r}: fence_token mismatch",
                    provider_id=self._provider_id,
                )
            c.execute(
                "UPDATE agent.side_effect_records"
                " SET outcome_code='CONFIRMED', external_receipt_ref=%s, last_checked_at=now(), updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (external_receipt_ref, tenant_id, se["id"]),
            )
            c.execute(
                "UPDATE agent.tool_attempts"
                " SET status_code='CONFIRMED', ended_at=now()"
                " WHERE tenant_id=%s AND tool_intent_id=%s AND fence_token=%s",
                (tenant_id, tool_intent_id, fence_token),
            )
            c.execute(
                "UPDATE agent.tool_intents"
                " SET status_code='CONFIRMED', result_json=%s, record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (Jsonb(result_json) if result_json is not None else None, tenant_id, tool_intent_id),
            )

    def mark_unknown_tx(
        self,
        *,
        tenant_id: str,
        tool_intent_id: str,
        fence_token: int,
        error_detail: str | None = None,
    ) -> None:
        """Transition an uncertain post-send write to `UNKNOWN` (blocking automatic retry)."""
        with self._db.tx(tenant=tenant_id) as c:
            se = c.execute(
                "SELECT id, attempt_fence FROM agent.side_effect_records"
                " WHERE tenant_id=%s AND tool_intent_id=%s FOR UPDATE",
                (tenant_id, tool_intent_id),
            ).fetchone()
            if se is None or int(se["attempt_fence"]) != fence_token:
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    f"Cannot mark UNKNOWN for tool_intent {tool_intent_id!r}: fence_token mismatch",
                    provider_id=self._provider_id,
                )
            c.execute(
                "UPDATE agent.side_effect_records"
                " SET outcome_code='UNKNOWN', last_checked_at=now(), updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (tenant_id, se["id"]),
            )
            c.execute(
                "UPDATE agent.tool_attempts"
                " SET status_code='UNKNOWN', ended_at=now()"
                " WHERE tenant_id=%s AND tool_intent_id=%s AND fence_token=%s",
                (tenant_id, tool_intent_id, fence_token),
            )
            res_payload = {"unknown_reason": error_detail} if error_detail else None
            c.execute(
                "UPDATE agent.tool_intents"
                " SET status_code='UNKNOWN', result_json=COALESCE(%s, result_json),"
                "     record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (Jsonb(res_payload) if res_payload is not None else None, tenant_id, tool_intent_id),
            )

    def mark_failed_pre_send_tx(
        self,
        *,
        tenant_id: str,
        tool_intent_id: str,
        fence_token: int,
        error_code: str,
    ) -> None:
        """Mark a pre-send failure as `FAILED` only if the effect is still in `SENDING`."""
        with self._db.tx(tenant=tenant_id) as c:
            se = c.execute(
                "SELECT id, outcome_code, attempt_fence FROM agent.side_effect_records"
                " WHERE tenant_id=%s AND tool_intent_id=%s FOR UPDATE",
                (tenant_id, tool_intent_id),
            ).fetchone()
            if se is None or int(se["attempt_fence"]) != fence_token or str(se["outcome_code"]) != "SENDING":
                raise XProviderError(
                    XErrorCode.STALE_RUN_FENCE,
                    f"Cannot mark FAILED pre-send for tool_intent {tool_intent_id!r}",
                    provider_id=self._provider_id,
                )
            c.execute(
                "UPDATE agent.side_effect_records"
                " SET outcome_code='FAILED', last_checked_at=now(), updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (tenant_id, se["id"]),
            )
            c.execute(
                "UPDATE agent.tool_attempts"
                " SET status_code='FAILED', ended_at=now()"
                " WHERE tenant_id=%s AND tool_intent_id=%s AND fence_token=%s",
                (tenant_id, tool_intent_id, fence_token),
            )
            c.execute(
                "UPDATE agent.tool_intents"
                " SET status_code='FAILED', result_json=%s, record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (Jsonb({"error_code": error_code}), tenant_id, tool_intent_id),
            )

    def reconcile_unknown_tx(
        self,
        *,
        tenant_id: str,
        tool_intent_id: str,
        reconciled_sent: bool,
        external_receipt_ref: str | None = None,
        evidence_summary: str | None = None,
        result_json: dict[str, Any] | None = None,
    ) -> Literal["RECONCILED_SENT", "RECONCILED_NOT_SENT"]:
        """Reconcile an `UNKNOWN`/`SENDING` side effect strictly from verified external evidence."""
        if reconciled_sent and not (external_receipt_ref and external_receipt_ref.strip()):
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "RECONCILED_SENT requires a verified non-empty external_receipt_ref",
                provider_id=self._provider_id,
            )
        if not reconciled_sent and not (evidence_summary and evidence_summary.strip()):
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "RECONCILED_NOT_SENT requires verified non-empty reconciliation evidence_summary",
                provider_id=self._provider_id,
            )

        with self._db.tx(tenant=tenant_id) as c:
            se = c.execute(
                "SELECT id, outcome_code FROM agent.side_effect_records"
                " WHERE tenant_id=%s AND tool_intent_id=%s FOR UPDATE",
                (tenant_id, tool_intent_id),
            ).fetchone()
            if se is None:
                raise XProviderError(
                    XErrorCode.NOT_FOUND,
                    f"Side effect record not found for tool_intent {tool_intent_id!r}",
                    provider_id=self._provider_id,
                )
            if str(se["outcome_code"]) not in ("UNKNOWN", "SENDING"):
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Cannot reconcile side effect in state {se['outcome_code']!r}",
                    provider_id=self._provider_id,
                )

            new_outcome: Literal["RECONCILED_SENT", "RECONCILED_NOT_SENT"] = (
                "RECONCILED_SENT" if reconciled_sent else "RECONCILED_NOT_SENT"
            )
            new_intent_status = "CONFIRMED" if reconciled_sent else "FAILED"
            final_result = dict(result_json or {})
            final_result["reconciled_outcome"] = new_outcome
            if external_receipt_ref:
                final_result["external_receipt_ref"] = external_receipt_ref
            if evidence_summary:
                final_result["evidence_summary"] = evidence_summary

            c.execute(
                "UPDATE agent.side_effect_records"
                " SET outcome_code=%s, external_receipt_ref=COALESCE(%s, external_receipt_ref),"
                "     last_checked_at=now(), updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (new_outcome, external_receipt_ref, tenant_id, se["id"]),
            )
            c.execute(
                "UPDATE agent.tool_intents"
                " SET status_code=%s, result_json=%s, record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (new_intent_status, Jsonb(final_result), tenant_id, tool_intent_id),
            )
            return new_outcome

    def get_side_effect_by_key(self, tenant_id: str, effect_key: str) -> dict[str, Any] | None:
        """Read a durable `agent.side_effect_records` row joined with `tool_intents` and `approval_records`."""
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT se.id AS side_effect_id, se.tool_intent_id, se.effect_key, se.request_sha256,"
                "       se.outcome_code, se.attempt_fence, se.external_receipt_ref, se.updated_at,"
                "       i.tool_key, i.result_json, a.id AS approval_id, a.owner_user_id"
                " FROM agent.side_effect_records se"
                " JOIN agent.tool_intents i ON i.tenant_id=se.tenant_id AND i.id=se.tool_intent_id"
                " LEFT JOIN agent.approval_records a ON a.tenant_id=se.tenant_id AND a.tool_intent_id=se.tool_intent_id"
                " WHERE se.tenant_id=%s AND se.effect_key=%s",
                (tenant_id, effect_key),
            ).fetchone()
        return dict(row) if row is not None else None


def _pg_outcome_to_effect_state(outcome_code: str) -> XEffectState:
    if outcome_code in ("CONFIRMED", "RECONCILED_SENT"):
        return "COMMITTED"
    if outcome_code == "SENDING":
        return "DISPATCHED"
    if outcome_code in ("FAILED", "RECONCILED_NOT_SENT"):
        return "FAILED_PRE_SEND"
    return "UNKNOWN"


class PostgresXEffectLedger(XEffectLedger):
    """`XEffectLedger` adapter delegating reads and approval-consumption checks to PostgreSQL.

    Plugs directly into `XControlledWriteController(ledger=PostgresXEffectLedger(bridge))`.
    """

    def __init__(self, bridge: PostgresXApprovalEffectBridge, *, provider_id: XProviderId = "twifork") -> None:
        super().__init__()
        self._bridge = bridge
        self._provider_id: XProviderId = provider_id

    @property
    def bridge(self) -> PostgresXApprovalEffectBridge:
        return self._bridge

    def get(self, tenant_id: str, idempotency_key: str) -> XWriteEffectRecord | None:
        row = self._bridge.get_side_effect_by_key(tenant_id, idempotency_key)
        if row is None:
            return super().get(tenant_id, idempotency_key)
        state = _pg_outcome_to_effect_state(str(row["outcome_code"]))
        raw_res = row.get("result_json")
        if isinstance(raw_res, str):
            try:
                raw_res = json.loads(raw_res)
            except ValueError:
                raw_res = None
        res_dict = raw_res if isinstance(raw_res, dict) else {}
        action_val = str(res_dict.get("action") or XWriteAction.CREATE_POST.value)
        try:
            action = XWriteAction(action_val)
        except ValueError:
            action = XWriteAction.CREATE_POST
        receipt: XWriteReceipt | None = None
        if state == "COMMITTED":
            receipt = XWriteReceipt(
                receipt_id=str(row["side_effect_id"]),
                idempotency_key=idempotency_key,
                approval_id=str(row.get("approval_id") or ""),
                provider_id=self._provider_id,
                action=action,
                payload_hash=str(row["request_sha256"]),
                remote_post_id=(
                    str(row["external_receipt_ref"]) if row.get("external_receipt_ref") is not None else None
                ),
                committed_at=_as_utc(row["updated_at"]).isoformat(),
                reconciled_from_unknown=str(row["outcome_code"]) == "RECONCILED_SENT",
            )
        return XWriteEffectRecord(
            idempotency_key=idempotency_key,
            tenant_id=tenant_id,
            owner_id=str(row.get("owner_user_id") or ""),
            provider_id=self._provider_id,
            action=action,
            payload_hash=str(row["request_sha256"]),
            approval_id=str(row.get("approval_id") or ""),
            state=state,
            receipt=receipt,
            updated_at=_as_utc(row["updated_at"]).isoformat(),
        )

    def is_approval_consumed(self, tenant_id: str, approval_id: str) -> bool:
        if super().is_approval_consumed(tenant_id, approval_id):
            return True
        with self._bridge._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT 1 FROM agent.side_effect_records se"
                " JOIN agent.approval_records a ON a.tenant_id=se.tenant_id AND a.tool_intent_id=se.tool_intent_id"
                " WHERE a.tenant_id=%s AND a.id=%s"
                "   AND se.outcome_code IN ('SENDING', 'CONFIRMED', 'UNKNOWN', 'RECONCILED_SENT')"
                " LIMIT 1",
                (tenant_id, approval_id),
            ).fetchone()
        return row is not None
