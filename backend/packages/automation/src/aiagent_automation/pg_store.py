"""PostgreSQL stores and QueuePort dispatch adapters for AI-04 Campaign & Watch Automation."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import psycopg
from aiagent_core import control
from aiagent_core.commands import create_task_tx
from aiagent_core.db import Database
from psycopg.types.json import Jsonb

from .campaign import (
    Audit,
    Campaign,
    CampaignController,
    CampaignState,
    Clock,
    EffectState,
    FakeClock,
    Phase,
    QueueDispatch,
    Rejected,
    ResultState,
    Store,
    SystemClock,
    VerificationPort,
    parse_utc,
)
from .watch import DailyWatch

T = TypeVar("T")

_QUOTA_ERROR_CODES = frozenset({"RATE_LIMITED", "QUOTA_EXHAUSTED", "429"})
_FENCED_CAMPAIGN_STATES = frozenset(
    {
        CampaignState.PAUSED,
        CampaignState.STOPPED,
        CampaignState.STOP_REQUESTED,
        CampaignState.REVOKED,
        CampaignState.LIMIT_REACHED,
        CampaignState.TARGET_REACHED,
        CampaignState.WAITING_RECONCILIATION,
    }
)
_TERMINAL_RUN_STATUSES = (
    "SUCCEEDED",
    "PARTIAL",
    "FAILED",
    "CANCELLED",
    "EXPIRED",
    "BUDGET_EXHAUSTED",
)


def _parse_goal_revision(raw: str) -> int:
    try:
        val = int(raw)
        return val if val >= 1 else 1
    except (TypeError, ValueError):
        return 1


class _CoordinatorVerifier(VerificationPort):
    """Verifier adapter bound strictly to an external verifier verdict (never LLM self-report)."""

    def __init__(self, verified: bool) -> None:
        self._verified = verified

    def passes(self, *, campaign_id: str, cycle_id: str, evidence_refs: list[str], quality_gate_ref: str) -> bool:
        return bool(self._verified and evidence_refs and quality_gate_ref)


class PostgresCampaignStore(Store):
    """Serializable row-locked Campaign aggregate store in agent.automation_campaigns."""

    def __init__(self, db: Database, *, tenant_id: str, owner_user_id: str, workspace_id: str) -> None:
        self._db = db
        self._tenant_id = tenant_id
        self._owner_user_id = owner_user_id
        self._workspace_id = workspace_id

    def create(self, campaign: Campaign) -> None:
        if campaign.plan.tenant_id != self._tenant_id:
            raise Rejected("TENANT_MISMATCH")
        with self._db.tx(tenant=self._tenant_id) as c:
            try:
                c.execute(
                    "INSERT INTO agent.automation_campaigns(tenant_id, id, owner_user_id, workspace_id,"
                    " state, control_version, goal_revision, campaign_json)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        self._tenant_id,
                        campaign.plan.campaign_id,
                        self._owner_user_id,
                        self._workspace_id,
                        str(campaign.state),
                        campaign.control_version,
                        _parse_goal_revision(campaign.plan.goal_revision),
                        Jsonb(campaign.wire()),
                    ),
                )
            except psycopg.errors.UniqueViolation as exc:
                raise Rejected("CAMPAIGN_EXISTS") from exc

    def read(self, campaign_id: str) -> Campaign:
        with self._db.tx(tenant=self._tenant_id) as c:
            row = c.execute(
                "SELECT campaign_json FROM agent.automation_campaigns"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (self._tenant_id, campaign_id, self._owner_user_id),
            ).fetchone()
        if row is None:
            raise Rejected("CAMPAIGN_NOT_FOUND")
        return Campaign.from_wire(dict(row["campaign_json"]))

    def mutate(self, campaign_id: str, fn: Callable[[Campaign], T]) -> T:
        with self._db.tx(tenant=self._tenant_id) as c:
            row = c.execute(
                "SELECT campaign_json FROM agent.automation_campaigns"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s FOR UPDATE",
                (self._tenant_id, campaign_id, self._owner_user_id),
            ).fetchone()
            if row is None:
                raise Rejected("CAMPAIGN_NOT_FOUND")
            campaign = Campaign.from_wire(dict(row["campaign_json"]))
            try:
                result = fn(campaign)
            finally:
                c.execute(
                    "UPDATE agent.automation_campaigns"
                    " SET state=%s, control_version=%s, goal_revision=%s, campaign_json=%s, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (
                        str(campaign.state),
                        campaign.control_version,
                        _parse_goal_revision(campaign.plan.goal_revision),
                        Jsonb(campaign.wire()),
                        self._tenant_id,
                        campaign_id,
                        self._owner_user_id,
                    ),
                )
            return result


class PostgresQueueDispatch(QueueDispatch):
    """Atomic QueuePort / create_task_tx + outbox run.start admission bound to campaign control_version."""

    def __init__(
        self,
        db: Database,
        *,
        owner_user_id: str,
        workspace_id: str,
        profile: str = "default",
        resource_governor: Any | None = None,
    ) -> None:
        self._db = db
        self._owner_user_id = owner_user_id
        self._workspace_id = workspace_id
        self._profile = profile
        self._resource_governor = resource_governor
        self.created_runs: list[dict[str, str]] = []

    def request_run(
        self,
        *,
        tenant_id: str,
        campaign_id: str,
        cycle_id: str,
        dedupe_key: str,
        control_version: int,
    ) -> bool:
        if self._resource_governor is not None:
            can_claim = getattr(self._resource_governor, "can_claim", None)
            if callable(can_claim):
                allowed, _reason = can_claim()
                if not allowed:
                    return False
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT state, control_version, campaign_json FROM agent.automation_campaigns"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s FOR UPDATE",
                (tenant_id, campaign_id, self._owner_user_id),
            ).fetchone()
            if row is None or row["state"] != "ACTIVE" or int(row["control_version"]) != control_version:
                return False
            camp = Campaign.from_wire(dict(row["campaign_json"]))
            cycle = next((cy for cy in camp.cycles if cy.cycle_id == cycle_id), None)
            if cycle is None or cycle.parked:
                return False
            goal_rev = _parse_goal_revision(camp.plan.goal_revision)
            existing = c.execute(
                "SELECT id FROM agent.tasks WHERE tenant_id=%s AND trigger_key=%s",
                (tenant_id, dedupe_key),
            ).fetchone()
            if existing is not None:
                c.execute(
                    "INSERT INTO agent.campaign_task_bindings ("
                    " tenant_id, task_id, owner_user_id, workspace_id, campaign_id,"
                    " cycle_id, logical_work_item_id, control_version, goal_revision)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                    " ON CONFLICT DO NOTHING",
                    (
                        tenant_id,
                        str(existing["id"]),
                        self._owner_user_id,
                        self._workspace_id,
                        campaign_id,
                        cycle_id,
                        cycle.logical_work_item_id,
                        control_version,
                        goal_rev,
                    ),
                )
                return True
            child_goal = camp.plan.child_task_goal(cycle.cycle_id, cycle.logical_work_item_id)
            created = create_task_tx(
                c,
                tenant_id=tenant_id,
                owner_user_id=self._owner_user_id,
                workspace_id=self._workspace_id,
                goal=child_goal,
                profile=self._profile,
                actor={"type": "service", "id": "automation"},
                trigger_key=dedupe_key,
                token_budget=camp.plan.tokens_per_cycle,
                max_tool_calls=camp.plan.tools_per_cycle,
            )
            c.execute(
                "INSERT INTO agent.campaign_task_bindings ("
                " tenant_id, task_id, owner_user_id, workspace_id, campaign_id,"
                " cycle_id, logical_work_item_id, control_version, goal_revision)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (tenant_id, campaign_id, cycle_id) DO UPDATE"
                " SET task_id = EXCLUDED.task_id,"
                "     control_version = EXCLUDED.control_version,"
                "     goal_revision = EXCLUDED.goal_revision,"
                "     dispatched_at = now(),"
                "     settled_at = NULL,"
                "     settlement_status = NULL,"
                "     verified_success = false,"
                "     actual_cost_micro_usd = 0,"
                "     quota_retry_after_utc = NULL"
                " WHERE agent.campaign_task_bindings.settlement_status = 'QUOTA_WAIT'"
                "   AND EXCLUDED.control_version > agent.campaign_task_bindings.control_version",
                (
                    tenant_id,
                    created["taskId"],
                    self._owner_user_id,
                    self._workspace_id,
                    campaign_id,
                    cycle_id,
                    cycle.logical_work_item_id,
                    control_version,
                    goal_rev,
                ),
            )
            self.created_runs.append(created)
            return True


class PostgresCampaignLifecycleCoordinator:
    """Durable Endless Run multi-cycle settlement, QUOTA_WAIT recovery, and orphan reconciliation (R7, R8)."""

    def __init__(
        self,
        db: Database,
        *,
        clock: Clock | None = None,
        profile: str = "default",
        resource_governor: Any | None = None,
    ) -> None:
        self._db = db
        self._clock: Clock = clock or SystemClock()
        self._profile = profile
        self._resource_governor = resource_governor

    def _select_next_work_item(self, camp: Campaign, requested: str | None) -> str:
        if requested:
            return requested
        seen = {cy.logical_work_item_id for cy in camp.cycles}
        for work_id, _instruction in camp.plan.work_item_goals:
            if work_id not in seen:
                return work_id
        idx = len(camp.cycles) + 1
        candidate = f"{camp.plan.campaign_id}:work:{idx}"
        while candidate in seen:
            idx += 1
            candidate = f"{camp.plan.campaign_id}:work:{idx}"
        return candidate

    def settle_bound_task(
        self,
        tenant_id: str,
        task_id: str,
        *,
        terminal_status: str,
        verified_success: bool,
        actual_cost_micro_usd: int = 0,
        tokens_used: int = 0,
        tools_used: int = 0,
        effect_state: str = "VERIFIED",
        quota_retry_after_utc: str | None = None,
        error_code: str | None = None,
        next_work_item_id: str | None = None,
        evidence_refs: list[str] | None = None,
        quality_gate_ref: str | None = None,
        auto_dispatch: bool = True,
    ) -> dict[str, Any]:
        """Idempotently settle a child Task bound to an Endless Run campaign cycle."""
        should_dispatch = False
        dispatch_ctx: tuple[str, str, str, str] | None = None
        result_payload: dict[str, Any] = {}

        with self._db.tx(tenant=tenant_id) as c:
            binding = c.execute(
                "SELECT tenant_id::text, task_id::text, owner_user_id::text, workspace_id::text,"
                " campaign_id, cycle_id, logical_work_item_id, control_version, goal_revision,"
                " settled_at, settlement_status"
                " FROM agent.campaign_task_bindings"
                " WHERE tenant_id=%s AND task_id=%s FOR UPDATE",
                (tenant_id, task_id),
            ).fetchone()
            if binding is None:
                return {"settled": False, "reason": "not_bound"}
            if binding["settled_at"] is not None:
                return {
                    "settled": False,
                    "reason": "already_settled",
                    "campaignId": str(binding["campaign_id"]),
                    "cycleId": str(binding["cycle_id"]),
                    "settlementStatus": binding["settlement_status"],
                }

            owner_user_id = str(binding["owner_user_id"])
            workspace_id = str(binding["workspace_id"])
            campaign_id = str(binding["campaign_id"])
            cycle_id = str(binding["cycle_id"])
            scope_is_active = control.scope_active(c, tenant_id, owner_user_id, workspace_id)

            effective_cost = max(0, int(actual_cost_micro_usd))
            effective_tokens = max(0, int(tokens_used))
            effective_tools = max(0, int(tools_used))
            priv = c.execute(
                "SELECT has_table_privilege(current_user, 'agent.cost_usage_records', 'SELECT') AS can_read"
            ).fetchone()
            if priv is not None and bool(priv["can_read"]):
                ledger = c.execute(
                    "SELECT COALESCE(SUM(estimated_cost_micro_usd), 0) AS ledger_cost,"
                    " COALESCE(SUM(COALESCE(input_units, 0) + COALESCE(output_units, 0)), 0) AS ledger_tokens,"
                    " COUNT(*) AS record_count"
                    " FROM agent.cost_usage_records"
                    " WHERE tenant_id=%s AND task_id=%s",
                    (tenant_id, task_id),
                ).fetchone()
                if ledger is not None and int(ledger["record_count"]) > 0:
                    effective_cost = max(effective_cost, int(ledger["ledger_cost"]))
                    effective_tokens = max(effective_tokens, int(ledger["ledger_tokens"]))
            else:
                run_rows = c.execute(
                    "SELECT id::text, tokens_used FROM agent.runs WHERE tenant_id=%s AND task_id=%s",
                    (tenant_id, task_id),
                ).fetchall()
                ledger_cost_total = 0
                run_tokens_total = 0
                for rr in run_rows:
                    run_tokens_total += int(rr["tokens_used"] or 0)
                    spend_row = c.execute(
                        "SELECT agent.verified_run_spend_micro_usd(%s::uuid, %s::uuid) AS spend",
                        (tenant_id, str(rr["id"])),
                    ).fetchone()
                    if spend_row is not None and spend_row["spend"] is not None:
                        ledger_cost_total += int(spend_row["spend"])
                effective_cost = max(effective_cost, ledger_cost_total)
                effective_tokens = max(effective_tokens, run_tokens_total)

            strictly_verified = bool(verified_success is True and terminal_status == "SUCCEEDED")
            store = PostgresCampaignStore(
                self._db,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
            )
            queue = PostgresQueueDispatch(
                self._db,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                profile=self._profile,
                resource_governor=self._resource_governor,
            )
            ctrl = CampaignController(
                store,
                self._clock,
                queue,
                verifier=_CoordinatorVerifier(strictly_verified),
                resource_governor=self._resource_governor,
            )
            camp = store.read(campaign_id)

            # Pause / Cancel / Revoke / Terminal fence: settle accounting cleanly, dispatch 0 new cycles.
            if camp.state in _FENCED_CAMPAIGN_STATES or not camp.authorized:

                def _settle_fenced(ag: Campaign) -> ResultState:
                    cy = next((x for x in ag.cycles if x.cycle_id == cycle_id), None)
                    res_state = (
                        ResultState.VERIFIED
                        if strictly_verified
                        else ResultState.UNVERIFIED
                        if terminal_status == "SUCCEEDED"
                        else ResultState.FAILED
                    )
                    if cy is not None and cy.phase != Phase.DONE:
                        if not cy.usage_finalized:
                            ag.spent_cost += effective_cost
                            ag.daily_spent_cost += effective_cost
                            ag.spent_tokens += effective_tokens
                            ag.spent_tools += effective_tools
                            ag.held_cost = max(0, ag.held_cost - ag.plan.cost_per_cycle)
                            ag.held_tokens = max(0, ag.held_tokens - ag.plan.tokens_per_cycle)
                            ag.held_tools = max(0, ag.held_tools - ag.plan.tools_per_cycle)
                            cy.usage_finalized = True
                        cy.result = res_state
                        cy.phase = Phase.DONE
                        cy.parked = False
                        cy.park_reason = None
                        if res_state == ResultState.VERIFIED and cy.logical_work_item_id not in ag.completed_items:
                            ag.completed_items.append(cy.logical_work_item_id)
                        ag.events.append(
                            Audit(
                                len(ag.events) + 1,
                                self._clock.now().isoformat(),
                                f"CYCLE_SETTLED_WHILE_{ag.state}",
                                str(ag.state),
                                cy.cycle_id,
                            )
                        )
                    return res_state

                fenced_res = store.mutate(campaign_id, _settle_fenced)
                updated_camp = store.read(campaign_id)
                c.execute(
                    "UPDATE agent.campaign_task_bindings"
                    " SET settled_at=now(), settlement_status=%s, verified_success=%s,"
                    "     actual_cost_micro_usd=%s, effect_reconciled=%s"
                    " WHERE tenant_id=%s AND task_id=%s",
                    (
                        f"FENCED_{updated_camp.state}",
                        fenced_res == ResultState.VERIFIED,
                        effective_cost,
                        effect_state.upper() != "UNKNOWN",
                        tenant_id,
                        task_id,
                    ),
                )
                return {
                    "settled": True,
                    "campaignId": campaign_id,
                    "cycleId": cycle_id,
                    "result": str(fenced_res),
                    "state": str(updated_camp.state),
                    "fenced": True,
                    "completedCount": len(updated_camp.completed_items),
                    "cycleCount": len(updated_camp.cycles),
                    "spentCostMicroUsd": updated_camp.spent_cost,
                    "verifiedSuccess": fenced_res == ResultState.VERIFIED,
                    "dispatchedNext": 0,
                }

            # R8 UNKNOWN Effect Guard: record unknown effect & halt without dispatching a duplicate cycle.
            if effect_state.upper() == "UNKNOWN":
                cy = next((x for x in camp.cycles if x.cycle_id == cycle_id), None)
                if cy is not None and camp.state == CampaignState.ACTIVE:
                    if not cy.started:
                        ctrl.admit_cycle(campaign_id, cycle_id, camp.control_version)
                        camp = store.read(campaign_id)
                        cy = next((x for x in camp.cycles if x.cycle_id == cycle_id), None)
                    if cy is not None and cy.phase == Phase.PLAN:
                        ctrl.advance(campaign_id, cycle_id, Phase.PLAN, Phase.EXECUTE, camp.control_version)
                        camp = store.read(campaign_id)
                    intent_id = f"task:{task_id}:effect"
                    ctrl.admit_effect(campaign_id, cycle_id, intent_id, f"task:{task_id}", camp.control_version)
                    ctrl.record_effect(campaign_id, intent_id, EffectState.UNKNOWN)
                updated_camp = store.read(campaign_id)
                c.execute(
                    "UPDATE agent.campaign_task_bindings"
                    " SET settled_at=now(), settlement_status='UNKNOWN_EFFECT',"
                    "     verified_success=false, actual_cost_micro_usd=%s, effect_reconciled=false"
                    " WHERE tenant_id=%s AND task_id=%s",
                    (effective_cost, tenant_id, task_id),
                )
                return {
                    "settled": True,
                    "campaignId": campaign_id,
                    "cycleId": cycle_id,
                    "state": str(updated_camp.state),
                    "effectState": "UNKNOWN",
                    "completedCount": len(updated_camp.completed_items),
                    "cycleCount": len(updated_camp.cycles),
                    "verifiedSuccess": False,
                    "dispatchedNext": 0,
                }

            # R8 Quota Wait: transition to QUOTA_WAIT on 429 / quota exhaustion without busy-looping.
            is_quota_error = quota_retry_after_utc is not None or (
                error_code is not None and error_code.upper() in _QUOTA_ERROR_CODES
            )
            if is_quota_error:
                retry_dt = (
                    parse_utc(quota_retry_after_utc)
                    if quota_retry_after_utc is not None
                    else (self._clock.now() + timedelta(seconds=60)).astimezone(UTC)
                )
                retry_iso = retry_dt.isoformat()
                if camp.state == CampaignState.ACTIVE:
                    new_ver = ctrl.pause_quota(campaign_id, retry_iso, camp.control_version)
                else:
                    new_ver = camp.control_version
                updated_camp = store.read(campaign_id)
                c.execute(
                    "UPDATE agent.campaign_task_bindings"
                    " SET settled_at=now(), settlement_status='QUOTA_WAIT', verified_success=false,"
                    "     actual_cost_micro_usd=%s, quota_retry_after_utc=%s::timestamptz"
                    " WHERE tenant_id=%s AND task_id=%s",
                    (effective_cost, retry_iso, tenant_id, task_id),
                )
                return {
                    "settled": True,
                    "campaignId": campaign_id,
                    "cycleId": cycle_id,
                    "state": str(updated_camp.state),
                    "controlVersion": new_ver,
                    "quotaRetryAfterUtc": retry_iso,
                    "completedCount": len(updated_camp.completed_items),
                    "cycleCount": len(updated_camp.cycles),
                    "verifiedSuccess": False,
                    "dispatchedNext": 0,
                }

            # R7 Verifier-Gated Success & Cost Ledger Progression.
            cy = next((x for x in camp.cycles if x.cycle_id == cycle_id), None)
            if cy is None:
                c.execute(
                    "UPDATE agent.campaign_task_bindings"
                    " SET settled_at=now(), settlement_status='CYCLE_NOT_FOUND', actual_cost_micro_usd=%s"
                    " WHERE tenant_id=%s AND task_id=%s",
                    (effective_cost, tenant_id, task_id),
                )
                return {"settled": False, "reason": "cycle_not_found", "campaignId": campaign_id, "cycleId": cycle_id}

            if cy.phase != Phase.DONE:
                if not cy.started:
                    ctrl.admit_cycle(campaign_id, cycle_id, camp.control_version)
                    camp = store.read(campaign_id)
                    cy = next((x for x in camp.cycles if x.cycle_id == cycle_id), None)
                    assert cy is not None
                if cy.phase == Phase.PLAN:
                    ctrl.advance(campaign_id, cycle_id, Phase.PLAN, Phase.EXECUTE, camp.control_version)
                    camp = store.read(campaign_id)
                    cy = next((x for x in camp.cycles if x.cycle_id == cycle_id), None)
                    assert cy is not None
                if cy.phase == Phase.EXECUTE:
                    ctrl.advance(campaign_id, cycle_id, Phase.EXECUTE, Phase.VERIFY, camp.control_version)
                    camp = store.read(campaign_id)

            resolved_next_work = self._select_next_work_item(camp, next_work_item_id) if scope_is_active else None
            eff_evidence = (
                list(evidence_refs)
                if evidence_refs is not None
                else ([f"task:{task_id}:verified"] if strictly_verified else [])
            )
            eff_gate = (
                quality_gate_ref if quality_gate_ref is not None else ("verifier:passed" if strictly_verified else None)
            )

            try:
                result_state = ctrl.complete_cycle(
                    campaign_id,
                    cycle_id,
                    claimed_success=(terminal_status == "SUCCEEDED"),
                    evidence_refs=eff_evidence,
                    quality_gate_ref=eff_gate,
                    cost_micro_usd=effective_cost,
                    tokens=effective_tokens,
                    tools=effective_tools,
                    next_work_item_id=resolved_next_work,
                    expected_control_version=camp.control_version,
                )
            except Rejected as exc:
                if str(exc) != "USAGE_OVER_RESERVATION":
                    raise

                def _settle_over_budget(ag: Campaign) -> ResultState:
                    target_cy = next((x for x in ag.cycles if x.cycle_id == cycle_id), None)
                    res_s = (
                        ResultState.VERIFIED
                        if strictly_verified
                        else ResultState.UNVERIFIED
                        if terminal_status == "SUCCEEDED"
                        else ResultState.FAILED
                    )
                    if target_cy is not None and target_cy.phase != Phase.DONE:
                        ag.spent_cost += effective_cost
                        ag.daily_spent_cost += effective_cost
                        ag.spent_tokens += effective_tokens
                        ag.spent_tools += effective_tools
                        ag.held_cost = max(0, ag.held_cost - ag.plan.cost_per_cycle)
                        ag.held_tokens = max(0, ag.held_tokens - ag.plan.tokens_per_cycle)
                        ag.held_tools = max(0, ag.held_tools - ag.plan.tools_per_cycle)
                        target_cy.usage_finalized = True
                        target_cy.result = res_s
                        target_cy.phase = Phase.DONE
                        if res_s == ResultState.VERIFIED and target_cy.logical_work_item_id not in ag.completed_items:
                            ag.completed_items.append(target_cy.logical_work_item_id)
                    ag.state = CampaignState.LIMIT_REACHED
                    ag.events.append(
                        Audit(
                            len(ag.events) + 1,
                            self._clock.now().isoformat(),
                            "USAGE_OVER_RESERVATION",
                            str(ag.state),
                            cycle_id,
                        )
                    )
                    return res_s

                result_state = store.mutate(campaign_id, _settle_over_budget)

            updated_camp = store.read(campaign_id)
            c.execute(
                "UPDATE agent.campaign_task_bindings"
                " SET settled_at=now(), settlement_status=%s, verified_success=%s,"
                "     actual_cost_micro_usd=%s, effect_reconciled=true"
                " WHERE tenant_id=%s AND task_id=%s",
                (
                    str(result_state),
                    result_state == ResultState.VERIFIED,
                    effective_cost,
                    tenant_id,
                    task_id,
                ),
            )
            should_dispatch = bool(scope_is_active and updated_camp.state == CampaignState.ACTIVE)
            dispatch_ctx = (tenant_id, owner_user_id, workspace_id, campaign_id)
            result_payload = {
                "settled": True,
                "campaignId": campaign_id,
                "cycleId": cycle_id,
                "result": str(result_state),
                "state": str(updated_camp.state),
                "completedCount": len(updated_camp.completed_items),
                "cycleCount": len(updated_camp.cycles),
                "spentCostMicroUsd": updated_camp.spent_cost,
                "verifiedSuccess": result_state == ResultState.VERIFIED,
                "dispatchedNext": 0,
                "createdRuns": [],
            }

        # Dispatch Cycle N+1 after committing the binding settlement lock so lock ordering stays acyclic.
        if auto_dispatch and should_dispatch and dispatch_ctx is not None:
            t_id, u_id, w_id, c_id = dispatch_ctx
            store = PostgresCampaignStore(self._db, tenant_id=t_id, owner_user_id=u_id, workspace_id=w_id)
            queue = PostgresQueueDispatch(
                self._db,
                owner_user_id=u_id,
                workspace_id=w_id,
                profile=self._profile,
                resource_governor=self._resource_governor,
            )
            ctrl = CampaignController(
                store,
                self._clock,
                queue,
                resource_governor=self._resource_governor,
            )
            dispatched = ctrl.dispatch_pending(c_id)
            result_payload["dispatchedNext"] = dispatched
            result_payload["createdRuns"] = list(queue.created_runs)

        return result_payload

    def dispatch_pending_campaigns(self, batch: int = 25) -> int:
        """Dispatch pending Cycle 2+ work items for RUNNING campaigns (called by aiagent_relay)."""
        bounded = max(1, min(batch, 200))
        pairs: list[tuple[str, str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        with self._db.tx() as c:
            rows = c.execute(
                "SELECT tenant_id::text, id AS campaign_id, owner_user_id::text, workspace_id::text"
                " FROM agent.automation_campaigns"
                " WHERE state = 'ACTIVE'"
                """   AND jsonb_path_exists(campaign_json, '$.outbox[*] ? (@.status == "PENDING")')"""
                " ORDER BY updated_at ASC"
                " LIMIT %s",
                (bounded,),
            ).fetchall()
            for r in rows:
                key = (str(r["tenant_id"]), str(r["campaign_id"]))
                if key not in seen:
                    seen.add(key)
                    pairs.append((key[0], key[1], str(r["owner_user_id"]), str(r["workspace_id"])))

        dispatched_total = 0
        for tid, cid, uid, wid in pairs:
            try:
                store = PostgresCampaignStore(
                    self._db,
                    tenant_id=tid,
                    owner_user_id=uid,
                    workspace_id=wid,
                )
                snap = store.read(cid)
                if (
                    snap is None
                    or snap.state != CampaignState.ACTIVE
                    or not any(o.status == "PENDING" for o in snap.outbox)
                ):
                    continue
                queue = PostgresQueueDispatch(
                    self._db,
                    owner_user_id=uid,
                    workspace_id=wid,
                )
                ctrl = CampaignController(store, self._clock, queue)
                dispatched_total += ctrl.dispatch_pending(cid)
            except Exception:
                import logging

                logging.getLogger(__name__).warning("dispatch_pending_campaigns skipped campaign %s", cid)
                continue
        return dispatched_total

    def reconcile_quota_wait_campaigns(self, now_utc: datetime | None = None, batch: int = 25) -> int:
        """Resume QUOTA_WAIT campaigns whose retry_after_utc <= now_utc if scope and budget allow."""
        effective_now = (
            (now_utc.astimezone(UTC) if now_utc.tzinfo is not None else now_utc.replace(tzinfo=UTC))
            if now_utc is not None
            else self._clock.now().astimezone(UTC)
        )
        bounded = max(1, min(batch, 200))
        candidates: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()
        with self._db.tx() as c:
            direct_rows = c.execute(
                "SELECT tenant_id::text, id, owner_user_id::text, workspace_id::text,"
                " control_version, campaign_json"
                " FROM agent.automation_campaigns"
                " WHERE state = 'QUOTA_WAIT'"
                "   AND campaign_json->>'quota_retry_after_utc' IS NOT NULL"
                "   AND (campaign_json->>'quota_retry_after_utc')::timestamptz <= %s"
                " ORDER BY updated_at ASC"
                " LIMIT %s",
                (effective_now, bounded),
            ).fetchall()
            for r in direct_rows:
                k = (str(r["tenant_id"]), str(r["id"]))
                if k not in seen_keys:
                    seen_keys.add(k)
                    candidates.append(dict(r))

            # Under tenant-scoped RLS on automation_campaigns (e.g. aiagent_relay), discover due
            # QUOTA_WAIT tenants via campaign_task_bindings (which has service_all RLS).
            binding_tenants = c.execute(
                "SELECT DISTINCT tenant_id::text"
                " FROM agent.campaign_task_bindings"
                " WHERE settlement_status = 'QUOTA_WAIT'"
                "   AND quota_retry_after_utc IS NOT NULL"
                "   AND quota_retry_after_utc <= %s"
                " LIMIT %s",
                (effective_now, bounded),
            ).fetchall()

        for bt in binding_tenants:
            if len(candidates) >= bounded:
                break
            t_id = str(bt["tenant_id"])
            with self._db.tx(tenant=t_id) as tc:
                t_rows = tc.execute(
                    "SELECT tenant_id::text, id, owner_user_id::text, workspace_id::text,"
                    " control_version, campaign_json"
                    " FROM agent.automation_campaigns"
                    " WHERE state = 'QUOTA_WAIT'"
                    "   AND campaign_json->>'quota_retry_after_utc' IS NOT NULL"
                    "   AND (campaign_json->>'quota_retry_after_utc')::timestamptz <= %s"
                    " ORDER BY updated_at ASC"
                    " LIMIT %s",
                    (effective_now, bounded - len(candidates)),
                ).fetchall()
                for r in t_rows:
                    k = (str(r["tenant_id"]), str(r["id"]))
                    if k not in seen_keys:
                        seen_keys.add(k)
                        candidates.append(dict(r))

        rows = candidates

        resumed = 0
        for row in rows:
            tenant_id = str(row["tenant_id"])
            campaign_id = str(row["id"])
            owner_user_id = str(row["owner_user_id"])
            workspace_id = str(row["workspace_id"])
            expected_version = int(row["control_version"])

            with self._db.tx(tenant=tenant_id) as tc:
                if not control.scope_active(tc, tenant_id, owner_user_id, workspace_id):
                    continue

            camp = Campaign.from_wire(dict(row["campaign_json"]))
            policy = camp.plan.policy
            if (
                camp.spent_cost + camp.held_cost > policy.max_cost_micro_usd
                or camp.spent_tokens + camp.held_tokens > policy.max_tokens
                or camp.spent_tools + camp.held_tools > policy.max_tool_calls
            ):
                continue

            store = PostgresCampaignStore(
                self._db,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
            )
            queue = PostgresQueueDispatch(
                self._db,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                profile=self._profile,
                resource_governor=self._resource_governor,
            )
            ctrl = CampaignController(
                store,
                FakeClock(effective_now),
                queue,
                resource_governor=self._resource_governor,
            )
            try:
                ctrl.resume_quota(campaign_id, expected_version)
            except Rejected:
                continue
            refreshed = store.read(campaign_id)
            if refreshed.state == CampaignState.ACTIVE:
                ctrl.dispatch_pending(campaign_id)
                resumed += 1
        return resumed

    def reconcile_orphaned_campaign_tasks(self, batch: int = 50, *, auto_dispatch: bool = True) -> int:
        """Settle unsettled campaign_task_bindings whose latest agent.runs row is already terminal."""
        bounded = max(1, min(batch, 200))
        with self._db.tx() as c:
            rows = c.execute(
                "SELECT b.tenant_id::text, b.task_id::text,"
                "       r.status_code, r.tokens_used, r.error_code"
                "  FROM agent.campaign_task_bindings b"
                "  JOIN LATERAL ("
                "    SELECT status_code, tokens_used, error_code"
                "      FROM agent.runs"
                "     WHERE tenant_id = b.tenant_id AND task_id = b.task_id"
                "     ORDER BY attempt_no DESC"
                "     LIMIT 1"
                "  ) r ON true"
                " WHERE b.settled_at IS NULL"
                "   AND r.status_code = ANY(%s)"
                " ORDER BY b.dispatched_at ASC"
                " LIMIT %s",
                (list(_TERMINAL_RUN_STATUSES), bounded),
            ).fetchall()

        reconciled = 0
        for row in rows:
            res = self.settle_bound_task(
                str(row["tenant_id"]),
                str(row["task_id"]),
                terminal_status=str(row["status_code"]),
                verified_success=False,
                tokens_used=int(row["tokens_used"] or 0),
                error_code=str(row["error_code"]) if row["error_code"] is not None else None,
                auto_dispatch=auto_dispatch,
            )
            if res.get("settled") is True:
                reconciled += 1
        return reconciled


class PostgresWatchStore:
    """Atomic bounded occurrence watch repository in PostgreSQL (no sqlite TOCTOU)."""

    def __init__(self, db: Database, *, owner_user_id: str, workspace_id: str) -> None:
        self._db = db
        self._owner_user_id = owner_user_id
        self._workspace_id = workspace_id

    def register(self, watch: DailyWatch) -> None:
        with self._db.tx(tenant=watch.tenant_id) as c:
            row = c.execute(
                "INSERT INTO agent.automation_watches(tenant_id, watch_id, owner_user_id, workspace_id,"
                " revision, max_occurrences, timezone_id, start_utc)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s::timestamptz)"
                " ON CONFLICT (tenant_id, watch_id) DO UPDATE"
                " SET revision=EXCLUDED.revision, max_occurrences=EXCLUDED.max_occurrences,"
                " timezone_id=EXCLUDED.timezone_id, start_utc=EXCLUDED.start_utc"
                " WHERE agent.automation_watches.owner_user_id = EXCLUDED.owner_user_id"
                " AND agent.automation_watches.workspace_id = EXCLUDED.workspace_id"
                " AND EXCLUDED.revision >= agent.automation_watches.revision"
                " RETURNING watch_id",
                (
                    watch.tenant_id,
                    watch.watch_id,
                    self._owner_user_id,
                    self._workspace_id,
                    watch.revision,
                    watch.max_occurrences,
                    watch.timezone_id,
                    watch.start_utc,
                ),
            ).fetchone()
            if row is None:
                raise Rejected("WATCH_OWNER_OR_REVISION_CONFLICT")

    def claim_bounded_tx(self, c: psycopg.Connection[Any], watch: DailyWatch, slot: datetime) -> bool:
        """Atomically claim a bounded watch slot within an existing tenant-scoped DB transaction."""
        dedupe = f"watch:{watch.tenant_id}:{watch.watch_id}:r{watch.revision}:{slot.isoformat()}"
        parent = c.execute(
            "SELECT owner_user_id, revision, max_occurrences, active FROM agent.automation_watches"
            " WHERE tenant_id=%s AND watch_id=%s FOR UPDATE",
            (watch.tenant_id, watch.watch_id),
        ).fetchone()
        if (
            parent is None
            or not parent["active"]
            or str(parent["owner_user_id"]) != self._owner_user_id
            or int(parent["revision"]) != watch.revision
        ):
            return False
        existing = c.execute(
            "SELECT count(*) AS n FROM agent.automation_watch_slots WHERE tenant_id=%s AND watch_id=%s",
            (watch.tenant_id, watch.watch_id),
        ).fetchone()
        assert existing is not None
        if int(existing["n"]) >= int(parent["max_occurrences"]):
            return False
        cur = c.execute(
            "INSERT INTO agent.automation_watch_slots(tenant_id, watch_id, slot_iso, dedupe_key, status)"
            " VALUES (%s,%s,%s,%s,'PENDING') ON CONFLICT DO NOTHING",
            (watch.tenant_id, watch.watch_id, slot.isoformat(), dedupe),
        )
        return cur.rowcount == 1

    def claim_bounded(self, watch: DailyWatch, slot: datetime) -> bool:
        with self._db.tx(tenant=watch.tenant_id) as c:
            return self.claim_bounded_tx(c, watch, slot)

    def pending(self, tenant_id: str) -> list[tuple[str, str, str, str]]:
        with self._db.tx(tenant=tenant_id) as c:
            rows = c.execute(
                "SELECT tenant_id, watch_id, slot_iso, dedupe_key FROM agent.automation_watch_slots"
                " WHERE tenant_id=%s AND status='PENDING' ORDER BY created_at",
                (tenant_id,),
            ).fetchall()
        return [(str(r["tenant_id"]), str(r["watch_id"]), str(r["slot_iso"]), str(r["dedupe_key"])) for r in rows]

    def ack(self, tenant_id: str, dedupe: str) -> None:
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "UPDATE agent.automation_watch_slots SET status='SENT'"
                " WHERE tenant_id=%s AND dedupe_key=%s AND status='PENDING'",
                (tenant_id, dedupe),
            )
