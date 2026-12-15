"""Hardened authenticated API routes with strict tenant/owner/workspace isolation, canonical Task/Outbox wiring,
and durable PostgreSQL Telegram pairing & replay defense (R2-03, R2-04, R2-C, R2-3)."""

import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Callable
from typing import TYPE_CHECKING, Annotated, Any

from aiagent_automation.persistent_goal import PostgresPersistentGoalStore
from aiagent_core import commands, config
from aiagent_core.commands import CommandError, Scope
from aiagent_event_ingestion.notification_intelligence import (
    NotificationCandidate,
    NotificationIntent,
    PostgresNotificationDigestStore,
)
from aiagent_memory.feedback_learning import (
    FeedbackError,
    FeedbackIntent,
    FeedbackScope,
    PostgresFeedbackLearningStore,
)
from aiagent_memory.managed_mem0 import (
    HybridMemoryRetriever,
    ManagedMem0Extractor,
    MemoryPolicyMode,
    RetrievalItem,
)

if TYPE_CHECKING:
    from aiagent_connectors.telegram_service import TelegramChannelService

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field


class FeedbackRecordIn(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    intent: FeedbackIntent
    scope: FeedbackScope
    scope_id: str = Field(min_length=1, max_length=256)
    value: Any
    expected_version: int | None = None
    source_task_id: str | None = None
    evidence_id: str | None = None
    reason: str = Field(default="", max_length=512)


class FeedbackUndoIn(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    scope: FeedbackScope
    scope_id: str = Field(min_length=1, max_length=256)
    expected_version: int = Field(ge=1)


class GoalCreateIn(BaseModel):
    objective: str = Field(min_length=1, max_length=4000)
    constraints: list[str] = Field(default_factory=list, max_length=32)
    budget_micro_usd: int = Field(default=1_000_000, ge=0, le=100_000_000_000)
    priority: int = Field(default=50, ge=0, le=100)
    deadline_iso: str | None = None
    goal_kind: str = "until_stopped"
    target_cycles: int | None = None
    eval_interval_seconds: int | None = Field(default=None, ge=10, le=86400 * 30)
    cron_expr: str | None = Field(default=None, min_length=9, max_length=128)
    achievement_criteria: list[dict[str, Any]] = Field(default_factory=list, max_length=32)
    timezone_id: str = Field(default="UTC", min_length=1, max_length=64)
    daily_budget_micro_usd: int | None = Field(default=None, ge=0, le=100_000_000_000)
    cycle_budget_micro_usd: int | None = Field(default=None, ge=0, le=100_000_000_000)
    max_cycles: int | None = Field(default=None, ge=1, le=10000)
    allowed_tools: list[str] = Field(default_factory=list, max_length=64)
    allowed_providers: list[str] = Field(default_factory=list, max_length=64)
    notification_policy: dict[str, Any] = Field(default_factory=dict)
    approval_boundary: dict[str, Any] | None = None
    stop_conditions: dict[str, Any] = Field(default_factory=dict)
    max_consecutive_failures: int = Field(default=3, ge=1, le=20)


class GoalReviseIn(BaseModel):
    expected_revision: int = Field(ge=1)
    objective: str | None = Field(default=None, min_length=1, max_length=4000)
    budget_micro_usd: int | None = Field(default=None, ge=0, le=100_000_000_000)
    constraints: list[str] | None = Field(default=None, max_length=32)
    timezone_id: str | None = Field(default=None, min_length=1, max_length=64)
    daily_budget_micro_usd: int | None = Field(default=None, ge=0, le=100_000_000_000)
    cycle_budget_micro_usd: int | None = Field(default=None, ge=0, le=100_000_000_000)
    max_cycles: int | None = Field(default=None, ge=1, le=10000)
    max_consecutive_failures: int | None = Field(default=None, ge=1, le=20)


class GoalSteerIn(BaseModel):
    expected_revision: int = Field(ge=1)
    objective: str | None = Field(default=None, min_length=1, max_length=4000)
    constraints: list[str] | None = Field(default=None, max_length=32)
    steer_note: str = Field(default="", max_length=1000)


class NotificationEvalIn(BaseModel):
    notification_id: str = Field(min_length=1, max_length=128)
    destination_id: str = Field(min_length=1, max_length=256)
    dedup_key: str = Field(min_length=1, max_length=256)
    intent: NotificationIntent
    title: str = Field(min_length=1, max_length=256)
    body: str = Field(min_length=1, max_length=4000)
    user_required: bool = False
    now_epoch: float = 0.0
    local_hour: int | None = Field(default=None, ge=0, le=23)
    learned_suppress_score: float = Field(default=0.0, ge=0.0, le=1.0)
    binding_id: str | None = None
    timezone_id: str | None = Field(default=None, min_length=1, max_length=64)
    quiet_start_hour: int = Field(default=23, ge=0, le=23)
    quiet_end_hour: int = Field(default=7, ge=0, le=23)
    locale: str = Field(default="en", min_length=1, max_length=32)
    trust_level: str = Field(default="standard", min_length=1, max_length=32)
    purpose: str = Field(default="general", min_length=1, max_length=64)
    policy_version: int = Field(default=1, ge=1)


class TelegramChallengeOut(BaseModel):
    nonce: str
    token: str


class TelegramPairIn(BaseModel):
    chat_id: int
    nonce: str = Field(min_length=8, max_length=128)
    token: str = Field(min_length=16, max_length=128)
    bot_ref: str = Field(default="default", min_length=1, max_length=64)
    telegram_user_id: int | None = None
    chat_type: str = Field(default="private", pattern="^(private|group|supergroup)$")


class TelegramBotConfigureIn(BaseModel):
    bot_ref: str = Field(default="default", min_length=1, max_length=64, pattern="^[a-zA-Z0-9._-]+$")
    mode: str = Field(default="webhook", pattern="^(webhook|polling)$")
    bot_token: str = Field(min_length=8, max_length=256)
    webhook_secret: str | None = Field(default=None, min_length=16, max_length=256)
    api_base_url: str | None = Field(default=None, max_length=512)


class TelegramChallengeIn(BaseModel):
    bot_ref: str = Field(default="default", min_length=1, max_length=64, pattern="^[a-zA-Z0-9._-]+$")


class TelegramWebhookRegisterIn(BaseModel):
    bot_ref: str = Field(default="default", min_length=1, max_length=64, pattern="^[a-zA-Z0-9._-]+$")
    webhook_url: str = Field(min_length=8, max_length=512)
    webhook_secret: str = Field(min_length=16, max_length=256)


class TelegramBotRevokeIn(BaseModel):
    bot_ref: str = Field(default="default", min_length=1, max_length=64, pattern="^[a-zA-Z0-9._-]+$")


class TelegramRevokeIn(BaseModel):
    chat_id: int


class ManagedMemoryExtractIn(BaseModel):
    scope: FeedbackScope = FeedbackScope.USER
    scope_id: str | None = None
    source_ref: str = Field(min_length=1, max_length=256)
    source_revision: int = Field(default=1, ge=1)
    consent_granted: bool = False
    trusted_source: bool = True
    mode: MemoryPolicyMode = MemoryPolicyMode.EXTRACT_CANDIDATES
    explicit_human_approved: bool = False
    facts: list[dict[str, Any]] = Field(default_factory=list, max_length=20)


class ManagedMemoryRetrieveIn(BaseModel):
    query: str = Field(min_length=1, max_length=1000)
    query_entities: list[str] = Field(default_factory=list, max_length=16)
    top_k: int = Field(default=5, ge=1, le=20)
    max_tokens: int = Field(default=512, ge=32, le=4096)


class TelegramInboundIn(BaseModel):
    update_id: int
    chat_id: int
    text: str = Field(min_length=1, max_length=4000)
    bot_ref: str = Field(default="default", min_length=1, max_length=64)
    telegram_user_id: int | None = None


def _telegram_secret() -> bytes:
    from aiagent_connectors.telegram_service import TelegramChannelError, _telegram_pairing_secret

    try:
        return _telegram_pairing_secret()
    except TelegramChannelError as exc:
        raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc


def _sign_tg_challenge(secret: bytes, tenant_id: str, user_id: str, workspace_id: str, nonce: str) -> str:
    msg = f"{tenant_id}|{user_id}|{workspace_id}|{nonce}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def build_completion_router(
    get_db: Callable[[], Any],
    scope_dep: Callable[..., Any],
) -> APIRouter:
    router = APIRouter(tags=["backend-completion"])
    S = Annotated[Scope, Depends(scope_dep)]

    @router.post("/v1/feedback-learning")
    async def record_feedback(body: FeedbackRecordIn, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            store = PostgresFeedbackLearningStore(conn)
            try:
                entry = store.record(
                    tenant_id=str(sc.tenant_id),
                    owner_user_id=str(sc.user_id),
                    workspace_id=str(sc.workspace_id),
                    key=body.key,
                    intent=body.intent,
                    scope=body.scope,
                    scope_id=body.scope_id,
                    value=body.value,
                    expected_version=body.expected_version,
                    source_task_id=body.source_task_id,
                    evidence_id=body.evidence_id,
                    reason=body.reason,
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except FeedbackError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "entryId": entry.entry_id,
            "key": entry.key,
            "version": entry.version,
            "scope": entry.scope.value,
            "scopeId": entry.scope_id,
            "value": entry.value,
            "active": entry.active,
        }

    @router.get("/v1/feedback-learning/resolve")
    async def resolve_feedback(
        sc: S,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        scopes: dict[FeedbackScope, str] = {
            FeedbackScope.USER: str(sc.user_id),
            FeedbackScope.WORKSPACE: str(sc.workspace_id),
        }
        with get_db().tx(tenant=sc.tenant_id) as conn:
            store = PostgresFeedbackLearningStore(conn)
            if task_id:
                try:
                    store.validate_scope_ownership(
                        tenant_id=str(sc.tenant_id),
                        owner_user_id=str(sc.user_id),
                        workspace_id=str(sc.workspace_id),
                        scope=FeedbackScope.TASK,
                        scope_id=task_id,
                    )
                except PermissionError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
                scopes[FeedbackScope.TASK] = task_id
            resolved = store.resolve_deterministic(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                scopes=scopes,
            )
        return {
            "entries": {
                k: {
                    "entryId": v.entry_id,
                    "version": v.version,
                    "scope": v.scope.value,
                    "intent": v.intent.value,
                    "value": v.value,
                }
                for k, v in resolved.items()
            }
        }

    @router.post("/v1/feedback-learning/undo")
    async def undo_feedback(body: FeedbackUndoIn, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            store = PostgresFeedbackLearningStore(conn)
            try:
                restored = store.undo(
                    tenant_id=str(sc.tenant_id),
                    owner_user_id=str(sc.user_id),
                    workspace_id=str(sc.workspace_id),
                    scope=body.scope,
                    scope_id=body.scope_id,
                    key=body.key,
                    expected_version=body.expected_version,
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except FeedbackError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "restored": restored is not None,
            "version": restored.version if restored is not None else None,
            "value": restored.value if restored is not None else None,
        }

    @router.post("/v1/goals")
    async def create_goal(body: GoalCreateIn, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            try:
                return PostgresPersistentGoalStore(conn).create_goal(
                    tenant_id=str(sc.tenant_id),
                    owner_user_id=str(sc.user_id),
                    workspace_id=str(sc.workspace_id),
                    objective=body.objective,
                    constraints=body.constraints,
                    budget_micro_usd=body.budget_micro_usd,
                    priority=body.priority,
                    deadline_iso=body.deadline_iso,
                    goal_kind=body.goal_kind,
                    target_cycles=body.target_cycles,
                    eval_interval_seconds=body.eval_interval_seconds,
                    cron_expr=body.cron_expr,
                    achievement_criteria=body.achievement_criteria,
                    timezone_id=body.timezone_id,
                    daily_budget_micro_usd=body.daily_budget_micro_usd,
                    cycle_budget_micro_usd=body.cycle_budget_micro_usd,
                    max_cycles=body.max_cycles,
                    allowed_tools=body.allowed_tools,
                    allowed_providers=body.allowed_providers,
                    notification_policy=body.notification_policy,
                    approval_boundary=body.approval_boundary,
                    stop_conditions=body.stop_conditions,
                    max_consecutive_failures=body.max_consecutive_failures,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.get("/v1/goals")
    async def list_goals(sc: S, state: str | None = None, limit: int = 50) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            items = PostgresPersistentGoalStore(conn).list_goals(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                state=state,
                limit=max(1, min(limit, 200)),
            )
        return {"goals": items}

    @router.get("/v1/goals/{goal_id}")
    async def get_goal(goal_id: str, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            goal = PostgresPersistentGoalStore(conn).get_goal(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                goal_id=goal_id,
            )
        if goal is None:
            raise HTTPException(status_code=404, detail="goal not found")
        return goal

    @router.patch("/v1/goals/{goal_id}")
    async def revise_goal(goal_id: str, body: GoalReviseIn, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            try:
                updated = PostgresPersistentGoalStore(conn).revise_goal(
                    tenant_id=str(sc.tenant_id),
                    owner_user_id=str(sc.user_id),
                    workspace_id=str(sc.workspace_id),
                    goal_id=goal_id,
                    expected_revision=body.expected_revision,
                    objective=body.objective,
                    budget_micro_usd=body.budget_micro_usd,
                    constraints=body.constraints,
                    timezone_id=body.timezone_id,
                    daily_budget_micro_usd=body.daily_budget_micro_usd,
                    cycle_budget_micro_usd=body.cycle_budget_micro_usd,
                    max_cycles=body.max_cycles,
                    max_consecutive_failures=body.max_consecutive_failures,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=409, detail="goal not found, terminal, or revision mismatch")
        return updated

    @router.post("/v1/goals/{goal_id}/steer")
    async def steer_goal(goal_id: str, body: GoalSteerIn, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            store = PostgresPersistentGoalStore(conn)
            steered_constraints = list(body.constraints) if body.constraints is not None else None
            if body.steer_note:
                if steered_constraints is None:
                    existing = store.get_goal(
                        tenant_id=str(sc.tenant_id),
                        owner_user_id=str(sc.user_id),
                        workspace_id=str(sc.workspace_id),
                        goal_id=goal_id,
                    )
                    existing_constraints = list(existing.get("constraints_json") or []) if existing is not None else []
                    steered_constraints = [*existing_constraints, f"steer:{body.steer_note}"]
                else:
                    steered_constraints = [*steered_constraints, f"steer:{body.steer_note}"]
            updated = store.steer_goal(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                goal_id=goal_id,
                expected_revision=body.expected_revision,
                objective=body.objective,
                constraints=steered_constraints,
            )
        if updated is None:
            raise HTTPException(status_code=409, detail="goal not found, terminal, or revision mismatch")
        return updated

    @router.post("/v1/goals/{goal_id}/pause")
    async def pause_goal(goal_id: str, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            ok = PostgresPersistentGoalStore(conn).pause_goal(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                goal_id=goal_id,
            )
        if not ok:
            raise HTTPException(status_code=404, detail="goal not found or not active")
        return {"paused": True, "goalId": goal_id}

    @router.post("/v1/goals/{goal_id}/resume")
    async def resume_goal(goal_id: str, sc: S, body: dict[str, Any] | None = None) -> dict[str, Any]:
        override_backoff = bool((body or {}).get("override_backoff", False))
        with get_db().tx(tenant=sc.tenant_id) as conn:
            ok = PostgresPersistentGoalStore(conn).resume_goal(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                goal_id=goal_id,
                override_backoff=override_backoff,
            )
        if not ok:
            raise HTTPException(status_code=409, detail="goal not found, budget exhausted, or backoff active")
        return {"resumed": True, "goalId": goal_id}

    @router.post("/v1/goals/{goal_id}/cancel")
    async def cancel_goal(goal_id: str, sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            ok, active_task_id = PostgresPersistentGoalStore(conn).cancel_goal(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                goal_id=goal_id,
            )
        if not ok:
            raise HTTPException(status_code=404, detail="goal not found")
        propagated = False
        if active_task_id:
            try:
                commands.cancel(get_db(), sc, active_task_id)
                propagated = True
            except CommandError:
                propagated = False
        return {"cancelled": True, "goalId": goal_id, "activeTaskCancelled": propagated}

    @router.post("/v1/notifications/evaluate")
    async def evaluate_notification(body: NotificationEvalIn, sc: S) -> dict[str, Any]:
        from datetime import UTC, datetime

        from aiagent_event_ingestion.notification_intelligence import NotificationIntelligenceEngine

        if body.timezone_id:
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

            try:
                ZoneInfo(body.timezone_id)
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                raise HTTPException(status_code=422, detail=f"INVALID_TIMEZONE: {body.timezone_id}") from None
        now_utc = datetime.fromtimestamp(body.now_epoch, tz=UTC) if body.now_epoch > 0 else datetime.now(UTC)
        engine = NotificationIntelligenceEngine(
            quiet_start_hour=body.quiet_start_hour,
            quiet_end_hour=body.quiet_end_hour,
        )
        cand = NotificationCandidate(
            notification_id=body.notification_id,
            tenant_id=str(sc.tenant_id),
            destination_id=body.destination_id,
            dedup_key=body.dedup_key,
            intent=body.intent,
            title=body.title,
            body=body.body,
            created_epoch=body.now_epoch,
            user_required=body.user_required,
            learned_suppress_score=body.learned_suppress_score,
            timezone_id=body.timezone_id,
            locale=body.locale,
            trust_level=body.trust_level,
            purpose=body.purpose,
            policy_version=body.policy_version,
        )
        from aiagent_event_ingestion.notification_intelligence import route_notification_tx

        enqueued_intent_id: str | None = None
        if body.binding_id:
            with get_db().tx(tenant=sc.tenant_id) as conn:
                routed = route_notification_tx(
                    conn,
                    tenant_id=str(sc.tenant_id),
                    owner_user_id=str(sc.user_id),
                    workspace_id=str(sc.workspace_id),
                    binding_id=body.binding_id,
                    destination_id=body.destination_id,
                    dedup_key=body.dedup_key,
                    intent=body.intent,
                    title=body.title,
                    body=body.body,
                    timezone_id=body.timezone_id or "UTC",
                    quiet_start_hour=body.quiet_start_hour,
                    quiet_end_hour=body.quiet_end_hour,
                    user_required=body.user_required,
                    learned_suppress_score=body.learned_suppress_score,
                    locale=body.locale,
                    trust_level=body.trust_level,
                    purpose=body.purpose,
                    policy_version=body.policy_version,
                    source_kind="system",
                    source_ref=body.notification_id,
                    now_utc=now_utc if (body.timezone_id or body.now_epoch > 0) else None,
                    local_hour=body.local_hour if not body.timezone_id else None,
                )
            if routed.get("deliveryStatus") == "REJECTED":
                err_code = str(routed.get("errorCode") or "NOTIFICATION_REJECTED")
                status_code = 404 if err_code == "BINDING_NOT_FOUND" else 403
                raise HTTPException(status_code=status_code, detail=err_code)
            return {
                "action": str(routed["action"]),
                "priority": int(routed["priority"]),
                "suppressionReason": routed.get("suppressionReason"),
                "enqueuedNotificationId": routed.get("enqueuedNotificationId"),
                "delivered": False,  # Delivery is confirmed only by NotificationDeliveryWorker receipt
            }
        with get_db().tx(tenant=sc.tenant_id) as conn:
            dec = PostgresNotificationDigestStore(conn, engine=engine).enqueue(
                candidate=cand,
                owner_user_id=str(sc.user_id),
                now_epoch=body.now_epoch or now_utc.timestamp(),
                local_hour=body.local_hour if body.local_hour is not None else 12,
                workspace_id=str(sc.workspace_id),
                binding_id=body.binding_id,
                now_utc=now_utc if body.timezone_id else None,
            )
        return {
            "action": dec.action.value,
            "priority": dec.priority,
            "suppressionReason": dec.suppression_reason,
            "enqueuedNotificationId": enqueued_intent_id,
            "delivered": False,  # Delivery is confirmed only by NotificationDeliveryWorker receipt
        }

    @router.post("/v1/notifications/digest/flush")
    async def flush_notification_digests(sc: S) -> dict[str, Any]:
        with get_db().tx(tenant=sc.tenant_id) as conn:
            flushed = PostgresNotificationDigestStore.flush_due_digests_to_outbox(
                conn,
                batch=50,
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
            )
        return {"flushed": flushed, "count": len(flushed)}

    @router.post("/v1/channels/telegram/pairing/challenge", response_model=TelegramChallengeOut)
    async def telegram_pairing_challenge(sc: S, body: TelegramChallengeIn | None = None) -> TelegramChallengeOut:
        secret = _telegram_secret()
        nonce = secrets.token_hex(16)
        bot_ref = body.bot_ref if body is not None else "default"
        token = _sign_tg_challenge(secret, str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id), nonce)
        with get_db().tx(tenant=sc.tenant_id) as conn:
            conn.execute(
                """
                INSERT INTO agent.telegram_pairing_challenges (
                  tenant_id, nonce, owner_user_id, workspace_id, bot_ref, expires_at
                )
                VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, now() + interval '10 minutes')
                """,
                (str(sc.tenant_id), nonce, str(sc.user_id), str(sc.workspace_id), bot_ref),
            )
        return TelegramChallengeOut(nonce=nonce, token=token)

    def _tg_service() -> "TelegramChannelService":
        from aiagent_connectors.channel_egress import make_sentinel_channel_permit_issuer
        from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger
        from aiagent_connectors.telegram_service import TelegramChannelService

        db = get_db()
        permit_issuer = None
        ep = os.environ.get("AIAGENT_SENTINEL_ENDPOINT", "").strip()
        key = config.secret("AIAGENT_API_SENTINEL_RPC_KEY", required=False)
        if ep and key is not None:
            from aiagent_core.rpc import RpcClient
            from aiagent_gateways.sentinel_port import RpcSentinel

            permit_issuer = make_sentinel_channel_permit_issuer(
                RpcSentinel(RpcClient(ep, "api", bytes.fromhex(key.reveal())))
            )
        return TelegramChannelService(
            db,
            permit_issuer=permit_issuer,
            quota_port=CampFQuotaPort(PostgresConnectorQuotaLedger(db)),
            process_role="api",
        )

    @router.post("/v1/channels/telegram/bot/configure")
    async def telegram_bot_configure(body: TelegramBotConfigureIn, sc: S) -> dict[str, Any]:
        from aiagent_connectors.telegram_service import TelegramChannelError

        try:
            return _tg_service().configure_bot(
                sc,
                bot_ref=body.bot_ref,
                mode=body.mode,
                bot_token=body.bot_token,
                webhook_secret=body.webhook_secret,
                api_base_url=body.api_base_url,
            )
        except TelegramChannelError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @router.post("/v1/channels/telegram/bot/webhook/register")
    async def telegram_bot_webhook_register(body: TelegramWebhookRegisterIn, sc: S) -> dict[str, Any]:
        from aiagent_connectors.telegram_service import TelegramChannelError

        try:
            return _tg_service().register_webhook(
                sc,
                bot_ref=body.bot_ref,
                webhook_url=body.webhook_url,
                webhook_secret=body.webhook_secret,
            )
        except TelegramChannelError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @router.post("/v1/channels/telegram/bot/revoke")
    async def telegram_bot_revoke(body: TelegramBotRevokeIn, sc: S) -> dict[str, Any]:
        from aiagent_connectors.telegram_service import TelegramChannelError

        try:
            return _tg_service().revoke_bot(sc, bot_ref=body.bot_ref)
        except TelegramChannelError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @router.post("/v1/channels/telegram/pairing/complete")
    async def telegram_pairing_complete(body: TelegramPairIn, sc: S) -> dict[str, Any]:
        secret = _telegram_secret()
        expected = _sign_tg_challenge(secret, str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id), body.nonce)
        if not hmac.compare_digest(expected, body.token):
            raise HTTPException(status_code=403, detail="invalid pairing token")
        eff_profile = config.profile()
        with get_db().tx(tenant=sc.tenant_id) as conn:
            bot_row = conn.execute(
                """
                SELECT active, config_generation
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid AND bot_ref = %s
                """,
                (str(sc.tenant_id), body.bot_ref),
            ).fetchone()
            require_bot_proof = (eff_profile == "production") or (bot_row is not None)

            ch = conn.execute(
                """
                SELECT nonce, bot_ref, verified_chat_id, verified_telegram_user_id,
                       verified_chat_type, verified_at, consumed_at, expires_at < now() AS expired
                  FROM agent.telegram_pairing_challenges
                 WHERE tenant_id = %s::uuid AND nonce = %s
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                 FOR UPDATE
                """,
                (str(sc.tenant_id), body.nonce, str(sc.user_id), str(sc.workspace_id)),
            ).fetchone()
            if ch is None or bool(ch["expired"]):
                raise HTTPException(status_code=403, detail="pairing challenge expired, unknown, or already consumed")

            # R8-03: Never trust client-supplied telegram_user_id alone when a bot is configured or in production.
            if require_bot_proof:
                if (
                    ch["verified_at"] is None
                    or ch["verified_chat_id"] is None
                    or ch["verified_telegram_user_id"] is None
                    or int(ch["verified_chat_id"]) != int(body.chat_id)
                ):
                    raise HTTPException(
                        status_code=403,
                        detail="TELEGRAM_BOT_UPDATE_VERIFICATION_REQUIRED",
                    )
                if body.telegram_user_id is not None and int(body.telegram_user_id) != int(
                    ch["verified_telegram_user_id"]
                ):
                    raise HTTPException(status_code=403, detail="TELEGRAM_USER_IDENTITY_MISMATCH")
                return {
                    "paired": True,
                    "verifiedViaBotUpdate": True,
                    "chatId": int(ch["verified_chat_id"]),
                    "botRef": str(ch["bot_ref"]),
                    "telegramUserId": int(ch["verified_telegram_user_id"]),
                }

            if ch["consumed_at"] is not None:
                raise HTTPException(status_code=403, detail="pairing challenge expired, unknown, or already consumed")

            # Block cross-owner/workspace overwrite even in legacy test-only path.
            existing_pair = conn.execute(
                """
                SELECT owner_user_id::text, workspace_id::text, active
                  FROM agent.telegram_pairings
                 WHERE tenant_id = %s::uuid AND chat_id = %s
                 FOR UPDATE
                """,
                (str(sc.tenant_id), body.chat_id),
            ).fetchone()
            if (
                existing_pair is not None
                and bool(existing_pair["active"])
                and (
                    str(existing_pair["owner_user_id"]) != str(sc.user_id)
                    or str(existing_pair["workspace_id"]) != str(sc.workspace_id)
                )
            ):
                raise HTTPException(status_code=403, detail="PAIRING_OWNERSHIP_CONFLICT")

            conn.execute(
                """
                UPDATE agent.telegram_pairing_challenges
                   SET consumed_at = now()
                 WHERE tenant_id = %s::uuid AND nonce = %s
                """,
                (str(sc.tenant_id), body.nonce),
            )
            conn.execute(
                """
                INSERT INTO agent.telegram_pairings (
                  tenant_id, chat_id, owner_user_id, workspace_id,
                  bot_ref, telegram_user_id, chat_type, active,
                  pairing_generation, bot_config_generation, verified_via_bot_update, paired_at, revoked_at
                )
                VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, %s, true, 1, 1, false, now(), NULL)
                ON CONFLICT (tenant_id, chat_id) DO UPDATE
                   SET owner_user_id = EXCLUDED.owner_user_id,
                       workspace_id = EXCLUDED.workspace_id,
                       bot_ref = EXCLUDED.bot_ref,
                       telegram_user_id = EXCLUDED.telegram_user_id,
                       chat_type = EXCLUDED.chat_type,
                       active = true,
                       pairing_generation = agent.telegram_pairings.pairing_generation + 1,
                       verified_via_bot_update = false,
                       revoked_at = NULL
                """,
                (
                    str(sc.tenant_id),
                    body.chat_id,
                    str(sc.user_id),
                    str(sc.workspace_id),
                    body.bot_ref,
                    body.telegram_user_id,
                    body.chat_type,
                ),
            )
        return {
            "paired": True,
            "verifiedViaBotUpdate": False,
            "chatId": body.chat_id,
            "botRef": body.bot_ref,
            "telegramUserId": body.telegram_user_id,
        }

    @router.post("/v1/channels/telegram/pairing/revoke")
    async def telegram_pairing_revoke(body: TelegramRevokeIn, sc: S) -> dict[str, Any]:
        from aiagent_connectors.telegram_service import TelegramChannelError

        try:
            return _tg_service().revoke_pairing(sc, chat_id=body.chat_id)
        except TelegramChannelError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @router.get("/v1/channels/telegram/status")
    async def telegram_status(sc: S) -> dict[str, Any]:
        return _tg_service().get_status(sc)

    @router.post("/api/channels/telegram/{bot_ref}/webhook")
    async def telegram_bot_webhook(
        bot_ref: str,
        request: Request,
        x_telegram_bot_api_secret_token: str | None = Header(default=None, alias="X-Telegram-Bot-Api-Secret-Token"),
    ) -> dict[str, Any]:
        from aiagent_connectors.telegram_service import TelegramChannelError

        raw = await request.body()
        if len(raw) > 256 * 1024:
            raise HTTPException(status_code=413, detail="TELEGRAM_PAYLOAD_TOO_LARGE")
        try:
            update = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            raise HTTPException(status_code=422, detail="INVALID_JSON") from None
        if not isinstance(update, dict):
            raise HTTPException(status_code=422, detail="INVALID_UPDATE_OBJECT")
        try:
            return _tg_service().verify_webhook_and_process(
                bot_ref=bot_ref,
                secret_token_header=x_telegram_bot_api_secret_token,
                update=update,
            )
        except TelegramChannelError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @router.post("/v1/channels/telegram/inbound")
    async def telegram_inbound(body: TelegramInboundIn, sc: S) -> dict[str, Any]:
        from aiagent_connectors.telegram_service import TelegramChannelError

        try:
            return _tg_service().execute_paired_command(
                tenant_id=str(sc.tenant_id),
                bot_ref=body.bot_ref,
                chat_id=body.chat_id,
                telegram_user_id=body.telegram_user_id,
                update_id=body.update_id,
                text=body.text,
                expected_scope=sc,
                send_bot_reply=True,
            )
        except TelegramChannelError as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.code) from exc

    @router.post("/v1/memory/managed/extract")
    async def managed_memory_extract(body: ManagedMemoryExtractIn, sc: S) -> dict[str, Any]:
        target_scope_id = body.scope_id or (
            str(sc.user_id) if body.scope == FeedbackScope.USER else str(sc.workspace_id)
        )
        with get_db().tx(tenant=sc.tenant_id) as conn:
            fb_store = PostgresFeedbackLearningStore(conn)
            try:
                fb_store.validate_scope_ownership(
                    tenant_id=str(sc.tenant_id),
                    owner_user_id=str(sc.user_id),
                    workspace_id=str(sc.workspace_id),
                    scope=body.scope,
                    scope_id=target_scope_id,
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            existing = fb_store.resolve_deterministic(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                scopes={FeedbackScope.USER: str(sc.user_id), FeedbackScope.WORKSPACE: str(sc.workspace_id)},
            )
            extractor = ManagedMem0Extractor(mode=body.mode)
            consent_row = conn.execute(
                "SELECT agent.memory_consent_granted(%s::uuid, %s::uuid, %s) AS ok",
                (str(sc.tenant_id), str(sc.user_id), "managed_mem0"),
            ).fetchone()
            # Server-verified canonical consent from agent.memory_consents (NEVER trust client-supplied consent_granted!)
            server_consent = bool(consent_row["ok"]) if consent_row is not None else False
            # Server-verified source_ref ownership in agent.tasks (R5-3: NEVER hardcode trusted_source=True!)
            import uuid as _uuid

            server_trusted_source = False
            server_source_revision = 1
            try:
                _uuid.UUID(body.source_ref)
                task_row = conn.execute(
                    """
                    SELECT goal_revision
                      FROM agent.tasks
                     WHERE tenant_id = %s::uuid
                       AND id = %s::uuid
                       AND owner_user_id = %s::uuid
                       AND workspace_id = %s::uuid
                     LIMIT 1
                    """,
                    (str(sc.tenant_id), body.source_ref, str(sc.user_id), str(sc.workspace_id)),
                ).fetchone()
                if task_row is not None:
                    server_trusted_source = True
                    server_source_revision = max(1, int(task_row["goal_revision"]))
            except ValueError:
                server_trusted_source = False
            candidates = extractor.extract_candidates(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                scope=body.scope,
                scope_id=target_scope_id,
                source_ref=body.source_ref,
                source_revision=server_source_revision,
                consent_granted=server_consent,
                trusted_source=server_trusted_source,
                raw_facts=body.facts,
                existing_entries=existing,
            )
            # R6-A A-06: NEVER trust client-supplied explicit_human_approved boolean!
            saved = extractor.apply_consented_candidates_to_pg(
                conn=conn,
                candidates=candidates,
                explicit_human_approved=False,
            )
        return {
            "candidateCount": len(candidates),
            "savedCount": len(saved),
            "candidates": [
                {
                    "key": c.key,
                    "kind": c.kind.value,
                    "op": c.proposed_op.value,
                    "rejectedReason": c.rejection_reason,
                }
                for c in candidates
            ],
            "savedKeys": [e.key for e in saved],
        }

    @router.post("/v1/memory/managed/retrieve")
    async def managed_memory_retrieve(body: ManagedMemoryRetrieveIn, sc: S) -> dict[str, Any]:
        endpoint = os.environ.get("AIAGENT_MODEL_GATEWAY_ENDPOINT")
        rpc_key = config.secret("AIAGENT_API_MODEL_RPC_KEY", required=False)
        if endpoint and rpc_key is not None:
            from aiagent_core.rpc import RpcClient

            client = RpcClient(endpoint, "api", bytes.fromhex(rpc_key.reveal()))
            res = await client.call(
                "memory.semantic.retrieve",
                {
                    "tenantId": str(sc.tenant_id),
                    "ownerUserId": str(sc.user_id),
                    "workspaceId": str(sc.workspace_id),
                    "query": body.query,
                    "topK": body.top_k,
                },
            )
            return {
                "authority": "canonical_memory",
                "usedKeywordFallback": bool(res.get("usedKeywordFallback", False)),
                "retrievalMode": str(res.get("retrievalMode") or "pgvector_semantic"),
                "reason": str(res.get("reason") or "OK"),
                "items": list(res.get("items") or []),
            }
        with get_db().tx(tenant=sc.tenant_id) as conn:
            resolved = PostgresFeedbackLearningStore(conn).resolve_deterministic(
                tenant_id=str(sc.tenant_id),
                owner_user_id=str(sc.user_id),
                workspace_id=str(sc.workspace_id),
                scopes={FeedbackScope.USER: str(sc.user_id), FeedbackScope.WORKSPACE: str(sc.workspace_id)},
            )
        items = [
            RetrievalItem(
                entry_id=e.entry_id,
                key=e.key,
                value=e.value,
                scope=e.scope,
                intent=e.intent,
                version=e.version,
                score=0.0,
                explicit_preference=(e.intent == FeedbackIntent.PREFERENCE),
                active=e.active,
            )
            for e in resolved.values()
        ]
        ranked, fallback = HybridMemoryRetriever().retrieve(
            query=body.query,
            query_entities=tuple(body.query_entities),
            canonical_items=items,
            top_k=body.top_k,
            max_tokens=body.max_tokens,
        )
        return {
            "authority": "feedback_learning_fallback",
            "usedKeywordFallback": fallback,
            "retrievalMode": "keyword_fallback" if fallback else "pgvector_semantic",
            "items": [
                {"entryId": i.entry_id, "key": i.key, "value": i.value, "score": i.score, "scope": i.scope.value}
                for i in ranked
            ],
        }

    return router
