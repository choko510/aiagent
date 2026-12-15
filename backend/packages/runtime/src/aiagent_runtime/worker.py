"""Runtime Worker process: QueuePort consumer -> pointer re-validation -> fenced Run claim -> heartbeat -> segment ->
state commit -> ACK. `python -m aiagent_runtime.worker`.

The queue job is only a pointer. Before any work the worker reloads tenant/run/goal/restore generation from the DB;
stale pointers (terminal run, older goal than a later steer, expired, other restore incarnation) are ACKed without
work. The worker never executes generated code and never holds provider or receiver credentials.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import os
import socket
from collections import OrderedDict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiagent_core import config, control, resources
from aiagent_core import metrics as core_metrics
from aiagent_core import telemetry as core_telemetry
from aiagent_core.db import Database
from aiagent_core.logging import log, setup
from aiagent_core.migrate import check_compatible
from aiagent_core.queue import Job, QueuePort
from aiagent_core.resources import ResourceExhaustedError, ResourceGovernor
from aiagent_core.rpc import RpcClient
from aiagent_core.service import Lifecycle
from aiagent_domain.generated import RunJobPointerV1
from aiagent_domain.tools import PROFILE_TOOLS
from pydantic import ValidationError

from .adapter import DeepAgentsRuntime, SegmentOutcome
from .agent import Gateways, fault
from .middleware import (
    ApprovalGuardMiddleware,
    BudgetGuardMiddleware,
    MiddlewareChain,
    MiddlewareContext,
    MiddlewarePhase,
    PolicyGuardMiddleware,
    ResourceGovernorMiddleware,
    RunFenceMiddleware,
)
from .outcome_check import (
    VerificationVerdict,
    persist_verification_report,
    verify_run_outcome,
)
from .planner import (
    ExecutionPlan,
    ExplorationLoopGuard,
    GoalSpec,
    should_use_planner,
)
from .planner_store import PlanConcurrencyError, load_goal_spec, load_latest_execution_plan, save_execution_plan
from .subagent import SubagentCoordinator, SubagentLimits

logger = logging.getLogger("aiagent.worker")
MAX_REBUILDS = 2


_MUTATING_TOOL_TOKENS = frozenset(
    {
        "purchase",
        "external_send",
        "watch_mutation",
        "write",
        "delete",
        "remove",
        "send",
        "mutate",
        "create",
        "update",
        "post",
        "put",
        "patch",
        "exec",
        "shell",
        "commit",
        "push",
        "deploy",
        "pay",
        "transfer",
    }
)


class _PersistentGoalAuthorityMiddleware:
    """Per-segment middleware enforcing persistent goal authority on BEFORE_TOOL / BEFORE_MODEL (R16-02 / C-02)."""

    def __init__(
        self,
        worker: RuntimeWorker,
        claim: control.Claim,
        goal_spec: GoalSpec | None,
    ) -> None:
        self._worker = worker
        self._claim = claim
        self._goal_spec = goal_spec

    @property
    def name(self) -> str:
        return "persistent_goal_authority"

    @property
    def priority(self) -> int:
        return 15

    async def handle(self, ctx: MiddlewareContext) -> Any:
        from .middleware import MiddlewareDecision

        if ctx.phase == MiddlewarePhase.BEFORE_TOOL:
            ok, reason = await asyncio.to_thread(
                self._worker._verify_persistent_goal_authority,
                self._claim,
                goal_spec=self._goal_spec,
                tool_name=ctx.tool_name,
                tool_args=ctx.tool_args,
                approval_granted=ctx.approval_granted,
            )
            if not ok:
                return MiddlewareDecision(
                    allow=False,
                    reason=reason or "PERSISTENT_GOAL_AUTHORITY_DENIED",
                    middleware_name=self.name,
                )
        elif ctx.phase == MiddlewarePhase.BEFORE_MODEL:
            ok, reason = await asyncio.to_thread(
                self._worker._verify_persistent_goal_authority,
                self._claim,
                goal_spec=self._goal_spec,
                provider_name=ctx.model_name or "",
            )
            if not ok:
                return MiddlewareDecision(
                    allow=False,
                    reason=reason or "PERSISTENT_GOAL_AUTHORITY_DENIED",
                    middleware_name=self.name,
                )
        return MiddlewareDecision(allow=True, middleware_name=self.name)


class RuntimeWorker:
    def __init__(
        self,
        db: Database,
        runtime: DeepAgentsRuntime,
        *,
        worker_id: str,
        concurrency: int = 2,
        lease_s: float = 30.0,
        poll_s: float = 0.5,
        governor: ResourceGovernor | None = None,
        privacy_storage_root: Path | None = None,
    ) -> None:
        self.db, self.runtime, self.worker_id = db, runtime, worker_id
        self.queue = QueuePort(db)
        self.sem = asyncio.Semaphore(concurrency)
        self.lease_s, self.poll_s = lease_s, poll_s
        self.governor = governor or ResourceGovernor()
        self.inflight: set[asyncio.Task[Any]] = set()
        self.recycle_reason: str | None = None
        self._run_learning_pins: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.middleware_chain = MiddlewareChain(
            [
                RunFenceMiddleware(),
                PolicyGuardMiddleware(),
                ResourceGovernorMiddleware(),
                BudgetGuardMiddleware(),
                ApprovalGuardMiddleware(),
            ]
        )
        self.subagent_coordinator = SubagentCoordinator(
            parent_allowed_tools=frozenset(PROFILE_TOOLS.get("default", ())),
            limits=SubagentLimits.from_host_profile(governor=self.governor),
            governor=self.governor,
        )
        self._goal_reconcile_interval_s = 15.0
        self._next_goal_reconcile_mono = 0.0
        self._privacy_maintenance_interval_s = float(os.environ.get("AIAGENT_PRIVACY_MAINTENANCE_INTERVAL_S", "60"))
        self._next_privacy_maintenance_mono = 0.0
        from aiagent_core.privacy_storage import resolve_privacy_storage_root

        self._privacy_blob_root: Path | None = resolve_privacy_storage_root(
            profile=config.profile(),
            fallback_blob_root=privacy_storage_root,
        )

    async def _maybe_reconcile_goals(self, *, force: bool = False) -> int:
        import time

        now_m = time.monotonic()
        if not force and now_m < self._next_goal_reconcile_mono:
            return 0
        self._next_goal_reconcile_mono = now_m + self._goal_reconcile_interval_s
        try:
            return await asyncio.to_thread(self.reconcile_pending_goal_settlements)
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "periodic goal reconciliation failed",
                worker=self.worker_id,
                exc=type(exc).__name__,
            )
            return 0

    @property
    def privacy_storage_root(self) -> Path | None:
        return self._privacy_blob_root

    def run_scheduled_privacy_maintenance(
        self,
        *,
        blob_root: Path | None = None,
        batch_limit: int = 500,
        max_items: int = 20,
        now: datetime | None = None,
    ) -> dict[str, int]:
        """Process queued/expired DSAR exports, erasures, retention GC, and expired DSAR file GC (R16-05, R17-02)."""
        from aiagent_core.privacy import PrivacyService
        from aiagent_core.privacy_storage import (
            PrivacyStorageUnconfiguredError,
            gc_expired_privacy_exports,
            is_ephemeral_temp_path,
            resolve_privacy_storage_root,
        )

        eff_profile = config.profile()
        if blob_root is not None:
            resolved_explicit = Path(blob_root).expanduser().resolve()
            if eff_profile == "production" and is_ephemeral_temp_path(resolved_explicit):
                raise PrivacyStorageUnconfiguredError(
                    f"Privacy shared storage ({blob_root!s}) points to ephemeral temporary storage, "
                    "which is prohibited in production."
                )
            effective_root: Path | None = resolved_explicit
        else:
            effective_root = self._privacy_blob_root
            if effective_root is None:
                effective_root = resolve_privacy_storage_root(profile=eff_profile)

        if eff_profile == "production" and effective_root is None:
            raise PrivacyStorageUnconfiguredError(
                "Privacy shared storage directory is not configured in production; "
                "set AIAGENT_PRIVACY_STORAGE_DIR (or AIAGENT_MULTIMODAL_BLOB_DIR / AIAGENT_BLOB_DIR) "
                "to a persistent shared non-/tmp mount."
            )

        svc = PrivacyService(self.db)
        summary = svc.run_scheduled_maintenance(
            worker_id=self.worker_id,
            blob_root=effective_root,
            resource_governor=self.governor,
            batch_limit=batch_limit,
            max_items=max_items,
            now=now,
        )
        gc_stats = gc_expired_privacy_exports(self.db, effective_root, now=now)
        summary["expiredArtifactsDeleted"] = gc_stats["filesDeleted"]
        summary["expiredJobsCollected"] = gc_stats["jobsUpdated"]
        summary["errors"] = int(summary.get("errors", 0)) + int(gc_stats.get("errors", 0))
        return summary

    async def _maybe_run_privacy_maintenance(self, *, force: bool = False) -> dict[str, int]:
        import time

        now_m = time.monotonic()
        if not force and now_m < self._next_privacy_maintenance_mono:
            return {"dsarProcessed": 0, "erasureResumed": 0, "retentionGcRuns": 0, "errors": 0}
        self._next_privacy_maintenance_mono = now_m + self._privacy_maintenance_interval_s
        try:
            return await asyncio.to_thread(self.run_scheduled_privacy_maintenance)
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "periodic privacy maintenance failed",
                worker=self.worker_id,
                exc=type(exc).__name__,
            )
            return {"dsarProcessed": 0, "erasureResumed": 0, "retentionGcRuns": 0, "errors": 1}

    # ------------------------------------------------------------------ main loop
    async def run(self, stopping: asyncio.Event, *, max_jobs: int | None = None, idle_exit: bool = False) -> int:
        done = 0
        await self._maybe_reconcile_goals(force=True)
        await self._maybe_run_privacy_maintenance(force=True)
        while not stopping.is_set():
            await self._maybe_reconcile_goals(force=False)
            await self._maybe_run_privacy_maintenance(force=False)
            recycle, reason = self.governor.should_recycle()
            if recycle:
                self.recycle_reason = reason
                self.governor.mark_recycle()
                log(logger, logging.WARNING, "worker safe recycle initiated", worker=self.worker_id, reason=reason)
                break
            admit = config.check_untrusted_admission_allowed("runtime_worker")
            if not admit.allowed:
                if idle_exit and not self.inflight:
                    break
                log(
                    logger,
                    logging.WARNING,
                    "worker dequeue paused: attestation denied",
                    worker=self.worker_id,
                    reason=admit.revoked_reason or admit.failure_reason,
                    phase=admit.canonical_phase,
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stopping.wait(), timeout=self.poll_s)
                continue
            can_claim, claim_reason = self.governor.can_claim()
            if not can_claim:
                if idle_exit and not self.inflight:
                    break
                log(logger, logging.WARNING, "worker claim paused", worker=self.worker_id, reason=claim_reason)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stopping.wait(), timeout=self.poll_s)
                continue
            await self.sem.acquire()
            job = await asyncio.to_thread(self.queue.dequeue, "run", self.worker_id)
            if job is None:
                self.sem.release()
                if idle_exit and not self.inflight:
                    break
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stopping.wait(), timeout=self.poll_s)
                continue
            t = asyncio.create_task(self._guarded(job))
            self.inflight.add(t)
            t.add_done_callback(self.inflight.discard)
            done += 1
            if max_jobs is not None and done >= max_jobs:
                break
        if self.inflight:
            await asyncio.wait(self.inflight)
        return done

    async def drain(self, deadline_s: float) -> None:
        """Graceful shutdown: in-flight segments get `deadline_s`; then they are cancelled. A cancelled segment's
        claim simply expires (gateways refuse its stale fence) and the job is redelivered."""
        if not self.inflight:
            return
        _, pending = await asyncio.wait(self.inflight, timeout=deadline_s)
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.wait(pending, timeout=5)

    async def _guarded(self, job: Job) -> None:
        try:
            await self.handle(job)
        except Exception as e:
            log(logger, logging.ERROR, "job failed", job=job.id, exc=type(e).__name__)
            await asyncio.to_thread(self.queue.nack, job, "WORKER_ERROR")
        finally:
            self.sem.release()
            remaining = max(0, len(self.inflight) - 1)
            self.governor.record_job_completed(inflight_jobs=remaining)

    # ------------------------------------------------------------------ one job
    async def handle(self, job: Job) -> str:
        job_kind = getattr(job, "queue", "run")
        with core_telemetry.with_restored_trace_context(
            job.payload,
            "worker.handle_job",
            kind="CONSUMER",
            tracer_name="aiagent.worker",
            attributes={"worker.job_kind": job_kind},
        ) as job_span:
            try:
                result = await self._handle_job(job)
            except BaseException:
                core_metrics.record_worker_job(job_kind, "error")
                raise
            job_span.set_attribute("worker.result", result)
            core_metrics.record_worker_job(job_kind, result.lower())
            return result

    async def _handle_job(self, job: Job) -> str:
        try:
            if isinstance(job.payload, dict) and core_telemetry.TRACE_PAYLOAD_KEY in job.payload:
                p = RunJobPointerV1.model_validate(
                    {k: v for k, v in job.payload.items() if k != core_telemetry.TRACE_PAYLOAD_KEY}
                )
            else:
                p = job.pointer()
        except ValidationError:
            await asyncio.to_thread(self.queue.nack, job, "POISON_PAYLOAD", retryable=False)
            return "POISON"
        if p.tenant_id != job.tenant_id:
            await asyncio.to_thread(self.queue.nack, job, "POINTER_TENANT_MISMATCH", retryable=False)
            return "POISON"
        stale = await asyncio.to_thread(self._stale_reason, p)
        if stale is not None:
            await asyncio.to_thread(self.queue.ack, job, stale)
            return stale
        try:
            claim = await asyncio.to_thread(
                control.claim_run,
                self.db,
                p.tenant_id,
                p.run_id,
                self.worker_id,
                lease_s=self.lease_s,
                expected_incarnation=p.restore_incarnation,
            )
        except (control.RunTerminal, control.TenantMismatch, control.RestoreFenced) as e:
            await asyncio.to_thread(self.queue.ack, job, f"STALE_{e.code}")
            return f"STALE_{e.code}"
        except control.ScopeRevoked:
            state = await asyncio.to_thread(control.settle_stopped, self.db, p.tenant_id, p.run_id, revoked=True)
            if state == "SCOPE_RESTORED":
                await asyncio.to_thread(self.queue.nack, job, "SCOPE_RESTORED")
            else:
                await asyncio.to_thread(self.queue.ack, job, "SCOPE_REVOKED")
            return state
        except control.NotClaimable as e:
            if str(e) in ("paused", "cancelling"):
                state = await asyncio.to_thread(control.settle_stopped, self.db, p.tenant_id, p.run_id, revoked=False)
                if state == "PAUSE_CLEARED":
                    await asyncio.to_thread(self.queue.nack, job, "PAUSE_CLEARED")
                else:
                    await asyncio.to_thread(self.queue.ack, job, state)
                return state
            if str(e) in ("PAUSED", "WAITING_RECONCILIATION"):
                # This delivery has no runnable segment. Resume/reconciliation
                # is owned by a future command; retrying would only fill the DLQ.
                await asyncio.to_thread(self.queue.ack, job, str(e))
                return str(e)
            await asyncio.to_thread(self.queue.nack, job, e.code)
            return e.code
        except control.AttestationRevoked as e:
            await asyncio.to_thread(self.queue.nack, job, e.code, min_delay_s=5.0)
            return e.code
        except control.FencedOut as e:
            await asyncio.to_thread(self.queue.nack, job, e.code)
            return e.code
        fault("worker_after_claim")
        try:
            run_lease = self.governor.admit(
                "run",
                owner_key=claim.owner_user_id,
                task_id=claim.task_id,
                run_id=claim.run_id,
                lease_epoch=claim.lease_epoch,
            )
            core_metrics.record_resource_admission("allow")
        except ResourceExhaustedError as exc:
            core_metrics.record_resource_admission("deny")
            await asyncio.to_thread(control.release, self.db, claim)
            await asyncio.to_thread(self.queue.nack, job, "RESOURCE_EXHAUSTED", min_delay_s=float(exc.retry_after_s))
            return "RESOURCE_EXHAUSTED"
        attestation_revoked = False
        try:
            profile = await asyncio.to_thread(self._profile, claim)

            def _deny_outcome(dec: Any, default_detail: str) -> SegmentOutcome:
                mw_name = str(getattr(dec, "middleware_name", "") or "")
                detail = str(getattr(dec, "reason", "") or "")[:60] or default_detail
                if mw_name == "budget_guard":
                    return SegmentOutcome("BUDGET", detail=detail)
                if mw_name == "run_fence":
                    return SegmentOutcome("FENCEDOUT", detail=detail)
                return SegmentOutcome("ERROR", detail=detail)

            async def _exec_segment() -> SegmentOutcome:
                await asyncio.to_thread(control.mark_running, self.db, claim)
                run_budget_micro, run_spent_micro, goal_spec = await asyncio.to_thread(
                    self._load_run_budget_and_goal, claim
                )
                pg_ok, pg_reason = await asyncio.to_thread(
                    self._verify_persistent_goal_authority, claim, goal_spec=goal_spec
                )
                if not pg_ok:
                    pg_code = (pg_reason or "PERSISTENT_GOAL_AUTHORITY_DENIED")[:60]
                    if pg_code == "PERSISTENT_GOAL_CANCELLED":
                        return SegmentOutcome("CANCELLED", detail=pg_code)
                    if pg_code == "PERSISTENT_GOAL_PAUSED":
                        return SegmentOutcome("PAUSED", detail=pg_code)
                    return SegmentOutcome("REVOKED", detail=pg_code)
                from aiagent_domain.tools import INTERNAL_TOOLS, get_tool_registry

                reg_profile_tools = frozenset(
                    m.tool_key for m in get_tool_registry().discover(profile=profile, include_revoked=False)
                )
                base_allowed = (
                    reg_profile_tools
                    | frozenset(INTERNAL_TOOLS)
                    | frozenset({"task", "ingest_file_readonly", "generate_artifact", "run_sandbox_pipeline"})
                )
                if goal_spec is not None and goal_spec.allowed_tools is not None:
                    allowed_tools = base_allowed & goal_spec.allowed_tools
                else:
                    allowed_tools = base_allowed
                forbidden_tools = (
                    (goal_spec.forbidden_tools | goal_spec.forbidden_actions) if goal_spec is not None else frozenset()
                )

                # R16-03 & R16-04: Load authoritative task workspace & build per-run isolated MiddlewareChain
                task_meta = await asyncio.to_thread(self._load_task_scope_metadata, claim)
                task_ws_id: str | None = task_meta.get("workspace_id")
                base_run_chain = self._build_run_middleware_chain(
                    tenant_id=claim.tenant_id,
                    workspace_id=task_ws_id,
                )
                run_chain = MiddlewareChain(
                    [
                        *list(getattr(base_run_chain, "_middlewares", ())),
                        _PersistentGoalAuthorityMiddleware(self, claim, goal_spec),
                    ]
                )

                # R16-03 (B-03/B-10): Resolve active approved skill & typed feedback on normal runtime path
                hard_constraints_tuple: tuple[str, ...] = ()
                if goal_spec is not None:
                    hard_constraints_tuple = tuple(
                        sorted(f"forbid:{t}" for t in (goal_spec.forbidden_tools | goal_spec.forbidden_actions))
                    )
                learning_ctx: dict[str, Any] = {"active_skill": None, "effective_feedback": {}}
                if task_ws_id is not None:
                    learning_ctx = await asyncio.to_thread(
                        self.resolve_runtime_learning_context,
                        tenant_id=claim.tenant_id,
                        owner_user_id=claim.owner_user_id,
                        workspace_id=task_ws_id,
                        task_id=claim.task_id,
                        profile_name=profile,
                        project_id=task_meta.get("project_id"),
                        watch_id=task_meta.get("watch_id"),
                        hard_constraints=hard_constraints_tuple,
                        run_id=claim.run_id,
                    )

                def _mk_mw_ctx(phase: MiddlewarePhase, *, error: str | None = None) -> MiddlewareContext:
                    pressure_ok = bool(self.governor.can_claim()[0])
                    return MiddlewareContext(
                        run_id=claim.run_id,
                        tenant_id=claim.tenant_id,
                        workspace_id=task_ws_id,
                        phase=phase,
                        goal_revision=claim.goal_revision,
                        lease_epoch=claim.lease_epoch,
                        spent_micro_usd=run_spent_micro,
                        budget_micro_usd=run_budget_micro,
                        allowed_tools=allowed_tools,
                        forbidden_tools=forbidden_tools,
                        error=error,
                        resource_pressure_ok=pressure_ok,
                    )

                if str(job.payload.get("kind") or "") == "run.resume":
                    res_dec = await run_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_RESUME))
                    if not res_dec.allow:
                        return _deny_outcome(res_dec, "RESUME_BLOCKED")

                mw_decision = await run_chain.run(_mk_mw_ctx(MiddlewarePhase.BEFORE_PLAN))
                if not mw_decision.allow:
                    return _deny_outcome(mw_decision, "MIDDLEWARE_BLOCKED")

                # R16-05 (B-06): Execute enabled Agent Recipe DAG when job payload specifies recipe_id
                if job.payload.get("recipe_id") and task_ws_id is not None:
                    return await self._execute_recipe_job_segment(
                        claim=claim,
                        workspace_id=task_ws_id,
                        payload=job.payload,
                        run_chain=run_chain,
                        mk_mw_ctx=_mk_mw_ctx,
                    )

                exec_plan = await asyncio.to_thread(self._build_or_load_execution_plan, claim, goal_spec)

                after_plan_dec = await run_chain.run(_mk_mw_ctx(MiddlewarePhase.AFTER_PLAN))
                if not after_plan_dec.allow:
                    return _deny_outcome(after_plan_dec, "PLAN_BLOCKED")

                run_loop_guard = (
                    exec_plan.loop_guard
                    if exec_plan is not None
                    else ExplorationLoopGuard(
                        max_repeats=goal_spec.max_identical_actions if goal_spec is not None else 3
                    )
                )
                seg_out = SegmentOutcome("CANCELLED")
                streamed_chunks = 0

                def _on_delta(delta: str) -> None:
                    nonlocal streamed_chunks
                    if delta:
                        streamed_chunks += 1

                sig = inspect.signature(self.runtime.run_segment)
                has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                run_kwargs: dict[str, Any] = {}
                if has_varkw or "on_delta" in sig.parameters:
                    run_kwargs["on_delta"] = _on_delta
                if has_varkw or "goal_spec" in sig.parameters:
                    run_kwargs["goal_spec"] = goal_spec
                if has_varkw or "execution_plan" in sig.parameters:
                    run_kwargs["execution_plan"] = exec_plan
                if has_varkw or "middleware_chain" in sig.parameters:
                    run_kwargs["middleware_chain"] = run_chain
                if has_varkw or "learning_context" in sig.parameters:
                    run_kwargs["learning_context"] = learning_ctx
                if has_varkw or "loop_guard" in sig.parameters:
                    run_kwargs["loop_guard"] = run_loop_guard
                if has_varkw or "subagent_coordinator" in sig.parameters:
                    run_kwargs["subagent_coordinator"] = self.subagent_coordinator
                if has_varkw or "budget_micro_usd" in sig.parameters:
                    run_kwargs["budget_micro_usd"] = run_budget_micro
                if has_varkw or "spent_micro_usd" in sig.parameters:
                    run_kwargs["spent_micro_usd"] = run_spent_micro
                if has_varkw or "refresh_live_state" in sig.parameters:
                    run_kwargs["refresh_live_state"] = lambda: self._refresh_live_middleware_state(claim)

                for _ in range(MAX_REBUILDS + 1):
                    with core_telemetry.start_span(
                        "worker.run_segment",
                        kind="INTERNAL",
                        tracer_name="aiagent.worker",
                        attributes={"worker.profile": profile},
                    ) as seg_span:
                        seg_out = await self.runtime.run_segment(claim, profile, **run_kwargs)
                        seg_span.set_attribute("worker.outcome", seg_out.status)
                    if seg_out.status != "REBUILD":
                        break
                    log(logger, logging.WARNING, "rebuild from HEAD", run=claim.run_id, detail=seg_out.detail)

                if exec_plan is not None:
                    try:
                        await asyncio.to_thread(
                            save_execution_plan,
                            self.db,
                            claim.tenant_id,
                            claim.task_id,
                            claim.run_id,
                            claim.goal_revision,
                            exec_plan,
                            replan_reason=f"segment:{seg_out.status.lower()}",
                            expected_lease_epoch=claim.lease_epoch,
                        )
                    except PlanConcurrencyError as cas_exc:
                        log(logger, logging.WARNING, "execution plan CAS conflict", run=claim.run_id, err=str(cas_exc))
                        return SegmentOutcome("FENCEDOUT", detail="PLAN_CAS_CONFLICT")
                if seg_out.status == "FINAL":
                    fin_dec = await run_chain.run(_mk_mw_ctx(MiddlewarePhase.BEFORE_FINALIZATION))
                    if not fin_dec.allow:
                        return _deny_outcome(fin_dec, "FINALIZATION_BLOCKED")
                    ver_dec = await run_chain.run(_mk_mw_ctx(MiddlewarePhase.BEFORE_VERIFY))
                    if not ver_dec.allow:
                        return SegmentOutcome("ERROR", detail=ver_dec.reason[:60] or "VERIFY_BLOCKED")
                elif seg_out.status == "CANCELLED":
                    await run_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_CANCEL))
                elif seg_out.status == "PAUSED":
                    await run_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_PAUSE))
                elif seg_out.status == "ERROR":
                    await run_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_ERROR, error=seg_out.detail))
                return seg_out

            segment_task = asyncio.create_task(_exec_segment())
            hb = asyncio.create_task(self._heartbeat(claim, job, segment_task=segment_task))
            try:
                try:
                    outcome = await segment_task
                except control.Cancelled:
                    outcome = SegmentOutcome("CANCELLED")
                except control.Paused:
                    outcome = SegmentOutcome("PAUSED")
                except control.ScopeRevoked:
                    outcome = SegmentOutcome("REVOKED", detail="SCOPE_REVOKED")
                except control.AttestationRevoked:
                    attestation_revoked = True
                    outcome = SegmentOutcome("ERROR", detail="ATTESTATION_REVOKED")
                except asyncio.CancelledError:
                    if not config.check_untrusted_admission_allowed("runtime_worker").allowed:
                        attestation_revoked = True
                        outcome = SegmentOutcome("ERROR", detail="ATTESTATION_REVOKED")
                    else:
                        raise
            finally:
                hb.cancel()
                with contextlib.suppress(BaseException):
                    await hb
        finally:
            self.governor.release(run_lease, run_id=claim.run_id, lease_epoch=claim.lease_epoch)
        if not attestation_revoked and not config.check_untrusted_admission_allowed("runtime_worker").allowed:
            attestation_revoked = True
        if attestation_revoked:
            await asyncio.to_thread(control.release, self.db, claim)
            await asyncio.to_thread(self.queue.nack, job, "ATTESTATION_REVOKED", min_delay_s=5.0)
            return "ATTESTATION_REVOKED"
        last_attempt = job.attempts >= job.max_attempts
        result = await asyncio.to_thread(self._finish, claim, outcome, last_attempt)
        fault("worker_before_ack")
        if result == "RETRY":
            code = "".join(ch if ch.isalnum() else "_" for ch in (outcome.detail or "SEGMENT_ERROR").upper())[:60]
            await asyncio.to_thread(
                self.queue.nack, job, code, min_delay_s=5.0 if outcome.detail == "GATEWAY_UNAVAILABLE" else 0.0
            )
        else:
            await asyncio.to_thread(self.queue.ack, job, result)
        log(
            logger,
            logging.INFO,
            "segment done",
            run=claim.run_id,
            outcome=outcome.status,
            result=result,
            detail=outcome.detail,
        )
        return result

    def _load_task_scope_metadata(self, claim: control.Claim) -> dict[str, Any]:
        """Load authoritative workspace_id and optional project_id/watch_id for a task from DB."""
        try:
            with self.db.tx(claim.tenant_id) as conn:
                row = conn.execute(
                    "SELECT workspace_id::text AS workspace_id FROM agent.tasks "
                    "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if row is None:
                    return {}
                ws_id = str(row["workspace_id"]) if row.get("workspace_id") else None
                project_id: str | None = None
                watch_id: str | None = None
                try:
                    with conn.transaction():
                        pg_row = conn.execute(
                            "SELECT id::text AS goal_id FROM agent.persistent_goals "
                            "WHERE tenant_id = %s::uuid AND active_task_id = %s "
                            "LIMIT 1",
                            (claim.tenant_id, claim.task_id),
                        ).fetchone()
                        if pg_row and pg_row.get("goal_id"):
                            project_id = str(pg_row["goal_id"])
                except Exception:
                    pass
                return {
                    "workspace_id": ws_id,
                    "project_id": project_id,
                    "watch_id": watch_id,
                }
        except Exception:
            return {}

    def _build_run_middleware_chain(
        self,
        *,
        tenant_id: str,
        workspace_id: str | None,
        handler_resolver: Any | None = None,
    ) -> MiddlewareChain:
        """Clone base mandatory middlewares into a per-run isolated chain and restore only this workspace's hooks (R16-04)."""
        from .middleware import _HookMiddlewareAdapter

        base_mws = [m for m in self.middleware_chain._middlewares if not isinstance(m, _HookMiddlewareAdapter)]
        run_chain = MiddlewareChain(base_mws)
        if workspace_id is not None:
            try:
                from aiagent_skills.plugin_lifecycle import DEFAULT_PLUGIN_RUNTIME_BINDER

                DEFAULT_PLUGIN_RUNTIME_BINDER.sync_workspace_plugins(
                    self.db, tenant_id=tenant_id, workspace_id=workspace_id
                )
            except Exception as exc:
                log(logger, logging.WARNING, "workspace plugin sync skipped", exc=type(exc).__name__)
            self.restore_workspace_hooks(
                tenant_id=tenant_id,
                workspace_id=workspace_id,
                handler_resolver=handler_resolver,
                chain=run_chain,
            )
        return run_chain

    def restore_workspace_hooks(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        handler_resolver: Any | None = None,
        chain: MiddlewareChain | None = None,
    ) -> list[str]:
        """Restore persisted CAMP-B runtime hooks from PG using the trusted handler resolver (R16-04 / B-04).

        Never substitutes an allow=True audit-only stub for unknown handlers: unresolved handlers
        return None so fail-closed hooks deny execution.
        """
        try:
            from aiagent_skills.hooks_lifecycle import (
                DEFAULT_TRUSTED_HOOK_HANDLERS,
                restore_hooks_into_chain,
            )
        except ImportError:
            return []
        resolver = handler_resolver if handler_resolver is not None else DEFAULT_TRUSTED_HOOK_HANDLERS.resolve
        target_chain = chain if chain is not None else self.middleware_chain
        regs = restore_hooks_into_chain(
            self.db,
            target_chain,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            handler_resolver=resolver,
        )
        return [reg.hook_id for reg in regs]

    async def execute_enabled_recipe(
        self,
        *,
        claim: control.Claim,
        workspace_id: str,
        recipe_id: str,
        recipe_version: int,
        inputs: dict[str, Any],
        step_gateway: Any,
        approved_steps: frozenset[str] = frozenset(),
        recipe_run_id: str | None = None,
    ) -> Any:
        """Execute or resume an enabled Agent Recipe DAG through the Worker's canonical RunFence & DB (R16-05 / B-06)."""
        from aiagent_skills.recipes import PostgresRecipeStore, RecipeExecutor, RunFenceState

        store = PostgresRecipeStore(self.db)
        executor = RecipeExecutor(store, step_gateway=step_gateway)

        async def _fence_checker() -> RunFenceState:
            with self.db.tx(claim.tenant_id) as conn:
                row = conn.execute(
                    "SELECT r.status_code, r.lease_epoch, r.cancel_requested, r.pause_requested, t.goal_revision "
                    "FROM agent.runs r JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id "
                    "WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid",
                    (claim.tenant_id, claim.run_id),
                ).fetchone()
            if row is None:
                return RunFenceState(goal_revision=-1, lease_epoch=-1, cancelled=True, paused=False)
            st = str(row["status_code"] or "")
            is_cancelled = bool(row["cancel_requested"]) or st in ("CANCELLED", "FAILED", "SUCCEEDED", "REVOKED")
            is_paused = bool(row.get("pause_requested", False)) or st == "PAUSED"
            return RunFenceState(
                goal_revision=int(row["goal_revision"]),
                lease_epoch=int(row["lease_epoch"]),
                cancelled=is_cancelled,
                paused=is_paused,
            )

        if recipe_run_id:
            return await executor.resume(
                tenant_id=claim.tenant_id,
                recipe_run_id=recipe_run_id,
                fence_checker=_fence_checker,
                approved_steps=approved_steps,
                workspace_id=workspace_id,
                run_id=claim.run_id,
            )
        return await executor.execute(
            tenant_id=claim.tenant_id,
            recipe_id=recipe_id,
            recipe_version=recipe_version,
            owner_user_id=claim.owner_user_id,
            workspace_id=workspace_id,
            task_id=claim.task_id,
            run_id=claim.run_id,
            goal_revision=claim.goal_revision,
            lease_epoch=claim.lease_epoch,
            inputs=inputs,
            fence_checker=_fence_checker,
            approved_steps=approved_steps,
        )

    @staticmethod
    def _resolve_recipe_step_args(args_template: dict[str, Any], step_context: dict[str, Any]) -> dict[str, Any]:
        """Resolve ${inputs.<k>} and ${steps.<sid>.output.<k>} placeholders deterministically (R17-01)."""
        raw_inputs = step_context.get("inputs")
        inputs: dict[str, Any] = raw_inputs if isinstance(raw_inputs, dict) else {}
        raw_step_outputs = step_context.get("prior_outputs") or step_context.get("step_outputs")
        step_outputs: dict[str, Any] = raw_step_outputs if isinstance(raw_step_outputs, dict) else {}

        def _subst(val: Any) -> Any:
            if isinstance(val, str) and val.startswith("${") and val.endswith("}"):
                expr = val[2:-1].strip()
                if expr.startswith("inputs."):
                    key = expr[len("inputs.") :]
                    return inputs.get(key, val)
                if expr.startswith("steps."):
                    parts = expr.split(".")
                    if len(parts) >= 4 and parts[2] == "output":
                        cur_v: Any = step_outputs.get(parts[1])
                        for seg in parts[3:]:
                            if isinstance(cur_v, dict) and seg in cur_v:
                                cur_v = cur_v[seg]
                            else:
                                return val
                        return cur_v
                return val
            if isinstance(val, dict):
                return {k: _subst(v) for k, v in val.items()}
            if isinstance(val, list):
                return [_subst(v) for v in val]
            return val

        return {k: _subst(v) for k, v in args_template.items()}

    def _load_db_approved_recipe_steps(self, claim: control.Claim, recipe_id: str) -> frozenset[str]:
        """Load step approvals authoritatively from DB tool_intents + approval_records (never trust job payload; R17-01 / B-P1-1)."""
        approved: set[str] = set()
        try:
            with self.db.tx(claim.tenant_id) as conn:
                rows = conn.execute(
                    "SELECT i.invocation_key "
                    "FROM agent.tool_intents i "
                    "LEFT JOIN agent.approval_records a "
                    "  ON a.tenant_id = i.tenant_id AND a.tool_intent_id = i.id "
                    "WHERE i.tenant_id = %s::uuid AND i.run_id = %s::uuid AND i.goal_revision = %s "
                    "  AND (i.status_code IN ('DONE', 'CONFIRMED') "
                    "       OR (a.decision_code = 'APPROVED' AND a.goal_revision = %s "
                    "           AND (a.expires_at IS NULL OR a.expires_at > now())))",
                    (claim.tenant_id, claim.run_id, claim.goal_revision, claim.goal_revision),
                ).fetchall()
                prefix = f"recipe__{recipe_id}__"
                for r in rows:
                    inv_key = str(r["invocation_key"] or "")
                    if inv_key.startswith(prefix):
                        approved.add(inv_key[len(prefix) :].split("__", 1)[0])
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "failed to load DB approved recipe steps",
                run=claim.run_id,
                recipe=recipe_id,
                exc=type(exc).__name__,
            )
        return frozenset(approved)

    async def _execute_recipe_job_segment(
        self,
        *,
        claim: control.Claim,
        workspace_id: str,
        payload: dict[str, Any],
        run_chain: MiddlewareChain,
        mk_mw_ctx: Any,
    ) -> SegmentOutcome:
        """Run an enabled recipe DAG job inside _exec_segment via canonical ToolGateway + MiddlewareChain + RunFence (R17-01 / B16-01)."""
        recipe_id = str(payload["recipe_id"])
        recipe_version = int(payload.get("recipe_version", 1))
        recipe_inputs = dict(payload.get("recipe_inputs") or {})
        # R17-01 (B16-01): Never authorize approved_steps from untrusted job payload; query DB approvals only.
        approved_steps = self._load_db_approved_recipe_steps(claim, recipe_id)
        recipe_run_id = str(payload["recipe_run_id"]) if payload.get("recipe_run_id") else None

        from aiagent_domain.tools import get_tool_registry
        from aiagent_skills.recipes import StepExecutionOutcome

        async def _gateway_adapter(step: Any, step_context: dict[str, Any]) -> StepExecutionOutcome:
            raw_tpl = dict(step.args_template) if isinstance(getattr(step, "args_template", None), dict) else {}
            resolved_args = self._resolve_recipe_step_args(raw_tpl, step_context)
            pre_dec = await run_chain.run(
                MiddlewareContext(
                    run_id=claim.run_id,
                    tenant_id=claim.tenant_id,
                    workspace_id=workspace_id,
                    phase=MiddlewarePhase.BEFORE_TOOL,
                    tool_name=step.tool_name,
                    tool_args=resolved_args,
                    goal_revision=claim.goal_revision,
                    lease_epoch=claim.lease_epoch,
                )
            )
            if not pre_dec.allow:
                return StepExecutionOutcome(
                    status="failed",
                    error=f"hook_blocked:{pre_dec.reason}",
                )

            # 1. Preferred canonical path: submit through real CAMP-A ToolGateway (RPC or direct)
            tool_rpc = getattr(getattr(self.runtime, "gws", None), "tool", None)
            direct_gw = getattr(self, "tool_gateway", None) or getattr(self.runtime, "tool_gateway", None)
            runner_gw = getattr(self.runtime, "execute_recipe_tool", None)
            tc_id = f"recipe__{recipe_id}__{step.step_id}__g{claim.goal_revision}"[:64]

            if tool_rpc is not None and callable(getattr(tool_rpc, "call", None)):
                try:
                    gw_out = await tool_rpc.call(
                        "tool.submit",
                        {
                            "claim": claim.to_wire(),
                            "toolCallId": tc_id,
                            "tool": step.tool_name,
                            "args": resolved_args,
                        },
                    )
                except Exception as exc:
                    return StepExecutionOutcome(status="failed", error=f"tool_gateway_error:{type(exc).__name__}:{exc}")
                st = str(gw_out.get("status") or "FAILED").upper()
                res_body = dict(gw_out.get("result") or {}) if isinstance(gw_out.get("result"), dict) else {}
                if st in ("DONE", "CONFIRMED"):
                    outcome = StepExecutionOutcome(
                        status="ok",
                        output=res_body,
                        cost_micro_usd=max(0, int(res_body.get("cost_micro_usd", 0))),
                        evidence_ref=str(gw_out.get("intentId") or tc_id),
                    )
                elif st == "PENDING_APPROVAL":
                    outcome = StepExecutionOutcome(
                        status="awaiting_approval",
                        output=res_body,
                        approval_request_id=str(gw_out.get("approvalId") or ""),
                    )
                elif st == "UNKNOWN":
                    outcome = StepExecutionOutcome(status="unknown_effect", output=res_body, error="unknown_effect")
                else:
                    outcome = StepExecutionOutcome(
                        status="failed",
                        output=res_body,
                        error=str(res_body.get("error") or f"tool_gateway_{st.lower()}"),
                    )
            elif direct_gw is not None and callable(getattr(direct_gw, "submit", None)):
                try:
                    gw_out = await direct_gw.submit(claim, tc_id, step.tool_name, resolved_args)
                except Exception as exc:
                    return StepExecutionOutcome(status="failed", error=f"tool_gateway_error:{type(exc).__name__}:{exc}")
                st = str(gw_out.get("status") or "FAILED").upper()
                res_body = dict(gw_out.get("result") or {}) if isinstance(gw_out.get("result"), dict) else {}
                if st in ("DONE", "CONFIRMED"):
                    outcome = StepExecutionOutcome(
                        status="ok",
                        output=res_body,
                        cost_micro_usd=max(0, int(res_body.get("cost_micro_usd", 0))),
                        evidence_ref=str(gw_out.get("intentId") or tc_id),
                    )
                elif st == "PENDING_APPROVAL":
                    outcome = StepExecutionOutcome(
                        status="awaiting_approval",
                        output=res_body,
                        approval_request_id=str(gw_out.get("approvalId") or ""),
                    )
                elif st == "UNKNOWN":
                    outcome = StepExecutionOutcome(status="unknown_effect", output=res_body, error="unknown_effect")
                else:
                    outcome = StepExecutionOutcome(
                        status="failed",
                        output=res_body,
                        error=str(res_body.get("error") or f"tool_gateway_{st.lower()}"),
                    )
            elif callable(runner_gw):
                reg_manifest = get_tool_registry().resolve(step.tool_name, include_revoked=False)
                if reg_manifest is None:
                    return StepExecutionOutcome(
                        status="failed",
                        error=f"tool_unregistered_or_revoked:{step.tool_name}",
                    )
                raw_out = await runner_gw(step, {**step_context, "resolved_args": resolved_args})
                if isinstance(raw_out, StepExecutionOutcome):
                    outcome = raw_out
                else:
                    out_dict = dict(raw_out) if isinstance(raw_out, dict) else {"result": raw_out}
                    status_str = str(out_dict.get("status") or ("ok" if out_dict.get("ok", True) else "failed"))
                    outcome = StepExecutionOutcome(
                        status=status_str,
                        output=out_dict,
                        cost_micro_usd=max(0, int(out_dict.get("cost_micro_usd", 0))),
                        evidence_ref=out_dict.get("evidence_ref"),
                        error=out_dict.get("error"),
                        approval_request_id=out_dict.get("approval_request_id"),
                    )
            else:
                # R17-01 (B16-01): Strict fail-closed when no real ToolGateway or executor is attached.
                # NEVER return a simulated status="ok" based on ToolRegistry membership alone.
                return StepExecutionOutcome(
                    status="failed",
                    error=f"tool_executor_unavailable:{step.tool_name}",
                )

            await run_chain.run(
                MiddlewareContext(
                    run_id=claim.run_id,
                    tenant_id=claim.tenant_id,
                    workspace_id=workspace_id,
                    phase=MiddlewarePhase.AFTER_TOOL,
                    tool_name=step.tool_name,
                    tool_args=resolved_args,
                    tool_result=outcome.output,
                    goal_revision=claim.goal_revision,
                    lease_epoch=claim.lease_epoch,
                )
            )
            return outcome

        run_rec = await self.execute_enabled_recipe(
            claim=claim,
            workspace_id=workspace_id,
            recipe_id=recipe_id,
            recipe_version=recipe_version,
            inputs=recipe_inputs,
            step_gateway=_gateway_adapter,
            approved_steps=approved_steps,
            recipe_run_id=recipe_run_id,
        )
        if run_rec.status == "succeeded":
            return SegmentOutcome(
                "FINAL", text=json.dumps({"recipe_run_id": run_rec.recipe_run_id, "status": "succeeded"})
            )
        if run_rec.status in ("awaiting_approval", "paused"):
            return SegmentOutcome("WAITING_APPROVAL", detail=f"recipe_run:{run_rec.recipe_run_id}")
        halt_reason = (run_rec.checkpoint or {}).get("halt_reason") if isinstance(run_rec.checkpoint, dict) else None
        return SegmentOutcome("ERROR", detail=str(halt_reason or f"recipe_{run_rec.status}"))

    def _load_durable_run_pin(self, *, tenant_id: str, run_id: str) -> dict[str, Any] | None:
        """Load durable run-scoped learning pin from DB checkpoint (with bounded OrderedDict cache; R17-03)."""
        cached = self._run_learning_pins.get(run_id)
        if cached is not None and cached.get("tenant_id") == tenant_id:
            self._run_learning_pins.move_to_end(run_id)
            return cached
        try:
            with self.db.tx(tenant_id) as conn:
                row = conn.execute(
                    "SELECT tenant_id::text AS tenant_id, run_id::text AS run_id, "
                    "       owner_user_id::text AS owner_user_id, workspace_id::text AS workspace_id, "
                    "       candidate_id::text AS candidate_id, skill_name, skill_version, "
                    "       content_digest, skill_release_id::text AS skill_release_id, "
                    "       skill_installation_id::text AS skill_installation_id, "
                    "       pin_json, revoked, revocation_reason "
                    "FROM agent.run_learning_pins "
                    "WHERE tenant_id = %s::uuid AND run_id = %s::uuid",
                    (tenant_id, run_id),
                ).fetchone()
            if row is None:
                return None
            pin_data = dict(row.get("pin_json") or {}) if isinstance(row.get("pin_json"), dict) else {}
            pin_data.update(
                {
                    "tenant_id": str(row["tenant_id"]),
                    "run_id": str(row["run_id"]),
                    "owner_user_id": str(row["owner_user_id"]),
                    "workspace_id": str(row["workspace_id"]),
                    "candidate_id": row["candidate_id"],
                    "skill_name": row["skill_name"],
                    "skill_version": row["skill_version"],
                    "content_digest": row["content_digest"],
                    "skill_release_id": row["skill_release_id"],
                    "skill_installation_id": row["skill_installation_id"],
                    "revoked": bool(row["revoked"]),
                    "revocation_reason": row["revocation_reason"],
                }
            )
            self._run_learning_pins[run_id] = pin_data
            self._run_learning_pins.move_to_end(run_id)
            while len(self._run_learning_pins) > 2048:
                self._run_learning_pins.popitem(last=False)
            return pin_data
        except Exception:
            return cached if cached is not None and cached.get("tenant_id") == tenant_id else None

    def _persist_durable_run_pin(
        self,
        *,
        tenant_id: str,
        run_id: str,
        owner_user_id: str,
        workspace_id: str,
        pin_payload: dict[str, Any],
        revoked: bool = False,
        revocation_reason: str | None = None,
    ) -> None:
        """Persist run-scoped learning pin durably into agent.run_learning_pins (R17-03 / B16-03)."""
        self._run_learning_pins[run_id] = {
            **pin_payload,
            "tenant_id": tenant_id,
            "run_id": run_id,
            "owner_user_id": owner_user_id,
            "workspace_id": workspace_id,
            "revoked": revoked,
            "revocation_reason": revocation_reason,
        }
        self._run_learning_pins.move_to_end(run_id)
        while len(self._run_learning_pins) > 2048:
            self._run_learning_pins.popitem(last=False)
        try:
            with self.db.tx(tenant_id) as conn:
                conn.execute(
                    "INSERT INTO agent.run_learning_pins ("
                    "  tenant_id, run_id, owner_user_id, workspace_id, candidate_id, "
                    "  skill_name, skill_version, content_digest, skill_release_id, "
                    "  skill_installation_id, pin_json, revoked, revocation_reason"
                    ") VALUES ("
                    "  %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, "
                    "  %s, %s, %s, %s::uuid, %s::uuid, %s::jsonb, %s, %s"
                    ") ON CONFLICT (tenant_id, run_id) DO UPDATE SET "
                    "  revoked = EXCLUDED.revoked, "
                    "  revocation_reason = EXCLUDED.revocation_reason, "
                    "  pin_json = EXCLUDED.pin_json, "
                    "  updated_at = now() "
                    "WHERE agent.run_learning_pins.owner_user_id = EXCLUDED.owner_user_id "
                    "  AND agent.run_learning_pins.workspace_id = EXCLUDED.workspace_id",
                    (
                        tenant_id,
                        run_id,
                        owner_user_id,
                        workspace_id,
                        pin_payload.get("candidate_id"),
                        pin_payload.get("skill_name"),
                        pin_payload.get("skill_version"),
                        pin_payload.get("content_digest"),
                        pin_payload.get("skill_release_id"),
                        pin_payload.get("skill_installation_id"),
                        json.dumps(pin_payload, default=str),
                        revoked,
                        revocation_reason,
                    ),
                )
        except Exception as exc:
            log(logger, logging.WARNING, "durable run learning pin write skipped", run=run_id, exc=type(exc).__name__)

    def resolve_runtime_learning_context(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        task_id: str,
        profile_name: str = "default",
        project_id: str | None = None,
        watch_id: str | None = None,
        hard_constraints: tuple[str, ...] = (),
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Resolve active approved skill (R5) and effective typed feedback (R7) with durable checkpoint pinning & live re-verification (R17-03 / B16-03)."""
        active_skill = None
        effective_feedback: dict[str, Any] = {}
        pin_revoked = False
        pin_revocation_reason: str | None = None

        try:
            from aiagent_memory.feedback_learning import PostgresFeedbackLearningStore

            with self.db.tx(tenant=tenant_id) as conn:
                resolved = PostgresFeedbackLearningStore(conn).resolve_effective_feedback(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    user_id=owner_user_id,
                    project_id=project_id,
                    watch_id=watch_id,
                    task_id=task_id,
                    consumer_task_id=task_id,
                    consumer_kind="runtime",
                    hard_constraints=hard_constraints,
                )
                effective_feedback = {
                    k: {"value": v.value, "scope": v.scope.value, "version": v.version} for k, v in resolved.items()
                }
        except Exception as exc:
            log(logger, logging.WARNING, "feedback resolution skipped", task=task_id, exc=type(exc).__name__)

        from aiagent_skills.self_improvement import PostgresSelfImprovementStore

        si_store = PostgresSelfImprovementStore(self.db)
        existing_pin = self._load_durable_run_pin(tenant_id=tenant_id, run_id=run_id) if run_id is not None else None

        if existing_pin is not None:
            # R17-03 (B16-03 / A-P1-2): Always reject cross-tenant / cross-workspace / cross-owner pin reuse,
            # even when candidate_id is NULL, WITHOUT mutating the legitimate owner's durable pin or cache.
            if (
                existing_pin.get("tenant_id") != tenant_id
                or existing_pin.get("workspace_id") != workspace_id
                or existing_pin.get("owner_user_id") != owner_user_id
            ):
                return {
                    "active_skill": None,
                    "effective_feedback": effective_feedback,
                    "pin_revoked": True,
                    "pin_revocation_reason": "pin_scope_mismatch",
                }
            if bool(existing_pin.get("revoked")):
                return {
                    "active_skill": None,
                    "effective_feedback": effective_feedback,
                    "pin_revoked": True,
                    "pin_revocation_reason": str(existing_pin.get("revocation_reason") or "pin_previously_revoked"),
                }
            if not existing_pin.get("candidate_id"):
                # Run was durably pinned to no active skill; prevent mid-run drift
                return {
                    "active_skill": None,
                    "effective_feedback": effective_feedback,
                    "pin_revoked": False,
                    "pin_revocation_reason": None,
                }
            else:
                # Re-verify live opt-in policy, candidate status/digest, installation/release, and hard constraints
                try:
                    pol = si_store.get_opt_in_policy(
                        tenant_id=tenant_id,
                        owner_user_id=owner_user_id,
                        workspace_id=workspace_id,
                    )
                    if not pol.auto_reuse_enabled:
                        pin_revoked = True
                        pin_revocation_reason = "auto_reuse_disabled"
                    else:
                        pinned_rec = si_store.get_candidate(
                            tenant_id=tenant_id, candidate_id=str(existing_pin["candidate_id"])
                        )
                        if (
                            pinned_rec is None
                            or pinned_rec.status != "enabled"
                            or pinned_rec.workspace_id != workspace_id
                            or pinned_rec.owner_user_id != owner_user_id
                            or (
                                existing_pin.get("content_digest")
                                and pinned_rec.content_digest != existing_pin.get("content_digest")
                            )
                        ):
                            pin_revoked = True
                            pin_revocation_reason = "pinned_skill_revoked_or_modified"
                        elif hard_constraints and PostgresSelfImprovementStore._violates_hard_constraints(
                            pinned_rec,
                            list(hard_constraints),
                        ):
                            pin_revoked = True
                            pin_revocation_reason = "pinned_skill_violates_hard_constraints"
                        else:
                            # Re-verify canonical skill_releases & skill_installations when promoted
                            inst_ok = True
                            if pinned_rec.skill_installation_id or pinned_rec.skill_release_id:
                                with self.db.tx(tenant_id) as conn:
                                    if pinned_rec.skill_installation_id:
                                        irow = conn.execute(
                                            "SELECT effective FROM agent.skill_installations "
                                            "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                                            (tenant_id, pinned_rec.skill_installation_id),
                                        ).fetchone()
                                        if irow is None or str(irow["effective"]) != "ENABLED":
                                            inst_ok = False
                                    if inst_ok and pinned_rec.skill_release_id:
                                        rrow = conn.execute(
                                            "SELECT state FROM agent.skill_releases "
                                            "WHERE tenant_id = %s::uuid AND id = %s::uuid",
                                            (tenant_id, pinned_rec.skill_release_id),
                                        ).fetchone()
                                        if rrow is None or str(rrow["state"]) != "VALIDATED":
                                            inst_ok = False
                            if not inst_ok:
                                pin_revoked = True
                                pin_revocation_reason = "skill_installation_or_release_revoked"
                            else:
                                active_skill = pinned_rec
                except Exception as exc:
                    pin_revoked = True
                    pin_revocation_reason = f"pin_reverify_error:{type(exc).__name__}"

            if pin_revoked:
                if run_id is not None and pin_revocation_reason != "pin_scope_mismatch":
                    self._persist_durable_run_pin(
                        tenant_id=tenant_id,
                        run_id=run_id,
                        owner_user_id=owner_user_id,
                        workspace_id=workspace_id,
                        pin_payload={**existing_pin, "active_skill": None},
                        revoked=True,
                        revocation_reason=pin_revocation_reason,
                    )
                return {
                    "active_skill": None,
                    "effective_feedback": effective_feedback,
                    "pin_revoked": True,
                    "pin_revocation_reason": pin_revocation_reason,
                }
        else:
            try:
                selected = si_store.select_active_skill(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    target_profile=profile_name,
                    hard_goal_constraints=frozenset(hard_constraints),
                )
                active_skill = (
                    selected[0]
                    if isinstance(selected, list) and selected
                    else (selected if not isinstance(selected, list) else None)
                )
            except Exception as exc:
                log(logger, logging.WARNING, "active skill lookup skipped", task=task_id, exc=type(exc).__name__)

        skill_dict = (
            {
                "candidate_id": active_skill.candidate_id,
                "skill_name": active_skill.skill_name,
                "candidate_version": active_skill.candidate_version,
                "content_digest": active_skill.content_digest,
                "instructions": active_skill.instructions,
                "recipe_steps": list(active_skill.recipe_steps),
                "skill_release_id": active_skill.skill_release_id,
                "skill_installation_id": active_skill.skill_installation_id,
            }
            if active_skill is not None
            else None
        )
        if run_id is not None:
            pin_payload = {
                "workspace_id": workspace_id,
                "owner_user_id": owner_user_id,
                "tenant_id": tenant_id,
                "active_skill": skill_dict,
                "effective_feedback": effective_feedback,
                "skill_name": active_skill.skill_name if active_skill is not None else None,
                "skill_version": int(active_skill.candidate_version) if active_skill is not None else None,
                "content_digest": active_skill.content_digest if active_skill is not None else None,
                "candidate_id": active_skill.candidate_id if active_skill is not None else None,
                "skill_release_id": active_skill.skill_release_id if active_skill is not None else None,
                "skill_installation_id": active_skill.skill_installation_id if active_skill is not None else None,
            }
            self._persist_durable_run_pin(
                tenant_id=tenant_id,
                run_id=run_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                pin_payload=pin_payload,
                revoked=False,
            )
        return {
            "active_skill": skill_dict,
            "effective_feedback": effective_feedback,
            "pin_revoked": False,
            "pin_revocation_reason": None,
        }

    def _capture_verified_experience_post_task(
        self,
        claim: control.Claim,
        *,
        verifier_verdict: str,
        summary: str,
        failure_reason: str | None = None,
        finish_result: str | None = None,
    ) -> str | None:
        """Atomic, fenced, opt-in, zero-LLM, idempotent post-task Verified Experience capture (R17-05 / B16-06).

        Performs fence check (runs/tasks FOR SHARE), authoritative DB run_verifications lookup,
        opt-in policy check, canonical cost/tool-receipt verification, and experience INSERT
        inside a SINGLE PostgreSQL transaction. Never trusts a caller-supplied false VERIFIED_SUCCESS
        and never fabricates 0 cost / empty receipts on query failure or missing evidence.
        """
        pin: dict[str, Any] = self._load_durable_run_pin(tenant_id=claim.tenant_id, run_id=claim.run_id) or {}
        self._run_learning_pins.pop(claim.run_id, None)
        if finish_result is not None and finish_result not in ("SUCCEEDED", "FAILED", "PARTIAL"):
            return None
        try:
            from aiagent_skills.self_improvement import PostgresSelfImprovementStore

            with self.db.tx(claim.tenant_id) as conn:
                row = conn.execute(
                    "SELECT t.workspace_id::text AS workspace_id, t.goal_revision, "
                    "       r.status_code, r.lease_epoch, r.cancel_requested, "
                    "       r.restore_incarnation AS run_restore_incarnation, "
                    "       s.restore_incarnation AS current_restore_incarnation, "
                    "       r.created_at, r.updated_at "
                    "FROM agent.runs r "
                    "JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id "
                    "CROSS JOIN agent.schema_control s "
                    "WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid "
                    "FOR SHARE OF r",
                    (claim.tenant_id, claim.run_id),
                ).fetchone()
                if row is None:
                    return None
                # Unified CAMP-A RunFence check against DB canonical state (W3-I02 / W3-B-02)
                if bool(row["cancel_requested"]):
                    return None
                run_status = str(row["status_code"])
                if run_status not in ("SUCCEEDED", "FAILED", "PARTIAL"):
                    return None
                if int(row["goal_revision"]) != claim.goal_revision:
                    return None
                if int(row["lease_epoch"]) != claim.lease_epoch:
                    return None
                if int(row["run_restore_incarnation"]) != int(row["current_restore_incarnation"]) or int(
                    row["run_restore_incarnation"]
                ) != int(claim.restore_incarnation):
                    return None
                ws_id = str(row["workspace_id"])
                if not control.scope_active(conn, claim.tenant_id, claim.owner_user_id, ws_id):
                    return None

                # Atomic opt-in check locked FOR SHARE inside the SAME transaction (W3-B-02)
                pol_row = conn.execute(
                    "SELECT capture_enabled FROM agent.learning_opt_in_policies "
                    "WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid "
                    "FOR SHARE",
                    (claim.tenant_id, claim.owner_user_id, ws_id),
                ).fetchone()
                if pol_row is None or not bool(pol_row["capture_enabled"]):
                    return None

                # Authoritative DB verifier receipt lookup (never blindly trust caller-claimed VERIFIED_SUCCESS)
                db_verdict: str | None = None
                vrow = conn.execute(
                    "SELECT verdict FROM agent.run_verifications "
                    "WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND goal_revision = %s "
                    "ORDER BY verification_seq DESC LIMIT 1",
                    (claim.tenant_id, claim.run_id, claim.goal_revision),
                ).fetchone()
                if vrow is not None and vrow.get("verdict"):
                    raw_v = str(vrow["verdict"]).strip().upper()
                    verdict_map = {
                        "VERIFIED": "VERIFIED_SUCCESS",
                        "VERIFIED_SUCCESS": "VERIFIED_SUCCESS",
                        "FAILED": "VERIFIED_FAILURE",
                        "VERIFIED_FAILURE": "VERIFIED_FAILURE",
                        "PARTIAL": "VERIFIED_PARTIAL",
                        "PARTIALLY_VERIFIED": "VERIFIED_PARTIAL",
                        "VERIFIED_PARTIAL": "VERIFIED_PARTIAL",
                        "NEEDS_RETRY": "UNVERIFIED_INSUFFICIENT_EVIDENCE",
                        "UNVERIFIED_INSUFFICIENT_EVIDENCE": "UNVERIFIED_INSUFFICIENT_EVIDENCE",
                        "INCONCLUSIVE": "UNVERIFIED_INSUFFICIENT_EVIDENCE",
                        "REJECTED_POLICY": "REJECTED_POLICY",
                        "CANCELLED": "CANCELLED",
                    }
                    db_verdict = verdict_map.get(raw_v, "UNVERIFIED_INSUFFICIENT_EVIDENCE")

                if db_verdict is not None:
                    # Reject caller spoofing VERIFIED_SUCCESS when DB verifier says otherwise
                    if verifier_verdict.upper() == "VERIFIED_SUCCESS" and db_verdict != "VERIFIED_SUCCESS":
                        return None
                    effective_verdict = db_verdict
                # Without an authoritative DB verification receipt, never record VERIFIED_SUCCESS
                elif verifier_verdict.upper() == "VERIFIED_SUCCESS":
                    effective_verdict = "UNVERIFIED_INSUFFICIENT_EVIDENCE"
                elif run_status == "FAILED":
                    effective_verdict = "VERIFIED_FAILURE"
                else:
                    effective_verdict = "UNVERIFIED_INSUFFICIENT_EVIDENCE"

                # Canonical cost & tool receipts (do NOT fabricate 0 / [] on query error)
                cost_micro: int | None = None
                try:
                    with conn.transaction():
                        c_row = conn.execute(
                            "SELECT spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                            (claim.tenant_id, claim.run_id),
                        ).fetchone()
                        if c_row is not None and c_row.get("spend_micro_usd") is not None:
                            cost_micro = max(0, int(c_row["spend_micro_usd"]))
                except Exception:
                    cost_micro = None

                tool_receipts: list[dict[str, Any]] | None = None
                try:
                    with conn.transaction():
                        tc_rows = conn.execute(
                            "SELECT id::text AS tool_call_id, tool_key AS tool_name, status_code "
                            "FROM agent.tool_intents WHERE tenant_id = %s::uuid AND run_id = %s::uuid "
                            "ORDER BY created_at ASC LIMIT 50",
                            (claim.tenant_id, claim.run_id),
                        ).fetchall()
                        tool_receipts = [
                            {
                                "tool_call_id": str(r["tool_call_id"]),
                                "tool_name": str(r["tool_name"]),
                                "status": str(r["status_code"]),
                            }
                            for r in tc_rows
                        ]
                except Exception:
                    tool_receipts = None

                # If required evidence could not be loaded for a VERIFIED_SUCCESS, downgrade to INCONCLUSIVE
                if effective_verdict == "VERIFIED_SUCCESS" and (cost_micro is None or tool_receipts is None):
                    effective_verdict = "UNVERIFIED_INSUFFICIENT_EVIDENCE"

                latency_ms = 0
                if row.get("created_at") is not None and row.get("updated_at") is not None:
                    delta = row["updated_at"] - row["created_at"]
                    latency_ms = max(0, int(delta.total_seconds() * 1000))

                raw_active = pin.get("active_skill")
                pinned_skill: dict[str, Any] = (
                    {} if pin.get("revoked") else (raw_active if isinstance(raw_active, dict) else pin)
                )
                safe_receipts = tool_receipts if tool_receipts is not None else []
                store = PostgresSelfImprovementStore(self.db)
                rec = store.capture_experience(
                    tenant_id=claim.tenant_id,
                    owner_user_id=claim.owner_user_id,
                    workspace_id=ws_id,
                    task_id=claim.task_id,
                    run_id=claim.run_id,
                    goal_revision=max(1, claim.goal_revision),
                    lease_epoch=max(1, claim.lease_epoch),
                    verifier_verdict=effective_verdict,
                    summary=summary,
                    steps=tuple(r["tool_name"] for r in safe_receipts if r.get("tool_name")),
                    tool_receipts=safe_receipts,
                    cost_micro_usd=cost_micro if cost_micro is not None else 0,
                    latency_ms=latency_ms,
                    skill_name=pinned_skill.get("skill_name"),
                    skill_version=pinned_skill.get("candidate_version") or pinned_skill.get("skill_version"),
                    failure_reason=failure_reason,
                    idempotency_key=f"exp:{claim.task_id}:{claim.run_id}:g{claim.goal_revision}:e{claim.lease_epoch}:{effective_verdict}",
                    conn=conn,
                )
                return rec.experience_id
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "post-task experience capture skipped",
                run=claim.run_id,
                exc=type(exc).__name__,
            )
            return None

    def _stale_reason(self, p: Any) -> str | None:
        if datetime.fromisoformat(p.expires_at.replace("Z", "+00:00")) < datetime.now(UTC):
            return "STALE_EXPIRED"
        row = self.db.one(
            "SELECT r.status_code, t.goal_revision, s.restore_incarnation FROM agent.runs r JOIN agent.tasks t"
            " ON t.tenant_id=r.tenant_id AND t.id=r.task_id CROSS JOIN agent.schema_control s"
            " WHERE r.tenant_id=%s AND r.id=%s AND r.task_id=%s",
            (p.tenant_id, p.run_id, p.task_id),
        )
        if row is None:
            return "STALE_NOT_FOUND"
        if row["status_code"] in control.TERMINAL:
            return "STALE_TERMINAL"
        if p.restore_incarnation != row["restore_incarnation"]:
            return "STALE_RESTORE"
        if p.expected_goal_revision < row["goal_revision"]:
            return "STALE_GOAL_POINTER"  # a steer committed later and enqueued its own resume job
        return None

    def _profile(self, claim: control.Claim) -> str:
        row = self.db.one(
            "SELECT profile_code FROM agent.tasks WHERE tenant_id=%s AND id=%s", (claim.tenant_id, claim.task_id)
        )
        assert row is not None
        return str(row["profile_code"])

    def _verify_persistent_goal_authority(
        self,
        claim: control.Claim,
        *,
        goal_spec: GoalSpec | None = None,
        tool_name: str | None = None,
        tool_args: dict[str, Any] | None = None,
        provider_name: str | None = None,
        approval_granted: bool = False,
    ) -> tuple[bool, str | None]:
        """Executable pre-execution / pre-tool / pre-finish authority check against DB persistent_goals (R16-02 / C-02)."""
        if not hasattr(self.db, "tx"):
            return True, None
        try:
            from aiagent_automation.persistent_goal import (
                DEFAULT_APPROVAL_BOUNDARY,
                evaluate_stop_conditions,
            )
        except ModuleNotFoundError:
            DEFAULT_APPROVAL_BOUNDARY = {
                "readOnly": True,
                "requireApprovalFor": ["purchase", "external_send", "watch_mutation"],
            }

            def evaluate_stop_conditions(
                stop_conditions: dict[str, Any] | None,
                *,
                spent_micro_usd: int,
                completed_cycles: int,
                consecutive_failures: int,
                prior_outcome: dict[str, Any] | None = None,
            ) -> str | None:
                if not isinstance(stop_conditions, dict) or not stop_conditions:
                    return None
                if bool(stop_conditions.get("stop_now") or stop_conditions.get("stopNow")):
                    return "stop_now"
                raw_max_spend = stop_conditions.get("max_spent_micro_usd", stop_conditions.get("maxSpentMicroUsd"))
                if (
                    isinstance(raw_max_spend, int)
                    and not isinstance(raw_max_spend, bool)
                    and spent_micro_usd >= raw_max_spend
                ):
                    return "max_spent_micro_usd"
                raw_max_cycles = stop_conditions.get("max_cycles", stop_conditions.get("maxCycles"))
                if (
                    isinstance(raw_max_cycles, int)
                    and not isinstance(raw_max_cycles, bool)
                    and completed_cycles >= raw_max_cycles
                ):
                    return "max_cycles"
                raw_max_fail = stop_conditions.get(
                    "max_consecutive_failures", stop_conditions.get("maxConsecutiveFailures")
                )
                if (
                    isinstance(raw_max_fail, int)
                    and not isinstance(raw_max_fail, bool)
                    and consecutive_failures >= raw_max_fail
                ):
                    return "max_consecutive_failures"
                raw_kw = stop_conditions.get("stop_on_keywords") or stop_conditions.get("stopOnKeywords")
                if isinstance(raw_kw, list) and prior_outcome:
                    import json as _json

                    outcome_blob = _json.dumps(prior_outcome, sort_keys=True, default=str).lower()
                    for kw in raw_kw:
                        tok = str(kw).strip().lower()
                        if tok and tok in outcome_blob:
                            return f"stop_keyword:{tok[:32]}"
                return None

        from aiagent_domain.tools import get_tool_registry

        spec_goal_id: str | None = None
        spec_bound_rev: int | None = None
        if (
            goal_spec is not None
            and isinstance(goal_spec.goal_id, str)
            and goal_spec.goal_id.startswith("persistent_goal:")
        ):
            parts = goal_spec.goal_id.split(":")
            if len(parts) >= 3:
                spec_goal_id = parts[1]
                rev_tok = parts[2]
                if rev_tok.startswith("r") and rev_tok[1:].isdigit():
                    spec_bound_rev = int(rev_tok[1:])

        with self.db.tx(tenant=claim.tenant_id) as c:
            g = c.execute(
                """
                SELECT id::text, owner_user_id::text, workspace_id::text, state, revision,
                       active_task_id, active_goal_revision, deadline_at, max_cycles,
                       completed_cycles, spent_micro_usd, consecutive_failures,
                       allowed_tools_json, allowed_providers_json, approval_boundary_json,
                       stop_conditions_json, last_cycle_outcome_json
                  FROM agent.persistent_goals
                 WHERE tenant_id = %s::uuid AND active_task_id = %s
                """,
                (claim.tenant_id, claim.task_id),
            ).fetchone()
            if g is None and spec_goal_id is not None:
                g = c.execute(
                    """
                    SELECT id::text, owner_user_id::text, workspace_id::text, state, revision,
                           active_task_id, active_goal_revision, deadline_at, max_cycles,
                           completed_cycles, spent_micro_usd, consecutive_failures,
                           allowed_tools_json, allowed_providers_json, approval_boundary_json,
                           stop_conditions_json, last_cycle_outcome_json
                      FROM agent.persistent_goals
                     WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (claim.tenant_id, spec_goal_id),
                ).fetchone()
                if g is None:
                    return False, "PERSISTENT_GOAL_NOT_FOUND"
            if g is None:
                return True, None

            owner_uid = str(g["owner_user_id"])
            ws_id = str(g["workspace_id"])
            if not control.scope_active(c, claim.tenant_id, owner_uid, ws_id):
                return False, "SCOPE_REVOKED"

            state = str(g["state"])
            if state != "active":
                return False, f"PERSISTENT_GOAL_{state.upper()}"

            bound_rev = int(g["active_goal_revision"]) if g["active_goal_revision"] is not None else spec_bound_rev
            if bound_rev is not None and int(g["revision"]) != bound_rev:
                return False, "PERSISTENT_GOAL_REVISION_MISMATCH"
            if spec_goal_id is not None and str(g["active_task_id"] or "") != claim.task_id:
                return False, "PERSISTENT_GOAL_SUPERSEDED"
            if g["active_task_id"] is not None and str(g["active_task_id"]) != claim.task_id:
                return False, "PERSISTENT_GOAL_STALE_TASK"

            now_utc = datetime.now(UTC)
            if g["deadline_at"] is not None and g["deadline_at"] <= now_utc:
                return False, "PERSISTENT_GOAL_DEADLINE_EXPIRED"
            if g["max_cycles"] is not None and int(g["completed_cycles"]) >= int(g["max_cycles"]):
                return False, "PERSISTENT_GOAL_MAX_CYCLES"

            stop_conds = g["stop_conditions_json"] if isinstance(g["stop_conditions_json"], dict) else {}
            prior_out = g["last_cycle_outcome_json"] if isinstance(g["last_cycle_outcome_json"], dict) else {}
            stop_reason = evaluate_stop_conditions(
                stop_conds,
                spent_micro_usd=int(g["spent_micro_usd"]),
                completed_cycles=int(g["completed_cycles"]),
                consecutive_failures=int(g["consecutive_failures"]),
                prior_outcome=prior_out,
            )
            if stop_reason is not None:
                return False, f"PERSISTENT_GOAL_STOP_CONDITION:{stop_reason}"

            allowed_tools_raw = g["allowed_tools_json"] if isinstance(g["allowed_tools_json"], list) else []
            allowed_tools = {str(x).strip() for x in allowed_tools_raw if str(x).strip()}
            allowed_providers_raw = g["allowed_providers_json"] if isinstance(g["allowed_providers_json"], list) else []
            allowed_providers = {str(x).strip().lower() for x in allowed_providers_raw if str(x).strip()}

            if tool_name is not None:
                t_clean = tool_name.strip()
                if allowed_tools and t_clean not in allowed_tools:
                    return False, f"PERSISTENT_GOAL_TOOL_NOT_ALLOWED:{t_clean}"

                inferred_provider: str | None = None
                if provider_name and provider_name.strip():
                    inferred_provider = provider_name.strip().lower()
                elif isinstance(tool_args, dict):
                    raw_prov = tool_args.get("providerId") or tool_args.get("provider")
                    if isinstance(raw_prov, str) and raw_prov.strip():
                        inferred_provider = raw_prov.strip().lower()
                if inferred_provider is None and "." in t_clean:
                    inferred_provider = t_clean.split(".", 1)[0].strip().lower()
                tl_prov = t_clean.lower()
                is_prov_bound = (
                    tl_prov in ("connector_invoke_readonly", "connector_call", "web_search")
                    or tl_prov.startswith("mcp_")
                    or tl_prov.startswith("mcp.")
                )
                if allowed_providers:
                    if inferred_provider and inferred_provider not in allowed_providers:
                        return False, f"PERSISTENT_GOAL_PROVIDER_NOT_ALLOWED:{inferred_provider}"
                    if is_prov_bound and not inferred_provider:
                        return False, "PERSISTENT_GOAL_PROVIDER_NOT_ALLOWED:unknown"

                boundary = (
                    g["approval_boundary_json"]
                    if isinstance(g["approval_boundary_json"], dict) and g["approval_boundary_json"]
                    else dict(DEFAULT_APPROVAL_BOUNDARY)
                )
                read_only = bool(boundary.get("readOnly", True))
                req_for = {str(x).strip().lower() for x in (boundary.get("requireApprovalFor") or []) if str(x).strip()}
                tl = t_clean.lower()
                reg_meta = get_tool_registry().resolve(t_clean, include_revoked=True)
                is_reg_mutation = reg_meta is not None and str(getattr(reg_meta, "risk_class", "read")) != "read"
                matches_req_for = any(tok in tl for tok in req_for)
                matches_mut_token = any(tok in tl for tok in _MUTATING_TOOL_TOKENS)
                needs_approval = matches_req_for or (read_only and (is_reg_mutation or matches_mut_token))
                if needs_approval and not approval_granted:
                    import hashlib as _hashlib
                    import json as _json

                    norm_args = tool_args if isinstance(tool_args, dict) else {}
                    gw_sha = _hashlib.sha256(
                        _json.dumps(
                            {"tool": t_clean, "args": norm_args},
                            sort_keys=True,
                            separators=(",", ":"),
                            default=str,
                        ).encode("utf-8")
                    ).hexdigest()
                    tuple_sha = _hashlib.sha256(
                        _json.dumps(
                            [t_clean, norm_args],
                            sort_keys=True,
                            separators=(",", ":"),
                            default=str,
                        ).encode("utf-8")
                    ).hexdigest()
                    appr = c.execute(
                        """
                        SELECT request_sha256
                          FROM agent.approval_records
                         WHERE tenant_id = %s::uuid
                           AND run_id = %s::uuid
                           AND goal_revision = %s
                           AND tool_key = %s
                           AND decision_code = 'APPROVED'
                           AND (expires_at IS NULL OR expires_at > now())
                           AND (request_sha256 IS NULL OR request_sha256 IN (%s, %s))
                         LIMIT 1
                        """,
                        (claim.tenant_id, claim.run_id, claim.goal_revision, t_clean, gw_sha, tuple_sha),
                    ).fetchone()
                    if appr is None:
                        return False, f"PERSISTENT_GOAL_APPROVAL_REQUIRED:{t_clean}"
            elif provider_name is not None and allowed_providers:
                prov = provider_name.strip().lower()
                prov_prefix = prov.split("/", 1)[0] if "/" in prov else prov.split(":", 1)[0]
                if not prov or (prov not in allowed_providers and prov_prefix not in allowed_providers):
                    return False, f"PERSISTENT_GOAL_PROVIDER_NOT_ALLOWED:{prov or 'unknown'}"

        return True, None

    def _settle_persistent_goal_verified(
        self,
        *,
        tenant_id: str,
        goal_id: str | None,
        task_id: str,
        run_id: str,
        skip_locked: bool = False,
        expected_lease_epoch: int | None = None,
        expected_restore_incarnation: int | None = None,
    ) -> str:
        """DB-verified persistent goal settlement (R6-B: zero fake_claim, 5-state cost summary, atomic reservation release)."""
        try:
            with self.db.tx() as c:
                run_row = c.execute(
                    """
                    SELECT r.status_code, r.result_text, r.tokens_used, r.lease_epoch,
                           r.restore_incarnation AS run_restore_incarnation,
                           s.restore_incarnation AS current_restore_incarnation
                      FROM agent.runs r
                     CROSS JOIN agent.schema_control s
                     WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid AND r.task_id = %s::uuid
                    """,
                    (tenant_id, run_id, task_id),
                ).fetchone()
                if run_row is None or str(run_row["status_code"]) not in (
                    "SUCCEEDED",
                    "FAILED",
                    "CANCELLED",
                    "BUDGET_EXHAUSTED",
                    "EXPIRED",
                    "PARTIAL",
                ):
                    return "SKIPPED"
                db_terminal_status = str(run_row["status_code"])
                lock_clause = "FOR UPDATE SKIP LOCKED" if skip_locked else "FOR UPDATE"
                if goal_id is not None:
                    g = c.execute(
                        f"""
                        SELECT id::text, owner_user_id::text, state, goal_kind, target_cycles, completed_cycles,
                               lease_token, reserved_micro_usd, spent_micro_usd, budget_micro_usd,
                               active_task_id, active_reservation_id::text, active_reservation_micro_usd,
                               active_goal_revision, revision, eval_interval_seconds, cron_expr, achievement_criteria_json,
                               consecutive_failures, max_consecutive_failures, max_cycles, timezone_id, daily_spent_micro_usd, daily_spent_date
                          FROM agent.persistent_goals
                         WHERE tenant_id = %s::uuid AND id = %s::uuid
                         {lock_clause}
                        """,
                        (tenant_id, goal_id),
                    ).fetchone()
                else:
                    g = c.execute(
                        f"""
                        SELECT id::text, owner_user_id::text, state, goal_kind, target_cycles, completed_cycles,
                               lease_token, reserved_micro_usd, spent_micro_usd, budget_micro_usd,
                               active_task_id, active_reservation_id::text, active_reservation_micro_usd,
                               active_goal_revision, revision, eval_interval_seconds, cron_expr, achievement_criteria_json,
                               consecutive_failures, max_consecutive_failures, max_cycles, timezone_id, daily_spent_micro_usd, daily_spent_date
                          FROM agent.persistent_goals
                         WHERE tenant_id = %s::uuid AND active_task_id = %s
                         {lock_clause}
                        """,
                        (tenant_id, task_id),
                    ).fetchone()
                if g is None:
                    return "SKIPPED"
                gid = str(g["id"])
                if str(g["active_task_id"] or "") != task_id:
                    summary = c.execute(
                        "SELECT settlement_status, spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                        (tenant_id, run_id),
                    ).fetchone()
                    stale_cost_status = str(summary["settlement_status"]) if summary is not None else "ZERO_COST"
                    actual_spend = max(0, int(summary["spend_micro_usd"])) if summary is not None else 0
                    if stale_cost_status not in ("UNKNOWN", "PENDING") and actual_spend > 0:
                        stale_settlement_key = f"run:{run_id}:STALE_TASK_BINDING"
                        ins_stale = c.execute(
                            """
                            INSERT INTO agent.persistent_goal_settlements (
                              tenant_id, goal_id, settlement_key, task_id, lease_token,
                              reservation_id, released_reservation_micro_usd, actual_spend_micro_usd, settlement_status
                            ) VALUES (%s::uuid, %s::uuid, %s, %s, %s, NULL, 0, %s, %s)
                            ON CONFLICT (tenant_id, goal_id, settlement_key) DO NOTHING
                            RETURNING settlement_key
                            """,
                            (
                                tenant_id,
                                gid,
                                stale_settlement_key,
                                task_id,
                                max(1, int(g["lease_token"])),
                                actual_spend,
                                stale_cost_status,
                            ),
                        ).fetchone()
                        if ins_stale is not None:
                            from zoneinfo import ZoneInfo

                            now_utc = datetime.now(UTC)
                            goal_tz_name = str(g.get("timezone_id") or "UTC")
                            try:
                                goal_tz = ZoneInfo(goal_tz_name)
                            except Exception:
                                goal_tz = ZoneInfo("UTC")
                            today_local = now_utc.astimezone(goal_tz).date()
                            prev_daily = int(g.get("daily_spent_micro_usd") or 0)
                            if g.get("daily_spent_date") != today_local:
                                prev_daily = 0
                            new_daily_spent = prev_daily + actual_spend
                            new_spent = int(g["spent_micro_usd"]) + actual_spend
                            c.execute(
                                """
                                UPDATE agent.persistent_goals
                                   SET spent_micro_usd = %s,
                                       daily_spent_micro_usd = %s,
                                       daily_spent_date = %s,
                                       updated_at = now()
                                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                                """,
                                (new_spent, new_daily_spent, today_local, tenant_id, gid),
                            )
                    c.execute(
                        """
                        UPDATE agent.persistent_goal_pending_settlements
                           SET settled_at = now(), error_reason = 'STALE_TASK_BINDING'
                         WHERE tenant_id = %s::uuid AND goal_id = %s::uuid AND run_id = %s::uuid AND settled_at IS NULL
                        """,
                        (tenant_id, gid, run_id),
                    )
                    return "STALE"

                summary = c.execute(
                    "SELECT settlement_status, spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                    (tenant_id, run_id),
                ).fetchone()
                settlement_status = str(summary["settlement_status"]) if summary is not None else "ZERO_COST"
                actual_spend = int(summary["spend_micro_usd"]) if summary is not None else 0

                if settlement_status in ("UNKNOWN", "PENDING"):
                    c.execute(
                        """
                        INSERT INTO agent.persistent_goal_pending_settlements (
                          tenant_id, goal_id, run_id, task_id, terminal_status, error_reason,
                          attempt_count, last_attempt_at, next_retry_at
                        ) VALUES (
                          %s::uuid, %s::uuid, %s::uuid, %s, %s, %s,
                          1, now(), now() + interval '15 seconds'
                        )
                        ON CONFLICT (tenant_id, goal_id, run_id) DO UPDATE
                           SET attempt_count = agent.persistent_goal_pending_settlements.attempt_count + 1,
                               last_attempt_at = now(),
                               next_retry_at = now() + make_interval(secs => LEAST(300, 15 * (agent.persistent_goal_pending_settlements.attempt_count + 1))),
                               error_reason = EXCLUDED.error_reason
                        """,
                        (tenant_id, gid, run_id, task_id, db_terminal_status, f"COST_USAGE_{settlement_status}"),
                    )
                    return "DEFERRED"

                settlement_key = f"run:{run_id}:{db_terminal_status}"
                rel_res = max(0, int(g["active_reservation_micro_usd"] or g["reserved_micro_usd"] or 0))
                ins = c.execute(
                    """
                    INSERT INTO agent.persistent_goal_settlements (
                      tenant_id, goal_id, settlement_key, task_id, lease_token,
                      reservation_id, released_reservation_micro_usd, actual_spend_micro_usd, settlement_status
                    ) VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s::uuid, %s, %s, %s)
                    ON CONFLICT (tenant_id, goal_id, settlement_key) DO NOTHING
                    RETURNING settlement_key
                    """,
                    (
                        tenant_id,
                        gid,
                        settlement_key,
                        task_id,
                        max(1, int(g["lease_token"])),
                        g["active_reservation_id"],
                        rel_res,
                        max(0, actual_spend),
                        settlement_status,
                    ),
                ).fetchone()
                if ins is None:
                    c.execute(
                        """
                        UPDATE agent.persistent_goal_pending_settlements
                           SET settled_at = now()
                         WHERE tenant_id = %s::uuid AND goal_id = %s::uuid AND run_id = %s::uuid AND settled_at IS NULL
                        """,
                        (tenant_id, gid, run_id),
                    )
                    return "ALREADY_SETTLED"

                db_tokens_used = max(0, int(run_row["tokens_used"] or 0))
                db_tools_used = 0
                tool_priv = c.execute(
                    "SELECT has_table_privilege(current_user, 'agent.tool_intents', 'SELECT') AS ok"
                ).fetchone()
                if tool_priv is not None and bool(tool_priv["ok"]):
                    t_cnt = c.execute(
                        "SELECT COUNT(*) AS cnt FROM agent.tool_intents"
                        " WHERE tenant_id = %s::uuid AND run_id = %s::uuid"
                        "   AND status_code NOT IN ('DENIED', 'STALE_GOAL', 'REVOKED')",
                        (tenant_id, run_id),
                    ).fetchone()
                    if t_cnt is not None:
                        db_tools_used = max(0, int(t_cnt["cnt"] or 0))

                was_cancelled = str(g["state"]) == "cancelled"
                stale_rev = g["active_goal_revision"] is not None and int(g["active_goal_revision"]) != int(
                    g["revision"]
                )
                stale_fence = (
                    int(run_row["run_restore_incarnation"]) != int(run_row["current_restore_incarnation"])
                    or (
                        expected_restore_incarnation is not None
                        and int(run_row["run_restore_incarnation"]) != int(expected_restore_incarnation)
                    )
                    or (expected_lease_epoch is not None and int(run_row["lease_epoch"]) != int(expected_lease_epoch))
                )
                is_stale = stale_rev or stale_fence
                kind = str(g["goal_kind"])
                ok_cycle = db_terminal_status == "SUCCEEDED" and not was_cancelled and not is_stale
                next_cycles = int(g["completed_cycles"]) + (1 if ok_cycle else 0)
                target_cycles = int(g["target_cycles"]) if g["target_cycles"] is not None else None
                achieved = False
                if ok_cycle:
                    if kind == "one_shot":
                        res_text = str(run_row["result_text"] or "").strip()
                        raw_criteria = (
                            g["achievement_criteria_json"] if isinstance(g["achievement_criteria_json"], list) else []
                        )
                        if raw_criteria:
                            # P1-05: Reject malformed/empty criteria; never auto-complete on empty expectedSubstring!
                            valid_required = [
                                str(crit.get("expectedSubstring", crit.get("keyword", ""))).strip()
                                for crit in raw_criteria
                                if isinstance(crit, dict) and crit.get("required", True)
                            ]
                            achieved = (
                                bool(res_text)
                                and bool(valid_required)
                                and all(bool(tok) and tok.lower() in res_text.lower() for tok in valid_required)
                            )
                        else:
                            achieved = bool(res_text)
                    elif kind == "periodic" and target_cycles is not None and next_cycles >= target_cycles:
                        achieved = True
                new_spent = int(g["spent_micro_usd"]) + max(0, actual_spend)
                new_reserved = max(0, int(g["reserved_micro_usd"]) - rel_res)
                max_cycles_cap = int(g["max_cycles"]) if g.get("max_cycles") is not None else None
                if ok_cycle and max_cycles_cap is not None and next_cycles >= max_cycles_cap:
                    achieved = True
                failed_cycle = (
                    db_terminal_status in ("FAILED", "ERROR", "EXPIRED") and not was_cancelled and not is_stale
                )
                prev_fail_count = int(g.get("consecutive_failures") or 0)
                max_fail_limit = max(1, int(g.get("max_consecutive_failures") or 3))
                next_fail_count = (prev_fail_count + 1) if failed_cycle else (0 if ok_cycle else prev_fail_count)
                next_pause_reason: str | None = None
                next_backoff_dt: datetime | None = None
                if was_cancelled:
                    next_state = "cancelled"
                elif achieved:
                    next_state = "completed"
                elif failed_cycle and next_fail_count >= max_fail_limit:
                    next_state = "paused"
                    next_pause_reason = "consecutive_failures_exceeded"
                elif new_spent + new_reserved >= int(g["budget_micro_usd"]):
                    next_state = "sleeping_budget"
                else:
                    next_state = str(g["state"])
                next_progress = (
                    1.0
                    if achieved
                    else (min(1.0, next_cycles / float(target_cycles)) if (target_cycles and ok_cycle) else 0.0)
                )
                import json as _json
                from datetime import timedelta as _td

                from aiagent_core.scheduler import next_after as _next_after

                interval_s = (
                    int(g["eval_interval_seconds"])
                    if g["eval_interval_seconds"] is not None
                    else (300 if kind == "periodic" else 60)
                )
                from zoneinfo import ZoneInfo

                now_utc = datetime.now(UTC)
                goal_tz_name = str(g.get("timezone_id") or "UTC")
                try:
                    goal_tz = ZoneInfo(goal_tz_name)
                except Exception:
                    goal_tz_name = "UTC"
                    goal_tz = ZoneInfo("UTC")
                today_local = now_utc.astimezone(goal_tz).date()
                prev_daily = int(g.get("daily_spent_micro_usd") or 0)
                if g.get("daily_spent_date") != today_local:
                    prev_daily = 0
                new_daily_spent = prev_daily + max(0, actual_spend)
                next_eval_dt = (
                    _next_after(str(g["cron_expr"]), goal_tz_name, now_utc)
                    if g.get("cron_expr")
                    else (now_utc + _td(seconds=interval_s))
                )
                if failed_cycle and next_fail_count < max_fail_limit:
                    next_backoff_dt = now_utc + _td(seconds=min(3600, 60 * (2 ** max(0, next_fail_count - 1))))
                    next_eval_dt = max(next_eval_dt, next_backoff_dt) if next_eval_dt is not None else next_backoff_dt
                cycle_outcome_payload = {
                    "taskId": task_id,
                    "runId": run_id,
                    "status": db_terminal_status,
                    "spentMicroUsd": max(0, actual_spend),
                    "tokensUsed": db_tokens_used,
                    "toolsUsed": db_tools_used,
                    "staleFenced": is_stale,
                    "completedCycles": next_cycles,
                    "settledAt": now_utc.isoformat(),
                }
                c.execute(
                    """
                    UPDATE agent.persistent_goals
                       SET active_task_id = NULL,
                           active_reservation_id = NULL,
                           active_reservation_micro_usd = 0,
                           active_goal_revision = NULL,
                           lease_expires_at = NULL,
                           reserved_micro_usd = %s,
                           spent_micro_usd = %s,
                           daily_spent_micro_usd = %s,
                           daily_spent_date = %s,
                           progress = CASE WHEN %s THEN progress ELSE GREATEST(progress, %s) END,
                           completed_cycles = %s,
                           consecutive_failures = %s,
                           pause_reason = COALESCE(%s, pause_reason),
                           backoff_until = %s,
                           last_cycle_outcome_json = %s::jsonb,
                           state = %s,
                           next_eval_at = %s,
                           updated_at = now()
                     WHERE tenant_id = %s::uuid AND id = %s::uuid
                    """,
                    (
                        new_reserved,
                        new_spent,
                        new_daily_spent,
                        today_local,
                        was_cancelled or is_stale,
                        next_progress,
                        next_cycles,
                        next_fail_count,
                        next_pause_reason,
                        next_backoff_dt,
                        _json.dumps(cycle_outcome_payload),
                        next_state,
                        next_eval_dt,
                        tenant_id,
                        gid,
                    ),
                )
                c.execute(
                    """
                    UPDATE agent.persistent_goal_pending_settlements
                       SET settled_at = now()
                     WHERE tenant_id = %s::uuid AND goal_id = %s::uuid AND run_id = %s::uuid AND settled_at IS NULL
                    """,
                    (tenant_id, gid, run_id),
                )
                return "SETTLED"
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "bound persistent goal settlement error",
                task_id=task_id,
                exc=type(exc).__name__,
            )
            return "DEFERRED"

    def _settle_bound_persistent_goal(self, claim: control.Claim, terminal_status: str) -> None:
        """Thin wrapper delegating to DB-verified settlement with RunFence verification (R6-B / R16-04)."""
        del terminal_status
        self._settle_persistent_goal_verified(
            tenant_id=claim.tenant_id,
            goal_id=None,
            task_id=claim.task_id,
            run_id=claim.run_id,
            skip_locked=False,
            expected_lease_epoch=claim.lease_epoch,
            expected_restore_incarnation=claim.restore_incarnation,
        )

    def _settle_bound_campaign_task(
        self,
        claim: control.Claim,
        terminal_status: str,
        *,
        verified_success: bool = False,
        effect_state: str = "VERIFIED",
        error_code: str | None = None,
        quota_retry_after_utc: str | None = None,
    ) -> None:
        """Settles Endless Run Campaign child tasks with DB-verified status, real spend/tokens/tools, and RunFence (R16-03/R16-04)."""
        if not hasattr(self.db, "tx"):
            return
        try:
            from aiagent_automation.pg_store import PostgresCampaignLifecycleCoordinator

            del terminal_status
            with self.db.tx(tenant=claim.tenant_id) as c:
                run_row = c.execute(
                    """
                    SELECT r.status_code, r.tokens_used, r.lease_epoch,
                           t.goal_revision AS task_goal_revision,
                           r.restore_incarnation AS run_restore_incarnation,
                           s.restore_incarnation AS current_restore_incarnation
                      FROM agent.runs r
                      JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id
                     CROSS JOIN agent.schema_control s
                     WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid AND r.task_id = %s::uuid
                    """,
                    (claim.tenant_id, claim.run_id, claim.task_id),
                ).fetchone()
                if run_row is None:
                    return
                db_status = str(run_row["status_code"])
                is_unknown = effect_state.upper() in ("UNKNOWN", "UNKNOWN_EFFECT")
                allowed_statuses = (
                    ("WAITING_RECONCILIATION", "PARTIAL", "FAILED", "CANCELLED")
                    if is_unknown
                    else ("SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED", "EXPIRED", "BUDGET_EXHAUSTED")
                )
                if db_status not in allowed_statuses:
                    return

                db_tokens = max(0, int(run_row["tokens_used"] or 0))
                cost_row = c.execute(
                    "SELECT spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                    (claim.tenant_id, claim.run_id),
                ).fetchone()
                db_cost = max(0, int(cost_row["spend_micro_usd"] or 0)) if cost_row is not None else 0

                db_tools = 0
                tool_priv = c.execute(
                    "SELECT has_table_privilege(current_user, 'agent.tool_intents', 'SELECT') AS ok"
                ).fetchone()
                if tool_priv is not None and bool(tool_priv["ok"]):
                    t_cnt = c.execute(
                        "SELECT COUNT(*) AS cnt FROM agent.tool_intents"
                        " WHERE tenant_id = %s::uuid AND task_id = %s::uuid"
                        "   AND status_code NOT IN ('DENIED', 'STALE_GOAL', 'REVOKED')",
                        (claim.tenant_id, claim.task_id),
                    ).fetchone()
                    if t_cnt is not None:
                        db_tools = max(0, int(t_cnt["cnt"] or 0))

                if int(run_row["lease_epoch"]) != int(claim.lease_epoch):
                    return
                claim_goal_rev = getattr(claim, "goal_revision", None)
                if claim_goal_rev is not None and int(run_row["task_goal_revision"]) != int(claim_goal_rev):
                    return
                stale_fence = int(run_row["run_restore_incarnation"]) != int(
                    run_row["current_restore_incarnation"]
                ) or int(run_row["run_restore_incarnation"]) != int(claim.restore_incarnation)

            eff_verified = bool(verified_success and db_status == "SUCCEEDED" and not stale_fence)
            PostgresCampaignLifecycleCoordinator(self.db).settle_bound_task(
                claim.tenant_id,
                claim.task_id,
                terminal_status=db_status,
                verified_success=eff_verified,
                actual_cost_micro_usd=db_cost,
                tokens_used=db_tokens,
                tools_used=db_tools,
                effect_state=effect_state,
                quota_retry_after_utc=quota_retry_after_utc,
                error_code=error_code,
                auto_dispatch=False,
            )
        except ModuleNotFoundError:
            pass
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "bound campaign task settlement error",
                task_id=claim.task_id,
                exc=type(exc).__name__,
            )

    def reconcile_pending_goal_settlements(self) -> int:
        """Reconciles durable pending & SIGKILL-orphaned terminal goal settlements without fake_claim (R6-B B-01)."""
        reconciled = 0
        with self.db.conn() as c:
            pending = c.execute(
                """
                SELECT tenant_id::text, goal_id::text, run_id::text, task_id
                  FROM agent.persistent_goal_pending_settlements
                 WHERE settled_at IS NULL
                   AND (next_retry_at IS NULL OR next_retry_at <= now())
                 ORDER BY created_at ASC
                 LIMIT 50
                """
            ).fetchall()
            orphaned = c.execute(
                """
                SELECT g.tenant_id::text AS tenant_id,
                       g.id::text AS goal_id,
                       r.id::text AS run_id,
                       g.active_task_id AS task_id
                  FROM agent.persistent_goals g
                  JOIN agent.runs r
                    ON r.tenant_id = g.tenant_id
                   AND r.task_id::text = g.active_task_id
                 WHERE g.active_task_id IS NOT NULL
                   AND r.status_code IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'BUDGET_EXHAUSTED', 'EXPIRED', 'PARTIAL')
                 ORDER BY r.created_at ASC
                 LIMIT 50
                """
            ).fetchall()
        seen: set[tuple[str, str, str]] = set()
        for row in (*pending, *orphaned):
            key = (str(row["tenant_id"]), str(row["goal_id"]), str(row["run_id"]))
            if key in seen:
                continue
            seen.add(key)
            outcome = self._settle_persistent_goal_verified(
                tenant_id=str(row["tenant_id"]),
                goal_id=str(row["goal_id"]),
                task_id=str(row["task_id"]),
                run_id=str(row["run_id"]),
                skip_locked=True,
            )
            if outcome == "SETTLED":
                reconciled += 1
        try:
            from aiagent_automation.pg_store import PostgresCampaignLifecycleCoordinator

            reconciled += PostgresCampaignLifecycleCoordinator(self.db).reconcile_orphaned_campaign_tasks(
                batch=50, auto_dispatch=False
            )
        except ModuleNotFoundError:
            pass
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "reconcile orphaned campaign tasks failed",
                exc=type(exc).__name__,
            )
        return reconciled

    def _load_run_budget_and_goal(self, claim: control.Claim) -> tuple[int | None, int, GoalSpec | None]:
        """Load real run cost budget/spend (including child reservations) and authoritative GoalSpec from PG (CAMP-A R1/R4/R16)."""
        if not hasattr(self.db, "tx"):
            return None, 0, None
        budget_micro: int | None = None
        spent_micro = 0
        with self.db.tx(tenant=claim.tenant_id) as c:
            row = c.execute(
                "SELECT max_cost_micro_usd FROM agent.runs WHERE tenant_id=%s AND id=%s",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            if row is not None and row.get("max_cost_micro_usd") is not None:
                budget_micro = int(row["max_cost_micro_usd"])
            cost_row = c.execute(
                "SELECT spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            if cost_row is not None and cost_row.get("spend_micro_usd") is not None:
                spent_micro = int(cost_row["spend_micro_usd"])
            child_row = c.execute(
                "SELECT COALESCE(SUM(GREATEST(reserved_micro_usd, spent_micro_usd)), 0)::bigint AS child_cost"
                " FROM agent.subagent_delegations"
                " WHERE tenant_id=%s AND parent_run_id=%s",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            if child_row is not None and child_row.get("child_cost") is not None:
                spent_micro += max(0, int(child_row["child_cost"]))
        goal_spec = load_goal_spec(self.db, claim.tenant_id, claim.task_id, claim.goal_revision)
        if goal_spec is not None and goal_spec.max_micro_usd is not None:
            budget_micro = (
                min(budget_micro, goal_spec.max_micro_usd) if budget_micro is not None else goal_spec.max_micro_usd
            )
        return budget_micro, spent_micro, goal_spec

    def _build_or_load_execution_plan(self, claim: control.Claim, goal_spec: GoalSpec | None) -> ExecutionPlan | None:
        """Conditionally build or reload ExecutionPlan for non-trivial goals (0 extra LLM calls on trivial chat)."""
        if goal_spec is None or not should_use_planner(goal_spec):
            return None
        exec_plan = load_latest_execution_plan(self.db, claim.tenant_id, claim.run_id)
        if exec_plan is None:
            exec_plan = ExecutionPlan.build_initial_plan(goal_spec)
            save_execution_plan(
                self.db,
                claim.tenant_id,
                claim.task_id,
                claim.run_id,
                claim.goal_revision,
                exec_plan,
                replan_reason="initial",
            )
        return exec_plan

    def _verify_final_outcome(self, claim: control.Claim, output_text: str) -> tuple[str, str | None]:
        """Run independent ResultVerifier against authoritative PG EvidenceAdmissionPort before FINAL -> SUCCEEDED (R17-03/R17-04)."""
        from .outcome_check import PostgresEvidenceAdmissionPort

        goal_spec = load_goal_spec(self.db, claim.tenant_id, claim.task_id, claim.goal_revision)
        admission = PostgresEvidenceAdmissionPort().collect(
            self.db,
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            task_id=claim.task_id,
            run_id=claim.run_id,
            goal_revision=claim.goal_revision,
            goal_max_micro_usd=goal_spec.max_micro_usd if goal_spec is not None else None,
        )

        plan_incomplete_steps: list[str] = list(admission.active_subagents)
        plan_step_count = 0
        latest_plan = load_latest_execution_plan(self.db, claim.tenant_id, claim.run_id)
        if latest_plan is not None:
            from .planner import StepStatus

            plan_step_count = len(latest_plan.steps)
            generic_single_fallback = (
                plan_step_count == 1
                and "execute" in latest_plan.steps
                and latest_plan.steps["execute"].tool_name is None
                and latest_plan.steps["execute"].status in (StepStatus.PENDING, StepStatus.READY)
                and not latest_plan.steps["execute"].tool_call_ids
                and (goal_spec is None or not goal_spec.acceptance_criteria)
                and not admission.tool_receipts
                and not admission.external_effects
                and not admission.artifacts
                and not admission.test_results
            )
            if plan_step_count >= 1 and not generic_single_fallback:
                plan_incomplete_steps.extend(latest_plan.incomplete_required_steps())

        report = verify_run_outcome(
            goal=goal_spec,
            output_text=output_text,
            tool_receipts=admission.tool_receipts,
            external_effects=admission.external_effects,
            artifacts=admission.artifacts,
            test_results=admission.test_results,
            canonical_evidence=admission.canonical_evidence,
            budget_exceeded=admission.budget_exceeded,
            pending_approvals=admission.pending_approvals,
            plan_incomplete_steps=plan_incomplete_steps,
            plan_step_count=plan_step_count,
            subagent_failures=admission.subagent_failures,
            expected_tenant_id=claim.tenant_id,
            expected_owner_user_id=claim.owner_user_id,
            expected_workspace_id=admission.workspace_id,
            expected_goal_revision=claim.goal_revision,
        )
        # R17-04 TOCTOU check: ensure goal_revision and lease_epoch did not drift during verification
        with self.db.tx(tenant=claim.tenant_id) as c:
            chk = c.execute(
                "SELECT r.lease_epoch, t.goal_revision"
                " FROM agent.runs r JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id"
                " WHERE r.tenant_id=%s AND r.id=%s",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            if chk is not None:
                if int(chk["goal_revision"]) != int(claim.goal_revision):
                    return "STALE_GOAL", "VERIFICATION_STALE_GOAL"
                claim_lease_epoch = getattr(claim, "lease_epoch", None)
                if claim_lease_epoch is not None and int(chk["lease_epoch"]) != int(claim_lease_epoch):
                    return "FENCED", "VERIFICATION_LEASE_LOST"
        persist_verification_report(
            self.db,
            claim.tenant_id,
            claim.task_id,
            claim.run_id,
            claim.goal_revision,
            report,
            verifier_kind="deterministic",
        )
        # R16-01 / R17-04: Strict 6-verdict mapping — NEVER convert non-VERIFIED verdicts into SUCCEEDED.
        if report.verdict == VerificationVerdict.VERIFIED:
            return "SUCCEEDED", None
        if report.verdict == VerificationVerdict.EXTERNAL_GATE_PENDING:
            return "WAITING_APPROVAL", "EXTERNAL_GATE_PENDING"
        if report.verdict == VerificationVerdict.USER_INPUT_REQUIRED:
            return "WAITING_INPUT", "USER_INPUT_REQUIRED"
        if report.verdict == VerificationVerdict.FAILED:
            return "FAILED", "VERIFICATION_FAILED"
        if report.verdict in (VerificationVerdict.PARTIALLY_VERIFIED, VerificationVerdict.PARTIAL):
            return "PARTIAL", "VERIFICATION_PARTIAL"
        return "PARTIAL", "VERIFICATION_INCONCLUSIVE"

    def _refresh_live_middleware_state(self, claim: control.Claim) -> dict[str, Any]:
        """Refresh live RunFence, budget+child reservations, and ResourceGovernor pressure before model/tool calls (R16-07)."""
        pressure_ok = bool(self.governor.can_claim()[0])
        if not hasattr(self.db, "tx"):
            return {"resource_pressure_ok": pressure_ok, "lease_epoch": claim.lease_epoch}
        budget_micro, spent_micro, _ = self._load_run_budget_and_goal(claim)
        cancelled = False
        fenced = False
        paused = False
        stale_goal = False
        scope_revoked = False
        with self.db.tx(tenant=claim.tenant_id) as c:
            row = c.execute(
                "SELECT r.status_code, r.lease_epoch, r.cancel_requested, r.pause_requested,"
                " r.restore_incarnation AS run_restore_incarnation,"
                " t.goal_revision, t.workspace_id,"
                " s.restore_incarnation AS current_restore_incarnation"
                " FROM agent.runs r"
                " JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id"
                " CROSS JOIN agent.schema_control s"
                " WHERE r.tenant_id=%s AND r.id=%s",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            if row is not None:
                if bool(row.get("cancel_requested")) or str(row.get("status_code") or "") in (
                    "CANCELLED",
                    "CANCELLING",
                ):
                    cancelled = True
                if bool(row.get("pause_requested")) or str(row.get("status_code") or "") == "PAUSED":
                    paused = True
                if int(row.get("lease_epoch", 0)) != int(claim.lease_epoch):
                    fenced = True
                if row.get("goal_revision") is not None and int(row["goal_revision"]) != int(claim.goal_revision):
                    stale_goal = True
                    fenced = True
                if (
                    row.get("run_restore_incarnation") is not None
                    and row.get("current_restore_incarnation") is not None
                    and (
                        int(row["run_restore_incarnation"]) != int(row["current_restore_incarnation"])
                        or int(row["run_restore_incarnation"]) != int(claim.restore_incarnation)
                    )
                ):
                    fenced = True
                if row.get("workspace_id") is not None and not control.scope_active(
                    c, claim.tenant_id, claim.owner_user_id, str(row["workspace_id"])
                ):
                    scope_revoked = True
                    fenced = True
        return {
            "spent_micro_usd": spent_micro,
            "budget_micro_usd": budget_micro,
            "resource_pressure_ok": pressure_ok,
            "lease_epoch": claim.lease_epoch,
            "metadata": {
                "cancelled": cancelled,
                "fenced": fenced,
                "paused": paused,
                "stale_goal": stale_goal,
                "scope_revoked": scope_revoked,
            },
        }

    def _settle_child_delegation_if_any(
        self,
        claim: control.Claim,
        final_state: str,
        *,
        result_summary: str | None = None,
        error_message: str | None = None,
    ) -> None:
        """Settle parent-child subagent_delegations row (rolling up grandchild cost & preserving UNKNOWN reservations) and auto-resume parent run (R17-01/R17-06)."""
        if not hasattr(self.db, "tx"):
            return
        status_map = {
            "SUCCEEDED": "completed",
            "PARTIAL": "completed",
            "FAILED": "failed",
            "CANCELLED": "cancelled",
            "BUDGET_EXHAUSTED": "budget_exceeded",
            "EXPIRED": "failed",
        }
        deleg_status = status_map.get(final_state)
        if deleg_status is None:
            return
        verdict_map = {
            "SUCCEEDED": "VERIFIED",
            "PARTIAL": "PARTIALLY_VERIFIED",
            "FAILED": "FAILED",
            "CANCELLED": "FAILED",
            "BUDGET_EXHAUSTED": "FAILED",
            "EXPIRED": "FAILED",
        }
        with self.db.tx(tenant=claim.tenant_id) as c:
            cost_row = c.execute(
                "SELECT settlement_status, spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            settlement_status = str(cost_row["settlement_status"]) if cost_row is not None else "ZERO_COST"
            own_spent = (
                max(0, int(cost_row["spend_micro_usd"]))
                if cost_row is not None and cost_row.get("spend_micro_usd") is not None
                else 0
            )
            grandchild_row = c.execute(
                "SELECT COALESCE(SUM(GREATEST(reserved_micro_usd, spent_micro_usd)), 0)::bigint AS gc_cost"
                " FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND parent_run_id = %s",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            gc_spent = (
                max(0, int(grandchild_row["gc_cost"]))
                if grandchild_row is not None and grandchild_row.get("gc_cost") is not None
                else 0
            )
            actual_spent = own_spent + gc_spent
            keep_reservation = settlement_status in ("UNKNOWN", "PENDING")

            updated = c.execute(
                "UPDATE agent.subagent_delegations"
                " SET status = %s,"
                "     spent_micro_usd = GREATEST(spent_micro_usd, %s),"
                "     reserved_micro_usd = CASE WHEN %s THEN GREATEST(reserved_micro_usd, %s) ELSE 0 END,"
                "     verification_verdict = COALESCE(verification_verdict, %s),"
                "     result_summary = COALESCE(%s, result_summary),"
                "     error_message = COALESCE(%s, error_message),"
                "     settled_at = COALESCE(settled_at, now()),"
                "     updated_at = now()"
                " WHERE tenant_id = %s AND child_run_id = %s AND settled_at IS NULL"
                " RETURNING id::text, parent_task_id::text, parent_run_id::text",
                (
                    deleg_status,
                    actual_spent,
                    keep_reservation,
                    actual_spent,
                    verdict_map.get(final_state),
                    (result_summary or "")[:1000] or None,
                    (error_message or "")[:500] or None,
                    claim.tenant_id,
                    claim.run_id,
                ),
            ).fetchone()
            if updated is None:
                return

            parent_task_id = str(updated["parent_task_id"])
            parent_run_id = str(updated["parent_run_id"])
            remaining = c.execute(
                "SELECT COUNT(*) AS cnt FROM agent.subagent_delegations"
                " WHERE tenant_id = %s AND parent_run_id = %s AND status IN ('queued', 'running', 'paused')",
                (claim.tenant_id, parent_run_id),
            ).fetchone()
            if remaining is not None and int(remaining["cnt"]) == 0:
                prow = c.execute(
                    "SELECT r.status_code, r.cancel_requested, r.pause_requested, t.goal_revision"
                    " FROM agent.runs r JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id"
                    " WHERE r.tenant_id = %s AND r.id = %s",
                    (claim.tenant_id, parent_run_id),
                ).fetchone()
                if (
                    prow is not None
                    and not bool(prow["cancel_requested"])
                    and not bool(prow["pause_requested"])
                    and str(prow["status_code"]) in ("CREATED", "RUNNING", "WAITING_INPUT")
                ):
                    from aiagent_core.events import append_event, enqueue_run_job

                    ev = append_event(
                        c,
                        tenant_id=claim.tenant_id,
                        aggregate_type="run",
                        aggregate_id=parent_run_id,
                        kind="run.state_changed",
                        payload={
                            "from": str(prow["status_code"]),
                            "to": str(prow["status_code"]),
                            "cause": "subagent_settled",
                            "childRunId": claim.run_id,
                        },
                        actor={"type": "service", "id": "subagent_delegation"},
                        owner_user_id=claim.owner_user_id,
                        task_id=parent_task_id,
                        run_id=parent_run_id,
                    )
                    enqueue_run_job(
                        c,
                        tenant_id=claim.tenant_id,
                        task_id=parent_task_id,
                        run_id=parent_run_id,
                        kind="run.resume",
                        goal_revision=int(prow["goal_revision"]),
                        dedupe_key=f"run:{parent_run_id}:child_settled:{claim.run_id}",
                        event_id=ev,
                    )

    def _notify_event_task_terminal(
        self,
        claim: control.Claim,
        *,
        terminal_status: str,
        summary_text: str = "",
        error_code: str | None = None,
    ) -> None:
        """Route terminal notification for event-triggered Tasks through CAMP-C unified outbox (R5 / SPEC-GAP-0061)."""
        if terminal_status not in control.TERMINAL or not hasattr(self.db, "tx"):
            return
        try:
            from aiagent_event_ingestion.notification_intelligence import notify_event_task_terminal

            notify_event_task_terminal(
                self.db,
                tenant_id=claim.tenant_id,
                task_id=claim.task_id,
                run_id=claim.run_id,
                terminal_status=terminal_status,
                summary_text=summary_text,
                error_code=error_code,
            )
        except Exception as exc:
            log(logger, logging.WARNING, "event_task_terminal_notify_skipped", exc=type(exc).__name__)

    def _finish(self, claim: control.Claim, o: SegmentOutcome, last_attempt: bool = False) -> str:
        fault("worker_before_finish")
        try:
            if o.status == "FINAL":
                goal_spec = (
                    load_goal_spec(self.db, claim.tenant_id, claim.task_id, claim.goal_revision)
                    if hasattr(self.db, "tx")
                    else None
                )
                pg_ok, pg_reason = self._verify_persistent_goal_authority(claim, goal_spec=goal_spec)
                if not pg_ok:
                    pg_code = (pg_reason or "PERSISTENT_GOAL_AUTHORITY_DENIED")[:60]
                    if pg_code == "SCOPE_REVOKED":
                        state = control.settle_stopped(self.db, claim.tenant_id, claim.run_id, revoked=True)
                        if state != "SCOPE_RESTORED":
                            self._settle_child_delegation_if_any(claim, "FAILED", error_message="SCOPE_REVOKED")
                            self._settle_bound_persistent_goal(claim, "CANCELLED")
                            self._settle_bound_campaign_task(
                                claim, "CANCELLED", verified_success=False, error_code="SCOPE_REVOKED"
                            )
                        return "RETRY" if state == "SCOPE_RESTORED" else state
                    res = control.finish_segment(self.db, claim, "CANCELLED", result_text=o.text, error_code=pg_code)
                    self._settle_child_delegation_if_any(claim, res, error_message=pg_code)
                    self._settle_bound_persistent_goal(claim, res)
                    self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=pg_code)
                    self._notify_event_task_terminal(
                        claim, terminal_status=res, summary_text=o.text or "", error_code=pg_code
                    )
                    return res
                target_status, verify_err = self._verify_final_outcome(claim, o.text or "")
                if target_status == "STALE_GOAL":
                    control.release(self.db, claim)
                    return "STALE_GOAL"
                if target_status == "FENCED":
                    return "FENCED"
                if target_status == "WAITING_APPROVAL":
                    res = control.finish_segment(self.db, claim, "WAITING_APPROVAL")
                    if res in control.TERMINAL:
                        self._settle_child_delegation_if_any(claim, res, error_message=res)
                        self._settle_bound_persistent_goal(claim, res)
                        self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=res)
                    return res
                if target_status == "WAITING_INPUT":
                    res = control.finish_segment(self.db, claim, "WAITING_INPUT")
                    if res in control.TERMINAL:
                        self._settle_child_delegation_if_any(claim, res, error_message=res)
                        self._settle_bound_persistent_goal(claim, res)
                        self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=res)
                    return res
                if target_status == "FAILED":
                    res = control.finish_segment(
                        self.db, claim, "FAILED", result_text=o.text, error_code=verify_err or "VERIFICATION_FAILED"
                    )
                    self._settle_child_delegation_if_any(claim, res, result_summary=o.text, error_message=verify_err)
                    self._settle_bound_persistent_goal(claim, res)
                    self._settle_bound_campaign_task(
                        claim, res, verified_success=False, error_code=verify_err or "VERIFICATION_FAILED"
                    )
                    self._capture_verified_experience_post_task(
                        claim,
                        verifier_verdict="VERIFIED_FAILURE",
                        finish_result=res,
                        summary=o.text or "",
                        failure_reason=verify_err or "VERIFICATION_FAILED",
                    )
                    self._notify_event_task_terminal(
                        claim,
                        terminal_status=res,
                        summary_text=o.text or "",
                        error_code=verify_err or "VERIFICATION_FAILED",
                    )
                    return res
                if target_status == "PARTIAL":
                    res = control.finish_segment(
                        self.db, claim, "PARTIAL", result_text=o.text, error_code=verify_err or "VERIFICATION_PARTIAL"
                    )
                    self._settle_child_delegation_if_any(claim, res, result_summary=o.text, error_message=verify_err)
                    self._settle_bound_persistent_goal(claim, res)
                    self._settle_bound_campaign_task(
                        claim, res, verified_success=False, error_code=verify_err or "VERIFICATION_PARTIAL"
                    )
                    self._capture_verified_experience_post_task(
                        claim,
                        verifier_verdict="VERIFIED_PARTIAL",
                        finish_result=res,
                        summary=o.text or "",
                        failure_reason=verify_err or "VERIFICATION_PARTIAL",
                    )
                    self._notify_event_task_terminal(
                        claim,
                        terminal_status=res,
                        summary_text=o.text or "",
                        error_code=verify_err or "VERIFICATION_PARTIAL",
                    )
                    return res
                res = control.finish_segment(self.db, claim, "SUCCEEDED", result_text=o.text)
                self._settle_child_delegation_if_any(claim, res, result_summary=o.text)
                self._settle_bound_persistent_goal(claim, res)
                self._settle_bound_campaign_task(claim, res, verified_success=(res == "SUCCEEDED"))
                self._capture_verified_experience_post_task(
                    claim,
                    verifier_verdict="VERIFIED_SUCCESS",
                    finish_result=res,
                    summary=o.text or "",
                )
                self._notify_event_task_terminal(claim, terminal_status=res, summary_text=o.text or "")
                return res
            if o.status == "WAITING_SUBAGENT":
                control.release(self.db, claim)
                # If all child delegations settled before release finished, enqueue parent resume immediately (race-free).
                with self.db.tx(tenant=claim.tenant_id) as c:
                    rem = c.execute(
                        "SELECT COUNT(*) AS cnt FROM agent.subagent_delegations"
                        " WHERE tenant_id = %s AND parent_run_id = %s AND status IN ('queued', 'running', 'paused')",
                        (claim.tenant_id, claim.run_id),
                    ).fetchone()
                    if rem is not None and int(rem["cnt"]) == 0:
                        prow = c.execute(
                            "SELECT r.status_code, r.cancel_requested, r.pause_requested, t.goal_revision"
                            " FROM agent.runs r JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id"
                            " WHERE r.tenant_id = %s AND r.id = %s",
                            (claim.tenant_id, claim.run_id),
                        ).fetchone()
                        if (
                            prow is not None
                            and not bool(prow["cancel_requested"])
                            and not bool(prow["pause_requested"])
                            and str(prow["status_code"]) in ("CREATED", "RUNNING", "WAITING_INPUT")
                        ):
                            from aiagent_core.events import append_event, enqueue_run_job

                            ev = append_event(
                                c,
                                tenant_id=claim.tenant_id,
                                aggregate_type="run",
                                aggregate_id=claim.run_id,
                                kind="run.state_changed",
                                payload={
                                    "from": str(prow["status_code"]),
                                    "to": str(prow["status_code"]),
                                    "cause": "subagent_settled_before_release",
                                },
                                actor={"type": "service", "id": "subagent_delegation"},
                                owner_user_id=claim.owner_user_id,
                                task_id=claim.task_id,
                                run_id=claim.run_id,
                            )
                            enqueue_run_job(
                                c,
                                tenant_id=claim.tenant_id,
                                task_id=claim.task_id,
                                run_id=claim.run_id,
                                kind="run.resume",
                                goal_revision=int(prow["goal_revision"]),
                                dedupe_key=f"run:{claim.run_id}:child_settled_release:{o.detail or 'all'}",
                                event_id=ev,
                            )
                return "WAITING_SUBAGENT"
            if o.status == "AWAITING_APPROVAL":
                res = control.finish_segment(self.db, claim, "WAITING_APPROVAL")
                if res in control.TERMINAL:
                    self._settle_child_delegation_if_any(claim, res, error_message=res)
                    self._settle_bound_persistent_goal(claim, res)
                    self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=res)
                    self._notify_event_task_terminal(claim, terminal_status=res, error_code=res)
                return res
            if o.status == "WAITING_INPUT":
                res = control.finish_segment(self.db, claim, "WAITING_INPUT")
                if res in control.TERMINAL:
                    self._settle_child_delegation_if_any(claim, res, error_message=res)
                    self._settle_bound_persistent_goal(claim, res)
                    self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=res)
                    self._notify_event_task_terminal(claim, terminal_status=res, error_code=res)
                return res
            if o.status == "UNKNOWN_EFFECT":
                res = control.finish_segment(self.db, claim, "WAITING_RECONCILIATION", error_code="UNKNOWN_EFFECT")
                self._settle_bound_campaign_task(
                    claim,
                    "WAITING_RECONCILIATION",
                    verified_success=False,
                    effect_state="UNKNOWN",
                    error_code="UNKNOWN_EFFECT",
                )
                return res
            if o.status == "CANCELLED":
                res = control.finish_segment(self.db, claim, "CANCELLED")
                self._settle_child_delegation_if_any(claim, res, error_message=o.detail or "CANCELLED")
                self._settle_bound_persistent_goal(claim, res)
                self._settle_bound_campaign_task(claim, res, verified_success=False, error_code="CANCELLED")
                self._notify_event_task_terminal(claim, terminal_status=res, error_code="CANCELLED")
                return res
            if o.status == "PAUSED":
                res = control.finish_segment(self.db, claim, "PAUSED")
                if res in control.TERMINAL:
                    self._settle_child_delegation_if_any(claim, res, error_message=res)
                    self._settle_bound_persistent_goal(claim, res)
                    self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=res)
                    self._notify_event_task_terminal(claim, terminal_status=res, error_code=res)
                return res
            if o.status == "REVOKED":
                err_code = (o.detail or "SCOPE_REVOKED")[:60]
                if err_code == "SCOPE_REVOKED":
                    state = control.settle_stopped(self.db, claim.tenant_id, claim.run_id, revoked=True)
                    if state != "SCOPE_RESTORED":
                        self._settle_child_delegation_if_any(claim, "FAILED", error_message="SCOPE_REVOKED")
                        self._settle_bound_persistent_goal(claim, "CANCELLED")
                        self._settle_bound_campaign_task(
                            claim, "CANCELLED", verified_success=False, error_code="SCOPE_REVOKED"
                        )
                        self._notify_event_task_terminal(claim, terminal_status="CANCELLED", error_code="SCOPE_REVOKED")
                    return "RETRY" if state == "SCOPE_RESTORED" else state
                res = control.finish_segment(self.db, claim, "CANCELLED", error_code=err_code)
                self._settle_child_delegation_if_any(claim, res, error_message=err_code)
                self._settle_bound_persistent_goal(claim, res)
                self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=err_code)
                self._notify_event_task_terminal(claim, terminal_status=res, error_code=err_code)
                return res
            if o.status == "PARTIAL":
                err_code = (o.detail or "PARTIAL")[:60]
                res = control.finish_segment(self.db, claim, "PARTIAL", result_text=o.text, error_code=err_code)
                self._settle_child_delegation_if_any(
                    claim, res, result_summary=o.text, error_message=o.detail or "PARTIAL"
                )
                self._settle_bound_persistent_goal(claim, res)
                self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=err_code)
                self._notify_event_task_terminal(
                    claim, terminal_status=res, summary_text=o.text or "", error_code=err_code
                )
                return res
            if o.status == "BUDGET":
                res = control.finish_segment(self.db, claim, "BUDGET_EXHAUSTED", error_code="BUDGET_EXHAUSTED")
                self._settle_child_delegation_if_any(claim, res, error_message="BUDGET_EXHAUSTED")
                self._settle_bound_persistent_goal(claim, res)
                self._settle_bound_campaign_task(claim, res, verified_success=False, error_code="BUDGET_EXHAUSTED")
                self._notify_event_task_terminal(claim, terminal_status=res, error_code="BUDGET_EXHAUSTED")
                return res
            if o.status == "STALEGOAL":
                control.release(self.db, claim)
                return "STALE_GOAL"
            if o.status == "FENCEDOUT":
                return "FENCED"
            if last_attempt:  # retries exhausted: the run must not stay RUNNING behind a dead-lettered job
                err_c = (o.detail or "ERROR")[:60]
                res = control.finish_segment(self.db, claim, "FAILED", error_code=err_c)
                self._settle_child_delegation_if_any(claim, res, error_message=err_c)
                self._settle_bound_persistent_goal(claim, res)
                self._settle_bound_campaign_task(claim, res, verified_success=False, error_code=err_c)
                self._notify_event_task_terminal(claim, terminal_status=res, error_code=err_c)
                return res
            control.release(self.db, claim)
            return "RETRY"  # ERROR / REBUILD exhausted: queue retry with backoff
        except control.Cancelled:
            self._settle_child_delegation_if_any(claim, "CANCELLED", error_message="CANCELLED")
            self._notify_event_task_terminal(claim, terminal_status="CANCELLED", error_code="CANCELLED")
            return "CANCELLED"
        except control.Paused:
            return control.finish_segment(self.db, claim, "PAUSED")
        except control.ScopeRevoked:
            res = control.settle_stopped(self.db, claim.tenant_id, claim.run_id, revoked=True)
            if res != "SCOPE_RESTORED":
                self._settle_child_delegation_if_any(claim, "CANCELLED", error_message="SCOPE_REVOKED")
                self._settle_bound_persistent_goal(claim, "CANCELLED")
                self._settle_bound_campaign_task(claim, "CANCELLED", verified_success=False, error_code="SCOPE_REVOKED")
                self._notify_event_task_terminal(claim, terminal_status="CANCELLED", error_code="SCOPE_REVOKED")
            return res
        except (control.FencedOut, control.RunTerminal):
            return "FENCED"
        except control.StaleGoal:
            control.release(self.db, claim)
            return "STALE_GOAL"

    async def _heartbeat(
        self,
        claim: control.Claim,
        job: Job,
        *,
        segment_task: asyncio.Task[Any] | None = None,
    ) -> None:
        lease_interval = self.lease_s / 3
        check_interval = min(1.0, lease_interval)
        loop = asyncio.get_running_loop()
        last_lease_hb = loop.time()
        while True:
            await asyncio.sleep(check_interval)
            admit = config.check_untrusted_admission_allowed("runtime_worker")
            if not admit.allowed:
                log(
                    logger,
                    logging.WARNING,
                    "attestation revoked during active segment; releasing claim and cancelling task",
                    run=claim.run_id,
                    reason=admit.revoked_reason or admit.failure_reason,
                )
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(control.release, self.db, claim)
                if segment_task is not None and not segment_task.done():
                    segment_task.cancel()
                return
            now_mono = loop.time()
            if now_mono - last_lease_hb < lease_interval:
                continue
            last_lease_hb = now_mono
            ok_run = await asyncio.to_thread(control.heartbeat, self.db, claim, lease_s=self.lease_s)
            ok_job = await asyncio.to_thread(self.queue.heartbeat, job, self.lease_s)
            if not ok_run:
                log(logger, logging.WARNING, "lease lost", run=claim.run_id, job_alive=ok_job)
                return  # gateways refuse the stale fence at the next admission


def _build_dev_runner(
    db: Database,
    gws: Gateways,
    *,
    model: str,
    governor: ResourceGovernor,
    boundary_factory: Any = None,
) -> Any:
    if not config.development_production_allowed():
        return None
    try:
        from aiagent_development.model_driver import build_development_runner_from_env
    except ImportError:
        return None
    return build_development_runner_from_env(
        db,
        gws,
        model=model,
        governor=governor,
        boundary_factory=boundary_factory,
    )


def build_from_env(*, dev_boundary_factory: Any = None) -> tuple[RuntimeWorker, Database, DeepAgentsRuntime]:
    gov = ResourceGovernor()
    keys = {k: bytes.fromhex(config.require_secret(f"AIAGENT_RUNTIME_{k.upper()}_RPC_KEY")) for k in ("model", "tool")}
    db = Database(
        config.require_secret("AIAGENT_RUNTIME_DSN"),
        max_size=resources.db_pool_max_size("runtime", default=16),
        name="runtime",
    )
    tool_rpc = RpcClient(config.env("AIAGENT_TOOL_GATEWAY_ENDPOINT"), "runtime", keys["tool"])
    sandbox_receipt_reader: Any = None
    sandbox_ep = (os.environ.get("AIAGENT_SANDBOX_ENDPOINT") or "").strip()
    if sandbox_ep:
        # Thin ToolGateway RPC-backed receipt reader: keeps DB/HMAC authority inside ToolGateway.
        class _RpcReceiptReaderFactory:
            def __init__(self, rpc: RpcClient) -> None:
                self._rpc = rpc

            def for_claim(self, claim: control.Claim) -> Any:
                rpc = self._rpc

                class _BoundRpcReceiptReader:
                    def preflight(self, workspace_id: str, revision: int, target_commit_sha: str) -> None:
                        res = asyncio.run(
                            rpc.call(
                                "sandbox.preflight",
                                {
                                    "claim": claim.to_wire(),
                                    "workspaceId": workspace_id,
                                    "revision": revision,
                                    "targetCommitSha": target_commit_sha,
                                },
                            )
                        )
                        if not isinstance(res, dict) or not res.get("ok"):
                            raise RuntimeError("SANDBOX_PREFLIGHT_REJECTED")

                    def __call__(self, execution_id: str, receipt_id: str) -> tuple[dict[str, Any], str]:
                        res = asyncio.run(
                            rpc.call(
                                "sandbox.read_receipt",
                                {
                                    "claim": claim.to_wire(),
                                    "executionId": execution_id,
                                    "receiptId": receipt_id,
                                },
                            )
                        )
                        if (
                            not isinstance(res, dict)
                            or not isinstance(res.get("payload"), dict)
                            or not isinstance(res.get("digest"), str)
                        ):
                            raise RuntimeError("SANDBOX_RECEIPT_UNAVAILABLE")
                        return dict(res["payload"]), str(res["digest"])

                return _BoundRpcReceiptReader()

        sandbox_receipt_reader = _RpcReceiptReaderFactory(tool_rpc)
    gws = Gateways(
        RpcClient(config.env("AIAGENT_MODEL_GATEWAY_ENDPOINT"), "runtime", keys["model"]),
        tool_rpc,
        sandbox_receipt_reader=sandbox_receipt_reader,
    )
    default_model = os.environ.get("AIAGENT_MODEL", "fake-gateway")
    dev_runner = _build_dev_runner(
        db,
        gws,
        model=default_model,
        governor=gov,
        boundary_factory=dev_boundary_factory,
    )
    rt = DeepAgentsRuntime(
        db,
        config.require_secret("AIAGENT_CHECKPOINTER_DSN"),
        gws,
        model=default_model,
        max_input_tokens=config.env_int("AIAGENT_MAX_INPUT_TOKENS", 100_000),
        checkpointer_max_size=resources.db_pool_max_size("checkpointer", default=8),
        dev_runner=dev_runner,
    )
    w = RuntimeWorker(
        db,
        rt,
        worker_id=os.environ.get("AIAGENT_WORKER_ID", f"{socket.gethostname()}:{os.getpid()}"),
        concurrency=resources.worker_concurrency_limit(default=2),
        lease_s=float(config.env_int("AIAGENT_LEASE_S", 30)),
        governor=gov,
    )
    return w, db, rt


async def main_async() -> None:
    setup("runtime_worker")
    config.require_isolation("runtime_worker")
    resources.enforce_startup_feasibility("runtime_worker")
    w, db, rt = build_from_env()
    with db.conn() as c:
        check_compatible(c)
    life = Lifecycle(
        "runtime_worker",
        health_port=config.env_int("AIAGENT_HEALTH_PORT", 0) or None,
        health_host=os.environ.get("AIAGENT_HEALTH_HOST", "127.0.0.1"),
        governor=w.governor,
    )
    life.install_signals()
    await rt.launch()
    await life.start_health()
    once = os.environ.get("AIAGENT_WORKER_ONCE") == "1"
    loop_task = asyncio.create_task(w.run(life.stopping, idle_exit=once))
    stop_task = asyncio.create_task(life.stopping.wait())
    await asyncio.wait({loop_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
    if not loop_task.done():
        await w.drain(float(os.environ.get("AIAGENT_DRAIN_S", "25")))
        loop_task.cancel()
        with contextlib.suppress(BaseException):
            await loop_task
    stop_task.cancel()
    await rt.close()
    await life.close()
    db.close()


def main() -> None:
    from aiagent_core.fault_injection import validate_fault_injection_config

    validate_fault_injection_config()
    from aiagent_core.telemetry import configure_telemetry

    configure_telemetry(service_name="aiagent-worker")
    import sys

    if sys.platform == "win32":  # psycopg async needs a selector loop on Windows (development only)
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # type: ignore[attr-defined]
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
