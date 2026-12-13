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
import logging
import os
import socket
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

                def _mk_mw_ctx(phase: MiddlewarePhase, *, error: str | None = None) -> MiddlewareContext:
                    pressure_ok = bool(self.governor.can_claim()[0])
                    return MiddlewareContext(
                        run_id=claim.run_id,
                        tenant_id=claim.tenant_id,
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
                    res_dec = await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_RESUME))
                    if not res_dec.allow:
                        return _deny_outcome(res_dec, "RESUME_BLOCKED")

                mw_decision = await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.BEFORE_PLAN))
                if not mw_decision.allow:
                    return _deny_outcome(mw_decision, "MIDDLEWARE_BLOCKED")

                exec_plan = await asyncio.to_thread(self._build_or_load_execution_plan, claim, goal_spec)

                after_plan_dec = await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.AFTER_PLAN))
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
                    base_mws = list(getattr(self.middleware_chain, "_middlewares", ()))
                    seg_mw_chain = MiddlewareChain(
                        [*base_mws, _PersistentGoalAuthorityMiddleware(self, claim, goal_spec)]
                    )
                    run_kwargs["middleware_chain"] = seg_mw_chain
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
                    fin_dec = await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.BEFORE_FINALIZATION))
                    if not fin_dec.allow:
                        return _deny_outcome(fin_dec, "FINALIZATION_BLOCKED")
                    ver_dec = await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.BEFORE_VERIFY))
                    if not ver_dec.allow:
                        return SegmentOutcome("ERROR", detail=ver_dec.reason[:60] or "VERIFY_BLOCKED")
                elif seg_out.status == "CANCELLED":
                    await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_CANCEL))
                elif seg_out.status == "PAUSED":
                    await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_PAUSE))
                elif seg_out.status == "ERROR":
                    await self.middleware_chain.run(_mk_mw_ctx(MiddlewarePhase.ON_ERROR, error=seg_out.detail))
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

    async def _run_post_task_memory_extraction(self, claim: control.Claim, *, final_text: str) -> int:
        """Autonomous post-task Mem0 extraction via ModelGateway -> ManagedMem0Extractor -> PG (R5-2).

        Fail-closed & default-OFF:
        - Requires config.memory_extraction_availability_decision() == (True, ...).
        - Requires server-verified canonical consent in agent.memory_consents ('managed_mem0').
        - Uses pinned mem0ai==2.2.1 USER_MEMORY_EXTRACTION_PROMPT via ModelGateway stream='subagent:memory_extract'.
        - Never breaks or fails the user's completed Task if extraction fails or is unavailable.
        """
        allowed, _reason = config.memory_extraction_availability_decision()
        if not allowed or self.runtime is None or getattr(self.runtime, "gw", None) is None:
            return 0
        try:
            from aiagent_memory.feedback_learning import FeedbackScope, PostgresFeedbackLearningStore
            from aiagent_memory.managed_mem0 import (
                ManagedMem0Extractor,
                MemoryPolicyMode,
                load_pinned_mem0_prompts,
                normalize_mem0_raw_output,
            )
        except ImportError:
            return 0

        import json as _json

        def _load_context() -> tuple[bool, str, str, dict[str, Any]]:
            with self.db.conn() as c:
                consent_row = c.execute(
                    "SELECT agent.memory_consent_granted(%s::uuid, %s::uuid, %s) AS ok",
                    (claim.tenant_id, claim.owner_user_id, "managed_mem0"),
                ).fetchone()
                if consent_row is None or not bool(consent_row["ok"]):
                    return False, "", "", {}
                t_row = c.execute(
                    "SELECT workspace_id::text FROM agent.tasks WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if t_row is None:
                    return False, "", "", {}
                ws_id = str(t_row["workspace_id"])
                transcript_rows = control.transcript(c, claim.tenant_id, claim.run_id, "main")
                lines: list[str] = []
                for entry in transcript_rows[-12:]:
                    kind = str(entry.get("kind", ""))
                    content = str(entry.get("content") or "").strip()
                    if kind in ("user", "assistant") and content:
                        lines.append(f"{kind}: {content}")
                if final_text.strip():
                    lines.append(f"assistant: {final_text.strip()}")
                existing = PostgresFeedbackLearningStore(c).resolve_deterministic(
                    tenant_id=claim.tenant_id,
                    owner_user_id=claim.owner_user_id,
                    workspace_id=ws_id,
                    scopes={FeedbackScope.USER: claim.owner_user_id, FeedbackScope.WORKSPACE: ws_id},
                )
                return True, ws_id, "\n".join(lines)[:8000], existing

        try:
            ok_consent, ws_id, conversation_text, existing = await asyncio.to_thread(_load_context)
            if not ok_consent or not conversation_text.strip():
                return 0
            prompts = load_pinned_mem0_prompts(enabled=True)
            system_prompt = prompts.get("user_extraction", "")
            if not system_prompt:
                return 0
            body = {
                "claim": claim.to_wire(),
                "stream": "subagent:memory_extract",
                "system": system_prompt,
                "messages": [{"role": "user", "content": conversation_text}],
                "tools": [],
                "model": getattr(self.runtime, "model", "fake-gateway"),
                "streamDeltas": False,
            }
            result_data: dict[str, Any] | None = None
            async for kind, data in self.runtime.gw.model.stream("model.complete", body):
                if kind == "result" and isinstance(data, dict):
                    result_data = data
            if not result_data:
                return 0
            msg = result_data.get("message")
            raw_content = str(msg.get("content", "")) if isinstance(msg, dict) else ""
            del _json
            raw_facts = normalize_mem0_raw_output(raw_content)
            if not raw_facts:
                return 0

            autosave_ok, _ = config.semantic_autosave_availability_decision()
            mode = MemoryPolicyMode.CONSENTED_AUTOSAVE if autosave_ok else MemoryPolicyMode.EXTRACT_CANDIDATES
            extractor = ManagedMem0Extractor(mode=mode)
            candidates = extractor.extract_candidates(
                tenant_id=claim.tenant_id,
                owner_user_id=claim.owner_user_id,
                workspace_id=ws_id,
                scope=FeedbackScope.USER,
                scope_id=claim.owner_user_id,
                source_ref=claim.task_id,
                source_revision=max(1, claim.goal_revision),
                consent_granted=True,
                trusted_source=True,
                raw_facts=[f for f in raw_facts if isinstance(f, dict)],
                existing_entries=existing,
            )
            if not candidates:
                return 0

            def _persist() -> int:
                with self.db.tx() as c:
                    saved = extractor.apply_consented_candidates_to_pg(conn=c, candidates=candidates)
                    return len(saved)

            return await asyncio.to_thread(_persist)
        except Exception as exc:
            log(
                logger,
                logging.WARNING,
                "post-task memory extraction skipped",
                run=claim.run_id,
                exc=type(exc).__name__,
            )
            return 0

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
                elif isinstance(tool_args, dict) and isinstance(tool_args.get("provider"), str):
                    inferred_provider = str(tool_args["provider"]).strip().lower()
                elif "." in t_clean:
                    inferred_provider = t_clean.split(".", 1)[0].strip().lower()
                if allowed_providers and inferred_provider and inferred_provider not in allowed_providers:
                    return False, f"PERSISTENT_GOAL_PROVIDER_NOT_ALLOWED:{inferred_provider}"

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
                           AND tool_key = %s
                           AND decision_code = 'APPROVED'
                           AND (expires_at IS NULL OR expires_at > now())
                           AND (request_sha256 IS NULL OR request_sha256 IN (%s, %s))
                         LIMIT 1
                        """,
                        (claim.tenant_id, claim.run_id, t_clean, gw_sha, tuple_sha),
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
                           r.restore_incarnation AS run_restore_incarnation,
                           s.restore_incarnation AS current_restore_incarnation
                      FROM agent.runs r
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
        with self.db.tx(tenant=claim.tenant_id) as c:
            row = c.execute(
                "SELECT status_code, lease_epoch, cancel_requested FROM agent.runs WHERE tenant_id=%s AND id=%s",
                (claim.tenant_id, claim.run_id),
            ).fetchone()
            if row is not None:
                if bool(row.get("cancel_requested")) or str(row.get("status_code") or "") in (
                    "CANCELLED",
                    "CANCELLING",
                ):
                    cancelled = True
                if int(row.get("lease_epoch", 0)) != int(claim.lease_epoch):
                    fenced = True
        return {
            "spent_micro_usd": spent_micro,
            "budget_micro_usd": budget_micro,
            "resource_pressure_ok": pressure_ok,
            "lease_epoch": claim.lease_epoch,
            "metadata": {"cancelled": cancelled, "fenced": fenced},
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
                    self._settle_child_delegation_if_any(claim, "CANCELLED", error_message=pg_code)
                    self._settle_bound_persistent_goal(claim, "CANCELLED")
                    self._settle_bound_campaign_task(claim, "CANCELLED", verified_success=False, error_code=pg_code)
                    return res
                target_status, verify_err = self._verify_final_outcome(claim, o.text or "")
                if target_status == "STALE_GOAL":
                    control.release(self.db, claim)
                    return "STALE_GOAL"
                if target_status == "FENCED":
                    return "FENCED"
                if target_status == "WAITING_APPROVAL":
                    return control.finish_segment(self.db, claim, "WAITING_APPROVAL")
                if target_status == "WAITING_INPUT":
                    return control.finish_segment(self.db, claim, "WAITING_INPUT")
                if target_status == "FAILED":
                    res = control.finish_segment(
                        self.db, claim, "FAILED", result_text=o.text, error_code=verify_err or "VERIFICATION_FAILED"
                    )
                    self._settle_child_delegation_if_any(
                        claim, "FAILED", result_summary=o.text, error_message=verify_err
                    )
                    self._settle_bound_persistent_goal(claim, "FAILED")
                    self._settle_bound_campaign_task(
                        claim, "FAILED", verified_success=False, error_code=verify_err or "VERIFICATION_FAILED"
                    )
                    return res
                if target_status == "PARTIAL":
                    res = control.finish_segment(
                        self.db, claim, "PARTIAL", result_text=o.text, error_code=verify_err or "VERIFICATION_PARTIAL"
                    )
                    self._settle_child_delegation_if_any(
                        claim, "PARTIAL", result_summary=o.text, error_message=verify_err
                    )
                    self._settle_bound_persistent_goal(claim, "PARTIAL")
                    self._settle_bound_campaign_task(
                        claim, "PARTIAL", verified_success=False, error_code=verify_err or "VERIFICATION_PARTIAL"
                    )
                    return res
                res = control.finish_segment(self.db, claim, "SUCCEEDED", result_text=o.text)
                self._settle_child_delegation_if_any(claim, "SUCCEEDED", result_summary=o.text)
                self._settle_bound_persistent_goal(claim, "SUCCEEDED")
                self._settle_bound_campaign_task(claim, "SUCCEEDED", verified_success=True)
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
                return control.finish_segment(self.db, claim, "WAITING_APPROVAL")
            if o.status == "WAITING_INPUT":
                return control.finish_segment(self.db, claim, "WAITING_INPUT")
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
                self._settle_child_delegation_if_any(claim, "CANCELLED", error_message=o.detail or "CANCELLED")
                self._settle_bound_persistent_goal(claim, "CANCELLED")
                self._settle_bound_campaign_task(claim, "CANCELLED", verified_success=False, error_code="CANCELLED")
                return res
            if o.status == "PAUSED":
                return control.finish_segment(self.db, claim, "PAUSED")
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
                    return "RETRY" if state == "SCOPE_RESTORED" else state
                res = control.finish_segment(self.db, claim, "CANCELLED", error_code=err_code)
                self._settle_child_delegation_if_any(claim, "CANCELLED", error_message=err_code)
                self._settle_bound_persistent_goal(claim, "CANCELLED")
                self._settle_bound_campaign_task(claim, "CANCELLED", verified_success=False, error_code=err_code)
                return res
            if o.status == "PARTIAL":
                err_code = (o.detail or "PARTIAL")[:60]
                res = control.finish_segment(self.db, claim, "PARTIAL", result_text=o.text, error_code=err_code)
                self._settle_child_delegation_if_any(
                    claim, "PARTIAL", result_summary=o.text, error_message=o.detail or "PARTIAL"
                )
                self._settle_bound_persistent_goal(claim, "PARTIAL")
                self._settle_bound_campaign_task(claim, "PARTIAL", verified_success=False, error_code=err_code)
                return res
            if o.status == "BUDGET":
                res = control.finish_segment(self.db, claim, "BUDGET_EXHAUSTED", error_code="BUDGET_EXHAUSTED")
                self._settle_child_delegation_if_any(claim, "BUDGET_EXHAUSTED", error_message="BUDGET_EXHAUSTED")
                self._settle_bound_persistent_goal(claim, "BUDGET_EXHAUSTED")
                self._settle_bound_campaign_task(
                    claim, "BUDGET_EXHAUSTED", verified_success=False, error_code="BUDGET_EXHAUSTED"
                )
                return res
            if o.status == "STALEGOAL":
                control.release(self.db, claim)
                return "STALE_GOAL"
            if o.status == "FENCEDOUT":
                return "FENCED"
            if last_attempt:  # retries exhausted: the run must not stay RUNNING behind a dead-lettered job
                res = control.finish_segment(self.db, claim, "FAILED", error_code=(o.detail or "ERROR")[:60])
                self._settle_child_delegation_if_any(claim, "FAILED", error_message=(o.detail or "ERROR")[:60])
                self._settle_bound_persistent_goal(claim, "FAILED")
                self._settle_bound_campaign_task(
                    claim, "FAILED", verified_success=False, error_code=(o.detail or "ERROR")[:60]
                )
                return res
            control.release(self.db, claim)
            return "RETRY"  # ERROR / REBUILD exhausted: queue retry with backoff
        except control.Cancelled:
            self._settle_child_delegation_if_any(claim, "CANCELLED", error_message="CANCELLED")
            return "CANCELLED"
        except control.Paused:
            return control.finish_segment(self.db, claim, "PAUSED")
        except control.ScopeRevoked:
            res = control.settle_stopped(self.db, claim.tenant_id, claim.run_id, revoked=True)
            if res != "SCOPE_RESTORED":
                self._settle_child_delegation_if_any(claim, "CANCELLED", error_message="SCOPE_REVOKED")
                self._settle_bound_persistent_goal(claim, "CANCELLED")
                self._settle_bound_campaign_task(claim, "CANCELLED", verified_success=False, error_code="SCOPE_REVOKED")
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
    if config.profile() == "production":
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
    gws = Gateways(
        RpcClient(config.env("AIAGENT_MODEL_GATEWAY_ENDPOINT"), "runtime", keys["model"]),
        RpcClient(config.env("AIAGENT_TOOL_GATEWAY_ENDPOINT"), "runtime", keys["tool"]),
    )
    db = Database(
        config.require_secret("AIAGENT_RUNTIME_DSN"),
        max_size=resources.db_pool_max_size("runtime", default=16),
        name="runtime",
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
