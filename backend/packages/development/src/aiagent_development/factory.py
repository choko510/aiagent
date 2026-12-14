"""Sandbox Cell gateway adapter and 3-role independent MultiReviewer / FeatureFactory vertical slice."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from aiagent_core import config, control
from aiagent_core.db import Database
from aiagent_domain import sha256_hex

from .adaptive_testing import AdaptiveGateResult, AdaptiveTestingGate, AdaptiveTestPlan
from .contracts import (
    Cycle,
    EffectUnknown,
    ExecutionEvidence,
    ExecutionRequest,
    InvalidEvidence,
    PatchArtifact,
    Phase,
    ProjectScope,
    ReviewVerdict,
    RunFence,
    TaskPlan,
)
from .ntlint_report import NtlintReport
from .ports import SandboxExecutionPort
from .workflow import DevelopmentWorkflow

_LOGGER = logging.getLogger("aiagent.development.factory")


def _complete_sandbox_result(result: Any) -> dict[str, Any]:
    """Require a complete command result; intent settlement alone is not success."""
    if (
        not isinstance(result, dict)
        or type(result.get("exitCode")) is not int
        or result.get("timedOut") is not False
        or result.get("truncated") is not False
        or result.get("outcome") not in {"EXITED_ZERO", "NONZERO_EXIT"}
        or (result["exitCode"] == 0) != (result["outcome"] == "EXITED_ZERO")
    ):
        raise InvalidEvidence("sandbox result incomplete or invalid")
    return result


class ToolGatewaySandboxAdapter(SandboxExecutionPort):
    """Bridges DevelopmentWorkflow SandboxExecutionPort -> ToolGateway (`sandbox_exec` inside isolated Cell)."""

    def __init__(
        self,
        db_model: Database,
        gateway: Any,
        claim: control.Claim,
        *,
        cwd_relative: str = ".",
        receipt_reader: Callable[[str, str], tuple[dict[str, object], str]] | None = None,
    ) -> None:
        self._db_model = db_model
        self._gateway = gateway
        self._claim = claim
        self._cwd_relative = cwd_relative
        self._receipt_reader = receipt_reader

    def execute(self, request: ExecutionRequest) -> ExecutionEvidence:  # noqa: PLR0912, PLR0915
        if self._receipt_reader is None or not config.development_production_allowed():
            raise InvalidEvidence("sandbox execution requires verified workspace and test identity contracts")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise InvalidEvidence("synchronous sandbox adapter requires a worker thread")
        claim, scope, run = self._claim, request.project, request.run
        if (
            scope.tenant_id != claim.tenant_id
            or scope.owner_user_id != claim.owner_user_id
            or (run.task_id, run.run_id, run.goal_revision, run.lease_epoch, run.restore_incarnation, run.worker_ref)
            != (
                claim.task_id,
                claim.run_id,
                claim.goal_revision,
                claim.lease_epoch,
                claim.restore_incarnation,
                claim.worker_ref,
            )
            or self._cwd_relative != "."
            or not scope.workspace_revision.isascii()
            or not scope.workspace_revision.isdecimal()
            or str(int(scope.workspace_revision)) != scope.workspace_revision
            or int(scope.workspace_revision) < 1
            or request.target_commit_sha is None
        ):
            raise InvalidEvidence("sandbox request scope mismatch")
        preflight = getattr(self._receipt_reader, "preflight", None)
        if not callable(preflight):
            raise InvalidEvidence("sandbox snapshot authority unavailable")
        revision = request.snapshot_revision if request.snapshot_revision is not None else int(scope.workspace_revision)
        try:
            preflight(scope.workspace_id, revision, request.target_commit_sha)
        except Exception as exc:
            raise InvalidEvidence("sandbox snapshot authority rejected") from exc
        args: dict[str, Any] = {
            "argv": list(request.argv),
            "cwdRelative": self._cwd_relative,
        }
        call_id = "dev_" + sha256_hex({"run": claim.run_id, "intent": request.intent_ref})[:32]
        with self._db_model.tx(tenant=claim.tenant_id) as c:
            current = control.check_current(c, claim)
            if str(current["workspace_id"]) != scope.workspace_id:
                raise InvalidEvidence("sandbox workspace mismatch")
            existing = control.find_proposal(c, claim.tenant_id, claim.run_id, call_id)
            if existing is None:
                control.append_head(
                    c,
                    claim,
                    "assistant",
                    {
                        "kind": "assistant",
                        "content": "",
                        "tool_calls": [{"id": call_id, "name": "sandbox_exec", "args": args}],
                    },
                    writer="development_cell_adapter",
                    request_key=sha256_hex({"version": "dev-command-proposal-v1", "call": call_id, "args": args}),
                )
            elif existing[0].get("name") != "sandbox_exec" or existing[0].get("args") != args:
                raise InvalidEvidence("sandbox intent conflicts with committed proposal")

        async def _submit_gateway() -> dict[str, Any]:
            if hasattr(self._gateway, "submit"):
                return dict(await self._gateway.submit(claim, call_id, "sandbox_exec", args))
            if hasattr(self._gateway, "call"):
                return dict(
                    await self._gateway.call(
                        "tool.submit",
                        {
                            "claim": claim.to_wire(),
                            "toolCallId": call_id,
                            "tool": "sandbox_exec",
                            "args": args,
                        },
                    )
                )
            raise RuntimeError("TOOL_GATEWAY_UNWIRED")

        try:
            result = asyncio.run(_submit_gateway())
        except Exception as exc:
            raise EffectUnknown("sandbox command dispatch requires reconciliation") from exc
        if result.get("status") == "UNKNOWN":
            raise EffectUnknown("sandbox command outcome requires reconciliation")
        if result.get("status") != "CONFIRMED":
            if result.get("status") in ("DENIED", "FAILED", "REVOKED", "EXPIRED", "CANCELLED"):
                raise InvalidEvidence("sandbox command was not admitted")
            raise EffectUnknown("sandbox command outcome requires reconciliation")
        if not isinstance(result.get("result"), dict):
            raise EffectUnknown("sandbox command receipt unavailable")
        response = result["result"]
        execution_id, receipt_id = response.get("executionId"), response.get("receiptId")
        if not isinstance(execution_id, str) or not isinstance(receipt_id, str):
            raise EffectUnknown("sandbox command receipt unavailable")
        try:
            payload, digest = self._receipt_reader(execution_id, receipt_id)
        except Exception as exc:
            raise EffectUnknown("sandbox command receipt requires reconciliation") from exc
        if not isinstance(payload, dict) or not isinstance(digest, str):
            raise EffectUnknown("sandbox command receipt unavailable")
        expected = {
            "tenant": claim.tenant_id,
            "owner": claim.owner_user_id,
            "task": claim.task_id,
            "run": claim.run_id,
            "goal": claim.goal_revision,
            "lease": claim.lease_epoch,
            "workspace": scope.workspace_id,
            "workspace_revision": revision,
            "execution": execution_id,
            "attempt": response.get("toolAttemptId"),
            "kind": request.kind,
            "test_id": request.test_id,
            "toolchain_sha256": request.toolchain_digest,
            "source_commit": request.target_commit_sha,
        }
        if (
            any(payload.get(k) != v for k, v in expected.items())
            or response.get("bodySha256") != digest
            or type(payload.get("exit_code")) is not int
            or type(payload.get("timed_out")) is not bool
            or type(payload.get("truncated")) is not bool
            or not isinstance(payload.get("source_commit"), str)
        ):
            raise EffectUnknown("sandbox command receipt mismatch")
        try:
            return ExecutionEvidence(
                request.intent_ref,
                request.run,
                request.kind,
                cast(int, payload["exit_code"]),
                True,
                digest,
                request.toolchain_digest,
                "",
                "",
                cast(str, payload["source_commit"]),
                request.test_id,
                "command:" + receipt_id,
                cast(bool, payload["timed_out"]),
                cast(bool, payload["truncated"]),
                revision,
                float(dur_raw)
                if isinstance((dur_raw := payload.get("duration_ms")), int | float) and not isinstance(dur_raw, bool)
                else None,
                float(cpu_raw)
                if isinstance((cpu_raw := payload.get("cpu_ms")), int | float) and not isinstance(cpu_raw, bool)
                else None,
                rss_raw if type(rss_raw := payload.get("max_rss_bytes")) is int else None,
                out_raw if type(out_raw := payload.get("output_bytes")) is int else None,
            )
        except InvalidEvidence as exc:
            raise EffectUnknown("sandbox command receipt mismatch") from exc


@dataclass(frozen=True, slots=True)
class ReviewerCheckSpec:
    role: str  # functional | security | ui-e2e
    reviewer_task_id: str
    evaluator: Callable[[Cycle], ReviewVerdict]
    evaluator_with_ntlint: Callable[[Cycle, NtlintReport], ReviewVerdict] | None = None


class MultiReviewerRunner:
    """Runs independent 3-role reviews against exact commit SHA and coordinates P0/P1 repair rounds."""

    def __init__(
        self,
        workflow: DevelopmentWorkflow,
        specs: tuple[ReviewerCheckSpec, ...],
        *,
        ntlint_loader: Callable[[ProjectScope, RunFence, str], NtlintReport | None] | None = None,
    ) -> None:
        if {s.role for s in specs} != {"functional", "security", "ui-e2e"} or len(specs) != 3:
            raise InvalidEvidence("exactly functional, security, ui-e2e reviewer specs required")
        self._workflow = workflow
        self._specs = specs
        # A configured loader must rehydrate an authenticated Artifact scoped
        # to the supplied owner, Run fence and exact SHA. There is no default.
        self._ntlint_loader = ntlint_loader

    def run_review_round(self, scope: ProjectScope, cycle_id: str) -> Cycle:
        c = self._workflow._load(scope, cycle_id)
        report: NtlintReport | None = None
        if c.commit is not None and self._ntlint_loader is not None:
            self._workflow._ensure_review_head(c)
            try:
                candidate = self._ntlint_loader(c.scope, c.run, c.commit.commit_sha)
                if candidate is not None and candidate.complete and candidate.source_sha == c.commit.commit_sha:
                    report = candidate
            except Exception:  # noqa: BLE001 - optional diagnostic cannot block required review
                report = None
        for spec in self._specs:
            # Report fields are untrusted evidence, not commands or ReviewFinding
            # objects. Each independent reviewer remains responsible for its verdict.
            verdict = (
                spec.evaluator_with_ntlint(c, report)
                if report is not None and spec.evaluator_with_ntlint is not None
                else spec.evaluator(c)
            )
            c = self._workflow.review(scope, cycle_id, verdict)
        return c

    def run_bounded_factory(  # noqa: PLR0911, PLR0912
        self,
        *,
        cycle_id: str,
        scope: ProjectScope,
        run: Any,
        change_request_ref: str,
        plan: TaskPlan,
        repo_root: Path,
        build_requests: Callable[[Cycle], tuple[ExecutionRequest, ...]],
        build_patch: Callable[[Cycle], PatchArtifact],
        test_requests: Callable[[Cycle], tuple[ExecutionRequest, ...]],
        adaptive_gate: AdaptiveTestingGate | None = None,
        adaptive_plan_builder: Callable[[Cycle], AdaptiveTestPlan] | None = None,
        adaptive_toolchain_digest: str | None = None,
        adaptive_result_observer: Callable[[Cycle, AdaptiveGateResult], None] | None = None,
        repair_patch: Callable[[Cycle], PatchArtifact] | None = None,
        max_repairs: int = 1,
        max_cost_micro_usd: int | None = None,
        cost_tracker: Callable[[], int] | None = None,
        deadline_monotonic: float | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        stop_requested: Callable[[], bool] | None = None,
        resource_governor: Any | None = None,
        block_on_exhausted: bool = False,
    ) -> Cycle:
        if max_repairs < 0:
            raise InvalidEvidence("max_repairs must be non-negative")
        if max_cost_micro_usd is not None and max_cost_micro_usd < 1:
            raise InvalidEvidence("max_cost_micro_usd must be positive")

        def _guard_reason() -> str | None:
            if stop_requested is not None and stop_requested():
                return "STOP_REQUESTED"
            if deadline_monotonic is not None and monotonic_clock() >= deadline_monotonic:
                return "DEADLINE_EXCEEDED"
            if max_cost_micro_usd is not None and cost_tracker is not None and cost_tracker() >= max_cost_micro_usd:
                return "BUDGET_EXCEEDED"
            if resource_governor is not None:
                can_claim = getattr(resource_governor, "can_claim", None)
                if callable(can_claim):
                    allowed, reason = can_claim()
                    if not allowed:
                        return f"RESOURCE_PRESSURE:{reason}"
            return None

        c = self._workflow.create(cycle_id, scope, run, change_request_ref)
        c = self._workflow.plan(scope, cycle_id, plan)
        for attempt in range(max_repairs + 1):
            reason = _guard_reason()
            if reason is not None:
                return self._workflow.block(scope, cycle_id, reason=reason)
            for req in build_requests(c):
                c = self._workflow.execute(scope, cycle_id, req)
            patch = build_patch(c) if attempt == 0 or repair_patch is None else repair_patch(c)
            c = self._workflow.submit_patch(scope, cycle_id, patch, repo_root)
            c = self._workflow.commit(
                scope,
                cycle_id,
                message=f"cycle {cycle_id} round {c.round_number}",
                intent_ref=f"commit:{cycle_id}:r{c.round_number}",
            )
            reason = _guard_reason()
            if reason is not None:
                return self._workflow.block(scope, cycle_id, reason=reason)
            for req in test_requests(c):
                c = self._workflow.execute(scope, cycle_id, req)
            # Semantic feedback is supplementary: run it only after the normal
            # test requests for this committed SHA have completed. It never
            # replaces or skips REQUIRED_GATE. A missing adapter or diagnostic
            # failure leaves the established Development Workflow untouched.
            if (
                adaptive_gate is not None
                and adaptive_plan_builder is not None
                and adaptive_toolchain_digest is not None
                and c.commit is not None
            ):
                try:
                    adaptive_plan = adaptive_plan_builder(c)
                    result = adaptive_gate.run_gate(
                        scope=scope,
                        run=c.run,
                        plan=plan,
                        adaptive_plan=adaptive_plan,
                        toolchain_digest=adaptive_toolchain_digest,
                        intent_prefix=f"{cycle_id}:round:{c.round_number}:adaptive",
                        target_commit_sha=c.commit.commit_sha,
                        run_mandatory=False,
                    )
                    if adaptive_result_observer is not None:
                        adaptive_result_observer(c, result)
                except Exception:  # noqa: BLE001 - optional feedback cannot stop normal development
                    _LOGGER.warning("Optional adaptive feedback unavailable")
            c = self.run_review_round(scope, cycle_id)
            if c.phase == Phase.CODE_READY:
                return c
            if attempt >= max_repairs:
                if block_on_exhausted:
                    return self._workflow.block(scope, cycle_id, reason="REPAIR_BUDGET_EXHAUSTED")
                return c
            reason = _guard_reason()
            if reason is not None:
                return self._workflow.block(scope, cycle_id, reason=reason)
            c = self._workflow.start_repair_round(scope, cycle_id)
        return c
