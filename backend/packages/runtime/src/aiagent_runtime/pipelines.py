"""DAG-based Sandbox Tool Pipelines with per-step Gateway authorization, durable checkpoint/resume, effect receipts, bounded retry, timeout, validation, and cleanup (BE-07 / CAMP-A R6)."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from aiagent_core.db import Database
from aiagent_domain import sha256_hex, uuid7
from psycopg.types.json import Jsonb


class PipelineStepState(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class UnknownPipelineEffectError(RuntimeError):
    """Raised when a pipeline step produces an UNKNOWN external effect (must never auto-retry)."""


class PipelineError(RuntimeError):
    """Raised on invalid pipeline topology, authorization denial, or resource rejection."""


class PipelineFenceError(PipelineError):
    """Raised when RunFence, lease_epoch, goal_revision, or restore_incarnation fails CAS."""


class PipelineDefinitionMismatchError(PipelineError):
    """Raised when an existing pipeline_id checkpoint belongs to a different DAG definition."""


class PipelineControlAbort(RuntimeError):
    """Raised on control-plane rejection (FENCED/CANCELLED/PAUSED/BUDGET/GATEWAY_UNAVAILABLE); never retried."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class PendingPipelineApprovalError(RuntimeError):
    """Raised when a pipeline step pauses at ToolGateway PENDING_APPROVAL (must never retry)."""

    def __init__(self, approval_id: str, step_id: str) -> None:
        super().__init__(f"awaiting_approval:{step_id}:{approval_id}")
        self.approval_id = approval_id
        self.step_id = step_id


_PIPELINE_SUCCESS_STATUSES = frozenset({"DONE", "CONFIRMED", "SUCCEEDED", "COMPLETED", "OK"})
_TERMINAL_OR_CANCELLED_RUN_STATUSES = frozenset(
    {"SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED", "CANCELLING", "EXPIRED", "BUDGET_EXHAUSTED"}
)


@dataclass(frozen=True, slots=True)
class PipelineStep:
    step_id: str
    tool_name: str
    args: dict[str, Any]
    depends_on: tuple[str, ...] = ()
    max_retries: int = 1
    idempotency_key: str | None = None
    timeout_s: float | None = None


@dataclass(slots=True)
class PipelineCheckpoint:
    pipeline_id: str
    completed_outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    artifact_refs: dict[str, str] = field(default_factory=dict)
    attempts: dict[str, int] = field(default_factory=dict)
    effect_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    definition_digest: str = ""


@dataclass(frozen=True, slots=True)
class PipelineResult:
    pipeline_id: str
    succeeded: bool
    cancelled: bool
    outputs: dict[str, dict[str, Any]]
    artifact_refs: dict[str, str]
    failed_step_id: str | None = None
    error: str | None = None
    effect_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    awaiting_approval: bool = False
    approval_id: str | None = None
    unknown_effect: bool = False


GatewayAuthorizeFn = Callable[[str, str, dict[str, Any]], Awaitable[bool | str]]
StepExecuteFn = Callable[[PipelineStep, dict[str, dict[str, Any]], str], Awaitable[dict[str, Any]]]
ResourceAdmitFn = Callable[[str], bool]
CleanupFn = Callable[[str], Awaitable[None]]
StepValidateFn = Callable[[PipelineStep, dict[str, Any]], bool]
StepCheckpointFn = Callable[[PipelineCheckpoint], Awaitable[None]]


class SandboxToolPipeline:
    """Executes multi-step sandbox tool DAGs without ever bypassing Gateway authorization."""

    def __init__(
        self,
        *,
        pipeline_id: str,
        steps: list[PipelineStep],
        authorize: GatewayAuthorizeFn,
        execute: StepExecuteFn,
        admit_resource: ResourceAdmitFn | None = None,
        cleanup: CleanupFn | None = None,
        validate_result: StepValidateFn | None = None,
        on_step_checkpoint: StepCheckpointFn | None = None,
    ) -> None:
        self.pipeline_id = pipeline_id
        self._steps = {s.step_id: s for s in steps}
        self._authorize = authorize
        self._execute = execute
        self._admit_resource = admit_resource
        self._cleanup = cleanup
        self._validate_result = validate_result
        self._on_step_checkpoint = on_step_checkpoint
        self._cancelled = False
        self._order = self._topological_order()

    def _topological_order(self) -> list[str]:
        in_deg: dict[str, int] = {sid: 0 for sid in self._steps}
        adj: dict[str, list[str]] = {sid: [] for sid in self._steps}
        for sid, step in self._steps.items():
            for dep in step.depends_on:
                if dep not in self._steps:
                    raise PipelineError(f"step {sid!r} depends on missing step {dep!r}")
                adj[dep].append(sid)
                in_deg[sid] += 1
        q = deque(sorted(sid for sid, d in in_deg.items() if d == 0))
        order: list[str] = []
        while q:
            cur = q.popleft()
            order.append(cur)
            for nxt in sorted(adj[cur]):
                in_deg[nxt] -= 1
                if in_deg[nxt] == 0:
                    q.append(nxt)
        if len(order) != len(self._steps):
            raise PipelineError("pipeline contains a dependency cycle")
        return order

    def cancel(self) -> None:
        self._cancelled = True

    async def run(self, checkpoint: PipelineCheckpoint | None = None) -> PipelineResult:
        cp = checkpoint or PipelineCheckpoint(pipeline_id=self.pipeline_id)
        try:
            for sid in self._order:
                if sid in cp.completed_outputs:
                    continue
                step = self._steps[sid]
                idem_key = step.idempotency_key or f"{self.pipeline_id}:{sid}"

                # Prevent double execution of external side effects when an effect receipt already exists.
                if idem_key in cp.effect_receipts:
                    receipt = cp.effect_receipts[idem_key]
                    if str(receipt.get("status") or "").upper() == "UNKNOWN":
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=False,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error=f"UNKNOWN_EFFECT_RECONCILIATION_REQUIRED:{sid}",
                            effect_receipts=dict(cp.effect_receipts),
                            unknown_effect=True,
                        )
                    cached_out = receipt.get("output")
                    restored = dict(cached_out) if isinstance(cached_out, dict) else dict(receipt)
                    cp.completed_outputs[sid] = restored
                    art_id = restored.get("artifact_id")
                    if isinstance(art_id, str) and art_id:
                        cp.artifact_refs[sid] = art_id
                    if self._on_step_checkpoint is not None:
                        await self._on_step_checkpoint(cp)
                    continue

                if self._cancelled:
                    return PipelineResult(
                        pipeline_id=self.pipeline_id,
                        succeeded=False,
                        cancelled=True,
                        outputs=dict(cp.completed_outputs),
                        artifact_refs=dict(cp.artifact_refs),
                        failed_step_id=sid,
                        error="pipeline cancelled",
                        effect_receipts=dict(cp.effect_receipts),
                    )
                if self._admit_resource is not None and not self._admit_resource(sid):
                    return PipelineResult(
                        pipeline_id=self.pipeline_id,
                        succeeded=False,
                        cancelled=False,
                        outputs=dict(cp.completed_outputs),
                        artifact_refs=dict(cp.artifact_refs),
                        failed_step_id=sid,
                        error="resource governor denied admission",
                        effect_receipts=dict(cp.effect_receipts),
                    )
                last_err: str | None = None
                for attempt in range(1, max(1, step.max_retries + 1) + 1):
                    if self._cancelled:
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=True,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error="pipeline cancelled during retry",
                            effect_receipts=dict(cp.effect_receipts),
                        )
                    auth_res = await self._authorize(sid, step.tool_name, step.args)
                    if auth_res == "awaiting_approval":
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=False,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error=f"awaiting_approval: step {sid!r} ({step.tool_name})",
                            effect_receipts=dict(cp.effect_receipts),
                            awaiting_approval=True,
                        )
                    if auth_res is not True:
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        deny_detail = auth_res if isinstance(auth_res, str) and auth_res.strip() else ""
                        err_msg = (
                            f"gateway denied step {sid!r} ({step.tool_name}): {deny_detail}"
                            if deny_detail
                            else f"gateway denied step {sid!r} ({step.tool_name})"
                        )
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=False,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error=err_msg,
                            effect_receipts=dict(cp.effect_receipts),
                        )
                    cp.attempts[sid] = attempt
                    try:
                        coro = self._execute(step, dict(cp.completed_outputs), idem_key)
                        if step.timeout_s is not None:
                            out = await asyncio.wait_for(coro, timeout=step.timeout_s)
                        else:
                            out = await coro
                        if isinstance(out, dict) and str(out.get("status") or "").upper() == "UNKNOWN":
                            raise UnknownPipelineEffectError(f"step {sid!r} returned UNKNOWN effect")
                        if self._validate_result is not None and not self._validate_result(step, out):
                            raise RuntimeError(f"step {sid!r} output failed validation")
                        cp.completed_outputs[sid] = out
                        receipt_payload: dict[str, Any] = {
                            "step_id": sid,
                            "tool_name": step.tool_name,
                            "idempotency_key": idem_key,
                            "output": out,
                        }
                        if isinstance(out.get("effect_receipt"), dict):
                            receipt_payload["receipt"] = dict(out["effect_receipt"])
                        cp.effect_receipts[idem_key] = receipt_payload
                        art_id = out.get("artifact_id")
                        if isinstance(art_id, str) and art_id:
                            cp.artifact_refs[sid] = art_id
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        last_err = None
                        break
                    except PendingPipelineApprovalError as exc:
                        # R17-02: PENDING_APPROVAL pauses cleanly without retry or failure.
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=False,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error=f"awaiting_approval: step {sid!r} ({step.tool_name})",
                            effect_receipts=dict(cp.effect_receipts),
                            awaiting_approval=True,
                            approval_id=exc.approval_id,
                        )
                    except UnknownPipelineEffectError as exc:
                        # R16-06: NEVER auto-retry UNKNOWN external effects; persist receipt and fail-closed.
                        cp.effect_receipts[idem_key] = {
                            "step_id": sid,
                            "tool_name": step.tool_name,
                            "idempotency_key": idem_key,
                            "status": "UNKNOWN",
                            "error": str(exc),
                        }
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=False,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error=f"UNKNOWN_EFFECT_RECONCILIATION_REQUIRED: {exc}",
                            effect_receipts=dict(cp.effect_receipts),
                            unknown_effect=True,
                        )
                    except PipelineControlAbort:
                        raise
                    except TimeoutError:
                        cp.effect_receipts[idem_key] = {
                            "step_id": sid,
                            "tool_name": step.tool_name,
                            "idempotency_key": idem_key,
                            "status": "UNKNOWN",
                            "error": f"step {sid!r} timed out after {step.timeout_s}s",
                        }
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=False,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error=f"UNKNOWN_EFFECT_RECONCILIATION_REQUIRED: step {sid!r} timed out after {step.timeout_s}s",
                            effect_receipts=dict(cp.effect_receipts),
                            unknown_effect=True,
                        )
                    except asyncio.CancelledError:
                        self._cancelled = True
                        if self._on_step_checkpoint is not None:
                            await self._on_step_checkpoint(cp)
                        return PipelineResult(
                            pipeline_id=self.pipeline_id,
                            succeeded=False,
                            cancelled=True,
                            outputs=dict(cp.completed_outputs),
                            artifact_refs=dict(cp.artifact_refs),
                            failed_step_id=sid,
                            error="cancelled",
                            effect_receipts=dict(cp.effect_receipts),
                        )
                    except Exception as exc:
                        last_err = str(exc)
                if last_err is not None:
                    if self._on_step_checkpoint is not None:
                        await self._on_step_checkpoint(cp)
                    return PipelineResult(
                        pipeline_id=self.pipeline_id,
                        succeeded=False,
                        cancelled=False,
                        outputs=dict(cp.completed_outputs),
                        artifact_refs=dict(cp.artifact_refs),
                        failed_step_id=sid,
                        error=last_err,
                        effect_receipts=dict(cp.effect_receipts),
                    )

            return PipelineResult(
                pipeline_id=self.pipeline_id,
                succeeded=True,
                cancelled=False,
                outputs=dict(cp.completed_outputs),
                artifact_refs=dict(cp.artifact_refs),
                effect_receipts=dict(cp.effect_receipts),
            )
        finally:
            if self._cleanup is not None:
                await self._cleanup(self.pipeline_id)


def _serialize_steps(steps: list[PipelineStep]) -> list[dict[str, Any]]:
    return [
        {
            "step_id": s.step_id,
            "tool_name": s.tool_name,
            "args": dict(s.args),
            "depends_on": list(s.depends_on),
            "max_retries": s.max_retries,
            "idempotency_key": s.idempotency_key,
            "timeout_s": s.timeout_s,
        }
        for s in steps
    ]


def compute_pipeline_definition_digest(steps: list[PipelineStep]) -> str:
    """Deterministic SHA-256 digest binding a pipeline_id to its exact DAG topology, tools, and args (R17-02)."""
    return sha256_hex(_serialize_steps(steps))


def _digest_of_raw_steps(raw_steps: Any) -> str:
    if not isinstance(raw_steps, list):
        return ""
    return sha256_hex(raw_steps)


class DurablePipelineStore:
    """PostgreSQL-backed durable checkpoint and effect-receipt store for SandboxToolPipeline."""

    def load_checkpoint(
        self,
        db: Database,
        tenant_id: str,
        run_id: str,
        pipeline_id: str,
    ) -> PipelineCheckpoint | None:
        """Load the persisted PipelineCheckpoint from agent.sandbox_pipeline_runs under tenant RLS."""
        with db.tx(tenant=tenant_id) as conn:
            row = conn.execute(
                "SELECT pipeline_id, steps_json, completed_outputs_json, artifact_refs_json, attempts_json, effect_receipts_json"
                " FROM agent.sandbox_pipeline_runs"
                " WHERE tenant_id = %s AND run_id = %s AND pipeline_id = %s",
                (tenant_id, run_id, pipeline_id),
            ).fetchone()
            if row is None:
                return None
            return PipelineCheckpoint(
                pipeline_id=str(row["pipeline_id"]),
                completed_outputs=dict(row["completed_outputs_json"] or {}),
                artifact_refs={str(k): str(v) for k, v in dict(row["artifact_refs_json"] or {}).items()},
                attempts={str(k): int(v) for k, v in dict(row["attempts_json"] or {}).items()},
                effect_receipts=dict(row["effect_receipts_json"] or {}),
                definition_digest=_digest_of_raw_steps(row.get("steps_json")),
            )

    def save_checkpoint(
        self,
        db: Database,
        tenant_id: str,
        task_id: str,
        run_id: str,
        pipeline_id: str,
        steps: list[PipelineStep],
        checkpoint: PipelineCheckpoint,
        *,
        status: str = "running",
        failed_step_id: str | None = None,
        error_message: str | None = None,
        expected_lease_epoch: int | None = None,
        expected_goal_revision: int | None = None,
        expected_restore_incarnation: int | None = None,
    ) -> str:
        """Upsert a pipeline checkpoint with RunFence/Lease/GoalRevision CAS and DAG definition digest check (R17-02)."""
        row_id = uuid7()
        serialized_steps = _serialize_steps(steps)
        new_digest = sha256_hex(serialized_steps)
        with db.tx(tenant=tenant_id) as conn:
            if (
                expected_lease_epoch is not None
                or expected_goal_revision is not None
                or expected_restore_incarnation is not None
            ):
                fence_row = conn.execute(
                    "SELECT r.lease_epoch, r.status_code, r.restore_incarnation, t.goal_revision"
                    " FROM agent.runs r"
                    " JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id"
                    " WHERE r.tenant_id = %s AND r.id = %s"
                    " FOR UPDATE OF r",
                    (tenant_id, run_id),
                ).fetchone()
                if fence_row is None:
                    raise PipelineFenceError(f"run not found for pipeline checkpoint: {run_id}")
                if str(fence_row["status_code"]) in _TERMINAL_OR_CANCELLED_RUN_STATUSES:
                    raise PipelineFenceError(
                        f"cannot checkpoint pipeline on terminal/cancelled run: {fence_row['status_code']}"
                    )
                if expected_lease_epoch is not None and int(fence_row["lease_epoch"]) != int(expected_lease_epoch):
                    raise PipelineFenceError(
                        f"pipeline checkpoint lease_epoch mismatch: expected={expected_lease_epoch}, current={fence_row['lease_epoch']}"
                    )
                if expected_goal_revision is not None and int(fence_row["goal_revision"]) != int(
                    expected_goal_revision
                ):
                    raise PipelineFenceError(
                        f"pipeline checkpoint goal_revision mismatch: expected={expected_goal_revision}, current={fence_row['goal_revision']}"
                    )
                if expected_restore_incarnation is not None and int(fence_row["restore_incarnation"]) != int(
                    expected_restore_incarnation
                ):
                    raise PipelineFenceError(
                        f"pipeline checkpoint restore_incarnation mismatch: expected={expected_restore_incarnation}, current={fence_row['restore_incarnation']}"
                    )

            existing = conn.execute(
                "SELECT steps_json FROM agent.sandbox_pipeline_runs"
                " WHERE tenant_id = %s AND run_id = %s AND pipeline_id = %s FOR UPDATE",
                (tenant_id, run_id, pipeline_id),
            ).fetchone()
            if existing is not None:
                prev_digest = _digest_of_raw_steps(existing.get("steps_json"))
                if prev_digest and prev_digest != new_digest:
                    raise PipelineDefinitionMismatchError(
                        f"pipeline {pipeline_id!r} definition digest mismatch: stored={prev_digest[:16]} new={new_digest[:16]}"
                    )

            row = conn.execute(
                "INSERT INTO agent.sandbox_pipeline_runs("
                " id, tenant_id, task_id, run_id, pipeline_id, steps_json,"
                " completed_outputs_json, artifact_refs_json, attempts_json, effect_receipts_json,"
                " status, failed_step_id, error_message"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (tenant_id, run_id, pipeline_id) DO UPDATE SET"
                "   completed_outputs_json = EXCLUDED.completed_outputs_json,"
                "   artifact_refs_json = EXCLUDED.artifact_refs_json,"
                "   attempts_json = EXCLUDED.attempts_json,"
                "   effect_receipts_json = agent.sandbox_pipeline_runs.effect_receipts_json || EXCLUDED.effect_receipts_json,"
                "   status = EXCLUDED.status,"
                "   failed_step_id = EXCLUDED.failed_step_id,"
                "   error_message = EXCLUDED.error_message,"
                "   updated_at = now()"
                " RETURNING id",
                (
                    row_id,
                    tenant_id,
                    task_id,
                    run_id,
                    pipeline_id,
                    Jsonb(serialized_steps),
                    Jsonb(dict(checkpoint.completed_outputs)),
                    Jsonb(dict(checkpoint.artifact_refs)),
                    Jsonb(dict(checkpoint.attempts)),
                    Jsonb(dict(checkpoint.effect_receipts)),
                    status,
                    failed_step_id,
                    error_message,
                ),
            ).fetchone()
            assert row is not None
            return str(row["id"])


async def execute_tool_gateway_pipeline(
    *,
    db: Database,
    tenant_id: str,
    task_id: str,
    run_id: str,
    pipeline_id: str,
    steps: list[PipelineStep],
    tool_gateway_submit: Callable[[str, dict[str, Any], str], Awaitable[dict[str, Any]]],
    allowed_tools: frozenset[str] | None = None,
    forbidden_tools: frozenset[str] = frozenset(),
    admit_resource: ResourceAdmitFn | None = None,
    expected_lease_epoch: int | None = None,
    expected_goal_revision: int | None = None,
    expected_restore_incarnation: int | None = None,
    validate_registry_and_schema: bool = True,
    require_registered_tools: bool = False,
) -> PipelineResult:
    """Execute a durable SandboxToolPipeline through ToolGateway with DAG digest, RunFence CAS, schema validation, and PENDING_APPROVAL pause/resume (R17-02)."""
    if not steps:
        raise PipelineError("pipeline must contain at least one step")

    from aiagent_domain.tools import get_tool_registry

    def _validate_args_against_schema(args: dict[str, Any], schema: dict[str, Any]) -> list[str]:
        errs: list[str] = []
        if not isinstance(args, dict):
            return ["args must be an object"]
        raw_props = schema.get("properties")
        props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
        for req_key in schema.get("required") or ():
            if req_key not in args:
                errs.append(f"missing required argument {req_key!r}")
        if schema.get("additionalProperties") is False:
            for k in args:
                if k not in props:
                    errs.append(f"unexpected argument {k!r}")
        type_map: dict[str, type | tuple[type, ...]] = {
            "string": str,
            "integer": int,
            "number": (int, float),
            "boolean": bool,
            "array": list,
            "object": dict,
        }
        for k, v in args.items():
            pschema = props.get(k)
            if not isinstance(pschema, dict):
                continue
            expected_t = pschema.get("type")
            if expected_t in type_map:
                if expected_t == "integer" and isinstance(v, bool):
                    errs.append(f"argument {k!r} must be integer, not bool")
                elif not isinstance(v, type_map[expected_t]):
                    errs.append(f"argument {k!r} must be {expected_t}")
            enum_vals = pschema.get("enum")
            if isinstance(enum_vals, list) and v not in enum_vals:
                errs.append(f"argument {k!r} value {v!r} not in allowed enum")
        return errs

    registry = get_tool_registry() if validate_registry_and_schema else None
    definition_digest = compute_pipeline_definition_digest(steps)

    store = DurablePipelineStore()
    existing_cp = store.load_checkpoint(db, tenant_id, run_id, pipeline_id)
    if existing_cp is not None and existing_cp.definition_digest and existing_cp.definition_digest != definition_digest:
        raise PipelineDefinitionMismatchError(
            f"cannot reuse checkpoint for pipeline {pipeline_id!r} with different DAG definition "
            f"(stored={existing_cp.definition_digest[:16]}, requested={definition_digest[:16]})"
        )
    if existing_cp is None:
        existing_cp = PipelineCheckpoint(pipeline_id=pipeline_id, definition_digest=definition_digest)
    else:
        existing_cp.definition_digest = definition_digest

    last_attempts: dict[str, int] = dict(existing_cp.attempts)

    async def _authorize(step_id: str, tool_name: str, args: dict[str, Any]) -> bool | str:
        if tool_name in forbidden_tools:
            return f"forbidden tool: {tool_name}"
        if allowed_tools is not None and tool_name not in allowed_tools:
            return f"tool not in allowed_tools: {tool_name}"
        if registry is not None:
            if registry.is_revoked(tool_name):
                return f"revoked tool: {tool_name}"
            if tool_name == "run_sandbox_pipeline":
                return "nested run_sandbox_pipeline is forbidden"
            manifest = registry.resolve(tool_name)
            if manifest is None:
                if require_registered_tools:
                    return f"unregistered tool: {tool_name}"
            else:
                schema_errors = _validate_args_against_schema(args, manifest.parameters_schema)
                if schema_errors:
                    return f"invalid tool args for {tool_name}: {schema_errors[0]}"
        return True

    async def _execute(step: PipelineStep, prev_outputs: dict[str, dict[str, Any]], idem_key: str) -> dict[str, Any]:
        merged_args = dict(step.args)
        # Validate step args only; pass dependency outputs only if tool schema permits additionalProperties
        if step.depends_on and registry is not None:
            m = registry.resolve(step.tool_name)
            if m is not None and m.parameters_schema.get("additionalProperties", True) is not False:
                merged_args["_depends_outputs"] = {d: prev_outputs.get(d, {}) for d in step.depends_on}
        res = await tool_gateway_submit(step.tool_name, merged_args, idem_key)
        if not isinstance(res, dict):
            raise RuntimeError(f"step {step.step_id} gateway returned non-object response")
        status = str(res.get("status") or "").strip().upper()
        if status == "UNKNOWN":
            raise UnknownPipelineEffectError(f"step {step.step_id} returned UNKNOWN effect")
        if status in ("PENDING_APPROVAL", "AWAITING_APPROVAL"):
            raise PendingPipelineApprovalError(str(res.get("approvalId") or res.get("approval_id") or ""), step.step_id)
        if status == "CANCELLED":
            raise asyncio.CancelledError()
        if status not in _PIPELINE_SUCCESS_STATUSES:
            raise RuntimeError(f"step {step.step_id} gateway returned non-success status: {status or 'EMPTY'}")
        return res

    async def _on_checkpoint(cp: PipelineCheckpoint) -> None:
        last_attempts.clear()
        last_attempts.update(cp.attempts)
        store.save_checkpoint(
            db,
            tenant_id=tenant_id,
            task_id=task_id,
            run_id=run_id,
            pipeline_id=pipeline_id,
            steps=steps,
            checkpoint=cp,
            status="running",
            expected_lease_epoch=expected_lease_epoch,
            expected_goal_revision=expected_goal_revision,
            expected_restore_incarnation=expected_restore_incarnation,
        )

    pipe = SandboxToolPipeline(
        pipeline_id=pipeline_id,
        steps=steps,
        authorize=_authorize,
        execute=_execute,
        admit_resource=admit_resource,
        on_step_checkpoint=_on_checkpoint,
    )
    res = await pipe.run(checkpoint=existing_cp)
    if res.succeeded:
        final_status = "succeeded"
    elif res.awaiting_approval:
        final_status = "awaiting_approval"
    elif res.cancelled:
        final_status = "cancelled"
    else:
        final_status = "failed"
    store.save_checkpoint(
        db,
        tenant_id=tenant_id,
        task_id=task_id,
        run_id=run_id,
        pipeline_id=pipeline_id,
        steps=steps,
        checkpoint=PipelineCheckpoint(
            pipeline_id=pipeline_id,
            completed_outputs=dict(res.outputs),
            artifact_refs=dict(res.artifact_refs),
            attempts=dict(last_attempts),
            effect_receipts=dict(res.effect_receipts),
            definition_digest=definition_digest,
        ),
        status=final_status,
        failed_step_id=res.failed_step_id,
        error_message=res.error,
        expected_lease_epoch=expected_lease_epoch,
        expected_goal_revision=expected_goal_revision,
        expected_restore_incarnation=expected_restore_incarnation,
    )
    return res
