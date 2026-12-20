"""AgentRuntimePort implementation (segment granularity, as validated in STEP 2).

A run segment runs until FINAL / approval interrupt / UNKNOWN effect / loss of fence, goal or cancel. The framework
checkpoint (LangGraph, dedicated schema, strict serializer) is a derived cache: on any disagreement with the
canonical Checkpoint HEAD, on a rejected blob, or on a steer that added user input, it is discarded (only if it is
still this claim's pointer) and the graph is rebuilt from HEAD after settling dangling tool calls via the gateway.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from dataclasses import dataclass, field
from dataclasses import replace as dc_replace
from typing import Any

from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain import sha256_hex
from aiagent_domain.rpcwire import RpcError
from aiagent_domain.tools import TOOLS
from langgraph.errors import GraphInterrupt
from langgraph.types import Command

from .agent import (
    STUBS,
    AwaitingApproval,
    AwaitingSubagent,
    ContextUse,
    GatewayRejected,
    Gateways,
    RunCtx,
    UnknownEffect,
    build_graph,
    context_eligible,
    fault,
    format_connector_catalog,
    format_multimodal_catalog,
    format_skill_catalog,
    from_neutral,
    list_run_capabilities,
    list_run_connectors,
    list_run_multimodal_artifacts,
    list_run_skills,
    make_mcp_tools,
    maybe_compact_context,
    submit_tool,
    to_neutral,
)
from .serde import CheckpointRejected, StrictSerializer


class DerivedStateMismatch(Exception):
    """Framework state disagrees with the aiagent-md Checkpoint HEAD."""


@dataclass(slots=True)
class SegmentOutcome:
    status: str  # FINAL | AWAITING_APPROVAL | UNKNOWN_EFFECT | REBUILD | FENCEDOUT | STALEGOAL | CANCELLED | PAUSED | REVOKED | BUDGET | ERROR
    text: str | None = None
    approval_ids: list[str] = field(default_factory=list)
    detail: str | None = None


_CODE_TO_STATUS = {
    "FENCED": "FENCEDOUT",
    "RESTORE_FENCED": "FENCEDOUT",
    "TENANT": "FENCEDOUT",
    "STALE_GOAL": "STALEGOAL",
    "CANCELLED": "CANCELLED",
    "PAUSED": "PAUSED",
    "SCOPE_REVOKED": "REVOKED",
    "TERMINAL": "CANCELLED",
    "BUDGET_EXHAUSTED": "BUDGET",
    "EXPLORATION_LOOP_SAFE_STOP": "PARTIAL",
    "USER_INPUT_REQUIRED": "WAITING_INPUT",
    "MODEL_OUTCOME_UNKNOWN": "UNKNOWN_EFFECT",
    "CONTEXT_OUTCOME_UNKNOWN": "UNKNOWN_EFFECT",
    "PROVIDER_OUTCOME_UNKNOWN": "UNKNOWN_EFFECT",
    "PROVIDER_INCOMPLETE_STREAM": "UNKNOWN_EFFECT",
}


def normalize_order(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tool results directly follow the assistant message that proposed them (provider ordering rule), even when a
    steer's user entry was committed in between. Stable otherwise."""
    tools = {e["tool_call_id"]: e for e in entries if e["kind"] == "tool"}
    out: list[dict[str, Any]] = []
    placed: set[str] = set()
    for e in entries:
        if e["kind"] == "tool":
            if e["tool_call_id"] not in placed and not any(
                t["id"] == e["tool_call_id"] for a in out if a["kind"] == "assistant" for t in a.get("tool_calls", [])
            ):
                out.append(e)
                placed.add(e["tool_call_id"])
            continue
        out.append(e)
        if e["kind"] == "assistant":
            for tc in e.get("tool_calls", []):
                if tc["id"] in tools and tc["id"] not in placed:
                    out.append(tools[tc["id"]])
                    placed.add(tc["id"])
    return out


def _norm(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": m.get("kind"),
        "content": m.get("content") or "",
        "tool_call_id": m.get("tool_call_id") if m.get("kind") == "tool" else None,
        "tool_calls": [[tc.get("id"), tc.get("name"), tc.get("args")] for tc in m.get("tool_calls") or []],
    }


def verify_against_head(framework: list[dict[str, Any]], head: list[dict[str, Any]], *, complete: bool = False) -> int:
    """Framework transcript must equal HEAD (normalized order) as a prefix; it may lag (killed after the HEAD commit,
    before the checkpoint write) but never differ or run ahead. Diagnostics carry digests only, never content."""
    f = [_norm(m) for m in framework if m.get("kind") in ("user", "assistant", "tool")]
    h = [_norm(m) for m in normalize_order(head)]
    if len(f) > len(h):
        raise DerivedStateMismatch(f"framework ahead of HEAD ({len(f)} > {len(h)})")
    for i, (a, b) in enumerate(zip(f, h, strict=False)):
        if a != b:
            raise DerivedStateMismatch(
                f"message {i} differs: kind={a['kind']}/{b['kind']} fw={sha256_hex(a)[:16]} head={sha256_hex(b)[:16]}"
            )
    if complete and len(f) != len(h):
        raise DerivedStateMismatch(f"framework final transcript shorter than HEAD ({len(f)} < {len(h)})")
    return len(f)


def safe_detail(e: BaseException) -> str:
    if isinstance(e, DerivedStateMismatch | CheckpointRejected):
        return f"{type(e).__name__}: {e}"
    return f"{type(e).__name__}: digest={sha256_hex(str(e))[:16]}"


def final_in_head(head: list[dict[str, Any]]) -> bool:
    return bool(head) and head[-1]["kind"] == "assistant" and not head[-1].get("tool_calls")


class DeepAgentsRuntime:
    name = "deepagents+langgraph"

    def __init__(
        self,
        db: Database,
        checkpointer_dsn: str,
        gateways: Gateways,
        *,
        model: str = "fake-gateway",
        max_input_tokens: int = 100_000,
        checkpointer_max_size: int = 8,
        dev_runner: Any = None,
    ) -> None:
        self.db, self.checkpointer_dsn, self.gw = db, checkpointer_dsn, gateways
        self.model, self.max_input_tokens = model, max_input_tokens
        self.checkpointer_max_size = max(1, int(checkpointer_max_size))
        self.dev_runner = dev_runner
        self.graphs: dict[str, Any] = {}
        self.pool: Any = None
        self.saver: Any = None

    async def launch(self) -> None:
        """Nothing runs in the background: recovery happens only when run_segment is called for a claimed run.
        The checkpointer never runs DDL (`setup()` is not called; schema is owned by migrations)."""
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
        from psycopg.rows import dict_row
        from psycopg_pool import AsyncConnectionPool

        self.pool = AsyncConnectionPool(
            self.checkpointer_dsn,
            min_size=1,
            max_size=self.checkpointer_max_size,
            open=False,
            kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
        )
        await self.pool.open()
        self.saver = AsyncPostgresSaver(self.pool, serde=StrictSerializer())  # type: ignore[arg-type]

    async def close(self) -> None:
        self.graphs.clear()
        self.saver = None
        if self.pool is not None:
            await self.pool.close()
            self.pool = None

    def graph(self, profile: str) -> Any:
        if profile not in self.graphs:
            self.graphs[profile] = build_graph(profile, self.saver, max_input_tokens=self.max_input_tokens)
        return self.graphs[profile]

    def _cfg(self, ref: str, rc: RunCtx) -> dict[str, Any]:
        return {"configurable": {"thread_id": ref, "__aiagent": rc}, "recursion_limit": 60, "max_concurrency": 1}

    def _head(self, claim: Claim) -> list[dict[str, Any]]:
        with self.db.conn() as c:
            return control.transcript(c, claim.tenant_id, claim.run_id, "main")

    async def _settle_pending(self, rc: RunCtx) -> None:
        """Before (re)building framework state from HEAD, resolve every proposed-but-unanswered tool call of the main
        stream through the gateway (same invocation keys -> idempotent; never a second external send)."""
        head = self._head(rc.claim)
        answered = {e["tool_call_id"] for e in head if e["kind"] == "tool"}
        for e in head:
            if e["kind"] != "assistant":
                continue
            for tc in e.get("tool_calls", []):
                if tc["id"] in answered:
                    continue
                if tc["name"] == "run_sandbox_pipeline":
                    from aiagent_domain import canonical_json, sha256_hex

                    from .pipelines import (
                        PipelineControlAbort,
                        PipelineDefinitionMismatchError,
                        PipelineError,
                        PipelineFenceError,
                        PipelineStep,
                        execute_tool_gateway_pipeline,
                    )

                    tc_args = tc.get("args") or {}
                    p_id = str(tc_args.get("pipeline_id") or "").strip()
                    raw_steps = tc_args.get("steps") or []
                    parsed_steps: list[PipelineStep] = []
                    for raw in raw_steps:
                        if not isinstance(raw, dict):
                            raise GatewayRejected("PIPELINE_INVALID_STEP")
                        sid = str(raw.get("step_id") or "").strip()
                        tname = str(raw.get("tool_name") or "").strip()
                        sargs = raw.get("args")
                        if not sid or not tname or not isinstance(sargs, dict):
                            raise GatewayRejected("PIPELINE_INVALID_STEP")
                        deps = tuple(str(d) for d in (raw.get("depends_on") or ()) if str(d).strip())
                        parsed_steps.append(
                            PipelineStep(
                                step_id=sid,
                                tool_name=tname,
                                args=dict(sargs),
                                depends_on=deps,
                                max_retries=int(raw.get("max_retries", 0)),
                                idempotency_key=str(raw["idempotency_key"]) if raw.get("idempotency_key") else None,
                                timeout_s=float(raw["timeout_s"]) if raw.get("timeout_s") is not None else None,
                            )
                        )
                    forbidden_tools: frozenset[str] = (
                        (
                            frozenset(getattr(rc.goal_spec, "forbidden_tools", frozenset()) or ())
                            | frozenset(getattr(rc.goal_spec, "forbidden_actions", frozenset()) or ())
                        )
                        if rc.goal_spec is not None
                        else frozenset()
                    )

                    async def _gw_submit_settle(
                        step_tool: str,
                        step_args: dict[str, Any],
                        idem_key: str,
                        _tc_id: str = tc["id"],
                        _p_id: str = p_id,
                    ) -> dict[str, Any]:
                        tag = sha256_hex(f"{_p_id}:{idem_key}")[:24]
                        try:
                            return await submit_tool(rc, f"{_tc_id}__pipe__{tag}", step_tool, step_args)
                        except GatewayRejected as exc:
                            raise PipelineControlAbort(exc.code) from exc

                    try:
                        pres = await execute_tool_gateway_pipeline(
                            db=self.db,
                            tenant_id=rc.claim.tenant_id,
                            task_id=rc.claim.task_id,
                            run_id=rc.claim.run_id,
                            pipeline_id=p_id,
                            steps=parsed_steps,
                            tool_gateway_submit=_gw_submit_settle,
                            allowed_tools=rc.allowed_tools,
                            forbidden_tools=forbidden_tools,
                            expected_lease_epoch=rc.claim.lease_epoch,
                            expected_goal_revision=rc.claim.goal_revision,
                            expected_restore_incarnation=rc.claim.restore_incarnation,
                            require_registered_tools=True,
                        )
                    except PipelineControlAbort as exc:
                        raise GatewayRejected(exc.code) from None
                    except PipelineFenceError:
                        raise GatewayRejected("FENCED") from None
                    except PipelineDefinitionMismatchError as exc:
                        content_str = canonical_json(
                            {
                                "status": "FAILED",
                                "pipeline_id": p_id,
                                "error": f"PIPELINE_DEFINITION_MISMATCH: {exc}",
                            }
                        )
                    except PipelineError as exc:
                        content_str = canonical_json({"status": "FAILED", "pipeline_id": p_id, "error": str(exc)})
                    else:
                        if pres.awaiting_approval:
                            raise AwaitingApproval(str(pres.approval_id), tc["id"])
                        if pres.unknown_effect:
                            raise UnknownEffect(f"{tc['id']}:{pres.failed_step_id or p_id}")
                        if pres.cancelled:
                            raise GatewayRejected("CANCELLED")
                        content_str = canonical_json(
                            {
                                "status": "DONE" if pres.succeeded else "FAILED",
                                "pipeline_id": pres.pipeline_id,
                                "succeeded": pres.succeeded,
                                "outputs": pres.outputs,
                                "artifact_refs": pres.artifact_refs,
                                "effect_receipts": pres.effect_receipts,
                                "failed_step_id": pres.failed_step_id,
                                "error": pres.error,
                            }
                        )
                    try:
                        await rc.gw.tool.call(
                            "tool.record_internal",
                            {
                                "claim": rc.claim.to_wire(),
                                "toolCallId": tc["id"],
                                "tool": "run_sandbox_pipeline",
                                "content": content_str,
                            },
                        )
                    except RpcError as e:
                        raise GatewayRejected(e.code) from None
                    except (OSError, EOFError, TimeoutError) as e:
                        raise GatewayRejected("GATEWAY_UNAVAILABLE") from e
                    continue
                if tc["name"] in TOOLS or tc["name"].startswith("mcp_"):
                    o = await submit_tool(rc, tc["id"], tc["name"], tc["args"])
                    if o["status"] == "PENDING_APPROVAL":
                        raise AwaitingApproval(str(o.get("approvalId")), tc["id"])
                    if o["status"] == "UNKNOWN":
                        raise UnknownEffect(tc["id"])
                    if o["status"] == "CANCELLED":
                        raise GatewayRejected("CANCELLED")
                else:
                    # Check if this is a durable subagent delegation tracked in PostgreSQL (R17-01)
                    if tc["name"] == "task":
                        tc_args = tc.get("args") or {}
                        sub_type = str(tc_args.get("subagent_type") or "").strip().lower()
                        if sub_type == "durable" or sub_type.startswith("durable:"):
                            with self.db.tx(tenant=rc.claim.tenant_id) as conn:
                                drow = conn.execute(
                                    "SELECT id::text, child_task_id::text, child_run_id::text, status,"
                                    " verification_verdict, result_summary, evidence_ids_json, spent_micro_usd, error_message"
                                    " FROM agent.subagent_delegations"
                                    " WHERE tenant_id = %s AND parent_run_id = %s AND subagent_id = %s",
                                    (rc.claim.tenant_id, rc.claim.run_id, tc["id"]),
                                ).fetchone()
                            if drow is not None:
                                st = str(drow["status"])
                                if st in ("queued", "running", "paused"):
                                    raise AwaitingSubagent([str(drow["id"])])
                                from aiagent_domain import canonical_json

                                verdict = str(drow.get("verification_verdict") or "INCONCLUSIVE").upper()
                                admitted_ok = st == "completed" and verdict == "VERIFIED"
                                content = canonical_json(
                                    {
                                        "status": "DONE" if admitted_ok else "FAILED",
                                        "delegation_id": str(drow["id"]),
                                        "child_task_id": drow.get("child_task_id"),
                                        "child_run_id": drow.get("child_run_id"),
                                        "delegation_status": st,
                                        "verification_verdict": verdict,
                                        "result_summary": drow.get("result_summary") or "",
                                        "evidence_ids": list(drow.get("evidence_ids_json") or []),
                                        "spent_micro_usd": int(drow.get("spent_micro_usd") or 0),
                                        "error": drow.get("error_message"),
                                    }
                                )
                                try:
                                    await rc.gw.tool.call(
                                        "tool.record_internal",
                                        {
                                            "claim": rc.claim.to_wire(),
                                            "toolCallId": tc["id"],
                                            "tool": tc["name"],
                                            "content": content,
                                        },
                                    )
                                except RpcError as err:
                                    raise GatewayRejected(err.code) from None
                                continue
                    # an internal call (in-process sub-agent / read_file) interrupted by a crash: record an explicit, ungrounded
                    # result so HEAD and framework agree; the model may re-delegate.
                    try:
                        await rc.gw.tool.call(
                            "tool.record_internal",
                            {
                                "claim": rc.claim.to_wire(),
                                "toolCallId": tc["id"],
                                "tool": tc["name"],
                                "content": "[interrupted before completion; no result]",
                            },
                        )
                    except RpcError as err:
                        raise GatewayRejected(err.code) from None

    async def _load_mcp_tools(self, rc: RunCtx) -> list[dict[str, Any]]:
        try:
            res = await rc.gw.tool.call("tool.list_mcp_tools", {"claim": rc.claim.to_wire()})
        except (RpcError, OSError, EOFError, TimeoutError):
            return []
        raw = res.get("tools")
        return [dict(item) for item in raw] if isinstance(raw, list) else []

    def _load_feedback_prompt(self, claim: Claim) -> str:
        """Deterministically loads active user/workspace/task feedback from PostgreSQL for ModelGateway context (R2-B)."""
        try:
            with self.db.conn() as c:
                t_row = c.execute(
                    "SELECT workspace_id::text FROM agent.tasks WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if t_row is None:
                    return ""
                ws_id = str(t_row["workspace_id"])
                rows = c.execute(
                    """
                    SELECT scope, scope_id, entry_key, intent, value_json, active, version
                      FROM (
                        SELECT DISTINCT ON (scope, scope_id, entry_key)
                          scope, scope_id, entry_key, intent, value_json, active, version
                          FROM agent.feedback_learning_entries
                         WHERE tenant_id = %s::uuid
                           AND owner_user_id = %s::uuid
                           AND workspace_id = %s::uuid
                           AND (
                             (scope = 'user' AND scope_id = %s)
                             OR (scope = 'workspace' AND scope_id = %s)
                             OR (scope = 'task' AND scope_id = %s)
                           )
                         ORDER BY scope, scope_id, entry_key, version DESC
                      ) latest
                     WHERE active = true
                     ORDER BY CASE scope WHEN 'user' THEN 1 WHEN 'workspace' THEN 2 ELSE 5 END, entry_key
                    """,
                    (
                        claim.tenant_id,
                        claim.owner_user_id,
                        ws_id,
                        claim.owner_user_id,
                        ws_id,
                        claim.task_id,
                    ),
                ).fetchall()
        except Exception:
            return ""
        if not rows:
            return ""
        resolved: dict[str, tuple[str, str, Any]] = {}
        for r in rows:
            resolved[str(r["entry_key"])] = (str(r["scope"]), str(r["intent"]), r["value_json"])
        lines = ["[Active User Feedback Preferences — deterministic scope-resolved]"]
        for k in sorted(resolved):
            sc, intent, val = resolved[k]
            lines.append(f"- ({sc}/{intent}) {k}: {val}")
        return "\n".join(lines)

    async def _load_canonical_memory_prompt(self, rc: RunCtx) -> str:
        """Retrieve server-authorized canonical owner memories via ModelGateway RPC and format for system prompt (R9-03)."""
        if not config.semantic_memory_availability_decision(profile=config.profile())[0]:
            return ""
        claim = rc.claim
        ws_id = ""
        query_text = ""
        try:
            with self.db.conn() as c:
                trow = c.execute(
                    "SELECT workspace_id::text FROM agent.tasks WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if trow is None:
                    return ""
                ws_id = str(trow["workspace_id"])
                grow = c.execute(
                    "SELECT goal_text FROM agent.task_goal_revisions"
                    " WHERE tenant_id = %s::uuid AND task_id = %s::uuid"
                    " ORDER BY revision DESC LIMIT 1",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if grow is not None and str(grow["goal_text"] or "").strip():
                    query_text = str(grow["goal_text"]).strip()
                if not query_text:
                    tx = control.transcript(c, claim.tenant_id, claim.run_id, "main")
                    for entry in reversed(tx):
                        if entry.get("kind") == "user" and str(entry.get("content") or "").strip():
                            query_text = str(entry["content"]).strip()
                            break
        except Exception:
            return ""
        if not ws_id or not query_text:
            return ""
        try:
            res = await rc.gw.model.call(
                "memory.semantic.retrieve",
                {
                    "tenantId": claim.tenant_id,
                    "ownerUserId": claim.owner_user_id,
                    "workspaceId": ws_id,
                    "query": query_text[:2000],
                    "topK": 5,
                    "billingTaskId": claim.task_id,
                },
            )
        except Exception:
            return ""
        items = res.get("items") if isinstance(res, dict) else None
        if not isinstance(items, list) or not items:
            return ""
        lines: list[str] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            txt = str(item.get("text") or "").strip()
            if txt:
                lines.append(f"- {txt}")
        if not lines:
            return ""
        return "[Canonical Owner Memory — server-authorized]\n" + "\n".join(lines)

    async def _load_cross_chat_indirect_recall_prompt(self, rc: RunCtx) -> str:
        """Retrieve relevant past chat excerpts from other channels/spaces (indirect recall) within recall scope."""
        import os

        if os.environ.get("AIAGENT_CROSS_CHAT_RECALL_ENABLED", "1").strip() == "0":
            return ""
        from aiagent_core.chat_context import (
            format_indirect_recall_prompt,
            normalize_recall_scope,
            rank_indirect_recall_chunks,
        )

        claim = rc.claim
        query_text = ""
        rows: list[dict[str, Any]] = []
        try:
            with self.db.tx(tenant=claim.tenant_id) as c:
                c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (claim.owner_user_id,))
                origin = c.execute(
                    "SELECT m.workspace_id::text AS workspace_id, m.space_id::text AS space_id,"
                    " m.channel_id::text AS channel_id, sp.cross_chat_recall_scope"
                    " FROM agent.ui_messages m"
                    " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
                    " WHERE m.tenant_id = %s::uuid AND m.owner_user_id = %s::uuid"
                    " AND m.task_id = %s::uuid AND m.role = 'user'"
                    " ORDER BY m.created_at DESC LIMIT 1",
                    (claim.tenant_id, claim.owner_user_id, claim.task_id),
                ).fetchone()
                if origin is None:
                    return ""
                scope = normalize_recall_scope(origin.get("cross_chat_recall_scope"), default="workspace")
                if scope == "off":
                    return ""
                ws_id = str(origin["workspace_id"])
                space_id = str(origin["space_id"])
                current_channel_id = str(origin["channel_id"])

                grow = c.execute(
                    "SELECT goal_text FROM agent.task_goal_revisions"
                    " WHERE tenant_id = %s::uuid AND task_id = %s::uuid"
                    " ORDER BY revision DESC LIMIT 1",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if grow is not None and str(grow["goal_text"] or "").strip():
                    query_text = str(grow["goal_text"]).strip()
                if not query_text:
                    return ""

                scope_filter = "AND m.space_id = %s::uuid" if scope == "space" else ""
                params: list[Any] = [claim.tenant_id, claim.owner_user_id, ws_id, current_channel_id]
                if scope == "space":
                    params.append(space_id)

                rows = c.execute(
                    "SELECT m.channel_id::text AS channel_id, m.space_id::text AS space_id,"
                    " sp.name AS space_title, ch.name AS channel_title,"
                    " m.source_message_id::text AS source_message_id, m.role,"
                    " m.chunk_text, m.content_digest, m.embedding_json, m.created_at"
                    " FROM agent.ui_chat_memory_chunks m"
                    " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
                    " JOIN agent.ui_channels ch ON ch.id = m.channel_id AND ch.tenant_id = m.tenant_id"
                    " WHERE m.tenant_id = %s::uuid AND m.owner_user_id = %s::uuid"
                    " AND m.workspace_id = %s::uuid AND m.channel_id <> %s::uuid"
                    f" {scope_filter} AND sp.deleted_at IS NULL AND ch.deleted_at IS NULL"
                    " ORDER BY m.created_at DESC LIMIT 300",
                    tuple(params),
                ).fetchall()
                if not rows:
                    rows = c.execute(
                        "SELECT m.channel_id::text AS channel_id, m.space_id::text AS space_id,"
                        " sp.name AS space_title, ch.name AS channel_title,"
                        " m.id::text AS source_message_id, m.role,"
                        " m.content AS chunk_text, m.created_at"
                        " FROM agent.ui_messages m"
                        " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
                        " JOIN agent.ui_channels ch ON ch.id = m.channel_id AND ch.tenant_id = m.tenant_id"
                        " WHERE m.tenant_id = %s::uuid AND m.owner_user_id = %s::uuid"
                        " AND m.workspace_id = %s::uuid AND m.channel_id <> %s::uuid"
                        f" {scope_filter} AND sp.deleted_at IS NULL AND ch.deleted_at IS NULL"
                        " AND m.role IN ('user', 'assistant') AND m.delivery_status = 'final'"
                        " ORDER BY m.created_at DESC LIMIT 300",
                        tuple(params),
                    ).fetchall()
        except Exception:
            return ""
        if not rows or not query_text:
            return ""
        recalled = rank_indirect_recall_chunks(query_text, rows, top_k=5, min_score=0.18)
        return format_indirect_recall_prompt(recalled)

    def _is_ui_chat_task(self, claim: Claim) -> bool:
        import os

        if os.environ.get("AIAGENT_CROSS_CHAT_TOOLS_ENABLED", "1").strip() == "0":
            return False
        from aiagent_core.chat_context import normalize_recall_scope

        try:
            with self.db.tx(tenant=claim.tenant_id) as c:
                c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (claim.owner_user_id,))
                row = c.execute(
                    "SELECT sp.cross_chat_recall_scope"
                    " FROM agent.ui_messages m"
                    " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
                    " WHERE m.tenant_id = %s::uuid AND m.owner_user_id = %s::uuid"
                    " AND m.task_id = %s::uuid"
                    " ORDER BY m.created_at DESC LIMIT 1",
                    (claim.tenant_id, claim.owner_user_id, claim.task_id),
                ).fetchone()
                if row is None:
                    return False
                scope = normalize_recall_scope(row.get("cross_chat_recall_scope"), default="workspace")
                return scope != "off"
        except Exception:
            return False

    def _run_model(self, claim: Claim) -> str:
        try:
            with self.db.conn() as c:
                row = c.execute(
                    "SELECT allowed_models FROM agent.runs WHERE tenant_id=%s AND id=%s",
                    (claim.tenant_id, claim.run_id),
                ).fetchone()
        except Exception:
            return self.model
        if not row:
            return self.model
        allowed = [str(m) for m in (row.get("allowed_models") or []) if m]
        if not allowed:
            return self.model
        if self.model in allowed:
            return self.model
        return allowed[0]

    def _load_queued_dev_cycle(self, claim: Claim) -> dict[str, Any] | None:
        with self.db.tx(tenant=claim.tenant_id) as c:
            row = c.execute(
                "SELECT id, project_id, workspace_id, task_id, run_id, version, phase, cycle_json"
                " FROM agent.dev_cycles"
                " WHERE tenant_id=%s AND task_id=%s AND run_id=%s"
                " ORDER BY created_at ASC LIMIT 1",
                (claim.tenant_id, claim.task_id, claim.run_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def _format_goal_and_plan_prompt(self, goal_spec: Any, execution_plan: Any) -> str:
        """Format authoritative GoalSpec constraints and active ExecutionPlan for DeepAgents system prompt (CAMP-A R1/R2)."""
        if goal_spec is None and execution_plan is None:
            return ""
        lines: list[str] = []
        if goal_spec is not None:
            hcs = tuple(getattr(goal_spec, "hard_constraints", ()) or ()) or tuple(
                getattr(goal_spec, "constraints", ()) or ()
            )
            acs = tuple(getattr(goal_spec, "acceptance_criteria", ()) or ())
            fas = tuple(getattr(goal_spec, "forbidden_actions", ()) or ())
            ftools = sorted(getattr(goal_spec, "forbidden_tools", frozenset()) or ())
            raw_atools = getattr(goal_spec, "allowed_tools", None)
            atools = sorted(raw_atools) if raw_atools is not None else None
            approvals = tuple(getattr(goal_spec, "required_approvals", ()) or ())
            reqs = tuple(getattr(goal_spec, "evidence_requirements", ()) or ())
            deadline = getattr(goal_spec, "deadline_at", None)
            budget = getattr(goal_spec, "max_micro_usd", None)
            if hcs or acs or fas or ftools or atools is not None or approvals or reqs or deadline or budget is not None:
                lines.append("<authoritative_goal_constraints>")
                if hcs:
                    lines.append(
                        "Hard Constraints (MUST NOT be weakened or dropped): " + "; ".join(str(x) for x in hcs)
                    )
                if fas:
                    lines.append("Forbidden Actions (MUST NOT perform): " + "; ".join(str(x) for x in fas))
                if ftools:
                    lines.append("Forbidden Tools (MUST NOT call): " + ", ".join(str(t) for t in ftools))
                if atools is not None:
                    lines.append("Allowed Tools: " + (", ".join(str(t) for t in atools) if atools else "(none)"))
                if approvals:
                    lines.append("Required Approvals: " + "; ".join(str(a) for a in approvals))
                if acs:
                    lines.append("Acceptance Criteria (verified independently): " + "; ".join(str(x) for x in acs))
                if reqs:
                    lines.append("Evidence Requirements: " + "; ".join(str(x) for x in reqs))
                if deadline:
                    lines.append(f"Deadline: {deadline}")
                if budget is not None:
                    lines.append(f"Budget Cap (micro-USD): {int(budget)}")
                lines.append("</authoritative_goal_constraints>")
        if execution_plan is not None:
            steps = getattr(execution_plan, "steps", {}) or {}
            steer_notes = getattr(execution_plan, "steer_notes", []) or []
            if len(steps) > 1 or steer_notes:
                lines.append("<active_execution_plan>")
                for sid, st in list(steps.items())[:16]:
                    lines.append(f"- [{st.status.value}] {sid}: {st.description}")
                lines.append("</active_execution_plan>")
        return "\n".join(lines)

    @staticmethod
    def _format_learning_context_prompt(learning_context: dict[str, Any] | None) -> str:
        """Format approved learned skill and typed feedback strictly below authoritative constraints (R16-03 / B-03)."""
        if not learning_context:
            return ""
        active_skill = learning_context.get("active_skill")
        eff_fb = learning_context.get("effective_feedback") or {}
        if not active_skill and not eff_fb:
            return ""
        lines: list[str] = [
            "<approved_learning_context>",
            "Advisory learned guidance (MUST NEVER override system policy, hard goal constraints, approvals, or budget):",
        ]
        if isinstance(active_skill, dict):
            sname = str(active_skill.get("skill_name") or "")
            sver = active_skill.get("candidate_version") or active_skill.get("skill_version")
            sdig = str(active_skill.get("content_digest") or "")[:16]
            lines.append(f"Active Approved Skill: {sname} (v{sver}, digest={sdig})")
            instr = str(active_skill.get("instructions") or "").strip()
            if instr:
                lines.append(f"Skill Instructions: {instr}")
            steps = active_skill.get("recipe_steps") or ()
            if steps:
                lines.append("Skill Steps: " + " -> ".join(str(st) for st in steps))
        if isinstance(eff_fb, dict) and eff_fb:
            lines.append("Resolved Scoped Feedback:")
            for k in sorted(eff_fb):
                v = eff_fb[k]
                if isinstance(v, dict):
                    lines.append(f"- ({v.get('scope', 'user')}) {k}: {v.get('value', '')}")
                else:
                    lines.append(f"- {k}: {v}")
        lines.append("</approved_learning_context>")
        return "\n".join(lines)

    async def run_segment(
        self,
        claim: Claim,
        profile: str,
        *,
        on_delta: Any = None,
        goal_spec: Any = None,
        execution_plan: Any = None,
        middleware_chain: Any = None,
        loop_guard: Any = None,
        subagent_coordinator: Any = None,
        budget_micro_usd: int | None = None,
        spent_micro_usd: int = 0,
        refresh_live_state: Any = None,
        learning_context: dict[str, Any] | None = None,
    ) -> SegmentOutcome:
        if profile == "development":
            dev_cycle = await asyncio.to_thread(self._load_queued_dev_cycle, claim)
            if dev_cycle is not None:
                if not config.development_production_allowed():
                    return SegmentOutcome("CANCELLED", detail="PRODUCTION_DEVELOPMENT_DISABLED")
                phase = str(dev_cycle.get("phase") or "")
                if phase in ("UNKNOWN_EXTERNAL_EFFECT", "COMMIT_PENDING"):
                    return SegmentOutcome("UNKNOWN_EFFECT", detail=f"DEV_CYCLE_REQUIRES_RECONCILIATION:{phase}")
                if phase in ("CODE_READY", "PUSH_PREFLIGHT_READY"):
                    return SegmentOutcome("FINAL", text=f"Development cycle {dev_cycle['id']} already at {phase}")
                if phase in ("BLOCKED", "FAILED", "CANCELLED"):
                    return SegmentOutcome("CANCELLED", detail=f"DEV_CYCLE_TERMINAL:{phase}")
                if self.dev_runner is None:
                    return SegmentOutcome("ERROR", detail="DEVELOPMENT_RUNNER_UNWIRED")
                seg: SegmentOutcome = await self.dev_runner.run_cycle_segment(claim, dev_cycle)
                return seg
        selected_model = self._run_model(claim)
        from aiagent_domain.tools import INTERNAL_TOOLS, get_tool_registry

        _reg = get_tool_registry()
        _active_keys = frozenset(m.tool_key for m in _reg.discover(profile=profile, include_revoked=False))
        _revoked_keys = frozenset(m.tool_key for m in _reg.discover(profile=profile, include_revoked=True) if m.revoked)
        base_allowed_tools = (
            _active_keys
            | frozenset(INTERNAL_TOOLS)
            | frozenset({"task", "ingest_file_readonly", "generate_artifact", "run_sandbox_pipeline"})
        ) - _revoked_keys
        if goal_spec is None and hasattr(self.db, "tx"):
            try:
                from .planner_store import load_goal_spec

                goal_spec = await asyncio.to_thread(
                    load_goal_spec, self.db, claim.tenant_id, claim.task_id, claim.goal_revision
                )
            except Exception as exc:
                return SegmentOutcome("ERROR", detail=f"GOAL_SPEC_LOAD_FAILED:{type(exc).__name__}")
        gs_allowed_raw = getattr(goal_spec, "allowed_tools", None) if goal_spec is not None else None
        # R16-03: explicit empty frozenset() denies all tools; non-empty intersects with profile+internal surface.
        allowed_tools = base_allowed_tools if gs_allowed_raw is None else base_allowed_tools & frozenset(gs_allowed_raw)
        rc = RunCtx(
            claim,
            self.gw,
            selected_model,
            on_delta,
            goal_spec=goal_spec,
            execution_plan=execution_plan,
            middleware_chain=middleware_chain,
            loop_guard=loop_guard,
            subagent_coordinator=subagent_coordinator,
            budget_micro_usd=budget_micro_usd,
            spent_micro_usd=spent_micro_usd,
            allowed_tools=allowed_tools,
            refresh_live_state=refresh_live_state,
            db=self.db,
            learning_context=learning_context,
        )
        mcp_specs = await self._load_mcp_tools(rc)
        if mcp_specs:
            mcp_names = frozenset(str(s.get("name") or "") for s in mcp_specs if s.get("name"))
            if gs_allowed_raw is None:
                allowed_tools = allowed_tools | mcp_names
            else:
                allowed_tools = allowed_tools | (mcp_names & frozenset(gs_allowed_raw))
            rc = dc_replace(rc, allowed_tools=allowed_tools)
        artifacts = await list_run_multimodal_artifacts(rc)
        _unlock_all = config.unlock_all_enabled()
        connectors_enabled = _unlock_all or (
            os.environ.get("AIAGENT_CONNECTORS_ENABLED", "").strip().lower()
            in {
                "1",
                "true",
                "yes",
                "on",
            }
        )
        connectors = await list_run_connectors(rc) if connectors_enabled else []
        any_cap_flag = _unlock_all or any(
            os.environ.get(var, "").strip().lower() in {"1", "true", "yes", "on"}
            for var in (
                "AIAGENT_ARTIFACT_GEN_ENABLED",
                "AIAGENT_WEB_EXTRACTION_ENABLED",
                "AIAGENT_INTELLIGENCE_ENABLED",
                "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
            )
        )
        cap_tools = await list_run_capabilities(rc) if any_cap_flag else []
        # Context is opt-in per task (owner policy + Memory consent in the database).
        # An ineligible run keeps the ordinary path; an unresolved Context send
        # raises here and is never silently downgraded to model.complete.
        try:
            context_head = await context_eligible(rc)
            if context_head is None:
                context_head = await maybe_compact_context(rc, auto_if_needed=True)
        except GatewayRejected as e:
            # An unresolved earlier Context send is never retried automatically;
            # other control/transport failures are ordinary retryable errors.
            return SegmentOutcome("UNKNOWN_EFFECT" if e.code == "CONTEXT_OUTCOME_UNKNOWN" else "ERROR", detail=e.code)
        try:
            skills = await list_run_skills(rc)
        except GatewayRejected as e:
            return SegmentOutcome(_CODE_TO_STATUS.get(e.code, "ERROR"), detail=e.code)
        if context_head is not None:
            rc = RunCtx(
                claim,
                self.gw,
                selected_model,
                on_delta,
                ContextUse(context_head),
                goal_spec=goal_spec,
                execution_plan=execution_plan,
                middleware_chain=middleware_chain,
                loop_guard=loop_guard,
                subagent_coordinator=subagent_coordinator,
                budget_micro_usd=budget_micro_usd,
                spent_micro_usd=spent_micro_usd,
                allowed_tools=allowed_tools,
                refresh_live_state=refresh_live_state,
                db=self.db,
            )
        chat_history_active = self._is_ui_chat_task(claim)
        dynamic_tool_names: set[str] = set()
        if skills:
            dynamic_tool_names.add("skill_read")
        if artifacts:
            dynamic_tool_names.add("ingest_file_readonly")
        if connectors:
            dynamic_tool_names.add("connector_invoke_readonly")
        if chat_history_active:
            dynamic_tool_names.add("chat_history_search")
            dynamic_tool_names.add("chat_read")
        for name in cap_tools:
            if name in STUBS:
                dynamic_tool_names.add(name)
        if dynamic_tool_names:
            admitted_dynamic = (
                frozenset(dynamic_tool_names)
                if gs_allowed_raw is None
                else frozenset(dynamic_tool_names) & frozenset(gs_allowed_raw)
            )
            allowed_tools = allowed_tools | admitted_dynamic
            rc = dc_replace(rc, allowed_tools=allowed_tools)
        from aiagent_domain.tools import get_tool_registry

        pipeline_flag = os.environ.get("AIAGENT_SANDBOX_PIPELINE_ENABLED", "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        pipeline_requested = (gs_allowed_raw is not None and "run_sandbox_pipeline" in gs_allowed_raw) or pipeline_flag
        pipeline_active = (
            pipeline_requested
            and "run_sandbox_pipeline" in allowed_tools
            and get_tool_registry().resolve("run_sandbox_pipeline", include_revoked=False) is not None
        )
        extra_tools = [
            *make_mcp_tools(mcp_specs),
            *([STUBS["skill_read"]] if skills else []),
            *([STUBS["ingest_file_readonly"]] if artifacts else []),
            *([STUBS["connector_invoke_readonly"]] if connectors else []),
            *([STUBS["run_sandbox_pipeline"]] if pipeline_active else []),
            *(
                [STUBS[n] for n in ("chat_history_search", "chat_read") if n in allowed_tools]
                if chat_history_active
                else []
            ),
            *(STUBS[name] for name in cap_tools if name in STUBS),
        ]
        feedback_prompt = self._load_feedback_prompt(claim)
        canonical_memory_prompt = await self._load_canonical_memory_prompt(rc)
        cross_chat_recall_prompt = await self._load_cross_chat_indirect_recall_prompt(rc)
        goal_plan_prompt = self._format_goal_and_plan_prompt(goal_spec, execution_plan)
        learning_prompt = self._format_learning_context_prompt(learning_context)
        prompt_parts = [
            p
            for p in (
                goal_plan_prompt,
                learning_prompt,
                feedback_prompt,
                canonical_memory_prompt,
                cross_chat_recall_prompt,
                format_skill_catalog(skills) if skills else "",
                format_multimodal_catalog(artifacts) if artifacts else "",
                format_connector_catalog(connectors) if connectors else "",
            )
            if p
        ]
        extra_system_prompt = "\n\n".join(prompt_parts)
        effective_allowed_for_graph = allowed_tools if gs_allowed_raw is not None else None
        bg_kwargs: dict[str, Any] = {
            "max_input_tokens": self.max_input_tokens,
            "extra_tools": extra_tools,
            "extra_system_prompt": extra_system_prompt,
        }
        if effective_allowed_for_graph is not None:
            bg_kwargs["allowed_tools"] = effective_allowed_for_graph
        graph = (
            build_graph(profile, self.saver, **bg_kwargs)
            if extra_tools or extra_system_prompt or effective_allowed_for_graph is not None
            else self.graph(profile)
        )
        ref = control.framework_ref(self.db, claim.tenant_id, claim.run_id)
        try:
            head = self._head(claim)
            inp: Any
            if ref is not None:
                cfg = self._cfg(ref, rc)
                state = await graph.aget_state(cfg)
                fw = to_neutral(state.values.get("messages", []))
                n = verify_against_head(fw, head)
                if final_in_head(head):
                    return SegmentOutcome("FINAL", text=head[-1]["content"])
                if any(m["kind"] == "user" for m in normalize_order(head)[n:]):
                    raise DerivedStateMismatch("HEAD has new user input (steer) not in framework state")
                if state.interrupts:
                    inp = Command(resume={i.id: {"ask_gateway": True} for i in state.interrupts})
                elif state.next:
                    inp = None  # killed mid-superstep: LangGraph replays the pending node(s)
                else:
                    raise DerivedStateMismatch("checkpoint complete but HEAD has no final answer")
            else:
                if final_in_head(head):
                    return SegmentOutcome("FINAL", text=head[-1]["content"])
                await self._settle_pending(rc)
                head = self._head(claim)
                if final_in_head(head):
                    return SegmentOutcome("FINAL", text=head[-1]["content"])
                ref = f"{claim.run_id}:{uuid.uuid4().hex[:8]}"
                control.set_framework_ref(self.db, claim, ref)
                inp = {"messages": from_neutral(normalize_order(head))}
                cfg = self._cfg(ref, rc)
            result = await graph.ainvoke(inp, cfg, durability="sync")
            if result.get("__interrupt__"):
                return SegmentOutcome(
                    "AWAITING_APPROVAL", approval_ids=[str(i.value.get("approval_id")) for i in result["__interrupt__"]]
                )
            fault("before_segment_return")
            head = self._head(claim)
            verify_against_head(to_neutral(result.get("messages", [])), head, complete=True)
            if not final_in_head(head):
                raise DerivedStateMismatch("graph finished without a final answer in HEAD")
            return SegmentOutcome("FINAL", text=head[-1]["content"])
        except UnknownEffect:
            return SegmentOutcome("UNKNOWN_EFFECT")
        except AwaitingSubagent as e:
            return SegmentOutcome("WAITING_SUBAGENT", detail=",".join(e.delegation_ids))
        except AwaitingApproval as e:
            return SegmentOutcome("AWAITING_APPROVAL", approval_ids=[e.approval_id])
        except GraphInterrupt:  # pragma: no cover - surfaced via __interrupt__ normally
            return SegmentOutcome("AWAITING_APPROVAL")
        except GatewayRejected as e:
            st = _CODE_TO_STATUS.get(e.code)
            if st is not None:
                return SegmentOutcome(st, detail=e.code)
            if e.code in ("NOT_IN_HEAD", "INTENT_CONFLICT"):
                control.discard_framework_ref(self.db, claim, ref)
                return SegmentOutcome("REBUILD", detail=e.code)
            return SegmentOutcome("ERROR", detail=e.code)
        except control.ControlError as e:
            return SegmentOutcome(_CODE_TO_STATUS.get(e.code, "ERROR"), detail=e.code)
        except Exception as e:
            control.discard_framework_ref(self.db, claim, ref)
            return SegmentOutcome("REBUILD", detail=safe_detail(e))
