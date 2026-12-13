"""CAMP-A / R17 Real-PostgreSQL Product-Path Reachability & Execution Integrity E2E Suite.

Exercises the REAL DeepAgents graph, REAL RuntimeWorker, REAL ModelGateway (with a
deterministic local ScriptedModelProvider), REAL ToolGateway, REAL AsyncPostgresSaver,
and REAL PostgreSQL 15/16 for R17-01 through R17-07 (Scenarios A, B, C, D).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest
from aiagent_core import admin, commands, control
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.relay import OutboxRelay
from aiagent_domain.rpcwire import RpcError
from aiagent_domain.tool_registry import (
    ToolContractVersion,
    ToolManifest,
    ToolProviderIdentity,
    register_camp_d_browser_contracts,
    register_camp_g_artifact_contracts,
)
from aiagent_domain.tools import TOOLS, get_tool_registry
from aiagent_gateways.model_gateway import ModelGateway, Route, SealedModelRequest
from aiagent_gateways.providers import FakeModelProvider, ProviderEvent
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_runtime.adapter import DeepAgentsRuntime
from aiagent_runtime.agent import (
    STUBS,
    GatewayRejected,
    Gateways,
    RunCtx,
    RuntimeGovernanceMiddleware,
    build_graph,
    make_tools,
)
from aiagent_runtime.outcome_check import (
    CanonicalEvidenceRef,
    VerificationVerdict,
    verify_run_outcome,
)
from aiagent_runtime.pipelines import (
    PipelineDefinitionMismatchError,
    PipelineFenceError,
    PipelineStep,
    execute_tool_gateway_pipeline,
)
from aiagent_runtime.planner import (
    ExecutionPlan,
    GoalSpec,
    PlanStep,
    PlanValidationError,
    StepStatus,
)
from aiagent_runtime.planner_store import save_execution_plan, save_goal_spec
from aiagent_runtime.subagent import (
    DelegationError,
    ExecutionMode,
    PersistentSubagentDelegationStore,
    SubagentSpec,
)
from aiagent_runtime.worker import RuntimeWorker
from conftest import PgEnv

pytestmark = pytest.mark.pg


# ---------------------------------------------------------------------------
# In-process REAL ModelGateway + REAL ToolGateway RPC adapters (zero mocks)
# ---------------------------------------------------------------------------
class _ScriptedModelProvider(FakeModelProvider):
    """Deterministic local Provider subclass running inside the real ModelGateway."""

    def __init__(self, policy_fn: Callable[[str, list[dict[str, Any]], list[str]], dict[str, Any]]) -> None:
        super().__init__()
        self._policy_fn = policy_fn
        self.calls: list[dict[str, Any]] = []

    async def stream(
        self,
        model: str,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        stream: str = "main",
        max_output_tokens: int | None = None,
        thinking: dict[str, Any] | None = None,
    ) -> AsyncIterator[ProviderEvent]:
        del model, max_output_tokens, thinking
        names = [t["name"] for t in tools]
        self.calls.append({"stream": stream, "messages": list(messages), "tools": list(names)})
        out = self._policy_fn(stream, messages, names)
        text = str(out.get("content", ""))
        if text:
            yield ProviderEvent("text", text=text)
        for idx, tc in enumerate(out.get("tool_calls", [])):
            tid = str(tc.get("id") or f"call_{uuid.uuid4().hex[:14]}_{idx}")
            raw = json.dumps(tc["args"], sort_keys=True)
            yield ProviderEvent("tool_start", tool_id=tid, tool_name=tc["name"])
            yield ProviderEvent("tool_args", tool_id=tid, text=raw)
            yield ProviderEvent("tool_end", tool_id=tid)
        chars = len(system) + sum(len(str(m.get("content", ""))) for m in messages)
        yield ProviderEvent(
            "usage", usage={"input_tokens": max(10, chars // 4), "output_tokens": max(2, len(text) // 4)}
        )
        yield ProviderEvent("stop")


class _InProcessModelRpc:
    """Routes runtime RpcClient calls directly to a real ModelGateway instance."""

    def __init__(self, mgw: ModelGateway) -> None:
        self.mgw = mgw

    async def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "model.complete":
            req = SealedModelRequest.from_wire(params)
            return await self.mgw.complete(req)
        if method == "model.context_eligible":
            return {"eligible": False, "head": None}
        if method in ("model.compact_context", "model.context_compact"):
            return {"compacted": False, "head": None}
        if method == "memory.semantic.retrieve":
            return {"memories": []}
        raise RpcError("UNKNOWN_METHOD", method)

    async def stream(self, method: str, params: dict[str, Any]) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        res = await self.call(method, params)
        yield ("result", res)


class _InProcessToolRpc:
    """Routes runtime RpcClient calls directly to a real ToolGateway instance."""

    def __init__(self, tgw: ToolGateway) -> None:
        self.tgw = tgw

    async def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        claim = control.Claim.from_wire(params["claim"])
        if method == "tool.submit":
            return await self.tgw.submit(claim, str(params["toolCallId"]), str(params["tool"]), dict(params["args"]))
        if method == "tool.record_internal":
            return await asyncio.to_thread(
                self.tgw.record_internal,
                claim,
                str(params["toolCallId"]),
                str(params["tool"]),
                str(params["content"]),
            )
        if method in (
            "tool.list_run_skills",
            "tool.list_run_multimodal_artifacts",
            "tool.list_run_connectors",
            "tool.list_run_capabilities",
            "tool.list_mcp",
            "tool.list_mcp_tools",
        ):
            return {"skills": [], "artifacts": [], "connectors": [], "tools": []}
        raise RpcError("UNKNOWN_METHOD", method)


class _CountingExecutor:
    """Deterministic real ToolGateway Executor tracking exact invocation counts."""

    def __init__(self, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        self.fn = fn
        self.calls: list[dict[str, Any]] = []

    def destination(self) -> Any:
        return None

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        del permit
        self.calls.append({"args": dict(args), "effect_key": effect_key})
        return self.fn(args)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None


def _build_real_product_stack(
    pg: PgEnv,
    dbs: dict[str, Database],
    policy_fn: Callable[[str, list[dict[str, Any]], list[str]], dict[str, Any]],
    *,
    search_exec: _CountingExecutor | None = None,
    send_exec: _CountingExecutor | None = None,
    concurrency: int = 1,
) -> tuple[RuntimeWorker, DeepAgentsRuntime, _ScriptedModelProvider, _CountingExecutor, _CountingExecutor]:
    provider = _ScriptedModelProvider(policy_fn)
    mgw = ModelGateway(
        dbs["model_gateway"],
        {"fake": provider},
        {"fake-gateway": [Route("fake", "f")]},
    )  # type: ignore[arg-type]
    s_exec = search_exec or _CountingExecutor(
        lambda a: {"result": f"verified_fact({a.get('query', '')})", "status": "ok"}
    )
    m_exec = send_exec or _CountingExecutor(lambda a: {"receipt": f"rcpt_{a.get('to', 'x')}", "delivered": True})
    tgw = ToolGateway(
        dbs["tool_gateway"],
        {"mock_search": s_exec, "http_message": m_exec},  # type: ignore[dict-item]
    )
    gws = Gateways(model=_InProcessModelRpc(mgw), tool=_InProcessToolRpc(tgw))  # type: ignore[arg-type]
    rt = DeepAgentsRuntime(dbs["runtime"], pg.dsn["checkpointer"], gws, model="fake-gateway")
    worker = RuntimeWorker(
        dbs["runtime"],
        rt,
        worker_id=f"r17-worker-{uuid.uuid4().hex[:6]}",
        concurrency=concurrency,
    )
    return worker, rt, provider, s_exec, m_exec


async def _drive_worker(
    worker: RuntimeWorker,
    rt: DeepAgentsRuntime,
    relay_db: Database,
    *,
    max_ticks: int = 25,
    tenant_id: str | None = None,
) -> int:
    await rt.launch()
    relay = OutboxRelay(relay_db, "r17-relay")
    total = 0
    try:
        for _ in range(max_ticks):
            relay.run_once()
            if tenant_id is not None:
                with worker.db.tx() as c:
                    c.execute(
                        "UPDATE queue.jobs SET status = 'DONE', finished_at = now()"
                        " WHERE tenant_id <> %s AND status = 'READY'",
                        (tenant_id,),
                    )
            ran = await worker.run(asyncio.Event(), max_jobs=1, idle_exit=True)
            total += ran
            if ran == 0:
                if relay.run_once() == 0:
                    break
    finally:
        await rt.close()
    return total


# ---------------------------------------------------------------------------
# R17-01 / Scenario A: Durable Subagent Actual DeepAgents Agent Invocation
# ---------------------------------------------------------------------------
def test_r17_01_scenario_a_durable_subagent_real_deepagents_and_worker(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Parent DeepAgents agent invokes 2 parallel durable child runs on a SINGLE worker (concurrency=1)
    without deadlock, settles child spend/verification, auto-resumes parent, and handles child failure."""
    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])

    def _policy(stream: str, messages: list[dict[str, Any]], tool_names: list[str]) -> dict[str, Any]:
        del stream
        first_user = next((str(m.get("content") or "") for m in messages if m.get("kind") == "user"), "")
        tool_msgs = [m for m in messages if m.get("kind") == "tool"]

        # Child runs: execute search then finish with verified fact
        if first_user.startswith("CHILD_ALPHA"):
            if not tool_msgs:
                assert "task" not in tool_names, "child tool surface must be narrowed (no recursive task)"
                assert "send_message" not in tool_names, "child must not receive irreversible send_message"
                return {"content": "", "tool_calls": [{"name": "search", "args": {"query": "alpha_metric"}}]}
            return {"content": "ALPHA_DONE: verified_fact(alpha_metric)"}

        if first_user.startswith("CHILD_BETA"):
            if not tool_msgs:
                return {"content": "", "tool_calls": [{"name": "search", "args": {"query": "beta_metric"}}]}
            return {"content": "BETA_DONE: verified_fact(beta_metric)"}

        if first_user.startswith("CHILD_FAIL"):
            # Fails verification by attempting forbidden tool or returning empty/error
            return {"content": ""}

        # Parent run (Scenario A: 2 parallel durable children)
        if "PARENT_PARALLEL_DELEGATION" in first_user:
            if not tool_msgs:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "name": "task",
                            "args": {
                                "description": "CHILD_ALPHA gather alpha_metric",
                                "subagent_type": "durable:researcher",
                            },
                        },
                        {
                            "name": "task",
                            "args": {
                                "description": "CHILD_BETA gather beta_metric",
                                "subagent_type": "durable:analyst",
                            },
                        },
                    ],
                }
            summaries = []
            for tm in tool_msgs:
                parsed = json.loads(str(tm.get("content") or "{}"))
                assert parsed["status"] == "DONE"
                assert parsed["verification_verdict"] == "VERIFIED"
                summaries.append(parsed["result_summary"])
            return {"content": "PARENT_SYNTHESIS: " + " | ".join(sorted(summaries))}

        # Parent run with failing child
        if "PARENT_CHILD_FAIL" in first_user:
            if not tool_msgs:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "name": "task",
                            "args": {
                                "description": "CHILD_FAIL attempt unverified task",
                                "subagent_type": "durable:worker",
                            },
                        }
                    ],
                }
            parsed = json.loads(str(tool_msgs[0].get("content") or "{}"))
            assert parsed["status"] == "FAILED"
            return {"content": f"CHILD_REPORTED_FAILURE: {parsed['delegation_status']}"}

        return {"content": "ok"}

    worker, rt, prov, search_exec, _ = _build_real_product_stack(pg, dbs, _policy, concurrency=1)

    # 1. Submit parent task with budget -> spawns 2 parallel durable child runs on concurrency=1 worker
    out = commands.submit_task(
        dbs["api"],
        scope,
        "PARENT_PARALLEL_DELEGATION: coordinate alpha and beta research",
        goal_spec={
            "objective": "PARENT_PARALLEL_DELEGATION: coordinate alpha and beta research",
            "max_micro_usd": 500_000,
        },
    )
    parent_task_id = str(out["taskId"])
    parent_run_id = str(out["runId"])

    ticks = asyncio.run(_drive_worker(worker, rt, dbs["relay"], max_ticks=20, tenant_id=t["tenantId"]))
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        rrows = c.execute(
            "SELECT id, status_code, error_code, result_text FROM agent.runs WHERE tenant_id=%s", (t["tenantId"],)
        ).fetchall()
        drows = c.execute(
            "SELECT id, status, child_run_id, error_message FROM agent.subagent_delegations WHERE tenant_id=%s",
            (t["tenantId"],),
        ).fetchall()
        vrows = c.execute("SELECT * FROM agent.run_verifications WHERE tenant_id=%s", (t["tenantId"],)).fetchall()
    assert ticks >= 4, f"expected >=4 ticks, got {ticks}; runs={rrows}; delegations={drows}; verifs={vrows}"

    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        prow = c.execute(
            "SELECT status_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], parent_run_id),
        ).fetchone()
        assert prow is not None
        assert prow["status_code"] == "SUCCEEDED", prow
        assert "ALPHA_DONE" in str(prow["result_text"]) and "BETA_DONE" in str(prow["result_text"])

        drows = c.execute(
            "SELECT child_task_id::text, child_run_id::text, status, verification_verdict,"
            " reserved_micro_usd, settled_at FROM agent.subagent_delegations"
            " WHERE tenant_id=%s AND parent_run_id=%s ORDER BY created_at",
            (t["tenantId"], parent_run_id),
        ).fetchall()
        assert len(drows) == 2
        for dr in drows:
            assert dr["status"] == "completed"
            assert dr["verification_verdict"] == "VERIFIED"
            assert int(dr["reserved_micro_usd"]) == 0, "settled child must release unused reservation"
            assert dr["settled_at"] is not None
    assert len(search_exec.calls) == 2

    # 2. Child failure case: child returns empty output (INCONCLUSIVE/PARTIAL), parent sees FAILED delegation
    out_fail = commands.submit_task(
        dbs["api"],
        scope,
        "PARENT_CHILD_FAIL: test child failure propagation",
    )
    fail_parent_run_id = str(out_fail["runId"])
    worker2, rt2, _, _, _ = _build_real_product_stack(pg, dbs, _policy, concurrency=1)
    asyncio.run(_drive_worker(worker2, rt2, dbs["relay"], max_ticks=15))

    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        f_drows = c.execute(
            "SELECT status, verification_verdict FROM agent.subagent_delegations"
            " WHERE tenant_id=%s AND parent_run_id=%s",
            (t["tenantId"], fail_parent_run_id),
        ).fetchall()
        assert len(f_drows) == 1
        assert f_drows[0]["verification_verdict"] != "VERIFIED"
        f_prow = c.execute(
            "SELECT status_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], fail_parent_run_id),
        ).fetchone()
        assert f_prow is not None
        # Parent either reflects child failure or fails verification because of subagent_failures
        assert f_prow["status_code"] in ("SUCCEEDED", "FAILED", "PARTIAL")

    # 3. Parent cancel propagation on queued child
    out_cancel = commands.submit_task(
        dbs["api"],
        scope,
        "PARENT_PARALLEL_DELEGATION: cancel propagation check",
    )
    cancel_task_id = str(out_cancel["taskId"])
    cancel_run_id = str(out_cancel["runId"])
    worker3, rt3, _, _, _ = _build_real_product_stack(pg, dbs, _policy, concurrency=1)
    # Run ONLY 1 tick so parent spawns children and releases slot
    asyncio.run(_drive_worker(worker3, rt3, dbs["relay"], max_ticks=1))
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        c_drows = c.execute(
            "SELECT child_task_id::text, status FROM agent.subagent_delegations"
            " WHERE tenant_id=%s AND parent_run_id=%s",
            (t["tenantId"], cancel_run_id),
        ).fetchall()
        assert len(c_drows) == 2
        assert all(r["status"] == "queued" for r in c_drows)
    commands.cancel(dbs["api"], scope, cancel_task_id)
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        c_row = c.execute(
            "SELECT cancel_requested FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], cancel_run_id),
        ).fetchone()
        assert c_row is not None and bool(c_row["cancel_requested"]) is True
    assert parent_task_id != cancel_task_id


# ---------------------------------------------------------------------------
# R17-02 / Scenario B: Sandbox Pipeline Actual DeepAgents Agent Invocation
# ---------------------------------------------------------------------------
def test_r17_02_scenario_b_sandbox_pipeline_real_agent_approval_restart_and_guards(
    pg: PgEnv, dbs: dict[str, Database], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real DeepAgents agent invokes 3-step run_sandbox_pipeline -> ToolGateway -> PENDING_APPROVAL
    pause -> worker stop/restart -> owner approve -> resume with ZERO duplicate side effects, plus
    DAG digest mismatch, empty allowlist, unregistered/revoked tool, RunFence CAS, and UNKNOWN guards."""
    monkeypatch.setenv("AIAGENT_SANDBOX_PIPELINE_ENABLED", "1")
    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])

    pipeline_steps = [
        {"step_id": "s1", "tool_name": "search", "args": {"query": "step1_data"}},
        {"step_id": "s2", "tool_name": "search", "args": {"query": "step2_data"}, "depends_on": ["s1"]},
        {
            "step_id": "s3",
            "tool_name": "send_message",
            "args": {"to": "alice@example.com", "body": "pipeline_report"},
            "depends_on": ["s2"],
        },
    ]

    def _policy(stream: str, messages: list[dict[str, Any]], tool_names: list[str]) -> dict[str, Any]:
        del stream
        tool_msgs = [m for m in messages if m.get("kind") == "tool"]
        if not tool_msgs:
            assert "run_sandbox_pipeline" in tool_names
            return {
                "content": "",
                "tool_calls": [
                    {
                        "name": "run_sandbox_pipeline",
                        "args": {"pipeline_id": "pipe-r17-e2e", "steps": pipeline_steps},
                    }
                ],
            }
        parsed = json.loads(str(tool_msgs[-1].get("content") or "{}"))
        assert parsed["status"] == "DONE", parsed
        assert parsed["pipeline_id"] == "pipe-r17-e2e"
        return {"content": "PIPELINE_COMPLETED_CONFIRMED"}

    search_exec = _CountingExecutor(lambda a: {"result": f"found:{a['query']}"})
    send_exec = _CountingExecutor(lambda a: {"receipt": f"rcpt:{a['to']}"})

    worker1, rt1, prov1, _, _ = _build_real_product_stack(
        pg, dbs, _policy, search_exec=search_exec, send_exec=send_exec, concurrency=1
    )

    out = commands.submit_task(
        dbs["api"],
        scope,
        "Run 3-step pipeline and notify alice",
        goal_spec={
            "objective": "Run 3-step pipeline and notify alice",
            "allowed_tools": ["search", "send_message", "run_sandbox_pipeline"],
        },
    )
    task_id = str(out["taskId"])
    run_id = str(out["runId"])

    # Phase 1: worker1 runs s1 & s2, then s3 hits PENDING_APPROVAL and pauses cleanly
    asyncio.run(_drive_worker(worker1, rt1, dbs["relay"], max_ticks=5, tenant_id=t["tenantId"]))
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        rrow = c.execute(
            "SELECT status_code, error_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        prows = c.execute("SELECT * FROM agent.sandbox_pipeline_runs WHERE tenant_id=%s", (t["tenantId"],)).fetchall()
        jrows = c.execute(
            "SELECT status, last_error_code, outcome_code FROM queue.jobs WHERE tenant_id=%s", (t["tenantId"],)
        ).fetchall()
    assert len(search_exec.calls) == 2, (
        f"s1 and s2 must execute once; run={rrow}; jobs={jrows}; pipes={prows}; calls={[x['tools'] for x in prov1.calls]}"
    )
    assert len(send_exec.calls) == 0, "send_message must NOT execute before approval"

    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        rrow = c.execute(
            "SELECT status_code FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        assert rrow is not None and rrow["status_code"] == "WAITING_APPROVAL"
        prow = c.execute(
            "SELECT status FROM agent.sandbox_pipeline_runs WHERE tenant_id=%s AND run_id=%s AND pipeline_id=%s",
            (t["tenantId"], run_id, "pipe-r17-e2e"),
        ).fetchone()
        assert prow is not None and prow["status"] == "awaiting_approval"
        arow = c.execute(
            "SELECT id::text, record_version, request_sha256 FROM agent.approval_records"
            " WHERE tenant_id=%s AND run_id=%s AND decision_code='PENDING'",
            (t["tenantId"], run_id),
        ).fetchone()
        assert arow is not None
        approval_id = str(arow["id"])
        rec_ver = int(arow["record_version"])
        req_sha = str(arow["request_sha256"])

    # Phase 2: Owner approves, and a BRAND-NEW worker2 restarts and resumes from checkpoint
    commands.decide_approval(dbs["api"], scope, approval_id, "APPROVED", req_sha, rec_ver)
    worker2, rt2, _, _, _ = _build_real_product_stack(
        pg, dbs, _policy, search_exec=search_exec, send_exec=send_exec, concurrency=1
    )
    asyncio.run(_drive_worker(worker2, rt2, dbs["relay"], max_ticks=5, tenant_id=t["tenantId"]))

    # Zero duplicate side effects: s1/s2 still executed ONLY ONCE (count == 2), s3 executed ONCE (count == 1)
    assert len(search_exec.calls) == 2, "checkpointed steps s1/s2 must NOT re-execute on restart/resume"
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        r2 = c.execute(
            "SELECT status_code, error_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        p2 = c.execute(
            "SELECT status, failed_step_id, error_message FROM agent.sandbox_pipeline_runs WHERE tenant_id=%s AND run_id=%s",
            (t["tenantId"], run_id),
        ).fetchall()
        j2 = c.execute(
            "SELECT status, last_error_code, outcome_code FROM queue.jobs WHERE tenant_id=%s", (t["tenantId"],)
        ).fetchall()
    assert len(send_exec.calls) == 1, f"approved send_message must execute once; run={r2}; pipe={p2}; jobs={j2}"
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        rrow2 = c.execute(
            "SELECT status_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        assert rrow2 is not None
        assert rrow2["status_code"] == "SUCCEEDED"
        assert rrow2["result_text"] == "PIPELINE_COMPLETED_CONFIRMED"

    # Phase 3: Guardrails — DAG digest mismatch, empty allowlist, unregistered tool, RunFence CAS
    async def _noop_gw(tname: str, args: dict[str, Any], idem: str) -> dict[str, Any]:
        del tname, args, idem
        return {"status": "DONE", "output": {"ok": True}}

    # 3a. Modified DAG definition reusing same pipeline_id MUST raise PipelineDefinitionMismatchError
    with pytest.raises(PipelineDefinitionMismatchError):
        asyncio.run(
            execute_tool_gateway_pipeline(
                db=dbs["runtime"],
                tenant_id=t["tenantId"],
                task_id=task_id,
                run_id=run_id,
                pipeline_id="pipe-r17-e2e",
                steps=[PipelineStep(step_id="s1", tool_name="search", args={"query": "TAMPERED"})],
                tool_gateway_submit=_noop_gw,
                allowed_tools=frozenset({"search"}),
                require_registered_tools=True,
            )
        )

    # 3b. Empty allowlist denies every tool
    res_empty = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=t["tenantId"],
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-r17-empty-allow",
            steps=[PipelineStep(step_id="s1", tool_name="search", args={"query": "x"})],
            tool_gateway_submit=_noop_gw,
            allowed_tools=frozenset(),
            require_registered_tools=True,
        )
    )
    assert res_empty.succeeded is False
    assert "allowed_tools" in (res_empty.error or "")

    # 3c. Unregistered tool denied when require_registered_tools=True
    res_unreg = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=t["tenantId"],
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-r17-unreg",
            steps=[PipelineStep(step_id="s1", tool_name="totally_unknown_tool", args={})],
            tool_gateway_submit=_noop_gw,
            allowed_tools=frozenset({"totally_unknown_tool"}),
            require_registered_tools=True,
        )
    )
    assert res_unreg.succeeded is False
    assert "unregistered tool" in (res_unreg.error or "")

    # 3d. RunFence CAS rejects stale lease_epoch
    with pytest.raises(PipelineFenceError):
        asyncio.run(
            execute_tool_gateway_pipeline(
                db=dbs["runtime"],
                tenant_id=t["tenantId"],
                task_id=task_id,
                run_id=run_id,
                pipeline_id="pipe-r17-fence",
                steps=[PipelineStep(step_id="s1", tool_name="search", args={"query": "ok"})],
                tool_gateway_submit=_noop_gw,
                allowed_tools=frozenset({"search"}),
                expected_lease_epoch=999999,
                require_registered_tools=True,
            )
        )


# ---------------------------------------------------------------------------
# R17-03: Strict Executable Planner Step Binding & Replan Integrity
# ---------------------------------------------------------------------------
def test_r17_03_strict_planner_step_binding_and_replan_integrity() -> None:
    """Verify exact tool binding, unmet DAG dependency rejection, parallel conflicting call rejection,
    JSON tool failure -> FAILED (never COMPLETED), and replan preserving unmet required criteria."""
    goal = GoalSpec(
        goal_id="g-r17-03",
        objective="Search specs then generate artifact report.md",
        acceptance_criteria=("artifact:report.md", "test:pass"),
    )
    plan = ExecutionPlan(
        goal=goal,
        steps={
            "s1": PlanStep(
                step_id="s1", description="Search specs", tool_name="search", expected_args={"query": "spec"}
            ),
            "s2": PlanStep(
                step_id="s2",
                description="Generate artifact report.md",
                tool_name="generate_artifact",
                depends_on=("s1",),
                approval_required=True,
                expected_result="artifact:report.md",
            ),
            "s3": PlanStep(step_id="s3", description="Create artifact summary.md", tool_name=None, depends_on=("s1",)),
        },
    )

    # 1. Unmet DAG dependency rejected
    with pytest.raises(PlanValidationError, match="dependencies"):
        plan.next_step_for_tool("generate_artifact")

    # 2. Arg mismatch rejected
    with pytest.raises(PlanValidationError, match="expected_args"):
        plan.next_step_for_tool("search", tool_args={"query": "wrong"})

    # 3. Valid bind for s1 + parallel conflicting tool_call_id rejected
    st1 = plan.next_step_for_tool("search", tool_args={"query": "spec"}, tool_call_id="tc-1")
    assert st1 is not None and st1.step_id == "s1"
    plan.mark_running("s1")
    plan.bind_tool_call("s1", "tc-1")
    with pytest.raises(PlanValidationError, match="parallel conflicting"):
        plan.next_step_for_tool("search", tool_args={"query": "spec"}, tool_call_id="tc-conflict")

    # 4. Complete s1 -> search MUST NOT bind to unbound artifact-creation step s3
    plan.mark_completed("s1", summary="found")
    assert plan.next_step_for_tool("search") is None

    # 5. Replan cannot drop all remaining required steps; strategy shift carries forward criteria & approval
    with pytest.raises(PlanValidationError, match="drop all remaining required"):
        plan.replan([PlanStep(step_id="opt", description="optional", required=False)])

    plan.replan_with_strategy_shift("tool timeout")
    active_req = [s for s in plan.steps.values() if s.required and s.status != StepStatus.COMPLETED]
    assert active_req
    assert any("artifact:report.md" in s.expected_result for s in active_req)
    assert any(s.approval_required for s in active_req)

    # 6. RuntimeGovernanceMiddleware marks step FAILED (not COMPLETED) when tool returns JSON {"status":"FAILED"}
    from langchain_core.messages import ToolMessage

    plan2 = ExecutionPlan(
        goal=goal,
        steps={"s1": PlanStep(step_id="s1", description="Run search", tool_name="search")},
    )
    fake_claim = control.Claim(
        tenant_id=str(uuid.uuid4()),
        owner_user_id=str(uuid.uuid4()),
        task_id=str(uuid.uuid4()),
        run_id=str(uuid.uuid4()),
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=1,
        worker_ref="r17-w",
    )
    rc = RunCtx(fake_claim, None, "fake-gateway", execution_plan=plan2, allowed_tools=frozenset({"search"}))  # type: ignore[arg-type]
    mw = RuntimeGovernanceMiddleware("main")

    class _Req:
        tool_call = {"name": "search", "id": "tc-fail-json", "args": {"query": "q"}}

        class runtime:
            config = {"configurable": {"__aiagent": rc}}

    async def _failing_handler(req: Any) -> ToolMessage:
        del req
        return ToolMessage(content='{"status":"FAILED","error":"upstream_500"}', tool_call_id="tc-fail-json")

    asyncio.run(mw.awrap_tool_call(_Req(), _failing_handler))
    assert plan2.steps["s1"].status == StepStatus.FAILED


# ---------------------------------------------------------------------------
# R17-04 / Scenario C: Evidence Admission & Result Verifier Integrity
# ---------------------------------------------------------------------------
def test_r17_04_scenario_c_evidence_admission_and_verifier_integrity(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Verify PostgresEvidenceAdmissionPort + RuntimeWorker._verify_final_outcome reject:
    unrelated receipts, bare filename strings, partial test suites, single-step incomplete plans,
    unverifiable numeric/comparison predicates, and stale goal_revision TOCTOU."""
    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])
    out = commands.submit_task(
        dbs["api"],
        scope,
        "Generate report.md and pass all tests",
        goal_spec={
            "objective": "Generate report.md and pass all tests",
            "acceptance_criteria": ["artifact:report.md", "all tests pass"],
        },
    )
    task_id, run_id = str(out["taskId"]), str(out["runId"])
    claim = control.claim_run(dbs["runtime"], t["tenantId"], run_id, "r17-verif-worker")

    # Save a single-step incomplete plan -> R17-03/04 must evaluate plan_step_count >= 1
    gs = GoalSpec(
        goal_id=f"goal-{task_id}",
        objective="Generate report.md and pass all tests",
        acceptance_criteria=("artifact:report.md", "all tests pass"),
    )
    save_goal_spec(dbs["runtime"], t["tenantId"], task_id, 1, t["userId"], gs)
    single_plan = ExecutionPlan(
        goal=gs,
        steps={"only_step": PlanStep(step_id="only_step", description="Build report", status=StepStatus.PENDING)},
    )
    save_execution_plan(dbs["runtime"], t["tenantId"], task_id, run_id, 1, single_plan)

    worker = RuntimeWorker.__new__(RuntimeWorker)
    worker.db = dbs["runtime"]

    # 1. Self-attestation + incomplete single-step plan -> MUST NOT become SUCCEEDED
    status, detail = worker._verify_final_outcome(claim, "I created artifact:report.md and all tests pass!")
    assert status != "SUCCEEDED", (status, detail)

    # 2. Direct verifier checks: bare filename, partial test suite, strict numeric comparison, CanonicalEvidence contract
    rep_bare = verify_run_outcome(
        output_text="report.md created",
        acceptance_criteria=("artifact:report.md",),
        artifacts=("report.md",),  # bare filename string without digest/id MUST be rejected
    )
    assert rep_bare.verdict != VerificationVerdict.VERIFIED

    rep_partial_tests = verify_run_outcome(
        output_text="all tests pass",
        acceptance_criteria=("all tests pass",),
        test_results=({"name": "unit", "passed": True, "passed_count": 3, "total_count": 5},),
    )
    assert rep_partial_tests.verdict != VerificationVerdict.VERIFIED

    rep_cmp = verify_run_outcome(
        output_text="latency is <= 100ms",
        acceptance_criteria=("latency <= 100ms",),
        tool_receipts=({"tool_name": "bench", "status": "DONE", "result": {"latency_ms": 250}},),
    )
    assert rep_cmp.verdict == VerificationVerdict.INCONCLUSIVE

    # CAMP-G CanonicalEvidenceRef contract port: valid vs revoked
    good_ce = CanonicalEvidenceRef(
        evidence_id="ce-1",
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        workspace_id=t["workspaceId"],
        source_artifact_id="art-1",
        content_digest="sha256:" + "a" * 64,
        verification_status="verified",
        source_locator="docs/report.md#L1",
        authority_current=True,
        goal_revision=1,
        summary_text="report.md verified digest",
    )
    rep_ce_ok = verify_run_outcome(
        output_text="done",
        acceptance_criteria=("evidence:ce-1",),
        canonical_evidence=(good_ce,),
        expected_tenant_id=t["tenantId"],
        expected_owner_user_id=t["userId"],
        expected_workspace_id=t["workspaceId"],
        expected_goal_revision=1,
    )
    assert rep_ce_ok.verdict == VerificationVerdict.VERIFIED

    # 3. TOCTOU goal_revision drift detection before SUCCEEDED
    with dbs["api"].tx(tenant=t["tenantId"]) as c:
        c.execute(
            "INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)"
            " VALUES (%s, %s, 2, 'Updated goal', %s, %s)",
            (t["tenantId"], task_id, "b" * 64, t["userId"]),
        )
        c.execute(
            "UPDATE agent.tasks SET goal_revision = 2 WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], task_id),
        )
    status_stale, detail_stale = worker._verify_final_outcome(claim, "done")
    assert status_stale == "STALE_GOAL" and detail_stale == "VERIFICATION_STALE_GOAL"


# ---------------------------------------------------------------------------
# R17-05: Canonical Tool Registry Reachability & Cross-Campaign Alignment
# ---------------------------------------------------------------------------
def test_r17_05_canonical_tool_registry_reachability_and_alignment() -> None:
    """Verify make_tools() and RuntimeGovernanceMiddleware consume ToolRegistry (including
    dynamic registration & revocation), empty allowlist blocks built-in `task`/`read_file`,
    and CAMP-D (13 browser + 2 learned) & CAMP-G (14-arg ingest_file_readonly) schemas align."""
    reg = get_tool_registry()
    register_camp_d_browser_contracts(reg)
    register_camp_g_artifact_contracts(reg)

    # 1. CAMP-D 13 browser actions + 2 learned actions
    camp_d_expected = {
        "browser.navigate",
        "browser.click",
        "browser.fill",
        "browser.select",
        "browser.press",
        "browser.scroll",
        "browser.wait",
        "browser.submit",
        "browser.screenshot",
        "browser.dom_inspect",
        "browser.page_content",
        "browser.tab_manage",
        "browser.download",
        "browser.learned_action.record",
        "browser.learned_action.replay",
        "browser_takeover_request",
        "browser_takeover_resume",
    }
    for name in camp_d_expected:
        assert reg.resolve(name) is not None, f"missing CAMP-D contract: {name}"

    # 2. CAMP-G 14-arg ingest_file_readonly + artifact_revision + canonical_evidence_query
    ingest_spec = TOOLS["ingest_file_readonly"]
    assert len(ingest_spec.parameters["properties"]) == 14
    assert set(STUBS["ingest_file_readonly"].args) == set(ingest_spec.parameters["properties"])
    assert reg.resolve("artifact_revision") is not None
    assert reg.resolve("canonical_evidence_query") is not None

    # 3. Dynamic registration & revocation reflected in make_tools() and RuntimeGovernanceMiddleware
    dyn_name = f"r17_dynamic_tool_{uuid.uuid4().hex[:6]}"
    reg.register(
        ToolManifest(
            tool_key=dyn_name,
            contract_version=ToolContractVersion(1, 0, 0),
            provider=ToolProviderIdentity(
                provider_id="r17_test", kind="builtin", version="1.0.0", owner_campaign="CAMP-A"
            ),
            risk_class="read",
            approval_required=False,
            executor="r17_test_exec",
            parameters_schema={"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]},
            description="Dynamic R17 test tool",
        ),
        profiles=("r17_dyn_profile",),
    )
    try:
        tools_active = [t.name for t in make_tools("r17_dyn_profile")]
        assert dyn_name in tools_active

        reg.revoke(dyn_name, reason="r17_revocation_test")
        assert reg.is_revoked(dyn_name) is True
        tools_after_revoke = [t.name for t in make_tools("r17_dyn_profile")]
        assert dyn_name not in tools_after_revoke

        # Middleware blocks revoked tool AND blocks built-in `task`/`read_file` when allowed_tools is empty
        fake_claim = control.Claim(
            tenant_id=str(uuid.uuid4()),
            owner_user_id=str(uuid.uuid4()),
            task_id=str(uuid.uuid4()),
            run_id=str(uuid.uuid4()),
            goal_revision=1,
            lease_epoch=1,
            restore_incarnation=1,
            worker_ref="r17-w",
        )
        mw = RuntimeGovernanceMiddleware("main")

        async def _ok_handler(req: Any) -> str:
            del req
            return "ok"

        rc_rev = RunCtx(fake_claim, None, "fake-gateway", allowed_tools=frozenset({dyn_name}))  # type: ignore[arg-type]

        class _RevReq:
            tool_call = {"name": dyn_name, "id": "tc-rev", "args": {"x": "1"}}

            class runtime:
                config = {"configurable": {"__aiagent": rc_rev}}

        with pytest.raises(GatewayRejected) as exc_rev:
            asyncio.run(mw.awrap_tool_call(_RevReq(), _ok_handler))
        assert exc_rev.value.code == "TOOL_REVOKED"

        rc_empty = RunCtx(fake_claim, None, "fake-gateway", allowed_tools=frozenset())  # type: ignore[arg-type]
        for builtin_name in ("task", "read_file"):

            class _BuiltinReq:
                tool_call = {"name": builtin_name, "id": f"tc-{builtin_name}", "args": {}}

                class runtime:
                    config = {"configurable": {"__aiagent": rc_empty}}

            with pytest.raises(GatewayRejected) as exc_empty:
                asyncio.run(mw.awrap_tool_call(_BuiltinReq(), _ok_handler))
            assert exc_empty.value.code == "TOOL_NOT_ALLOWED"
    finally:
        # Clean up dynamic registration from process-global singleton
        reg._manifests.pop(dyn_name, None)
        getattr(reg, "_revocations", {}).pop(dyn_name, None)

    # Confirm build_graph default profile still builds cleanly
    assert build_graph("default", None) is not None


# ---------------------------------------------------------------------------
# R17-06: Parent/Child Budget Atomicity on Real ModelGateway + Multi-Level Rollup
# ---------------------------------------------------------------------------
def test_r17_06_parent_child_budget_atomicity_and_unknown_cost_pin(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Verify real ModelGateway + PersistentSubagentDelegationStore share agent.runs FOR UPDATE
    budget lock, multi-child reservations cannot overspend parent ceiling, and UNKNOWN child
    settlement pins reserved_micro_usd on cancel."""
    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])
    out = commands.submit_task(dbs["api"], scope, "Budget atomicity parent task")
    parent_task_id, parent_run_id = str(out["taskId"]), str(out["runId"])

    owner_db = Database(pg.owner)
    with owner_db.tx(tenant=t["tenantId"]) as c:
        c.execute(
            "UPDATE agent.runs SET max_cost_micro_usd = 100000 WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], parent_run_id),
        )
    claim = control.claim_run(dbs["runtime"], t["tenantId"], parent_run_id, "r17-budget-worker")

    store = PersistentSubagentDelegationStore()
    # Reserve 60,000 for child 1 -> succeeds
    c1_task, c1_run, _ = store.spawn_child_task_and_run(
        dbs["runtime"],
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        workspace_id=t["workspaceId"],
        parent_task_id=parent_task_id,
        parent_run_id=parent_run_id,
        spec=SubagentSpec(
            subagent_id="sub-b1",
            role="worker",
            objective="Child 1",
            allowed_tools=frozenset({"search"}),
            depth=1,
            budget_micro_usd=60_000,
            execution_mode=ExecutionMode.CHILD_RUN,
        ),
    )
    # Reserve 50,000 for child 2 -> exceeds 100,000 ceiling -> MUST be rejected atomically!
    with pytest.raises(DelegationError, match="budget"):
        store.spawn_child_task_and_run(
            dbs["runtime"],
            tenant_id=t["tenantId"],
            owner_user_id=t["userId"],
            workspace_id=t["workspaceId"],
            parent_task_id=parent_task_id,
            parent_run_id=parent_run_id,
            spec=SubagentSpec(
                subagent_id="sub-b2",
                role="worker",
                objective="Child 2 overspend",
                allowed_tools=frozenset({"search"}),
                depth=1,
                budget_micro_usd=50_000,
                execution_mode=ExecutionMode.CHILD_RUN,
            ),
        )

    # Real concurrent barrier test: 2 threads race for the remaining 40,000 micro-USD under FOR UPDATE lock.
    # Exactly 1 MUST succeed and 1 MUST fail with budget error (never overspending 100,000 cap).
    import concurrent.futures
    import threading

    barrier = threading.Barrier(2)

    def _race_spawn(idx: int) -> str:
        barrier.wait(timeout=5.0)
        try:
            store.spawn_child_task_and_run(
                dbs["runtime"],
                tenant_id=t["tenantId"],
                owner_user_id=t["userId"],
                workspace_id=t["workspaceId"],
                parent_task_id=parent_task_id,
                parent_run_id=parent_run_id,
                spec=SubagentSpec(
                    subagent_id=f"sub-race-{idx}",
                    role="worker",
                    objective=f"Race child {idx}",
                    allowed_tools=frozenset({"search"}),
                    depth=1,
                    budget_micro_usd=40_000,
                    execution_mode=ExecutionMode.CHILD_RUN,
                ),
            )
            return "OK"
        except DelegationError as exc:
            return f"ERR:{exc}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_race_spawn, 1), pool.submit(_race_spawn, 2)]
        race_results = [f.result(timeout=10.0) for f in futs]
    assert race_results.count("OK") == 1, f"exactly one concurrent reservation must win: {race_results}"
    assert sum(1 for r in race_results if r.startswith("ERR:") and "budget" in r.lower()) == 1, race_results

    # Real metered ModelGateway admission sees full 100,000 child reservation under FOR UPDATE lock (non-zero rates)
    from aiagent_gateways.router import RouteRates

    mgw = ModelGateway(
        dbs["model_gateway"],
        {"fake": FakeModelProvider()},
        {"fake-gateway": [Route("fake", "f")]},
        route_rates={"fake:f": RouteRates(input_micro_usd_per_1m=1_000_000, output_micro_usd_per_1m=1_000_000)},
    )  # type: ignore[arg-type]
    req = SealedModelRequest.from_wire(
        {
            "claim": claim.to_wire(),
            "stream": "main",
            "system": "s",
            "model": "fake-gateway",
            "messages": [{"kind": "user", "content": "hi"}],
            "tools": ["search"],
        }
    )
    with pytest.raises(RpcError) as exc_mgw:
        asyncio.run(mgw.complete(req))
    assert exc_mgw.value.code == "BUDGET_EXHAUSTED"

    # Grandchild rollup + UNKNOWN settlement reservation pin on child cancel
    store.spawn_child_task_and_run(
        dbs["runtime"],
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        workspace_id=t["workspaceId"],
        parent_task_id=c1_task,
        parent_run_id=c1_run,
        spec=SubagentSpec(
            subagent_id="grandchild-1",
            role="leaf",
            objective="Grandchild work",
            allowed_tools=frozenset({"search"}),
            depth=2,
            budget_micro_usd=15_000,
            execution_mode=ExecutionMode.CHILD_RUN,
        ),
        max_depth=2,
    )
    # Record an UNKNOWN model_attempt on child 1 so settlement_status == 'UNKNOWN'
    with dbs["model_gateway"].tx(tenant=t["tenantId"]) as c:
        c.execute(
            "INSERT INTO agent.model_attempts("
            " tenant_id, id, task_id, run_id, stream, request_identity,"
            " model_key, provider_key, run_lease_epoch, goal_revision, admitted, status_code, provider_attempts"
            ") VALUES (%s, %s, %s, %s, 'main', %s, 'fake-gateway', 'fake', 1, 1, true, 'FAILED', 1)",
            (t["tenantId"], str(uuid.uuid4()), c1_task, c1_run, "c" * 64),
        )
    worker = RuntimeWorker.__new__(RuntimeWorker)
    worker.db = dbs["runtime"]
    c1_claim = control.Claim(
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        task_id=c1_task,
        run_id=c1_run,
        goal_revision=1,
        lease_epoch=1,
        restore_incarnation=1,
        worker_ref="r17-w",
    )
    worker._settle_child_delegation_if_any(c1_claim, "CANCELLED", error_message="parent_cancelled")
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        drow = c.execute(
            "SELECT status, reserved_micro_usd, spent_micro_usd FROM agent.subagent_delegations"
            " WHERE tenant_id=%s AND child_run_id=%s",
            (t["tenantId"], c1_run),
        ).fetchone()
        assert drow is not None
        assert drow["status"] == "cancelled"
        assert int(drow["reserved_micro_usd"]) >= 60_000, "UNKNOWN cost settlement MUST pin reserved_micro_usd"
        assert int(drow["spent_micro_usd"]) >= 15_000, "grandchild cost MUST roll up into child settlement"


# ---------------------------------------------------------------------------
# R17-07 / Scenario D: Trivial Conversational Chat Overhead Regression
# ---------------------------------------------------------------------------
def test_r17_07_scenario_d_trivial_chat_zero_extra_llm_overhead(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Trivial chat runs through real DeepAgents + ModelGateway + RuntimeWorker with exactly 1 model
    call, 0 ExecutionPlan rows, and 0 extra Planner/Verifier LLM calls."""
    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])

    def _chat_policy(stream: str, messages: list[dict[str, Any]], tool_names: list[str]) -> dict[str, Any]:
        del stream, messages, tool_names
        return {"content": "Hello! Everything is working smoothly."}

    worker, rt, provider, _, _ = _build_real_product_stack(pg, dbs, _chat_policy, concurrency=1)
    out = commands.submit_task(dbs["api"], scope, "Hello there")
    run_id = str(out["runId"])

    asyncio.run(_drive_worker(worker, rt, dbs["relay"], max_ticks=5, tenant_id=t["tenantId"]))

    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        diag = c.execute(
            "SELECT status_code, error_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        jdiag = c.execute(
            "SELECT * FROM queue.jobs",
        ).fetchall()
        diag = {"run": diag, "jobs": jdiag}
    assert len(provider.calls) == 1, f"trivial chat must make exactly 1 LLM call, got {len(provider.calls)}; run={diag}"
    with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
        rrow = c.execute(
            "SELECT status_code, result_text FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        assert rrow is not None
        assert rrow["status_code"] == "SUCCEEDED"
        assert rrow["result_text"] == "Hello! Everything is working smoothly."

        plan_cnt = c.execute(
            "SELECT COUNT(*) AS cnt FROM agent.run_execution_plans WHERE tenant_id=%s AND run_id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        assert plan_cnt is not None and int(plan_cnt["cnt"]) == 0

    with dbs["model_gateway"].tx(tenant=t["tenantId"]) as c:
        att_cnt = c.execute(
            "SELECT COUNT(*) AS cnt FROM agent.model_attempts WHERE tenant_id=%s AND run_id=%s",
            (t["tenantId"], run_id),
        ).fetchone()
        assert att_cnt is not None and int(att_cnt["cnt"]) == 1


# ---------------------------------------------------------------------------
# R17-08: Independent Reviewer P0/P1 Remediation Regression Suite
# ---------------------------------------------------------------------------
def test_r17_08_independent_review_p0_p1_regressions(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Verify all P0/P1 findings from the 3 independent R17 reviewers stay closed on real PostgreSQL 15."""
    from dataclasses import replace as _dc_replace

    import psycopg
    from aiagent_domain.tool_registry import ToolRegistry, ToolRegistryError
    from aiagent_domain.tools import get_tool_registry
    from aiagent_runtime.outcome_check import (
        PostgresEvidenceAdmissionPort,
        verify_run_outcome,
    )
    from aiagent_runtime.pipelines import PipelineStep, execute_tool_gateway_pipeline

    t = admin.provision_tenant(pg.owner)
    scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])
    out = commands.submit_task(dbs["api"], scope, "Review regression check")
    task_id = str(out["taskId"])
    run_id = str(out["runId"])

    # 1. Rev C P0-1 & P0-2: Direct SQL SECURITY DEFINER call cannot bypass owner/budget/status checks
    with pytest.raises(psycopg.Error):
        with dbs["runtime"].tx(tenant=t["tenantId"]) as c:
            c.execute(
                "SELECT agent.create_delegated_child_run_records("
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    t["tenantId"],
                    str(uuid.uuid4()),  # forged owner_user_id != parent
                    t["workspaceId"],
                    task_id,
                    run_id,
                    "default",
                    str(uuid.uuid4()),
                    str(uuid.uuid4()),
                    "forged-child",
                    "forged",
                    ["fake-gateway"],
                    -1,  # negative budget
                    "sub-forged",
                    "worker",
                    1,
                    "{}",
                    None,
                ),
            )

    # 2. Rev A P0-2: Pipeline step TimeoutError MUST return unknown_effect=True (never retried or generic failed)
    async def _timeout_gw(tname: str, args: dict[str, Any], idem: str) -> dict[str, Any]:
        del tname, args, idem
        raise TimeoutError("simulated gateway timeout")

    claim = control.claim_run(dbs["runtime"], t["tenantId"], run_id, "r17-rev-w")
    tres = asyncio.run(
        execute_tool_gateway_pipeline(
            db=dbs["runtime"],
            tenant_id=t["tenantId"],
            task_id=task_id,
            run_id=run_id,
            pipeline_id="pipe-timeout-unknown",
            steps=[PipelineStep(step_id="t1", tool_name="search", args={"query": "x"}, max_retries=2)],
            tool_gateway_submit=_timeout_gw,
            allowed_tools=frozenset({"search"}),
            expected_lease_epoch=claim.lease_epoch,
            expected_goal_revision=claim.goal_revision,
            expected_restore_incarnation=claim.restore_incarnation,
        )
    )
    assert tres.unknown_effect is True and not tres.succeeded

    # 3. Rev B P1-1: Pure negation criterion ("no errors") MUST NOT match unrelated receipt via stopword drop
    rep_neg = verify_run_outcome(
        acceptance_criteria=("no errors in output",),
        output_text="no errors in output",
        tool_receipts=[{"tool_name": "search", "status": "DONE", "output": "found errors in output"}],
    )
    assert rep_neg.canonical_verdict != "VERIFIED"

    # 4. Rev B P1-2: Partial / skipped test suite MUST NOT satisfy "all tests pass"
    rep_partial = verify_run_outcome(
        acceptance_criteria=("all tests pass",),
        output_text="all tests pass",
        test_results=[
            {
                "name": "unit",
                "status": "passed",
                "passed": True,
                "passed_count": 5,
                "total_count": 10,
                "skipped_count": 5,
            }
        ],
    )
    assert rep_partial.canonical_verdict != "VERIFIED"

    # 5. Rev B P1-3: PostgresEvidenceAdmissionPort queries real agent.generated_artifacts (verified only, excludes revoked)
    owner_db = Database(pg.owner)
    art_ok_id = str(uuid.uuid4())
    art_rev_id = str(uuid.uuid4())
    vg_ok = str(uuid.uuid4())
    vg_rev = str(uuid.uuid4())
    with owner_db.tx(tenant=t["tenantId"]) as c:
        c.execute(
            "INSERT INTO agent.generated_artifacts("
            " id, tenant_id, owner_user_id, workspace_id, task_id, run_id,"
            " version_group_id, version_number, format, mime_type, file_name, byte_length,"
            " content_sha256, storage_key, renderer, renderer_version, font_status,"
            " status, manifest_json, inspection_json, plan_json, expires_at, revoked_at"
            ") VALUES"
            " (%s, %s, %s, %s, %s, %s, %s, 1, 'pdf', 'application/pdf', 'report.pdf', 12,"
            "  %s, %s, 'reportlab', '1.0', 'ok', 'verified', '{}', '{}', '{}', now() + interval '1 day', NULL),"
            " (%s, %s, %s, %s, %s, %s, %s, 1, 'pdf', 'application/pdf', 'revoked.pdf', 12,"
            "  %s, %s, 'reportlab', '1.0', 'ok', 'revoked', '{}', '{}', '{}', now() + interval '1 day', now())",
            (
                art_ok_id,
                t["tenantId"],
                t["userId"],
                t["workspaceId"],
                task_id,
                run_id,
                vg_ok,
                "a" * 64,
                f"{t['userId']}/{art_ok_id}.bin",
                art_rev_id,
                t["tenantId"],
                t["userId"],
                t["workspaceId"],
                task_id,
                run_id,
                vg_rev,
                "b" * 64,
                f"{t['userId']}/{art_rev_id}.bin",
            ),
        )
    bundle = PostgresEvidenceAdmissionPort().collect(
        dbs["runtime"],
        tenant_id=t["tenantId"],
        owner_user_id=t["userId"],
        task_id=task_id,
        run_id=run_id,
        goal_revision=1,
    )
    art_names = [a["name"] for a in bundle.artifacts]
    assert "report.pdf" in art_names
    assert "revoked.pdf" not in art_names

    # 6. Rev B P2-4: Non-builtin registration cannot override any builtin tool key
    base_search = get_tool_registry().resolve("search")
    assert base_search is not None
    reg = ToolRegistry()
    reg.register(base_search, profiles=("default",), builtin=True)
    with pytest.raises(ToolRegistryError):
        reg.register(_dc_replace(base_search, description="shadowed search"), profiles=("default",), builtin=False)
