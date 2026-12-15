"""The UI and committed Agent proposal paths share one ntlint execution slot."""

from __future__ import annotations

import asyncio
import threading
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any, cast

import pytest
from aiagent_core.control import Claim
from aiagent_core.db import Database as PgDatabase
from aiagent_domain.rpcwire import RpcError
from aiagent_gateways.ntlint_dry_run_service import NtlintDryRunServiceAdapter
from aiagent_gateways.tool_gateway import ToolGateway


def test_single_flight_rejects_a_second_execution_until_settlement() -> None:
    async def scenario() -> None:
        service = NtlintDryRunServiceAdapter(None)
        started = asyncio.Event()
        settle = asyncio.Event()
        second_called = False

        async def first() -> str:
            started.set()
            await settle.wait()
            return "settled"

        async def second() -> str:
            nonlocal second_called
            second_called = True
            return "second"

        first_task = asyncio.create_task(service.with_single_flight(first))
        await started.wait()
        with pytest.raises(RpcError, match="NTLINT_RUNNER_BUSY"):
            await service.with_single_flight(second)
        assert not second_called

        settle.set()
        assert await first_task == "settled"
        assert await service.with_single_flight(second) == "second"

    asyncio.run(scenario())


def test_nested_gateway_dispatch_uses_the_callers_slot_without_deadlock() -> None:
    async def scenario() -> None:
        service = NtlintDryRunServiceAdapter(None)
        calls: list[str] = []

        async def nested() -> str:
            calls.append("nested")
            return "done"

        async def outer() -> str:
            calls.append("outer")
            return await service.with_single_flight(nested)

        assert await asyncio.wait_for(service.with_single_flight(outer), timeout=1) == "done"
        assert calls == ["outer", "nested"]

    asyncio.run(scenario())


def test_cancellation_keeps_the_slot_until_the_admitted_command_settles() -> None:
    async def scenario() -> None:
        service = NtlintDryRunServiceAdapter(None)
        started = asyncio.Event()
        settle = asyncio.Event()

        async def admitted() -> None:
            started.set()
            await settle.wait()

        first_task = asyncio.create_task(service.with_single_flight(admitted))
        await started.wait()
        first_task.cancel()
        await asyncio.sleep(0)

        async def contender() -> None:
            return None

        with pytest.raises(RpcError, match="NTLINT_RUNNER_BUSY"):
            await service.with_single_flight(contender)

        settle.set()
        with pytest.raises(asyncio.CancelledError):
            await first_task
        await service.with_single_flight(contender)

    asyncio.run(scenario())


def test_agent_proposal_and_ui_request_share_the_same_execution_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    async def scenario() -> None:
        service = NtlintDryRunServiceAdapter(None)
        dummy_db = cast(PgDatabase, SimpleNamespace(conn=lambda: nullcontext(object())))
        from aiagent_gateways.goal_authority import PersistentGoalPolicy

        gateway = ToolGateway(
            dummy_db,
            {},
            ntlint_dry_run_service=service,
            test_goal_policy_resolver=lambda *_a: PersistentGoalPolicy(),
        )
        claim = Claim("tenant", "owner", "task", "run", 1, 1, "worker", 0)
        args = {"argv": ["npx", "--no-install", "noul-testlint", "--dry-run"], "cwdRelative": "."}
        proposal_prepares = 0
        command_started = threading.Event()
        command_settle = threading.Event()
        history_writes = 0
        executor = object()
        prepared = SimpleNamespace(executor=executor)

        def find_proposal(
            _connection: Any, _tenant_id: str, _run_id: str, _tool_call_id: str
        ) -> tuple[dict[str, Any], str]:
            return {"name": "sandbox_exec", "args": args}, "main"

        def find_tool(_connection: Any, _tenant_id: str, _run_id: str, _tool_call_id: str) -> None:
            return None

        monkeypatch.setattr("aiagent_core.control.find_proposal", find_proposal)
        monkeypatch.setattr("aiagent_core.control.find_tool", find_tool)
        monkeypatch.setattr(gateway, "_ntlint_scope_for_claim", lambda _claim: {"scope": "current"})
        monkeypatch.setattr(service, "is_ntlint_dry_run_proposal", lambda _args: True)

        async def prepare(_claim: Claim, _scope: dict[str, Any], _call_id: str, _args: dict[str, Any]) -> Any:
            nonlocal proposal_prepares
            proposal_prepares += 1
            return prepared

        async def record(_prepared: Any, _outcome: dict[str, Any]) -> None:
            nonlocal history_writes
            history_writes += 1

        monkeypatch.setattr(service, "prepare_committed_proposal", prepare)
        monkeypatch.setattr(service, "record_committed_proposal", record)

        def submit_sync(
            _claim: Claim, _call_id: str, _tool: str, _args: dict[str, Any], _stream: str
        ) -> dict[str, Any]:
            assert gateway._sandbox_executor_override.get() is executor
            command_started.set()
            if not command_settle.wait(3):
                raise TimeoutError("fixture command was not released")
            return {"status": "CONFIRMED", "result": {"executionId": "execution"}}

        monkeypatch.setattr(gateway, "_submit_sync", submit_sync)
        agent_task = asyncio.create_task(gateway.submit(claim, "call-1", "sandbox_exec", args))
        assert await asyncio.to_thread(command_started.wait, 3)

        ui_called = False

        async def ui_run(_scope: dict[str, Any], _paths: tuple[str, ...], _arm: str) -> dict[str, Any]:
            nonlocal ui_called
            ui_called = True
            return {"status": "UI"}

        monkeypatch.setattr(service, "_run", ui_run)

        with pytest.raises(RpcError, match="NTLINT_RUNNER_BUSY"):
            await service.run({}, (), "bare")
        with pytest.raises(RpcError, match="NTLINT_RUNNER_BUSY"):
            await gateway.submit(claim, "call-2", "sandbox_exec", args)
        assert proposal_prepares == 1 and not ui_called

        command_settle.set()
        assert (await agent_task)["status"] == "CONFIRMED"
        assert history_writes == 1

        assert await service.run({}, (), "bare") == {"status": "UI"}
        assert ui_called

    asyncio.run(scenario())
