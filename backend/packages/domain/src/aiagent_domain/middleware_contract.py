"""Shared Middleware Lifecycle contracts for API, Skills, and Runtime (R16-01 / B-01).

Lives in ``aiagent_domain`` (zero runtime dependencies) so ``aiagent-api`` and
``aiagent-skills`` can validate phases, register hooks, and inspect contracts
without pulling in ``aiagent-runtime``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable


class MiddlewarePhase(StrEnum):
    BEFORE_PLAN = "before_plan"
    AFTER_PLAN = "after_plan"
    BEFORE_MODEL = "before_model"
    BEFORE_TOOL = "before_tool"
    AFTER_TOOL = "after_tool"
    BEFORE_FINALIZATION = "before_finalization"
    BEFORE_VERIFY = "before_verify"
    ON_ERROR = "on_error"
    ON_CANCEL = "on_cancel"
    ON_PAUSE = "on_pause"
    ON_RESUME = "on_resume"


@dataclass(frozen=True, slots=True)
class MiddlewareDecision:
    allow: bool
    middleware_name: str
    reason: str = ""
    mutations: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class MiddlewareContext:
    run_id: str
    tenant_id: str
    phase: MiddlewarePhase
    tool_name: str | None = None
    tool_args: dict[str, Any] = field(default_factory=dict)
    tool_result: dict[str, Any] | None = None
    spent_micro_usd: int = 0
    budget_micro_usd: int | None = None
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    goal_revision: int = 1
    lease_epoch: int = 0
    allowed_tools: frozenset[str] | None = None
    forbidden_tools: frozenset[str] = frozenset()
    approval_required: bool = False
    approval_granted: bool = False
    model_name: str | None = None
    resource_pressure_ok: bool = True
    workspace_id: str | None = None


class RuntimeMiddleware(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def priority(self) -> int: ...

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision: ...


@runtime_checkable
class RuntimeHookExtension(Protocol):
    """Extension contract allowing downstream CAMP-B Hook/Recipe mechanisms to register safely into MiddlewareChain."""

    @property
    def hook_id(self) -> str: ...

    @property
    def phases(self) -> frozenset[MiddlewarePhase]: ...

    @property
    def priority(self) -> int: ...

    async def on_phase(self, ctx: MiddlewareContext) -> MiddlewareDecision: ...


@dataclass(frozen=True, slots=True)
class HookRegistration:
    """Declarative registration record binding a RuntimeHookExtension to a MiddlewareChain (R16-07)."""

    hook_id: str
    extension: RuntimeHookExtension
    phases: frozenset[MiddlewarePhase] = frozenset()
    priority: int = 50
    enabled: bool = True
    source: str = "extension"
    timeout_s: float = 2.0
    fail_closed: bool = True
    revoked: bool = False
    authority_scope: str = "tenant"


@runtime_checkable
class MiddlewareChainProtocol(Protocol):
    """Structural protocol for MiddlewareChain hook registration without importing aiagent_runtime."""

    def register_hook(self, hook: HookRegistration) -> Any: ...

    def unregister_hook(self, hook_id: str) -> bool: ...


__all__ = [
    "HookRegistration",
    "MiddlewareChainProtocol",
    "MiddlewareContext",
    "MiddlewareDecision",
    "MiddlewarePhase",
    "RuntimeHookExtension",
    "RuntimeMiddleware",
]
