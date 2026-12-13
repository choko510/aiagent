"""Deterministic, fail-closed Middleware Lifecycle chain for Agent Runtime (BE-06 / CAMP-A R4)."""

from __future__ import annotations

import asyncio
from collections import deque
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


@dataclass(frozen=True)
class MiddlewareDecision:
    allow: bool
    middleware_name: str
    reason: str = ""
    mutations: dict[str, Any] = field(default_factory=dict)


@dataclass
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


@dataclass(frozen=True)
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


class _HookMiddlewareAdapter:
    """Internal fail-closed adapter with timeout, error isolation, and revocation for RuntimeHookExtension (R16-07)."""

    def __init__(self, registration: HookRegistration) -> None:
        self.registration = registration
        self._revoked = bool(registration.revoked)

    @property
    def name(self) -> str:
        return f"hook:{self.registration.hook_id}"

    @property
    def priority(self) -> int:
        return self.registration.priority

    def revoke(self) -> None:
        self._revoked = True

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        if self._revoked or self.registration.revoked:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"hook {self.registration.hook_id!r} is revoked",
            )
        if not self.registration.enabled:
            return MiddlewareDecision(allow=True, middleware_name=self.name)
        effective_phases = self.registration.phases or self.registration.extension.phases
        if effective_phases and ctx.phase not in effective_phases:
            return MiddlewareDecision(allow=True, middleware_name=self.name)
        try:
            return await asyncio.wait_for(
                self.registration.extension.on_phase(ctx),
                timeout=max(0.05, float(self.registration.timeout_s)),
            )
        except TimeoutError:
            if self.registration.fail_closed:
                return MiddlewareDecision(
                    allow=False,
                    middleware_name=self.name,
                    reason=f"hook {self.registration.hook_id!r} timed out after {self.registration.timeout_s}s",
                )
            return MiddlewareDecision(allow=True, middleware_name=self.name, reason="hook_timeout_fail_open")
        except Exception as exc:
            if self.registration.fail_closed:
                return MiddlewareDecision(
                    allow=False,
                    middleware_name=self.name,
                    reason=f"hook {self.registration.hook_id!r} failed: {type(exc).__name__}",
                )
            return MiddlewareDecision(allow=True, middleware_name=self.name, reason=f"hook_error:{type(exc).__name__}")


class RunFenceMiddleware:
    """Enforces active lease fencing (lease_epoch > 0) and blocks execution on cancelled/fenced runs."""

    _PASSIVE_PHASES = frozenset({MiddlewarePhase.ON_CANCEL, MiddlewarePhase.ON_PAUSE, MiddlewarePhase.ON_ERROR})

    def __init__(self, *, priority: int = 5, min_lease_epoch: int = 1) -> None:
        self._priority = priority
        self._min_lease_epoch = max(1, min_lease_epoch)

    @property
    def name(self) -> str:
        return "run_fence"

    @property
    def priority(self) -> int:
        return self._priority

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        if ctx.phase in self._PASSIVE_PHASES:
            return MiddlewareDecision(allow=True, middleware_name=self.name)
        if ctx.metadata.get("cancelled") is True:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"run {ctx.run_id!r} is cancelled",
            )
        if ctx.metadata.get("fenced") is True:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"run {ctx.run_id!r} is fenced",
            )
        if ctx.lease_epoch < self._min_lease_epoch:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"invalid lease_epoch={ctx.lease_epoch} (required >= {self._min_lease_epoch})",
            )
        return MiddlewareDecision(allow=True, middleware_name=self.name)


class PolicyGuardMiddleware:
    """Blocks tools outside the static or dynamic allowed tool surface and blocks forbidden tools (fail-closed)."""

    def __init__(self, allowed_tools: frozenset[str] | None = None, *, priority: int = 10) -> None:
        self._allowed_tools = allowed_tools
        self._priority = priority

    @property
    def name(self) -> str:
        return "policy_guard"

    @property
    def priority(self) -> int:
        return self._priority

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        if ctx.phase != MiddlewarePhase.BEFORE_TOOL:
            return MiddlewareDecision(allow=True, middleware_name=self.name)
        if not ctx.tool_name:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason="tool_name is required for BEFORE_TOOL",
            )
        if ctx.tool_name in ctx.forbidden_tools:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"tool {ctx.tool_name!r} is in forbidden_tools",
            )
        if self._allowed_tools is not None and ctx.tool_name not in self._allowed_tools:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"tool {ctx.tool_name!r} is not in allowed_tools",
            )
        if ctx.allowed_tools is not None and ctx.tool_name not in ctx.allowed_tools:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"tool {ctx.tool_name!r} is not in context allowed_tools",
            )
        return MiddlewareDecision(allow=True, middleware_name=self.name)


class ResourceGovernorMiddleware:
    """Enforces host/worker resource pressure admission before planning, model, or tool execution."""

    _GATED_PHASES = frozenset(
        {
            MiddlewarePhase.BEFORE_PLAN,
            MiddlewarePhase.BEFORE_MODEL,
            MiddlewarePhase.BEFORE_TOOL,
        }
    )

    def __init__(self, *, priority: int = 15) -> None:
        self._priority = priority

    @property
    def name(self) -> str:
        return "resource_governor"

    @property
    def priority(self) -> int:
        return self._priority

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        if ctx.phase in self._GATED_PHASES and not ctx.resource_pressure_ok:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason="resource pressure gate rejected execution",
            )
        return MiddlewareDecision(allow=True, middleware_name=self.name)


class BudgetGuardMiddleware:
    """Enforces run-level micro-USD budget ceiling before tool, model, or plan execution."""

    def __init__(self, *, priority: int = 20) -> None:
        self._priority = priority

    @property
    def name(self) -> str:
        return "budget_guard"

    @property
    def priority(self) -> int:
        return self._priority

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        if (
            ctx.phase in (MiddlewarePhase.BEFORE_PLAN, MiddlewarePhase.BEFORE_MODEL, MiddlewarePhase.BEFORE_TOOL)
            and ctx.budget_micro_usd is not None
            and ctx.spent_micro_usd >= ctx.budget_micro_usd
        ):
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"budget exhausted ({ctx.spent_micro_usd} >= {ctx.budget_micro_usd})",
            )
        return MiddlewareDecision(allow=True, middleware_name=self.name)


class ApprovalGuardMiddleware:
    """Blocks BEFORE_TOOL execution when explicit approval is required but not yet granted."""

    def __init__(self, *, priority: int = 25) -> None:
        self._priority = priority

    @property
    def name(self) -> str:
        return "approval_guard"

    @property
    def priority(self) -> int:
        return self._priority

    async def handle(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        if ctx.phase == MiddlewarePhase.BEFORE_TOOL and ctx.approval_required and not ctx.approval_granted:
            return MiddlewareDecision(
                allow=False,
                middleware_name=self.name,
                reason=f"approval required before executing tool {ctx.tool_name!r}",
            )
        return MiddlewareDecision(allow=True, middleware_name=self.name)


class MiddlewareChain:
    """Executes registered middleware and hook extensions in deterministic priority order, failing closed on error."""

    def __init__(self, middlewares: list[RuntimeMiddleware] | None = None) -> None:
        self._middlewares: list[RuntimeMiddleware] = sorted(middlewares or [], key=lambda m: (m.priority, m.name))
        self._hooks: dict[str, HookRegistration] = {}
        self.audit_log: deque[tuple[MiddlewarePhase, MiddlewareDecision]] = deque(maxlen=1000)

    def register(self, middleware: RuntimeMiddleware) -> None:
        self._middlewares.append(middleware)
        self._middlewares.sort(key=lambda m: (m.priority, m.name))

    def register_hook(self, hook: HookRegistration | RuntimeHookExtension) -> HookRegistration:
        """Register a CAMP-B RuntimeHookExtension or HookRegistration into the chain."""
        if isinstance(hook, HookRegistration):
            reg = hook
        else:
            reg = HookRegistration(
                hook_id=hook.hook_id,
                extension=hook,
                phases=hook.phases,
                priority=hook.priority,
            )
        if not reg.hook_id.strip():
            raise ValueError("hook_id must be non-empty")
        if reg.hook_id in self._hooks:
            self.unregister_hook(reg.hook_id)
        self._hooks[reg.hook_id] = reg
        self.register(_HookMiddlewareAdapter(reg))
        return reg

    def revoke_hook(self, hook_id: str) -> bool:
        """Revoke a registered hook in place so it stays in the chain and fails closed (R16-07)."""
        reg = self._hooks.get(hook_id)
        if reg is None:
            return False
        self._hooks[hook_id] = HookRegistration(
            hook_id=reg.hook_id,
            extension=reg.extension,
            phases=reg.phases,
            priority=reg.priority,
            enabled=reg.enabled,
            source=reg.source,
            timeout_s=reg.timeout_s,
            fail_closed=reg.fail_closed,
            revoked=True,
            authority_scope=reg.authority_scope,
        )
        target_name = f"hook:{hook_id}"
        for mw in self._middlewares:
            if isinstance(mw, _HookMiddlewareAdapter) and mw.name == target_name:
                mw.revoke()
        return True

    def unregister_hook(self, hook_id: str) -> bool:
        if hook_id not in self._hooks:
            return False
        del self._hooks[hook_id]
        target_name = f"hook:{hook_id}"
        self._middlewares = [mw for mw in self._middlewares if mw.name != target_name]
        return True

    def list_hooks(self) -> tuple[HookRegistration, ...]:
        return tuple(self._hooks.values())

    async def run(self, ctx: MiddlewareContext) -> MiddlewareDecision:
        for mw in self._middlewares:
            try:
                decision = await mw.handle(ctx)
            except Exception as exc:
                denied = MiddlewareDecision(
                    allow=False,
                    middleware_name=mw.name,
                    reason=f"middleware raised error (fail-closed): {exc}",
                )
                self.audit_log.append((ctx.phase, denied))
                return denied
            self.audit_log.append((ctx.phase, decision))
            if not decision.allow:
                return decision
            if decision.mutations:
                ctx.metadata.update(decision.mutations)
        return MiddlewareDecision(allow=True, middleware_name="chain")
