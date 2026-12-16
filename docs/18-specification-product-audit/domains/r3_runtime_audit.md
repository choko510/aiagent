# R3 Product Audit Report — Runtime, Planning & Agent Execution

- **Domain**: `R3-runtime`
- **Campaign**: `SPEC-AUDIT-01`
- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope**: `backend/packages/runtime/`, `backend/packages/context/`, `backend/packages/sandbox/`, `backend/packages/gateways/` (`router.py`, `model_gateway.py`, `tool_gateway.py`, `servers.py`), `backend/packages/core/` (`control.py`, `commands.py`), `backend/packages/domain/src/aiagent_domain/tools.py`, `backend/packages/api/src/aiagent_api/app.py`
- **Specifications Audited**: `docs/02-runtime/*`, `docs/03-tools/*` (zero inheritance of `docs/17-backend-completion/` verdicts)

## Executive Summary

The **core STEP 2/3 control-plane and gateway runtime** is genuinely implemented, composition-root wired, and verified by real PostgreSQL + multi-process fault-injection tests (`test_control.py`, `test_runtime_faults.py`, `test_context_worker_e2e.py`). This includes fenced run claiming, append-only hash-chained Checkpoint HEAD with strict LangGraph derived-cache rebuilds, Tool Gateway approval binding and `UNKNOWN` side-effect barriers, Model Gateway routing/consent/budget reservation, opt-in server-side Context Compaction, and isolated single-step `sandbox_exec` execution.

However, **nearly the entire BE Wave 1 runtime completion layer** (`planner.py`, `subagent.py`, `outcome_check.py`, `middleware.py`, `pipelines.py`) is **initialized-only dead wiring or a production no-op** in `RuntimeWorker.__init__` (`worker.py:62-69`). Unit tests in `test_wave1_runtime_completion.py` and component tests in `test_wave9_e2e_acceptance.py` exercise these classes directly in memory without touching `RuntimeWorker` or `DeepAgentsRuntime`, masking their complete absence from the production execution path.

| Severity | Count | Finding IDs |
|---|---:|---|
| P0 | 0 | — |
| P1 | 5 | `SPEC-GAP-R3-001`, `SPEC-GAP-R3-002`, `SPEC-GAP-R3-003`, `SPEC-GAP-R3-004`, `SPEC-GAP-R3-005` |
| P2 | 4 | `SPEC-GAP-R3-006`, `SPEC-GAP-R3-007`, `SPEC-GAP-R3-008`, `SPEC-GAP-R3-009` |
| P3 | 1 | `SPEC-GAP-R3-010` |

## Mandatory Deep Check Results

### 1. `RuntimeWorker` Attribute Audit (`worker.py:62-69`)

| Attribute | Definition (`worker.py`) | Production Invocations | Verdict |
|---|---|---|---|
| `self._plan_cls` | Line 68: `(GoalSpec, PlanStep, ExecutionPlan)` | **0** | `INITIALIZED_ONLY` (dead tuple) |
| `self._pipeline_cls` | Line 69: `(PipelineStep, PipelineCheckpoint, SandboxToolPipeline)` | **0** | `INITIALIZED_ONLY` (dead tuple) |
| `self.subagent_coordinator` | Line 67: `SubagentCoordinator(parent_allowed_tools=frozenset(), limits=SubagentLimits())` | **0** | `INITIALIZED_ONLY` (empty tool scope) |
| `self.result_verifier` | Line 64: `ResultVerifier()` | **0** | `INITIALIZED_ONLY` |
| `self.loop_guard` | Line 66: `ExplorationLoopGuard()` | **0** | `INITIALIZED_ONLY` |
| `self.middleware_chain` | Line 65: `MiddlewareChain([BudgetGuardMiddleware()])` | 1 call at line 247 (`BEFORE_PLAN` only) | **Production No-Op**: passes `budget_micro_usd=None`, `spent_micro_usd=0`, so `BudgetGuardMiddleware.handle` (`middleware.py:90-101`) unconditionally returns `allow=True`. 5 of 6 phases and `PolicyGuardMiddleware` never run. |
| `self.cost_tracer` | Line 62: `ObservabilityCostTracer()` | **0** | `INITIALIZED_ONLY` |
| `self.incarnation_fence` | Line 63: `RestoreIncarnationFence()` | **0** | `INITIALIZED_ONLY` (DB `restore_incarnation` is used instead) |
| `_run_post_task_memory_extraction` | Lines 325-445 | **0** | Dead method (superseded by `control.finish_segment` outbox `memory_extract` at `control.py:903-935`) |

### 2. Structured Goal Persistence, Hard Constraints, Planning & Steer

- **Implemented**: Immutable `agent.task_goal_revisions` append-only table (`0001_core.up.sql:95-105,462`), CAS `goal_revision` increment on `commands.steer` (`commands.py:335-424`), automatic revocation of `PENDING`/`APPROVED` approvals bound to old goal revisions (`commands.py:360-364`), and `StaleGoal` rejection in `control.check_current` and `control.finish_segment`.
- **Gaps (`SPEC-GAP-R3-001`, `SPEC-GAP-R3-007`)**:
  - `agent.task_goal_revisions` persists only raw `goal_text` and `goal_sha256`. No `TypedGoalAnchor`, hard vs soft constraint distinction, or normalized money/date/timezone/quantity structures exist (`GPL-2`, `GPL-10`).
  - No DAG `ExecutionPlan` generation, mid-plan replanning, or `ExplorationLoopGuard` invocation occurs in `DeepAgentsRuntime.run_segment`.
  - Control endpoints (`steer`, `cancel`, `pause`, `resume`, `decide_approval` in `app.py:1233-1261`) omit `Idempotency-Key` and `If-Match` receipt caching (`STR-1`, `STR-8`), unlike `POST /v1/tasks`.

### 3. Subagent Delegation & Exact DeepAgents Execution Path (`SPEC-GAP-R3-004`)

- **Exact Production Path**:
  1. `RuntimeWorker.handle` -> `DeepAgentsRuntime.run_segment` (`adapter.py:386`) -> `build_graph` (`agent.py:913`).
  2. `agent.py:76-78` disables DeepAgents' default `general_purpose_subagent` via `register_harness_profile`.
  3. `agent.py:930-946` registers a single hardcoded `"researcher"` subagent if `"search" in PROFILE_TOOLS[profile]`, restricted to `TOOLS[t.name].risk_class == "read"` and `GatewayChatModel(gw_stream="subagent:researcher")`.
  4. When the parent LLM invokes DeepAgents' built-in `task` tool, DeepAgents executes `"researcher"` **in-process** using the parent's `RunCtx` and `Claim`.
  5. Child model calls hit `ModelGateway._admit` (`model_gateway.py:775-776`), which blocks `"task"` on `subagent:*` streams (preventing recursive delegation) and charges the parent run's budget.
  6. `InternalResultAdmission.awrap_tool_call` (`agent.py:854-892`) calls `tool.record_internal` (`tool_gateway.py:2440-2485`), verifying the child's returned string matches a committed final assistant message on a `subagent:*` stream in parent HEAD.
- **Gaps**:
  - `SubagentCoordinator` (`worker.py:67`) is completely bypassed.
  - `agent.tasks.parent_task_id` (`0001_core.up.sql:85`) is never written anywhere in `backend/packages/` — no independent child Task/Run, no independent child lease/goalRevision, no atomic child budget reservation (`SUB-005`, `SUB-006`, `BDG-007`), and no `SubagentLimits` (`max_depth`, `max_concurrent`, `max_total_subagents`, `max_micro_usd`) enforcement.

### 4. Middleware, Result Verification, Sandbox Pipelines & Context Compaction

- **Middleware (`SPEC-GAP-R3-003`)**: `MiddlewareChain` is a production no-op (`budget_micro_usd=None` at `worker.py:242-249`); only LangGraph's built-in `AgentMiddleware` (`FilesystemMiddleware`, `SummarizationMiddleware`, `InternalResultAdmission`) actually runs inside the graph.
- **Result Verification (`SPEC-GAP-R3-002`)**: `adapter.py:137-138,504-506` treats any trailing assistant message without tool calls (`final_in_head`) as `FINAL`, and `worker.py:775-778` immediately commits `SUCCEEDED` without invoking `ResultVerifier.verify()`.
- **Sandbox Tool Pipelines (`SPEC-GAP-R3-005`)**: `SandboxToolPipeline` has zero production callers; single-step `sandbox_exec` works end-to-end via `SandboxSupervisor`, but multi-step declarative DAG pipelines are unreachable.
- **Context Compaction (`SPEC-GAP-R3-006`)**:
  - Opt-in per-task server-side compaction (`ModelGateway.compact_context`, `model_gateway.py:1194-1398`) IS genuinely wired and PG-tested (`test_context_worker_e2e.py`) with raw-first durability, exact-quote polarity preservation, and HEAD CAS — but line 1337 passes only a single untyped `AnchorKind.GOAL_REF` with raw `goal_text` (no typed `CONSTRAINT`, `MONEY`, `DATE_TIME`, `EXCLUSION`, `TIMEZONE`, or `APPROVAL` anchors).
  - Default-path compaction (when `context_policy` is off) uses DeepAgents `create_summarization_middleware` with `_summarizer("main")` (`agent.py:895-903,927`) calling free-form `"Summarize the conversation."` with no anchor or evidence audit.

### 5. Tool Registry, Model Router & Test Integrity

- **Tool Registry (`SPEC-GAP-R3-008`)**: Built-in tools live in static `TOOLS`/`PROFILE_TOOLS` (`domain/tools.py:45-595`) and `STUBS` (`agent.py:701-718`); only MCP tools (`mcp_registry.py`, `tool.list_mcp_tools`) and feature-flagged catalogs are dynamic.
- **Model Router (`SPEC-GAP-R3-009`)**: Weighted routing, `RouteBreaker`, recipient consent, and micro-USD/token/call budget reservation are concretely implemented (`router.py`, `model_gateway.py`), but `Capability` (`providers.py:113-130`) lacks `observedAt`/`source`/`version` provenance and `route_rejection_reason` (`router.py:125-170`) does not fail closed when `cap.verified` is `False`.
- **Test Integrity**:
  - `test_runtime_faults.py`, `test_control.py`, `test_runtime_pause_revocation.py`, and `test_context_worker_e2e.py` are **high-integrity product-path/DB integration tests** exercising real PostgreSQL, gateways, worker processes, and SIGKILL fault injection.
  - `test_wave1_runtime_completion.py` and `test_wave9_e2e_acceptance.py` are **unit/component tests with mock callbacks** that never exercise `RuntimeWorker`, `DeepAgentsRuntime`, or PostgreSQL, which allowed 5 P1 unwired/no-op gaps to pass CI unnoticed.

## Detailed Findings Table

| ID | Sev | Area | Impl Status | Reachability | Summary |
|---|---|---|---|---|---|
| `SPEC-GAP-R3-001` | P1 | Goal & Planner | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `GoalSpec`/`ExecutionPlan`/`ExplorationLoopGuard` dead in `worker.py:66,68`; only raw `goal_text` persisted |
| `SPEC-GAP-R3-002` | P1 | Result Verifier | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `ResultVerifier` never called; `final_in_head` directly transitions runs to `SUCCEEDED` |
| `SPEC-GAP-R3-003` | P1 | Middleware | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `MiddlewareChain` is a no-op (`budget_micro_usd=None`); 5 of 6 phases & `PolicyGuardMiddleware` never run |
| `SPEC-GAP-R3-004` | P1 | Subagent Delegation | `PARTIALLY_IMPLEMENTED` | `INITIALIZED_ONLY` | `SubagentCoordinator` unused; DeepAgents runs only hardcoded in-process `researcher` without child Task/Run or budget reservation |
| `SPEC-GAP-R3-005` | P1 | Sandbox Pipelines | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `SandboxToolPipeline` has zero production callers or durable checkpoints |
| `SPEC-GAP-R3-006` | P2 | Context Compaction | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | Default path uses unaudited free-form LLM summary; opt-in path passes only untyped `GOAL_REF` anchor |
| `SPEC-GAP-R3-007` | P2 | Steer/Pause/Resume | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | Control endpoints omit `Idempotency-Key` and `If-Match` receipt replay semantics |
| `SPEC-GAP-R3-008` | P2 | Tool Registry | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | Core tools are static `TOOLS`/`PROFILE_TOOLS` dicts; no unified dynamic lifecycle registry |
| `SPEC-GAP-R3-009` | P2 | Model Router | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `Capability` omits `observedAt`/`source`/`version` and `route_rejection_reason` ignores `verified=False` |
| `SPEC-GAP-R3-010` | P3 | Worker Hygiene | `STUB_OR_NOOP` | `INITIALIZED_ONLY` | Dead `cost_tracer`, `incarnation_fence`, and `_run_post_task_memory_extraction` on `RuntimeWorker` |

## Verified Implementations (Product-Reachable)

1. **Fenced Run Claim, Lease Epoch, Heartbeat & Restore Incarnation Fence**: `control.py:143,248,295`, `worker.py:169,447,819` (`test_control.py`, `test_runtime_faults.py`).
2. **Append-Only Hash-Chained Checkpoint HEAD (CAS) & Fail-Closed LangGraph Rebuild (`StrictSerializer`)**: `control.py:451,637,681`, `adapter.py:114,199,466-525`, `serde.py:70` (`test_control.py`, `test_runtime_faults.py`).
3. **Cancel / Pause / Resume / Steer State Machine & Goal Revision Fencing**: `commands.py:335-553`, `control.py:353,787`, `app.py:1233-1248` (`test_control.py`, `test_runtime_faults.py`, `test_runtime_pause_revocation.py`).
4. **Tool Execution Gateway, Owner Approval Binding & Durable Side-Effect Ledger (`UNKNOWN` Barrier)**: `tool_gateway.py:1458,1883,1992`, `commands.py:555`, `app.py:1250` (`test_runtime_faults.py`).
5. **Model Gateway Admission, Weighted Routing, `RouteBreaker`, Consent & Token/Call/Micro-USD Budget Reservation**: `router.py:24,66,107,125`, `model_gateway.py:615,670`, `servers.py:45` (`test_wave4_models.py`, `test_runtime_faults.py`).
6. **DeepAgents Process Isolation & Grounded Internal Result Admission (`researcher` & `read_file`)**: `agent.py:76,273,854,913`, `tool_gateway.py:2440` (`test_runtime_faults.py:429-534,663-671`).
7. **Opt-In Server-Side Context Compaction (`ContextService` + `HybridCompactionPipeline`)**: `compaction.py:157,276`, `model_gateway.py:1194`, `context_policy.py:32` (`test_context_worker_e2e.py`).
8. **Isolated Single-Step Sandbox Execution Supervisor**: `sandbox/supervisor.py`, `grant.py`, `landlock.py`, `docker_lifecycle.py`.
9. **DB-Verified Persistent Goal Settlement & Orphan Reconciliation**: `worker.py:73,473,725`.
