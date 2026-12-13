# CAMP-A Final Closure Ledger

- **Campaign**: CAMP-A — Agent Runtime Product Integration & Execution Loop Closure
- **Branch**: `integration/agent-runtime-product-closure`
- **Baseline `main` SHA**: `83bcb6420d5cf6aa627fcfc6d658b2879f32feff` (PR #179 CAMP-K1 + PR #180 CAMP-K2 merged)
- **Schema Version**: `APP_SCHEMA_VERSION = 72` (`backend/migrations/0072_camp_a_agent_runtime_closure.{up,down}.sql`)
- **Upstream Stack**: `deepagents==0.7.34`, `langgraph==1.2.20`, `langgraph-checkpoint-postgres==3.2.0`

## 1. Target Findings Closure (13 Findings)

| Finding ID | Scope | Ownership | Status | Primary Evidence |
| --- | --- | --- | --- | --- |
| `SPEC-GAP-0013` | Goal / Planner / Loop Guard | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/migrations/0072_camp_a_agent_runtime_closure.up.sql (agent.task_goal_specs, agent.run_execution_plans); backend/packages/runtime/src/aiagent_runtime/planner.py (GoalSpec, ExecutionPlan, ExplorationLoopGuard, observe_evidence_digest)` |
| `SPEC-GAP-0014` | Result Verifier | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/migrations/0072_camp_a_agent_runtime_closure.up.sql (agent.run_verifications + run_verifications_append_only trigger); backend/packages/runtime/src/aiagent_runtime/outcome_check.py (ResultVerifier, VerificationVerdict 6-state verdict)` |
| `SPEC-GAP-0015` | Middleware Lifecycle | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/packages/runtime/src/aiagent_runtime/middleware.py (MiddlewareChain, MiddlewarePhase, BudgetGuardMiddleware, PolicyGuardMiddleware, ResourceGovernorMiddleware, RuntimeHookExtension); backend/packages/runtime/src/aiagent_runtime/worker.py (ON_RESUME, BEFORE_PLAN, AFTER_PLAN, BEFORE_FINALIZATION, live ResourceGovernor pressure, real DB budget injection)` |
| `SPEC-GAP-0016` | Subagent Delegation | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/migrations/0072_camp_a_agent_runtime_closure.up.sql (agent.subagent_delegations); backend/packages/runtime/src/aiagent_runtime/subagent.py (SubagentCoordinator, SubagentStore, spawn_child_task_and_run, settle_delegation, propagate_parent_control)` |
| `SPEC-GAP-0017` | Sandbox Tool Pipeline | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/migrations/0072_camp_a_agent_runtime_closure.up.sql (agent.sandbox_pipeline_runs); backend/packages/runtime/src/aiagent_runtime/pipelines.py (SandboxToolPipeline, PipelineStep, PipelineCheckpoint, SandboxPipelineStore, per-retry re-auth, awaiting_approval, timeout fail-closed, additive effect_receipts)` |
| `SPEC-GAP-0018` | Context Compaction | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/packages/gateways/src/aiagent_gateways/model_gateway.py (_build_structured_compaction_anchors_tx preserving GoalSpec, hard_constraints, forbidden_actions, budget, approvals, steer_notes, plan_steps, tool_failures, subagents); backend/packages/gateways/src/aiagent_gateways/context_head.py (authoritative PostgreSQL verification of GOAL_REF and structured anchors under tenant RLS)` |
| `SPEC-GAP-0019` | Control Command Receipt | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/migrations/0072_camp_a_agent_runtime_closure.up.sql (agent.control_command_receipts + control_command_receipts_append_only trigger); backend/packages/core/src/aiagent_core/commands.py (serialized idempotency receipt lookup/persist, request_hash conflict 409, If-Match 412, steer/cancel/pause/resume/approve/reject)` |
| `SPEC-GAP-0020` | Tool Registry | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/packages/domain/src/aiagent_domain/tool_registry.py (ToolRegistry, ToolRegistryEntry, revocation fail-closed, explicit unrevoke(), builtin hijacking guard); backend/packages/domain/src/aiagent_domain/tools.py (cached get_tool_registry(), reset_tool_registry())` |
| `SPEC-GAP-0021` | Model Router Capability | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/packages/gateways/src/aiagent_gateways/router.py (is_capability_verified allowlist + observed_at check, PRICE_UNKNOWN fail-closed without FREE_LOCAL bypass on external_recipient=True, CAPABILITY_UNVERIFIED gate); backend/packages/gateways/src/aiagent_gateways/model_gateway.py (require_verified_capability + provenance fields wired into route selection)` |
| `SPEC-GAP-0022` | Dead Runtime Attributes | CAMP-A (Full) | **CLOSED_IN_CAMP_A** | `backend/packages/runtime/src/aiagent_runtime/worker.py (removed unused self.result_verifier/self.loop_guard/self.subagent_store/self.pipeline_store; wired live middleware_chain, subagent_coordinator, governor)` |
| `SPEC-GAP-0113` | Initialized-only Services | CAMP-A (Runtime-owned scope only; non-runtime domains remain with CAMP-D/G/E) | **CLOSED_RUNTIME_SCOPE** | `backend/packages/runtime/src/aiagent_runtime/worker.py (RuntimeWorker wires GoalSpec, ExecutionPlan, ResultVerifier, MiddlewareChain, ExplorationLoopGuard, SubagentCoordinator into live _handle_job); backend/packages/runtime/src/aiagent_runtime/agent.py (DeepAgents runtime adapter invokes middleware, loop guard, and structured GoalSpec)` |
| `SPEC-GAP-0114` | No-op / False Completion | CAMP-A (Runtime-owned scope only; non-runtime domains remain with CAMP-D/G/E) | **CLOSED_RUNTIME_SCOPE** | `backend/packages/runtime/src/aiagent_runtime/worker.py (_verify_final_outcome refuses SUCCEEDED on FAILED/PARTIALLY_VERIFIED/INCONCLUSIVE/USER_INPUT_REQUIRED/EXTERNAL_GATE_PENDING); backend/packages/runtime/src/aiagent_runtime/adapter.py (EXPLORATION_LOOP_SAFE_STOP -> PARTIAL, never SUCCEEDED)` |
| `SPEC-GAP-0116` | Test Integrity | CAMP-A (Runtime-owned scope only) | **CLOSED_RUNTIME_SCOPE** | `backend/tests/test_camp_a_product_acceptance_pg.py (real PostgreSQL 15 + RLS + DSAR 6-table checks + real RuntimeWorker._handle_job + real ModelGateway compaction anchors; zero __new__/mock bypasses); backend/packages/runtime/tests/test_camp_a_core_loop.py (real domain/runtime class integration tests)` |

## 2. CAMP-K Handoff Reconciliation (91 UNCONFIRMED Requirements)

### Summary Counts

- **Fixed in CAMP-A**: 18
- **Partially Verified (External Gate: Live Provider Benchmark)**: 9
- **Transferred to CAMP-B**: 3
- **Transferred to CAMP-D**: 2
- **Transferred to CAMP-D / CAMP-G**: 1
- **Transferred to CAMP-F**: 1
- **Transferred to CAMP-G / CAMP-E**: 3
- **Transferred to Governance**: 1
- **Verified Existing**: 53
- **Total Reconciled**: 91 / 91

### Complete 91-Requirement Matrix

| # | Requirement ID | Domain | Status | Evidence / Rationale |
| --- | --- | --- | --- | --- |
| 1 | `PRD-030` | `foundation` | Transferred to CAMP-G / CAMP-E | App development / Endless Run visual comparison & version lock belongs to Artifact/UI campaigns. |
| 2 | `PRD-031` | `foundation` | Transferred to CAMP-G / CAMP-E | Interactive DEMO preview & design version approval belongs to Artifact/UI campaigns. |
| 3 | `PRD-038` | `foundation` | Transferred to CAMP-G / CAMP-E | Multi-feature parallel UI decision workflow belongs to Endless Run / UI orchestration. |
| 4 | `PRD-039` | `foundation` | Transferred to CAMP-D / CAMP-G | Distinction between Demo Consent UI and Browser Human Takeover belongs to CAMP-D/CAMP-G. |
| 5 | `LOOP-001` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 6 | `LOOP-002` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 7 | `LOOP-003` | `runtime` | Fixed in CAMP-A | BudgetGuardMiddleware + PolicyGuardMiddleware + per-retry ToolGateway auth enforce schema/policy/approval/budget before tool execution. |
| 8 | `LOOP-004` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 9 | `LOOP-005` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 10 | `LOOP-006` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 11 | `LOOP-007` | `runtime` | Fixed in CAMP-A | Cancel/Steer/Pause/Resume applied at safe boundaries with recursive child propagation and ON_RESUME middleware. |
| 12 | `LOOP-008` | `runtime` | Fixed in CAMP-A | ResultVerifier evaluates acceptance criteria, hard constraints, tool receipts, budget, approvals, and persists append-only verdict before SUCCEEDED. |
| 13 | `LOOP-009` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 14 | `LOOP-010` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 15 | `LOOP-011` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 16 | `LOOP-012` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 17 | `LOOP-013` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 18 | `LOOP-014` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 19 | `LOOP-015` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 20 | `LOOP-016` | `runtime` | Fixed in CAMP-A | GoalSpec revision + evidence requirements persisted in agent.task_goal_specs and verified against current goal_revision. |
| 21 | `LOOP-017` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 22 | `LOOP-018` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 23 | `LOOP-R2-001` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 24 | `LOOP-R2-002` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 25 | `LOOP-R2-003` | `runtime` | Fixed in CAMP-A | RecordVersion CAS and If-Match enforcement (412 on stale ETag) across steer/cancel/pause/resume/approve/reject. |
| 26 | `LOOP-R2-004` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 27 | `LOOP-R2-005` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 28 | `LOOP-R2-006` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 29 | `LOOP-R2-007` | `runtime` | Fixed in CAMP-A | Append-only agent.control_command_receipts committed atomically with control mutations and outbox events. |
| 30 | `LOOP-R2-008` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 31 | `CTX-901` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 32 | `GPL-3` | `runtime` | Fixed in CAMP-A | agent.task_goal_specs only accepts source in ('user','steer') and immutable goal_revision increments only via authorized user steer. |
| 33 | `GPL-90` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 34 | `MWL-003` | `runtime` | Fixed in CAMP-A | Mandatory BudgetGuard/PolicyGuard/ResourceGovernor/ToolGateway middleware cannot be skipped or replaced by RuntimeHookExtension. |
| 35 | `MWL-004` | `runtime` | Fixed in CAMP-A | MiddlewareContext is immutable wrt owner/goalRevision/approval scope; hook extensions only observe/enrich within contract. |
| 36 | `MWL-009` | `runtime` | Fixed in CAMP-A | MiddlewareContext exposes typed redacted metadata only (never raw cookies/secrets); DSAR scrubbing verified. |
| 37 | `MWL-010` | `runtime` | Fixed in CAMP-A | ToolRegistry blocks builtin hijacking and silent un-revocation; RuntimeHookExtension cannot mutate core capabilities. |
| 38 | `MWL-011` | `runtime` | Fixed in CAMP-A | MiddlewareChain bounds audit_log (deque maxlen=1000) and enforces ResourceGovernorMiddleware admission caps. |
| 39 | `MWL-901` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 40 | `MRT-006` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 41 | `MRT-007` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 42 | `MRT-008` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 43 | `MRT-011` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 44 | `MRT-901` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 45 | `RVF-90` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 46 | `RHOST-001` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 47 | `RHOST-002` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 48 | `RHOST-003` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 49 | `RHOST-004` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 50 | `RHOST-005` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 51 | `RHOST-006` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 52 | `RHOST-007` | `runtime` | Transferred to CAMP-D | Server Browser Worker page ownership and opaque BrowserSession ref belong to CAMP-D (PR #183). |
| 53 | `RHOST-008` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 54 | `RHOST-009` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 55 | `RHOST-010` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 56 | `RHOST-901` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 57 | `STR-9` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 58 | `STR-90` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 59 | `SUB-001` | `runtime` | Fixed in CAMP-A | Single main agent is default; SubagentCoordinator spawns child tasks only on explicit delegation with bounded concurrency. |
| 60 | `SUB-007` | `runtime` | Fixed in CAMP-A | Parent Cancel/Steer/Pause recursively propagates to child tasks/runs (CTE depth<=8), revokes pending approvals, and preserves SENDING/UNKNOWN intents in ledger. |
| 61 | `SUB-012` | `runtime` | Fixed in CAMP-A | Child tasks retain parent tenant/owner ownership and do not inherit parent tool approvals automatically. |
| 62 | `SUB-090` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 63 | `TRM-001` | `runtime` | Fixed in CAMP-A | Control commands atomically commit task/run mutation, control_command_receipts, domain_events, and outbox_messages. |
| 64 | `TRM-003` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 65 | `TRM-004` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 66 | `TRM-005` | `runtime` | Fixed in CAMP-A | Cancel/Steer/Pause ordered via row locks and RunFence lease/goal checks; zero new side effects after cancel. |
| 67 | `TRM-006` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 68 | `TRM-007` | `runtime` | Fixed in CAMP-A | Child task creation validates strict tool-subset narrowing, parent tenant/owner match, and atomic budget reservation including parent spend. |
| 69 | `TRM-008` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 70 | `TRM-009` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 71 | `TRM-010` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 72 | `TRM-011` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 73 | `TRM-012` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 74 | `TRM-901` | `runtime` | Partially Verified (External Gate: Live Provider Benchmark) | Local deterministic fixture baseline and overhead verified (0 extra planner LLM calls on trivial chat; host-profile caps active); live paid provider p50/p95 cost-latency tuning remains an external gate. |
| 75 | `AUD-FND-001` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 76 | `AUD-FND-002` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 77 | `AUD-FND-003` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 78 | `AUD-FND-004` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 79 | `AUD-FND-005` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 80 | `AUD-FND-006` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 81 | `AUD-FND-007` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 82 | `AUD-FND-008.a` | `foundation` | Transferred to CAMP-B | Nihongo v3.1.1 skill application belongs to Skill/Recipe packaging (CAMP-B). |
| 83 | `AUD-FND-008.b` | `foundation` | Transferred to CAMP-B | Nihongo v3.1.1 build-time SHA-1/SHA-256 verification belongs to Skill packaging (CAMP-B). |
| 84 | `AUD-FND-008.c` | `foundation` | Transferred to CAMP-B | Nihongo skill permission boundary belongs to Skill packaging (CAMP-B). |
| 85 | `AUD-FND-009` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 86 | `AUD-FND-010` | `foundation` | Transferred to CAMP-F | Rust/Tauri Device Client trust boundary (ADR-041) belongs to Device Client campaign. |
| 87 | `AUD-FND-011` | `foundation` | Transferred to Governance | Contract-lock ratification gates CL-01..12 require architectural governance sign-off. |
| 88 | `AUD-FND-012` | `foundation` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 89 | `AUD-FND-013` | `foundation` | Transferred to CAMP-D | Server Browser Live Observation read-only relay (ADR-029) belongs to CAMP-D (PR #183). |
| 90 | `AUD-RT-003.a` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
| 91 | `AUD-RT-005` | `runtime` | Verified Existing | Existing PostgreSQL/Gateway/Runtime/Sentinel/Control mechanism verified intact against canonical spec on main + CAMP-A regression suite. |
