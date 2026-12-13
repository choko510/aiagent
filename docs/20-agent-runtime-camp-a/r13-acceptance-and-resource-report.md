# CAMP-A R13 — Product-Path Acceptance & Resource Overhead Report

## 1. Execution Environment & Verification Gate

- **Database**: PostgreSQL 15 (`127.0.0.1:5433`, least-privilege roles `aiagent_api`, `aiagent_runtime`, `aiagent_model_gateway`, `aiagent_tool_gateway`, `aiagent_ops`, `aiagent_sentinel` with `FORCE ROW LEVEL SECURITY` on all 6 new tables in Migration `0072`).
- **Static Checks**:
  - `ruff check` across all 22 modified/new Python files: **PASS (0 issues)**.
  - `mypy` across all 19 modified/new product source files: **PASS (0 issues)**.
- **Verified Local Test Batches (100 Passed / 0 Failed)**:
  - **Batch A** (`tests/test_camp_a_product_acceptance_pg.py`, `packages/runtime/tests/test_camp_a_core_loop.py`, `packages/runtime/tests/test_camp_a_delegation_pipeline.py`, `packages/runtime/tests/test_wave1_runtime_completion.py`, `tests/test_db_migrations.py`, `tests/test_wave4_models.py`, `tests/test_wave9_e2e_acceptance.py`): **53 passed, 0 failed**.
  - **Batch B** (`tests/test_context_worker_e2e.py -k test_autonomous_worker_compaction_without_manual_publish`): **1 passed, 0 failed** (full multi-process Worker + Model Gateway + PostgresHeadPort autonomous compaction E2E).
  - **Batch C** (`tests/test_control.py`, `tests/test_k2_privacy_lifecycle.py`): **46 passed, 0 failed** (control commands, CAS/If-Match, privacy DSAR & erasure lifecycle).

## 2. R13 Product-Path Scenario Matrix

| # | Scenario | Product Path Exercised | Test Evidence | Result |
| --- | --- | --- | --- | --- |
| 1 | Structured GoalSpec extraction & immutable constraints | `GoalSpec` -> `agent.task_goal_specs` (PG) | `test_goal_spec_extraction_and_constraint_immutability`, `test_r1_r2_r13_goal_spec_persistence_and_trivial_chat_zero_plan_overhead` | PASS |
| 2 | Trivial chat zero-plan overhead | `RuntimeWorker._handle_job` bypasses `ExecutionPlan` | `test_r1_r2_r13_goal_spec_persistence_and_trivial_chat_zero_plan_overhead` | PASS |
| 3 | Multi-step planning & replanning | `ExecutionPlan.build_initial_plan` -> `agent.run_execution_plans` | `test_r1_r2_r13_goal_spec_persistence_and_trivial_chat_zero_plan_overhead`, `test_camp_a_core_loop.py` | PASS |
| 4 | Independent Result Verification (6 verdicts, fail-closed) | `ResultVerifier` -> `agent.run_verifications` (append-only) -> `RuntimeWorker._verify_final_outcome` | `test_result_verifier_six_verdicts_and_fail_closed`, `test_r3_r13_result_verifier_persists_append_only_verdict` | PASS |
| 5 | Middleware lifecycle & real DB budget enforcement | `MiddlewareChain` (`ON_RESUME`, `BEFORE_PLAN`, `AFTER_PLAN`, `BEFORE_MODEL`, `BEFORE_TOOL`, `AFTER_TOOL`, `BEFORE_FINALIZATION`) + `BudgetGuardMiddleware` | `test_middleware_chain_phases_budget_and_hook_extension`, `test_r4_r13_worker_budget_guard_middleware_blocks_exhausted_run` | PASS |
| 6 | Subagent delegation, privilege narrowing & atomic budget | `SubagentCoordinator.spawn_child_task_and_run` -> `agent.subagent_delegations` + `run.start` outbox | `test_subagent_delegation_budget_narrowing_and_double_settle_guard`, `test_r5_r13_subagent_child_task_persistence_budget_and_cancel_propagation` | PASS |
| 7 | Recursive parent Cancel/Pause/Resume propagation | `commands._propagate_children_control` (recursive CTE depth <= 8) | `test_r5_r13_subagent_child_task_persistence_budget_and_cancel_propagation` | PASS |
| 8 | Sandboxed Tool Pipeline DAG, checkpoint, retry & re-auth | `SandboxToolPipeline` -> `agent.sandbox_pipeline_runs` | `test_sandbox_tool_pipeline_dag_checkpoint_resume_and_reauth`, `test_r6_r13_sandbox_pipeline_persistence_checkpoint_and_resume` | PASS |
| 9 | Structured Context Compaction anchors & PG verification | `ModelGateway._build_structured_compaction_anchors_tx` + `PostgresHeadPort.publish` | `test_r7_r13_structured_compaction_anchors_from_pg`, `test_autonomous_worker_compaction_without_manual_publish` | PASS |
| 10 | Exploration Loop Guard & external-wait exemption | `ExplorationLoopGuard` + `agent.py` + `adapter.py` (`PARTIAL`) | `test_exploration_loop_guard_detects_repeat_and_exempts_external_wait` | PASS |
| 11 | Control Commands (`steer`/`cancel`/`pause`/`resume`/`approve`/`reject`) | `commands.py` + `app.py` + `agent.control_command_receipts` (`Idempotency-Key`, `If-Match` 412, conflict 409) | `test_r9_r13_control_commands_idempotency_if_match_and_receipts`, `tests/test_control.py` | PASS |
| 12 | Tool Registry revocation, explicit `unrevoke()`, builtin guard | `ToolRegistry` + cached `get_tool_registry()` | `test_tool_registry_revocation_unrevoke_and_builtin_protection` | PASS |
| 13 | Model Router `PRICE_UNKNOWN` & `CAPABILITY_UNVERIFIED` fail-closed | `router.py` + `model_gateway.py` + `providers.py` | `test_model_router_price_unknown_and_unverified_capability_fail_closed`, `tests/test_wave4_models.py` | PASS |
| 14 | Multi-tenant RLS isolation & DSAR export/erasure (all 6 tables) | `0072` RLS policies + `privacy.py` | `test_r12_r13_rls_and_dsar_all_six_tables`, `tests/test_k2_privacy_lifecycle.py` | PASS |
| 15 | Migration up/down/up idempotency & schema version 72 | `0072_camp_a_agent_runtime_closure.{up,down}.sql` + `migrate.py` | `tests/test_db_migrations.py` | PASS |

## 3. Overhead & Host-Profile Resource Measurements

- **Trivial Chat Overhead**: Verified via `test_r1_r2_r13_goal_spec_persistence_and_trivial_chat_zero_plan_overhead` that a simple conversational prompt creates **0** rows in `agent.run_execution_plans` and triggers **0** additional planner LLM calls.
- **Bounded Audit Buffer**: `MiddlewareChain.audit_log` uses `collections.deque(maxlen=1000)` to prevent unbounded memory growth on long-running loops.
- **Host-Profile Admission**: `ResourceGovernorMiddleware` reads live `governor.can_claim()` pressure signals on `RuntimeWorker`, and `SubagentCoordinator` enforces finite concurrency and atomic budget reservations.
- **External Gate (Live Provider Benchmark)**: p50/p95 wall-clock latency and real USD cost tuning against live paid LLM providers (`CTX-901`, `GPL-90`, `MWL-901`, `MRT-901`, `RVF-90`, `RHOST-901`, `STR-90`, `SUB-090`, `TRM-901`) require live provider credentials and are recorded as external gates rather than fabricated locally.
