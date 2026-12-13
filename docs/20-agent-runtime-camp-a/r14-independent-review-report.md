# CAMP-A R14 — Independent Review & Remediation Report

## 1. Review Structure & Separation of Duties

Three independent review subagents (strictly separated from the two implementation subagents) audited the CAMP-A diff across three specialized axes:
1. **Reviewer #1 — Runtime Architecture Reviewer**: `worker.py`, `agent.py`, `adapter.py`, `planner.py`, `planner_store.py`, `outcome_check.py`, `middleware.py`.
2. **Reviewer #2 — Authority, Budget & Persistence Reviewer**: `0072.{up,down}.sql`, `commands.py`, `privacy.py`, `app.py`, `subagent.py`, `pipelines.py`, `context_head.py`, `model_gateway.py`, `router.py`, `providers.py`, `tool_registry.py`, `tools.py`.
3. **Reviewer #3 — Test Integrity Reviewer**: `test_camp_a_product_acceptance_pg.py`, `test_camp_a_core_loop.py`, `test_camp_a_delegation_pipeline.py` (`SPEC-GAP-0116` audit).

## 2. P0 Findings & Verified Remediations (12/12 Resolved)

| Source | Finding | Remediation Applied | Verification |
| --- | --- | --- | --- |
| Rev #1 (P0) | `agent.py` called `record_evidence_progress` with invalid signature (`TypeError`) | Added `ExplorationLoopGuard.observe_evidence_digest()` and wired `awrap_tool_call` | `test_camp_a_core_loop.py` |
| Rev #1 (P0) | `worker.py` queried non-existent `cost_budget_micro_usd` / `agent.tool_effects` and omitted `tenant=` RLS context | Switched to `agent.runs.max_cost_micro_usd`, `agent.run_cost_settlement_summary`, `agent.tool_intents` inside `db.tx(tenant=...)` | `test_camp_a_product_acceptance_pg.py` |
| Rev #1 (P0) | `_verify_final_outcome` allowed `INCONCLUSIVE` / `USER_INPUT_REQUIRED` to fall through to `SUCCEEDED`; `"tool"` vs `"tool_name"` key mismatch | Explicitly mapped all 6 `VerificationVerdict` states (only `VERIFIED` -> `SUCCEEDED`); unified `"tool_name"` | `test_r3_r13_result_verifier_persists_append_only_verdict` |
| Rev #1 (P0) | `planner_store.py` dropped `forbidden_tools` on load/save | Persisted and restored `forbidden_tools` in `task_goal_specs` | `test_r1_r2_r13_goal_spec_persistence_and_trivial_chat_zero_plan_overhead` |
| Rev #2 (P0) | `commands.py` idempotency lookup ran before row locks (TOCTOU race) | Serialized `_lookup_control_receipt` after row locks; added `control_command_receipts_append_only` trigger | `test_r9_r13_control_commands_idempotency_if_match_and_receipts` |
| Rev #2 (P0) | `_propagate_children_control` only covered 1 level and omitted `run.resume` outbox / budget release | Upgraded to `WITH RECURSIVE` CTE (depth <= 8) with `SENDING`/`UNKNOWN` intent protection, approval revocation, `reserved_micro_usd=0`, and `run.resume` outbox enqueue | `test_r5_r13_subagent_child_task_persistence_budget_and_cancel_propagation` |
| Rev #2 (P0) | `subagent.py` omitted tool-subset check, parent own spend, child `task_goal_specs`, and child `run.start` outbox enqueue | Enforced strict tool-subset narrowing, included parent `run_cost_settlement_summary`, inserted child `task_goal_specs`, and enqueued child `run.start` outbox | `test_r5_r13_subagent_child_task_persistence_budget_and_cancel_propagation` |
| Rev #2 (P0) | `model_gateway.py` queried non-existent `cost_budget_micro_usd` in compaction anchors | Switched to `max_cost_micro_usd` + `agent.cost_usage_records` and subtracted `tokens_reserved` | `test_r7_r13_structured_compaction_anchors_from_pg`, `test_autonomous_worker_compaction_without_manual_publish` |
| Rev #2 (P0) | `require_verified_capability` unwired in `ModelGateway` and `ModelCatalog` | Wired `require_verified_capability` and provenance fields into `ModelGateway` and `ModelCatalog.project_for_user`; allowlisted `is_capability_verified` with `observed_at` | `test_model_router_price_unknown_and_unverified_capability_fail_closed`, `tests/test_wave4_models.py` |
| Rev #3 (P0) | DSAR/RLS test only asserted 1 of 6 new tables (false green) | Upgraded `test_r12_r13_rls_and_dsar_all_six_tables` to verify tenant isolation, DSAR export across all 6 `record_kind`s, secret scrubbing, and erasure | `test_r12_r13_rls_and_dsar_all_six_tables` |
| Rev #3 (P0) | `RuntimeWorker._handle_job` and `ModelGateway._build_structured_compaction_anchors_tx` untested against real PG | Added real PG tests exercising `RuntimeWorker._handle_job` and `ModelGateway._build_structured_compaction_anchors_tx` + E2E worker compaction | `test_camp_a_product_acceptance_pg.py`, `test_context_worker_e2e.py` |
| Rev #3 (P0) | Real DB `BudgetGuardMiddleware` and `PRICE_UNKNOWN` paths untested | Added real PG `BUDGET_EXHAUSTED` worker test and `PRICE_UNKNOWN` / `CAPABILITY_UNVERIFIED` router tests | `test_r4_r13_worker_budget_guard_middleware_blocks_exhausted_run`, `test_camp_a_core_loop.py` |

## 3. P1 & P2 Remediations Summary

- **Migration & Privacy**: Added missing `REVOKE` statements in `0072.down.sql` (`approval_records`, `run_cost_settlement_summary`); extended `privacy.py` to include `child_task_id` delegations and `approval_records` control receipts.
- **Control & Pipelines**: Fixed `decide_approval` stale `If-Match` to return `412`; included `goal_spec` in `steer` `request_hash`; added per-retry re-authorization, `awaiting_approval` handling, timeout fail-closed, duplicate `step_id` rejection, and additive `effect_receipts_json` merge in `pipelines.py`.
- **Gateways & Registry**: Verified structured compaction anchors against PostgreSQL rows under tenant RLS in `context_head.py`; removed `FREE_LOCAL` bypass on `external_recipient=True` `PRICE_UNKNOWN` in `router.py`; blocked silent un-revocation and builtin hijacking in `tool_registry.py` (added explicit `unrevoke()`).
- **Runtime Hygiene**: Ordered `ON_RESUME`/`BEFORE_PLAN` -> `ExecutionPlan.build_initial_plan` -> `AFTER_PLAN`; wired live `governor.can_claim()`; bounded `MiddlewareChain.audit_log` to `deque(maxlen=1000)`; mapped `EXPLORATION_LOOP_SAFE_STOP` -> `"PARTIAL"`; removed unused dead attributes from `RuntimeWorker`.
- **Test Integrity (`SPEC-GAP-0116`)**: Reviewer #3 verified **0** `__new__` / mock-bypass anti-patterns across all CAMP-A test files.
