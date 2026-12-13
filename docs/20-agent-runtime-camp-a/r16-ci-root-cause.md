# CAMP-A R16-13: CI Root Cause Analysis & Remediation

Generated: 2026-12-12T13:17:00Z

## Pre-R16 & R16 Local CI Issues Identified and Resolved

1. **Migration 0072 Append-Only Trigger Conflict with Privacy Erasure (`0072_camp_a_agent_runtime_closure.up.sql`)**:
   - *Root Cause*: Append-only triggers on `agent.task_goal_specs` and `agent.run_verifications` blocked `DELETE` unconditionally, breaking K2 Privacy Lifecycle erasure & restore-safe re-erasure.
   - *Fix*: Switched both triggers to `agent.forbid_mutation_unless_privacy_erasure()` so ordinary mutations fail closed while authorized `aiagent.privacy_erasure = '1'` transactions succeed.
2. **MCP Tool Spec Attribute vs Dict Access (`adapter.py`)**:
   - *Root Cause*: `mcp_specs` entries are dicts; accessing `.name` caused runtime/mypy errors.
   - *Fix*: Normalized to `str(s.get("name") or "")` and merged dynamically admitted tools (`skill_read`, `ingest_file_readonly`, `connector_invoke_readonly`, `cap_tools`) into `allowed_tools`.
3. **CAS Column Name Mismatch (`planner_store.py`)**:
   - *Root Cause*: CAS query referenced `goal_revision` instead of `agent.runs.input_goal_revision`.
   - *Fix*: Updated CAS `SELECT ... FOR UPDATE` to `input_goal_revision` and locked `agent.runs` whenever any CAS parameter is passed.
4. **ModelGateway Cursor Compatibility (`model_gateway.py`)**:
   - *Root Cause*: `test_r4_r5_observability.py::test_r16_07` uses a minimal `_StubCursor` implementing `.fetchall()` only; `.fetchone()` raised `AttributeError`.
   - *Fix*: Used `.fetchall()` with `to_regclass('agent.subagent_delegations')` guard (no fail-open `except Exception`).
5. **Frozen `RunCtx` Mutation (`agent.py`)**:
   - *Root Cause*: Assigning `rc.spent_micro_usd` on frozen dataclass failed `mypy`.
   - *Fix*: Computed `spend_after` locally before calculating `spend_delta`.

## Local Static & Real-PG Verification Results

- `ruff format --check`: PASS (0 reformats required)
- `ruff check`: PASS (0 errors)
- `mypy` (13 modified source files): `Success: no issues found in 13 source files`
- `test_camp_a_r16_closure_pg.py`: **9 passed** (real PG 15)
- `test_db_migrations.py`: **12 passed** (real PG 15)
- `test_camp_a_product_acceptance_pg.py` + `test_k2_privacy_lifecycle.py` + `test_combined_pg.py` + `test_r4_r5_observability.py`: **56 passed** (real PG 15)

## PR #184 CI Push-1 Remediation

1. **`runtime-faults::test_t03a_steer_while_waiting_rejects_old_intent` (`planner_store.py`)**:
   - *Root Cause*: CAS checked `agent.runs.input_goal_revision` (initial revision at run creation) instead of `agent.tasks.goal_revision` (updated on `/steer`).
   - *Fix*: Joined `agent.tasks t` (`FOR UPDATE OF r`) in `save_execution_plan()` to compare against `t.goal_revision`.
2. **`runtime-faults::test_t02a_reject` & `compose-isolation::test_browser_takeover_revisit_over_compose_network` (`worker.py`)**:
   - *Root Cause*: `_verify_final_outcome()` loaded `tool_intents` across all goal revisions and treated user-rejected approvals (`status_code='DENIED'` with `approval_records.decision_code='REJECTED'`) as unhandled run failures.
   - *Fix*: Scoped `tool_intents` query to `ti.goal_revision = claim.goal_revision` and excluded explicitly user-rejected approval intents from failure receipts.
3. **`integration (core-shard-2)::test_r5_2_runtime_worker_autonomous_post_task_memory_extraction_via_model_gateway` (`worker.py`)**:
   - *Root Cause*: R7-02 replaced synchronous post-task memory extraction in `RuntimeWorker.handle()` with durable `memory_extract` outbox jobs; restoring the legacy synchronous call triggered duplicate extraction assertion.
   - *Fix*: Kept `RuntimeWorker.handle()` free of synchronous duplicate extraction.
4. **`Real Production Compose E2E (R1-04 / R3)` (`model_gateway.py`)**:
   - *Root Cause*: Production compose E2E runs with `AIAGENT_PROFILE=production` and a fixture provider; defaulting `require_verified_capability=True` under `production` rejected task creation with `422 CAPABILITY_UNVERIFIED`.
   - *Fix*: Preserved opt-in `AIAGENT_MODEL_REQUIRE_VERIFIED_CAPABILITY=1` contract per `downstream-handoff.md`.
