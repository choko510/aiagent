# R13 Test Quality & Integrity Audit (`test-integrity-audit.md`)

- **Campaign**: `SPEC-AUDIT-01`
- **Audited Fixed HEAD**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Scope**: 209 Python test files (1,486 test functions) across all 20 backend packages + root `backend/tests/`, and 29 Rust integration test files + 52 Rust modules with inline `#[cfg(test)]` across `client-ui-rs/` and `device-client/`.

## 1. Test Suite Distribution & Composition-Root Coverage

| Package / Area | Test Files | Test Functions | Real PG Files | App / Composition Root Files | Mock / Fake / InMemory Refs | `.__new__()` Bypasses |
|---|---:|---:|---:|---:|---:|---:|
| `backend/tests/` (root) | 144 | 991 | 70 | 65 | 1,663 | 5 |
| `development` | 24 | 216 | 0 | 0 | 46 | 0 |
| `skills` | 5 | 61 | 0 | 0 | 19 | 0 |
| `automation` | 5 | 51 | 0 | 0 | 38 | 0 |
| `browser` | 4 | 31 | 0 | 0 | 45 | 0 |
| `web_extraction` | 5 | 28 | 0 | 1 | 47 | 1 |
| `context` | 2 | 23 | 0 | 0 | 20 | 0 |
| `intelligence` | 5 | 19 | 0 | 2 | 24 | 0 |
| `artifact_generation` | 3 | 17 | 0 | 1 | 41 | 0 |
| `memory` | 3 | 15 | 0 | 0 | 76 | 0 |
| `connectors` | 4 | 14 | 0 | 2 | 88 | 0 |
| `event_ingestion` | 2 | 9 | 0 | 0 | 27 | 0 |
| `sandbox` | 2 | 7 | 0 | 1 | 7 | 0 |
| `runtime` | 1 | 5 | 0 | 0 | 0 | 0 |
| **Rust (`client-ui-rs` + `device-client`)** | **29 (+52 inline)** | — | N/A | Client/Driver | — | N/A |

**Key Structural Observation**: Every package-level test suite (`backend/packages/*/tests/`) has **zero PostgreSQL integration tests** (`pg=0` across all 13 packages that contain tests), and almost all rely on in-memory stores (`InMemorySkillStore`, `FeedbackLearningStore`, `MemoryCycleStore`, `SelfImprovingSkillEngine`, `LearnedBrowserActionEngine`). Real PostgreSQL + composition-root verification lives exclusively in `backend/tests/` (70 PG files, 65 app/composition-root files).

## 2. Systemic Test Integrity Failures Identified

### A. In-Memory Unit Tests Mislabeled as "Completion" or "E2E Acceptance"
- **`backend/tests/test_wave9_e2e_acceptance.py:162-180` (`test_e2e_04_skill_improvement_lifecycle`)**: Instantiates in-memory `SelfImprovingSkillEngine()` directly, passes hardcoded floats (`0.96` vs `0.92`, `1` vs `3` LLM calls), and asserts arithmetic outputs. Never touches PostgreSQL, FastAPI, `SkillRegistry`, or `RuntimeWorker`. (Similarly, `test_e2e_05_06` tests in-memory `DeterministicHeartbeatLoop` and `AutonomousDiscoveryPlanner`.)
- **`backend/packages/memory/tests/test_wave2_learning_completion.py:32-234`**: Tests `FeedbackLearningStore` (in-memory), `LearnedBrowserActionEngine` (in-memory), `SelfImprovingSkillEngine` (in-memory), and `BoundedHookDispatcher` (in-memory) with hardcoded numbers, yet was used to assert BE-08/09/10/11/12/15 completion.
- **`backend/packages/runtime/tests/test_wave1_runtime_completion.py`**, **`automation/tests/test_wave3_autonomy_completion.py`**, **`browser/tests/test_wave4_browser_completion.py`**, **`artifact_generation/tests/test_wave5_integrations_completion.py`**, and **`backend/tests/test_wave7_device_completion.py`**: All 5 suites have `pg=0` and `app/comp=0`, testing standalone library classes in isolation from production composition roots.

### B. Constructor Bypass (`__new__`) & Security-Check Circumvention in PG Acceptance Tests
- **`backend/tests/test_r7_execution_closure_pg.py:298-341` (`test_r7_07_learned_browser_actions_pg_and_skill_unverified_rejected`)**:
  1. Line 298 bypasses `BrowserSessionService.__init__` via `BrowserSessionService.__new__(BrowserSessionService)` and calls `save_learned_action_pg` directly with a mutating step (`{"op": "click", "selector": "#search-btn"}`, `action_name="submit_search"`), inadvertently proving that `save_learned_action_pg` bypasses `READ_ONLY_ACTIONS` / `FORBIDDEN_REPLAY_ACTIONS`.
  2. Line 333 constructs `SkillRegistry(store=None, quarantine=None)` and only asserts that `record_experience_and_propose(..., outcome_verified=False)` raises `SkillGovernanceError`, without verifying DB persistence, evaluation, review, or production callability.

### C. Tests Targeting Dead / Superseded Production Methods
- **`backend/tests/test_r5_test_first_acceptance_pg.py:257`**: Directly invokes `RuntimeWorker._run_post_task_memory_extraction`, which was unhooked from `RuntimeWorker.handle()` in R7-02 in favor of the durable outbox → `MemoryExtractionWorker` pipeline.

### D. High-Integrity Benchmark Tests (Verified Positive Examples)
- **`backend/tests/test_r6_memory_and_autonomy_pg.py`**, **`test_r8_final_executable_acceptance_pg.py`**, **`test_r9_actual_service_e2e_pg.py`**, and **`test_r2_actual_integration_pg.py`**: Genuinely exercise real PostgreSQL with least-privilege roles (`aiagent_api`, `aiagent_model_gateway`, `aiagent_runtime`), real composition-root factories (`create_app()`, `build_memory_extraction_worker()`), RLS enforcement, and negative failure/idempotency cases.
- **Rust Client & Device Suites (`client-ui-rs/`, `device-client/`)**: Zero `#[allow(dead_code)]`, zero `todo!()`/`unimplemented!()` in production crates, and strong unit/integration coverage of local execution/UI state machines (though live WSS Gateway dispatch for write drivers remains unwired per R11).
