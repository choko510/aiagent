# R4 Product Audit Report — Memory, Experience Learning & Skill Evolution

- **Campaign**: `SPEC-AUDIT-01`
- **Audited Fixed HEAD**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope**: Mem0 (`backend/packages/memory/`), Semantic Memory, Memory Retrieval, Memory Autosave, Feedback Learning, Self-Improving Skills (`backend/packages/skills/`), Skill Lifecycle, Plugin Lifecycle, Agent Recipes, Agent Hooks, Learned Browser Actions, Learning Evaluation, Rollback.
- **Canonical Specs Audited**: `docs/06-memory-skills/*`, `docs/14-adaptive-experience/*`, `docs/17-backend-completion/*` (zero inheritance of historical `CODE_ACCEPTED` verdicts).

## Executive Verdict

The codebase exhibits a **sharp architectural split** that historical completion reports (`r6-residual-closure-evidence.md`, `r7-execution-closure-evidence.md`) conflated:

1. **Genuinely Built & Production-Wired**:
   - **Mem0 Conversational Memory & Semantic Indexing**: Durable post-task extraction (`control.py:903-935` → `agent.outbox_messages` → `QueuePort` → `MemoryExtractionWorker` wired in `servers.py:1190-1192`), canonical encrypted storage (`agent.memory_records`), `pgvector` semantic indexing (`MemoryIndexWorker`), external tombstone log + restore reconciliation, and runtime retrieval (`adapter.py:295-355,442`). Fail-closed default-OFF in `production` pending the 16-condition `ProductionMem0ActivationContext` and real LLM/embedding providers.
   - **Formal Skill Lifecycle (MKT-2)**: 8 PostgreSQL tables (`0031_skill_lifecycle.up.sql`), `PostgresSkillStore`, `SkillRegistry`, 19 HTTP routes (`aiagent_api/skills.py`), `SkillToolExecutor` in ToolGateway (`executors.py:377-382`), `tool.list_run_skills` RPC, runtime pinning (`adapter.py:429`), and live-run revocation/rollback invalidation (`skill_executor.py:144-152`).
   - **Feedback Preference Learning (Core)**: `PostgresFeedbackLearningStore` (`agent.feedback_learning_entries`, migration `0053`), API routes (`/v1/feedback-learning`, `/resolve`, `/undo`), CAS versioning, undo, and deterministic runtime prompt injection (`adapter.py:242-293,441`) for `user`, `workspace`, and `task` scopes.

2. **Unreachable Skeletons / Stubs / Spec-Only (7 P1 Major Gaps)**:
   - **Self-Improving Skills (`BE-10`/`BE-15`)**: `SelfImprovingSkillEngine` is 100% in-memory, instantiated per-request in `SkillRegistry.__init__`, has **zero production callers** for `record_experience_and_propose()`, performs **arithmetic-only** evaluation (`learned_quality >= baseline_quality`), and has **zero** DB persistence, human review UI/API, promotion to Skill Lifecycle, runtime reuse, or rollback propagation.
   - **Agent Hooks (`BE-12`)**: `BoundedHookDispatcher` is `INITIALIZED_ONLY` in `SkillRegistry.__init__` (`registry.py:363`) with zero registration API, zero DB persistence, and zero runtime lifecycle dispatch.
   - **Agent Recipes (`BE-11`)**: Only an inert `recipe_steps: tuple[str, ...]` field on `SkillCandidate`. Zero schema validation, persistence, DAG executor, or ToolGateway execution.
   - **Plugin Lifecycle (`PLG-001..PLG-017`)**: Completely absent (`SPEC_ONLY`).
   - **Learned Browser Actions (`BE-09`)**: `BrowserSessionService._learned_actions` is `INITIALIZED_ONLY` (`service.py:134`). `save_learned_action_pg` and `replay_learned_action_pg` (`service.py:738-807`) have **zero production callers**, zero API routes, bypass `READ_ONLY_ACTIONS`/`FORBIDDEN_REPLAY_ACTIONS`, skip `RunSessionFence` and per-step Gateway re-authorization, and never execute browser steps.

---

## Autonomous Learning Loop Stage-by-Stage Audit

| # | Stage | Status | Mem0 / Feedback Reality | Self-Improving Skills / Browser / Hooks Reality |
|---|---|---|---|---|
| 1 | Task Execution | `PRODUCT_REACHABLE` | Runs via `RuntimeWorker` + `RuntimeAdapter` | Emits zero signals to `SelfImprovingSkillEngine` |
| 2 | Verified Outcome | `PARTIALLY_WIRED` | `control.py:903-906` gates `memory_extract` outbox on `SUCCEEDED` | `extract_candidate` checks `verified_success`, but no runtime caller exists |
| 3 | Experience Extraction | `PARTIALLY_WIRED` | Durable `MemoryExtractionWorker` runs `USER_MEMORY_EXTRACTION_PROMPT` | Zero trajectory-to-skill extraction; `PROCEDURAL_MEMORY_SYSTEM_PROMPT` unused |
| 4 | Candidate Generation | `PARTIALLY_WIRED` | `ManagedMem0Extractor.extract_candidates` called in worker & API | `SkillRegistry.record_experience_and_propose()` has 0 production callers |
| 5 | Candidate Persistence | `PARTIALLY_WIRED` | Durable PG (`memory_extraction_executions`, `memory_records`, `memory_index_jobs`) | **RAM-only** (`self._candidates`); destroyed per-request (`app.py:863`) |
| 6 | Security Evaluation | `SKELETON_ONLY` | Regex secret/injection filter + server-verified consent | 4 naive regexes (`_POISON_PATTERNS`); never calls `aiagent_skills/scanner.py` |
| 7 | Replay / Regression Eval | `STUB_OR_NOOP` | Offline benchmark JSONs only | **Arithmetic-only** (`learned_quality >= baseline_quality` on caller floats) |
| 8 | Human Review | `UNREACHABLE` | `completion_routes.py:554` hardcodes `explicit_human_approved=False` (no queue) | `approve_and_release()` is RAM-only with 0 API/UI/DB receipts |
| 9 | Skill Lifecycle Promotion | `UNREACHABLE` | N/A | **Disconnected** from `PostgresSkillStore` / `agent.skill_releases` |
| 10 | Future Task Retrieval | `PARTIALLY_WIRED` | `adapter.py:242-355,441-442` loads feedback & canonical memory | `SkillToolExecutor` reads only `PostgresSkillStore`, never candidates |
| 11 | Actual Reuse | `PARTIALLY_WIRED` | Injected into system prompt on subsequent runs | **Zero** reuse of self-improved skills or learned browser actions |
| 12 | Measured Improvement | `SPEC_ONLY` | Offline benchmarks only; no online runtime telemetry | **Zero** production telemetry |
| 13 | Rollback if Degraded | `PARTIALLY_WIRED` | Tombstones/restore for memory; CAS undo for feedback; live invalidation for MKT-2 skills | `revoke_and_rollback()` mutates only RAM dicts; zero propagation or auto-rollback |

---

## Findings Summary

| ID | Severity | Classification | Area | Core Evidence |
|---|---|---|---|---|
| `SPEC-GAP-R4-001` | **P1** | `MAJOR_GAP` | Self-Improving Skills | `SelfImprovingSkillEngine` RAM-only (`self_improvement.py:78-82`); `record_experience_and_propose()` (`registry.py:365-393`) has 0 production callers; `SkillRegistry` recreated per request (`app.py:863`). |
| `SPEC-GAP-R4-002` | **P1** | `MAJOR_GAP` | Learning Evaluation | `evaluate_candidate()` (`self_improvement.py:114-152`) is pure float/int arithmetic; 0 replay, 0 fixtures, 0 regression, 0 scanner integration. |
| `SPEC-GAP-R4-003` | **P1** | `MAJOR_GAP` | Review / Promotion / Rollback | `approve_and_release()` & `revoke_and_rollback()` (`self_improvement.py:154-179`) never touch `PostgresSkillStore`, `SkillRegistry`, or `SkillToolExecutor`; 0 API routes. |
| `SPEC-GAP-R4-004` | **P1** | `MAJOR_GAP` | Agent Hooks | `BoundedHookDispatcher` (`self_improvement.py:185-212`) initialized at `registry.py:363` with 0 production calls to `register()` or `dispatch()`, 0 DB persistence, 0 runtime lifecycle hooks. |
| `SPEC-GAP-R4-005` | **P1** | `MAJOR_GAP` | Agent Recipes | Only passive `SkillCandidate.recipe_steps` tuple (`self_improvement.py:51`); 0 RecipeV1 schema, 0 DB table, 0 DAG executor, 0 ToolGateway execution. |
| `SPEC-GAP-R4-006` | **P1** | `MAJOR_GAP` | Plugin Lifecycle | `PluginManifestV1` / `PluginBinding` (`PLG-001..PLG-017`) completely absent (`SPEC_ONLY`). |
| `SPEC-GAP-R4-007` | **P1** | `MAJOR_GAP` | Learned Browser Actions | `BrowserSessionService._learned_actions` (`service.py:134`) never used; `save_learned_action_pg`/`replay_learned_action_pg` (`service.py:738-807`) have 0 production callers and bypass `READ_ONLY_ACTIONS`, `FORBIDDEN_REPLAY_ACTIONS`, `RunSessionFence`, and per-step Gateway re-auth. |
| `SPEC-GAP-R4-008` | **P2** | `PARTIAL_GAP` | Procedural Memory | `PROCEDURAL_MEMORY_SYSTEM_PROMPT` (`managed_mem0.py:133`) and procedural `MemoryKind`s (`48-50`) are never invoked (`memory_indexer.py:795` only uses `user_extraction`). |
| `SPEC-GAP-R4-009` | **P2** | `PARTIAL_GAP` | Mem0 Conflict & Approval | `MemoryExtractionWorker` passes `existing_entries={}` (`memory_indexer.py:866,948`), skipping explicit preference conflict checks; `/v1/memory/managed/extract` hardcodes `explicit_human_approved=False` with no approval queue. |
| `SPEC-GAP-R4-010` | **P2** | `PARTIAL_GAP` | Feedback Learning | `PROJECT`/`WATCH` scopes omitted from `validate_scope_ownership`, `/resolve`, and `adapter.py:264-271`; no DB application audit trail, TTL/expiry, or tombstone reconciliation. |
| `SPEC-GAP-R4-011` | **P3** | `PARTIAL_GAP` | Dead Legacy Path | `RuntimeWorker._run_post_task_memory_extraction` (`worker.py:325-445`) is dead code unhooked in R7-02 and still targeted by `test_r5_test_first_acceptance_pg.py:257`. |

---

## Test Integrity Audit

- **High-Integrity Production-Path Tests**: `test_r6_memory_and_autonomy_pg.py`, `test_r8_final_executable_acceptance_pg.py`, `test_r9_actual_service_e2e_pg.py`, and `backend/packages/skills/tests/test_lifecycle.py` genuinely verify Mem0 durable extraction/retrieval and MKT-2 Skill Lifecycle against PostgreSQL and composition-root factories.
- **Misleading / False-Positive Tests**:
  - `backend/tests/test_r7_execution_closure_pg.py:291-343`: Bypasses `BrowserSessionService.__init__` via `__new__()`, persists a mutating `click`/`submit_search` step (proving allowlist bypass), and constructs `SkillRegistry(store=None, quarantine=None)` to test only `outcome_verified=False`.
  - `backend/packages/memory/tests/test_wave2_learning_completion.py:167-234` & `backend/tests/test_wave9_e2e_acceptance.py:162-180`: Pass hardcoded floats into in-memory `SelfImprovingSkillEngine.evaluate_candidate()` and label it `e2e_04_skill_improvement_lifecycle` without touching DB, API, SkillRegistry, or Runtime.
