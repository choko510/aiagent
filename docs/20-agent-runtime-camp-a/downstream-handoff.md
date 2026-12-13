# CAMP-A Downstream Handoff & Merge Coordination

## 1. CAMP-B Extension Contract (Hooks & Recipes)

CAMP-A provides the runtime lifecycle extension boundary without implementing CAMP-B's self-learning engine:
- **Contract Location**: `backend/packages/runtime/src/aiagent_runtime/middleware.py`
  - `RuntimeHookExtension` / `HookRegistration`
  - `MiddlewarePhase`: `ON_RESUME`, `BEFORE_PLAN`, `AFTER_PLAN`, `BEFORE_MODEL`, `BEFORE_TOOL`, `AFTER_TOOL`, `BEFORE_FINALIZATION`
- **Security Invariants Enforced by CAMP-A**:
  - Mandatory guards (`BudgetGuardMiddleware`, `PolicyGuardMiddleware`, `ResourceGovernorMiddleware`, `ToolGateway`) execute in fixed order and cannot be skipped or replaced by registered hooks (`MWL-003`).
  - `MiddlewareContext` exposes typed, redacted metadata only (no raw secrets/cookies) and preserves immutable owner, `goal_revision`, and approval scope (`MWL-004`, `MWL-009`).
  - Audit logging is bounded (`deque(maxlen=1000)`) to prevent runaway memory usage (`MWL-011`).

## 2. CAMP-D & CAMP-G Tool Integration Contract

- **Contract Location**: `backend/packages/domain/src/aiagent_domain/tool_registry.py` & `tools.py`
  - `get_tool_registry()` returns the cached runtime `ToolRegistry` (with `reset_tool_registry()` for test isolation).
  - CAMP-D (Web / Search / Browser tools, PR #183) and CAMP-G (Artifact / Visual / Multimodal tools, PR #182) register tools with explicit `ToolRegistryEntry` metadata (permissions, side-effect class, approval requirements) without overriding builtin core tools (`MWL-010`).
  - Revoked tools fail closed and require explicit `unrevoke()` rather than silent re-registration.
- **Model Capability Routing**:
  - CAMP-G multimodal routes can opt into `require_verified_capability=True` via `ModelGateway` / `router.py`, relying on `observed_at` provenance and fail-closed `PRICE_UNKNOWN` / `CAPABILITY_UNVERIFIED` checks.

## 3. Parallel PR Merge Coordination (Migration 0072)

- **Important**: Draft PR #182 (`integration/artifact-multimodal-product-closure`, CAMP-G) also tentatively introduces Migration `0072`.
- Whichever PR (#182 or CAMP-A) merges into `main` second must renumber its migration to `0073` and bump `APP_SCHEMA_VERSION` from `72` to `73` before merging.
- CAMP-A intentionally did not modify any historical migrations (`0001..0071`), `Cargo.lock`, or UI-owned paths.

## 4. Transferred Requirements Summary (11 of 91)

- **CAMP-D (PR #183)**: `RHOST-007`, `AUD-FND-013`, `PRD-039` (shared with CAMP-G)
- **CAMP-G / CAMP-E (PR #182 / UI)**: `PRD-030`, `PRD-031`, `PRD-038`
- **CAMP-B (Skill/Recipe Packaging)**: `AUD-FND-008.a`, `AUD-FND-008.b`, `AUD-FND-008.c`
- **CAMP-F (Rust/Tauri Device Client)**: `AUD-FND-010`
- **Governance (Contract Ratification)**: `AUD-FND-011`

## 5. R16 Closure Updates (2026-12-12T13:17:00Z)

- **Independent Result Verifier (`R16-01`)**: `verify_run_outcome()` and `RuntimeWorker._verify_final_outcome()` enforce 6 canonical verdicts, validate all 9 `CanonicalEvidenceRef` authority fields against CAMP-G's canonical evidence contract, reject LLM self-attestation on execution tasks, and fail closed on unrecognized/unsettled tool receipts.
- **Executable DAG Planner & Compaction (`R16-02 / R16-03 / R16-08 / R16-09`)**: `ExecutionPlan` binds live tool calls, handles `GraphInterrupt`/`AwaitingApproval`, uses `SELECT ... FOR UPDATE` CAS persistence, persists loop guard evidence digests with real spend deltas, and strips/prepends `<immutable_runtime_state>` on compaction.
- **Durable Subagents & Pipelines (`R16-04 / R16-05 / R16-06`)**: Subagent depth is derived authoritatively from PG, child `task_goal_specs` record `source='delegation'` and `parent_authority_json`, child reservations/settlements are enforced in `ModelGateway` and `commands.py`, and `execute_tool_gateway_pipeline()` fails closed on forbidden tools, `TimeoutError`, and `UNKNOWN` receipts across retries and checkpoint resumes.
- **Privacy & Restore-Safe Erasure (`R16-11`)**: All 6 Migration `0072` tables are registered under `pg_camp_a_runtime_state` (`totalStores: 25`, `retentionSupported: false`), exported under the `camp_a_runtime_state` DSAR bucket, counted in `preview_erasure`, and verified for zero reappearance across Backup A -> Erasure -> Restore A.
- **Independent Review (`R16-15`)**: 3 independent reviewers audited all R16 changes (27 findings: 4 P0, 14 P1, 9 P2); all 27 findings are resolved and regression-tested against real PostgreSQL 15.

## 6. R17 Final Reachability & Wave 2 Integration Handoff (2026-12-12)

- **Migration Numbering Proposal**: Three concurrent Wave 2 PRs currently occupy `0072`. If CAMP-A (#184) merges first: **CAMP-A keeps `0072`**, **CAMP-G (#182) renumbers to `0073`**, and **CAMP-D (#183) renumbers to `0074`** (final numbering subject to `main` and Owner merge order). See `docs/20-agent-runtime-camp-a/r17-wave2-handoff.md`.
- **Product-Path Reachability (`R17-01`..`R17-05`)**:
  - Real DeepAgents `task(subagent_type='durable:*')` routes through `DurableSubagentMiddleware` -> `PersistentSubagentDelegationStore` -> `RuntimeWorker` -> child verification -> settlement -> parent auto-resume (deadlock-free on single worker).
  - Real DeepAgents `run_sandbox_pipeline` executes through real `ToolGateway` with `PENDING_APPROVAL` pause/restart/resume via `adapter._settle_pending`, zero duplicate side effects, and exact `canonical_json` admission verification in `ToolGateway.record_internal`.
  - `RuntimeWorker._verify_final_outcome()` queries `PostgresEvidenceAdmissionPort` (`tool_intents`, `agent.generated_artifacts` verified rows with read-only tenant RLS, test receipts, and dynamic `agent.canonical_evidence` detection).
  - `make_tools()`, `adapter.py`, `worker.py`, `build_graph()`, and `GatewayChatModel._agenerate()` resolve active tools from canonical `ToolRegistry` and enforce revocations fail-closed.
- **Independent 3-Reviewer Audit (`R17-08`)**: 3 independent reviewers audited all R17 changes (4 P0, 15 P1 found); **all 4 P0 and all 15 P1 findings are fixed and regression-tested** on real PostgreSQL 15 (`docs/20-agent-runtime-camp-a/r17-independent-review.json`, `docs/20-agent-runtime-camp-a/r17-acceptance-evidence.json`).
