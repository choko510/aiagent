# CAMP-B R0 Baseline & Design Freeze

- **Date**: 2026-12-13 (JST)
- **Repository**: `https://github.com/choko510/aiagent-md`
- **Branch**: `integration/self-improving-skills-memory-closure`
- **Base `main` HEAD**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (Wave-3 Baseline Gate PR #187 merged on top of Wave-2 PR #186 `5ad4dd688f9aecc3e6a524d10183cc8c7145aaec`)
- **Audit Baseline (read-only)**: PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Schema Version**: `APP_SCHEMA_VERSION` bumped `74 -> 75` via `0075_camp_b_self_improvement_hooks_recipes_plugins.{up,down}.sql` (migrations `0001..0074` untouched).

## 1. Authoritative Finding & Requirement Scope

### Official Findings (11)
- `SPEC-GAP-0023` (P1): SelfImprovingSkillEngine PG persistence & production execution path (`SSK-001, SSK-002, SSK-004, SSK-005, SSK-008, SSK-009, SSK-011, PRD-023`)
- `SPEC-GAP-0024` (P1): Real Replay / Regression / Security lint evaluation (`SSK-003, SSK-006, SSK-010, SSK-014, SSK-015, PRD-023`)
- `SPEC-GAP-0025` (P1): Human review, formal Skill Lifecycle promotion, runtime reuse & rollback (`SSK-007, SSK-008, SSK-012, SSK-013, PRD-023`)
- `SPEC-GAP-0026` (P1): BoundedHookDispatcher registration, PG persistence & real runtime lifecycle (`PLG-003, PLG-005, PLG-010, PLG-012, PLG-014`)
- `SPEC-GAP-0027` (P1): Agent Recipe schema, PG persistence & DAG execution via Tool Gateway (`PLG-003, PLG-006, PLG-011, PLG-014, PRD-006`)
- `SPEC-GAP-0028` (P1): Plugin manifest/signature/quarantine/approval/enable/rollback (`PLG-001, PLG-002, PLG-004, PLG-007, PLG-008, PLG-009, PLG-013, PLG-015, PRD-023`)
- `SPEC-GAP-0029` (P1): Learned Browser Actions product reachability, re-authorization & sanitized learning (`LBA-001..005, PRD-013`) — re-evaluating CAMP-D's existing PG helpers
- `SPEC-GAP-0030` (P2): Procedural Memory real extraction caller (`AUD-RT-004.b`)
- `SPEC-GAP-0031` (P2): Mem0 background extraction `existing_entries={}` bug & managed extract human approval (`AUD-RT-002`)
- `SPEC-GAP-0032` (P2): Feedback Learning PROJECT/WATCH scope validation, DB application audit, expiry & tombstone (`AUD-RT-001, PRD-015`)
- `SPEC-GAP-0033` (P3): Orphaned synchronous `RuntimeWorker._run_post_task_memory_extraction` consolidation (`AUD-RT-004.d`)

### Transferred Requirements from CAMP-A (`downstream-handoff.md`)
- `AUD-FND-008.a`, `AUD-FND-008.b`, `AUD-FND-008.c` (Skill/Recipe Packaging & Lifecycle)
- **Total Requirements Tracked**: 46 (43 official CAMP-B + 3 transferred from CAMP-A)

## 2. Trust Boundaries & Reuse Commitments
- **No Second Runtime / Budget Ledger / Evidence Store**: Reuses CAMP-A `MiddlewareChain`/`RuntimeHookExtension`/`ExecutionPlan`/`verify_run_outcome`, CAMP-K `ToolGateway`/`ModelGateway`/`PrivacyLifecycle`, CAMP-G `CanonicalEvidenceRef`, CAMP-D `LearnedBrowserActionEngine` & `RunSessionFence`.
- **Immutable Guard Ordering**: Registered hooks have DB CHECK `priority >= 30`, strictly after mandatory guards (`run_fence=5`, `policy_guard=10`, `resource_governor=15`, `budget_guard=20`, `approval_guard=25`).
- **Migration 0075**: 12 new tenant-RLS-enforced tables + 3 additive columns on `agent.feedback_learning_entries`. All 12 tables will be registered in `aiagent_core.privacy` under `pg_camp_b_self_improvement_state` for DSAR, erasure, legal hold, retention, and backup/restore reconciliation.

## 3. Parallel Execution Plan (Max 3 Subagents)
- **Agent 1 (R1–R5)**: `aiagent_skills/self_improvement.py`, `aiagent_skills/self_improvement_eval.py`, `test_camp_b_r1_r5_self_improvement_pg.py`
- **Agent 2 (R6–R7, R11)**: `aiagent_memory/feedback_learning.py`, `aiagent_memory/managed_mem0.py`, `aiagent_gateways/memory_indexer.py`, `aiagent_browser/learned_actions.py`, PG tests
- **Agent 3 (R8–R10)**: `aiagent_skills/hooks_lifecycle.py`, `aiagent_skills/recipes.py`, `aiagent_skills/plugin_lifecycle.py`, `test_camp_b_r8_r10_hooks_recipes_plugins_pg.py`
- **Orchestrator**: Shared `worker.py`, `privacy.py`, API routes (`skills.py`, `completion_routes.py`, `marketplace_routes.py`, `app.py`), Rust UI minimal wiring (R12), real E2E & core-2g benchmark (R13), 3 independent reviewers (R14), final closure & Draft PR (R15).


## R16 Remediation Baseline Addendum (2026-12-13T09:39:20Z)

- **Reviewed HEAD**: `15c4b923d4dac10e93f43c0e38803715c0abefc7` (Draft PR `#190`, branch `integration/self-improving-skills-memory-closure`)
- **Remediated Findings**: `B-01` through `B-11` across stages `R16-01`..`R16-09`
- **Hard Constraints Preserved**:
  - Migrations `0001..0074` and `client/Cargo.lock` untouched; tentative Migration `0075` final numbering deferred to Wave 3 integration.
  - PR `#174` (`8dacdc11a69049af098524333dccd3bba6a4b715`) read-only; PR `#190` maintained in Draft; zero direct pushes/merges to `main`.
  - Zero new resident services, models, or extra dependencies; **0 extra LLM calls** when learning is disabled; `core-2g` budget preserved.


## R17 Baseline Anchor
- Reviewed HEAD before R17: `a7bb74f9509a15b530c00f9781da8a2c13111426` (PR `#190` Draft, branch `integration/self-improving-skills-memory-closure`)
- Preserved immutable constraints: Migrations `0001..0074`, `client/Cargo.lock`, tentative Migration `0075`, 0 new resident services/models/dependencies, 0 extra LLM calls when learning disabled.
