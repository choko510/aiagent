# CAMP-B Downstream Handoff (Wave 3 Integration)

Updated: `2026-12-13T09:39:20Z` (R16 Closure)
Branch: `integration/self-improving-skills-memory-closure` (Draft PR `#190`)

## 1. Migration Numbering
- Tentative migration `backend/migrations/0075_camp_b_self_improvement_hooks_recipes_plugins.up.sql` (and `.down.sql`) is ready for Wave 3 final sequence numbering alongside CAMP-C and CAMP-F migrations.
- Migrations `0001..0074` and `client/Cargo.lock` were **not** modified.
- Includes least-privilege grants + RLS policies for `aiagent_api`, `aiagent_runtime`, and `aiagent_model_gateway` (covering `agent.learning_opt_in_policies`, `agent.managed_memory_extract_approvals`, and `agent.plugin_publisher_keys`).

## 2. Shared Runtime & Domain Contracts
- `aiagent_domain.middleware_contract`: Canonical home for `MiddlewarePhase`, `MiddlewareContext`, `MiddlewareDecision`. Do not duplicate in `aiagent_api` or other service packages.
- `aiagent_runtime.agent.RunCtx.learning_context` & `RuntimeAdapter.run_segment(..., learning_context=...)`: Injects `<approved_learning_context>` strictly below `<authoritative_goal_constraints>` so Hard Constraints, System Policy, Approval, and Budget always take precedence.
- `RuntimeWorker` hooks:
  - `_build_run_middleware_chain`: restores workspace hooks via `restore_workspace_hooks` and syncs tenant-namespaced enabled plugins via `PluginRuntimeBinder.sync_workspace_plugins`.
  - `_execute_recipe_job_segment`: executes enabled recipes via `RecipeExecutor` through `MiddlewareChain` + `ToolRegistry` + live DB `RunFence`.
  - `_capture_verified_experience_post_task`: fenced on `control.finish_segment` outcome + live DB `goal_revision`/`lease_epoch`/`cancellation`/`verifier_verdict`.

## 3. Remaining Deferred P2 Items (3 of 7 from R14; 4 Fixed in R16)
- `REV-A-11`: Incremental PII redaction regexes (phone/card/PEM).
- `REV-B-12`: Explicit `asyncio.wait_for` per-step wrapper in `RecipeExecutor` + rollback TTL re-check.
- `REV-C-08`: CAMP-D `RunSessionFence` compatibility when `fence.workspace_id is None`.

## 4. Regression Tests to Preserve in Wave 3
- `backend/tests/test_camp_b_r16_product_closure_pg.py` (R16-01..R16-08 closure suite)
- `backend/tests/test_camp_b_r13_product_e2e_pg.py`
- `backend/packages/skills/tests/test_camp_b_r1_r5_self_improvement_pg.py`
- `backend/packages/skills/tests/test_camp_b_r8_r10_hooks_recipes_plugins_pg.py`
- `backend/packages/memory/tests/test_camp_b_r6_r7_memory_feedback_pg.py`
- `backend/tests/test_k2_privacy_lifecycle.py` & `backend/tests/test_db_migrations.py`


## R17 Final Wave 3 Integration Handoff
- **Verdict**: `CAMP_B_R17_CODE_ACCEPTED_PENDING_WAVE3_INTEGRATION`
- **Migration 0075**: Tentative `0075_camp_b_self_improvement_hooks_recipes_plugins.{up,down}.sql` includes `agent.run_learning_pins`, `agent.procedural_memory_extraction_executions`, and `agent.plugin_packages.{signing_key_id, signing_digest, trust_level}`. Final sequential numbering is delegated to the Wave 3 Integration Lead.
- **Privacy Inventory**: Both `docs/19-production-foundation-camp-k/privacy-data-inventory.json` and `backend/packages/core/src/aiagent_core/privacy.py` are 100% synchronized across all 15 CAMP-B tables.
- **CAMP-C Feedback Integration**: Preserved canonical `agent.feedback_learning_entries` / `feedback_tombstones` / `feedback_application_receipts` contracts without breaking CAMP-C shared schemas.
- **Deferred P2s with Named Owners**:
  1. `R17-P2-01` (Wave 3 Integration Lead): Final sequential migration numbering for tentative `0075` after branch convergence.
  2. `R17-P2-02` (CAMP-B Maintainer): Optional opt-in LLM-graded evaluation runner preserving 0 LLM calls when learning disabled.
  3. `R17-P2-03` (CAMP-B / Runtime Maintainer): Version-keyed or evicted in-memory plugin executor binding on in-place version upgrades.
