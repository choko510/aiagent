# CAMP-B Downstream Handoff (Wave 3 Integration)

- **Source Campaign**: CAMP-B (`integration/self-improving-skills-memory-closure`)
- **Base `main`**: `f7918f5f21ed9430e8892f77b889916c1a81e276`
- **Tentative Migration Number**: `0075_camp_b_self_improvement_hooks_recipes_plugins.{up,down}.sql` (`APP_SCHEMA_VERSION = 75`)

## 1. Handoff to Wave-3 Integration Coordinator
- **Migration numbering**: CAMP-B uses tentative migration `0075`. When integrating parallel CAMP-C (`0076`) and CAMP-F (`0077`), keep sequential numbering without gaps and synchronize `APP_SCHEMA_VERSION` in `backend/packages/core/src/aiagent_core/migrate.py` plus assertions in:
  - `backend/tests/test_combined_pg.py`
  - `backend/tests/test_camp_g_evidence_ocr_ingestion.py`
  - `backend/tests/test_r16_privacy_restore_regression.py`
  - `backend/tests/test_wave2_unified_product_e2e_pg.py`
- **Privacy Inventory**: `docs/19-production-foundation-camp-k/privacy-data-inventory.json` (`totalStores: 26`) now includes `pg_camp_b_self_improvement_state` (11 erasable tables) and `agent.feedback_tombstones` in `pg_privacy_erasure_tombstones`.

## 2. Handoff to CAMP-C (Persistent Goals & Watch Automation — Feedback Consumer)
- **Authoritative Port**: `PostgresFeedbackLearningStore.resolve_effective_feedback(...)` in `backend/packages/memory/src/aiagent_memory/feedback_learning.py`.
  - Validates `PROJECT` (`agent.dev_projects` / `agent.persistent_goals`) and `WATCH` (`agent.automation_watches` / `agent.persistent_goals`) scope existence and tenant/owner ownership.
  - Excludes inactive, expired (`expires_at <= now()`), revoked (`revoked_at IS NOT NULL`), tombstoned (`agent.feedback_tombstones`), and `hard_constraints` keys.
  - Atomically records durable audit rows in `agent.feedback_application_receipts` (`consumer_kind`, `consumer_id`, `applied_entry_ids`, `applied_at`).
- **API Inspection**: `GET /v1/feedback-learning/receipts` and `POST /v1/feedback-learning/erase`.

## 3. Handoff to CAMP-I (Marketplace & Minimal Rust Client UI)
- **Backend REST API**: Mounted in `backend/packages/api/src/aiagent_api/app.py` via `build_camp_b_router(...)` (`backend/packages/api/src/aiagent_api/camp_b_routes.py`).
  - All mutating approval routes enforce server-derived human/operator authority and require caller-supplied `expected_digest` (64-hex SHA-256).
  - Plugin quarantine (`POST /v1/extensions/plugins/quarantine`) verifies signatures and archives server-side via `PluginSecurityScanner`; unsigned packages cannot leave quarantine, and submitters cannot self-approve.
- **Rust Client Routes**: 10 typed route constants added in `client/crates/client-transport/src/routes.rs` (42/42 `client-transport` tests passing, `client/Cargo.lock` untouched).

## 4. Handoff to CAMP-E (Evaluated Skills & Agent Harness)
- **Evaluated Skill Contract**: `PostgresSelfImprovementStore.promote_to_skill_lifecycle(...)` writes directly into the canonical Skill Lifecycle tables (`agent.skill_releases`, `agent.skill_installations`, `agent.skill_approvals`, `agent.skill_audit_events`), binding `(release_id, content_digest, eval_code_digest, eval_data_digest, policy_revision)` into `binding_digest`.
- **Runtime Selection**: `RuntimeWorker.resolve_runtime_learning_context(...)` selects only `enabled` and non-revoked skills when `auto_reuse_enabled=True` without overriding hard goal constraints.
