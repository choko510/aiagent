# CAMP-C / R16 Downstream Handoff (Wave 3 Integration)

- **Campaign**: CAMP-C — Autonomous Discovery, Persistent Goals, Endless Run, Schedules & Unified Notifications
- **Closure Revision**: R16 (remediation of independent-review findings C-01..C-12)
- **Draft PR**: [#189](https://github.com/choko510/aiagent-md/pull/189)
- **Branch**: `integration/autonomous-discovery-persistent-goals-closure`
- **Base `main` SHA**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (Schema v74)
- **Pre-R16 Reviewed HEAD**: `8cc992a7ac335892056acb00e6ed8b360d0402fd`
- **Verdict**: `CAMP_C_R16_CODE_ACCEPTED_PENDING_WAVE3_INTEGRATION`

## 1. Provisional Migration Handoff (`0075` -> `0076`)

- `backend/migrations/0075_camp_c_autonomy_closure.up.sql` and `backend/migrations/0075_camp_c_autonomy_closure.down.sql` remain **provisional** on branch `integration/autonomous-discovery-persistent-goals-closure` (migrations `0001..0074` are untouched).
- **Wave 3 Integration Owner action**:
  1. Renumber `0075_camp_c_autonomy_closure.{up,down}.sql` to `0076_camp_c_autonomy_closure.{up,down}.sql` (or the next free sequence after CAMP-A/B/F migrations merge to `main`).
  2. Bump `APP_SCHEMA_VERSION` accordingly in Wave 3 integration.
  3. Preserve the `SECURITY DEFINER` function `agent.check_memory_consent_active(text, text, text)` and its `GRANT EXECUTE` to `aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops` (plus matching `REVOKE` and `DROP FUNCTION` in `.down.sql`), which enforces BE-P1-3 `aiagent_relay` isolation without granting direct `SELECT` on `agent.memory_consents`.
  4. Verify upgrade + downgrade (`up` -> `down` -> `up`) on both PG15 and PG16 after renumbering.

## 2. Shared Authority & Cross-Campaign Contract Boundaries

| External Campaign | Shared Authority / Contract | Current Status in PR #189 | Wave 3 Integration Action |
|---|---|---|---|
| **CAMP-A** | RunFence (`run_fence_token`), Admission / Approval Guard, Budget Reservation (`create_task_tx` cycle cost cap & ledger) | Reused directly; `BEFORE_TOOL` / `BEFORE_MODEL` / `PRE_FINALIZATION` fail-closed guards enforced in `worker.py` & `pg_store.py`. | Reconcile shared `RunFence` validation helpers if CAMP-A introduces a centralized fence verifier package; do not duplicate fence state tables. |
| **CAMP-B** | Feedback Store (`agent.feedback_entries` + `agent.memory_consents` with PROJECT / WATCH / WORKSPACE / USER precedence, TTL expiry, tombstone, consent check) | `INTERNAL_DEPENDENCY_PENDING` — CAMP-C reads the canonical CAMP-B schema when present and computes deterministic normalized effective-feedback SHA-256 digests for Heartbeat fingerprinting, with hard goal constraints taking strict precedence over feedback. | Once CAMP-B merges its canonical feedback store API/migrations, verify table/column alignment (`scope_type`, `scope_id`, `expires_at`, `tombstoned_at`, `consent_revoked_at`) and run `test_camp_c_goals_and_schedules_pg.py` feedback precedence & TTL tests against the merged schema. |
| **CAMP-F** | Connector Quota Authority (`radar_budget_ledger` durable reserve/settle/release + connector quota handoff) | `INTERNAL_DEPENDENCY_PENDING` — CAMP-C persists radar search/fetch/connector spend and retries durably in PG (`radar_budget_ledger`) and retains unknown-outcome spend safely without duplicating a separate connector quota subsystem. | Wire CAMP-F's merged connector quota authority into `ProductionRadarAdapter` / `AutonomousRadarService` hook without re-introducing in-memory-only counters. |
| **BE-P1-3** | `aiagent_relay` notification isolation & `SECURITY DEFINER` boundary | Preserved. Relay operates strictly through `SECURITY DEFINER` helpers (`agent.check_memory_consent_active`, digest queue flush, and outbox enqueue). | Maintain least-privilege grants during Wave 3 migration merge. |
| **PR #174** | Read-only reference | Untouched (read-only). | No action needed. |

## 3. Distinction: External Gates vs. Internal Dependencies

- **`IMPLEMENTED_WITH_EXTERNAL_GATE`**:
  - Live external search providers (e.g., Brave/Tavily/Google API keys) and external push/email/Slack delivery credentials are gated by production environment secrets. When credentials are absent, `/v1/intelligence/radar/*` cleanly returns `503` (distinguishing missing production credentials from unwired internal composition, which is now wired by default in `create_app()`).
- **`INTERNAL_DEPENDENCY_PENDING`**:
  - CAMP-B canonical Feedback Store full merge (contract and PG tests handed off in `backend/tests/test_camp_c_goals_and_schedules_pg.py`).
  - CAMP-F Connector Quota Authority full merge (durable PG budget ledger and reservation hooks ready in `backend/packages/intelligence/src/aiagent_intelligence/{store.py,opportunity_radar.py,autonomous_radar.py}`).
  - Wave 3 migration renumbering (`0075` -> `0076`).

## 4. Rust Product UI & Client Constraints

- `client/Cargo.lock` is **unmodified**.
- React is **not** reintroduced (pure Rust/egui across `client-transport`, `client-view-model`, `client-render-egui`, `client-app-desktop`, `client-app-web`).
- Endless Run remains **default-off** in both backend and Rust UI.
- `AutonomyPanel` is wired end-to-end into both Desktop (`product_bridge.rs`, `state.rs`) and Web (`client-app-web/src/lib.rs`) with 409 `RevisionConflict` automatic tab-scoped refetch.
