# R0 — CAMP-C Architecture & State Rebaseline

- **Campaign**: Wave 3 / CAMP-C — Autonomous Discovery, Persistent Goals & Endless Run Product Closure
- **Branch**: `integration/autonomous-discovery-persistent-goals-closure`
- **Base Commit (`main`)**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (PR #187 `hotfix/wave3-baseline-ci-gate` merged on top of Wave-2 PR #186 `5ad4dd688f9aecc3e6a524d10183cc8c7145aaec`)
- **Audit Baseline (read-only)**: PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715` (`docs/18-specification-product-audit/`)
- **Schema Baseline**: `APP_SCHEMA_VERSION = 74` (migrations `0001..0074` immutable). Provisional Wave-3 CAMP-C migration: `0075_camp_c_autonomy_closure.{up,down}.sql` (`APP_SCHEMA_VERSION = 75`; final Wave-3 integration candidate `0076`).

## 1. Target Findings (5) & Re-extracted Requirements

| Finding ID | Severity | Domain | Target Scope | Primary Requirement IDs |
| --- | --- | --- | --- | --- |
| `SPEC-GAP-0055` | P1 | `R7-automation-discovery` | Opportunity Radar live discovery loop, Search/Fetch adapter, Coverage & Next Plan | `RAD-001`, `RAD-002`, `RAD-003`, `RAD-004`, `RAD-011`, `RAD-014`, `RAD-015`, `PRD-012` |
| `SPEC-GAP-0056` | P1 | `R7-automation-discovery` | Persistent Goal LLM-free heartbeat, next-action planning, feedback reflection, failure auto-pause | `GOL-001`, `GOL-003`, `GOL-007`, `GOL-010`, `GOL-011`, `PRD-001` |
| `SPEC-GAP-0060` | P1 | `R7-automation-discovery` | Endless Run multi-cycle progression beyond Cycle 1, effect reconciliation, `QUOTA_WAIT` | `AUD-AUT-001`, `AUD-AUT-002`, `AUD-AUT-003`, `AUD-AUT-004`, `PRD-005`, `PRD-036` |
| `SPEC-GAP-0062` | P2 | `R7-automation-discovery` | Recurring Schedule HTTP API (`/v1/schedules`) and user controls | `SCH-001`, `SCH-002`, `SCH-008`, `PRD-009` |
| `SPEC-GAP-0063` | P2 | `R7-automation-discovery` | Notification Intelligence durable digest flush & unified notification routing | `NIR-001`, `NIR-004`, `NIR-008`, `NIR-009`, `NIR-012`, `PRD-010` |

### Re-extraction from CAMP-K Handoff (`unconfirmed-requirement-closure.json`)
CAMP-K's out-of-scope handoff labeled `12-intelligence` (68) as CAMP-C and `07-automation` (50) + `13-event-ingestion` (29) as CAMP-H. Per Wave-3 rules, we re-extract by canonical requirement prefix and ownership:
- **CAMP-C Owned**: `RAD-*` (10), `GOL-*` (9), `SCH-*` (18), `AUD-AUT-*` (2), `NIR-*` (12), plus the 6 `PRD-*` requirements linked to the 5 findings.
- **Reused Existing Intelligence Engines** (verified in `aiagent_intelligence` and integrated into CAMP-C Radar): `RISK-*` (12), `ER-*` (13), `SRC-*` (15), `TRND-*` (16), `AUD-INT-*` (2).
- **Transferred / Owned by CAMP-H** (recorded ID-by-ID in `requirement-closure-ledger.json`): `OBS-*` (8), `WAT-*` (13), `CHG-*` (10), `EDA-*` (4), `AUD-EVT-*` (3). CAMP-C provides authorized wake/dedup/notification ports only and does not duplicate external Telegram/Gmail/X pollers.

## 2. Existing Implementation & Composition Root Inventory

- **Persistent Goals**: `backend/packages/automation/src/aiagent_automation/persistent_goal.py` (613 LOC) defines `PostgresPersistentGoalStore.evaluate_and_dispatch` (unused in prod) and `DeterministicHeartbeatLoop` (unit-test only). `backend/packages/core/src/aiagent_core/scheduler.py` (324 LOC) `_tick_persistent_goals` blindly calls `create_task_tx` every `next_eval_at` with static objective text. `RuntimeWorker._settle_bound_persistent_goal` and `reconcile_pending_goal_settlements` in `worker.py:966-1022` already perform DB-verified cost settlement.
- **Opportunity Radar**: `backend/packages/intelligence/src/aiagent_intelligence/opportunity_radar.py` (550 LOC) has `SearchFetchRadarAdapter` (dict-only, zero live I/O) and `execute_discovery_plan` (real entity resolution, decision risk, coverage ratio). `autonomous_radar.py` (88 LOC) defines `AutonomousDiscoveryPlanner`, bound as unused `self.discovery_planner` on `IntelligenceService`.
- **Endless Run Campaigns**: `backend/packages/automation/src/aiagent_automation/campaign.py` (1034 LOC) and `pg_store.py` (245 LOC) implement `CampaignController`, `PostgresCampaignStore`, `PostgresQueueDispatch`. `app.py:2418-2647` exposes `/v1/campaigns` CRUD/pause/resume/stop/steer/SSE and dispatches Cycle 1 only. Neither `RuntimeWorker._finish` nor `relay_main.py` settles completed cycles or resumes `QUOTA_WAIT`.
- **Recurring Schedules**: `scheduler.py:91,317` implements `create_schedule`, `Scheduler.tick`, `Scheduler.disable` over `agent.schedules` & `agent.schedule_occurrences` with `FOR UPDATE SKIP LOCKED`, IANA TZ, DST, and catch-up policies. Zero HTTP endpoints exist in `backend/packages/api/`.
- **Notification Intelligence**: `backend/packages/event_ingestion/src/aiagent_event_ingestion/notification_intelligence.py` (221 LOC) implements `NotificationIntelligenceEngine` (integer `local_hour`, no IANA TZ) and `PostgresNotificationDigestStore.flush_pending_digest` (zero production callers). `change_store.py:904` bypasses `NotificationIntelligenceEngine`.

## 3. Ownership & Non-Duplication Boundaries

- **Single Canonical Primitives**: Reuse `agent.schedules`, `agent.persistent_goals`, `agent.automation_campaigns`, `agent.notification_digest_queue`, `agent.notification_outbox`, `agent.cost_usage_records`, `aiagent_runtime.worker.RuntimeWorker`, `aiagent_core.relay_main`, and `aiagent_core.privacy`. Zero second runtime, second budget ledger, or second evidence store.
- **Internal Parallel Dependencies**:
  - **CAMP-B (Feedback Port)**: Read active scoped preferences from `agent.feedback_learning_entries` via a typed `FeedbackPort` contract (verified with PG fixtures; documented as `INTERNAL_DEPENDENCY_PENDING` for full CAMP-B promotion loop).
  - **CAMP-F (Connector Read Providers)**: Invoke commerce/travel read providers through `ToolGateway` / `ConnectorRegistry` contract without duplicating merchant API clients inside CAMP-C.
  - **CAMP-H (External Events & Delivery)**: Provide authorized event wake envelope + dedup key contract and unified notification port; do not implement Telegram/Gmail/X pollers.

## R16 Closure Baseline
- **Reviewed Pre-R16 HEAD**: `8cc992a7ac335892056acb00e6ed8b360d0402fd`
- **PR #189**: Draft (`integration/autonomous-discovery-persistent-goals-closure`)
- **Base `main` SHA**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (Schema v74, migrations `0001..0074` immutable)
- **Provisional Migration**: `0075_camp_c_autonomy_closure` (renumbering to `0076` deferred to Wave-3 Integration owner)
- **Scope**: Remediate independent-review findings `C-01`..`C-12` across `R16-01`..`R16-09` with 0 unresolved P0/P1.
- **Updated At**: `2026-12-13T09:54:02Z`
