# R7 Product Audit Report — Automation, Persistent Goals & Autonomous Discovery

- **Domain**: `R7-automation-discovery`
- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope**: Scheduler, Persistent Goal, Heartbeat, Endless Run Campaign, Watch, Notification Outbox, Notification Intelligence, Opportunity Radar, Entity Resolution, Trend Fusion, Decision Risk, Source Reliability, Change Intelligence, Event-driven Agent, External Event Ingestion, and Open PR #172 (`/tmp/pr172_detail.json`).

## Executive Summary

| Severity | Count | Finding IDs |
| --- | --- | --- |
| P0 | 0 | — |
| P1 | 7 | `SPEC-GAP-R7-001` .. `SPEC-GAP-R7-007` (`SPEC-GAP-R7-004` is `IN_OPEN_PR` via PR #172) |
| P2 | 3 | `SPEC-GAP-R7-008` .. `SPEC-GAP-R7-010` |
| P3 | 0 | — |

## Mandatory Deep Check Verdicts

### 1. Persistent Goal End-to-End Lifecycle
- **Verified**: User-configured Persistent Goals (`POST /v1/goals` in `completion_routes.py:248-340`) automatically launch canonical Tasks via `Scheduler._tick_persistent_goals` (`scheduler.py:218-315` -> `relay_main.py:135`), prevent overlapping runs via `active_task_id IS NULL` + `FOR UPDATE SKIP LOCKED`, pause in `sleeping_budget` when budget is exhausted, and recover/settle actual spend after restarts via `RuntimeWorker._settle_persistent_goal_verified` and `reconcile_pending_goal_settlements` (`worker.py:480-770`).
- **Broken (`SPEC-GAP-R7-002`, P1)**: `Scheduler._tick_persistent_goals` blindly dispatches a full LLM Task with the static `objective` prompt on every `next_eval_at` interval (default 60s) with **zero LLM-free idle-heartbeat fingerprint check** (`GOL-001`), **zero logical event deduplication** (`GOL-007`), **zero consecutive-failure auto-pause** (`GOL-010`), **zero next-action planning from prior cycle outputs**, and **zero feedback reflection**. Both `PostgresPersistentGoalStore.evaluate_and_dispatch` (`persistent_goal.py:400-529`) and `DeterministicHeartbeatLoop` (`persistent_goal.py:124-228`) have zero production callers.
- **Endless Run Campaigns (`SPEC-GAP-R7-006`, P1)**: `POST /v1/campaigns` (`app.py:2380`) dispatches Cycle 1 only; `CampaignController.admit_cycle`, `complete_cycle`, `record_effect`, `pause_quota`, and `resume_quota` (`campaign.py:572-938`) have zero production callers, so Campaigns stall permanently after Cycle 1.

### 2. Opportunity Radar (Pre-Fetched Analysis vs. Autonomous Discovery)
- **Broken (`SPEC-GAP-R7-001`, P1)**: The required autonomous loop (`Persistent Goal -> Discovery Plan -> Authorized Search -> Authorized Fetch -> Candidate Discovery -> Verification -> Ranking -> Coverage Evaluation -> Next Discovery Plan`) **does not exist in production**.
- `SearchFetchRadarAdapter` (`opportunity_radar.py:103-142`) performs **zero search, zero HTTP fetch, and zero re-discovery** — it only reads caller-supplied in-memory dicts (`records_by_slot_query`, `search_payloads`, `fetch_payloads`). Both `POST /v1/intelligence/radar/plan` (`intelligence_routes.py:291-295`) and `IntelligenceToolExecutor` (`intelligence_executor.py:171`) pass only pre-supplied inputs.
- `IntelligenceService.discovery_planner = AutonomousDiscoveryPlanner()` (`service.py:56`) is **initialized-only dead wiring** with zero production calls.
- `IntelligenceService.run_radar` (`service.py:816-820`) invokes in-memory `EventOrderingGuard.accept()` but discards its boolean return value (`SPEC-GAP-R7-010`, P2).

### 3. Event Worker, Connector Pollers, Production Availability & E2E
- **Production Hard-Off (`SPEC-GAP-R7-003`, P1)**: `relay_main.py:43` (`if prof != "production":`), `event_ingestion_availability_decision` (`contracts.py:98-112`, explicitly discarding `allow_production`), `watch_auto_dispatch_availability_decision` (`watch_runner.py:63-75`), `change_intelligence_availability_decision` (`change_routes.py:32-38`), and `app.py:640-659` (`NotificationDeliveryWorker` auto-loop) are all **permanently unreachable in `production`** — no config or env flag can enable them.
- **Connector Pollers & Clients (`SPEC-GAP-R7-004` `IN_OPEN_PR`, `SPEC-GAP-R7-005` `ON_MAIN`, both P1)**: Every `EventWorkerSupervisor` composition root (`app.py:624,634`, `relay_main.py:77`) omits `connector_pollers`, so `self.connector_pollers` is always `{}` and `_poll_connectors_for_tenant` (`service_worker.py:255`) immediately returns. Neither `XReadClient` nor `GmailReadClient` has a concrete client or credential-vault retrieval on `main`. Open PR #172 (`/tmp/pr172_detail.json`, status `X_CONNECTOR_BLOCKED_INTERNAL_INTEGRATION`) implements X monitoring (`x_v2_monitor.py`, `x_v2_pg_store.py`, plus `service_worker.py` and `relay_main.py` wiring) and is classified `IN_OPEN_PR`; Gmail polling remains absent even in PR #172.
- **Cursor Persistence & Stop Fence (Verified in Non-Prod)**: `PostgresEventIngestionStore.update_cursor_state` (`store.py:1376-1405`) persists `cursor_json` in PostgreSQL, and `settle_receipt_tx` (`store.py:1695-1714`) transactionally blocks Task creation when `sub.status != 'enabled'` or `sub.generation` mismatches.
- **External Event -> Task -> Notification E2E (`SPEC-GAP-R7-007`, P1)**: Broken — `settle_receipt_tx` (`store.py:1817`) dispatches a Task, but neither `EventIngestionWorker` nor `RuntimeWorker._finish` (`worker.py:772-818`) enqueues a notification on Task completion.

## Additional Findings (P2)
- **`SPEC-GAP-R7-008` (P2)**: `agent.schedules` (`create_schedule`, `Scheduler.disable`) has zero HTTP API routes in `backend/packages/api/`, making standalone cron/one-shot schedules `TEST_ONLY` from a user perspective despite `Scheduler.tick()` running in `relay_main.py:135`.
- **`SPEC-GAP-R7-009` (P2)**: `PostgresNotificationDigestStore.flush_pending_digest` (`notification_intelligence.py:208-221`) has zero production callers, stranding `DEFER_DIGEST` rows in `agent.notification_digest_queue` forever, while Watch/Change/API senders (`change_store.py:904`, `app.py:2814,3034`) bypass `NotificationIntelligenceEngine`.
- **`SPEC-GAP-R7-010` (P2)**: `IntelligenceService.run_radar` (`service.py:816-820`) ignores the boolean return value of in-memory `EventOrderingGuard.accept()`.

## Verified Implementations
1. **Transactional Outbox Relay & Scheduler Engine** (`relay_main.py:100,135-137`, `scheduler.py:41-216`, PostgreSQL-verified in `test_queue_outbox_scheduler.py`).
2. **Persistent Goal CRUD, Automated Dispatch, Budget Sleep & Cost Settlement/Recovery** (`completion_routes.py:248-340`, `scheduler.py:218-315`, `worker.py:480-770`, PostgreSQL-verified in `test_r4_real_mem0_and_goal_closure_pg.py` & `test_r6_memory_and_autonomy_pg.py`).
3. **Notification Bindings (AES-GCM), Consent Validation, Transactional Outbox & Attempt Ledger** (`notifications.py:98-1793`, `app.py:2870-3180`, except production auto-worker hard-off).
4. **Entity Resolution, Source Reliability, Trend Fusion & Decision Risk Engine** (`intelligence_routes.py:175-248`, `intelligence_executor.py`, `PostgresIntelligenceStore`, verified for caller-supplied/resolved records).
5. **Event Ingestion Webhook Ingress, HMAC Verification, Stop Fence & Cursor Persistence (Non-Prod)** (`event_routes.py`, `hmac_verify.py`, `store.py:1376-1405,1651-1866`).
6. **Watch Lifecycle CRUD & Change Intelligence Typed Diffing (Non-Prod / Manual Evaluation)** (`app.py:2198,2450-2850`, `change_routes.py`, `change_store.py`).

## Test Integrity Notes
- `backend/packages/automation/tests/test_wave3_autonomy_completion.py` (`UNIT_ONLY_UNWIRED_MODULES`): Claims to be Wave 3 Gate integration tests (BE-16..22) but tests only unwired in-memory classes (`DeterministicHeartbeatLoop`, `AutonomousDiscoveryPlanner`, `EventOrderingGuard`, `NotificationIntelligenceEngine`).
- `backend/packages/intelligence/tests/test_decision_risk_and_radar.py` (`PRE_FETCHED_ADAPTER_ONLY`): Exercises `SearchFetchRadarAdapter` only with pre-populated in-memory dicts.
- `backend/tests/test_watch_event_live_pg.py` (`NON_PROD_PROFILE_OVERRIDE`): Forces `AIAGENT_PROFILE='test'` to bypass production hard-offs and does not test Event -> Task -> Notification E2E or real connector polling.
- `backend/packages/event_ingestion/tests/test_service_worker.py` (`EMPTY_CONNECTOR_POLLERS`): Never passes `connector_pollers` to `EventWorkerSupervisor`.
