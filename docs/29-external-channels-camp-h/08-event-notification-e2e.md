# R5 — Event -> Task -> Notification E2E (`0061`)

- **Unified Path (No Parallel Ledger)**:
  1. `EventIngestionService` + `EventWorkerSupervisor` ingest and dispatch event-triggered task with provenance (`event_dispatch_receipts`) and subscription `notification_binding_id` + `notification_policy_json`.
  2. `RuntimeWorker._finish` invokes `notify_event_task_terminal` on terminal task completion (`SUCCEEDED`, `FAILED`, `PARTIAL`, `CANCELLED`, `BUDGET_EXHAUSTED`).
  3. `notify_event_task_terminal` routes atomically through CAMP-C `route_notification_tx` into `notification_intents` / `notification_digest_queue` using narrow `SECURITY DEFINER` helpers granted to `aiagent_runtime`.
  4. `NotificationDeliveryWorker` (auto-worker opt-in in production via `notification_auto_worker_availability_decision`) claims and delivers via HTTP POST with idempotency and `DELIVERY_UNKNOWN` handling.
- **Verification**: `test_r5_event_task_notification_e2e_quiet_hours_and_dedup_pg` PASSED on PG15 (verified actual HTTP POST delivery to local fixture, duplicate terminal call dedup, `Asia/Tokyo` quiet hours deferral of `DIGEST_UPDATE`, and non-suppression of `REQUIRED_ALERT`).
