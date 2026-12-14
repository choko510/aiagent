# R5 / R8-06 — Event -> Task -> Notification Atomic Closure (`0061`)

- **Unified Path (No Parallel Ledger)**:
  1. `EventIngestionService` + `EventWorkerSupervisor` persist `event_dispatch_receipts` with subscription provenance (`subscription_id`, `subscription_generation`, `notification_binding_id`, `notification_policy_json`).
  2. All terminal branches of `RuntimeWorker._finish` (`SUCCEEDED`, `FAILED`, `PARTIAL`, `CANCELLED`, `BUDGET_EXHAUSTED`) invoke `notify_event_task_terminal`.
  3. `notify_event_task_terminal` acquires `FOR UPDATE OF d` on `event_dispatch_receipts`, validates subscription generation and `restore_incarnation`, minimizes/redacts secrets and emails via `_minimize_external_notification_summary`, stamps `terminal_notified_at` / `terminal_status` / `terminal_notification_intent_id` atomically, and routes via CAMP-C `route_notification_tx` into `notification_intents` / `notification_digest_queue`.
  4. `reconcile_unnotified_event_tasks` recovers missed notifications after worker crashes without violating BE-P1-3 by calling narrow `SECURITY DEFINER` function `agent.list_unnotified_terminal_event_tasks(p_limit)`.
  5. `NotificationDeliveryWorker` claims and delivers via HTTP POST with idempotency, quiet-hours (`Asia/Tokyo`) deferral for `DIGEST_UPDATE`, non-suppression of `REQUIRED_ALERT`/`ACTION_APPROVAL`, and `DELIVERY_UNKNOWN` handling.
- **Verification**: `test_r5_event_task_notification_e2e_quiet_hours_and_dedup_pg` and `test_r8_06_terminal_notification_atomic_reconcile_and_redaction_pg` PASSED on PG15.

## R9-02 Notification Commit Fence
- Added `pg_advisory_xact_lock(hashtext('event_sub:' || tenant_id || ':' || subscription_id))` commit fence in `update_subscription`, `transition_subscription_status`, and `notify_event_task_terminal` (BE-P1-3 safe, zero extra DB grants).
- `notify_event_task_terminal` rejects any `subscription.status != 'enabled'` and verifies explicit `notification_binding_id` via `agent.verify_notification_binding_for_enqueue(...)` without falling back to another binding when revoked.
- Verified on PG15 in `test_r9_02_poll_lease_db_clock_same_tx_ingress_and_notification_commit_fence_pg`.
