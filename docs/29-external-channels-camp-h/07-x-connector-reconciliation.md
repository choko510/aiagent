# R4 — Existing X Connector 2.0 Reconciliation (`0004`, `0053`, `0058`)

- **No Second X Connector**: Reconciled merged PR `#172` (`41e8dd577b4d3b40d69c5c318bf35d24c4fb278c`) in place (`aiagent_connectors/x_v2/*`, `aiagent_event_ingestion/x_v2_monitor.py`, `x_v2_pg_store.py`).
- **Reconciliation Changes**:
  - Added `quota_port` CAMP-F hook and fail-closed `write_scope_granted=True` read-only compliance rejection (`XErrorCode.BLOCKED_POLICY`) in `XAutonomousMonitorService.poll_once`.
  - Wired canonical `root_run_id` (`x-mon:<subscription_id>:g<generation>`) in `EventWorkerSupervisor._poll_x_monitors_for_tenant`.
- **Verification**: `test_r4_x_connector_reconciliation_quota_readonly_and_pause_fence_pg` PASSED on PG15 + 50/50 package tests in `event_ingestion`, `intelligence`, and `test_x_v2_r10_fault_injection.py` PASSED.
- **Status**: `0004`, `0053`, `0058` marked `EQUIVALENT_VERIFIED_WITH_EXTERNAL_GATES` (live X credentials/accounts remain external).
