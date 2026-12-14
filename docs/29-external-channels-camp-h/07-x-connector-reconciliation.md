# R4 / R8-07 — Existing X Connector 2.0 Reconciliation (`0004`, `0053`, `0058`)

- **No Second X Connector**: Reconciled merged PR `#172` (`41e8dd577b4d3b40d69c5c318bf35d24c4fb278c`) in place (`aiagent_connectors/x_v2/*`, `aiagent_event_ingestion/x_v2_monitor.py`, `x_v2_pg_store.py`).
- **R8-07 Reconciliation Closure**:
  - Wired `CampFQuotaPort` in `aiagent_connectors/x_v2/composition.py` and `XAutonomousMonitorService` (`x_v2_monitor.py`) alongside read-only fail-closed rejection (`write_scope_granted=True` -> `XErrorCode.BLOCKED_POLICY`).
  - Canonical `root_run_id` (`x-mon:<subscription_id>:g<generation>`) enforced in `EventWorkerSupervisor._poll_x_monitors_for_tenant`.
  - Pause/stop/revocation generation fencing verified; zero password/cookie collection.
- **Verification**: `test_r4_x_connector_reconciliation_quota_readonly_and_pause_fence_pg` and `event_ingestion` + `intelligence` + `x_v2` package tests (50/50) PASSED on PG15.
- **Status**: `0004`, `0053`, `0058` classified as `FIXTURE_VERIFIED` (live X API/account credentials remain external gates).

## R9-04 Quota Billing Tier & Zero-Cost Commercial Guard
- `CampFQuotaPort` assigns `billing_tier="commercial"` with positive per-call cost to `official_x_api` (`5_000` micro-USD) and `x_research` (`2_500` micro-USD); `twifork`/`twscrape` remain explicitly free (`0` micro-USD).
- Production `CampFQuotaPort.policy_for()` raises `QuotaPolicyError("UNKNOWN_QUOTA_PROVIDER_POLICY")` for unknown providers (no silent free fallback), and `reserve_operation()` rejects `cost_micro_usd <= 0` on commercial providers unless explicitly listed in `EXPLICIT_FREE_OPERATIONS`.
- Verified on PG15 in `test_r9_04_canonical_oauth_single_flight_vault_rotation_and_quota_fail_closed_pg`.
