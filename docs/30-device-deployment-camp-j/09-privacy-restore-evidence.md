# CAMP-J — Privacy, RLS, Tombstone & Restore Compatibility Evidence

- **RLS & Tenant Isolation**: `agent.device_task_handoffs` (migration `0078`) enables `ROW LEVEL SECURITY` with `FORCE ROW LEVEL SECURITY` and tenant-scoped policy matching `agent.device_identities`.
- **Privacy Data Inventory & Erasure Registry**:
  - Registered `agent.device_task_handoffs` in `backend/packages/core/src/aiagent_core/privacy.py` and `docs/19-production-foundation-camp-k/privacy-data-inventory.json`.
- **Verification**:
  - `backend/tests/test_db_migrations.py` + `backend/tests/test_r16_privacy_restore_regression.py`: **20/20 PASSED** against PG15 at schema v78 (covering up/down migration round-trip, RLS enforcement, backup/restore quarantine, and privacy erasure ledger consistency).
