# R6 & R7 — Durable Ordering, Privacy Erasure, Restore & RLS (`0064`)

- **Durable Ordering Authority**: `PostgresEventOrderingAuthority` (`agent.event_ordering_watermarks`, `agent.event_ordering_seen_keys`) enforces atomic DB revision CAS, `persistent_goals` revision/state authority check, multi-worker concurrency safety, and bounded TTL purge.
- **Privacy & DSAR Sync**: Updated `aiagent_core/privacy.py` (`implemented_tables`, DSAR streaming for `telegram_pairings` & `event_ordering_watermarks`, `erase_external_channel_and_ordering_data`) and `docs/19-production-foundation-camp-k/privacy-data-inventory.json`.
- **Verification**:
  - `test_r6_r7_durable_ordering_goal_authority_retention_privacy_erasure_and_rls_pg` PASSED on PG15 (stale goal revision rejected, out-of-order revision rejected, duplicate event key rejected, cross-tenant RLS isolation verified, legal-hold/erasure and DSAR verified).
  - `test_db_migrations.py` (12/12), `test_r16_privacy_restore_regression.py`, `test_wave4_baseline_gate_pg.py`, `test_phase6_integration.py` ALL PASSED.
