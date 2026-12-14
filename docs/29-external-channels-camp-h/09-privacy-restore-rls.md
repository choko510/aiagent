# R6 / R8-08 / R8-09 — Durable Ordering, Privacy Erasure, Restore & RLS (`0064`)

- **Durable Ordering Authority (R8-08)**:
  - `PostgresEventOrderingAuthority` (`agent.event_ordering_watermarks`, `agent.event_ordering_seen_keys`) enforces atomic DB revision CAS, `persistent_goals` revision + `PAUSED`/`TERMINAL` authority checks, `restore_incarnation` fencing, and same-revision distinct event acceptance.
  - Durable event lifecycle (`CLAIMED`, `IN_FLIGHT`, `SUCCEEDED`, `RETRYABLE_FAILURE`, `UNKNOWN`) allows safe retry only from `RETRYABLE_FAILURE` while blocking duplicates of `SUCCEEDED`/`IN_FLIGHT`/`UNKNOWN`.
  - `purge_expired()` removes expired seen keys while preserving ordering watermarks.
  - Automatically wired into `AutonomousDiscoveryLoop` when backed by `PostgresDiscoveryFrontierStore`.
- **Privacy, DSAR & RLS (R8-09)**:
  - `aiagent_core/privacy.py` covers all 10 CAMP-H tables in `PRIVACY_DATA_INVENTORY`, DSAR export, and `erase_external_channel_and_ordering_data`.
  - `docs/19-production-foundation-camp-k/privacy-data-inventory.json` intentionally left untouched per R8 constraint not to modify other campaigns.
- **Verification**:
  - `test_r6_r7_durable_ordering_goal_authority_retention_privacy_erasure_and_rls_pg` & `test_r8_08_durable_ordering_lifecycle_retry_restore_and_purge_pg` PASSED on PG15.
  - `test_db_migrations.py`, `test_r16_privacy_restore_regression.py`, `test_wave4_baseline_gate_pg.py`, `test_phase6_integration.py`: ALL PASSED (46/46 combined with `test_camp_h_external_channels_pg.py`).
