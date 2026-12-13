# Wave 3 Resource & Runtime Invariants Benchmark

- **Profile**: `core-2g` Docker-first (no new resident services, no new external models, Rust-only client, React-free)
- **Idle Goal LLM Calls**: `0` (verified in `test_camp_c_endless_and_notifications_pg.py`)
- **Learning-Disabled Extra LLM Calls**: `0` (verified in `test_camp_b_r16_product_closure_pg.py` & `test_camp_b_r17_final_hotfix_pg.py`)
- **Tool / Model / Connector Gateway Overhead**: Single-process PG15 tx / `FOR UPDATE` / `FOR SHARE` checks without extra network hops.
- **Local Test Execution Timings (PG 15.20)**:
  - `test_wave3_unified_product_e2e_pg.py` + `test_db_migrations.py` + `test_r16_privacy_restore_regression.py` + `test_wave3_r1/r2`: `47 passed in 28.25s`
  - `test_camp_b_*.py`: `18 passed in 16.66s`
  - `test_camp_c_*.py`: `38 passed in 11.99s`
  - `test_camp_f_*.py` + `test_connector_mcp_live_pg.py` + `test_sentinel_egress.py` + X v2: `71 passed, 17 skipped in 34.60s`
  - `client-transport` Rust tests: `44 passed in <1.1s`
