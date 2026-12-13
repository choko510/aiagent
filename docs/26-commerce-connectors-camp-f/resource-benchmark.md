# CAMP-F Resource & Latency Benchmark (`core-2g`)

- **Base Main SHA**: `f7918f5f21ed9430e8892f77b889916c1a81e276`
- **R17 Reviewed Head**: `7707802c6012ddf989ad538828f25cefdd0a503b`
- **Schema Version**: `75` (provisional `0075_camp_f_connector_quota_authority`)
- **Database**: Real PostgreSQL 15 (`127.0.0.1:55432`, `aiagent_test`)
- **Command**:
  ```bash
  AIAGENT_TEST_PG_DSN="postgresql://postgres@127.0.0.1:55432/aiagent_test" \
    .venv/bin/pytest tests/test_camp_f_production_e2e_pg.py::test_r13_resource_benchmark_core_2g_budget -s -v
  ```

## Measured Results (R17 Final)

| Metric | Measured Value | Budget / Target | Status |
|---|---|---|---|
| PG15 Quota Reserve + Settle p95 Latency (25 iterations) | **4.10 ms** | < 250.0 ms | PASS |
| Worker Process Peak RSS (`ru_maxrss`) | **185.7 MB** | < 1024 MB (`core-2g` ceiling) | PASS |
| Compiled Rust/WASM `client_app_web_bg.wasm` Size | **4.43 MB** (release) | Unchanged dependency graph | PASS |
| Additional Resident Services / Daemons | **0** | 0 | PASS |
| Additional Local ML Models / Unrequested LLM Calls | **0** | 0 | PASS |
| Rust Client `client/Cargo.lock` Changes | **0** | 0 (immutable) | PASS |

## Self-Host & Low-Spec Compliance
- All connector dispatches and OAuth token refreshes execute on-demand through the existing `ConnectorDispatcher` and `Sentinel` egress boundary with bounded response byte caps (`max_bytes`), bounded pagination (`max_pages`, `max_items`), and explicit per-operation deadlines.
- No second runtime, second budget ledger, second idempotency store, or second evidence store was introduced; all evidence routes into CAMP-G's `CanonicalEvidenceStore`, MCP write idempotency routes into `agent.side_effect_records`, Root Run Budget checks read CAMP-A `agent.runs.max_cost_micro_usd`, and all quota/cooldown state persists in PostgreSQL 15 under `ENABLE + FORCE RLS`.
