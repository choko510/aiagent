# CAMP-E / R10 Resource & Core-2G Overhead Benchmark

- **Profile**: `core-2g` default-off (`development_production_allowed() == False` unless attested Cell + ToolGateway + Sandbox endpoints + Repo Binding + RunFence + Budget gates are satisfied).
- **Disabled Overhead**:
  - Additional always-on background workers: `0`
  - Additional LLM calls: `0`
  - Core `deploy/docker/Dockerfile.cell`: **unchanged** from Wave 4 baseline `3931af88c080f41b1b244a11d3a5df08ca23b42c` (optional dev toolchain isolated in `deploy/docker/Dockerfile.cell-dev-toolchain`).
  - `build_development_runner_from_env()` returns `None` when disabled.
- **Test Execution Footprint (PG 15.20 local verification)**:
  - Full CAMP-E R10 + Software Factory E2E + Wave 4 Dev E2E + Development Unit + K2 Privacy Lifecycle suite: **385 passed in 50.63s**.

## R11 Performance Evidence & core-2g Confirmation (2026-12-14T11:45:00Z)
- `run_paired_perf_benchmark` now fails closed on any missing `duration_ms`, `cpu_ms`, `max_rss_bytes`, or `output_bytes`, verifies distinct baseline/candidate snapshot revisions and warmup receipts bound into `series_receipt_sha256`, and detects artificial performance regressions.
- `deploy/docker/Dockerfile.cell` and `core-2g` runtime image footprint remain unchanged; Optional Dev Toolchain (`noul-testlint 0.1.1`, SCIP indexers) remains isolated for CAMP-J handoff (`INTERNAL_DEPENDENCY_PENDING`).
