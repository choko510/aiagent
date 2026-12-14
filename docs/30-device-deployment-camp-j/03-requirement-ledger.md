# CAMP-J — Requirement Traceability Ledger (R0–R7)

| Req | Scope | Status | Primary Files / Verification |
|---|---|---|---|
| **R0** | Baseline, supersession, immutable `0001..0077`, single Draft PR | **PASS** | Branch `integration/device-routing-deployment-closure` off `3931af88`; provisional `0078`. |
| **R1** | Device production admission (0094) | **PASS** | `ops.py`, `device_gates.py`, `device_executor.py`, `device_routes.py`, `compose.device-gateway.yaml`, `verify_device_gates_sync.py`. |
| **R2** | Persistent local/cloud routing & handoff (0095) | **PASS** | `0078` migration, `device_routing.py`, `device_executor.py`, `device_routes.py`, `agent_store.py`, `wss.py`, `test_camp_j_device_routing_handoff_pg.py`. |
| **R3** | Real Windows execution (0096) | **PASS (External Hardware Gates)** | `gateway_dispatch.rs`, `win32_driver.rs`, `runtime.rs` (139/139 Rust tests PASS; Windows CI runner + explicit external physical display/ADB gates). |
| **R4** | Production Rust/WASM distribution (0097) | **PASS** | `Dockerfile`, `build.sh`, `docker-first-images.hcl`, `docker-first-ci.yml`, `compose.yaml`, `app.py`, `docker_prod_e2e.py`. |
| **R5** | Deployment semantics (0098, 0100, 0101) | **PASS** | `relay_main.py`, `ops.py`, `resource_governor.py`, `deploy/README.md`, `docs/10-infrastructure/docker-deployment.md`. |
| **R6** | Simulator & platform boundary (0099, 0102) | **PASS** | `agent.rs`, `service.rs` (`cargo check --release` 0 warnings), Windows-only supersession documented, CAMP-I UI auth parity handoff noted. |
| **R7** | Verification, reviews, 12 artifacts, Draft PR | **IN_PROGRESS_PENDING_CI_AND_REVIEWS** | Local PG15 (65 tests) & Rust (139 tests) PASS; Draft PR opened for GitHub Actions CI & independent review sign-off before Wave 4 integration. |
