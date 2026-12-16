# SPEC-AUDIT-01 — R11 Product Audit: Device Client, Native Execution & Deployment

- **Domain:** `R11-device-deployment`
- **Audited Commit:** `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Branch:** `audit/spec-to-product-exhaustive`
- **Scope:** Local Device Client (`device-client/`), Rust Device Runtime (`device-core`, `device-drivers`, `device-exec`, `device-transport`, `src-tauri`), PR #170 Native Device Execution (`fastsh`-derived), Device Pairing/Routing/Handoff (`BE-52`..`BE-54`), CUA/Win32/ADB/Chrome/USB/Emergency Stop, Resource Governor (`BE-56`), PR #169 Docker-first Production Stack (`deploy/`, `docker-compose*`), Legacy KVM (`ADR-043`), Backup/Restore/Upgrade, Production Preflight.

## 1. Executive Summary

| Severity | Count | Finding IDs |
| :--- | :---: | :--- |
| **P0 (Critical)** | 0 | — |
| **P1 (High)** | 4 | `SPEC-GAP-R11-001`, `SPEC-GAP-R11-002`, `SPEC-GAP-R11-003`, `SPEC-GAP-R11-004` |
| **P2 (Medium)** | 4 | `SPEC-GAP-R11-005`, `SPEC-GAP-R11-006`, `SPEC-GAP-R11-007`, `SPEC-GAP-R11-008` |
| **P3 (Low)** | 1 | `SPEC-GAP-R11-009` |
| **Total Findings** | **9** | — |

**Key Takeaway:**
1. **Docker-first production infrastructure (PR #169)** is substantially complete and well-hardened (6 internal/egress/edge networks, non-root `10001:10001`, read-only FS, `cap_drop: [ALL]`, seccomp, digest-pinned base images, two-phase signed Docker isolation attestation, drift detection, cold bootstrap, manifest-verified backup/restore, and operator-controlled upgrade). Its main gaps are: (a) **`api` image and `compose.yaml` omit the Rust/WASM Web UI bundle (`rust-web-dist`)** (`SPEC-GAP-R11-004`), (b) **automation watch & event-ingestion auto-workers are unconditionally hard-off in production `relay_main.py` / `ops.py`** (`SPEC-GAP-R11-005`), and (c) **legacy docs (`deploy/README.md`, `docker-deployment.md`) and `ops.py` env var name (`AIAGENT_DEVICE_ENABLED` vs `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED`) drift from ADR-043** (`SPEC-GAP-R11-008`).
2. **PR #170 Native Device Execution (`device-exec`)** is genuinely implemented and wired end-to-end with Ed25519 `CLOUD_GRANT`/`START_PERMIT` signing, signed receipt verification, `WorkspacePathFence`, `ScopedWorkspaceCache`, and lock-free local emergency stop—**strictly in non-production dev/integration mode for the 12 read-only workspace operations**.
3. **Local Device Production & Multi-Device Gaps:** Local device real drivers and 9 pairing/management APIs are **hard-disabled in production** and `device-gateway` is omitted from `compose.yaml` (`SPEC-GAP-R11-001`); `LocalCloudRouter` (`BE-52`) and `CrossDeviceHandoffManager` (`BE-53`) are **unwired in-memory libraries** with no DB persistence or workspace transfer (`SPEC-GAP-R11-002`); interactive **GUI/CUA/Chrome/Build/ADB write drivers are unwired from live WSS `GatewayDispatchHandler`** and `DesktopInput` has no OS driver (`SPEC-GAP-R11-003`); and **non-Windows (Linux/macOS)** lacks native credential stores, GUI window/capture drivers, and OS file watchers (`SPEC-GAP-R11-006`).
4. **Superseded KVM Requirements:** Mandatory 2-VM KVM/QEMU (`ADR-018`, `DEP-019`, `DEP-021`, `DEP-023`) is **formally `SUPERSEDED` by `ADR-043` (PR #169)** and preserved as `compose.kvm-legacy.yaml`; it is **not** classified as a missing feature.

---

## 2. Findings by Severity

### P1 — High

#### `SPEC-GAP-R11-001` — Local device real drivers, pairing, and management APIs are hard-disabled in production and `device-gateway` is omitted from production Compose
- **Classification:** `PRODUCTION_DISABLED` | **Reqs:** `LDC-REQ-01`, `LDC-REQ-02`, `LDC-REQ-03`, `BE-52`, `BE-54`
- **Evidence:**
  - `backend/packages/gateways/src/aiagent_gateways/device_executor.py:90-98` (`device_real_drivers_enabled` returns `(False, "DEVICE_PRODUCTION_DISABLED")` whenever `profile == "production"`, even if `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=1`).
  - `backend/packages/gateways/src/aiagent_gateways/executors.py:390-411` (`build_default_executors` omits `out["device"]` unless `dev_ok` and `AIAGENT_DEVICE_GATEWAY_ENDPOINT`).
  - `backend/packages/api/src/aiagent_api/device_routes.py:194-196,221,235,273,302,379,407,462,476,603` (`_require_non_production_management` raises HTTP `503 DEVICE_MANAGEMENT_DISABLED_IN_PRODUCTION` on 9 management/pairing endpoints; only `/capabilities`, `/emergency-stop`, and `/revoke` remain reachable).
  - `backend/device_gateway/server.py:3-5` (explicitly refuses `AIAGENT_PROFILE=production`) and `deploy/compose/compose.yaml` (no `device-gateway` service even as an optional profile).
- **Remediation:** Add an opt-in hardened `device-gateway` profile in `compose.yaml` and replace unconditional `profile == "production"` blocks with precondition-checked opt-in gating once `LDC-4` production gates pass.

#### `SPEC-GAP-R11-002` — `LocalCloudRouter` (`BE-52`) and `CrossDeviceHandoffManager` (`BE-53`) are unwired in-memory libraries with no DB persistence or workspace transfer
- **Classification:** `LIBRARY_ONLY` | **Reqs:** `BE-52`, `BE-53`, `LDC-REQ-04`, `LDC-REQ-05`
- **Evidence:**
  - `backend/packages/gateways/src/aiagent_gateways/device_routing.py:61-116,132-182` (`LocalCloudRouter` and `CrossDeviceHandoffManager` use pure in-memory dicts/sets, zero SQL/DB persistence, zero workspace file sync/transfer, zero API routes).
  - `backend/packages/gateways/src/aiagent_gateways/device_dispatch.py:440-452` (`RpcDeviceDispatcher.__init__` instantiates `self.router` and `self.handoff_manager`, and line 452 only checks `self.router._emergency_stopped`; `.route()`, `.register()`, `.emergency_stop()`, and `.handoff()` have **zero production callers**).
  - `backend/device_gateway/server.py:72-95` (`GatewayDeviceRegistry.update_capabilities` stores capability strings in-memory without persisting to PG or feeding `LocalCloudRouter`).
- **Remediation:** Persist live capability advertisements in PostgreSQL, wire `LocalCloudRouter.route()` into `DeviceExecutor`/`ToolGateway` with disconnect fallback, and build PG-backed handoff APIs with encrypted workspace bundle transfer.

#### `SPEC-GAP-R11-003` — Interactive GUI, CUA, Chrome, Build, and ADB write drivers are unwired from live WSS Gateway dispatch and `DesktopInput` has no OS driver
- **Classification:** `PARTIALLY_WIRED` | **Reqs:** `LDC-REQ-06`..`LDC-REQ-11`, `BE-54`
- **Evidence:**
  - `device-client/crates/device-drivers/src/gateway_dispatch.rs:970-1039` (`execute_readonly_or_scoped_snapshot` only executes `DesktopEnumerateWindows`, `ProjectDiscover` [which validates `workspaceId` without calling `discover_projects()`], `AndroidListDevices`, and the 12 PR #170 native read-only ops).
  - All other declared operations (`DesktopCaptureRoi`, `DesktopInput`, `CuaGetWindowState`, `CuaAction`, `ChromeTabInspect`, `ChromeAction`, `BuildRecipe`, `AndroidLogcatReadonly`, `AndroidInstall`, `AndroidLaunch`) fall through to `Err(GateError::DriverFailed("OPERATION_REQUIRES_HOST_DRIVER_OPT_IN"))`, even though `runtime.rs` implements `capture_roi` (`:618`), `run_cua_action` (`:674`), `run_chrome_action` (`:730`), `run_build_recipe` (`:759`), and `run_adb_install` (`:823`).
  - `device-client/crates/device-drivers/src/authority_gate.rs:57`: `DesktopInput` has no concrete Win32/OS input driver implementation.
- **Remediation:** Wire `ProjectDiscover` to `device-core::discovery::discover_projects`, wire opted-in `runtime.rs` driver methods into `GatewayDispatchHandler` under per-capability local policy + signed consent, and implement scoped OS input for `DesktopInput`.

#### `SPEC-GAP-R11-004` — Production Docker `api` image and `compose.yaml` omit the Rust/WASM Web UI bundle (`rust-web-dist`)
- **Classification:** `PACKAGING_GAP` | **Reqs:** `DEP-013`, `R10-RUST-WEB-DEFAULT`
- **Evidence:**
  - `deploy/docker/Dockerfile:12-45` and `deploy/docker/build.sh:103-114` never invoke `deploy/docker/Dockerfile.rust-web` or copy `/opt/aiagent/rust-web-dist` into the `api` image.
  - `deploy/compose/compose.yaml:162-200` neither sets `AIAGENT_RUST_WEB_DIST_DIR` nor mounts `rust-web-dist` (unlike `compose.dev.yaml:18-21`).
  - `backend/packages/api/src/aiagent_api/app.py:525-538` (`_resolve_rust_web_dist_dir`) therefore resolves `None` inside the production `api` container, leaving `GET http://127.0.0.1:8080/` without the Rust/WASM Web UI.
- **Remediation:** Integrate `Dockerfile.rust-web` into the `api` image build (`Dockerfile` + `build.sh`) at `/opt/aiagent/rust-web-dist` and set `AIAGENT_RUST_WEB_DIST_DIR=/opt/aiagent/rust-web-dist` in `compose.yaml`.

---

### P2 — Medium

#### `SPEC-GAP-R11-005` — Automation watch auto-dispatch and event-ingestion auto-workers are unconditionally hard-disabled in production
- **Classification:** `PRODUCTION_DISABLED` | **Reqs:** `DEP-009`, `AUT-WATCH-PROD`, `EVT-WORKER-PROD`
- **Evidence:** `backend/packages/core/src/aiagent_core/relay_main.py:25-83` (`if prof != "production":` suppresses `WatchRunner` and `EventWorkerSupervisor`), `ops.py:1076-1142` (`production_allowed=False`), and `ops.py:3032-3038` (overwrites both env vars to `"0"` on `start()`).
- **Remediation:** Gate both runners via precondition-checked opt-in + `resources.optional_workers_allowed()` (matching `semantic_memory_availability_decision`).

#### `SPEC-GAP-R11-006` — Non-Windows (Linux and macOS) local device client lacks secure credential store, native GUI driver, OS watcher, and macOS pinned exec
- **Classification:** `PARTIALLY_IMPLEMENTED` | **Reqs:** `LDC-REQ-01`, `LDC-REQ-12`, `LDC-REQ-13`, `LDC-REQ-14`, `LDC-6`
- **Evidence:**
  - `wss_runtime.rs:124-174` (`DpapiIdentityProvider` fails closed on non-Windows with `SECURE_IDENTITY_STORE_UNSUPPORTED`).
  - `win32_driver.rs:916-951` (`UnsupportedPlatform` on Linux/macOS; no X11/Wayland or ScreenCaptureKit driver).
  - `device-exec/src/cache/watcher.rs:40-54` (`ReadDirectoryChangesW` Windows-only; non-Windows falls back to stat validation).
  - `device-exec/src/windows/unix_runner.rs:183-203` (macOS/BSD fails closed; Linux IS implemented via `memfd_create` + `F_ADD_SEALS`).

#### `SPEC-GAP-R11-007` — `HostResourceGovernor` (`BE-56`) is instantiated on `ResourceGovernor._host_governor` but never invoked
- **Classification:** `INITIALIZED_ONLY` | **Reqs:** `BE-56`, `DEP-006`
- **Evidence:** `backend/packages/core/src/aiagent_core/resources.py:846` (`self._host_governor = HostResourceGovernor(ResourceLimits())`) has zero references anywhere in `backend/packages/`. (`ResourceGovernor` itself IS wired and active with cgroup v2 / RSS / PSI / `LeakDetector`.)

#### `SPEC-GAP-R11-008` — Deployment docs and `ops.py` env var name drift from PR #169 Docker-first contract
- **Classification:** `DOCUMENTATION_DRIFT` | **Reqs:** `ADR-043`, `DEP-019`, `DEP-023`
- **Evidence:** `deploy/README.md:6-10,51-67,88` and `docs/10-infrastructure/docker-deployment.md:7,51,95` still describe mandatory 2-VM KVM + `/etc/aiagent/isolation.json` and React UI; `deploy/README.md:112` and `ops.py:3036` reference `AIAGENT_DEVICE_ENABLED=0` instead of `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED` (`device_executor.py:90-98`).

---

### P3 — Low

#### `SPEC-GAP-R11-009` — Tauri Local Device Client defaults to `simulator_scope` / `OnlineMock` with mock build/Android flags until explicitly enrolled
- **Classification:** `SIMULATOR_DEFAULT` | **Reqs:** `LDC-REQ-01`, `LDC-REQ-14`
- **Evidence:** `device-client/src-tauri/src/lib.rs:154,186-230,590-620,919-929,1021-1032` (`local-mock-tenant`, `aiagent-device-mock/journal.db`, `OnlineMock`, `allow_mock_build`/`allow_mock_android`). Fails closed when unpaired; gate simulator scaffolding behind a Cargo feature flag for release builds.

---

## 3. Verified Concrete Implementations

1. **Docker-First Production Compose & Hardening (PR #169):** `deploy/compose/compose.yaml` + profile overlays (`core-2g`, `standard-4g`, `standard-8g`, `expanded-8g`, `kvm-legacy`), 6 logical networks, non-root `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `seccomp-cell.json`, digest-pinned `pgvector:pg16` & `python:3.13-slim`, multi-arch `build.sh`.
2. **Two-Phase Signed Docker Isolation Attestation & Cold Bootstrap:** `ops.py` (`run_docker_attest`, `cold_bootstrap`, `verify_production_preflight`, `check_docker_attestation_drift`, `renew_docker_attestation`, atomic revocation + monotonic generation floor) + `install.sh`, `install.ps1`, `gen-secrets.sh`, `aiagent-ops.py`.
3. **Backup, Isolated Restore & Upgrade:** `ops.py:3267-3720,5390-5585` (`pg_custom`/`logical-json` backup with SHA-256 manifest and secret-free check; restore requiring `--ack-isolated-target` + fresh DB; operator-controlled upgrade with `CONTAINER_RECREATED` revocation and post-update re-attestation).
4. **PR #170 Fastsh-Derived Native Device Execution (`device-exec`):** All 12 read-only workspace ops, `WorkspacePathFence`, symlink/reparse rejection, `ScopedWorkspaceCache`, `CancelToken`, BOM/encoding, Windows `CreateProcessW`+Job Object, Linux `memfd_create`+`F_ADD_SEALS`.
5. **Cryptographic Authority & Signed Receipt Verification:** Ed25519 `CLOUD_GRANT`/`START_PERMIT` + `verify_device_signed_receipt` (`device_dispatch.py`, `authority_gate.rs`, `gateway_dispatch.rs`) verified cross-process in `test_device_native_exec_integration.py` and `native_product_path_e2e.rs`.
6. **Lock-Free Local & Cloud Emergency Stop / Revoke:** `GatewayControlHandle` (`gateway_dispatch.rs:72-235`), Tauri IPC controls, and production-reachable `/emergency-stop` & `/revoke` endpoints (`device_routes.py`).
7. **Cgroup v2 / RSS / PSI `ResourceGovernor` & `LeakDetector`:** `resources.py:212-1190` actively wired across `api`, `runtime/worker.py`, `gateways`, and `relay_main.py`.

---

## 4. External Gates (`IMPLEMENTED_WITH_EXTERNAL_GATES`)

| Gate ID | Classification | Scope & Blocking Reason |
| :--- | :--- | :--- |
| `EXT-DEV-WIN-HOST` | `IMPLEMENTED_WITH_EXTERNAL_GATES` | Real Windows 11 desktop session for DPAPI, Win32 Job Object + `CreateProcessW`, `ReadDirectoryChangesW`, window enumeration/ROI capture. |
| `EXT-DEV-ANDROID-USB` | `IMPLEMENTED_WITH_EXTERNAL_GATES` | Physical Android device over USB + real `adb` binary (`BE-54`; also requires WSS wiring per `SPEC-GAP-R11-003`). |
| `EXT-DEV-CUA-CHROME` | `IMPLEMENTED_WITH_EXTERNAL_GATES` | Live Cua MCP binary + Chrome Native Messaging extension on desktop OS (also requires WSS wiring per `SPEC-GAP-R11-003`). |
| `EXT-DEV-MACOS-LINUX` | `EXTERNAL_GATE_AND_MISSING_CODE` | Signed macOS app-owned daemon & Linux compositor matrix (`LDC-6`; both missing code per `SPEC-GAP-R11-006` and OS hardware gates). |
| `EXT-DOCKER-LIVE-LLM` | `IMPLEMENTED_WITH_EXTERNAL_GATES` | Live paid external LLM / Connector / MCP server E2E through Sentinel in Docker-first production stack (`docs/10-infrastructure/docker-first/external-gates.md`). |

---

## 5. Superseded Requirements (Not Misclassified as Gaps)

- **`ADR-018` / `DEP-019` / `DEP-021` / `DEP-023` (Mandatory 2-VM KVM/QEMU + `/etc/aiagent/isolation.json` as sole production standard):** Formally **`SUPERSEDED`** by `docs/10-infrastructure/docker-first/ADR-043-docker-first-selfhosting.md` (PR #169). Docker-first self-hosting (`deploy/compose/compose.yaml`) is now the default production standard, while KVM/QEMU is retained as the optional Legacy Isolation Profile (`deploy/compose/compose.kvm-legacy.yaml` + `deploy/kvm/*`).

---

## 6. Test Integrity Notes

- `backend/tests/test_wave7_device_completion.py`: Only unit-tests `LocalCloudRouter` and `CrossDeviceHandoffManager` in isolation in memory, masking that neither is wired to PG, API routes, `DeviceExecutor`, or workspace sync (`SPEC-GAP-R11-002`).
- `backend/tests/test_wave8_security_reliability.py`, `test_r1_product_e2e_pg.py`, `test_wave9_e2e_acceptance.py`: Instantiate `HostResourceGovernor` directly, masking that `ResourceGovernor._host_governor` (`resources.py:846`) is never called in production (`SPEC-GAP-R11-007`).
- `backend/tests/test_rust_web_route.py`: Uses a synthetic temp directory, missing that production Docker `api` image and `compose.yaml` omit `rust-web-dist` (`SPEC-GAP-R11-004`).
- `backend/tests/test_device_native_exec_integration.py` & `device-client/crates/device-drivers/tests/native_product_path_e2e.rs`: High-integrity cross-process integration tests for the 12 PR #170 native read-only ops (Ed25519 grants/permits/receipts, HMAC RPC, real Rust binary, replay/tamper rejection, mid-execution stop/disconnect)—strictly in non-production dev mode.
