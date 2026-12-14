# CAMP-J / R8 & R9 — Independent Review Record

## R9 Targeted Independent Re-Audit (2 Parallel Reviewers — All P0/P1 Closed)

Two independent subagent security & authority audits were executed against the R9 hotfix diff, and **all 5 P0, 9 P1, and actionable P2 findings were resolved and re-verified**:

1. **R9 Backend & Docker Security Auditor (`R9-01`, `R9-02`, `R9-04` Backend, `R9-06`)**
   - Initial verdict: `CHANGES_REQUIRED` (1 P0, 5 P1, P2 hygiene).
   - Resolved findings:
     - **B-P0-1 (Durable `expected_workspace_digest` binding across `PREPARING -> COMMITTED`)**: Required 64-hex `expected_workspace_digest` in `begin_handoff_transfer()` when strict/production, persisted it on `agent.device_task_handoffs` (`last_routing_decision_json["pendingExpectedWorkspaceDigest"]`), enforced equality in `verify_and_commit_handoff()`, and cleared it (plus `handoff_grant_digest` / `handoff_grant_expires_at`) on `COMMITTED`.
     - **B-P1-2 (Production `/transfer` single-call partial-state hazard)**: Unconditionally rejected `POST /v1/devices/handoffs/{task_id}/transfer` with `409 DIRECT_HANDOFF_COMMIT_FORBIDDEN_IN_PRODUCTION` in production so only canonical `/prepare -> /transferred -> /commit` is allowed.
     - **B-P1-3 (Missing `workspace_id` fencing on `/transferred` and `/unknown`)**: Enforced `AND workspace_id = %s` in `mark_handoff_transferred()` and `mark_handoff_unknown()` and passed `workspace_id=s.workspace_id` from `device_routes.py`.
     - **B-P1-4 (`CanonicalCloudFallbackHandler` convertibility hardening)**: Removed `chrome_tab_inspect` and unmapped `native_*` ops from `_CLOUD_CONVERTIBLE_OPS` so only genuinely convertible sandbox operations (`build_recipe`, `project_discover`, `native_read_file`, `native_read_file_range`, `native_list_directory`) execute and all others fail closed with `OPERATION_NOT_CLOUD_CONVERTIBLE`.
     - **B-P1-5 (Missing `device_task_handoffs` row in `execute()` fail-open)**: Failed closed with `LOCAL_ONLY_POLICY_FORBIDS_CLOUD_FALLBACK` when `ho_chk is None`.
     - **B-P1-6 (Cross-owner/workspace `runId` binding on screenshot upload)**: Joined `agent.tasks` with `owner_user_id` and `workspace_id` checks on `POST /v1/devices/{device_id}/artifacts/screenshot`.
     - **B-P2 Hygiene**: Filtered `GET /v1/devices/artifacts/{artifact_id}` by `manifest_json->>'kind' = 'device_screenshot_roi'`, failed closed when source device row is deleted (`drow is None`), validated `issuedAtMs` in `verify_signed_handoff_restore_receipt`, popped `target_exec.context[effect_key]` in `finally:`, and moved test blobs into `tmp_path`.
   - Re-verification: Backend PG15 device + R8 + R9 suite **45/45 PASS** (1 skipped), `ruff check` & `ruff format` 0 errors; Dockerfiles `RUST_IMAGE` `@sha256:...` & `wasm-bindgen` `sha256sum -c -` verified PASS.

2. **R9 Rust Native Driver & Device Service Security Auditor (`R9-03`, `R9-04` Rust, `R9-05`)**
   - Initial verdict: `CHANGES_REQUIRED` (4 P0, 4 P1, 2 P2).
   - Resolved findings:
     - **R-P0-1 (`attach_gateway_runtime_with_online` dropping persisted native driver configs)**: Applied `apply_persisted_native_drivers_to_driver(...)`, preserved `workspace_trusted_for_build`, and carried `screenshot_uploader` into `rt_ctx` on gateway attach/reconnect.
     - **R-P0-2 (`configure_local_policy` opt-in revocation not clearing live consent)**: Re-applied `apply_persisted_native_drivers_to_driver(...)` on both `self.driver_ctx` and live `gateway_runtime` handler in `configure_local_policy()`, and preserved `workspace_trusted_for_build` in `configure_native_exec()`.
     - **R-P0-3 (`RealDriverContext::run_adb_install` missing `CancelToken` & `EffectUnknown`)**: Switched to `adb.install_verified_apk_cancellable(..., Some(&self.cancel_token))` and mapped `e.is_unknown()` to `GateError::DriverUnknown`.
     - **R-P0-4 (CUA & Chrome write lost-ACK / partial write classified as `Failed`)**: Classified write stdin/flush/malformed-ACK/reader-panic errors as `EffectUnknown` (`CUA_WRITE_LOST_ACK` / `CHROME_WRITE_LOST_ACK`) and included `MessageTooLarge` in `CuaDriverError::is_unknown()`.
     - **R-P1-1 (Revoked Chrome origins not cleared)**: Cleared `allowed_origins` before re-applying `local_policy.browser_origins` + `persisted.chrome_allowed_origins` and pruned `allowed_tabs`.
     - **R-P1-2 (`update_native_driver_config` guards, lock, journal, IPC)**: Added stop/revoke/init guard, switched to `try_lock()` -> `DISPATCH_IN_FLIGHT_RETRY`, called `persist_control()`, and exposed `IpcCommand::ConfigureNativeDrivers` in `device-ipc` + `ipc_server.rs`.
     - **R-P1-3 (`DeviceCoreState::capabilities()` missing Desktop/CUA/Chrome)**: Merged `driver_ctx.advertised_capabilities()` when `runtime_execution_ready()` and gated `chrome_ready` on `!allowed_extension_ids.is_empty()`.
     - **R-P1-4 (`ScreenshotArtifactUploader` wiring & integrity/cancel checks)**: Added `DeviceService::set_screenshot_uploader`, preserved uploader across attach, checked `cancel_token` before upload, and verified `artifact_ref` digest/size/media-type + `< 64 KiB` WSS limit.
     - **R-P2-2 (`cua_inspect` / `chrome_inspect` empty allowlist guard)**: Gated `cua_inspect` on non-empty `allowed_process_names` and `chrome_inspect` on non-empty `allowed_extension_ids && allowed_origins`.
   - Re-verification: `aiagent-device-ipc` + `aiagent-device-drivers` + `aiagent-device-service` **94/94 PASS**, `cargo clippy --all-targets -- -D warnings` 0 warnings, `cargo fmt --check` clean.

---

## R8 Independent Review Record (Reviewers A, B, C — Preserved)

All R8 Reviewer A/B/C findings (2 P0, 7 P1, 9 P2) remain closed and verified by full regression.
