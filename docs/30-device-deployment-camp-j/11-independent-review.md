# CAMP-J / R8 — Independent Review Record (Reviewers A, B, C)

Three independent subagent reviews were executed against the R8 closure diff before commit/push, and **all P0, P1, and actionable P2 findings were resolved and re-verified**:

1. **Reviewer A — Win32 / IPC / Consent / Typed Operation Authority / STOP (`R8-01`, `R8-06`, `R8-07`)**
   - Initial verdict: `CHANGES_REQUESTED` (0 P0, 3 P1, 2 P2).
   - Resolved findings:
     - **P1-1 (Capability name alignment)**: Aligned `RealDriverContext::advertised_capabilities()` (`runtime.rs`) and Backend `_CAPABILITY_BY_OP` (`device_executor.py`) for `project_discover`, `desktop_enumerate`, `cua_inspect`, `chrome_inspect`, and `android_adb` (and `cua_action` requiring non-empty `allowed_process_names`).
     - **P1-2 (Chrome `"kind"` shadowing `"op"`)**: Hardened `_validate_typed_operation_payload()` in `device_executor.py` to reject non-Mapping payloads and any `"op"` or `"kind"` != `"read"`.
     - **P1-3 (Direct `RealDriverContext` CUA/Chrome guard)**: Added direct read-only vs write operation guard in `run_cua_action` and `run_chrome_action` (`runtime.rs`).
     - **P2-1 (Win32 occlusion fail-closed)**: Updated `verify_input_preconditions` (`win32_driver.rs`) to fail closed with `TARGET_WINDOW_OCCLUDED` when `point_owner_root_hwnd` is `None`.
   - Re-verification: `aiagent-device-core` + `aiagent-device-drivers` + `aiagent-device-service` **143/143 PASS**.

2. **Reviewer B — Routing / Handoff / Checkpoint & Artifact Transfer / RunFence / Capability & Presence / WSS (`R8-02`, `R8-03`, `R8-04`, `R8-05`)**
   - Initial verdict: `CHANGES_REQUESTED` (2 P0, 3 P1, 2 P2).
   - Resolved findings:
     - **P0-1 (`LOCAL_ONLY` & unresolved `UNKNOWN` effects blocking `CLOUD_FALLBACK`)**: Updated `DeviceExecutor.bind_request()` and `execute()` to check `device_dispatches` (`UNKNOWN`/`DISPATCHED`), `tool_intents` (`UNKNOWN`/`SENDING`), and `device_task_handoffs` (`RECONCILIATION_REQUIRED`/`UNKNOWN`), fail closed on `LOCAL_ONLY` and unresolved effects, and re-verify before invoking `cloud_fallback_handler`.
     - **P0-2 (Staged handoff pending checkpoint verification & in-flight clobber protection)**: Added `pending_checkpoint_id`/`pending_checkpoint_sha256` to provisional `0078`, persisted them in `begin_handoff_transfer()`, verified them + `workspace_id` + canonical `run_checkpoints` in `verify_and_commit_handoff()`, and blocked `handoff_task()` while `transfer_state IN ('PREPARING','TRANSFERRED','VERIFIED')`.
     - **P1-3 (`verify_signed_handoff_grant` `runId` + REST server TTL cap)**: Added `expected_run_id` verification to `verify_signed_handoff_grant()` (`device_dispatch.py`) and enforced 300s server TTL cap on `grant_expires_at_ms` (`device_routing.py`).
     - **P1-4 (Canonical DB `run_checkpoints` / `generated_artifacts` verification)**: Verified against actual PG15 tables `agent.run_checkpoints` and `agent.generated_artifacts` (owner, workspace, task, run, revocation, expiry, digest).
     - **P1-5 (REST capabilities workspace scoping & no lease extension)**: Scoped `publish_capability_ad` by `workspace_id` from `device_routes.py` and restricted `presence_lease_expires_at` renewal to `allow_mark_online=True` (never extended by REST).
     - **P2-7 (WSS capability persistence ordering)**: Reordered `wss.py` `CAPABILITY_UPDATE` so `persist_capabilities` commits before mutating in-memory dispatcher state or sending `CAPABILITY_ACK`.
   - Re-verification: PG15 backend device/R8 suite **44/44 PASS**, `device_gateway` PG15 suite **57/57 PASS**, `0078` down->up roundtrip **PASS**.

3. **Reviewer C — Docker / Rust-WASM / Migration 0078 / Privacy & RLS / Provenance (`R8-08`, `R8-09`)**
   - Initial verdict: `CHANGES_REQUESTED` (0 P0, 1 P1, 5 P2).
   - Resolved findings:
     - **P1 (`bootstrap.mjs` strict validation & fail-closed 404)**: Enforced strict `./pkg/*.js` & `./pkg/*.wasm` regex + `..` rejection + 64-hex SHA-256 validation + fail-closed `ASSET_MANIFEST_MISSING` on 404 (102 lines `<= 120`, CUI-T18 compliant).
     - **P2 (`build-web-wasm.sh`, `app.py`, `0078.up.sql`, `privacy.py`)**: Made `sha256_of` fail closed (`exit 1`), served `/bootstrap.mjs` with `Cache-Control: no-cache`, added `IF NOT EXISTS` to `0078.up.sql`, and added new R8 handoff columns to `privacy.py` export.
   - Re-verification: `client-app-web` **95/95 PASS** (including CUI-T18), `test_rust_web_route.py` **2/2 PASS**, `0001..0077` / `client/Cargo.lock` / `docker-deployment.md` verified unmodified.
