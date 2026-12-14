# CAMP-J — Independent Review Checklist & Status

Three independent review tracks required prior to Wave 4 final integration merge:
1. **Track A — Device Authority / Native Drivers / IPC**:
   - Scope: `device-core/src/agent.rs`, `device-service/src/service.rs`, `device-drivers/src/{gateway_dispatch,win32_driver,runtime}.rs`, `verify_device_gates_sync.py`.
   - Pre-review self-audit: Zero `OnlineMock` in live WSS path; release `compile_error!` guards on `simulator-recovery`; `DesktopInput` requires `WindowBinding` + `DesktopInputConsent` + foreground check and fails closed on non-Windows; in-flight cancel commits `UNKNOWN` with no receipt.
2. **Track B — Routing / Effect / Budget**:
   - Scope: `0078` migration, `device_routing.py`, `device_executor.py`, `device_routes.py`, `agent_store.py`, `wss.py`.
   - Pre-review self-audit: Monotonic capability revision, consent intersection, lease expiry, `PAUSE_ASK_USER` on `LOCAL_ONLY` or privacy/billing change, CAS fencing on `handoff_revision`, RLS enabled, `UNKNOWN` effect blocking.
3. **Track C — Deployment / Platform / Privacy / CI**:
   - Scope: `Dockerfile`, `build.sh`, `docker-first-images.hcl`, `docker-first-ci.yml`, `compose.yaml`, `app.py`, `ops.py`, `relay_main.py`, `privacy.py`, `deploy/README.md`, `docker-deployment.md`.
   - Pre-review self-audit: `0001..0077` untouched; `core-2g` default-off; single `ResourceGovernor` authority; `privacy-data-inventory.json` synced; Windows-only device scope explicitly reconciled for `SPEC-GAP-0099`.

- **Status**: Draft PR opened; independent reviewer subagent / human sign-off and final-HEAD GitHub Actions CI completion required before Wave 4 integrator merge.
