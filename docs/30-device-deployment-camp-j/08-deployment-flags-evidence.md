# CAMP-J — R5 Deployment Semantics & Flag Contract Evidence (0098, 0100, 0101)

- **0098 (CAMP-H Watch/Event Worker Contract)**:
  - `relay_main.py` `_build_optional_runners` and `ops.py` `evaluate_features()` consume CAMP-H's `watch_auto_dispatch_availability_decision` / `event_ingestion_availability_decision` and enforce `resources.optional_workers_allowed()` (`False` on `core-2g` / `development-core-2g`).
  - Verified in `test_camp_j_device_routing_handoff_pg.py::test_r5_deployment_flags_core2g_default_off_and_single_resource_governor`.
- **0100 (Single Active Resource Governor)**:
  - Verified `aiagent_core.resources.ResourceGovernor` is the sole active cgroup/RSS/PSI/queue-depth authority; `HostResourceGovernor` in `resource_governor.py` is a deprecated compatibility shim delegating to `ResourceGovernor` (`test_r3_resource_governor.py` PASS).
- **0101 (Docs/Env/CLI Synchronization)**:
  - Updated `deploy/README.md` and `docs/10-infrastructure/docker-deployment.md` to reflect ADR-043 Docker-first default, 2VM KVM as Legacy Isolation Profile, Rust/WASM Web UI bundled in `api`, Windows-only Local Device Agent, Docker Ed25519 attestation (`/run/aiagent/attestation`), and `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=0` default-off.
