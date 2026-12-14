# CAMP-J — Deployment Flags, CAMP-E & CAMP-H Packaging Contract Evidence

## 1. Default-Off Core-2G & Optional Profile Semantics (`SPEC-GAP-0098`, `SPEC-GAP-0100`, `SPEC-GAP-0101`)
- `AIAGENT_DEVICE_ENABLED=0` and `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=0` remain default-off in production.
- Optional `device-gateway` service (`deploy/docker/compose.device-gateway.yaml`) runs non-root (`uid=10001`), read-only root filesystem, explicitly opt-in.
- `relay_main.py` and `ops.py` consume CAMP-H's event/watch worker availability contract (`resources.optional_workers_allowed()`) without duplicating CAMP-H worker implementation; `core-2g` keeps optional workers default-off.
- `aiagent_core.resources.ResourceGovernor` is the single active resource authority; `HostResourceGovernor` is a deprecated delegating shim.

## 2. Shared Packaging Contract with CAMP-E (Optional Cell Dev Toolchain) & Wave 4 Integrator (`R8-08`)
- `docs/10-infrastructure/docker-deployment.md` is provenance-pinned in `audit/muse/spec-provenance.json` (`e95d18382b9d8f7b4e5b626e0c70b70dddd20544`) and intentionally left unmodified in R8.
- **CAMP-E optional cell dev toolchain boundary (`INTERNAL_DEPENDENCY_PENDING`)**:
  - Core `api-runtime` and `device-gateway` Docker images stay minimal (no compilers, no Playwright, no React/Node runtime).
  - CAMP-E's optional sandbox/cell developer toolchain image (e.g., `cell-dev-toolchain`) is packaged as a separate opt-in profile/image consumed by CAMP-E sandbox execution, never baked into `core-2g` runtime images.
  - Final Dockerfile/Compose/CI cross-campaign integration (`E -> H -> J`) and final contiguous migration numbering (`0078+`) are owned by the Wave 4 integrator.
