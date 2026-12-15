# CAMP-J — Resource Profile (`core-2g`) & Overhead Evidence

- **Optional Worker / Device Disabled Overhead**:
  - On `core-2g`, `resources.optional_workers_allowed()` returns `False`, preventing Watch and Event Ingestion optional workers from spawning in `relay_main.py`.
  - With `AIAGENT_DEVICE_ENABLED=0` and `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=0`, the `device-gateway` container is excluded from default Compose startup (opt-in `--profile device` only), adding 0 MiB RSS overhead to default `core-2g` deployments.
  - `api` image Rust/WASM bundle (`/opt/aiagent/rust-web-dist`) is pure static assets served by existing FastAPI `FileResponse` with zero JS-bundler/Vite sidecar process overhead.
- **Benchmark Harness**: Full Compose soak/pressure benchmark (`docker_soak_bench.py --profile core-2g`) executes in `docker-first-ci.yml` on GitHub Actions Linux runner.
