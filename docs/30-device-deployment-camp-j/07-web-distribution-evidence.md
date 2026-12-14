# CAMP-J — R4 Production Rust/WASM Web Distribution Evidence (0097)

- **Container Packaging**:
  - `deploy/docker/Dockerfile` adds multi-stage `rust-web-builder` (`rust:1-slim-bookworm` + `wasm-bindgen-cli 0.2.130` + `client/scripts/build-web-wasm.sh`, zero JS-runtime/React/dev server) and `api-runtime` target copying `/opt/aiagent/rust-web-dist` into `api` and `all` images with `ENV AIAGENT_RUST_WEB_DIST_DIR=/opt/aiagent/rust-web-dist` (skipped by BuildKit for `runtime`, `gateways`, `sentinel`, `migrate`).
  - `deploy/docker/build.sh` and `.github/ci/docker-first-images.hcl` target `api-runtime` for `api`/`all` and verify `/opt/aiagent/rust-web-dist/index.html` and `/opt/aiagent/rust-web-dist/pkg/client_app_web_bg.wasm` at entrypoint check.
  - `deploy/compose/compose.yaml` sets `AIAGENT_RUST_WEB_DIST_DIR: ${AIAGENT_RUST_WEB_DIST_DIR:-/opt/aiagent/rust-web-dist}` on `api`.
- **HTTP Headers, CSP & Cache Boundaries (`backend/packages/api/src/aiagent_api/app.py`)**:
  - `GET /`: `Cache-Control: no-cache`, strict CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; ... frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, zero React markers.
  - `GET /pkg/*` (`.wasm`, `.js`): `Cache-Control: public, max-age=3600, immutable`, `application/wasm` media type.
  - `GET /recovery`: React-free static recovery page with `Cache-Control: no-store`.
- **Verification**: `tests/test_rust_web_route.py` + `tests/test_camp_j_device_routing_handoff_pg.py` PASS; live Docker Compose HTTP verification wired into `backend/tools/docker_prod_e2e.py` (`step_09_verify_healthz_and_readyz`) for CI execution.
