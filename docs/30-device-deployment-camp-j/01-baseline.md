# CAMP-J — Baseline & Supersession Ledger

- **Branch**: `integration/device-routing-deployment-closure`
- **Pinned Wave 4 Baseline SHA**: `3931af88c080f41b1b244a11d3a5df08ca23b42c` (Draft PR #192 `integration/wave4-unified-product-closure`)
- **Observed `main` SHA**: `939026be3ad265c5b7b3915d6ca2ad15d8c75241` (schema v77, PR #191)
- **Audit #174 Reference**: `8dacdc11a69049af098524333dccd3bba6a4b715` (`SPEC-GAP-0094..0102`, 9 findings)
- **Migrations**: `0001..0077` strictly immutable; provisional `0078_camp_j_device_routing_and_handoff.{up,down}.sql` added (`APP_SCHEMA_VERSION = 78`; final contiguous numbering assigned by Wave 4 integrator).
- **Architectural Supersession**:
  - Docker-first hardened Compose (ADR-043, #169) is production default; 2VM KVM (`compose.kvm-legacy.yaml`) is Legacy Isolation Profile.
  - React UI (ADR-036) is retired; Rust/WASM Web UI (`client/crates/client-app-web`) is bundled into the production `api` image (`/opt/aiagent/rust-web-dist`).
  - Local Device Agent is **Windows-only** (`client/windows/device-service`, `device-drivers`, `device-core`, `device-exec`); Android/iOS/Web are remote UI clients; Linux/macOS are desktop UI-only (supersedes multi-OS local device driver assumptions in `SPEC-GAP-0099`).
  - No resurrection of legacy `device-client/`, Tauri, React, or second runtime.
