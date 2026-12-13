# Wave 3 Unified Integration Baseline

- **Repository**: `https://github.com/choko510/aiagent-md`
- **Base `main` HEAD**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (`APP_SCHEMA_VERSION = 74`)
- **Integration Branch**: `integration/wave3-unified-product-closure` (Draft PR `#191`)
- **Audit Ledger PR (Read-Only)**: `#174` @ `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Integrated Campaign PRs (Kept Draft)**:
  - **CAMP-B** (PR `#190` @ `0bcc5cccf43f4091568591e98de167142361186f`) — Self-Improving Skills, Memory, Hooks, Recipes & Plugins (`0075`)
  - **CAMP-C** (PR `#189` @ `231bac0c114ce52ffb8e7bdb67c581e3631e1937`) — Autonomous Discovery, Persistent Goals, Endless Run, Schedules & Notifications (`0076`)
  - **CAMP-F** (PR `#188` @ `26c4e603ffcd46025343d9332d450a22c504ef99`) — Commerce & Travel Connectors, Durable Quota Authority, OAuth & MCP Vault (`0077`)
- **Merge Sequence**: `CAMP-B (a2da112c)` -> `CAMP-C (084b5d05)` -> `CAMP-F (75f16312)` -> `W3 Unified Authority & E2E (2a70a1c5)` -> `CI/Compatibility Fixes (4ebc1c2d)` -> `W3-I08 P0/P1 Closure (5a07047a)`
- **Immutable Baselines**:
  - `backend/migrations/0001..0074` — byte-identical to `f7918f5f21ed9430e8892f77b889916c1a81e276`
  - `client/Cargo.lock` — byte-identical to `f7918f5f21ed9430e8892f77b889916c1a81e276`
- **Architecture Constraints Preserved**:
  - Docker-first, `core-2g`, Rust-only client, React-free, Idle Goal LLM calls = `0`, learning-disabled extra LLM calls = `0`.
