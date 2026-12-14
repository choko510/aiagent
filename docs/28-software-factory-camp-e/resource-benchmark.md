# CAMP-E `core-2g` Resource & Idle Overhead Benchmark

Measured on Linux x86_64 sandbox with PostgreSQL 15.20 (`AIAGENT_PROFILE=production`):

| Mode | `development_allowed` | Always-On Dev Workers | Extra LLM Calls | Peak RSS (`max_rss_mib`) | Wall Time (`wall_ms`) |
| --- | --- | --- | --- | --- | --- |
| Default Disabled Production (`AIAGENT_PROFILE=production`, no opt-in) | `false` | `0` | `0` | `15.57 MiB` | `57.79 ms` |
| Active CAMP-E Modules Loaded | `true` (attested opt-in) | `0` (on-demand only) | `0` (unless Expert Advisor enabled with consent) | `44.94 MiB` | `348.49 ms` |

## Packaging Impact
- `deploy/docker/Dockerfile.cell`: **0 bytes added** (restored cleanly to pinned baseline `3931af88c080f41b1b244a11d3a5df08ca23b42c`).
- Optional SCIP + ntlint toolchain lives strictly in `deploy/docker/Dockerfile.cell-dev-toolchain` and is never pulled into default `core-2g` deployments.
