# Wave 4 Mixed-Workload Resource Benchmark (`W4-I06`)

- **Benchmark Classification**: `MIXED_WORKLOAD_SOAK` (`schemaVersion: 2.1`, `workloadMode: mixed`)
- **Provider Mode**: `local_test_fixture_via_sentinel` (`liveExternalProviderVerified: False`)
- **Overall Gate**: **`PASS`** (`ok: True`)
- **Verified CI Runs**:
  - `https://github.com/choko510/aiagent-md/actions/runs/49298221175` (`r1-07-compose-bench.json` captured at `2026-12-14T13:48:12.411850Z`, 3/3 profiles PASS)
  - `https://github.com/choko510/aiagent-md/actions/runs/49303711357` (`Real Full-Stack Docker Compose Mixed-Workload Benchmark (R1-07 / R2-06)` PASS on `5b88ed29`)

## Profile Results (`core-2g` / `standard-4g` / `expanded-8g`)

| Profile | Readyz | Idle Mem | Active Mem | Peak Container Mem | Peak RSS | Post-Idle Reclaim | Peak CPU | LLM Calls (Sentinel) | Reliability | Gate |
|---|---|---|---|---|---|---|---|---|---|---|
| `core-2g` | 0.0183 s | 705.4 MiB | 739.7 MiB | 938.8 MiB | 914.7 MiB | 739.1 MiB | 99.65% | 8 (11702 tok) | OOM=False, restarts=0 | **PASS** |
| `standard-4g` | 0.0105 s | 701.1 MiB | 750.7 MiB | 840.0 MiB | 916.1 MiB | 751.0 MiB | 109.73% | 10 (14610 tok) | OOM=False, restarts=0 | **PASS** |
| `expanded-8g` | 0.0106 s | 820.4 MiB | 879.2 MiB | 1058.8 MiB | 1057.6 MiB | 887.2 MiB | 130.36% | 12 (17483 tok) | OOM=False, restarts=0 | **PASS** |

## Posture & Invariant Verification
- **Docker-first / `core-2g` preserved**: Peak container memory on `core-2g` remained `938.8 MiB` (well within the 2 GiB envelope) with `0` OOM kills, `0` restarts, `taskSuccessRate = 1.0`, and `postIdleChromiumReclaimed = True`.
- **Optional Dev Cell Toolchain isolated**: `Verify default core-2g cell image stays lean (zero SCIP/ntlint bloat)` verified that `aiagent/cell:ci` contains zero `/usr/local/lib/scip-python`, `/usr/local/lib/scip-typescript`, `/usr/local/lib/aiagent-ntlint`, or `/usr/local/bin/rust-analyzer` bloat; those live strictly in opt-in `deploy/docker/Dockerfile.cell-dev-toolchain`.
- **Idle & Learning-Disabled Posture**: Zero unsolicited idle LLM calls and zero extra calls when learning is disabled.
