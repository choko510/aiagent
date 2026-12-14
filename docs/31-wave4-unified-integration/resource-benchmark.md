# Wave 4 Mixed-Workload Resource Benchmark (`W4-I06` / `FINAL-04`)

- **Final Code SHA**: `de4f7beeb7231fa6219b969515b8bc8ba17112a5`
- **Audited Hotfix SHA**: `92d1067b0af4e49baf04fbf34895ef7ec3bc2600`
- **Benchmark Classification**: `MIXED_WORKLOAD_SOAK` (`schemaVersion: 2.1`, `workloadMode: mixed`)
- **Provider Mode**: `local_test_fixture_via_sentinel` (`liveExternalProviderVerified: False`)
- **Overall Gate**: **`PASS`** (`ok: True`)
- **Verified CI Runs (Final HEAD `de4f7bee`)**:
  - Explicit `workflow_dispatch` Mixed-Workload Benchmark + Optional Dev Cell Smoke: `https://github.com/choko510/aiagent-md/actions/runs/49337910261` (`r1-07-compose-bench.json` captured at `2026-12-14T16:51:13.327256Z`, 3/3 profiles **PASS**)
  - PR `Docker-first Self-hosting CI`: `https://github.com/choko510/aiagent-md/actions/runs/49337932634` (**PASS**)

## Profile Results (`core-2g` / `standard-4g` / `expanded-8g`)

| Profile | Readyz | Idle Mem | Active Mem | Peak Container Mem | Post-Idle Reclaim | Peak CPU | LLM Calls (Sentinel) | Reliability | Gate |
|---|---|---|---|---|---|---|---|---|---|
| `core-2g` | 0.0134 s | 709.4 MiB | 741.2 MiB | 798.3 MiB | 741.1 MiB | 90.37% | 10 (14645 tok) | OOM=False, restarts=0 (10 containers) | **PASS** |
| `standard-4g` | 0.0078 s | 702.7 MiB | 753.2 MiB | 933.7 MiB | 752.7 MiB | 91.84% | 10 (14610 tok) | OOM=False, restarts=0 (10 containers) | **PASS** |
| `expanded-8g` | 0.0079 s | 808.3 MiB | 877.0 MiB | 1037.5 MiB | 877.0 MiB | 139.91% | 16 (23369 tok) | OOM=False, restarts=0 (11 containers) | **PASS** |

## Optional Dev Cell Image & `core-2g` Isolation (`FINAL-03`)
- **Default `core-2g` Cell Image Lean Check**: Verified `aiagent/cell:ci` contains zero SCIP indexers, `noul-testlint`, or `rust-analyzer` bloat.
- **Optional `aiagent/cell-dev-toolchain:ci` Real Smoke (`--network none`, Run `49337910261`)**:
  - Real SCIP Python index: `py.index.scip` (**715 bytes**)
  - Real SCIP `ts.index.scip` (**724 bytes**)
  - Real SCIP Rust index (`rust-analyzer scip .`): `rs.index.scip` (**258 bytes**)
  - Real `noul-testlint 0.1.1` dry-run: `NtlintDryRunEstimate(status='ESTIMATED', tests=1, files=1, questions=5, estimated_input_tokens=3773, displayed_usd='0.0002')`
  - Real `noul-testlint 0.1.1` full JSONL scan -> canonical Python Reviewer `parse_ntlint_jsonl`: `NtlintReport(status='REVIEW_REQUIRED', verdicts=5, findings=5, missing=0, unsure=0, failures=0)`
  - Real Environment Template offline restore & dependency reuse inside Cell: `python3 -m unittest` **PASS** (`Ran 1 test ... OK`)
