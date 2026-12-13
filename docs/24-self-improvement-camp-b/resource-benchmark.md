# CAMP-B Resource Benchmark (`core-2g` Self-Host Profile)

Updated: `2026-12-13T09:39:20Z` (R16 Closure)

## Packaging & Container Footprint (`R16-01 / B-01`)
- Shared middleware contracts (`MiddlewarePhase`, `MiddlewareContext`, `MiddlewareDecision`) extracted to `aiagent_domain.middleware_contract`.
- Production `api` container has **zero** dependency on `aiagent_runtime`; verified via `Clean Self-hosting Docker Smoke` and `Build & Entrypoint-Verify All 8 Images`.
- **0 new resident services**, **0 new ML models**, **0 new third-party dependencies**.

## Runtime Overhead & Learning-Disabled Guarantee (`R16-03 / R16-04 / R16-07`)
- **Extra LLM Calls when learning disabled**: `0` (verified in `test_r16_03_08` and `test_r16_07`).
- **Hook Dispatch Latency (p95)**: `< 50 ms` across 20 sequential invocations on PG15 (`test_r13_02`).
- **Bounded Memory Structures**:
  - `RuntimeWorker._run_learning_pins`: bounded `OrderedDict` (max `2048` entries, popped on run exit).
  - `ManagedRuntimeHookExtension._seen_events`: bounded `OrderedDict` LRU (max `4096` entries).
- **Docker `core-2g` Profile**: Validated via `Docker Compose, Seccomp & Installer Validation`, `Docker ASR Product E2E`, and `Universal Connectivity & core-2g Benchmark`.
