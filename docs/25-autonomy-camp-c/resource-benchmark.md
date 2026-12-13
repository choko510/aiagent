# CAMP-C R16 Resource & Long-History Frontier Benchmark (`core-2g`)

- **Measured At**: `2026-12-13T09:54:02Z`
- **Environment**: Live PostgreSQL 15, `AIAGENT_PROFILE=test`, Python 3.13
- **Workload**:
  - 10 active Persistent Goals × 100 unchanged idle Heartbeat ticks (`evaluate_due_goals_tx`)
  - 60 historical Radar Discovery Frontier cycles (600 candidates persisted in `agent.discovery_frontiers`) × 30 bounded seen-candidate fingerprint lookups (`find_seen_candidate_fingerprints`)

| Metric | Measured Value | Budget / Gate | Status |
| --- | --- | --- | --- |
| Idle LLM Calls (100 ticks × 10 goals) | **0** | 0 | PASS |
| Idle Tasks Dispatched | **0** | 0 | PASS |
| Heartbeat Evaluation Latency (100 ticks) | p50 **0.27 ms**, p95 **0.32 ms**, max **3.71 ms** | < 50 ms p95 | PASS |
| Bounded Frontier Lookup (60 cycles / 600 cands) | p50 **0.83 ms**, p95 **1.33 ms**, max **2.71 ms** | < 50 ms p95 | PASS |
| Process RSS (`ru_maxrss`) | **47.79 MB -> 48.60 MB** (**+0.81 MB** delta) | `core-2g` (< 256 MB worker) | PASS |
| Total Process CPU Time | **0.050 s** | < 5.0 s | PASS |

All `core-2g` resource gates and long-history bounded frontier memory invariants pass with wide margin.
