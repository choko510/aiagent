# R16-10 — Resource & Latency Benchmark (`core-2g` Budget Verification)

- **Generated**: `2026-12-12T10:27:31.811199+00:00`
- **Environment**: Linux x86_64, Python 3.13.18, Playwright Chromium (on-demand), PostgreSQL 15.20

## Measured Results

| Workload | Iterations | Total Elapsed | Avg Latency | Traced Heap Peak |
|---|---:|---:|---:|---:|
| `TakeoverHandoffManager` full cycle (ticket -> redeem -> input -> handback) | 50 | 9.42 ms | 0.188 ms | 123.70 KiB |
| `WebExtractionService` bounded HTML + CAMP-G `CanonicalObservationV1` projection | 20 | 16,602.26 ms | 830.11 ms | 313.75 KiB |
| `AdaptiveDomMatcher` 300-card DOM relocation | 20 | 4,245.51 ms | 212.28 ms | 40.96 KiB |
| `PlaywrightBrowserWorker` cold start (on-demand Chromium) | 1 | 1,828.34 ms | 1,828.34 ms | — |
| `PlaywrightBrowserWorker` 2 live takeover inputs (fill + click) | 1 | 117.59 ms | 58.80 ms | — |

- **Process Max RSS (`ru_maxrss`)**: **70.25 MiB** (well within `core-2g` budget).
- **Optional SearXNG Compose Profile (`compose.searxng.yaml`)**: `0 MiB` impact when optional profile is inactive; capped at `mem_limit: 256m` when enabled.
