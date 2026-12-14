# R7 — Resource & Startup Benchmark

Measured on Linux x86_64 sandbox with Python 3.13.18 (`resource.getrusage(RUSAGE_SELF).ru_maxrss`):

| Mode | RSS (MB) | Delta (MB) | LLM Calls | Heavy Eager Imports | Gate Decision |
|---|---:|---:|---:|---|---|
| `core-2g` disabled idle | 43.99 | 0.00 | 0 | `[]` | `EVENT_INGESTION_DISABLED` / `NOTIFICATION_AUTO_WORKER_DISABLED` |
| `standard-4g` opt-in loaded | 60.71 | +16.71 | 0 | `[]` | `OK_CONDITIONAL_PRODUCTION` (when opted in + keys + attestation) |

- Zero heavy libraries (`playwright`, `twscrape`, `torch`, `transformers`, `googleapiclient`) imported at startup or when optional pollers are enabled.
- `core-2g` blocks optional workers by default (`EVENT_INGESTION_RESOURCE_PROFILE_CORE_2G_BLOCKED`, `NOTIFICATION_AUTO_WORKER_RESOURCE_PROFILE_CORE_2G_BLOCKED`).
