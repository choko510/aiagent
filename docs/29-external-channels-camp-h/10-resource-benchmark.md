# R7 / R8-10 — Resource & Startup Benchmark

Measured on Linux x86_64 sandbox with Python 3.13 (`resource.getrusage(RUSAGE_SELF).ru_maxrss`) at R8 HEAD:

| Mode | RSS (MB) | Delta (MB) | LLM Calls | Heavy Eager Imports | Gate Decision |
|---|---:|---:|---:|---|---|
| `core-2g` disabled idle | 15.67 | 0.00 | 0 | `[]` | `EVENT_INGESTION_DISABLED` / `NOTIFICATION_AUTO_WORKER_DISABLED` |
| `standard-4g` opt-in loaded | 59.85 | +44.18 | 0 | `[]` | `OK_CONDITIONAL_PRODUCTION` (when opted in + keys + attestation) |

- Zero heavy libraries (`playwright`, `twscrape`, `torch`, `transformers`, `googleapiclient`) imported at startup or when all R8 external-channel modules (`channel_egress`, `telegram_service`, `gmail_client`, `service_worker`, `notification_intelligence`, `autonomous_radar`) are loaded.
- `core-2g` continues to block optional workers by default with 0 extra workers and 0 LLM calls.

## R9 Re-Verification
- Re-verified at R9 HEAD with `AIAGENT_RESOURCE_PROFILE=core-2g AIAGENT_EVENT_INGESTION_ENABLED=0 AIAGENT_EVENT_INGESTION_AUTO_WORKER=0 AIAGENT_WATCH_AUTO_DISPATCH_ENABLED=0`: `relay_main._build_optional_runners` returns `(None, None)` with `0` extra workers, `0` LLM calls, and `[]` eager heavy imports (`aiagent_event_ingestion`, `aiagent_automation`, `twscrape` all unloaded).
