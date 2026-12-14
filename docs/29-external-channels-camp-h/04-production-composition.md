# R1 — Production Event Worker Composition & CAMP-J Handoff (`0057`, `0059`, `0098`)

## Granular Capability Gates (`aiagent_core.config`)
- `event_ingestion_availability_decision`: requires `AIAGENT_EVENT_INGESTION_ENABLED=1` + (in production) `AIAGENT_EVENT_INGESTION_PRODUCTION_OPT_IN=1`, non-`core-2g` profile (or `AIAGENT_ALLOW_OPTIONAL_WORKERS=1`), valid `AIAGENT_EVENT_INGESTION_SECRET_KEYS`, and active attestation.
- `watch_auto_dispatch_availability_decision`: requires `AIAGENT_WATCH_AUTO_DISPATCH_ENABLED=1` + production opt-in + profile feasibility + attestation.
- `change_intelligence_availability_decision`: requires `AIAGENT_CHANGE_INTELLIGENCE_ENABLED=1` + production opt-in + profile feasibility + attestation.
- `notification_auto_worker_availability_decision`: requires `AIAGENT_NOTIFICATION_AUTO_WORKER=1` + `AIAGENT_NOTIFICATION_PRODUCTION_OPT_IN=1` + profile feasibility + valid `AIAGENT_NOTIFICATION_SECRET_KEYS` + attestation.

## Lazy Poller Wiring & Relay Isolation (BE-P1-3)
- `relay_main.py` and `app.py` pass a lazy `connector_pollers_factory` to `EventWorkerSupervisor` so zero heavy provider modules load at startup or when disabled.
- `EventWorkerSupervisor` enforces durable DB leases (`claim_poll_lease`/`release_poll_lease`), bounded `max_concurrent_polls`, and runtime attestation checks.
- BE-P1-3 preserved: `aiagent_relay` has column-restricted grants on `event_subscriptions` (no `secret_*` columns) and zero direct `SELECT` on `notification_bindings`, `notification_intents`, or `notification_attempts` (verified in `test_r1` and `test_phase6_integration.py`).
