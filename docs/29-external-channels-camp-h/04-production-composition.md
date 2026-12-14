# R1 / R8-01 / R8-02 / R8-05 — Production Event Worker & Canonical Egress (`0057`, `0059`, `0098`)

## Canonical Connector Egress Authority (R8-01 / H-01 / P0)
- `aiagent_connectors/channel_egress.py` (`CanonicalChannelEgress`) eliminates direct `urllib` calls from production Gmail and Telegram paths.
- Enforces fail-closed invariants in production:
  - Sentinel control-plane permit required (`gmail_channel_read`, `telegram_channel_api` in `aiagent_sentinel/authority.py`) -> `SENTINEL_PERMIT_REQUIRED`.
  - Configured egress proxy required; zero direct HTTP fallback -> `EGRESS_PROXY_UNCONFIGURED`.
  - Canonical origin locked to official provider contracts (`https://gmail.googleapis.com`, `https://oauth2.googleapis.com`, `https://api.telegram.org`); rejects client-supplied arbitrary origins (`PRODUCTION_ORIGIN_MISMATCH`), non-HTTPS (`HTTPS_REQUIRED`), private/link-local targets (`PRIVATE_ORIGIN_FORBIDDEN`), and unapproved redirects.
  - Active runtime attestation required -> `ATTESTATION_DENIED`.
  - Registers and redacts OAuth/Bot tokens before logging or error emission.
- Local HTTP fixtures are strictly confined to explicit dev/test mode (`allow_local_fixture=True` rejected in production).

## Lazy Poller Initialization & Telegram Polling Composition (R8-02 / R8-05)
- Fixed `EventWorkerSupervisor.run_poll_cycle` so empty `connector_pollers` triggers configured `connector_pollers_factory` on demand with bounded retry backoff (`_poller_init_failures`, `_poller_init_next_retry_at`).
- `relay_main.py` and `app.py` wire `VaultGmailCredentialResolver`, `CampFQuotaPort`, `CanonicalChannelEgress`, `XAutonomousMonitorService`, and `TelegramPollingWorker` lazily without eager heavy imports.
- BE-P1-3 relay isolation preserved: `aiagent_relay` has zero direct `SELECT` on `agent.tasks`, `agent.runs`, `agent.notification_*`, or secret columns; terminal reconciliation uses narrow `SECURITY DEFINER` function `agent.list_unnotified_terminal_event_tasks(integer)`.

## R9-05 Real Production Role Composition
- Verified `relay_main._build_optional_runners(dbs["relay"], ...)` + `EventWorkerSupervisor.run_poll_cycle()` + `CampFQuotaPort(PostgresConnectorQuotaLedger(dbs["relay"]))` under the real `aiagent_relay` PostgreSQL role (`test_r9_05_real_production_composition_root_relay_and_api_roles_pg`).
- Migration `0078` grants only narrow, secret-free quota accounting privileges to `aiagent_relay` (`SELECT, INSERT, UPDATE` on `connector_quota_reservations` and `connector_quota_cooldowns`; read-only `SELECT` on `connector_quota_erasure_ledger` with RLS).
- BE-P1-3 isolation strictly preserved: `aiagent_relay` continues to receive `InsufficientPrivilege` on `connector_credential_refs`, `notification_bindings`, and secret tables.
