# R3 / R8-03 / R8-04 / R8-05 — Telegram Identity, Durable Ingress & Polling (`0052`)

- **Identity & Pairing Authority (R8-03)**:
  - Unified pairing HMAC (`|` delimiter, shared `_telegram_pairing_secret`) across `telegram_service.py` and `completion_routes.py`.
  - Completing pairing requires verified Bot Update ownership proof (`/pair <nonce> <token>`) binding `(bot_ref, tenant_id, owner_user_id, workspace_id, chat_id, telegram_user_id, pairing_generation, bot_config_generation)`.
  - Cross-owner/workspace bot config or pairing overwrite rejected (`403`); legacy pairings with `telegram_user_id IS NULL` fail closed (`TELEGRAM_PAIRING_REAUTH_REQUIRED`).
  - Bot reconfiguration, webhook secret rotation, token update, or unpair/revoke increments generation and immediately invalidates stale authority.
- **Durable Ingress & Command Lifecycle (R8-04)**:
  - `telegram_seen_updates` tracks `RECEIVED` -> `CLAIMED` -> `EXECUTED`/`REJECTED`/`RETRY`/`UNKNOWN` + `reply_status`, closing the crash window between dedup registration and command execution.
  - Duplicate updates return idempotent cached result without double-executing commands; reply send failures or `UNKNOWN` Bot API outcomes never blindly re-execute or double-send.
  - `/task`, `/approve`, `/reject`, `/cancel`, `/pause`, `/resume` validate `request_sha256` digest, `record_version`, `goal_revision`, approval expiry, and revocation races via canonical command/approval CAS.
- **Polling & Webhook Operations (R8-05)**:
  - `TelegramPollingWorker` wired into `EventWorkerSupervisor` with strict webhook/polling mutual exclusion and bounded backoff.
  - Added `/v1/channels/telegram/bot/webhook/register` and `/v1/channels/telegram/bot/revoke` routes; updated `client/crates/client-transport/src/telegram.rs` (46/46 Rust tests PASS; `client/Cargo.lock` untouched).
- **External Gate**: Live Telegram Bot API token and public HTTPS webhook endpoint remain external gates.
