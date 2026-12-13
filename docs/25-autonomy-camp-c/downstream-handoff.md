# CAMP-C Downstream Handoff (Wave 3 Integration & External Gates)

- **Branch**: `integration/autonomous-discovery-persistent-goals-closure`
- **Base Main SHA**: `f7918f5f21ed9430e8892f77b889916c1a81e276`
- **Provisional Migration**: `backend/migrations/0075_camp_c_autonomy_closure.{up,down}.sql` (`APP_SCHEMA_VERSION = 75`)

## 1. Wave 3 Schema Numbering Integration Note
- Parallel branches use provisional consecutive numbers: CAMP-B = `0075`, **CAMP-C = `0075` (final Wave-3 integration candidate `0076`)**, CAMP-F = `0077`.
- When integrating CAMP-B and CAMP-C onto `main`, rename `0075_camp_c_autonomy_closure.{up,down}.sql` to `0076_camp_c_autonomy_closure.{up,down}.sql` and bump `APP_SCHEMA_VERSION` in `backend/packages/core/src/aiagent_core/migrate.py` alongside `test_combined_pg.py`, `test_combined_surface.py`, `test_r16_privacy_restore_regression.py`, `test_wave2_unified_product_e2e_pg.py`, and `test_camp_g_evidence_ocr_ingestion.py`.
- Migrations `0001..0074` were **never modified**.

## 2. Internal Parallel Dependencies (Wave 3)
1. **CAMP-B (`GOL-007` Feedback Port)**:
   - CAMP-C defines and consumes `FeedbackPort` / `PostgresFeedbackPort` in `backend/packages/automation/src/aiagent_automation/persistent_goal.py` and `autonomous_radar.py`.
   - Verified locally against PostgreSQL 15 with typed contract fixtures (`INTERNAL_DEPENDENCY_PENDING` until CAMP-B merges).
2. **CAMP-F (Merchant Connectors — Keepa / Buyback / Hotel)**:
   - CAMP-C does **not** duplicate merchant API clients.
   - Connectors plug into `ConnectorDiscoveryProviderPort` (`backend/packages/intelligence/src/aiagent_intelligence/autonomous_radar.py`) via `LiveToolGatewayRadarAdapter(connector_provider_port=...)` and `build_intelligence_router(radar_search_fn=..., radar_fetch_fn=..., radar_allowed_providers=..., radar_allowed_domains=...)`.
3. **CAMP-H (External Event Pollers & Delivery Adapters — Telegram / Gmail / X)**:
   - CAMP-C does **not** duplicate external pollers.
   - Pollers emit `AuthorizedEventWakeEnvelope` (`autonomous_radar.py`) and notifications flow through unified `route_notification_tx` -> `agent.notification_digest_queue` / `agent.notification_intents` -> `agent.outbox_messages`.

## 3. External Gates (Post-Integration Production Enablement)
- Live Search API / Web Fetch egress credentials and server-side allowlists (`radar_allowed_providers`, `radar_allowed_domains`).
- Live external notification delivery credentials (Telegram bot token, email/webhook endpoints) — delivery remains explicitly `delivered: false` until `NotificationDeliveryWorker` records a verified delivery receipt.
