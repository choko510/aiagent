# CAMP-J — R2 Persistent Local/Cloud Routing & Handoff Evidence (0095)

- **Schema (`0078_camp_j_device_routing_and_handoff.up.sql`)**:
  - Extends `agent.device_identities` with `advertised_capabilities`, `capability_revision`, `os_name`, `sdk_tags`, `has_gpu`, `usb_devices`, `free_ram_mb`, `healthy`, `presence_lease_expires_at`.
  - Adds RLS-protected `agent.device_task_handoffs` keyed by `(tenant_id, task_id)` with `handoff_revision`, `active_device_id`, `routing_policy`, `checkpoint_id`, `checkpoint_sha256`, `artifact_refs_json`, and foreign-key integrity under canonical Task/Run/Device authority.
- **PG15 Verified Invariants (`backend/tests/test_camp_j_device_routing_handoff_pg.py`)**:
  - Monotonic capability revision fencing (`STALE_CAPABILITY_REVISION` rejects `rev <= current`).
  - Consent intersection: advertised capabilities are intersected with active `agent.device_consents` grants.
  - Presence lease expiry automatically excludes stale/offline devices.
  - No silent cloud fallback: `RoutingPolicy.LOCAL_ONLY` or `changes_privacy_or_billing_on_cloud=True` returns `RouteTarget.PAUSE_ASK_USER`; cloud fallback occurs only under `PREFER_LOCAL_ALLOW_CLOUD` without privacy/billing change.
  - Persistent CAS handoff survives store restart, rejects expired grants (`EXPIRED_GRANT`), rejects cross-owner/tenant access, rejects two-device races via `expected_revision` CAS, rejects revoked target devices, and blocks handoff while unresolved `UNKNOWN` effects exist.
- **REST & WSS Wiring**: `POST /v1/devices/{device_id}/capabilities`, `POST /v1/devices/route`, `POST /v1/devices/handoffs`, `GET /v1/devices/handoffs/{task_id}`, `POST /v1/devices/handoffs/{task_id}/transfer`, plus `device_gateway/wss.py` persisting live capability ads.
