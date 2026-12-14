DROP FUNCTION IF EXISTS agent.rotate_gmail_polling_credential(uuid, uuid, uuid, text, integer, bytea, bytea, text, timestamptz);
DROP FUNCTION IF EXISTS agent.resolve_gmail_polling_credential(uuid, uuid, uuid);
DROP TABLE IF EXISTS agent.telegram_reply_outbox CASCADE;
DROP POLICY IF EXISTS connector_quota_erasure_ledger_relay_read ON agent.connector_quota_erasure_ledger;
REVOKE SELECT ON agent.connector_quota_erasure_ledger FROM aiagent_relay;
DROP POLICY IF EXISTS connector_quota_cooldowns_relay_all ON agent.connector_quota_cooldowns;
DROP POLICY IF EXISTS connector_quota_reservations_relay_all ON agent.connector_quota_reservations;
REVOKE SELECT, INSERT, UPDATE ON agent.connector_quota_reservations, agent.connector_quota_cooldowns FROM aiagent_relay;
DROP FUNCTION IF EXISTS agent.list_unnotified_terminal_event_tasks(integer);
-- Revert 0079_camp_h_external_channels_closure

DROP TABLE IF EXISTS agent.event_ordering_seen_keys;
DROP TABLE IF EXISTS agent.event_ordering_watermarks;

DROP FUNCTION IF EXISTS agent.resolve_telegram_bot_webhook(text);
DROP TABLE IF EXISTS agent.telegram_approval_callbacks;
DROP TABLE IF EXISTS agent.telegram_bot_configs;

REVOKE DELETE ON agent.telegram_pairing_challenges, agent.telegram_pairings, agent.telegram_seen_updates FROM aiagent_ops;
REVOKE SELECT, INSERT, UPDATE ON agent.telegram_pairing_challenges, agent.telegram_pairings FROM aiagent_relay;
REVOKE SELECT, INSERT, UPDATE ON agent.telegram_seen_updates FROM aiagent_relay;
REVOKE UPDATE ON agent.telegram_seen_updates FROM aiagent_api, aiagent_runtime;

DROP INDEX IF EXISTS agent.telegram_seen_updates_pending_reply_idx;

ALTER TABLE agent.telegram_seen_updates
  DROP CONSTRAINT IF EXISTS telegram_seen_updates_pkey,
  ADD CONSTRAINT telegram_seen_updates_pkey PRIMARY KEY (tenant_id, chat_id, update_id);

ALTER TABLE agent.telegram_seen_updates
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS bot_config_generation,
  DROP COLUMN IF EXISTS pairing_generation,
  DROP COLUMN IF EXISTS pending_reply_text,
  DROP COLUMN IF EXISTS reply_status,
  DROP COLUMN IF EXISTS result_json,
  DROP COLUMN IF EXISTS last_error_code,
  DROP COLUMN IF EXISTS attempt_count,
  DROP COLUMN IF EXISTS payload_digest,
  DROP COLUMN IF EXISTS claim_epoch,
  DROP COLUMN IF EXISTS claimed_at,
  DROP COLUMN IF EXISTS claimed_by,
  DROP COLUMN IF EXISTS status,
  DROP COLUMN IF EXISTS bot_ref;

ALTER TABLE agent.telegram_pairings
  DROP COLUMN IF EXISTS reauth_required,
  DROP COLUMN IF EXISTS verified_via_bot_update,
  DROP COLUMN IF EXISTS bot_config_generation,
  DROP COLUMN IF EXISTS pairing_generation,
  DROP COLUMN IF EXISTS last_command_at,
  DROP COLUMN IF EXISTS chat_type,
  DROP COLUMN IF EXISTS telegram_user_id,
  DROP COLUMN IF EXISTS bot_ref;

ALTER TABLE agent.telegram_pairing_challenges
  DROP COLUMN IF EXISTS verified_at,
  DROP COLUMN IF EXISTS verified_update_id,
  DROP COLUMN IF EXISTS verified_chat_type,
  DROP COLUMN IF EXISTS verified_telegram_user_id,
  DROP COLUMN IF EXISTS verified_chat_id,
  DROP COLUMN IF EXISTS bot_ref;

REVOKE EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) FROM aiagent_runtime;
REVOKE EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid) FROM aiagent_runtime;
REVOKE EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid) FROM aiagent_runtime;

REVOKE SELECT, UPDATE (terminal_notified_at, terminal_status, terminal_notification_intent_id)
  ON agent.event_dispatch_receipts FROM aiagent_runtime, aiagent_relay, aiagent_api;
DROP INDEX IF EXISTS agent.event_dispatch_receipts_unnotified_idx;
ALTER TABLE agent.event_dispatch_receipts
  DROP COLUMN IF EXISTS terminal_notification_intent_id,
  DROP COLUMN IF EXISTS terminal_status,
  DROP COLUMN IF EXISTS terminal_notified_at;

REVOKE INSERT ON agent.event_ingress_receipts FROM aiagent_relay;
REVOKE UPDATE (
  cursor_json, last_error_code, updated_at,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions FROM aiagent_relay;
REVOKE SELECT (
  notification_binding_id, notification_policy_json,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions FROM aiagent_relay;

ALTER TABLE agent.event_subscriptions
  DROP COLUMN IF EXISTS poll_lease_epoch,
  DROP COLUMN IF EXISTS poll_lease_expires_at,
  DROP COLUMN IF EXISTS poll_lease_owner,
  DROP COLUMN IF EXISTS notification_policy_json,
  DROP COLUMN IF EXISTS notification_binding_id;
