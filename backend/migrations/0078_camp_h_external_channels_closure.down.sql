-- Revert 0078_camp_h_external_channels_closure

DROP TABLE IF EXISTS agent.event_ordering_seen_keys;
DROP TABLE IF EXISTS agent.event_ordering_watermarks;

DROP FUNCTION IF EXISTS agent.resolve_telegram_bot_webhook(text);
DROP TABLE IF EXISTS agent.telegram_approval_callbacks;
DROP TABLE IF EXISTS agent.telegram_bot_configs;

REVOKE DELETE ON agent.telegram_pairing_challenges, agent.telegram_pairings, agent.telegram_seen_updates FROM aiagent_ops;

ALTER TABLE agent.telegram_seen_updates
  DROP COLUMN IF EXISTS bot_ref;

ALTER TABLE agent.telegram_pairings
  DROP COLUMN IF EXISTS last_command_at,
  DROP COLUMN IF EXISTS chat_type,
  DROP COLUMN IF EXISTS telegram_user_id,
  DROP COLUMN IF EXISTS bot_ref;

REVOKE EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) FROM aiagent_runtime;
REVOKE EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid) FROM aiagent_runtime;
REVOKE EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid) FROM aiagent_runtime;

REVOKE INSERT ON agent.event_ingress_receipts FROM aiagent_relay;
REVOKE UPDATE (poll_lease_owner, poll_lease_expires_at, poll_lease_epoch) ON agent.event_subscriptions FROM aiagent_relay;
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
