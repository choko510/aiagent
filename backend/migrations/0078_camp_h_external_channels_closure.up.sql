-- 0078_camp_h_external_channels_closure (Wave 4 provisional 0078; final numbering assigned by integrator)
-- Adds durable schema support for CAMP-H:
--  1. Event subscription notification binding + policy + durable poll lease/claim columns & relay grants (R1, R2, R5)
--  2. Runtime SECURITY DEFINER notification helper grants (BE-P1-3 preserved, R5)
--  3. Telegram bidirectional bot configs (webhook/polling mutual exclusion), pairing identity binding,
--     callback nonce/digest replay defense, and narrow SECURITY DEFINER webhook resolver (R3)
--  4. Durable event ordering watermarks & seen keys with CAS + bounded retention + privacy erasure (R6)

-- 1. Event subscriptions: notification binding, policy, and durable poll lease columns (R1, R2, R5)
ALTER TABLE agent.event_subscriptions
  ADD COLUMN IF NOT EXISTS notification_binding_id uuid,
  ADD COLUMN IF NOT EXISTS notification_policy_json jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(notification_policy_json) = 'object'),
  ADD COLUMN IF NOT EXISTS poll_lease_owner text
    CHECK (poll_lease_owner IS NULL OR length(poll_lease_owner) BETWEEN 1 AND 128),
  ADD COLUMN IF NOT EXISTS poll_lease_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS poll_lease_epoch bigint NOT NULL DEFAULT 0 CHECK (poll_lease_epoch >= 0);

-- Preserve BE-P1-3: column-restricted grants only (never exposing webhook secret_* columns to aiagent_relay).
GRANT SELECT (
  notification_binding_id, notification_policy_json,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions TO aiagent_relay;
GRANT UPDATE (
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions TO aiagent_relay;
GRANT INSERT ON agent.event_ingress_receipts TO aiagent_relay;

-- 2. Allow aiagent_runtime to invoke narrow SECURITY DEFINER notification helpers (R5, BE-P1-3 preserved)
GRANT EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid)
  TO aiagent_runtime;
GRANT EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid)
  TO aiagent_runtime;
GRANT EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) TO aiagent_runtime;

-- 3. Telegram bidirectional channel durability (R3 / SPEC-GAP-0052)
ALTER TABLE agent.telegram_pairings
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS telegram_user_id bigint,
  ADD COLUMN IF NOT EXISTS chat_type text NOT NULL DEFAULT 'private'
    CHECK (chat_type IN ('private', 'group', 'supergroup')),
  ADD COLUMN IF NOT EXISTS last_command_at timestamptz;

ALTER TABLE agent.telegram_seen_updates
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64);

CREATE TABLE agent.telegram_bot_configs (
  tenant_id uuid NOT NULL,
  bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 64 AND bot_ref ~ '^[a-zA-Z0-9._-]+$'),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  mode text NOT NULL DEFAULT 'webhook' CHECK (mode IN ('webhook', 'polling')),
  active boolean NOT NULL DEFAULT true,
  bot_token_nonce bytea,
  bot_token_ciphertext bytea,
  bot_token_key_id text,
  webhook_secret_sha256 char(64) CHECK (webhook_secret_sha256 IS NULL OR webhook_secret_sha256 ~ '^[0-9a-f]{64}$'),
  api_base_url text NOT NULL DEFAULT 'https://api.telegram.org' CHECK (length(api_base_url) BETWEEN 8 AND 512),
  last_update_id bigint NOT NULL DEFAULT 0 CHECK (last_update_id >= 0),
  poll_lease_owner text CHECK (poll_lease_owner IS NULL OR length(poll_lease_owner) BETWEEN 1 AND 128),
  poll_lease_expires_at timestamptz,
  poll_lease_epoch bigint NOT NULL DEFAULT 0 CHECK (poll_lease_epoch >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, bot_ref),
  UNIQUE (bot_ref),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  CHECK ((active = false AND revoked_at IS NOT NULL) OR (active = true AND revoked_at IS NULL) OR (active = false AND revoked_at IS NULL))
);

CREATE TABLE agent.telegram_approval_callbacks (
  tenant_id uuid NOT NULL,
  callback_token_sha256 char(64) NOT NULL CHECK (callback_token_sha256 ~ '^[0-9a-f]{64}$'),
  bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 64),
  chat_id bigint NOT NULL,
  telegram_user_id bigint,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  approval_id uuid NOT NULL,
  intent_digest text NOT NULL CHECK (length(intent_digest) BETWEEN 1 AND 128),
  goal_revision bigint NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, callback_token_sha256)
);
CREATE INDEX telegram_approval_callbacks_exp_idx
  ON agent.telegram_approval_callbacks (tenant_id, expires_at)
  WHERE consumed_at IS NULL;

-- Narrow SECURITY DEFINER resolver for unauthenticated Telegram Bot API webhooks.
-- Never returns encrypted bot tokens; only returns verification metadata when scope is active.
CREATE FUNCTION agent.resolve_telegram_bot_webhook(p_bot_ref text)
RETURNS TABLE(
  tenant_id uuid,
  bot_ref text,
  owner_user_id uuid,
  workspace_id uuid,
  mode text,
  active boolean,
  webhook_secret_sha256 char(64),
  api_base_url text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT b.tenant_id, b.bot_ref, b.owner_user_id, b.workspace_id,
         b.mode, b.active, b.webhook_secret_sha256, b.api_base_url
    FROM agent.telegram_bot_configs b
    JOIN agent.tenants t ON t.id = b.tenant_id
    JOIN agent.tenant_memberships m ON m.tenant_id = b.tenant_id AND m.user_id = b.owner_user_id
    JOIN agent.users u ON u.id = b.owner_user_id
    JOIN agent.workspaces w ON w.tenant_id = b.tenant_id AND w.id = b.workspace_id AND w.owner_user_id = b.owner_user_id
   WHERE b.bot_ref = p_bot_ref
     AND t.disabled_at IS NULL
     AND m.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
   LIMIT 1
$$;
REVOKE ALL ON FUNCTION agent.resolve_telegram_bot_webhook(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_telegram_bot_webhook(text) TO aiagent_api, aiagent_runtime, aiagent_ops;

-- 4. Durable event ordering watermarks & seen keys (R6 / SPEC-GAP-0064)
CREATE TABLE agent.event_ordering_watermarks (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  stream_kind text NOT NULL CHECK (length(stream_kind) BETWEEN 1 AND 64),
  stream_key text NOT NULL CHECK (length(stream_key) BETWEEN 1 AND 256),
  last_revision bigint NOT NULL CHECK (last_revision >= 0),
  last_event_id text NOT NULL CHECK (length(last_event_id) BETWEEN 1 AND 256),
  goal_id uuid,
  goal_revision bigint CHECK (goal_revision IS NULL OR goal_revision >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '90 days'),
  PRIMARY KEY (tenant_id, stream_kind, stream_key)
);
CREATE INDEX event_ordering_watermarks_exp_idx
  ON agent.event_ordering_watermarks (expires_at);

CREATE TABLE agent.event_ordering_seen_keys (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  stream_kind text NOT NULL CHECK (length(stream_kind) BETWEEN 1 AND 64),
  stream_key text NOT NULL CHECK (length(stream_key) BETWEEN 1 AND 256),
  event_key text NOT NULL CHECK (length(event_key) BETWEEN 1 AND 256),
  revision bigint NOT NULL CHECK (revision >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '90 days'),
  PRIMARY KEY (tenant_id, stream_kind, stream_key, event_key)
);
CREATE INDEX event_ordering_seen_keys_exp_idx
  ON agent.event_ordering_seen_keys (expires_at);

-- 5. RLS & least-privilege GRANTs for all new tables + privacy erasure DELETE grants for aiagent_ops
REVOKE ALL ON agent.telegram_bot_configs, agent.telegram_approval_callbacks,
  agent.event_ordering_watermarks, agent.event_ordering_seen_keys FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON agent.telegram_bot_configs, agent.telegram_approval_callbacks
  TO aiagent_api, aiagent_runtime;
GRANT SELECT, DELETE ON agent.telegram_bot_configs, agent.telegram_approval_callbacks TO aiagent_ops;
GRANT DELETE ON agent.telegram_pairing_challenges, agent.telegram_pairings, agent.telegram_seen_updates TO aiagent_ops;

GRANT SELECT, INSERT, UPDATE ON agent.event_ordering_watermarks, agent.event_ordering_seen_keys
  TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, DELETE ON agent.event_ordering_watermarks, agent.event_ordering_seen_keys TO aiagent_ops;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'telegram_bot_configs',
    'telegram_approval_callbacks',
    'event_ordering_watermarks',
    'event_ordering_seen_keys'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_runtime, aiagent_model_gateway,
      aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;
