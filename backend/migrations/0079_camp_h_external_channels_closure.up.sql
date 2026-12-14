-- 0079_camp_h_external_channels_closure (Wave 4 provisional 0078; final numbering assigned by integrator)
-- Adds durable schema support for CAMP-H / R8 + R9:
--  1. Event subscription notification binding + policy + durable poll lease/claim columns & relay grants (R1, R2, R5, R8-07, R9-02)
--  2. Event dispatch receipts terminal notification reconciliation columns & narrow grants (R5, R8-06, R9-02)
--  3. Runtime SECURITY DEFINER notification helper grants (BE-P1-3 preserved, R5, R8-06)
--  4. Telegram bidirectional bot configs (webhook/polling mutual exclusion, generation, backoff),
--     real Bot Update challenge verification, pairing identity/generation binding, durable update inbox
--     lifecycle (RECEIVED/CLAIMED/EXECUTED/REJECTED/RETRY/UNKNOWN) with claim_epoch, payload_digest,
--     (tenant_id, bot_ref, chat_id, update_id) PK, pending reply reconciliation, callback nonce/digest/generation
--     replay defense, and narrow SECURITY DEFINER webhook resolver (R3, R8-03, R8-04, R8-05, R9-01)
--  5. Durable event ordering watermarks & seen keys with claim_token/claim_epoch CAS, lifecycle states,
--     restore incarnation, bounded retention, and privacy erasure (R6, R8-08, R9-03)

-- 1. Event subscriptions: notification binding, policy, and durable poll lease columns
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
  cursor_json, last_error_code, updated_at,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions TO aiagent_relay;
GRANT INSERT ON agent.event_ingress_receipts TO aiagent_relay;

-- 2. Durable terminal notification reconciliation columns on event_dispatch_receipts (R8-06)
ALTER TABLE agent.event_dispatch_receipts
  ADD COLUMN IF NOT EXISTS terminal_notified_at timestamptz,
  ADD COLUMN IF NOT EXISTS terminal_status text
    CHECK (terminal_status IS NULL OR length(terminal_status) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS terminal_notification_intent_id uuid;

CREATE INDEX IF NOT EXISTS event_dispatch_receipts_unnotified_idx
  ON agent.event_dispatch_receipts (tenant_id, task_id)
  WHERE decision = 'dispatch' AND terminal_notified_at IS NULL;

GRANT SELECT, UPDATE (terminal_notified_at, terminal_status, terminal_notification_intent_id)
  ON agent.event_dispatch_receipts TO aiagent_runtime, aiagent_relay, aiagent_api;

-- 3. Allow aiagent_runtime to invoke narrow SECURITY DEFINER notification helpers (R5, BE-P1-3 preserved)
GRANT EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid)
  TO aiagent_runtime;
GRANT EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid)
  TO aiagent_runtime;
GRANT EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) TO aiagent_runtime;

-- 4. Telegram bidirectional channel durability (R3 / R8-03 / R8-04 / R8-05 / R9-01)
ALTER TABLE agent.telegram_pairing_challenges
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS verified_chat_id bigint,
  ADD COLUMN IF NOT EXISTS verified_telegram_user_id bigint,
  ADD COLUMN IF NOT EXISTS verified_chat_type text
    CHECK (verified_chat_type IS NULL OR verified_chat_type IN ('private', 'group', 'supergroup')),
  ADD COLUMN IF NOT EXISTS verified_update_id bigint,
  ADD COLUMN IF NOT EXISTS verified_at timestamptz;

ALTER TABLE agent.telegram_pairings
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS telegram_user_id bigint,
  ADD COLUMN IF NOT EXISTS chat_type text NOT NULL DEFAULT 'private'
    CHECK (chat_type IN ('private', 'group', 'supergroup')),
  ADD COLUMN IF NOT EXISTS last_command_at timestamptz,
  ADD COLUMN IF NOT EXISTS pairing_generation bigint NOT NULL DEFAULT 1 CHECK (pairing_generation >= 1),
  ADD COLUMN IF NOT EXISTS bot_config_generation bigint NOT NULL DEFAULT 1 CHECK (bot_config_generation >= 1),
  ADD COLUMN IF NOT EXISTS verified_via_bot_update boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS reauth_required boolean NOT NULL DEFAULT false;

ALTER TABLE agent.telegram_seen_updates
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'RECEIVED'
    CHECK (status IN ('RECEIVED', 'CLAIMED', 'EXECUTED', 'REJECTED', 'RETRY', 'UNKNOWN')),
  ADD COLUMN IF NOT EXISTS claimed_by text CHECK (claimed_by IS NULL OR length(claimed_by) BETWEEN 1 AND 128),
  ADD COLUMN IF NOT EXISTS claimed_at timestamptz,
  ADD COLUMN IF NOT EXISTS claim_epoch bigint NOT NULL DEFAULT 0 CHECK (claim_epoch >= 0),
  ADD COLUMN IF NOT EXISTS payload_digest char(64)
    CHECK (payload_digest IS NULL OR payload_digest ~ '^[0-9a-f]{64}$'),
  ADD COLUMN IF NOT EXISTS attempt_count int NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  ADD COLUMN IF NOT EXISTS last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) <= 128),
  ADD COLUMN IF NOT EXISTS result_json jsonb,
  ADD COLUMN IF NOT EXISTS reply_status text NOT NULL DEFAULT 'PENDING'
    CHECK (reply_status IN ('PENDING', 'SENT', 'FAILED', 'UNKNOWN', 'SKIPPED')),
  ADD COLUMN IF NOT EXISTS pending_reply_text text
    CHECK (pending_reply_text IS NULL OR length(pending_reply_text) <= 4096),
  ADD COLUMN IF NOT EXISTS pairing_generation bigint,
  ADD COLUMN IF NOT EXISTS bot_config_generation bigint,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE agent.telegram_seen_updates
  DROP CONSTRAINT IF EXISTS telegram_seen_updates_pkey,
  ADD CONSTRAINT telegram_seen_updates_pkey PRIMARY KEY (tenant_id, bot_ref, chat_id, update_id);

CREATE INDEX IF NOT EXISTS telegram_seen_updates_pending_reply_idx
  ON agent.telegram_seen_updates (tenant_id, bot_ref, updated_at)
  WHERE status = 'EXECUTED' AND reply_status = 'PENDING';

CREATE TABLE agent.telegram_bot_configs (
  tenant_id uuid NOT NULL,
  bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 64 AND bot_ref ~ '^[a-zA-Z0-9._-]+$'),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  mode text NOT NULL DEFAULT 'webhook' CHECK (mode IN ('webhook', 'polling')),
  active boolean NOT NULL DEFAULT true,
  config_generation bigint NOT NULL DEFAULT 1 CHECK (config_generation >= 1),
  bot_token_nonce bytea,
  bot_token_ciphertext bytea,
  bot_token_key_id text,
  webhook_secret_sha256 char(64) CHECK (webhook_secret_sha256 IS NULL OR webhook_secret_sha256 ~ '^[0-9a-f]{64}$'),
  webhook_url text CHECK (webhook_url IS NULL OR length(webhook_url) BETWEEN 8 AND 512),
  webhook_registered_at timestamptz,
  api_base_url text NOT NULL DEFAULT 'https://api.telegram.org' CHECK (length(api_base_url) BETWEEN 8 AND 512),
  last_update_id bigint NOT NULL DEFAULT 0 CHECK (last_update_id >= 0),
  poll_lease_owner text CHECK (poll_lease_owner IS NULL OR length(poll_lease_owner) BETWEEN 1 AND 128),
  poll_lease_expires_at timestamptz,
  poll_lease_epoch bigint NOT NULL DEFAULT 0 CHECK (poll_lease_epoch >= 0),
  consecutive_poll_failures int NOT NULL DEFAULT 0 CHECK (consecutive_poll_failures >= 0),
  poll_backoff_until timestamptz,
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
  pairing_generation bigint NOT NULL DEFAULT 1 CHECK (pairing_generation >= 1),
  bot_config_generation bigint NOT NULL DEFAULT 1 CHECK (bot_config_generation >= 1),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  decision_applied_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, callback_token_sha256)
);
CREATE INDEX telegram_approval_callbacks_exp_idx
  ON agent.telegram_approval_callbacks (tenant_id, expires_at)
  WHERE consumed_at IS NULL;

-- Narrow SECURITY DEFINER resolver for unauthenticated Telegram Bot API webhooks.
-- Never returns encrypted bot tokens; only returns verification metadata when scope is active.

-- Narrow SECURITY DEFINER helper for R8-06 terminal event-task notification reconciliation without exposing agent.tasks/runs SELECT to aiagent_relay (BE-P1-3).
CREATE FUNCTION agent.list_unnotified_terminal_event_tasks(p_limit integer DEFAULT 50)
RETURNS TABLE(
  tenant_id uuid,
  task_id uuid,
  run_id uuid,
  terminal_status text,
  result_summary text,
  error_code text
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = agent, pg_temp
AS $$
  SELECT d.tenant_id,
         d.task_id,
         COALESCE(r.id, t.active_run_id) AS run_id,
         t.status_code AS terminal_status,
         LEFT(COALESCE(r.result_text, ''), 400) AS result_summary,
         r.error_code
    FROM agent.event_dispatch_receipts d
    JOIN agent.tasks t
      ON t.tenant_id = d.tenant_id AND t.id = d.task_id
    LEFT JOIN LATERAL (
      SELECT r0.id, r0.result_text, r0.error_code
        FROM agent.runs r0
       WHERE r0.tenant_id = d.tenant_id AND r0.task_id = d.task_id
       ORDER BY r0.attempt_no DESC
       LIMIT 1
    ) r ON true
   WHERE d.decision = 'dispatch'
     AND d.task_id IS NOT NULL
     AND d.terminal_notified_at IS NULL
     AND t.status_code IN ('SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'EXPIRED', 'BUDGET_EXHAUSTED')
   ORDER BY t.updated_at ASC
   LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
$$;
REVOKE ALL ON FUNCTION agent.list_unnotified_terminal_event_tasks(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.list_unnotified_terminal_event_tasks(integer) TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

CREATE FUNCTION agent.resolve_telegram_bot_webhook(p_bot_ref text)
RETURNS TABLE(
  tenant_id uuid,
  bot_ref text,
  owner_user_id uuid,
  workspace_id uuid,
  mode text,
  active boolean,
  config_generation bigint,
  webhook_secret_sha256 char(64),
  api_base_url text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT b.tenant_id, b.bot_ref, b.owner_user_id, b.workspace_id,
         b.mode, b.active, b.config_generation, b.webhook_secret_sha256, b.api_base_url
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
GRANT EXECUTE ON FUNCTION agent.resolve_telegram_bot_webhook(text) TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

-- 5. Durable event ordering watermarks & seen keys (R6 / R8-08 / R9-03 / SPEC-GAP-0064)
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
  restore_incarnation bigint NOT NULL DEFAULT 0 CHECK (restore_incarnation >= 0),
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
  state text NOT NULL DEFAULT 'CLAIMED'
    CHECK (state IN ('CLAIMED', 'IN_FLIGHT', 'SUCCEEDED', 'RETRYABLE_FAILURE', 'UNKNOWN')),
  claim_token text CHECK (claim_token IS NULL OR length(claim_token) BETWEEN 1 AND 128),
  claim_epoch bigint NOT NULL DEFAULT 1 CHECK (claim_epoch >= 1),
  claimed_by text CHECK (claimed_by IS NULL OR length(claimed_by) BETWEEN 1 AND 128),
  plan_id text CHECK (plan_id IS NULL OR length(plan_id) BETWEEN 1 AND 256),
  goal_id uuid,
  goal_revision bigint CHECK (goal_revision IS NULL OR goal_revision >= 1),
  restore_incarnation bigint NOT NULL DEFAULT 0 CHECK (restore_incarnation >= 0),
  attempt_count int NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '90 days'),
  PRIMARY KEY (tenant_id, stream_kind, stream_key, event_key)
);
CREATE INDEX event_ordering_seen_keys_exp_idx
  ON agent.event_ordering_seen_keys (expires_at);

-- 6. RLS & least-privilege GRANTs for all new tables + privacy erasure DELETE grants for aiagent_ops
REVOKE ALL ON agent.telegram_bot_configs, agent.telegram_approval_callbacks,
  agent.event_ordering_watermarks, agent.event_ordering_seen_keys FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON agent.telegram_bot_configs, agent.telegram_approval_callbacks
  TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.telegram_seen_updates TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.telegram_pairing_challenges, agent.telegram_pairings TO aiagent_relay;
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

-- 7. Narrow CAMP-F quota accounting grants for aiagent_relay (zero secrets; preserves BE-P1-3 isolation)
GRANT SELECT, INSERT, UPDATE ON agent.connector_quota_reservations, agent.connector_quota_cooldowns TO aiagent_relay;
DROP POLICY IF EXISTS connector_quota_reservations_relay_all ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_relay_all ON agent.connector_quota_reservations
  TO aiagent_relay USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS connector_quota_cooldowns_relay_all ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_relay_all ON agent.connector_quota_cooldowns
  TO aiagent_relay USING (true) WITH CHECK (true);
GRANT SELECT ON agent.connector_quota_erasure_ledger TO aiagent_relay;
DROP POLICY IF EXISTS connector_quota_erasure_ledger_relay_read ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_relay_read ON agent.connector_quota_erasure_ledger
  FOR SELECT TO aiagent_relay USING (true);
-- ---------------------------------------------------------------------------
-- W4-I03 / H-FINAL-01: Durable Telegram Reply Outbox (PENDING -> SENDING -> SENT|FAILED|UNKNOWN)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.telegram_reply_outbox (
    reply_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 128),
    chat_id bigint NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    bot_generation bigint NOT NULL DEFAULT 1,
    pairing_generation bigint NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'SENDING', 'SENT', 'FAILED', 'UNKNOWN')
    ),
    claim_owner text,
    claim_epoch bigint NOT NULL DEFAULT 0,
    claimed_at timestamptz,
    http_status integer,
    error_code text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, bot_ref, idempotency_key),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces(tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_telegram_reply_outbox_status
    ON agent.telegram_reply_outbox (tenant_id, bot_ref, status, created_at DESC);

ALTER TABLE agent.telegram_reply_outbox ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.telegram_reply_outbox FROM PUBLIC;
ALTER TABLE agent.telegram_reply_outbox FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_telegram_reply_outbox_tenant ON agent.telegram_reply_outbox;
CREATE POLICY p_telegram_reply_outbox_tenant ON agent.telegram_reply_outbox
    FOR ALL
    TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops
    USING (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    )
    WITH CHECK (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.telegram_reply_outbox
    TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

-- ---------------------------------------------------------------------------
-- W4-I03 / H-FINAL-02: Narrow SECURITY DEFINER Gmail Polling Credential Vault RPCs
-- Preserves BE-P1-3: aiagent_relay NEVER receives direct SELECT/UPDATE on
-- agent.connector_connections or agent.connector_credential_refs.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent.resolve_gmail_polling_credential(
    p_tenant_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid
) RETURNS TABLE(
    credential_ref text,
    provider_id text,
    credential_type text,
    bound_origin text,
    conn_granted_scopes text[],
    cred_granted_scopes text[],
    secret_version integer,
    key_version text,
    sealed_nonce bytea,
    sealed_ciphertext bytea,
    expires_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RETURN;
    END IF;
    IF NOT agent.scope_active(p_tenant_id, p_owner_user_id, p_workspace_id) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT
        r.credential_ref,
        r.provider_id,
        r.credential_type,
        r.bound_origin,
        c.granted_scopes AS conn_granted_scopes,
        r.granted_scopes AS cred_granted_scopes,
        r.secret_version,
        r.key_version,
        r.sealed_nonce,
        r.sealed_ciphertext,
        r.expires_at
      FROM agent.connector_connections c
      JOIN agent.connector_credential_refs r
        ON r.tenant_id = c.tenant_id
       AND r.credential_ref = c.credential_ref
       AND r.owner_user_id = c.owner_user_id
       AND r.workspace_id = c.workspace_id
     WHERE c.tenant_id = p_tenant_id
       AND c.owner_user_id = p_owner_user_id
       AND c.workspace_id = p_workspace_id
       AND c.provider_id = 'google_gmail'
       AND c.enabled = true
       AND c.status = 'active'
       AND c.revoked_at IS NULL
       AND r.provider_id = 'google_gmail'
       AND r.credential_type = 'oauth2'
       AND r.state = 'ACTIVE'
       AND r.revoked_at IS NULL
       AND r.sealed_nonce IS NOT NULL
       AND r.sealed_ciphertext IS NOT NULL
     LIMIT 1;
END $$;
REVOKE ALL ON FUNCTION agent.resolve_gmail_polling_credential(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_gmail_polling_credential(uuid, uuid, uuid)
    TO aiagent_relay, aiagent_api, aiagent_tool_gateway, aiagent_ops;

CREATE OR REPLACE FUNCTION agent.rotate_gmail_polling_credential(
    p_tenant_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid,
    p_credential_ref text,
    p_expected_secret_version integer,
    p_new_nonce bytea,
    p_new_ciphertext bytea,
    p_new_key_version text,
    p_new_expires_at timestamptz
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
    v_new_version integer;
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH';
    END IF;
    IF NOT agent.scope_active(p_tenant_id, p_owner_user_id, p_workspace_id) THEN
        RAISE EXCEPTION 'SCOPE_INACTIVE';
    END IF;

    UPDATE agent.connector_credential_refs
       SET secret_version = secret_version + 1,
           key_version = p_new_key_version,
           sealed_nonce = p_new_nonce,
           sealed_ciphertext = p_new_ciphertext,
           expires_at = p_new_expires_at,
           updated_at = now()
     WHERE tenant_id = p_tenant_id
       AND owner_user_id = p_owner_user_id
       AND workspace_id = p_workspace_id
       AND credential_ref = p_credential_ref
       AND provider_id = 'google_gmail'
       AND credential_type = 'oauth2'
       AND state = 'ACTIVE'
       AND revoked_at IS NULL
       AND secret_version = p_expected_secret_version
     RETURNING secret_version INTO v_new_version;

    RETURN coalesce(v_new_version, 0);
END $$;
REVOKE ALL ON FUNCTION agent.rotate_gmail_polling_credential(
    uuid, uuid, uuid, text, integer, bytea, bytea, text, timestamptz
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.rotate_gmail_polling_credential(
    uuid, uuid, uuid, text, integer, bytea, bytea, text, timestamptz
) TO aiagent_relay, aiagent_api, aiagent_tool_gateway, aiagent_ops;
