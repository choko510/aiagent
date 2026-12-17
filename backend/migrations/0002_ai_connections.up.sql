-- 0002_ai_connections.up.sql
-- Forward-only schema for v0.4 AI Connection Management, Model Catalog Auto-Sync,
-- Local AI Host Allowlist, and Official CLI Connections / One-Time Import Tickets.

CREATE TABLE IF NOT EXISTS agent.ai_connections (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 120),
  provider_id text NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 64),
  route_kind text NOT NULL CHECK (
    route_kind IN ('native', 'litellm', 'openai_compatible', 'official_cli', 'official_oauth')
  ),
  storage_target text NOT NULL DEFAULT 'server' CHECK (storage_target IN ('server', 'device_only')),
  normalized_endpoint text CHECK (normalized_endpoint IS NULL OR length(normalized_endpoint) BETWEEN 1 AND 1024),
  auth_mode text NOT NULL DEFAULT 'api_key' CHECK (auth_mode IN ('api_key', 'none', 'oauth', 'cli_transfer')),
  encrypted_secret bytea,
  secret_key_id text CHECK (secret_key_id IS NULL OR length(secret_key_id) BETWEEN 1 AND 64),
  secret_generation bigint NOT NULL DEFAULT 1 CHECK (secret_generation >= 1),
  default_model text CHECK (default_model IS NULL OR length(default_model) BETWEEN 1 AND 256),
  allowed_purposes jsonb NOT NULL DEFAULT '["chat"]'::jsonb CHECK (jsonb_typeof(allowed_purposes) = 'array'),
  allow_autonomous boolean NOT NULL DEFAULT false,
  allow_metered_fallback boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'unverified' CHECK (
    status IN ('connected', 'unverified', 'offline', 'permission_denied', 'invalid_key', 'quota_exhausted', 'revoked')
  ),
  last_verified_at timestamptz,
  last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) BETWEEN 1 AND 128),
  schema_revision integer NOT NULL DEFAULT 1 CHECK (schema_revision >= 1),
  config_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config_json) = 'object'),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id)
);

CREATE INDEX IF NOT EXISTS ai_connections_owner_idx
  ON agent.ai_connections (tenant_id, owner_user_id, workspace_id, updated_at DESC)
  WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS agent.ai_connection_models (
  tenant_id uuid NOT NULL,
  connection_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  provider_id text NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 64),
  model_id text NOT NULL CHECK (length(model_id) BETWEEN 1 AND 256),
  version_id text NOT NULL DEFAULT '' CHECK (length(version_id) <= 128),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 256),
  source text NOT NULL CHECK (length(source) BETWEEN 1 AND 64),
  observed_at timestamptz NOT NULL DEFAULT now(),
  availability text NOT NULL DEFAULT 'unverified' CHECK (
    availability IN ('verified', 'unverified', 'deprecated', 'unavailable')
  ),
  is_new boolean NOT NULL DEFAULT false,
  changed boolean NOT NULL DEFAULT false,
  deprecated boolean NOT NULL DEFAULT false,
  deprecation_date text,
  replacement_model text,
  capabilities_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(capabilities_json) = 'object'),
  limits_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(limits_json) = 'object'),
  pricing_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(pricing_json) = 'object'),
  pricing_generation bigint NOT NULL DEFAULT 1 CHECK (pricing_generation >= 1),
  manual_overrides_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(manual_overrides_json) = 'object'),
  base_snapshot_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(base_snapshot_json) = 'object'),
  conflicts_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(conflicts_json) = 'array'),
  sync_generation bigint NOT NULL DEFAULT 1 CHECK (sync_generation >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, connection_id, model_id, version_id),
  FOREIGN KEY (tenant_id, connection_id)
    REFERENCES agent.ai_connections(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ai_connection_models_owner_idx
  ON agent.ai_connection_models (tenant_id, owner_user_id, provider_id, model_id);

CREATE TABLE IF NOT EXISTS agent.ai_catalog_sync_state (
  tenant_id uuid NOT NULL,
  scope_key text NOT NULL CHECK (length(scope_key) BETWEEN 1 AND 128),
  connection_id uuid,
  status text NOT NULL DEFAULT 'idle' CHECK (status IN ('idle', 'syncing', 'ok', 'degraded', 'failed')),
  last_success_at timestamptz,
  last_attempt_at timestamptz,
  last_error_code text,
  snapshot_hash char(64),
  model_count integer NOT NULL DEFAULT 0 CHECK (model_count >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, scope_key)
);

CREATE TABLE IF NOT EXISTS agent.ai_local_host_allowlist (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  scheme text NOT NULL CHECK (scheme IN ('http', 'https')),
  host text NOT NULL CHECK (length(host) BETWEEN 1 AND 255),
  port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  path_prefix text NOT NULL DEFAULT '/' CHECK (length(path_prefix) BETWEEN 1 AND 256),
  allow_unauthenticated_http boolean NOT NULL DEFAULT false,
  approved_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id)
);

CREATE INDEX IF NOT EXISTS ai_local_host_allowlist_active_idx
  ON agent.ai_local_host_allowlist (tenant_id, owner_user_id, workspace_id)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS agent.ai_cli_connections (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  cli_kind text NOT NULL CHECK (cli_kind IN ('codex_cli', 'claude_code_cli')),
  server_label text NOT NULL CHECK (length(server_label) BETWEEN 1 AND 120),
  status text NOT NULL DEFAULT 'pending_verification' CHECK (
    status IN ('connected', 'pending_verification', 'reconnect_required', 'quota_exhausted', 'cli_incompatible', 'revoked')
  ),
  encrypted_secret bytea,
  secret_key_id text CHECK (secret_key_id IS NULL OR length(secret_key_id) BETWEEN 1 AND 64),
  secret_generation bigint NOT NULL DEFAULT 1 CHECK (secret_generation >= 1),
  quota_remaining_json jsonb,
  quota_observed_at timestamptz,
  last_verified_at timestamptz,
  last_error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id)
);

CREATE INDEX IF NOT EXISTS ai_cli_connections_owner_idx
  ON agent.ai_cli_connections (tenant_id, owner_user_id, cli_kind)
  WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS agent.ai_cli_import_tickets (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  cli_kind text NOT NULL CHECK (cli_kind IN ('codex_cli', 'claude_code_cli')),
  device_id text NOT NULL CHECK (length(device_id) BETWEEN 1 AND 128),
  server_id text NOT NULL CHECK (length(server_id) BETWEEN 1 AND 128),
  server_label text NOT NULL CHECK (length(server_label) BETWEEN 1 AND 120),
  purpose text NOT NULL CHECK (purpose IN ('initial_import', 'reconnect')),
  target_connection_id uuid,
  target_generation bigint NOT NULL DEFAULT 1 CHECK (target_generation >= 1),
  status text NOT NULL DEFAULT 'issued' CHECK (status IN ('issued', 'consumed', 'expired', 'rejected')),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id)
);

-- Enable RLS and strict tenant isolation on all new tables
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'ai_connections',
    'ai_connection_models',
    'ai_catalog_sync_state',
    'ai_local_host_allowlist',
    'ai_cli_connections',
    'ai_cli_import_tickets'
  ]
  LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('REVOKE ALL ON agent.%I FROM PUBLIC', t);
    EXECUTE format(
      $p$CREATE POLICY %I ON agent.%I
         TO aiagent_api, aiagent_model_gateway, aiagent_runtime, aiagent_relay
         USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
         WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$,
      t || '_tenant',
      t
    );
    EXECUTE format(
      $p$CREATE POLICY %I ON agent.%I TO aiagent_ops USING (true) WITH CHECK (true)$p$,
      t || '_ops_all',
      t
    );
    EXECUTE format(
      'GRANT SELECT, INSERT, UPDATE, DELETE ON agent.%I TO aiagent_api, aiagent_model_gateway, aiagent_ops',
      t
    );
    EXECUTE format(
      'GRANT SELECT ON agent.%I TO aiagent_runtime, aiagent_relay',
      t
    );
  END LOOP;
END $$;
