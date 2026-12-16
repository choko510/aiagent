-- 0075_camp_f_connector_quota_authority (PROVISIONAL; candidate 0077 on final Wave 3 integration).
-- Durable PostgreSQL Connector Quota Reservation Ledger, 429 Retry-After Cooldowns,
-- and Erasure-Resistant Consumption Summaries (SPEC-GAP-0045 / SPEC-GAP-0047).
-- Enforces ENABLE + FORCE RLS, tenant/owner/workspace authority, minimal service-role GRANTs,
-- and shared API-key pool accounting across tenants via aiagent_tool_gateway / aiagent_ops.

CREATE TABLE IF NOT EXISTS agent.connector_quota_reservations (
    reservation_id text PRIMARY KEY CHECK (length(reservation_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
    operation_id text NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 80),
    credential_scope_key text NOT NULL CHECK (length(credential_scope_key) BETWEEN 1 AND 256),
    run_id uuid,
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
    reserved_calls integer NOT NULL DEFAULT 1 CHECK (reserved_calls >= 0),
    reserved_units integer NOT NULL DEFAULT 0 CHECK (reserved_units >= 0),
    reserved_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (reserved_cost_micro_usd >= 0),
    settled_calls integer CHECK (settled_calls IS NULL OR settled_calls >= 0),
    settled_units integer CHECK (settled_units IS NULL OR settled_units >= 0),
    settled_cost_micro_usd bigint CHECK (settled_cost_micro_usd IS NULL OR settled_cost_micro_usd >= 0),
    state text NOT NULL DEFAULT 'RESERVED' CHECK (
        state IN ('RESERVED', 'SETTLED', 'UNKNOWN_CONSUMED', 'RELEASED')
    ),
    reason_code text CHECK (reason_code IS NULL OR length(reason_code) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    settled_at timestamptz,
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_connector_quota_res_scope_window
    ON agent.connector_quota_reservations (tenant_id, provider_id, operation_id, window_start DESC)
    WHERE state <> 'RELEASED';

CREATE INDEX IF NOT EXISTS idx_connector_quota_res_cred_pool
    ON agent.connector_quota_reservations (credential_scope_key, provider_id, window_start DESC)
    WHERE state <> 'RELEASED';

CREATE TABLE IF NOT EXISTS agent.connector_quota_cooldowns (
    cooldown_key text PRIMARY KEY CHECK (length(cooldown_key) BETWEEN 1 AND 384),
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
    operation_id text NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 80),
    credential_scope_key text NOT NULL CHECK (length(credential_scope_key) BETWEEN 1 AND 256),
    retry_after_at timestamptz NOT NULL,
    reason_code text NOT NULL DEFAULT 'UPSTREAM_429' CHECK (length(reason_code) BETWEEN 1 AND 128),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_connector_quota_cooldowns_lookup
    ON agent.connector_quota_cooldowns (provider_id, operation_id, credential_scope_key, retry_after_at DESC);

-- Minimal non-PII consumption summary retained across DSAR/erasure to prevent quota-limit bypass.
CREATE TABLE IF NOT EXISTS agent.connector_quota_erasure_ledger (
    erasure_summary_id text PRIMARY KEY CHECK (length(erasure_summary_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
    operation_id text NOT NULL DEFAULT '*' CHECK (length(operation_id) BETWEEN 1 AND 80),
    credential_scope_key text NOT NULL CHECK (length(credential_scope_key) BETWEEN 1 AND 256),
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
    consumed_calls integer NOT NULL DEFAULT 0 CHECK (consumed_calls >= 0),
    consumed_units integer NOT NULL DEFAULT 0 CHECK (consumed_units >= 0),
    consumed_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (consumed_cost_micro_usd >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_connector_quota_erasure_pool
    ON agent.connector_quota_erasure_ledger (credential_scope_key, provider_id, operation_id, window_start DESC);

ALTER TABLE agent.connector_quota_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_cooldowns ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_cooldowns FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_erasure_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_erasure_ledger FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS connector_quota_reservations_api_scope ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_api_scope ON agent.connector_quota_reservations
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS connector_quota_reservations_service_all ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_service_all ON agent.connector_quota_reservations
    TO aiagent_tool_gateway, aiagent_ops
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS connector_quota_reservations_sentinel_read ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_sentinel_read ON agent.connector_quota_reservations
    FOR SELECT TO aiagent_sentinel
    USING (true);

DROP POLICY IF EXISTS connector_quota_cooldowns_api_scope ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_api_scope ON agent.connector_quota_cooldowns
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS connector_quota_cooldowns_service_all ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_service_all ON agent.connector_quota_cooldowns
    TO aiagent_tool_gateway, aiagent_ops
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS connector_quota_cooldowns_sentinel_read ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_sentinel_read ON agent.connector_quota_cooldowns
    FOR SELECT TO aiagent_sentinel
    USING (true);

DROP POLICY IF EXISTS connector_quota_erasure_ledger_api_read ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_api_read ON agent.connector_quota_erasure_ledger
    FOR SELECT TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS connector_quota_erasure_ledger_service_all ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_service_all ON agent.connector_quota_erasure_ledger
    TO aiagent_tool_gateway, aiagent_ops
    USING (true)
    WITH CHECK (true);

REVOKE ALL ON agent.connector_quota_reservations, agent.connector_quota_cooldowns, agent.connector_quota_erasure_ledger FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.connector_quota_reservations TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.connector_quota_cooldowns TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.connector_quota_erasure_ledger TO aiagent_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.connector_quota_erasure_ledger TO aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.connector_quota_reservations, agent.connector_quota_cooldowns TO aiagent_sentinel;

-- Wave-3 W3-F-01 / W3-B-01: Grant root-run spend summary execution to tool & model gateways
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
    GRANT EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) TO aiagent_tool_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    GRANT EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) TO aiagent_model_gateway;
  END IF;
END $$;

-- Wave 3 privacy erasure parity: allow aiagent_api INSERT on erasure ledger ONLY during active privacy_erasure
GRANT INSERT ON agent.connector_quota_erasure_ledger TO aiagent_api;
DROP POLICY IF EXISTS connector_quota_erasure_ledger_api_erasure_insert_perm ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_api_erasure_insert_perm
    ON agent.connector_quota_erasure_ledger
    AS PERMISSIVE
    FOR INSERT
    TO aiagent_api
    WITH CHECK (
        tenant_id::text = current_setting('aiagent.tenant_id', true)
        AND current_setting('aiagent.privacy_erasure', true) = '1'
    );
DROP POLICY IF EXISTS connector_quota_erasure_ledger_api_erasure_insert ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_api_erasure_insert
    ON agent.connector_quota_erasure_ledger
    AS RESTRICTIVE
    FOR INSERT
    TO aiagent_api
    WITH CHECK (current_setting('aiagent.privacy_erasure', true) = '1');

-- R16-04: Grant SELECT + tenant-scoped RLS on privacy_jobs & privacy_erasure_tombstones to aiagent_tool_gateway and aiagent_relay
DO $$
BEGIN
  IF to_regclass('agent.privacy_jobs') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
      GRANT SELECT ON agent.privacy_jobs TO aiagent_tool_gateway;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
      GRANT SELECT ON agent.privacy_jobs TO aiagent_relay;
    END IF;
    DROP POLICY IF EXISTS privacy_jobs_gateway_relay_select ON agent.privacy_jobs;
    CREATE POLICY privacy_jobs_gateway_relay_select
        ON agent.privacy_jobs
        AS PERMISSIVE
        FOR SELECT
        TO aiagent_tool_gateway, aiagent_relay
        USING (tenant_id = NULLIF(current_setting('aiagent.tenant_id', true), '')::uuid);
  END IF;
  IF to_regclass('agent.privacy_erasure_tombstones') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
      GRANT SELECT ON agent.privacy_erasure_tombstones TO aiagent_tool_gateway;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
      GRANT SELECT ON agent.privacy_erasure_tombstones TO aiagent_relay;
    END IF;
    DROP POLICY IF EXISTS privacy_erasure_tombstones_gateway_relay_select ON agent.privacy_erasure_tombstones;
    CREATE POLICY privacy_erasure_tombstones_gateway_relay_select
        ON agent.privacy_erasure_tombstones
        AS PERMISSIVE
        FOR SELECT
        TO aiagent_tool_gateway, aiagent_relay
        USING (tenant_id = NULLIF(current_setting('aiagent.tenant_id', true), '')::uuid);
  END IF;
END $$;
