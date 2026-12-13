-- 0074_camp_d_durable_takeover_authority: CAMP-D R17/R18 Durable Browser Takeover Authority (R17-01, R17-02, R18-01, R18-02, R18-06).
-- Establishes PostgreSQL as the sole authoritative store for takeover tickets, exclusive human control leases,
-- atomic gateway execution claims, and keyed-HMAC pre-side-effect input idempotency receipts (zero plaintext credentials stored).
-- Note for Wave 2 integration: renumber sequentially alongside PR #182 (CAMP-G) and PR #184 (CAMP-A).

CREATE TABLE IF NOT EXISTS agent.browser_takeover_tickets (
    tenant_id uuid NOT NULL,
    ticket_hash char(64) NOT NULL CHECK (ticket_hash ~ '^[0-9a-f]{64}$'),
    ticket_id text NOT NULL CHECK (length(ticket_id) BETWEEN 8 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    session_id uuid NOT NULL,
    reason text NOT NULL DEFAULT 'NEEDS_LOGIN' CHECK (length(reason) BETWEEN 1 AND 120),
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, ticket_hash),
    FOREIGN KEY (tenant_id, session_id) REFERENCES agent.browser_sessions(tenant_id, id) ON DELETE CASCADE,
    CHECK (expires_at > issued_at),
    CHECK (expires_at <= issued_at + interval '300 seconds')
);

CREATE INDEX IF NOT EXISTS idx_browser_takeover_tickets_session
    ON agent.browser_takeover_tickets (tenant_id, session_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS agent.browser_takeover_leases (
    tenant_id uuid NOT NULL,
    lease_id text NOT NULL CHECK (length(lease_id) BETWEEN 8 AND 128),
    session_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    ticket_hash char(64) NOT NULL CHECK (ticket_hash ~ '^[0-9a-f]{64}$'),
    generation integer NOT NULL CHECK (generation >= 1),
    control_state text NOT NULL CHECK (control_state IN ('HUMAN', 'PAUSED', 'HANDBACK_PENDING', 'AGENT', 'REVOKED', 'CLOSED')),
    digest_key_hex char(64) NOT NULL DEFAULT repeat('0', 64) CHECK (digest_key_hex ~ '^[0-9a-f]{64}$'),
    granted_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    last_sequence integer NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    input_count integer NOT NULL DEFAULT 0 CHECK (input_count >= 0),
    max_inputs integer NOT NULL DEFAULT 256 CHECK (max_inputs BETWEEN 1 AND 2048),
    PRIMARY KEY (tenant_id, lease_id),
    FOREIGN KEY (tenant_id, session_id) REFERENCES agent.browser_sessions(tenant_id, id) ON DELETE CASCADE,
    CHECK (expires_at > granted_at),
    CHECK (expires_at <= granted_at + interval '1800 seconds')
);

-- Strict database-level exclusivity: at most one active HUMAN/HANDBACK_PENDING lease per browser session across all API workers.
CREATE UNIQUE INDEX IF NOT EXISTS uq_browser_takeover_leases_active_human
    ON agent.browser_takeover_leases (tenant_id, session_id)
    WHERE revoked_at IS NULL AND control_state IN ('HUMAN', 'HANDBACK_PENDING');

CREATE INDEX IF NOT EXISTS idx_browser_takeover_leases_session_gen
    ON agent.browser_takeover_leases (tenant_id, session_id, generation DESC);

CREATE TABLE IF NOT EXISTS agent.browser_takeover_input_receipts (
    tenant_id uuid NOT NULL,
    lease_id text NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    session_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    generation integer NOT NULL DEFAULT 1 CHECK (generation >= 1),
    sequence_no integer NOT NULL CHECK (sequence_no >= 1),
    input_kind text NOT NULL CHECK (length(input_kind) BETWEEN 1 AND 32),
    request_digest char(64) NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('SENDING', 'EXECUTING', 'APPLIED', 'REJECTED', 'UNKNOWN')),
    execution_owner text CHECK (execution_owner IS NULL OR length(execution_owner) BETWEEN 1 AND 128),
    claimed_at timestamptz,
    result_summary_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, lease_id, idempotency_key),
    FOREIGN KEY (tenant_id, lease_id) REFERENCES agent.browser_takeover_leases(tenant_id, lease_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, session_id) REFERENCES agent.browser_sessions(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_browser_takeover_input_receipts_session
    ON agent.browser_takeover_input_receipts (tenant_id, session_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_browser_takeover_input_receipts_inflight
    ON agent.browser_takeover_input_receipts (tenant_id, lease_id)
    WHERE status IN ('SENDING', 'EXECUTING');

ALTER TABLE agent.browser_takeover_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_tickets FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_leases FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_input_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_input_receipts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS browser_takeover_tickets_api_scope ON agent.browser_takeover_tickets;
CREATE POLICY browser_takeover_tickets_api_scope ON agent.browser_takeover_tickets
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS browser_takeover_tickets_service_all ON agent.browser_takeover_tickets;
CREATE POLICY browser_takeover_tickets_service_all ON agent.browser_takeover_tickets
    TO aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS browser_takeover_leases_api_scope ON agent.browser_takeover_leases;
CREATE POLICY browser_takeover_leases_api_scope ON agent.browser_takeover_leases
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS browser_takeover_leases_service_all ON agent.browser_takeover_leases;
CREATE POLICY browser_takeover_leases_service_all ON agent.browser_takeover_leases
    TO aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS browser_takeover_input_receipts_api_scope ON agent.browser_takeover_input_receipts;
CREATE POLICY browser_takeover_input_receipts_api_scope ON agent.browser_takeover_input_receipts
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS browser_takeover_input_receipts_service_all ON agent.browser_takeover_input_receipts;
CREATE POLICY browser_takeover_input_receipts_service_all ON agent.browser_takeover_input_receipts
    TO aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
    USING (true)
    WITH CHECK (true);

REVOKE ALL ON agent.browser_takeover_tickets, agent.browser_takeover_leases, agent.browser_takeover_input_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.browser_takeover_tickets TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.browser_takeover_leases TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.browser_takeover_input_receipts TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.browser_takeover_tickets, agent.browser_takeover_leases, agent.browser_takeover_input_receipts TO aiagent_sentinel;

-- R18-03: Enable production aiagent_tool_gateway role to enforce durable search quota & monetary budget.
GRANT SELECT, INSERT ON agent.cost_usage_records TO aiagent_tool_gateway;

-- R18-04: Enable production aiagent_api and aiagent_tool_gateway roles for durable takeover authority.
GRANT UPDATE ON agent.browser_sessions TO aiagent_api;
GRANT SELECT ON agent.browser_sessions TO aiagent_tool_gateway;
DROP POLICY IF EXISTS browser_session_tool_gateway_select ON agent.browser_sessions;
CREATE POLICY browser_session_tool_gateway_select ON agent.browser_sessions
    FOR SELECT TO aiagent_tool_gateway
    USING (true);
DROP POLICY IF EXISTS human_takeover_nonces_api_scope ON agent.human_takeover_nonces;
CREATE POLICY human_takeover_nonces_api_scope ON agent.human_takeover_nonces
    FOR ALL TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
GRANT SELECT, INSERT ON agent.human_takeover_nonces TO aiagent_api;
