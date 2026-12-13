-- 0073_camp_g_canonical_evidence: CAMP-G R7/R16 Canonical Artifact / Observation / Evidence (SPEC-GAP-0068, EVD-001..EVD-017).
-- Defines tenant-isolated, FORCE-RLS-enforced canonical tables for observations, evidence, claim relation edges,
-- and resumable evidence projection state without duplicating raw artifact bytes.

CREATE TABLE IF NOT EXISTS agent.canonical_observations (
    observation_id text NOT NULL CHECK (length(observation_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    source_artifact_id text NOT NULL CHECK (length(source_artifact_id) BETWEEN 1 AND 256),
    source_artifact_kind text NOT NULL CHECK (source_artifact_kind IN (
        'mmi_artifact', 'generated_artifact', 'web_extraction', 'audio_video',
        'external_source', 'tool_output', 'connector_item'
    )),
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    parser_version text NOT NULL CHECK (length(parser_version) BETWEEN 1 AND 128),
    observation_type text NOT NULL CHECK (observation_type IN (
        'text_span', 'table', 'ocr_region', 'audio_transcript',
        'video_keyframe', 'claim_candidate', 'structured_metric'
    )),
    payload_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    locator_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    confidence double precision NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    quality_flags_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    provenance_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT now(),
    fetched_at timestamptz,
    published_at timestamptz,
    valid_until timestamptz,
    revision_number integer NOT NULL DEFAULT 1 CHECK (revision_number >= 1),
    superseded_by_id text,
    revoked_at timestamptz,
    revocation_reason text,
    retention_until timestamptz,
    access_authority text NOT NULL DEFAULT 'owner_private' CHECK (length(access_authority) BETWEEN 1 AND 64),
    task_id text CHECK (task_id IS NULL OR length(task_id) BETWEEN 1 AND 128),
    run_id text CHECK (run_id IS NULL OR length(run_id) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, observation_id)
);

CREATE INDEX IF NOT EXISTS idx_canonical_observations_artifact
    ON agent.canonical_observations (tenant_id, source_artifact_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_observations_owner
    ON agent.canonical_observations (tenant_id, owner_id, workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_observations_type
    ON agent.canonical_observations (tenant_id, observation_type)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS agent.canonical_evidence (
    evidence_id text NOT NULL CHECK (length(evidence_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    observation_id text NOT NULL,
    source_artifact_id text NOT NULL CHECK (length(source_artifact_id) BETWEEN 1 AND 256),
    claim_key text NOT NULL CHECK (length(claim_key) BETWEEN 1 AND 256),
    claim_summary text NOT NULL DEFAULT '',
    normalized_value_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    verification_status text NOT NULL DEFAULT 'unverified' CHECK (verification_status IN (
        'verified', 'unverified', 'low_confidence', 'revoked', 'superseded'
    )),
    confidence double precision NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    provenance_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    revision_number integer NOT NULL DEFAULT 1 CHECK (revision_number >= 1),
    superseded_by_id text,
    revoked_at timestamptz,
    revocation_reason text,
    retention_until timestamptz,
    access_authority text NOT NULL DEFAULT 'owner_private' CHECK (length(access_authority) BETWEEN 1 AND 64),
    task_id text CHECK (task_id IS NULL OR length(task_id) BETWEEN 1 AND 128),
    run_id text CHECK (run_id IS NULL OR length(run_id) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, evidence_id),
    FOREIGN KEY (tenant_id, observation_id)
        REFERENCES agent.canonical_observations(tenant_id, observation_id) ON DELETE CASCADE,
    CHECK ((verification_status = 'revoked') = (revoked_at IS NOT NULL)),
    CHECK (verification_status <> 'superseded' OR superseded_by_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_artifact
    ON agent.canonical_evidence (tenant_id, source_artifact_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim
    ON agent.canonical_evidence (tenant_id, claim_key, verification_status);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_owner
    ON agent.canonical_evidence (tenant_id, owner_id, workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent.canonical_evidence_claim_edges (
    edge_id text NOT NULL CHECK (length(edge_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    claim_key text NOT NULL CHECK (length(claim_key) BETWEEN 1 AND 256),
    source_evidence_id text NOT NULL,
    target_evidence_id text NOT NULL,
    relation text NOT NULL CHECK (relation IN ('supports', 'refutes', 'supersedes', 'corroborates')),
    rationale text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, edge_id),
    FOREIGN KEY (tenant_id, source_evidence_id)
        REFERENCES agent.canonical_evidence(tenant_id, evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_evidence_id)
        REFERENCES agent.canonical_evidence(tenant_id, evidence_id) ON DELETE CASCADE,
    CHECK (source_evidence_id <> target_evidence_id)
);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim_edges_claim
    ON agent.canonical_evidence_claim_edges (tenant_id, claim_key, relation);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim_edges_source
    ON agent.canonical_evidence_claim_edges (tenant_id, source_evidence_id);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim_edges_target
    ON agent.canonical_evidence_claim_edges (tenant_id, target_evidence_id);

CREATE TABLE IF NOT EXISTS agent.canonical_evidence_projections (
    tenant_id uuid NOT NULL,
    job_id text NOT NULL CHECK (length(job_id) BETWEEN 1 AND 128),
    owner_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    source_artifact_id text NOT NULL CHECK (length(source_artifact_id) BETWEEN 1 AND 256),
    state text NOT NULL CHECK (state IN ('pending', 'projecting', 'partial', 'completed', 'failed', 'revoked')),
    lease_owner text,
    lease_epoch integer NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    expected_observation_count integer NOT NULL DEFAULT 0 CHECK (expected_observation_count >= 0),
    written_observation_count integer NOT NULL DEFAULT 0 CHECK (written_observation_count >= 0),
    expected_evidence_count integer NOT NULL DEFAULT 0 CHECK (expected_evidence_count >= 0),
    written_evidence_count integer NOT NULL DEFAULT 0 CHECK (written_evidence_count >= 0),
    last_error text,
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    started_at timestamptz,
    completed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_projections_state
    ON agent.canonical_evidence_projections (tenant_id, state, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_projections_artifact
    ON agent.canonical_evidence_projections (tenant_id, source_artifact_id);

-- Strict tenant isolation with FORCE ROW LEVEL SECURITY on all canonical evidence tables.
ALTER TABLE agent.canonical_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_claim_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_claim_edges FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_projections ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_projections FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.canonical_observations, agent.canonical_evidence, agent.canonical_evidence_claim_edges, agent.canonical_evidence_projections FROM PUBLIC;

DROP POLICY IF EXISTS canonical_observations_tenant_iso ON agent.canonical_observations;
CREATE POLICY canonical_observations_tenant_iso ON agent.canonical_observations
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS canonical_evidence_tenant_iso ON agent.canonical_evidence;
CREATE POLICY canonical_evidence_tenant_iso ON agent.canonical_evidence
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS canonical_evidence_claim_edges_tenant_iso ON agent.canonical_evidence_claim_edges;
CREATE POLICY canonical_evidence_claim_edges_tenant_iso ON agent.canonical_evidence_claim_edges
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS canonical_evidence_projections_tenant_iso ON agent.canonical_evidence_projections;
CREATE POLICY canonical_evidence_projections_tenant_iso ON agent.canonical_evidence_projections
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_observations TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_evidence TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_evidence_claim_edges TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_evidence_projections TO aiagent_api, aiagent_runtime, aiagent_ops;

GRANT SELECT, INSERT, UPDATE ON agent.canonical_observations TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.canonical_evidence TO aiagent_tool_gateway;
GRANT SELECT, INSERT ON agent.canonical_evidence_claim_edges TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.canonical_evidence_projections TO aiagent_tool_gateway;

GRANT SELECT ON agent.canonical_observations TO aiagent_model_gateway;
GRANT SELECT ON agent.canonical_evidence TO aiagent_model_gateway;
GRANT SELECT ON agent.canonical_evidence_claim_edges TO aiagent_model_gateway;
GRANT SELECT ON agent.canonical_evidence_projections TO aiagent_model_gateway;

-- ---------------------------------------------------------------------------
-- R17-02: Durable Vision Consent Authority & Job Vision Bindings (FORCE RLS)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.vision_consents (
    consent_id text NOT NULL CHECK (length(consent_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    artifact_id text NOT NULL CHECK (length(artifact_id) BETWEEN 1 AND 256),
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    provider_id text NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 128),
    scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
    crop_scope_hash char(64) NOT NULL CHECK (crop_scope_hash ~ '^[0-9a-f]{64}$'),
    retention_policies_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    policy_revision text NOT NULL DEFAULT 'policy:default' CHECK (length(policy_revision) BETWEEN 1 AND 128),
    issuer_id text NOT NULL CHECK (length(issuer_id) BETWEEN 1 AND 128),
    approver_id text NOT NULL CHECK (length(approver_id) BETWEEN 1 AND 128),
    consent_revision integer NOT NULL DEFAULT 1 CHECK (consent_revision >= 1),
    token_sha256 char(64) NOT NULL CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revocation_reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, consent_id)
);

CREATE INDEX IF NOT EXISTS idx_vision_consents_scope
    ON agent.vision_consents (tenant_id, owner_user_id, workspace_id, artifact_id, provider_id);

CREATE INDEX IF NOT EXISTS idx_vision_consents_token_sha
    ON agent.vision_consents (tenant_id, token_sha256);

CREATE TABLE IF NOT EXISTS agent.mmi_job_vision_bindings (
    tenant_id uuid NOT NULL,
    job_id text NOT NULL CHECK (length(job_id) BETWEEN 1 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    artifact_id text NOT NULL CHECK (length(artifact_id) BETWEEN 1 AND 256),
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    consent_id text,
    provider_id text,
    crop_specs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    redaction_boxes_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    crop_scope_hash char(64) NOT NULL CHECK (crop_scope_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);

ALTER TABLE agent.vision_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.vision_consents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_job_vision_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_job_vision_bindings FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.vision_consents, agent.mmi_job_vision_bindings FROM PUBLIC;

DROP POLICY IF EXISTS vision_consents_tenant_iso ON agent.vision_consents;
CREATE POLICY vision_consents_tenant_iso ON agent.vision_consents
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS mmi_job_vision_bindings_tenant_iso ON agent.mmi_job_vision_bindings;
CREATE POLICY mmi_job_vision_bindings_tenant_iso ON agent.mmi_job_vision_bindings
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.vision_consents TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.vision_consents TO aiagent_model_gateway, aiagent_runtime, aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.mmi_job_vision_bindings TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.mmi_job_vision_bindings TO aiagent_model_gateway, aiagent_runtime, aiagent_tool_gateway;

-- ---------------------------------------------------------------------------
-- R17-03: Extend existing CAMP-K background_cost_reservations for vision_fallback
-- (Reuses the canonical PG cost ledger; NO second billing ledger.)
-- ---------------------------------------------------------------------------
ALTER TABLE agent.background_cost_reservations
    DROP CONSTRAINT IF EXISTS background_cost_reservations_purpose_check;
ALTER TABLE agent.background_cost_reservations
    ADD CONSTRAINT background_cost_reservations_purpose_check
    CHECK (purpose IN ('memory_extract', 'memory_search', 'vision_fallback'));

ALTER TABLE agent.background_cost_reservations
    ADD COLUMN IF NOT EXISTS artifact_id text,
    ADD COLUMN IF NOT EXISTS job_id text,
    ADD COLUMN IF NOT EXISTS effect_id text,
    ADD COLUMN IF NOT EXISTS provider_id text,
    ADD COLUMN IF NOT EXISTS model_id text;

CREATE UNIQUE INDEX IF NOT EXISTS idx_background_cost_reservations_effect_id
    ON agent.background_cost_reservations (tenant_id, effect_id)
    WHERE effect_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_background_cost_reservations_vision_scope
    ON agent.background_cost_reservations (tenant_id, purpose, artifact_id, job_id)
    WHERE purpose = 'vision_fallback';
