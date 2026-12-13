-- 0075_camp_b_self_improvement_hooks_recipes_plugins:
-- CAMP-B Wave 3 durable PostgreSQL storage for:
--   R1: agent.learning_opt_in_policies, agent.task_experiences
--   R2-R5: agent.skill_candidates, agent.skill_candidate_evaluations
--   R6: agent.managed_memory_extract_approvals
--   R7: agent.feedback_application_receipts, agent.feedback_tombstones (+ expiry/priority/revoked_at on feedback_learning_entries)
--   R8: agent.runtime_hook_registrations, agent.runtime_hook_audit_receipts
--   R9: agent.agent_recipes, agent.agent_recipe_runs
--   R10: agent.plugin_packages
-- All tables enforce tenant/owner/workspace authority, ENABLE + FORCE ROW LEVEL SECURITY,
-- and least-privilege role GRANTs.

-- 1. Opt-in learning policies (default disabled; separates capture / generation / auto-reuse / managed-mem0)
CREATE TABLE IF NOT EXISTS agent.learning_opt_in_policies (
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    capture_enabled boolean NOT NULL DEFAULT false,
    candidate_generation_enabled boolean NOT NULL DEFAULT false,
    auto_reuse_enabled boolean NOT NULL DEFAULT false,
    managed_mem0_extraction_enabled boolean NOT NULL DEFAULT false,
    eval_budget_micro_usd bigint NOT NULL DEFAULT 500000 CHECK (eval_budget_micro_usd >= 0),
    max_candidates_per_day integer NOT NULL DEFAULT 5 CHECK (max_candidates_per_day BETWEEN 0 AND 100),
    retention_days integer NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 3650),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, owner_user_id, workspace_id)
);

-- 2. Verified Task Experiences (R1)
CREATE TABLE IF NOT EXISTS agent.task_experiences (
    tenant_id uuid NOT NULL,
    experience_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    task_id text NOT NULL CHECK (length(task_id) BETWEEN 1 AND 128),
    run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 128),
    goal_revision integer NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
    lease_epoch integer NOT NULL DEFAULT 1 CHECK (lease_epoch >= 1),
    profile_name text NOT NULL DEFAULT 'default' CHECK (length(profile_name) BETWEEN 1 AND 128),
    verifier_verdict text NOT NULL CHECK (verifier_verdict IN (
        'VERIFIED_SUCCESS', 'VERIFIED_PARTIAL', 'VERIFIED_FAILURE',
        'UNVERIFIED_INSUFFICIENT_EVIDENCE', 'REJECTED_POLICY', 'CANCELLED'
    )),
    verified_success boolean NOT NULL DEFAULT false,
    experience_kind text NOT NULL CHECK (experience_kind IN ('positive', 'negative', 'partial')),
    sanitized_summary text NOT NULL DEFAULT '',
    steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    tool_receipts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    failure_reason text,
    cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (cost_micro_usd >= 0),
    latency_ms integer NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    skill_name text,
    skill_version integer,
    user_feedback_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    consent_scope text NOT NULL DEFAULT 'workspace' CHECK (consent_scope IN ('task', 'workspace', 'user')),
    retention_expires_at timestamptz,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, experience_id),
    UNIQUE (tenant_id, idempotency_key),
    CHECK ((verified_success = false) OR (verifier_verdict = 'VERIFIED_SUCCESS' AND experience_kind = 'positive'))
);

CREATE INDEX IF NOT EXISTS idx_task_experiences_workspace_created
    ON agent.task_experiences (tenant_id, workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_task_experiences_task_run
    ON agent.task_experiences (tenant_id, task_id, run_id);

-- 3. Durable Skill Candidates (R2-R5)
CREATE TABLE IF NOT EXISTS agent.skill_candidates (
    tenant_id uuid NOT NULL,
    candidate_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    skill_name text NOT NULL CHECK (length(skill_name) BETWEEN 1 AND 128),
    canonical_key text NOT NULL CHECK (length(canonical_key) BETWEEN 1 AND 256),
    base_version integer NOT NULL DEFAULT 0 CHECK (base_version >= 0),
    candidate_version integer NOT NULL DEFAULT 1 CHECK (candidate_version >= 1),
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    status text NOT NULL CHECK (status IN (
        'candidate', 'evaluated', 'review_pending', 'approved', 'published',
        'enabled', 'rejected_poison', 'rejected_eval', 'rejected_human',
        'revoked', 'rolled_back'
    )),
    instructions text NOT NULL,
    structured_diff_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    recipe_steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    requested_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    baseline_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    target_profile text NOT NULL DEFAULT 'default',
    lineage_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    provenance_experience_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    skill_release_id uuid,
    skill_installation_id uuid,
    eval_report_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    eval_code_digest char(64),
    eval_data_digest char(64),
    eval_passed boolean NOT NULL DEFAULT false,
    approved_by text,
    approval_digest char(64),
    approval_scope text,
    approval_expires_at timestamptz,
    revoked_at timestamptz,
    revoked_reason text,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, candidate_id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_candidates_active_canonical
    ON agent.skill_candidates (tenant_id, workspace_id, canonical_key)
    WHERE status IN ('candidate', 'evaluated', 'review_pending');

CREATE INDEX IF NOT EXISTS idx_skill_candidates_workspace_status
    ON agent.skill_candidates (tenant_id, workspace_id, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_skill_candidates_digest
    ON agent.skill_candidates (tenant_id, content_digest);

-- 4. Immutable Skill Candidate Evaluations (R3)
CREATE TABLE IF NOT EXISTS agent.skill_candidate_evaluations (
    tenant_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    candidate_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    candidate_digest char(64) NOT NULL CHECK (candidate_digest ~ '^[0-9a-f]{64}$'),
    baseline_skill_version integer NOT NULL DEFAULT 0 CHECK (baseline_skill_version >= 0),
    eval_code_digest char(64) NOT NULL CHECK (eval_code_digest ~ '^[0-9a-f]{64}$'),
    eval_data_digest char(64) NOT NULL CHECK (eval_data_digest ~ '^[0-9a-f]{64}$'),
    holdout_case_count integer NOT NULL CHECK (holdout_case_count >= 1),
    trials_per_case integer NOT NULL CHECK (trials_per_case >= 1),
    baseline_pass_rate double precision NOT NULL CHECK (baseline_pass_rate >= 0.0 AND baseline_pass_rate <= 1.0),
    candidate_pass_rate double precision NOT NULL CHECK (candidate_pass_rate >= 0.0 AND candidate_pass_rate <= 1.0),
    baseline_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (baseline_cost_micro_usd >= 0),
    candidate_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (candidate_cost_micro_usd >= 0),
    baseline_latency_ms integer NOT NULL DEFAULT 0 CHECK (baseline_latency_ms >= 0),
    candidate_latency_ms integer NOT NULL DEFAULT 0 CHECK (candidate_latency_ms >= 0),
    security_lint_passed boolean NOT NULL DEFAULT false,
    security_findings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    isolated_dry_run boolean NOT NULL DEFAULT true CHECK (isolated_dry_run = true),
    passed boolean NOT NULL DEFAULT false,
    reject_reason text,
    case_results_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, evaluation_id),
    FOREIGN KEY (tenant_id, candidate_id) REFERENCES agent.skill_candidates (tenant_id, candidate_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_skill_candidate_evals_candidate
    ON agent.skill_candidate_evaluations (tenant_id, candidate_id, created_at DESC);

-- 5. Managed Mem0 Extract Human Approvals (R6)
CREATE TABLE IF NOT EXISTS agent.managed_memory_extract_approvals (
    tenant_id uuid NOT NULL,
    approval_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    source_task_id text,
    proposed_entries_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    conflicts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    external_egress_consent boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    reviewed_by text,
    reviewed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, approval_id)
);

CREATE INDEX IF NOT EXISTS idx_managed_mem0_approvals_workspace
    ON agent.managed_memory_extract_approvals (tenant_id, workspace_id, status, created_at DESC);

-- 6. Feedback Learning Extensions: expiry, priority, revocation, application receipts, tombstones (R7)
ALTER TABLE agent.feedback_learning_entries
    ADD COLUMN IF NOT EXISTS expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 50,
    ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

CREATE TABLE IF NOT EXISTS agent.feedback_application_receipts (
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    entry_key text NOT NULL CHECK (length(entry_key) BETWEEN 1 AND 128),
    entry_version integer NOT NULL CHECK (entry_version >= 1),
    scope text NOT NULL CHECK (scope IN ('task', 'watch', 'project', 'workspace', 'user')),
    scope_id text NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 256),
    consumer_task_id text NOT NULL CHECK (length(consumer_task_id) BETWEEN 1 AND 128),
    consumer_kind text NOT NULL DEFAULT 'runtime' CHECK (consumer_kind IN ('runtime', 'camp_c_goal', 'skill_selector')),
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_feedback_app_receipts_consumer
    ON agent.feedback_application_receipts (tenant_id, consumer_task_id, applied_at DESC);

CREATE TABLE IF NOT EXISTS agent.feedback_tombstones (
    tenant_id uuid NOT NULL,
    scope text NOT NULL CHECK (scope IN ('task', 'watch', 'project', 'workspace', 'user')),
    scope_id text NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 256),
    entry_key text NOT NULL CHECK (length(entry_key) BETWEEN 1 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    erased_version integer NOT NULL CHECK (erased_version >= 1),
    tombstone_reason text NOT NULL DEFAULT 'user_erasure',
    erased_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, scope, scope_id, entry_key)
);

-- 7. Bounded Runtime Hook Registrations & Audit Receipts (R8)
CREATE TABLE IF NOT EXISTS agent.runtime_hook_registrations (
    tenant_id uuid NOT NULL,
    hook_id text NOT NULL CHECK (length(hook_id) BETWEEN 1 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    authority_scope text NOT NULL DEFAULT 'workspace' CHECK (authority_scope IN ('workspace', 'tenant', 'operator')),
    source_kind text NOT NULL CHECK (source_kind IN ('skill', 'plugin', 'recipe', 'operator')),
    source_id text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 128),
    source_version text NOT NULL DEFAULT '1' CHECK (length(source_version) BETWEEN 1 AND 64),
    phases_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    priority integer NOT NULL DEFAULT 50 CHECK (priority >= 30 AND priority <= 1000),
    timeout_ms integer NOT NULL DEFAULT 2000 CHECK (timeout_ms BETWEEN 50 AND 5000),
    max_concurrency integer NOT NULL DEFAULT 2 CHECK (max_concurrency BETWEEN 1 AND 8),
    budget_micro_usd bigint NOT NULL DEFAULT 0 CHECK (budget_micro_usd >= 0),
    fail_closed boolean NOT NULL DEFAULT true,
    enabled boolean NOT NULL DEFAULT true,
    revoked boolean NOT NULL DEFAULT false,
    revoked_at timestamptz,
    circuit_breaker_failures integer NOT NULL DEFAULT 0 CHECK (circuit_breaker_failures >= 0),
    circuit_breaker_open_until timestamptz,
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    handler_spec_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, hook_id)
);

CREATE INDEX IF NOT EXISTS idx_runtime_hook_regs_active
    ON agent.runtime_hook_registrations (tenant_id, workspace_id, enabled, revoked, priority);

CREATE TABLE IF NOT EXISTS agent.runtime_hook_audit_receipts (
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    hook_id text NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    run_id text NOT NULL,
    phase text NOT NULL,
    decision_allow boolean NOT NULL,
    reason text NOT NULL DEFAULT '',
    latency_ms integer NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    redacted_context_digest char(64) NOT NULL CHECK (redacted_context_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_runtime_hook_audit_run
    ON agent.runtime_hook_audit_receipts (tenant_id, run_id, created_at DESC);

-- 8. Agent Recipes & Recipe Runs (R9)
CREATE TABLE IF NOT EXISTS agent.agent_recipes (
    tenant_id uuid NOT NULL,
    recipe_id text NOT NULL CHECK (length(recipe_id) BETWEEN 1 AND 128),
    version integer NOT NULL CHECK (version >= 1),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    digest char(64) NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    status text NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'approved', 'enabled', 'disabled', 'revoked')),
    input_schema_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    output_schema_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    dag_steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    required_tools_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    required_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    budget_micro_usd bigint NOT NULL DEFAULT 100000 CHECK (budget_micro_usd >= 0),
    max_steps integer NOT NULL DEFAULT 16 CHECK (max_steps BETWEEN 1 AND 64),
    timeout_s integer NOT NULL DEFAULT 120 CHECK (timeout_s BETWEEN 1 AND 3600),
    signature_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    approved_by text,
    approval_digest char(64),
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, recipe_id, version)
);

CREATE INDEX IF NOT EXISTS idx_agent_recipes_workspace_status
    ON agent.agent_recipes (tenant_id, workspace_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS agent.agent_recipe_runs (
    tenant_id uuid NOT NULL,
    recipe_run_id uuid NOT NULL,
    recipe_id text NOT NULL,
    recipe_version integer NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    task_id text NOT NULL,
    run_id text NOT NULL,
    goal_revision integer NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
    lease_epoch integer NOT NULL DEFAULT 1 CHECK (lease_epoch >= 1),
    status text NOT NULL CHECK (status IN (
        'running', 'awaiting_approval', 'paused', 'succeeded', 'failed', 'cancelled', 'unknown_effect'
    )),
    step_receipts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    checkpoint_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    verifier_verdict text,
    evidence_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, recipe_run_id),
    FOREIGN KEY (tenant_id, recipe_id, recipe_version)
        REFERENCES agent.agent_recipes (tenant_id, recipe_id, version) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_agent_recipe_runs_task
    ON agent.agent_recipe_runs (tenant_id, task_id, run_id, updated_at DESC);

-- 9. Plugin Packages & Quarantine Lifecycle (R10)
CREATE TABLE IF NOT EXISTS agent.plugin_packages (
    tenant_id uuid NOT NULL,
    plugin_id text NOT NULL CHECK (length(plugin_id) BETWEEN 1 AND 128),
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    publisher text NOT NULL CHECK (length(publisher) BETWEEN 1 AND 128),
    license text NOT NULL DEFAULT 'UNKNOWN' CHECK (length(license) BETWEEN 1 AND 128),
    compat_min_schema integer NOT NULL DEFAULT 1 CHECK (compat_min_schema >= 1),
    compat_max_schema integer NOT NULL DEFAULT 999 CHECK (compat_max_schema >= compat_min_schema),
    manifest_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    signature_alg text NOT NULL DEFAULT 'ed25519',
    signature_value text NOT NULL DEFAULT '',
    signature_verified boolean NOT NULL DEFAULT false,
    signing_key_id uuid,
    signing_digest char(64),
    trust_level text NOT NULL DEFAULT 'unverified' CHECK (trust_level IN ('trusted_publisher', 'self_signed', 'unverified')),
    declared_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    dependencies_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    status text NOT NULL DEFAULT 'quarantined' CHECK (status IN (
        'discovered', 'quarantined', 'review_pending', 'approved',
        'installed_disabled', 'enabled', 'disabled', 'revoked', 'rolled_back'
    )),
    quarantine_findings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    approved_by text,
    approval_digest char(64),
    approval_expires_at timestamptz,
    previous_version text,
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    operator_owned boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, plugin_id, version)
);

CREATE INDEX IF NOT EXISTS idx_plugin_packages_workspace_status
    ON agent.plugin_packages (tenant_id, workspace_id, status, updated_at DESC);

-- Enable + Force RLS and least-privilege policies/grants across all 12 new tables
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'learning_opt_in_policies',
        'task_experiences',
        'skill_candidates',
        'skill_candidate_evaluations',
        'managed_memory_extract_approvals',
        'feedback_application_receipts',
        'feedback_tombstones',
        'runtime_hook_registrations',
        'runtime_hook_audit_receipts',
        'agent_recipes',
        'agent_recipe_runs',
        'plugin_packages'
    ]
    LOOP
        EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', tbl);

        EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_api_scope', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON agent.%I TO aiagent_api '
            'USING (tenant_id::text = current_setting(''aiagent.tenant_id'', true)) '
            'WITH CHECK (tenant_id::text = current_setting(''aiagent.tenant_id'', true))',
            tbl || '_api_scope', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_service_all', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON agent.%I TO aiagent_runtime, aiagent_tool_gateway, aiagent_ops, aiagent_sentinel '
            'USING (true) WITH CHECK (true)',
            tbl || '_service_all', tbl
        );

        EXECUTE format('REVOKE ALL ON agent.%I FROM PUBLIC', tbl);
        IF tbl IN ('skill_candidate_evaluations', 'feedback_application_receipts', 'runtime_hook_audit_receipts') THEN
            EXECUTE format(
                'GRANT SELECT, INSERT ON agent.%I TO aiagent_api, aiagent_runtime, aiagent_tool_gateway',
                tbl
            );
            EXECUTE format(
                'GRANT DELETE ON agent.%I TO aiagent_api',
                tbl
            );
            EXECUTE format(
                'DROP POLICY IF EXISTS %I ON agent.%I',
                tbl || '_api_privacy_erasure_only', tbl
            );
            EXECUTE format(
                'CREATE POLICY %I ON agent.%I AS RESTRICTIVE FOR DELETE TO aiagent_api '
                'USING (current_setting(''aiagent.privacy_erasure'', true) = ''1'')',
                tbl || '_api_privacy_erasure_only', tbl
            );
            EXECUTE format(
                'GRANT SELECT, INSERT, UPDATE, DELETE ON agent.%I TO aiagent_ops',
                tbl
            );
        ELSE
            EXECUTE format(
                'GRANT SELECT, INSERT, UPDATE, DELETE ON agent.%I TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops',
                tbl
            );
        END IF;
        EXECUTE format('GRANT SELECT ON agent.%I TO aiagent_sentinel', tbl);
    END LOOP;
END $$;

-- Allow aiagent_api/aiagent_runtime/aiagent_ops to update/delete feedback_learning_entries for expiry/revocation/erasure
GRANT UPDATE, DELETE ON agent.feedback_learning_entries TO aiagent_api, aiagent_runtime, aiagent_ops;

-- REV-C-03: Allow aiagent_model_gateway read-only access to active feedback entries & tombstones for Mem0 preference reconciliation
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
        GRANT SELECT ON agent.feedback_learning_entries TO aiagent_model_gateway;
        GRANT SELECT ON agent.feedback_tombstones TO aiagent_model_gateway;
        GRANT SELECT ON agent.learning_opt_in_policies TO aiagent_model_gateway;
        GRANT SELECT, INSERT ON agent.managed_memory_extract_approvals TO aiagent_model_gateway;
        DROP POLICY IF EXISTS feedback_tombstones_model_gateway_read ON agent.feedback_tombstones;
        CREATE POLICY feedback_tombstones_model_gateway_read ON agent.feedback_tombstones
            FOR SELECT TO aiagent_model_gateway USING (true);
        DROP POLICY IF EXISTS learning_opt_in_policies_model_gateway_read ON agent.learning_opt_in_policies;
        CREATE POLICY learning_opt_in_policies_model_gateway_read ON agent.learning_opt_in_policies
            FOR SELECT TO aiagent_model_gateway USING (true);
        DROP POLICY IF EXISTS managed_memory_extract_approvals_model_gateway_rw ON agent.managed_memory_extract_approvals;
        DROP POLICY IF EXISTS managed_memory_extract_approvals_model_gateway_read ON agent.managed_memory_extract_approvals;
        CREATE POLICY managed_memory_extract_approvals_model_gateway_read ON agent.managed_memory_extract_approvals
            FOR SELECT TO aiagent_model_gateway USING (true);
        DROP POLICY IF EXISTS managed_memory_extract_approvals_model_gateway_insert ON agent.managed_memory_extract_approvals;
        CREATE POLICY managed_memory_extract_approvals_model_gateway_insert ON agent.managed_memory_extract_approvals
            FOR INSERT TO aiagent_model_gateway WITH CHECK (true);
    END IF;
END $$;

-- 13. Owner/Operator-managed Publisher Trust Store (R16-06 / B-05)
CREATE TABLE IF NOT EXISTS agent.plugin_publisher_keys (
  tenant_id           UUID NOT NULL,
  key_id              UUID NOT NULL,
  owner_user_id       UUID NOT NULL,
  workspace_id        UUID NOT NULL,
  publisher           TEXT NOT NULL,
  key_alg             TEXT NOT NULL CHECK (key_alg IN ('ed25519', 'hmac-sha256')),
  key_format          TEXT NOT NULL CHECK (key_format IN ('raw_hex', 'pem', 'hmac_utf8')),
  public_key_material TEXT NOT NULL,
  trust_level         TEXT NOT NULL DEFAULT 'trusted_publisher' CHECK (trust_level IN ('trusted_publisher', 'self_signed')),
  status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
  registered_by       TEXT NOT NULL,
  revoked_by          TEXT,
  revoked_at          TIMESTAMPTZ,
  rotated_from_key_id UUID,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, key_id)
);
CREATE INDEX IF NOT EXISTS ix_plugin_publisher_keys_lookup
  ON agent.plugin_publisher_keys (tenant_id, publisher, status);
ALTER TABLE agent.plugin_publisher_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.plugin_publisher_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS plugin_publisher_keys_api_scope ON agent.plugin_publisher_keys;
CREATE POLICY plugin_publisher_keys_api_scope ON agent.plugin_publisher_keys TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
DROP POLICY IF EXISTS plugin_publisher_keys_service_all ON agent.plugin_publisher_keys;
CREATE POLICY plugin_publisher_keys_service_all ON agent.plugin_publisher_keys
  TO aiagent_runtime, aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
  USING (true) WITH CHECK (true);
REVOKE ALL ON agent.plugin_publisher_keys FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.plugin_publisher_keys TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.plugin_publisher_keys TO aiagent_sentinel;

-- 14. Durable Run-Scoped Skill Learning Pins (R17-03 / B16-03)
CREATE TABLE IF NOT EXISTS agent.run_learning_pins (
  tenant_id             UUID NOT NULL,
  run_id                UUID NOT NULL,
  owner_user_id         UUID NOT NULL,
  workspace_id          UUID NOT NULL,
  candidate_id          UUID,
  skill_name            TEXT,
  skill_version         INTEGER,
  content_digest        CHAR(64),
  skill_release_id      UUID,
  skill_installation_id UUID,
  pin_json              JSONB NOT NULL DEFAULT '{}'::jsonb,
  revoked               BOOLEAN NOT NULL DEFAULT false,
  revocation_reason     TEXT,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, run_id)
);
CREATE INDEX IF NOT EXISTS ix_run_learning_pins_workspace
  ON agent.run_learning_pins (tenant_id, workspace_id, updated_at DESC);
ALTER TABLE agent.run_learning_pins ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.run_learning_pins FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS run_learning_pins_api_scope ON agent.run_learning_pins;
CREATE POLICY run_learning_pins_api_scope ON agent.run_learning_pins TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
DROP POLICY IF EXISTS run_learning_pins_service_all ON agent.run_learning_pins;
CREATE POLICY run_learning_pins_service_all ON agent.run_learning_pins
  TO aiagent_runtime, aiagent_ops, aiagent_sentinel
  USING (true) WITH CHECK (true);
REVOKE ALL ON agent.run_learning_pins FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.run_learning_pins TO aiagent_runtime, aiagent_ops;
GRANT SELECT ON agent.run_learning_pins TO aiagent_api, aiagent_sentinel;

-- 15. Procedural Memory Extraction Crash-Safe Execution State (R17-06 / C-P1-1 & C-P1-2)
-- Separate from semantic agent.memory_extraction_executions so semantic and procedural
-- extraction jobs for the same (tenant_id, task_id, run_id, source_revision) never collide.
CREATE TABLE IF NOT EXISTS agent.procedural_memory_extraction_executions (
  tenant_id           UUID NOT NULL,
  task_id             UUID NOT NULL,
  run_id              UUID NOT NULL,
  source_revision     BIGINT NOT NULL,
  owner_user_id       UUID NOT NULL,
  workspace_id        UUID NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('IN_FLIGHT', 'DISPATCHED', 'COMPLETED', 'UNKNOWN')),
  worker_id           TEXT,
  lease_until         TIMESTAMPTZ,
  attempt_id          UUID,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id, run_id, source_revision)
);
CREATE INDEX IF NOT EXISTS ix_proc_mem_extract_exec_owner
  ON agent.procedural_memory_extraction_executions (tenant_id, owner_user_id, updated_at DESC);
ALTER TABLE agent.procedural_memory_extraction_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.procedural_memory_extraction_executions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS proc_mem_extract_exec_api_scope ON agent.procedural_memory_extraction_executions;
CREATE POLICY proc_mem_extract_exec_api_scope ON agent.procedural_memory_extraction_executions TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
DROP POLICY IF EXISTS proc_mem_extract_exec_service_all ON agent.procedural_memory_extraction_executions;
CREATE POLICY proc_mem_extract_exec_service_all ON agent.procedural_memory_extraction_executions
  TO aiagent_runtime, aiagent_ops, aiagent_sentinel
  USING (true) WITH CHECK (true);
REVOKE ALL ON agent.procedural_memory_extraction_executions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.procedural_memory_extraction_executions TO aiagent_ops;
GRANT SELECT ON agent.procedural_memory_extraction_executions TO aiagent_api, aiagent_sentinel;

CREATE OR REPLACE FUNCTION agent.procedural_memory_extract_acquire_execution(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_expected_incarnation bigint,
  p_worker_id text,
  p_lease_seconds integer DEFAULT 120
) RETURNS TABLE (
  decision text,
  restore_incarnation bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  cur_inc bigint;
  cur_goal_rev bigint;
  existing_rec agent.procedural_memory_extraction_executions%ROWTYPE;
  bounded_lease integer := greatest(10, least(coalesce(p_lease_seconds, 120), 600));
BEGIN
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'proc_mem_extract_exec:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':' || p_source_revision::text,
      0
    )
  );

  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, cur_inc;
    RETURN;
  END IF;

  IF NOT agent.memory_consent_granted(p_tenant, p_owner, 'managed_mem0') THEN
    RETURN QUERY SELECT 'DENIED_CONSENT'::text, cur_inc;
    RETURN;
  END IF;

  SELECT t.goal_revision INTO cur_goal_rev
    FROM agent.tasks t
    JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.task_id = t.id AND r.id = p_run
   WHERE t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.workspace_id = p_workspace
     AND r.status_code = 'SUCCEEDED';

  IF cur_goal_rev IS NULL THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, cur_inc;
    RETURN;
  END IF;

  IF cur_goal_rev <> p_source_revision THEN
    RETURN QUERY SELECT 'STALE_REVISION'::text, cur_inc;
    RETURN;
  END IF;

  IF p_expected_incarnation > 0 AND cur_inc <> p_expected_incarnation THEN
    RETURN QUERY SELECT 'STALE_INCARNATION'::text, cur_inc;
    RETURN;
  END IF;

  SELECT * INTO existing_rec
    FROM agent.procedural_memory_extraction_executions e
   WHERE e.tenant_id = p_tenant
     AND e.task_id = p_task
     AND e.run_id = p_run
     AND e.source_revision = p_source_revision
     FOR UPDATE;

  IF FOUND THEN
    IF existing_rec.status = 'COMPLETED' THEN
      RETURN QUERY SELECT 'SKIP_COMPLETED'::text, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'UNKNOWN' THEN
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'DISPATCHED' THEN
      IF existing_rec.lease_until IS NOT NULL
         AND existing_rec.lease_until > now()
         AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
        RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, cur_inc;
        RETURN;
      END IF;
      UPDATE agent.procedural_memory_extraction_executions
         SET status = 'UNKNOWN',
             lease_until = NULL,
             updated_at = now()
       WHERE tenant_id = p_tenant
         AND task_id = p_task
         AND run_id = p_run
         AND source_revision = p_source_revision;
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'IN_FLIGHT'
       AND existing_rec.lease_until IS NOT NULL
       AND existing_rec.lease_until > now()
       AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
      RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, cur_inc;
      RETURN;
    END IF;
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'IN_FLIGHT',
           worker_id = p_worker_id,
           lease_until = now() + make_interval(secs => bounded_lease),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
    RETURN QUERY SELECT 'PROCEED'::text, cur_inc;
    RETURN;
  END IF;

  INSERT INTO agent.procedural_memory_extraction_executions (
    tenant_id, task_id, run_id, source_revision, owner_user_id, workspace_id,
    status, worker_id, lease_until
  ) VALUES (
    p_tenant, p_task, p_run, p_source_revision, p_owner, p_workspace,
    'IN_FLIGHT', p_worker_id, now() + make_interval(secs => bounded_lease)
  );
  RETURN QUERY SELECT 'PROCEED'::text, cur_inc;
END $$;

CREATE OR REPLACE FUNCTION agent.procedural_memory_extract_record_state(
  p_tenant uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_action text,
  p_attempt_id uuid DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF p_action = 'RELEASE' THEN
    DELETE FROM agent.procedural_memory_extraction_executions
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND status = 'IN_FLIGHT';
  ELSIF p_action = 'DISPATCHED' THEN
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'DISPATCHED',
           attempt_id = COALESCE(p_attempt_id, attempt_id),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND status IN ('IN_FLIGHT', 'DISPATCHED');
  ELSIF p_action = 'COMPLETED' THEN
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'COMPLETED',
           lease_until = NULL,
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
  ELSIF p_action = 'UNKNOWN' THEN
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'UNKNOWN',
           lease_until = NULL,
           attempt_id = COALESCE(p_attempt_id, attempt_id),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    REVOKE ALL ON FUNCTION agent.procedural_memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION agent.procedural_memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer) TO aiagent_model_gateway, aiagent_ops;
    REVOKE ALL ON FUNCTION agent.procedural_memory_extract_record_state(uuid, uuid, uuid, bigint, text, uuid) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION agent.procedural_memory_extract_record_state(uuid, uuid, uuid, bigint, text, uuid) TO aiagent_model_gateway, aiagent_ops;
  END IF;
END $$;

-- Wave 3 privacy erasure parity: allow aiagent_api DELETE ONLY during active privacy_erasure
DO $$
DECLARE
    ep_tbl text;
BEGIN
    FOREACH ep_tbl IN ARRAY ARRAY['run_learning_pins', 'procedural_memory_extraction_executions']
    LOOP
        EXECUTE format('GRANT DELETE ON agent.%I TO aiagent_api', ep_tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', ep_tbl || '_api_privacy_erasure_only', ep_tbl);
        EXECUTE format(
            'CREATE POLICY %I ON agent.%I AS RESTRICTIVE FOR DELETE TO aiagent_api '
            'USING (current_setting(''aiagent.privacy_erasure'', true) = ''1'')',
            ep_tbl || '_api_privacy_erasure_only', ep_tbl
        );
    END LOOP;
END $$;
