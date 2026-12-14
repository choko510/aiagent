-- 0078_camp_e_software_factory_closure (PROVISIONAL; Wave 4 CAMP-E Software Factory Closure).
-- Durable PostgreSQL persistence for:
--   - DEV-19 Performance Regression Guard paired benchmark receipts (SPEC-GAP-0073)
--   - DEV-16 Cross-Repo DAG plans & per-repo delivery reconciliation (SPEC-GAP-0076)
--   - DEV-17 Repo-scoped Review Preference Learning with provenance/TTL (SPEC-GAP-0077)
--   - DEV-18 Tenant+Owner-scoped Cloud Environment Templates & GC (SPEC-GAP-0078)
-- Enforces ENABLE + FORCE ROW LEVEL SECURITY, tenant/owner/workspace authority,
-- minimal service-role GRANTs, and DSAR/erasure/restore compatibility.

-- 1. DEV-19 Performance Regression Guard paired benchmark receipts
CREATE TABLE IF NOT EXISTS agent.dev_perf_benchmarks (
    benchmark_id text PRIMARY KEY CHECK (length(benchmark_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    cycle_id text NOT NULL CHECK (length(cycle_id) BETWEEN 1 AND 128),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40,64}$'),
    candidate_sha text NOT NULL CHECK (candidate_sha ~ '^[a-f0-9]{40,64}$'),
    toolchain_digest text NOT NULL CHECK (toolchain_digest ~ '^[a-f0-9]{64}$'),
    profile_code text NOT NULL CHECK (length(profile_code) BETWEEN 1 AND 64),
    arch text NOT NULL CHECK (length(arch) BETWEEN 1 AND 64),
    warmup_runs integer NOT NULL DEFAULT 1 CHECK (warmup_runs >= 0 AND warmup_runs <= 50),
    repetitions integer NOT NULL CHECK (repetitions >= 2 AND repetitions <= 200),
    baseline_series_json jsonb NOT NULL,
    candidate_series_json jsonb NOT NULL,
    comparison_json jsonb NOT NULL,
    receipt_sha256 text NOT NULL CHECK (receipt_sha256 ~ '^[a-f0-9]{64}$'),
    passed boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_perf_benchmarks_cycle
    ON agent.dev_perf_benchmarks (tenant_id, cycle_id, created_at DESC);

-- 2. DEV-16 Cross-Repo DAG plans
CREATE TABLE IF NOT EXISTS agent.dev_cross_repo_plans (
    plan_id text PRIMARY KEY CHECK (length(plan_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[a-f0-9]{64}$'),
    ordered_repos_json jsonb NOT NULL,
    repo_set_json jsonb NOT NULL,
    status text NOT NULL DEFAULT 'PLANNED' CHECK (
        status IN (
            'PLANNED',
            'COMPATIBILITY_PASSED',
            'PARTIALLY_DELIVERED',
            'DELIVERED',
            'CANCELLED',
            'REVOKED',
            'UNKNOWN_EXTERNAL_EFFECT',
            'FAILED'
        )
    ),
    compatibility_receipt_sha256 text CHECK (
        compatibility_receipt_sha256 IS NULL OR compatibility_receipt_sha256 ~ '^[a-f0-9]{64}$'
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_cross_repo_plans_owner
    ON agent.dev_cross_repo_plans (tenant_id, owner_user_id, created_at DESC);

-- 3. DEV-16 Per-repo delivery state & PR ID reconciliation (prevents duplicate PRs on restart)
CREATE TABLE IF NOT EXISTS agent.dev_cross_repo_deliveries (
    delivery_id text PRIMARY KEY CHECK (length(delivery_id) BETWEEN 8 AND 128),
    plan_id text NOT NULL REFERENCES agent.dev_cross_repo_plans (plan_id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256),
    dag_order integer NOT NULL CHECK (dag_order >= 0),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40,64}$'),
    target_sha text CHECK (target_sha IS NULL OR target_sha ~ '^[a-f0-9]{40,64}$'),
    approval_ref text CHECK (approval_ref IS NULL OR length(approval_ref) BETWEEN 1 AND 128),
    approved boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'APPROVED', 'DELIVERED', 'FAILED', 'CANCELLED', 'REVOKED', 'UNKNOWN')
    ),
    pr_id text CHECK (pr_id IS NULL OR length(pr_id) BETWEEN 1 AND 128),
    pr_url text CHECK (pr_url IS NULL OR length(pr_url) BETWEEN 1 AND 512),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
    error_code text CHECK (error_code IS NULL OR length(error_code) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, plan_id, repository),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_cross_repo_deliveries_plan
    ON agent.dev_cross_repo_deliveries (tenant_id, plan_id, dag_order);

-- 4. DEV-17 Repo-scoped Review Preferences with provenance, TTL, and human approval lifecycle
CREATE TABLE IF NOT EXISTS agent.dev_review_preferences (
    pref_id text PRIMARY KEY CHECK (length(pref_id) BETWEEN 4 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    repo_binding_id text NOT NULL CHECK (length(repo_binding_id) BETWEEN 1 AND 128),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256),
    rule_text text NOT NULL CHECK (length(rule_text) BETWEEN 1 AND 1024),
    provenance_pr text NOT NULL CHECK (length(provenance_pr) BETWEEN 1 AND 256),
    provenance_sha text CHECK (provenance_sha IS NULL OR provenance_sha ~ '^[a-f0-9]{40,64}$'),
    status text NOT NULL DEFAULT 'SUGGESTION_ONLY' CHECK (
        status IN ('SUGGESTION_ONLY', 'APPROVED', 'REVOKED', 'EXPIRED')
    ),
    approved_by text CHECK (approved_by IS NULL OR length(approved_by) BETWEEN 1 AND 128),
    approved_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_review_preferences_repo_active
    ON agent.dev_review_preferences (tenant_id, repo_binding_id, status)
    WHERE status = 'APPROVED';

-- 5. DEV-18 Tenant+Owner-scoped Cloud Environment Templates with full composite digest & GC
CREATE TABLE IF NOT EXISTS agent.dev_env_templates (
    template_id text PRIMARY KEY CHECK (length(template_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    composite_digest text NOT NULL CHECK (composite_digest ~ '^[a-f0-9]{64}$'),
    dependency_digest text NOT NULL CHECK (dependency_digest ~ '^[a-f0-9]{64}$'),
    runtime_version text NOT NULL CHECK (length(runtime_version) BETWEEN 1 AND 64),
    os_arch text NOT NULL CHECK (length(os_arch) BETWEEN 1 AND 64),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^[a-f0-9]{64}$'),
    build_recipe_json jsonb NOT NULL,
    snapshot_digest text NOT NULL CHECK (snapshot_digest ~ '^[a-f0-9]{64}$'),
    snapshot_path text NOT NULL CHECK (length(snapshot_path) BETWEEN 1 AND 512),
    snapshot_bytes bigint NOT NULL DEFAULT 0 CHECK (snapshot_bytes >= 0),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'GC_DELETED')),
    revoked_at timestamptz,
    gc_deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dev_env_templates_active_scope
    ON agent.dev_env_templates (tenant_id, owner_user_id, composite_digest)
    WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_dev_env_templates_owner
    ON agent.dev_env_templates (tenant_id, owner_user_id, status);

-- Enable and Force Row-Level Security on all 5 CAMP-E tables
ALTER TABLE agent.dev_perf_benchmarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_perf_benchmarks FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_plans FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_review_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_review_preferences FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_env_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_env_templates FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'dev_perf_benchmarks',
        'dev_cross_repo_plans',
        'dev_cross_repo_deliveries',
        'dev_review_preferences',
        'dev_env_templates'
    ]
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I_tenant_scope ON agent.%I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY %I_tenant_scope ON agent.%I '
            'TO aiagent_api, aiagent_runtime, aiagent_tool_gateway '
            'USING (tenant_id::text = current_setting(''aiagent.tenant_id'', true)) '
            'WITH CHECK (tenant_id::text = current_setting(''aiagent.tenant_id'', true))',
            tbl, tbl
        );
        EXECUTE format('DROP POLICY IF EXISTS %I_ops_all ON agent.%I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY %I_ops_all ON agent.%I TO aiagent_ops USING (true) WITH CHECK (true)',
            tbl, tbl
        );
    END LOOP;
END $$;

REVOKE ALL ON
    agent.dev_perf_benchmarks,
    agent.dev_cross_repo_plans,
    agent.dev_cross_repo_deliveries,
    agent.dev_review_preferences,
    agent.dev_env_templates
FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    agent.dev_perf_benchmarks,
    agent.dev_cross_repo_plans,
    agent.dev_cross_repo_deliveries,
    agent.dev_review_preferences,
    agent.dev_env_templates
TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;
