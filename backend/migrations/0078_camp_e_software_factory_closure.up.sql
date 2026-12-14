-- 0078_camp_e_software_factory_closure (PROVISIONAL; Wave 4 CAMP-E Software Factory Closure).
-- Durable PostgreSQL persistence for:
--   - DEV-19 Performance Regression Guard paired benchmark receipts (SPEC-GAP-0073)
--   - DEV-16 Cross-Repo DAG plans & per-repo delivery reconciliation (SPEC-GAP-0076)
--   - DEV-17 Repo-scoped Review Preference Learning with provenance/TTL (SPEC-GAP-0077)
--   - DEV-18 Tenant+Owner-scoped Cloud Environment Templates & GC (SPEC-GAP-0078)
--   - R11-02 Durable Unified Root Run Budget Reservations (E10-03)
--   - R11-04 Durable Feature Factory Pre-Execution Claims (E10-05)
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

-- 3. DEV-16 Per-repo delivery state & PR ID reconciliation (prevents duplicate PRs & parallel approval reuse)
CREATE TABLE IF NOT EXISTS agent.dev_cross_repo_deliveries (
    delivery_id text PRIMARY KEY CHECK (length(delivery_id) BETWEEN 8 AND 128),
    plan_id text NOT NULL REFERENCES agent.dev_cross_repo_plans (plan_id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256),
    branch text NOT NULL DEFAULT 'feat/autonomous' CHECK (length(branch) BETWEEN 1 AND 256),
    dag_order integer NOT NULL CHECK (dag_order >= 0),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40,64}$'),
    target_sha text CHECK (target_sha IS NULL OR target_sha ~ '^[a-f0-9]{40,64}$'),
    binding_id text CHECK (binding_id IS NULL OR length(binding_id) BETWEEN 1 AND 128),
    binding_generation integer NOT NULL DEFAULT 0 CHECK (binding_generation >= 0),
    effect_key text CHECK (effect_key IS NULL OR length(effect_key) BETWEEN 8 AND 128),
    request_digest text CHECK (request_digest IS NULL OR request_digest ~ '^[a-f0-9]{64}$'),
    run_id uuid,
    goal_revision bigint CHECK (goal_revision IS NULL OR goal_revision >= 1),
    approval_record_id uuid,
    approval_ref text CHECK (approval_ref IS NULL OR length(approval_ref) BETWEEN 1 AND 128),
    approved boolean NOT NULL DEFAULT false,
    claim_worker_ref text CHECK (claim_worker_ref IS NULL OR length(claim_worker_ref) BETWEEN 1 AND 128),
    claim_acquired_at timestamptz,
    status text NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'APPROVED', 'DISPATCHING', 'DELIVERED', 'FAILED', 'CANCELLED', 'REVOKED', 'UNKNOWN')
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

-- R11-03: Prevent parallel or cross-delivery reuse of a single canonical approval_record_id at the DB layer
CREATE UNIQUE INDEX IF NOT EXISTS uq_dev_cross_repo_deliveries_approval
    ON agent.dev_cross_repo_deliveries (tenant_id, approval_record_id)
    WHERE approval_record_id IS NOT NULL;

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

-- 5. DEV-18 Tenant+Owner-scoped Cloud Environment Templates with full composite digest, Cell Receipt binding & GC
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
    toolchain_digest text NOT NULL DEFAULT repeat('0', 64) CHECK (toolchain_digest ~ '^[a-f0-9]{64}$'),
    snapshot_kind text NOT NULL DEFAULT 'MANIFEST_ARCHIVE' CHECK (
        snapshot_kind IN ('MANIFEST_ARCHIVE', 'BUILT_ENVIRONMENT')
    ),
    sharing_policy text NOT NULL DEFAULT 'OWNER_ONLY' CHECK (
        sharing_policy IN ('OWNER_ONLY', 'WORKSPACE_SHARED')
    ),
    artifact_id text CHECK (artifact_id IS NULL OR length(artifact_id) BETWEEN 1 AND 128),
    cell_execution_id uuid,
    cell_receipt_id uuid,
    cell_receipt_digest text CHECK (cell_receipt_digest IS NULL OR cell_receipt_digest ~ '^[a-f0-9]{64}$'),
    legal_hold boolean NOT NULL DEFAULT false,
    retention_expires_at timestamptz,
    build_recipe_json jsonb NOT NULL,
    snapshot_digest text NOT NULL CHECK (snapshot_digest ~ '^[a-f0-9]{64}$'),
    snapshot_path text NOT NULL CHECK (length(snapshot_path) BETWEEN 1 AND 512),
    snapshot_bytes bigint NOT NULL DEFAULT 0 CHECK (snapshot_bytes >= 0),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'GC_PENDING', 'GC_DELETED')),
    gc_attempts integer NOT NULL DEFAULT 0 CHECK (gc_attempts >= 0),
    gc_last_error text CHECK (gc_last_error IS NULL OR length(gc_last_error) <= 256),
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

-- 6. R11-02: Durable Unified Root Run Budget Reservations (locked under canonical run_budget advisory lock)
CREATE TABLE IF NOT EXISTS agent.dev_budget_reservations (
    reservation_id text PRIMARY KEY CHECK (length(reservation_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    root_run_id uuid NOT NULL,
    run_id uuid NOT NULL,
    stage text NOT NULL CHECK (length(stage) BETWEEN 1 AND 64),
    model text NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
    reserved_micro_usd bigint NOT NULL CHECK (reserved_micro_usd >= 0),
    settled_micro_usd bigint CHECK (settled_micro_usd IS NULL OR settled_micro_usd >= 0),
    status text NOT NULL DEFAULT 'RESERVED' CHECK (status IN ('RESERVED', 'SETTLED', 'RELEASED', 'UNKNOWN')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, root_run_id) REFERENCES agent.runs (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_budget_reservations_root
    ON agent.dev_budget_reservations (tenant_id, root_run_id, status);

-- 7. R11-04: Durable Feature Factory Pre-Execution Claims (prevents concurrent double execution across workers)
CREATE TABLE IF NOT EXISTS agent.dev_feature_factory_claims (
    tenant_id uuid NOT NULL,
    goal_id uuid NOT NULL,
    campaign_id text NOT NULL CHECK (length(campaign_id) BETWEEN 1 AND 128),
    logical_work_item_id text NOT NULL CHECK (length(logical_work_item_id) BETWEEN 1 AND 128),
    worker_ref text NOT NULL CHECK (length(worker_ref) BETWEEN 1 AND 128),
    task_id uuid,
    run_id uuid,
    cycle_id text CHECK (cycle_id IS NULL OR length(cycle_id) BETWEEN 1 AND 128),
    status text NOT NULL DEFAULT 'CLAIMED' CHECK (
        status IN ('CLAIMED', 'INTEGRATED', 'FAILED', 'UNKNOWN', 'STOPPED')
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, goal_id, logical_work_item_id),
    FOREIGN KEY (tenant_id, goal_id) REFERENCES agent.persistent_goals (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_feature_factory_claims_campaign
    ON agent.dev_feature_factory_claims (tenant_id, campaign_id, status);

-- Enable and Force Row-Level Security on all 7 CAMP-E tables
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
ALTER TABLE agent.dev_budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_feature_factory_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_feature_factory_claims FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'dev_perf_benchmarks',
        'dev_cross_repo_plans',
        'dev_cross_repo_deliveries',
        'dev_review_preferences',
        'dev_env_templates',
        'dev_budget_reservations',
        'dev_feature_factory_claims'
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
    agent.dev_env_templates,
    agent.dev_budget_reservations,
    agent.dev_feature_factory_claims
FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    agent.dev_perf_benchmarks,
    agent.dev_cross_repo_plans,
    agent.dev_cross_repo_deliveries,
    agent.dev_review_preferences,
    agent.dev_env_templates,
    agent.dev_budget_reservations,
    agent.dev_feature_factory_claims
TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;

-- Narrow SECURITY DEFINER lookup for active operator-provisioned repository bindings
-- without granting raw SELECT on agent.repository_bindings to least-privilege API/runtime roles (R10-02/R10-03).
CREATE OR REPLACE FUNCTION agent.lookup_active_repo_binding(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_repository text,
  p_branch text DEFAULT NULL
) RETURNS TABLE(
  binding_id uuid,
  binding_generation bigint,
  approved_commit text,
  approved_branch text,
  repository_ref text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF current_user <> 'aiagent_ops' AND (
    nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant
  ) THEN
    RETURN;
  END IF;
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT b.id, b.generation, b.approved_commit, b.approved_branch, b.repository_ref
    FROM agent.repository_bindings b
   WHERE b.tenant_id = p_tenant
     AND b.owner_user_id = p_owner
     AND b.workspace_id = p_workspace
     AND b.repository_ref = p_repository
     AND b.active = true
     AND (p_branch IS NULL OR b.approved_branch IS NULL OR b.approved_branch = p_branch)
   ORDER BY b.generation DESC
   LIMIT 1;
END $$;
REVOKE ALL ON FUNCTION agent.lookup_active_repo_binding(uuid, uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.lookup_active_repo_binding(uuid, uuid, uuid, text, text)
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_sentinel, aiagent_ops;

-- Narrow SECURITY DEFINER verification for Attested Cell execution receipts without granting raw SELECT
-- on agent.execution_instances to least-privilege API/runtime roles (R11-05).
CREATE OR REPLACE FUNCTION agent.verify_cell_execution_instance(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_execution_id uuid,
  p_expected_digest text DEFAULT NULL
) RETURNS TABLE(
  execution_id uuid,
  state text,
  artifact_sha256 char(64),
  run_id uuid
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF current_user <> 'aiagent_ops' AND (
    nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant
  ) THEN
    RETURN;
  END IF;
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT e.id, e.state, e.artifact_sha256, e.run_id
    FROM agent.execution_instances e
   WHERE e.tenant_id = p_tenant
     AND e.id = p_execution_id
     AND e.owner_user_id = p_owner
     AND e.workspace_id = p_workspace
     AND e.state IN ('FINISHED', 'PUBLISHED')
     AND (
       p_expected_digest IS NULL
       OR (
         COALESCE(e.artifact_sha256, e.capture_sha256) IS NOT NULL
         AND trim(COALESCE(e.artifact_sha256, e.capture_sha256)) = p_expected_digest
       )
     )
   LIMIT 1;
END $$;
REVOKE ALL ON FUNCTION agent.verify_cell_execution_instance(uuid, uuid, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.verify_cell_execution_instance(uuid, uuid, uuid, uuid, text)
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_sentinel, aiagent_ops;
-- ---------------------------------------------------------------------------
-- W4-I02 / E-FINAL-01: Durable Development Git Patch & Proposal Authority
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.dev_git_patches (
    patch_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    run_id uuid NOT NULL,
    cycle_id text NOT NULL CHECK (length(cycle_id) BETWEEN 1 AND 200),
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 256),
    branch text NOT NULL CHECK (length(branch) BETWEEN 1 AND 200),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40}$|^[a-f0-9]{64}$'),
    diff_sha256 char(64) NOT NULL CHECK (diff_sha256 ~ '^[a-f0-9]{64}$'),
    paths_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    files_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    diff_text text NOT NULL,
    commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^[a-f0-9]{40}$|^[a-f0-9]{64}$'),
    receipt_ref text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces(tenant_id, owner_user_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, run_id)
        REFERENCES agent.runs(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_git_patches_run
    ON agent.dev_git_patches (tenant_id, run_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dev_git_patches_commit
    ON agent.dev_git_patches (tenant_id, commit_sha) WHERE commit_sha IS NOT NULL;

ALTER TABLE agent.dev_git_patches ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.dev_git_patches FROM PUBLIC;
ALTER TABLE agent.dev_git_patches FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_dev_git_patches_tenant ON agent.dev_git_patches;
CREATE POLICY p_dev_git_patches_tenant ON agent.dev_git_patches
    FOR ALL
    TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops
    USING (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    )
    WITH CHECK (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.dev_git_patches
    TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;

-- Narrow SECURITY DEFINER helper to record a canonical `git.commit` proposal in
-- `agent.run_checkpoints` with `writer_ref = 'development_git_adapter'` under full RunFence
-- and active repo-binding validation, without granting broad INSERT on `agent.run_checkpoints`
-- to `aiagent_runtime`.
CREATE OR REPLACE FUNCTION agent.record_development_git_proposal(
    p_tenant_id uuid,
    p_task_id uuid,
    p_run_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid,
    p_goal_revision bigint,
    p_lease_epoch bigint,
    p_restore_incarnation bigint,
    p_checkpoint_id uuid,
    p_tool_call_id text,
    p_request_key text,
    p_args_json jsonb,
    p_snapshot_sha256 char(64)
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
    v_run RECORD;
    v_existing_rev bigint;
    v_next_rev bigint;
    v_binding_id uuid;
    v_binding_gen integer;
    v_branch text;
    v_payload jsonb;
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH';
    END IF;
    IF NOT agent.scope_active(p_tenant_id, p_owner_user_id, p_workspace_id) THEN
        RAISE EXCEPTION 'SCOPE_INACTIVE';
    END IF;

    SELECT id, task_id, status_code, cancel_requested, pause_requested,
           input_goal_revision, lease_epoch, restore_incarnation
      INTO v_run
      FROM agent.runs
     WHERE tenant_id = p_tenant_id AND id = p_run_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'RUN_NOT_FOUND';
    END IF;
    IF v_run.task_id <> p_task_id
       OR v_run.status_code NOT IN ('CLAIMED', 'RUNNING')
       OR v_run.cancel_requested
       OR v_run.pause_requested
       OR v_run.input_goal_revision <> p_goal_revision
       OR v_run.lease_epoch <> p_lease_epoch
       OR v_run.restore_incarnation <> p_restore_incarnation THEN
        RAISE EXCEPTION 'RUN_FENCE_MISMATCH';
    END IF;

    -- Verify active repository binding matches bindingId + bindingGeneration
    v_binding_id := (p_args_json->>'bindingId')::uuid;
    v_binding_gen := (p_args_json->>'bindingGeneration')::integer;
    v_branch := coalesce(p_args_json->>'branch', '');
    IF NOT EXISTS (
        SELECT 1
          FROM agent.repository_bindings b
         WHERE b.tenant_id = p_tenant_id
           AND b.id = v_binding_id
           AND b.generation = v_binding_gen
           AND b.owner_user_id = p_owner_user_id
           AND b.workspace_id = p_workspace_id
           AND b.active = true
           AND (b.approved_branch IS NULL OR b.approved_branch = v_branch)
    ) THEN
        RAISE EXCEPTION 'REPO_BINDING_MISMATCH';
    END IF;

    -- Idempotent check: if proposal already exists for (run_id, stream='main', request_key)
    SELECT checkpoint_revision
      INTO v_existing_rev
      FROM agent.run_checkpoints
     WHERE tenant_id = p_tenant_id
       AND run_id = p_run_id
       AND stream = 'main'
       AND entry_kind = 'assistant'
       AND request_key = p_request_key;
    IF FOUND THEN
        RETURN v_existing_rev;
    END IF;

    SELECT coalesce(max(checkpoint_revision), 0) + 1
      INTO v_next_rev
      FROM agent.run_checkpoints
     WHERE tenant_id = p_tenant_id AND run_id = p_run_id;

    v_payload := jsonb_build_object(
        'kind', 'assistant',
        'content', '',
        'tool_calls', jsonb_build_array(
            jsonb_build_object(
                'id', p_tool_call_id,
                'name', 'git.commit',
                'args', p_args_json
            )
        )
    );

    INSERT INTO agent.run_checkpoints (
        tenant_id, id, task_id, run_id, checkpoint_revision, stream,
        entry_kind, request_key, writer_ref, writer_lease_epoch,
        applied_goal_revision, checkpoint_json, snapshot_sha256
    ) VALUES (
        p_tenant_id, p_checkpoint_id, p_task_id, p_run_id, v_next_rev, 'main',
        'assistant', p_request_key, 'development_git_adapter', p_lease_epoch,
        p_goal_revision, v_payload, p_snapshot_sha256
    );

    UPDATE agent.runs
       SET head_revision = v_next_rev,
           current_checkpoint_id = p_checkpoint_id,
           updated_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_run_id;

    RETURN v_next_rev;
END $$;
REVOKE ALL ON FUNCTION agent.record_development_git_proposal(
    uuid, uuid, uuid, uuid, uuid, bigint, bigint, bigint, uuid, text, text, jsonb, char
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.record_development_git_proposal(
    uuid, uuid, uuid, uuid, uuid, bigint, bigint, bigint, uuid, text, text, jsonb, char
) TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_ops;

-- ---------------------------------------------------------------------------
-- W4-I02 / E-FINAL-02: Unified Root Budget State Authority (Dev + Model + Connector)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent.unified_root_budget_state(
    p_tenant_id uuid,
    p_root_run_id uuid
) RETURNS TABLE(
    dev_reserved_micro_usd bigint,
    dev_settled_micro_usd bigint,
    dev_unknown_count bigint,
    connector_reserved_micro_usd bigint,
    connector_settled_micro_usd bigint,
    connector_unknown_count bigint,
    model_active_attempts bigint,
    model_unknown_count bigint,
    cost_usage_settled_micro_usd bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
    v_tree uuid[];
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RETURN;
    END IF;

    -- Collect root_run_id and all descendant child runs via parent_run_id and subagent_delegations
    WITH RECURSIVE tree(rid) AS (
        SELECT p_root_run_id
        UNION
        SELECT d.child_run_id
          FROM agent.subagent_delegations d
          JOIN tree t ON d.parent_run_id = t.rid
         WHERE d.tenant_id = p_tenant_id AND d.child_run_id IS NOT NULL
    )
    SELECT array_agg(DISTINCT rid) INTO v_tree FROM tree;

    IF v_tree IS NULL OR array_length(v_tree, 1) IS NULL THEN
        v_tree := ARRAY[p_root_run_id];
    END IF;

    RETURN QUERY
    SELECT
        coalesce((
            SELECT sum(CASE WHEN status = 'RESERVED' THEN reserved_micro_usd ELSE 0 END)::bigint
              FROM agent.dev_budget_reservations
             WHERE tenant_id = p_tenant_id AND (root_run_id = p_root_run_id OR run_id = ANY(v_tree))
        ), 0::bigint) AS dev_reserved_micro_usd,
        coalesce((
            SELECT sum(CASE WHEN status = 'SETTLED' THEN coalesce(settled_micro_usd, 0) ELSE 0 END)::bigint
              FROM agent.dev_budget_reservations
             WHERE tenant_id = p_tenant_id AND (root_run_id = p_root_run_id OR run_id = ANY(v_tree))
        ), 0::bigint) AS dev_settled_micro_usd,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.dev_budget_reservations
             WHERE tenant_id = p_tenant_id
               AND (root_run_id = p_root_run_id OR run_id = ANY(v_tree))
               AND status = 'UNKNOWN'
        ), 0::bigint) AS dev_unknown_count,
        coalesce((
            SELECT sum(CASE WHEN state = 'RESERVED' THEN reserved_cost_micro_usd ELSE 0 END)::bigint
              FROM agent.connector_quota_reservations
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree)
        ), 0::bigint) AS connector_reserved_micro_usd,
        coalesce((
            SELECT sum(CASE WHEN state = 'SETTLED' THEN coalesce(settled_cost_micro_usd, 0) ELSE 0 END)::bigint
              FROM agent.connector_quota_reservations
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree)
        ), 0::bigint) AS connector_settled_micro_usd,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.connector_quota_reservations
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree) AND state = 'UNKNOWN_CONSUMED'
        ), 0::bigint) AS connector_unknown_count,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.model_attempts
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree) AND status_code IN ('RESERVED', 'STREAMING')
        ), 0::bigint) AS model_active_attempts,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.model_attempts
             WHERE tenant_id = p_tenant_id
               AND run_id = ANY(v_tree)
               AND status_code = 'FAILED'
               AND usage_quality = 'UNKNOWN'
        ), 0::bigint) AS model_unknown_count,
        coalesce((
            SELECT sum(coalesce(estimated_cost_micro_usd, 0))::bigint
              FROM agent.cost_usage_records
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree)
        ), 0::bigint) AS cost_usage_settled_micro_usd;
END $$;
REVOKE ALL ON FUNCTION agent.unified_root_budget_state(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.unified_root_budget_state(uuid, uuid)
    TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway, aiagent_relay, aiagent_ops;
