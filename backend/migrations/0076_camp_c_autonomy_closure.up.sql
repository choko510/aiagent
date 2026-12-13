-- 0075_camp_c_autonomy_closure (Wave 3 provisional 0075; final integration candidate 0076)
-- Adds durable schema support for CAMP-C:
--  1. Persistent Goal authority, TZ, tiered budgets, approval boundary, failure auto-pause, wake/outcome metadata (R1-R3)
--  2. Opportunity Radar durable discovery frontiers, coverage gaps, exclusions & iterative planning (R4-R6)
--  3. Endless Run durable campaign<->task bindings & production role grants for multi-cycle + QUOTA_WAIT (R7-R8)
--  4. Notification Intelligence IANA TZ quiet window & durable digest flush metadata (R10)
--  5. Recurring Schedule API least-privilege grants (R9)

-- 1. Persistent Goals extensions (R1, R2, R3)
ALTER TABLE agent.persistent_goals
  ADD COLUMN IF NOT EXISTS timezone_id text NOT NULL DEFAULT 'UTC' CHECK (length(timezone_id) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS daily_budget_micro_usd bigint CHECK (daily_budget_micro_usd IS NULL OR daily_budget_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS cycle_budget_micro_usd bigint CHECK (cycle_budget_micro_usd IS NULL OR cycle_budget_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS max_cycles integer CHECK (max_cycles IS NULL OR max_cycles >= 1),
  ADD COLUMN IF NOT EXISTS allowed_tools_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS allowed_providers_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS notification_policy_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS approval_boundary_json jsonb NOT NULL DEFAULT '{"readOnly": true, "requireApprovalFor": ["purchase", "external_send", "watch_mutation"]}'::jsonb,
  ADD COLUMN IF NOT EXISTS stop_conditions_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  ADD COLUMN IF NOT EXISTS max_consecutive_failures integer NOT NULL DEFAULT 3 CHECK (max_consecutive_failures >= 1),
  ADD COLUMN IF NOT EXISTS pause_reason text,
  ADD COLUMN IF NOT EXISTS last_wake_reason text,
  ADD COLUMN IF NOT EXISTS last_cycle_outcome_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS feedback_receipt_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS last_heartbeat_at timestamptz,
  ADD COLUMN IF NOT EXISTS idle_tick_count bigint NOT NULL DEFAULT 0 CHECK (idle_tick_count >= 0),
  ADD COLUMN IF NOT EXISTS backoff_until timestamptz,
  ADD COLUMN IF NOT EXISTS daily_spent_micro_usd bigint NOT NULL DEFAULT 0 CHECK (daily_spent_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS daily_spent_date date;

-- 2. Opportunity Radar durable discovery frontiers (R4, R5, R6)
CREATE TABLE agent.discovery_frontiers (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  goal_id uuid,
  goal_revision integer NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
  plan_id text NOT NULL CHECK (length(plan_id) BETWEEN 1 AND 128),
  cycle_number integer NOT NULL DEFAULT 1 CHECK (cycle_number >= 1),
  query_revision integer NOT NULL DEFAULT 1 CHECK (query_revision >= 1),
  strategy_version text NOT NULL DEFAULT 'radar.v2',
  status text NOT NULL CHECK (status IN ('QUEUED', 'PLANNED', 'RUNNING', 'VERIFYING', 'PARTIAL', 'COMPLETED', 'COMPLETED_EMPTY', 'EXHAUSTED', 'CANCELLED', 'FAILED')),
  slots_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  explored_slots_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  unexplored_slots_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  candidates_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  excluded_reasons_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  bias_warnings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  coverage_ratio double precision NOT NULL DEFAULT 0.0 CHECK (coverage_ratio >= 0.0 AND coverage_ratio <= 1.0),
  population_known boolean NOT NULL DEFAULT false,
  actual_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (actual_cost_micro_usd >= 0),
  feedback_version integer,
  next_plan_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, plan_id, cycle_number)
);

CREATE INDEX discovery_frontiers_goal_idx
  ON agent.discovery_frontiers (tenant_id, goal_id, cycle_number DESC);

-- 3. Endless Run durable campaign<->task bindings (R7, R8)
CREATE TABLE agent.campaign_task_bindings (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  campaign_id text NOT NULL,
  cycle_id text NOT NULL,
  logical_work_item_id text NOT NULL,
  control_version integer NOT NULL CHECK (control_version >= 1),
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  dispatched_at timestamptz NOT NULL DEFAULT now(),
  settled_at timestamptz,
  settlement_status text,
  verified_success boolean NOT NULL DEFAULT false,
  actual_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (actual_cost_micro_usd >= 0),
  effect_reconciled boolean NOT NULL DEFAULT false,
  quota_retry_after_utc timestamptz,
  PRIMARY KEY (tenant_id, task_id),
  UNIQUE (tenant_id, campaign_id, cycle_id),
  FOREIGN KEY (tenant_id, campaign_id) REFERENCES agent.automation_campaigns (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX campaign_task_bindings_pending_idx
  ON agent.campaign_task_bindings (tenant_id, campaign_id)
  WHERE settled_at IS NULL;

-- 4. Notification Intelligence durable IANA TZ & digest flush columns (R10)
ALTER TABLE agent.notification_digest_queue
  ADD COLUMN IF NOT EXISTS workspace_id uuid,
  ADD COLUMN IF NOT EXISTS binding_id uuid,
  ADD COLUMN IF NOT EXISTS timezone_id text NOT NULL DEFAULT 'UTC' CHECK (length(timezone_id) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS quiet_start_hour integer NOT NULL DEFAULT 23 CHECK (quiet_start_hour BETWEEN 0 AND 23),
  ADD COLUMN IF NOT EXISTS quiet_end_hour integer NOT NULL DEFAULT 7 CHECK (quiet_end_hour BETWEEN 0 AND 23),
  ADD COLUMN IF NOT EXISTS locale text NOT NULL DEFAULT 'en',
  ADD COLUMN IF NOT EXISTS trust_level text NOT NULL DEFAULT 'standard',
  ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT 'general',
  ADD COLUMN IF NOT EXISTS flush_after_at timestamptz,
  ADD COLUMN IF NOT EXISTS flushed_notification_id uuid,
  ADD COLUMN IF NOT EXISTS policy_version integer NOT NULL DEFAULT 1 CHECK (policy_version >= 1);

CREATE INDEX IF NOT EXISTS notification_digest_queue_due_idx
  ON agent.notification_digest_queue (flush_after_at)
  WHERE action = 'defer_digest' AND flushed_at IS NULL;

-- 5. RLS + least-privilege GRANTs for new tables & production service roles
REVOKE ALL ON agent.discovery_frontiers, agent.campaign_task_bindings FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON agent.discovery_frontiers TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_tool_gateway;
GRANT SELECT, DELETE ON agent.discovery_frontiers TO aiagent_ops;

GRANT SELECT, INSERT, UPDATE ON agent.campaign_task_bindings TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, DELETE ON agent.campaign_task_bindings TO aiagent_ops;

-- Allow runtime & relay service roles to settle Endless Run cycles, reconcile effect receipts & resume QUOTA_WAIT
GRANT SELECT, UPDATE ON agent.automation_campaigns TO aiagent_runtime, aiagent_relay;
GRANT SELECT ON agent.tool_intents, agent.side_effect_records TO aiagent_relay;
GRANT SELECT ON agent.side_effect_records TO aiagent_runtime;
GRANT DELETE ON agent.automation_campaigns TO aiagent_ops;
GRANT DELETE ON agent.persistent_goals, agent.persistent_goal_events, agent.notification_digest_queue TO aiagent_ops;

-- Allow API role to manage recurring schedules (R9)
GRANT SELECT, INSERT, UPDATE ON agent.schedules TO aiagent_api;
GRANT SELECT ON agent.schedule_occurrences TO aiagent_api;

-- Relay uses SECURITY DEFINER notification functions (BE-P1-3 isolation preserved).

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'discovery_frontiers',
    'campaign_task_bindings'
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

DROP POLICY IF EXISTS automation_campaigns_runtime_scope ON agent.automation_campaigns;
CREATE POLICY automation_campaigns_runtime_scope ON agent.automation_campaigns
  TO aiagent_runtime, aiagent_relay, aiagent_ops
  USING (true)
  WITH CHECK (true);

-- 6. SECURITY DEFINER consent check for relay/runtime (C-09 / BE-P1-3 least privilege)
CREATE OR REPLACE FUNCTION agent.check_memory_consent_active(
  p_tenant_id text,
  p_owner_user_id text,
  p_recipient text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, agent
AS $$
DECLARE
  v_revoked_at timestamptz;
  v_found boolean := false;
BEGIN
  SELECT revoked_at, true
    INTO v_revoked_at, v_found
  FROM agent.memory_consents
  WHERE tenant_id = p_tenant_id::uuid
    AND owner_user_id = p_owner_user_id::uuid
    AND recipient = p_recipient
  ORDER BY record_version DESC, granted_at DESC
  LIMIT 1;
  IF NOT v_found THEN
    RETURN NULL;
  END IF;
  RETURN v_revoked_at IS NULL;
END;
$$;

REVOKE ALL ON FUNCTION agent.check_memory_consent_active(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.check_memory_consent_active(text, text, text)
  TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

-- 7. Wave-3 B->C cross-campaign FeedbackPort grant: aiagent_relay access to agent.feedback_tombstones
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON agent.feedback_tombstones TO aiagent_relay;
    GRANT SELECT, INSERT ON agent.feedback_application_receipts TO aiagent_relay;
    DROP POLICY IF EXISTS feedback_application_receipts_relay_rw ON agent.feedback_application_receipts;
    CREATE POLICY feedback_application_receipts_relay_rw ON agent.feedback_application_receipts
      TO aiagent_relay
      USING (true)
      WITH CHECK (true);
    DROP POLICY IF EXISTS feedback_tombstones_relay_rw ON agent.feedback_tombstones;
    CREATE POLICY feedback_tombstones_relay_rw ON agent.feedback_tombstones
      TO aiagent_relay
      USING (true)
      WITH CHECK (true);
  END IF;
END $$;

-- 8. Wave-3 W3-C-02: Allow tool_gateway & model_gateway to read agent.persistent_goals for execution authority enforcement
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
    GRANT SELECT ON agent.persistent_goals TO aiagent_tool_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    GRANT SELECT ON agent.persistent_goals TO aiagent_model_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway')
     AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    DROP POLICY IF EXISTS persistent_goals_gateway_read ON agent.persistent_goals;
    CREATE POLICY persistent_goals_gateway_read ON agent.persistent_goals
      FOR SELECT TO aiagent_tool_gateway, aiagent_model_gateway
      USING (true);
  END IF;
END $$;
