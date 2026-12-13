DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway')
     AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    DROP POLICY IF EXISTS persistent_goals_gateway_read ON agent.persistent_goals;
    REVOKE SELECT ON agent.persistent_goals FROM aiagent_tool_gateway, aiagent_model_gateway;
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
    DROP POLICY IF EXISTS feedback_tombstones_relay_rw ON agent.feedback_tombstones;
    DROP POLICY IF EXISTS feedback_application_receipts_relay_rw ON agent.feedback_application_receipts;
    REVOKE SELECT, INSERT ON agent.feedback_application_receipts FROM aiagent_relay;
    REVOKE SELECT, INSERT, UPDATE, DELETE ON agent.feedback_tombstones FROM aiagent_relay;
  END IF;
END $$;

DROP FUNCTION IF EXISTS agent.check_memory_consent_active(text, text, text);
REVOKE SELECT ON agent.tool_intents, agent.side_effect_records FROM aiagent_relay;
REVOKE SELECT ON agent.side_effect_records FROM aiagent_runtime;

DROP POLICY IF EXISTS automation_campaigns_runtime_scope ON agent.automation_campaigns;

-- 0075_camp_c_autonomy_closure.down.sql

DROP INDEX IF EXISTS agent.notification_digest_queue_due_idx;

ALTER TABLE agent.notification_digest_queue
  DROP COLUMN IF EXISTS policy_version,
  DROP COLUMN IF EXISTS flushed_notification_id,
  DROP COLUMN IF EXISTS flush_after_at,
  DROP COLUMN IF EXISTS purpose,
  DROP COLUMN IF EXISTS trust_level,
  DROP COLUMN IF EXISTS locale,
  DROP COLUMN IF EXISTS quiet_end_hour,
  DROP COLUMN IF EXISTS quiet_start_hour,
  DROP COLUMN IF EXISTS timezone_id,
  DROP COLUMN IF EXISTS binding_id,
  DROP COLUMN IF EXISTS workspace_id;

DROP TABLE IF EXISTS agent.campaign_task_bindings;
DROP TABLE IF EXISTS agent.discovery_frontiers;

ALTER TABLE agent.persistent_goals
  DROP COLUMN IF EXISTS daily_spent_date,
  DROP COLUMN IF EXISTS daily_spent_micro_usd,
  DROP COLUMN IF EXISTS backoff_until,
  DROP COLUMN IF EXISTS idle_tick_count,
  DROP COLUMN IF EXISTS last_heartbeat_at,
  DROP COLUMN IF EXISTS feedback_receipt_json,
  DROP COLUMN IF EXISTS last_cycle_outcome_json,
  DROP COLUMN IF EXISTS last_wake_reason,
  DROP COLUMN IF EXISTS pause_reason,
  DROP COLUMN IF EXISTS max_consecutive_failures,
  DROP COLUMN IF EXISTS consecutive_failures,
  DROP COLUMN IF EXISTS stop_conditions_json,
  DROP COLUMN IF EXISTS approval_boundary_json,
  DROP COLUMN IF EXISTS notification_policy_json,
  DROP COLUMN IF EXISTS allowed_providers_json,
  DROP COLUMN IF EXISTS allowed_tools_json,
  DROP COLUMN IF EXISTS max_cycles,
  DROP COLUMN IF EXISTS cycle_budget_micro_usd,
  DROP COLUMN IF EXISTS daily_budget_micro_usd,
  DROP COLUMN IF EXISTS timezone_id;
