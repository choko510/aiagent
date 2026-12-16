DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
    REVOKE EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) FROM aiagent_tool_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    REVOKE EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) FROM aiagent_model_gateway;
  END IF;
  IF to_regclass('agent.privacy_jobs') IS NOT NULL THEN
    DROP POLICY IF EXISTS privacy_jobs_gateway_relay_select ON agent.privacy_jobs;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
      REVOKE SELECT ON agent.privacy_jobs FROM aiagent_tool_gateway;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
      REVOKE SELECT ON agent.privacy_jobs FROM aiagent_relay;
    END IF;
  END IF;
  IF to_regclass('agent.privacy_erasure_tombstones') IS NOT NULL THEN
    DROP POLICY IF EXISTS privacy_erasure_tombstones_gateway_relay_select ON agent.privacy_erasure_tombstones;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
      REVOKE SELECT ON agent.privacy_erasure_tombstones FROM aiagent_tool_gateway;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
      REVOKE SELECT ON agent.privacy_erasure_tombstones FROM aiagent_relay;
    END IF;
  END IF;
END $$;

-- Down migration for 0075_camp_f_connector_quota_authority.
DROP TABLE IF EXISTS agent.connector_quota_erasure_ledger;
DROP TABLE IF EXISTS agent.connector_quota_cooldowns;
DROP TABLE IF EXISTS agent.connector_quota_reservations;
