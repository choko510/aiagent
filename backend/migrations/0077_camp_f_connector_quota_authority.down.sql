DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
    REVOKE EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) FROM aiagent_tool_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    REVOKE EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) FROM aiagent_model_gateway;
  END IF;
END $$;

-- Down migration for 0075_camp_f_connector_quota_authority.
DROP TABLE IF EXISTS agent.connector_quota_erasure_ledger;
DROP TABLE IF EXISTS agent.connector_quota_cooldowns;
DROP TABLE IF EXISTS agent.connector_quota_reservations;
