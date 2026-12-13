REVOKE SELECT, INSERT ON agent.human_takeover_nonces FROM aiagent_api;
DROP POLICY IF EXISTS human_takeover_nonces_api_scope ON agent.human_takeover_nonces;
DROP POLICY IF EXISTS browser_session_tool_gateway_select ON agent.browser_sessions;
REVOKE SELECT ON agent.browser_sessions FROM aiagent_tool_gateway;
REVOKE UPDATE ON agent.browser_sessions FROM aiagent_api;
REVOKE SELECT, INSERT ON agent.cost_usage_records FROM aiagent_tool_gateway;
-- Down migration for 0074_camp_d_durable_takeover_authority.
DROP TABLE IF EXISTS agent.browser_takeover_input_receipts;
DROP TABLE IF EXISTS agent.browser_takeover_leases;
DROP TABLE IF EXISTS agent.browser_takeover_tickets;
