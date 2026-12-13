-- 0072_camp_a_agent_runtime_closure.down.sql: Rollback CAMP-A runtime tables cleanly.

DROP POLICY IF EXISTS artgen_artifact_runtime_read ON agent.generated_artifacts;
REVOKE SELECT ON agent.generated_artifacts FROM aiagent_runtime;
DROP FUNCTION IF EXISTS agent.create_delegated_child_run_records(uuid, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, text, text, text[], bigint, bigint, jsonb, text, bigint);
DROP TABLE IF EXISTS agent.control_command_receipts CASCADE;
DROP TABLE IF EXISTS agent.sandbox_pipeline_runs CASCADE;
DROP TABLE IF EXISTS agent.subagent_delegations CASCADE;
DROP TABLE IF EXISTS agent.run_verifications CASCADE;
DROP TABLE IF EXISTS agent.run_execution_plans CASCADE;
DROP TABLE IF EXISTS agent.task_goal_specs CASCADE;
REVOKE SELECT ON agent.approval_records FROM aiagent_model_gateway;
REVOKE EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) FROM aiagent_api;
DROP FUNCTION IF EXISTS agent.forbid_mutation_unless_privacy_erasure();
