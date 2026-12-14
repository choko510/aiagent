DROP FUNCTION IF EXISTS agent.unified_root_budget_state(uuid, uuid);
DROP FUNCTION IF EXISTS agent.record_development_git_proposal(uuid, uuid, uuid, uuid, uuid, bigint, bigint, bigint, uuid, text, text, jsonb, char);
DROP TABLE IF EXISTS agent.dev_git_patches CASCADE;
DROP FUNCTION IF EXISTS agent.verify_cell_execution_instance(uuid, uuid, uuid, uuid, text);
DROP FUNCTION IF EXISTS agent.lookup_active_repo_binding(uuid, uuid, uuid, text, text);
-- Rollback for 0078_camp_e_software_factory_closure (dev/test only)
DROP TABLE IF EXISTS agent.dev_feature_factory_claims CASCADE;
DROP TABLE IF EXISTS agent.dev_budget_reservations CASCADE;
DROP TABLE IF EXISTS agent.dev_env_templates CASCADE;
DROP TABLE IF EXISTS agent.dev_review_preferences CASCADE;
DROP TABLE IF EXISTS agent.dev_cross_repo_deliveries CASCADE;
DROP TABLE IF EXISTS agent.dev_cross_repo_plans CASCADE;
DROP TABLE IF EXISTS agent.dev_perf_benchmarks CASCADE;
