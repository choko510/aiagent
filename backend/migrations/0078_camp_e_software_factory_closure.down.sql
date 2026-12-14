DROP FUNCTION IF EXISTS agent.lookup_active_repo_binding(uuid, uuid, uuid, text, text);
-- Rollback for 0078_camp_e_software_factory_closure (dev/test only)
DROP TABLE IF EXISTS agent.dev_env_templates CASCADE;
DROP TABLE IF EXISTS agent.dev_review_preferences CASCADE;
DROP TABLE IF EXISTS agent.dev_cross_repo_deliveries CASCADE;
DROP TABLE IF EXISTS agent.dev_cross_repo_plans CASCADE;
DROP TABLE IF EXISTS agent.dev_perf_benchmarks CASCADE;
