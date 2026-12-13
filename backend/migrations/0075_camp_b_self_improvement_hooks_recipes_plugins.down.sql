DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
        REVOKE SELECT ON agent.feedback_learning_entries FROM aiagent_model_gateway;
    END IF;
END $$;
-- 0075_camp_b_self_improvement_hooks_recipes_plugins.down.sql

REVOKE UPDATE, DELETE ON agent.feedback_learning_entries FROM aiagent_api, aiagent_runtime, aiagent_ops;

DROP TABLE IF EXISTS agent.plugin_publisher_keys;
DROP TABLE IF EXISTS agent.plugin_packages;
DROP TABLE IF EXISTS agent.agent_recipe_runs;
DROP TABLE IF EXISTS agent.agent_recipes;
DROP TABLE IF EXISTS agent.runtime_hook_audit_receipts;
DROP TABLE IF EXISTS agent.runtime_hook_registrations;
DROP TABLE IF EXISTS agent.feedback_tombstones;
DROP TABLE IF EXISTS agent.feedback_application_receipts;

ALTER TABLE agent.feedback_learning_entries
    DROP COLUMN IF EXISTS revoked_at,
    DROP COLUMN IF EXISTS priority,
    DROP COLUMN IF EXISTS expires_at;

DROP TABLE IF EXISTS agent.managed_memory_extract_approvals;
DROP TABLE IF EXISTS agent.skill_candidate_evaluations;
DROP TABLE IF EXISTS agent.skill_candidates;
DROP TABLE IF EXISTS agent.task_experiences;
DROP TABLE IF EXISTS agent.learning_opt_in_policies;
