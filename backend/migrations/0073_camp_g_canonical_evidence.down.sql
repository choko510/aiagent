-- 0073 down: Roll back CAMP-G R7/R16/R17 canonical evidence, durable vision consent & cost reservation extensions (dev/test only).

DROP INDEX IF EXISTS agent.idx_background_cost_reservations_vision_scope;
DROP INDEX IF EXISTS agent.idx_background_cost_reservations_effect_id;
DELETE FROM agent.background_cost_reservations WHERE purpose = 'vision_fallback';
ALTER TABLE agent.background_cost_reservations
    DROP COLUMN IF EXISTS model_id,
    DROP COLUMN IF EXISTS provider_id,
    DROP COLUMN IF EXISTS effect_id,
    DROP COLUMN IF EXISTS job_id,
    DROP COLUMN IF EXISTS artifact_id;
ALTER TABLE agent.background_cost_reservations
    DROP CONSTRAINT IF EXISTS background_cost_reservations_purpose_check;
ALTER TABLE agent.background_cost_reservations
    ADD CONSTRAINT background_cost_reservations_purpose_check
    CHECK (purpose IN ('memory_extract', 'memory_search'));

REVOKE ALL ON agent.mmi_job_vision_bindings FROM aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway;
REVOKE ALL ON agent.vision_consents FROM aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway;
DROP POLICY IF EXISTS mmi_job_vision_bindings_tenant_iso ON agent.mmi_job_vision_bindings;
DROP POLICY IF EXISTS vision_consents_tenant_iso ON agent.vision_consents;
DROP TABLE IF EXISTS agent.mmi_job_vision_bindings;
DROP TABLE IF EXISTS agent.vision_consents;

REVOKE ALL ON agent.canonical_evidence_projections FROM aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway;
REVOKE ALL ON agent.canonical_evidence_claim_edges FROM aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway;
REVOKE ALL ON agent.canonical_evidence FROM aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway;
REVOKE ALL ON agent.canonical_observations FROM aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway;

DROP POLICY IF EXISTS canonical_evidence_projections_tenant_iso ON agent.canonical_evidence_projections;
DROP POLICY IF EXISTS canonical_evidence_claim_edges_tenant_iso ON agent.canonical_evidence_claim_edges;
DROP POLICY IF EXISTS canonical_evidence_tenant_iso ON agent.canonical_evidence;
DROP POLICY IF EXISTS canonical_observations_tenant_iso ON agent.canonical_observations;

DROP TABLE IF EXISTS agent.canonical_evidence_projections;
DROP TABLE IF EXISTS agent.canonical_evidence_claim_edges;
DROP TABLE IF EXISTS agent.canonical_evidence;
DROP TABLE IF EXISTS agent.canonical_observations;
