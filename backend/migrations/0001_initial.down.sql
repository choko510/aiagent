-- 0001_initial.down.sql: drop baseline schema (consolidated from 0080..0001)


-- === 0080_camp_j_device_routing_and_handoff.down.sql ===
-- 0080_camp_j_device_routing_and_handoff.down.sql

DROP TABLE IF EXISTS agent.device_task_handoffs;
DROP INDEX IF EXISTS agent.device_identities_routing_idx;

ALTER TABLE agent.device_dispatches
  DROP COLUMN IF EXISTS handoff_revision;

ALTER TABLE agent.device_identities
  DROP COLUMN IF EXISTS presence_lease_expires_at,
  DROP COLUMN IF EXISTS healthy,
  DROP COLUMN IF EXISTS free_ram_mb,
  DROP COLUMN IF EXISTS usb_devices,
  DROP COLUMN IF EXISTS has_gpu,
  DROP COLUMN IF EXISTS sdk_tags,
  DROP COLUMN IF EXISTS os_name,
  DROP COLUMN IF EXISTS capability_digest,
  DROP COLUMN IF EXISTS capability_revision,
  DROP COLUMN IF EXISTS advertised_capabilities;


-- === 0079_camp_h_external_channels_closure.down.sql ===
DROP FUNCTION IF EXISTS agent.rotate_gmail_polling_credential(uuid, uuid, uuid, text, integer, bytea, bytea, text, timestamptz);
DROP FUNCTION IF EXISTS agent.resolve_gmail_polling_credential(uuid, uuid, uuid);
DROP TABLE IF EXISTS agent.telegram_reply_outbox CASCADE;
DROP POLICY IF EXISTS connector_quota_erasure_ledger_relay_read ON agent.connector_quota_erasure_ledger;
REVOKE SELECT ON agent.connector_quota_erasure_ledger FROM aiagent_relay;
DROP POLICY IF EXISTS connector_quota_cooldowns_relay_all ON agent.connector_quota_cooldowns;
DROP POLICY IF EXISTS connector_quota_reservations_relay_all ON agent.connector_quota_reservations;
REVOKE SELECT, INSERT, UPDATE ON agent.connector_quota_reservations, agent.connector_quota_cooldowns FROM aiagent_relay;
DROP FUNCTION IF EXISTS agent.list_unnotified_terminal_event_tasks(integer);
-- Revert 0079_camp_h_external_channels_closure

DROP TABLE IF EXISTS agent.event_ordering_seen_keys;
DROP TABLE IF EXISTS agent.event_ordering_watermarks;

DROP FUNCTION IF EXISTS agent.resolve_telegram_bot_webhook(text);
DROP TABLE IF EXISTS agent.telegram_approval_callbacks;
DROP TABLE IF EXISTS agent.telegram_bot_configs;

REVOKE DELETE ON agent.telegram_pairing_challenges, agent.telegram_pairings, agent.telegram_seen_updates FROM aiagent_ops;
REVOKE SELECT, INSERT, UPDATE ON agent.telegram_pairing_challenges, agent.telegram_pairings FROM aiagent_relay;
REVOKE SELECT, INSERT, UPDATE ON agent.telegram_seen_updates FROM aiagent_relay;
REVOKE UPDATE ON agent.telegram_seen_updates FROM aiagent_api, aiagent_runtime;

DROP INDEX IF EXISTS agent.telegram_seen_updates_pending_reply_idx;

ALTER TABLE agent.telegram_seen_updates
  DROP CONSTRAINT IF EXISTS telegram_seen_updates_pkey,
  ADD CONSTRAINT telegram_seen_updates_pkey PRIMARY KEY (tenant_id, chat_id, update_id);

ALTER TABLE agent.telegram_seen_updates
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS bot_config_generation,
  DROP COLUMN IF EXISTS pairing_generation,
  DROP COLUMN IF EXISTS pending_reply_text,
  DROP COLUMN IF EXISTS reply_status,
  DROP COLUMN IF EXISTS result_json,
  DROP COLUMN IF EXISTS last_error_code,
  DROP COLUMN IF EXISTS attempt_count,
  DROP COLUMN IF EXISTS payload_digest,
  DROP COLUMN IF EXISTS claim_epoch,
  DROP COLUMN IF EXISTS claimed_at,
  DROP COLUMN IF EXISTS claimed_by,
  DROP COLUMN IF EXISTS status,
  DROP COLUMN IF EXISTS bot_ref;

ALTER TABLE agent.telegram_pairings
  DROP COLUMN IF EXISTS reauth_required,
  DROP COLUMN IF EXISTS verified_via_bot_update,
  DROP COLUMN IF EXISTS bot_config_generation,
  DROP COLUMN IF EXISTS pairing_generation,
  DROP COLUMN IF EXISTS last_command_at,
  DROP COLUMN IF EXISTS chat_type,
  DROP COLUMN IF EXISTS telegram_user_id,
  DROP COLUMN IF EXISTS bot_ref;

ALTER TABLE agent.telegram_pairing_challenges
  DROP COLUMN IF EXISTS verified_at,
  DROP COLUMN IF EXISTS verified_update_id,
  DROP COLUMN IF EXISTS verified_chat_type,
  DROP COLUMN IF EXISTS verified_telegram_user_id,
  DROP COLUMN IF EXISTS verified_chat_id,
  DROP COLUMN IF EXISTS bot_ref;

REVOKE EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) FROM aiagent_runtime;
REVOKE EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid) FROM aiagent_runtime;
REVOKE EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid) FROM aiagent_runtime;

REVOKE SELECT, UPDATE (terminal_notified_at, terminal_status, terminal_notification_intent_id)
  ON agent.event_dispatch_receipts FROM aiagent_runtime, aiagent_relay, aiagent_api;
DROP INDEX IF EXISTS agent.event_dispatch_receipts_unnotified_idx;
ALTER TABLE agent.event_dispatch_receipts
  DROP COLUMN IF EXISTS terminal_notification_intent_id,
  DROP COLUMN IF EXISTS terminal_status,
  DROP COLUMN IF EXISTS terminal_notified_at;

REVOKE INSERT ON agent.event_ingress_receipts FROM aiagent_relay;
REVOKE UPDATE (
  cursor_json, last_error_code, updated_at,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions FROM aiagent_relay;
REVOKE SELECT (
  notification_binding_id, notification_policy_json,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions FROM aiagent_relay;

ALTER TABLE agent.event_subscriptions
  DROP COLUMN IF EXISTS poll_lease_epoch,
  DROP COLUMN IF EXISTS poll_lease_expires_at,
  DROP COLUMN IF EXISTS poll_lease_owner,
  DROP COLUMN IF EXISTS notification_policy_json,
  DROP COLUMN IF EXISTS notification_binding_id;


-- === 0078_camp_e_software_factory_closure.down.sql ===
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


-- === 0077_camp_f_connector_quota_authority.down.sql ===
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


-- === 0076_camp_c_autonomy_closure.down.sql ===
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


-- === 0075_camp_b_self_improvement_hooks_recipes_plugins.down.sql ===
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
        REVOKE SELECT ON agent.feedback_learning_entries FROM aiagent_model_gateway;
    END IF;
END $$;
-- 0075_camp_b_self_improvement_hooks_recipes_plugins.down.sql

REVOKE UPDATE, DELETE ON agent.feedback_learning_entries FROM aiagent_api, aiagent_runtime, aiagent_ops;

DROP FUNCTION IF EXISTS agent.procedural_memory_extract_record_state(uuid, uuid, uuid, bigint, text, uuid);
DROP FUNCTION IF EXISTS agent.procedural_memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer);
DROP TABLE IF EXISTS agent.procedural_memory_extraction_executions;
DROP TABLE IF EXISTS agent.run_learning_pins;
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


-- === 0074_camp_d_durable_takeover_authority.down.sql ===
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


-- === 0073_camp_g_canonical_evidence.down.sql ===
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


-- === 0072_camp_a_agent_runtime_closure.down.sql ===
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


-- === 0071_camp_k2_privacy_lifecycle.down.sql ===
-- 0071 down: Roll back CAMP-K Phase K2 privacy lifecycle tables, policies, grants, and functions (dev/test only).

REVOKE ALL ON agent.privacy_restore_state FROM aiagent_api, aiagent_runtime, aiagent_ops;
DROP TABLE IF EXISTS agent.privacy_restore_state;

REVOKE ALL ON FUNCTION agent.privacy_list_pending_work(integer) FROM aiagent_runtime, aiagent_ops;
DROP FUNCTION IF EXISTS agent.privacy_list_pending_work(integer);

REVOKE DELETE ON agent.ui_messages FROM aiagent_runtime;
REVOKE SELECT, DELETE ON agent.ui_notes FROM aiagent_runtime;
REVOKE SELECT, DELETE ON agent.web_extraction_artifacts FROM aiagent_runtime;
REVOKE SELECT, UPDATE ON agent.generated_artifacts FROM aiagent_runtime;
REVOKE SELECT, UPDATE ON agent.mmi_artifacts FROM aiagent_runtime;
REVOKE SELECT, UPDATE ON agent.memory_records FROM aiagent_runtime;
REVOKE SELECT, INSERT ON agent.audit_records FROM aiagent_runtime;

DROP POLICY IF EXISTS privacy_runtime_memory_records_scope ON agent.memory_records;
DROP POLICY IF EXISTS privacy_runtime_mmi_artifacts_scope ON agent.mmi_artifacts;
DROP POLICY IF EXISTS privacy_runtime_generated_artifacts_scope ON agent.generated_artifacts;
DROP POLICY IF EXISTS privacy_runtime_web_extraction_scope ON agent.web_extraction_artifacts;
DROP POLICY IF EXISTS privacy_runtime_ui_notes_scope ON agent.ui_notes;
DROP POLICY IF EXISTS privacy_runtime_ui_messages_delete ON agent.ui_messages;

REVOKE ALL ON agent.privacy_retention_cursors FROM aiagent_api, aiagent_runtime, aiagent_ops;
REVOKE ALL ON agent.privacy_erasure_tombstones FROM aiagent_api, aiagent_runtime, aiagent_ops;
REVOKE ALL ON agent.privacy_erasure_steps FROM aiagent_api, aiagent_runtime, aiagent_ops;
REVOKE ALL ON agent.privacy_jobs FROM aiagent_api, aiagent_runtime, aiagent_ops;
REVOKE ALL ON agent.privacy_retention_policies FROM aiagent_api, aiagent_runtime, aiagent_ops;
REVOKE ALL ON agent.privacy_legal_holds FROM aiagent_api, aiagent_runtime, aiagent_ops;

DROP POLICY IF EXISTS privacy_retention_cursors_tenant_iso ON agent.privacy_retention_cursors;
DROP POLICY IF EXISTS privacy_erasure_tombstones_tenant_iso ON agent.privacy_erasure_tombstones;
DROP POLICY IF EXISTS privacy_erasure_steps_tenant_iso ON agent.privacy_erasure_steps;
DROP POLICY IF EXISTS privacy_jobs_tenant_iso ON agent.privacy_jobs;
DROP POLICY IF EXISTS privacy_retention_policies_tenant_iso ON agent.privacy_retention_policies;
DROP POLICY IF EXISTS privacy_legal_holds_tenant_iso ON agent.privacy_legal_holds;

DROP TABLE IF EXISTS agent.privacy_retention_cursors;
DROP TABLE IF EXISTS agent.privacy_erasure_tombstones;
DROP TABLE IF EXISTS agent.privacy_erasure_steps;
DROP TABLE IF EXISTS agent.privacy_jobs;
DROP TABLE IF EXISTS agent.privacy_retention_policies;
DROP TABLE IF EXISTS agent.privacy_legal_holds;


-- === 0070_device_gateway_pairing_rls.down.sql ===
-- 0069 down: Roll back Device Gateway WSS pairing RLS grants and wss_consumed_at column.

REVOKE SELECT, UPDATE ON agent.device_pairing_requests FROM aiagent_relay, aiagent_tool_gateway;
DROP POLICY IF EXISTS device_pairing_relay_tenant ON agent.device_pairing_requests;

ALTER TABLE agent.device_pairing_requests
    DROP COLUMN IF EXISTS wss_consumed_at;


-- === 0069_mmi_artifacts_audio_video_formats.down.sql ===
-- Revert 0069_mmi_artifacts_audio_video_formats
ALTER TABLE agent.mmi_artifacts
  DROP CONSTRAINT IF EXISTS mmi_artifacts_detected_format_check;

ALTER TABLE agent.mmi_artifacts
  ADD CONSTRAINT mmi_artifacts_detected_format_check
  CHECK (detected_format IN ('pdf','png','jpeg','webp','csv','tsv','xlsx','docx','pptx'));


-- === 0068_device_consents_workspace_read_native.down.sql ===
REVOKE UPDATE (updated_at) ON agent.device_consents FROM aiagent_tool_gateway;

-- 0068 down: Roll back 'workspace_read_native' from agent.device_consents capability_kind CHECK (dev/test rollback).

DELETE FROM agent.device_consents
WHERE capability_kind = 'workspace_read_native';

ALTER TABLE agent.device_consents
    DROP CONSTRAINT IF EXISTS device_consents_capability_kind_check;

DO $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT con.conname
        FROM pg_constraint con
        JOIN pg_class rel ON rel.oid = con.conrelid
        JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
        WHERE nsp.nspname = 'agent'
          AND rel.relname = 'device_consents'
          AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) LIKE '%capability_kind%'
    LOOP
        EXECUTE format('ALTER TABLE agent.device_consents DROP CONSTRAINT IF EXISTS %I', rec.conname);
    END LOOP;
END
$$;

ALTER TABLE agent.device_consents
    ADD CONSTRAINT device_consents_capability_kind_check
    CHECK (capability_kind IN (
        'desktop_enumerate',
        'desktop_capture_roi',
        'desktop_ocr',
        'desktop_save',
        'desktop_cloud_send',
        'desktop_input',
        'cua_action',
        'chrome_action',
        'build_recipe',
        'android_adb'
    ));


-- === 0067_r17_x_connector_sentinel_authority.down.sql ===
-- Revert 0067_r17_x_connector_sentinel_authority

DROP FUNCTION IF EXISTS agent.browser_session_provision_handoff(uuid, uuid, uuid, uuid, uuid, uuid, text, text);

REVOKE SELECT ON agent.event_subscriptions FROM aiagent_sentinel;
DROP POLICY IF EXISTS event_subscriptions_sentinel_read ON agent.event_subscriptions;

REVOKE SELECT ON agent.connector_credential_refs FROM aiagent_sentinel;
DROP POLICY IF EXISTS connector_credential_refs_sentinel_meta_read ON agent.connector_credential_refs;

DELETE FROM agent.connector_control_nonces WHERE operation = 'x_connector_runtime';
ALTER TABLE agent.connector_control_nonces
  DROP CONSTRAINT IF EXISTS connector_control_nonces_operation_check;
ALTER TABLE agent.connector_control_nonces
  ADD CONSTRAINT connector_control_nonces_operation_check
  CHECK (operation IN ('oauth_exchange', 'oauth_refresh', 'connection_test'));


-- === 0066_ui_customization_platform_v2.down.sql ===
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_capability_runtime_guard;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_capability_runtime_guard;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_extension_marketplace_packages;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_extension_marketplace_packages;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_extension_storage;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_extension_storage;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_device_sync_state;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_device_sync_state;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_release_dependencies;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_release_dependencies;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_config_snapshots;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_config_snapshots;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_extension_installations;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_extension_installations;
DROP POLICY IF EXISTS ui_customization_v2_ops_read ON agent.ui_workspace_config_head;
DROP POLICY IF EXISTS ui_customization_v2_tenant_isolation ON agent.ui_workspace_config_head;

DROP TABLE IF EXISTS agent.ui_extension_marketplace_packages;
DROP TABLE IF EXISTS agent.ui_extension_storage;
DROP TABLE IF EXISTS agent.ui_device_sync_state;
DROP TABLE IF EXISTS agent.ui_release_dependencies;
DROP TABLE IF EXISTS agent.ui_workspace_config_head;
DROP TABLE IF EXISTS agent.ui_config_snapshots;
DROP TABLE IF EXISTS agent.ui_extension_installations;
DROP TABLE IF EXISTS agent.ui_capability_runtime_guard;


-- === 0065_ui_chat_runtime_and_cursor.down.sql ===
DROP POLICY IF EXISTS ui_messages_tool_gateway_select ON agent.ui_messages;
REVOKE SELECT ON agent.ui_messages FROM aiagent_tool_gateway;

DROP POLICY IF EXISTS ui_messages_runtime_update ON agent.ui_messages;
DROP POLICY IF EXISTS ui_messages_runtime_insert ON agent.ui_messages;
DROP POLICY IF EXISTS ui_messages_runtime_select ON agent.ui_messages;
REVOKE SELECT, INSERT, UPDATE ON agent.ui_messages FROM aiagent_runtime;

DROP INDEX IF EXISTS agent.ui_messages_thread_cursor_idx;
DROP INDEX IF EXISTS agent.ui_messages_channel_cursor_idx;
DROP INDEX IF EXISTS agent.ui_messages_run_lookup_idx;
DROP INDEX IF EXISTS agent.ui_messages_one_assistant_per_run_idx;

ALTER TABLE agent.ui_messages
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS delivery_status,
  DROP COLUMN IF EXISTS reply_to_message_id;


-- === 0064_ui_customization_releases.down.sql ===
DROP POLICY IF EXISTS ui_customization_ops_read ON agent.ui_customization_revocations;
DROP POLICY IF EXISTS ui_customization_tenant_isolation ON agent.ui_customization_revocations;
DROP POLICY IF EXISTS ui_customization_ops_read ON agent.ui_customization_installs;
DROP POLICY IF EXISTS ui_customization_tenant_isolation ON agent.ui_customization_installs;
DROP POLICY IF EXISTS ui_customization_ops_read ON agent.ui_customization_releases;
DROP POLICY IF EXISTS ui_customization_tenant_isolation ON agent.ui_customization_releases;
DROP POLICY IF EXISTS ui_customization_ops_read ON agent.ui_customization_drafts;
DROP POLICY IF EXISTS ui_customization_tenant_isolation ON agent.ui_customization_drafts;

DROP TABLE IF EXISTS agent.ui_customization_revocations;
DROP TABLE IF EXISTS agent.ui_customization_installs;
DROP TABLE IF EXISTS agent.ui_customization_releases;
DROP TABLE IF EXISTS agent.ui_customization_drafts;


-- === 0063_ui_spaces_v8.down.sql ===
DROP POLICY IF EXISTS ui_spaces_ops_read ON agent.ui_space_proposals;
DROP POLICY IF EXISTS ui_spaces_tenant_isolation ON agent.ui_space_proposals;
DROP POLICY IF EXISTS ui_spaces_ops_read ON agent.ui_notes;
DROP POLICY IF EXISTS ui_spaces_tenant_isolation ON agent.ui_notes;
DROP POLICY IF EXISTS ui_spaces_ops_read ON agent.ui_messages;
DROP POLICY IF EXISTS ui_spaces_tenant_isolation ON agent.ui_messages;
DROP POLICY IF EXISTS ui_spaces_ops_read ON agent.ui_threads;
DROP POLICY IF EXISTS ui_spaces_tenant_isolation ON agent.ui_threads;
DROP POLICY IF EXISTS ui_spaces_ops_read ON agent.ui_channels;
DROP POLICY IF EXISTS ui_spaces_tenant_isolation ON agent.ui_channels;
DROP POLICY IF EXISTS ui_spaces_ops_read ON agent.ui_spaces;
DROP POLICY IF EXISTS ui_spaces_tenant_isolation ON agent.ui_spaces;

DROP TABLE IF EXISTS agent.ui_space_proposals;
DROP TABLE IF EXISTS agent.ui_notes;
DROP TABLE IF EXISTS agent.ui_messages;
DROP TABLE IF EXISTS agent.ui_threads;
DROP TABLE IF EXISTS agent.ui_channels;
DROP TABLE IF EXISTS agent.ui_spaces;


-- === 0062_r9_final_safety_hotfix.down.sql ===
-- 0062_r9_final_safety_hotfix (down)

DROP FUNCTION IF EXISTS agent.background_cost_settle(uuid, uuid, text, bigint);
DROP FUNCTION IF EXISTS agent.background_cost_reserve(uuid, uuid, uuid, uuid, uuid, uuid, text, bigint, bigint, bigint);
DROP TABLE IF EXISTS agent.background_cost_reservations;

DROP FUNCTION IF EXISTS agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, text, bytea, bytea, timestamptz, uuid, bigint);
DROP FUNCTION IF EXISTS agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer);
DROP FUNCTION IF EXISTS agent.memory_extract_purge_expired_facts(integer);
DROP FUNCTION IF EXISTS agent.memory_extract_purge_owner_facts(uuid, uuid);

ALTER TABLE agent.memory_extraction_executions
  DROP CONSTRAINT IF EXISTS memory_extraction_executions_no_plaintext_facts_check;
ALTER TABLE agent.memory_extraction_executions
  DROP CONSTRAINT IF EXISTS memory_extraction_executions_status_check;
UPDATE agent.memory_extraction_executions SET status = 'UNKNOWN' WHERE status = 'DISPATCHED';
ALTER TABLE agent.memory_extraction_executions
  ADD CONSTRAINT memory_extraction_executions_status_check
  CHECK (status IN ('IN_FLIGHT', 'EXTRACTED', 'UNKNOWN', 'COMPLETED'));

ALTER TABLE agent.memory_extraction_executions
  DROP COLUMN IF EXISTS facts_expires_at,
  DROP COLUMN IF EXISTS facts_ciphertext,
  DROP COLUMN IF EXISTS facts_nonce,
  DROP COLUMN IF EXISTS facts_key_id,
  DROP COLUMN IF EXISTS dispatched_at;


-- === 0061_r9_extraction_idempotency_and_authority.down.sql ===
-- 0061_r9_extraction_idempotency_and_authority (down)

REVOKE SELECT ON agent.cost_usage_records FROM aiagent_model_gateway;
REVOKE EXECUTE ON FUNCTION agent.memory_consent_granted(uuid, uuid, text) FROM aiagent_model_gateway;

DROP FUNCTION IF EXISTS agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, jsonb, uuid, bigint);
DROP FUNCTION IF EXISTS agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer);
DROP TABLE IF EXISTS agent.memory_extraction_executions;

ALTER FUNCTION agent.memory_semantic_candidates_owner(uuid, uuid, uuid, text, jsonb, integer, uuid)
  SET search_path = pg_catalog, agent;
ALTER FUNCTION agent.memory_semantic_candidates(uuid, uuid, uuid, uuid, bigint, text, text, jsonb, integer)
  SET search_path = pg_catalog, agent;
ALTER FUNCTION agent.memory_index_commit_vector(uuid, uuid, text, character, integer, jsonb)
  SET search_path = pg_catalog, agent;


-- === 0060_r8_idempotent_memory_commit.down.sql ===
DROP FUNCTION IF EXISTS agent.memory_extract_commit_canonical_idempotent(uuid, uuid, uuid, uuid, uuid, bigint, text, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean);
DROP TABLE IF EXISTS agent.memory_extraction_idempotency;


-- === 0059_r7_execution_closure.down.sql ===
DROP FUNCTION IF EXISTS agent.memory_owner_fetch_authorized_ciphertexts(uuid, uuid, uuid, uuid, integer);
DROP FUNCTION IF EXISTS agent.memory_extract_commit_canonical(uuid, uuid, uuid, uuid, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean);
DROP FUNCTION IF EXISTS agent.memory_extract_fetch_run_context(uuid, uuid, uuid, uuid);

REVOKE SELECT, INSERT, UPDATE ON queue.job_attempts, queue.dead_letters FROM aiagent_model_gateway;
REVOKE SELECT, UPDATE ON queue.jobs, queue.queues FROM aiagent_model_gateway;
REVOKE USAGE, SELECT ON ALL SEQUENCES IN SCHEMA queue FROM aiagent_model_gateway;
REVOKE USAGE ON SCHEMA queue FROM aiagent_model_gateway;


-- === 0058_r6_memory_and_c_closure.down.sql ===
DROP TABLE IF EXISTS agent.learned_browser_actions;
DROP FUNCTION IF EXISTS agent.memory_semantic_candidates_owner(uuid, uuid, uuid, text, jsonb, integer, uuid);
DROP FUNCTION IF EXISTS agent.memory_extract_fetch_run_source(uuid, uuid, uuid, uuid);


-- === 0057_r6_residual_closure.down.sql ===
DELETE FROM agent.outbox_messages WHERE topic = 'memory_extract';
ALTER TABLE agent.outbox_messages DROP CONSTRAINT IF EXISTS outbox_messages_topic_check;
ALTER TABLE agent.outbox_messages
  ADD CONSTRAINT outbox_messages_topic_check
  CHECK (topic IN ('run', 'notification', 'sse'));

DROP FUNCTION IF EXISTS agent.run_cost_settlement_summary(uuid, uuid);
DROP INDEX IF EXISTS agent.persistent_goal_pending_due_idx;

ALTER TABLE agent.persistent_goal_pending_settlements
  DROP COLUMN IF EXISTS escalated_at,
  DROP COLUMN IF EXISTS next_retry_at,
  DROP COLUMN IF EXISTS last_attempt_at,
  DROP COLUMN IF EXISTS attempt_count;

ALTER TABLE agent.persistent_goal_settlements
  DROP COLUMN IF EXISTS settlement_status,
  DROP COLUMN IF EXISTS reservation_id;

ALTER TABLE agent.persistent_goals
  DROP COLUMN IF EXISTS achievement_criteria_json,
  DROP COLUMN IF EXISTS cron_expr,
  DROP COLUMN IF EXISTS eval_interval_seconds,
  DROP COLUMN IF EXISTS active_goal_revision,
  DROP COLUMN IF EXISTS active_reservation_micro_usd,
  DROP COLUMN IF EXISTS active_reservation_id;

ALTER TABLE agent.runs
  DROP COLUMN IF EXISTS max_cost_micro_usd;

DELETE FROM queue.queues WHERE name = 'memory_extract';


-- === 0056_r5_unknown_usage_guard.down.sql ===
DROP FUNCTION IF EXISTS agent.run_has_unknown_usage(uuid, uuid);


-- === 0055_r4_goal_kinds_and_cost_fn.down.sql ===
-- Rollback 0055_r4_goal_kinds_and_cost_fn
DROP FUNCTION IF EXISTS agent.memory_consent_granted(uuid, uuid, text);
DROP FUNCTION IF EXISTS agent.verified_run_spend_micro_usd(uuid, uuid);
DROP TABLE IF EXISTS agent.persistent_goal_pending_settlements;
ALTER TABLE agent.persistent_goals
  DROP COLUMN IF EXISTS target_cycles,
  DROP COLUMN IF EXISTS goal_kind;


-- === 0054_r2_authority_and_settlement.down.sql ===
-- Rollback 0054_r2_authority_and_settlement
DROP TABLE IF EXISTS agent.telegram_seen_updates;
DROP TABLE IF EXISTS agent.telegram_pairings;
DROP TABLE IF EXISTS agent.telegram_pairing_challenges;
DROP TABLE IF EXISTS agent.persistent_goal_settlements;


-- === 0053_backend_completion_durable.down.sql ===
-- Rollback 0053_backend_completion_durable
DROP TABLE IF EXISTS agent.notification_digest_queue;
DROP TABLE IF EXISTS agent.persistent_goal_events;
DROP TABLE IF EXISTS agent.persistent_goals;
DROP TABLE IF EXISTS agent.feedback_learning_entries;


-- === 0052_ntlint_dry_run_history_get.down.sql ===
DROP FUNCTION agent.ntlint_dry_run_history_get(uuid,uuid,uuid,text,text,uuid,char,text,uuid);


-- === 0051_ntlint_recipe_scope_metadata.down.sql ===
CREATE OR REPLACE FUNCTION agent.execution_recipe_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF ROW(NEW.tenant_id, NEW.id, NEW.cycle_id, NEW.goal_revision, NEW.plan_sha256, NEW.plan_json, NEW.kind, NEW.test_id,
         NEW.request_sha256, NEW.template_sha256, NEW.recipe_sha256, NEW.toolchain_sha256, NEW.image_digest, NEW.approval_ref, NEW.created_at)
     IS DISTINCT FROM
     ROW(OLD.tenant_id, OLD.id, OLD.cycle_id, OLD.goal_revision, OLD.plan_sha256, OLD.plan_json, OLD.kind, OLD.test_id,
         OLD.request_sha256, OLD.template_sha256, OLD.recipe_sha256, OLD.toolchain_sha256, OLD.image_digest, OLD.approval_ref, OLD.created_at)
     OR (NOT OLD.active AND NEW.active)
  THEN
    RAISE EXCEPTION 'INVALID_RECIPE_UPDATE' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

ALTER TABLE agent.execution_recipe_approvals
  DROP CONSTRAINT execution_recipe_ntlint_metadata,
  DROP COLUMN ntlint_paths_json,
  DROP COLUMN ntlint_arm;


-- === 0050_ntlint_dry_run_history.down.sql ===
DROP FUNCTION agent.ntlint_dry_run_history_list(uuid,uuid,uuid,text,text,uuid,char,text);
DROP FUNCTION agent.ntlint_dry_run_history_record(
  uuid,uuid,uuid,text,text,uuid,char,text,uuid,uuid,uuid,char,text,jsonb,text,integer,integer,integer,bigint,text,text
);
DROP TABLE agent.ntlint_dry_run_history;


-- === 0049_ntlint_channel.down.sql ===
DROP FUNCTION agent.ntlint_consume_source_channel(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid);
ALTER TABLE agent.execution_source_sessions DROP COLUMN ntlint_channel_consumed_at;


-- === 0048_wave3_r1_remediation.down.sql ===
-- 0048_wave3_r1_remediation.down: Restore 0047 memory index functions and drop workspace_id from marketplace nonces.

CREATE OR REPLACE FUNCTION agent.memory_index_fetch_ciphertext(
  p_tenant uuid, p_owner uuid, p_task uuid, p_memory uuid, p_job uuid, p_worker text
) RETURNS TABLE(
  run_id uuid,
  projection_artifact_id uuid,
  source_artifact_id uuid,
  observed_at timestamptz,
  expires_at timestamptz,
  consent_basis text,
  consent_ok boolean,
  content_sha256 char(64),
  byte_length integer,
  nonce bytea,
  ciphertext bytea,
  key_id text,
  recipient text,
  current_revision bigint,
  current_source_epoch bigint,
  current_restore_incarnation bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE j record;
DECLARE m record;
DECLARE cur_epoch bigint;
DECLARE cur_inc bigint;
DECLARE has_consent boolean;
BEGIN
  IF NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'memory restore reconciliation required' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT * INTO j FROM agent.memory_index_jobs jb
   WHERE jb.tenant_id = p_tenant AND jb.id = p_job AND jb.owner_user_id = p_owner
     AND jb.task_id = p_task AND jb.memory_id = p_memory
     AND jb.status = 'processing' AND jb.lease_owner = p_worker AND jb.lease_expires_at > clock_timestamp();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'index job lease invalid' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  IF cur_inc IS NULL OR cur_inc <> j.restore_incarnation THEN
    RETURN;
  END IF;
  SELECT e.source_epoch INTO cur_epoch FROM agent.memory_scope_epochs e
   WHERE e.tenant_id = p_tenant AND e.owner_user_id = p_owner AND e.task_id = p_task;
  IF cur_epoch IS NULL OR cur_epoch < j.target_source_epoch THEN
    RETURN;
  END IF;
  SELECT mr.*, t.workspace_id INTO m
    FROM agent.memory_records mr
    JOIN agent.tasks t ON t.tenant_id = mr.tenant_id AND t.id = mr.task_id
   WHERE mr.tenant_id = p_tenant AND mr.owner_user_id = p_owner AND mr.task_id = p_task AND mr.id = p_memory;
  IF NOT FOUND OR m.revoked_at IS NOT NULL OR m.expires_at <= clock_timestamp()
     OR m.revision <> j.target_revision
     OR NOT agent.scope_active(p_tenant, p_owner, m.workspace_id) THEN
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1 FROM agent.memory_index_jobs newer
     WHERE newer.tenant_id = p_tenant AND newer.memory_id = p_memory AND newer.id <> j.id
       AND (newer.target_revision > j.target_revision
            OR (newer.target_revision = j.target_revision AND newer.job_kind = 'delete')
            OR newer.target_source_epoch > j.target_source_epoch)
  ) THEN
    RETURN;
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM agent.memory_consents mc
     WHERE mc.tenant_id = p_tenant AND mc.owner_user_id = p_owner
       AND mc.recipient = split_part(j.embedding_model_version, ':', 1)
       AND mc.revoked_at IS NULL
  ) INTO has_consent;
  RETURN QUERY
    SELECT a.run_id, m.projection_artifact_id, m.source_artifact_id, m.observed_at, m.expires_at,
           m.consent_basis, has_consent, a.content_sha256, a.byte_length, a.nonce, a.ciphertext, a.key_id,
           m.recipient, m.revision, cur_epoch, cur_inc
      FROM agent.context_artifacts a
     WHERE a.tenant_id = p_tenant AND a.owner_user_id = p_owner AND a.task_id = p_task
       AND a.id = m.projection_artifact_id AND a.kind = 'raw'
       AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp();
END $$;

CREATE OR REPLACE FUNCTION agent.memory_index_commit_vector(
  p_tenant uuid, p_job uuid, p_worker text, p_content_digest char(64),
  p_vector_dims integer, p_embedding_json jsonb
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE j record;
DECLARE m record;
DECLARE cur_epoch bigint;
DECLARE cur_inc bigint;
DECLARE newer_exists boolean;
DECLARE rec_id uuid;
BEGIN
  SELECT * INTO j FROM agent.memory_index_jobs jb
   WHERE jb.tenant_id = p_tenant AND jb.id = p_job
     AND jb.status = 'processing' AND jb.lease_owner = p_worker AND jb.lease_expires_at > clock_timestamp()
   FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'invalid_lease';
  END IF;
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  SELECT e.source_epoch INTO cur_epoch FROM agent.memory_scope_epochs e
   WHERE e.tenant_id = p_tenant AND e.owner_user_id = j.owner_user_id AND e.task_id = j.task_id
   FOR SHARE;
  SELECT mr.*, t.workspace_id INTO m
    FROM agent.memory_records mr
    JOIN agent.tasks t ON t.tenant_id = mr.tenant_id AND t.id = mr.task_id
   WHERE mr.tenant_id = p_tenant AND mr.owner_user_id = j.owner_user_id
     AND mr.task_id = j.task_id AND mr.id = j.memory_id
   FOR SHARE OF mr;
  SELECT EXISTS (
    SELECT 1 FROM agent.memory_index_jobs newer
     WHERE newer.tenant_id = p_tenant AND newer.memory_id = j.memory_id AND newer.id <> j.id
       AND (newer.target_revision > j.target_revision
            OR (newer.target_revision = j.target_revision AND newer.job_kind = 'delete')
            OR newer.target_source_epoch > j.target_source_epoch)
  ) INTO newer_exists;
  IF NOT FOUND OR m.revoked_at IS NOT NULL OR m.expires_at <= clock_timestamp()
     OR m.revision <> j.target_revision
     OR cur_inc IS NULL OR cur_inc <> j.restore_incarnation
     OR cur_epoch IS NULL OR cur_epoch < j.target_source_epoch
     OR newer_exists
     OR NOT agent.memory_restore_ready(p_tenant, j.owner_user_id, j.task_id)
     OR NOT agent.scope_active(p_tenant, j.owner_user_id, m.workspace_id) THEN
    DELETE FROM agent.memory_semantic_vectors v
     WHERE v.tenant_id = p_tenant AND v.memory_id = j.memory_id
       AND (m.revoked_at IS NOT NULL OR v.revision <= j.target_revision);
    UPDATE agent.memory_index_jobs
       SET status = 'rejected_stale', last_error_code = 'STALE_INDEX_JOB',
           lease_owner = NULL, lease_expires_at = NULL, completed_at = now(), updated_at = now()
     WHERE tenant_id = p_tenant AND id = j.id;
    rec_id := (md5(j.id::text || ':receipt'))::uuid;
    INSERT INTO agent.memory_index_receipts(
      tenant_id, id, job_id, owner_user_id, task_id, memory_id, revision, source_epoch,
      restore_incarnation, embedding_model_version, outcome, reason_code, content_digest
    ) VALUES (
      p_tenant, rec_id, j.id, j.owner_user_id, j.task_id, j.memory_id, j.target_revision,
      coalesce(cur_epoch, j.target_source_epoch), coalesce(cur_inc, j.restore_incarnation),
      j.embedding_model_version, 'rejected_stale', 'STALE_INDEX_JOB', p_content_digest
    ) ON CONFLICT DO NOTHING;
    RETURN 'rejected_stale';
  END IF;

  INSERT INTO agent.memory_semantic_vectors(
    tenant_id, owner_user_id, task_id, memory_id, revision, source_epoch,
    restore_incarnation, embedding_model_version, content_digest, vector_dims, embedding_json, updated_at
  ) VALUES (
    p_tenant, j.owner_user_id, j.task_id, j.memory_id, m.revision, cur_epoch,
    cur_inc, j.embedding_model_version, p_content_digest, p_vector_dims, p_embedding_json, now()
  )
  ON CONFLICT (tenant_id, memory_id, embedding_model_version) DO UPDATE
    SET revision = excluded.revision,
        source_epoch = excluded.source_epoch,
        restore_incarnation = excluded.restore_incarnation,
        content_digest = excluded.content_digest,
        vector_dims = excluded.vector_dims,
        embedding_json = excluded.embedding_json,
        updated_at = now()
   WHERE agent.memory_semantic_vectors.revision < excluded.revision
      OR (agent.memory_semantic_vectors.revision = excluded.revision
          AND agent.memory_semantic_vectors.restore_incarnation <= excluded.restore_incarnation);

  IF agent.pgvector_available() THEN
    EXECUTE 'UPDATE agent.memory_semantic_vectors SET embedding_vector = ($1)::vector'
         || ' WHERE tenant_id = $2 AND memory_id = $3 AND embedding_model_version = $4'
      USING p_embedding_json::text, p_tenant, j.memory_id, j.embedding_model_version;
  END IF;

  UPDATE agent.memory_index_jobs
     SET status = 'succeeded', last_error_code = NULL,
         lease_owner = NULL, lease_expires_at = NULL, completed_at = now(), updated_at = now()
   WHERE tenant_id = p_tenant AND id = j.id;

  INSERT INTO agent.memory_index_cursors(
    tenant_id, owner_user_id, task_id, embedding_model_version,
    last_indexed_source_epoch, restore_incarnation, last_rebuilt_at, status, last_error_code, updated_at
  ) VALUES (
    p_tenant, j.owner_user_id, j.task_id, j.embedding_model_version,
    cur_epoch, cur_inc, now(), 'ready', NULL, now()
  )
  ON CONFLICT (tenant_id, owner_user_id, task_id, embedding_model_version) DO UPDATE
    SET last_indexed_source_epoch = greatest(agent.memory_index_cursors.last_indexed_source_epoch, excluded.last_indexed_source_epoch),
        restore_incarnation = excluded.restore_incarnation,
        last_rebuilt_at = CASE WHEN j.job_kind = 'reindex' THEN now() ELSE agent.memory_index_cursors.last_rebuilt_at END,
        status = 'ready',
        last_error_code = NULL,
        updated_at = now();

  rec_id := (md5(j.id::text || ':receipt'))::uuid;
  INSERT INTO agent.memory_index_receipts(
    tenant_id, id, job_id, owner_user_id, task_id, memory_id, revision, source_epoch,
    restore_incarnation, embedding_model_version, outcome, reason_code, content_digest
  ) VALUES (
    p_tenant, rec_id, j.id, j.owner_user_id, j.task_id, j.memory_id, m.revision, cur_epoch,
    cur_inc, j.embedding_model_version, 'indexed', NULL, p_content_digest
  ) ON CONFLICT DO NOTHING;

  RETURN 'indexed';
END $$;

ALTER TABLE agent.marketplace_egress_nonces
  DROP COLUMN IF EXISTS workspace_id;


-- === 0047_mem0_semantic_index.down.sql ===
DROP FUNCTION IF EXISTS agent.memory_semantic_candidates(uuid, uuid, uuid, uuid, bigint, text, text, jsonb, integer);
DROP FUNCTION IF EXISTS agent.memory_index_fail_job(uuid, uuid, text, text, boolean);
DROP FUNCTION IF EXISTS agent.memory_index_complete_delete(uuid, uuid, text, text);
DROP FUNCTION IF EXISTS agent.memory_index_commit_vector(uuid, uuid, text, char(64), integer, jsonb);
DROP FUNCTION IF EXISTS agent.memory_index_fetch_ciphertext(uuid, uuid, uuid, uuid, uuid, text);
DROP FUNCTION IF EXISTS agent.memory_index_claim_jobs(text, integer, integer);
DROP FUNCTION IF EXISTS agent.pgvector_available();

DROP TABLE IF EXISTS agent.memory_semantic_vectors;
DROP TABLE IF EXISTS agent.memory_index_receipts;
DROP TABLE IF EXISTS agent.memory_index_cursors;
DROP TABLE IF EXISTS agent.memory_index_jobs;


-- === 0046_marketplace_catalog_and_mcp_registry.down.sql ===
DROP POLICY IF EXISTS marketplace_egress_nonces_sentinel_all ON agent.marketplace_egress_nonces;
DROP POLICY IF EXISTS marketplace_ops_read ON agent.marketplace_jobs;
DROP POLICY IF EXISTS marketplace_tenant_isolation ON agent.marketplace_jobs;
DROP POLICY IF EXISTS marketplace_ops_read ON agent.mcp_provider_audit_events;
DROP POLICY IF EXISTS marketplace_tenant_isolation ON agent.mcp_provider_audit_events;
DROP POLICY IF EXISTS marketplace_ops_read ON agent.mcp_registered_providers;
DROP POLICY IF EXISTS marketplace_tenant_isolation ON agent.mcp_registered_providers;

DROP TABLE IF EXISTS agent.marketplace_egress_nonces;
DROP TABLE IF EXISTS agent.marketplace_jobs;
DROP TABLE IF EXISTS agent.mcp_provider_audit_events;
DROP TABLE IF EXISTS agent.mcp_registered_providers;


-- === 0045_watch_event_automation_live.down.sql ===
DROP FUNCTION IF EXISTS agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
);
DROP FUNCTION IF EXISTS agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.list_consented_notification_binding_ids(uuid, uuid, uuid);

DROP POLICY IF EXISTS event_dispatch_relay_tenant ON agent.event_dispatch_receipts;
DROP POLICY IF EXISTS event_ingress_relay_tenant ON agent.event_ingress_receipts;
DROP POLICY IF EXISTS event_sub_relay_tenant ON agent.event_subscriptions;

REVOKE ALL ON agent.event_dispatch_receipts FROM aiagent_relay;
REVOKE ALL ON agent.event_ingress_receipts FROM aiagent_relay;
REVOKE ALL ON agent.event_subscriptions FROM aiagent_relay;

DROP TABLE IF EXISTS agent.event_worker_health;

ALTER TABLE agent.automation_watch_slots
  DROP CONSTRAINT IF EXISTS automation_watch_slots_decision_fk,
  DROP CONSTRAINT IF EXISTS automation_watch_slots_task_fk,
  DROP COLUMN IF EXISTS decision_id,
  DROP COLUMN IF EXISTS run_id,
  DROP COLUMN IF EXISTS task_id;

ALTER TABLE agent.automation_watches
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS auto_dispatch_enabled,
  DROP COLUMN IF EXISTS profile_code,
  DROP COLUMN IF EXISTS notification_binding_ids_json,
  DROP COLUMN IF EXISTS change_policy_json,
  DROP COLUMN IF EXISTS extraction_spec_json,
  DROP COLUMN IF EXISTS source_config_json,
  DROP COLUMN IF EXISTS target_url;

DROP FUNCTION IF EXISTS agent.find_pre_v40_github_body_duplicates();


-- === 0044_intelligence_wex_canonical.down.sql ===
DROP POLICY IF EXISTS web_extraction_jobs_ops_all ON agent.web_extraction_jobs;
DROP POLICY IF EXISTS web_extraction_jobs_tenant ON agent.web_extraction_jobs;
DROP TABLE IF EXISTS agent.web_extraction_jobs;

DROP INDEX IF EXISTS agent.web_extraction_artifacts_expires_idx;
ALTER TABLE agent.web_extraction_artifacts DROP CONSTRAINT IF EXISTS web_extraction_artifacts_enc_chk;
ALTER TABLE agent.web_extraction_artifacts DROP CONSTRAINT IF EXISTS web_extraction_artifacts_nonce_chk;
ALTER TABLE agent.web_extraction_artifacts DROP CONSTRAINT IF EXISTS web_extraction_artifacts_key_id_chk;
ALTER TABLE agent.web_extraction_artifacts
  DROP COLUMN IF EXISTS encrypted_content,
  DROP COLUMN IF EXISTS nonce,
  DROP COLUMN IF EXISTS key_id,
  DROP COLUMN IF EXISTS revoked_at,
  DROP COLUMN IF EXISTS expires_at;

ALTER TABLE agent.intel_assessments DROP CONSTRAINT IF EXISTS intel_assessments_ws_uniq;
ALTER TABLE agent.intel_reliability_receipts DROP CONSTRAINT IF EXISTS intel_reliability_receipts_ws_uniq;
ALTER TABLE agent.intel_entity_mappings DROP CONSTRAINT IF EXISTS intel_entity_mappings_ws_uniq;
ALTER TABLE agent.intel_source_records DROP CONSTRAINT IF EXISTS intel_source_records_ws_uniq;

ALTER TABLE agent.intel_source_records
  ADD UNIQUE (tenant_id, owner_user_id, source_id, listing_id, extractor_revision);

ALTER TABLE agent.intel_entity_mappings
  ADD UNIQUE (tenant_id, owner_user_id, pair_key, revision);

ALTER TABLE agent.intel_reliability_receipts
  ADD UNIQUE (tenant_id, owner_user_id, source_key_digest, attempt_id);

ALTER TABLE agent.intel_assessments
  ADD UNIQUE (tenant_id, owner_user_id, kind, input_digest);


-- === 0043_artifact_storage_and_mmi_verification.down.sql ===
-- Rollback 0041_artifact_storage_and_mmi_verification
ALTER TABLE agent.mmi_parse_jobs
  DROP COLUMN IF EXISTS verification_summary_json,
  DROP COLUMN IF EXISTS verification_version,
  DROP COLUMN IF EXISTS key_version,
  DROP COLUMN IF EXISTS metadata_encrypted;

DROP INDEX IF EXISTS agent.mmi_artifacts_retention_idx;
ALTER TABLE agent.mmi_artifacts
  DROP CONSTRAINT IF EXISTS mmi_artifacts_retention_chk,
  DROP COLUMN IF EXISTS retention_expires_at,
  DROP COLUMN IF EXISTS key_version,
  DROP COLUMN IF EXISTS metadata_encrypted;

ALTER TABLE agent.generated_artifact_jobs
  DROP CONSTRAINT IF EXISTS generated_artifact_jobs_request_digest_chk,
  DROP COLUMN IF EXISTS last_conflict_at,
  DROP COLUMN IF EXISTS idempotency_conflict_count;

DROP INDEX IF EXISTS agent.generated_artifacts_retention_idx;
ALTER TABLE agent.generated_artifacts
  DROP CONSTRAINT IF EXISTS generated_artifacts_retention_chk,
  DROP COLUMN IF EXISTS image_deps_sha256,
  DROP COLUMN IF EXISTS source_parent_sha256,
  DROP COLUMN IF EXISTS retention_expires_at,
  DROP COLUMN IF EXISTS key_version,
  DROP COLUMN IF EXISTS metadata_encrypted;


-- === 0042_connector_mcp_live.down.sql ===
REVOKE SELECT ON agent.mcp_credential_refs FROM aiagent_ops;
REVOKE SELECT, UPDATE ON agent.mcp_credential_refs FROM aiagent_tool_gateway;
REVOKE SELECT, INSERT, UPDATE ON agent.mcp_credential_refs FROM aiagent_api;
DROP POLICY IF EXISTS mcp_credential_refs_ops_read ON agent.mcp_credential_refs;
DROP POLICY IF EXISTS mcp_credential_refs_scope ON agent.mcp_credential_refs;
DROP TABLE IF EXISTS agent.mcp_credential_refs;

REVOKE SELECT ON agent.connector_manifests, agent.connector_connections, agent.connector_oauth_states FROM aiagent_sentinel;
DROP POLICY IF EXISTS connector_sentinel_read ON agent.connector_oauth_states;
DROP POLICY IF EXISTS connector_sentinel_read ON agent.connector_connections;
DROP POLICY IF EXISTS connector_sentinel_read ON agent.connector_manifests;

REVOKE SELECT ON agent.connector_control_nonces FROM aiagent_ops;
REVOKE SELECT, INSERT, DELETE ON agent.connector_control_nonces FROM aiagent_sentinel;
DROP POLICY IF EXISTS connector_control_nonces_ops_read ON agent.connector_control_nonces;
DROP POLICY IF EXISTS connector_control_nonces_sentinel_all ON agent.connector_control_nonces;
DROP TABLE IF EXISTS agent.connector_control_nonces;


-- === 0041_device_live_relay.down.sql ===
REVOKE UPDATE (connection_generation, authority_incarnation) ON agent.device_identities FROM aiagent_tool_gateway;
REVOKE ALL ON agent.device_identities FROM aiagent_relay;
DROP POLICY IF EXISTS device_identities_relay_tenant ON agent.device_identities;
DROP POLICY IF EXISTS device_conn_sessions_ops_all ON agent.device_connection_sessions;
DROP POLICY IF EXISTS device_conn_challenges_ops_all ON agent.device_connection_challenges;
DROP POLICY IF EXISTS device_conn_sessions_tenant ON agent.device_connection_sessions;
DROP POLICY IF EXISTS device_conn_challenges_tenant ON agent.device_connection_challenges;
DROP TABLE IF EXISTS agent.device_connection_sessions;
DROP TABLE IF EXISTS agent.device_connection_challenges;


-- === 0040_next_wave_r2_hardening.down.sql ===
DROP INDEX IF EXISTS agent.event_ingress_github_body_uniq_idx;


-- === 0039_next_wave_hardening.down.sql ===
DROP INDEX IF EXISTS agent.event_ingress_body_dedupe_idx;
ALTER TABLE agent.watch_change_decisions DROP COLUMN IF EXISTS snapshot_digest;
DROP POLICY IF EXISTS web_extraction_artifacts_ops_all ON agent.web_extraction_artifacts;
DROP POLICY IF EXISTS web_extraction_artifacts_tenant ON agent.web_extraction_artifacts;
DROP TABLE IF EXISTS agent.web_extraction_artifacts;
ALTER TABLE agent.generated_artifact_jobs DROP COLUMN IF EXISTS request_digest;


-- === 0038_event_ingestion.down.sql ===
DROP POLICY IF EXISTS event_dispatch_service_all ON agent.event_dispatch_receipts;
DROP POLICY IF EXISTS event_ingress_service_all ON agent.event_ingress_receipts;
DROP POLICY IF EXISTS event_sub_service_all ON agent.event_subscriptions;
DROP POLICY IF EXISTS event_dispatch_api_tenant ON agent.event_dispatch_receipts;
DROP POLICY IF EXISTS event_ingress_api_tenant ON agent.event_ingress_receipts;
DROP POLICY IF EXISTS event_sub_api_tenant ON agent.event_subscriptions;
DROP FUNCTION IF EXISTS agent.resolve_event_subscription_ref(text);
DROP TABLE IF EXISTS agent.event_dispatch_receipts;
DROP TABLE IF EXISTS agent.event_ingress_receipts;
DROP TABLE IF EXISTS agent.event_subscriptions;


-- === 0037_change_intelligence.down.sql ===
DROP POLICY IF EXISTS watch_change_decisions_gateway_read ON agent.watch_change_decisions;
DROP POLICY IF EXISTS watch_change_baselines_gateway_read ON agent.watch_change_baselines;
DROP POLICY IF EXISTS watch_change_decisions_ops_all ON agent.watch_change_decisions;
DROP POLICY IF EXISTS watch_change_baselines_ops_all ON agent.watch_change_baselines;
DROP POLICY IF EXISTS watch_change_decisions_tenant ON agent.watch_change_decisions;
DROP POLICY IF EXISTS watch_change_baselines_tenant ON agent.watch_change_baselines;
DROP TABLE IF EXISTS agent.watch_change_decisions;
DROP TABLE IF EXISTS agent.watch_change_baselines;


-- === 0036_intelligence_foundation.down.sql ===
DROP POLICY IF EXISTS intel_radar_plans_ops ON agent.intel_radar_plans;
DROP POLICY IF EXISTS intel_assessments_ops ON agent.intel_assessments;
DROP POLICY IF EXISTS intel_reliability_receipts_ops ON agent.intel_reliability_receipts;
DROP POLICY IF EXISTS intel_entity_mappings_ops ON agent.intel_entity_mappings;
DROP POLICY IF EXISTS intel_source_records_ops ON agent.intel_source_records;

DROP POLICY IF EXISTS intel_radar_plans_tenant ON agent.intel_radar_plans;
DROP POLICY IF EXISTS intel_assessments_tenant ON agent.intel_assessments;
DROP POLICY IF EXISTS intel_reliability_receipts_tenant ON agent.intel_reliability_receipts;
DROP POLICY IF EXISTS intel_entity_mappings_tenant ON agent.intel_entity_mappings;
DROP POLICY IF EXISTS intel_source_records_tenant ON agent.intel_source_records;

DROP TABLE IF EXISTS agent.intel_radar_plans;
DROP TABLE IF EXISTS agent.intel_assessments;
DROP TABLE IF EXISTS agent.intel_reliability_receipts;
DROP TABLE IF EXISTS agent.intel_entity_mappings;
DROP TABLE IF EXISTS agent.intel_source_records;


-- === 0035_connector_framework.down.sql ===
DROP POLICY IF EXISTS connector_ops_read ON agent.connector_oauth_states;
DROP POLICY IF EXISTS connector_tenant_isolation ON agent.connector_oauth_states;
DROP POLICY IF EXISTS connector_ops_read ON agent.connector_connections;
DROP POLICY IF EXISTS connector_tenant_isolation ON agent.connector_connections;
DROP POLICY IF EXISTS connector_ops_read ON agent.connector_credential_refs;
DROP POLICY IF EXISTS connector_tenant_isolation ON agent.connector_credential_refs;
DROP POLICY IF EXISTS connector_ops_read ON agent.connector_manifests;
DROP POLICY IF EXISTS connector_tenant_isolation ON agent.connector_manifests;

DROP TABLE IF EXISTS agent.connector_oauth_states;
DROP TABLE IF EXISTS agent.connector_connections;
DROP TABLE IF EXISTS agent.connector_credential_refs;
DROP TABLE IF EXISTS agent.connector_manifests;


-- === 0034_artifact_generation.down.sql ===
DROP POLICY IF EXISTS artgen_job_model_read ON agent.generated_artifact_jobs;
DROP POLICY IF EXISTS artgen_artifact_model_read ON agent.generated_artifacts;
DROP POLICY IF EXISTS artgen_job_ops_all ON agent.generated_artifact_jobs;
DROP POLICY IF EXISTS artgen_artifact_ops_all ON agent.generated_artifacts;
DROP POLICY IF EXISTS artgen_job_tenant ON agent.generated_artifact_jobs;
DROP POLICY IF EXISTS artgen_artifact_tenant ON agent.generated_artifacts;
DROP TABLE IF EXISTS agent.generated_artifact_jobs;
DROP TABLE IF EXISTS agent.generated_artifacts;


-- === 0033_device_gateway_authority.down.sql ===
DROP POLICY IF EXISTS device_dispatches_ops_all ON agent.device_dispatches;
DROP POLICY IF EXISTS device_consents_ops_all ON agent.device_consents;
DROP POLICY IF EXISTS device_pairing_ops_all ON agent.device_pairing_requests;
DROP POLICY IF EXISTS device_identities_ops_all ON agent.device_identities;
DROP POLICY IF EXISTS device_dispatches_tenant ON agent.device_dispatches;
DROP POLICY IF EXISTS device_consents_api_tenant ON agent.device_consents;
DROP POLICY IF EXISTS device_pairing_api_tenant ON agent.device_pairing_requests;
DROP POLICY IF EXISTS device_identities_api_tenant ON agent.device_identities;
DROP TABLE IF EXISTS agent.device_dispatches;
DROP TABLE IF EXISTS agent.device_consents;
DROP TABLE IF EXISTS agent.device_pairing_requests;
DROP TABLE IF EXISTS agent.device_identities;


-- === 0032_multimodal_ingestion.down.sql ===
DROP POLICY IF EXISTS mmi_job_gateway_read ON agent.mmi_parse_jobs;
DROP POLICY IF EXISTS mmi_artifact_gateway_read ON agent.mmi_artifacts;
DROP POLICY IF EXISTS mmi_job_ops_all ON agent.mmi_parse_jobs;
DROP POLICY IF EXISTS mmi_artifact_ops_all ON agent.mmi_artifacts;
DROP POLICY IF EXISTS mmi_chunk_ops_all ON agent.mmi_upload_chunks;
DROP POLICY IF EXISTS mmi_upload_ops_all ON agent.mmi_upload_sessions;
DROP POLICY IF EXISTS mmi_job_tenant ON agent.mmi_parse_jobs;
DROP POLICY IF EXISTS mmi_artifact_tenant ON agent.mmi_artifacts;
DROP POLICY IF EXISTS mmi_chunk_tenant ON agent.mmi_upload_chunks;
DROP POLICY IF EXISTS mmi_upload_tenant ON agent.mmi_upload_sessions;
DROP TABLE IF EXISTS agent.mmi_parse_jobs;
DROP TABLE IF EXISTS agent.mmi_artifacts;
DROP TABLE IF EXISTS agent.mmi_upload_chunks;
DROP TABLE IF EXISTS agent.mmi_upload_sessions;


-- === 0031_skill_lifecycle.down.sql ===
DROP TABLE IF EXISTS agent.skill_audit_events;
DROP TABLE IF EXISTS agent.skill_approvals;
DROP TABLE IF EXISTS agent.skill_run_surfaces;
DROP TABLE IF EXISTS agent.skill_run_pins;
DROP TABLE IF EXISTS agent.skill_receipts;
DROP TABLE IF EXISTS agent.skill_installation_history;
DROP TABLE IF EXISTS agent.skill_installations;
DROP TABLE IF EXISTS agent.skill_releases;


-- === 0030_mcp_authority.down.sql ===
-- Revert 0030_mcp_authority
DROP TABLE IF EXISTS
  agent.mcp_control_nonces,
  agent.mcp_pending_intents,
  agent.mcp_policy_records,
  agent.mcp_policy_state,
  agent.mcp_run_pins,
  agent.mcp_snapshot_history,
  agent.mcp_provider_state,
  agent.mcp_run_authority;


-- === 0029_autonomous_development.down.sql ===
-- 0029_autonomous_development rollback (dev/test only; production uses expand/contract).

ALTER TABLE agent.egress_permits
  DROP COLUMN IF EXISTS body_sha256,
  DROP COLUMN IF EXISTS target_path;

ALTER TABLE agent.preview_leases
  DROP COLUMN IF EXISTS instance_generation,
  DROP COLUMN IF EXISTS preview_instance_id,
  DROP COLUMN IF EXISTS cycle_id;

DROP TABLE IF EXISTS agent.dev_debug_findings;
DROP TABLE IF EXISTS agent.dev_review_artifacts;
DROP TABLE IF EXISTS agent.dev_review_assignments;
DROP TABLE IF EXISTS agent.dev_preview_instances;
DROP TABLE IF EXISTS agent.dev_pr_records;
DROP TABLE IF EXISTS agent.dev_design_decisions;
DROP TABLE IF EXISTS agent.dev_demo_artifacts;
DROP FUNCTION IF EXISTS agent.verify_dev_demo_source_artifact(uuid, uuid, uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.verify_dev_review_source_artifact(uuid, uuid, uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.verify_dev_repository_binding(uuid, uuid, uuid, uuid, text, text);
DROP TABLE IF EXISTS agent.dev_projects;


-- === 0028_git_confirmed_recovery.down.sql ===
-- Permit only receipt-bound COMMITTED cycles to revalidate before snapshot promotion.
CREATE OR REPLACE FUNCTION agent.git_operation_receipt_lock(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid
) RETURNS agent.git_operations LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  t agent.tasks%ROWTYPE; r agent.runs%ROWTYPE; hint agent.git_operations%ROWTYPE;
  o agent.git_operations%ROWTYPE; b agent.repository_bindings%ROWTYPE; p agent.git_patch_artifacts%ROWTYPE;
  c agent.dev_cycles%ROWTYPE; a agent.tool_attempts%ROWTYPE; i agent.tool_intents%ROWTYPE;
  approval agent.approval_records%ROWTYPE; effect agent.side_effect_records%ROWTYPE; incarnation bigint;
BEGIN
  PERFORM agent.execution_lock_scope(p_tenant,p_owner,p_workspace);
  SELECT * INTO t FROM agent.tasks WHERE tenant_id=p_tenant AND id=p_task FOR UPDATE;
  SELECT * INTO r FROM agent.runs WHERE tenant_id=p_tenant AND id=p_run AND task_id=p_task FOR UPDATE;
  SELECT restore_incarnation INTO incarnation FROM agent.schema_control WHERE singleton;
  IF t.id IS NULL OR r.id IS NULL OR incarnation IS NULL OR t.owner_user_id<>p_owner
     OR t.workspace_id<>p_workspace OR t.active_run_id<>p_run OR t.goal_revision<>p_goal
     OR r.lease_epoch<>p_lease OR r.lease_owner_ref IS DISTINCT FROM p_worker
     OR r.lease_expires_at IS NULL OR r.lease_expires_at<=clock_timestamp()
     OR r.restore_incarnation<>p_restore OR incarnation<>p_restore OR r.cancel_requested OR r.pause_requested
     OR r.status_code NOT IN ('CLAIMED','RUNNING')
  THEN RAISE EXCEPTION 'STALE_GIT_OPERATION' USING ERRCODE='insufficient_privilege'; END IF;
  SELECT * INTO hint FROM agent.git_operations WHERE tenant_id=p_tenant AND id=p_operation;
  IF hint.id IS NULL THEN RAISE EXCEPTION 'GIT_OPERATION_UNAVAILABLE' USING ERRCODE='insufficient_privilege'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('execution-workspace:' || p_tenant::text || ':' || p_workspace::text, 0));
  SELECT * INTO b FROM agent.repository_bindings WHERE tenant_id=p_tenant AND id=hint.binding_id FOR UPDATE;
  SELECT * INTO p FROM agent.git_patch_artifacts WHERE tenant_id=p_tenant AND id=hint.patch_id FOR UPDATE;
  SELECT * INTO c FROM agent.dev_cycles WHERE tenant_id=p_tenant AND id=hint.cycle_id FOR UPDATE;
  SELECT * INTO a FROM agent.tool_attempts WHERE tenant_id=p_tenant AND id=hint.attempt_id FOR UPDATE;
  SELECT * INTO i FROM agent.tool_intents WHERE tenant_id=p_tenant AND id=hint.intent_id FOR UPDATE;
  SELECT * INTO approval FROM agent.approval_records WHERE tenant_id=p_tenant AND tool_intent_id=i.id FOR SHARE;
  SELECT * INTO effect FROM agent.side_effect_records WHERE tenant_id=p_tenant AND tool_intent_id=i.id FOR UPDATE;
  SELECT * INTO o FROM agent.git_operations WHERE tenant_id=p_tenant AND id=p_operation FOR UPDATE;
  IF o.id IS NULL OR b.id IS NULL OR NOT b.active OR b.owner_user_id<>p_owner OR b.workspace_id<>p_workspace
     OR b.generation<>o.binding_generation OR b.approved_branch IS DISTINCT FROM o.branch
     OR b.approved_commit<>o.parent_sha OR p.id IS NULL OR NOT p.active OR p.owner_user_id<>p_owner
     OR p.workspace_id<>p_workspace OR p.binding_id<>b.id OR p.binding_generation<>b.generation
     OR p.parent_sha<>o.parent_sha OR p.diff_sha256<>o.patch_sha256 OR p.task_id<>p_task OR p.run_id<>p_run
     OR c.id IS NULL OR c.owner_user_id<>p_owner OR c.workspace_id<>p_workspace OR c.task_id<>p_task OR c.run_id<>p_run
     OR c.phase NOT IN ('PATCH_READY','COMMIT_PENDING','COMMITTED')
     OR (c.phase='COMMITTED' AND NOT EXISTS (
       SELECT 1 FROM agent.git_operation_receipts gr WHERE gr.tenant_id=p_tenant AND gr.operation_id=o.id
         AND c.cycle_json->'commit'->>'receipt_ref'='git:' || gr.receipt_id::text
         AND c.cycle_json->'commit'->>'commit_sha'=convert_from(gr.body,'UTF8')::jsonb->>'commit'
         AND c.cycle_json->'commit'->>'parent_sha'=o.parent_sha
         AND c.cycle_json->'commit'->>'artifact_ref'=o.patch_id::text
         AND c.cycle_json->'commit'->>'diff_sha256'=o.patch_sha256
     ))
     OR c.cycle_json->'patch'->>'artifact_ref' IS DISTINCT FROM p.id::text
     OR c.cycle_json->'patch'->>'parent_sha' IS DISTINCT FROM p.parent_sha
     OR c.cycle_json->'patch'->>'diff_sha256' IS DISTINCT FROM p.diff_sha256
     OR c.cycle_json->'patch'->'paths' IS DISTINCT FROM to_jsonb(p.paths)
     OR c.cycle_json->'plan'->>'plan_ref' IS DISTINCT FROM o.plan_ref
     OR c.cycle_json->'plan'->>'goal_revision' IS DISTINCT FROM p_goal::text
     OR c.cycle_json->'run'->>'task_id' IS DISTINCT FROM p_task::text
     OR c.cycle_json->'run'->>'run_id' IS DISTINCT FROM p_run::text
     OR c.cycle_json->'run'->>'goal_revision' IS DISTINCT FROM p_goal::text
     OR c.cycle_json->'run'->>'lease_epoch' IS DISTINCT FROM p_lease::text
     OR c.cycle_json->'run'->>'restore_incarnation' IS DISTINCT FROM p_restore::text
     OR c.cycle_json->'run'->>'worker_ref' IS DISTINCT FROM p_worker
     OR a.id IS NULL OR a.tool_intent_id<>o.intent_id OR a.run_lease_epoch<>p_lease OR a.worker_ref<>p_worker
     OR a.status_code NOT IN ('SENDING','CONFIRMED') OR i.id IS NULL OR i.tool_key<>'git.commit'
     OR i.task_id<>p_task OR i.run_id<>p_run OR i.goal_revision<>p_goal
     OR i.status_code NOT IN ('SENDING','CONFIRMED') OR i.request_sha256<>o.request_sha256
     OR approval.id IS NULL OR approval.decision_code<>'APPROVED' OR approval.expires_at<=clock_timestamp()
     OR approval.owner_user_id<>p_owner OR approval.task_id<>p_task OR approval.run_id<>p_run
     OR approval.goal_revision<>p_goal OR approval.tool_key<>i.tool_key OR approval.request_sha256<>i.request_sha256
     OR effect.id IS NULL OR effect.effect_key<>o.effect_key OR effect.request_sha256<>i.request_sha256
     OR effect.attempt_fence<>a.fence_token OR effect.outcome_code NOT IN ('SENDING','CONFIRMED')
  THEN RAISE EXCEPTION 'GIT_RECEIPT_SCOPE_STALE' USING ERRCODE='insufficient_privilege'; END IF;
  RETURN o;
END $$;


-- === 0027_git_recovery_scope.down.sql ===
DROP FUNCTION agent.git_recovery_scope(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);


-- === 0026_git_snapshot_promotion.down.sql ===
CREATE OR REPLACE FUNCTION agent.git_operation_receipt_lock(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid
) RETURNS agent.git_operations LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  t agent.tasks%ROWTYPE; r agent.runs%ROWTYPE; hint agent.git_operations%ROWTYPE;
  o agent.git_operations%ROWTYPE; b agent.repository_bindings%ROWTYPE; p agent.git_patch_artifacts%ROWTYPE;
  c agent.dev_cycles%ROWTYPE; a agent.tool_attempts%ROWTYPE; i agent.tool_intents%ROWTYPE;
  approval agent.approval_records%ROWTYPE; effect agent.side_effect_records%ROWTYPE; incarnation bigint;
BEGIN
  PERFORM agent.execution_lock_scope(p_tenant,p_owner,p_workspace);
  SELECT * INTO t FROM agent.tasks WHERE tenant_id=p_tenant AND id=p_task FOR UPDATE;
  SELECT * INTO r FROM agent.runs WHERE tenant_id=p_tenant AND id=p_run AND task_id=p_task FOR UPDATE;
  SELECT restore_incarnation INTO incarnation FROM agent.schema_control WHERE singleton;
  IF t.id IS NULL OR r.id IS NULL OR incarnation IS NULL OR t.owner_user_id<>p_owner
     OR t.workspace_id<>p_workspace OR t.active_run_id<>p_run OR t.goal_revision<>p_goal
     OR r.lease_epoch<>p_lease OR r.lease_owner_ref IS DISTINCT FROM p_worker
     OR r.lease_expires_at IS NULL OR r.lease_expires_at<=clock_timestamp()
     OR r.restore_incarnation<>p_restore OR incarnation<>p_restore OR r.cancel_requested OR r.pause_requested
     OR r.status_code NOT IN ('CLAIMED','RUNNING')
  THEN RAISE EXCEPTION 'STALE_GIT_OPERATION' USING ERRCODE='insufficient_privilege'; END IF;
  SELECT * INTO hint FROM agent.git_operations WHERE tenant_id=p_tenant AND id=p_operation;
  IF hint.id IS NULL THEN RAISE EXCEPTION 'GIT_OPERATION_UNAVAILABLE' USING ERRCODE='insufficient_privilege'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('execution-workspace:' || p_tenant::text || ':' || p_workspace::text, 0));
  SELECT * INTO b FROM agent.repository_bindings WHERE tenant_id=p_tenant AND id=hint.binding_id FOR UPDATE;
  SELECT * INTO p FROM agent.git_patch_artifacts WHERE tenant_id=p_tenant AND id=hint.patch_id FOR UPDATE;
  SELECT * INTO c FROM agent.dev_cycles WHERE tenant_id=p_tenant AND id=hint.cycle_id FOR UPDATE;
  SELECT * INTO a FROM agent.tool_attempts WHERE tenant_id=p_tenant AND id=hint.attempt_id FOR UPDATE;
  SELECT * INTO i FROM agent.tool_intents WHERE tenant_id=p_tenant AND id=hint.intent_id FOR UPDATE;
  SELECT * INTO approval FROM agent.approval_records WHERE tenant_id=p_tenant AND tool_intent_id=i.id FOR SHARE;
  SELECT * INTO effect FROM agent.side_effect_records WHERE tenant_id=p_tenant AND tool_intent_id=i.id FOR UPDATE;
  SELECT * INTO o FROM agent.git_operations WHERE tenant_id=p_tenant AND id=p_operation FOR UPDATE;
  IF o.id IS NULL OR b.id IS NULL OR NOT b.active OR b.owner_user_id<>p_owner OR b.workspace_id<>p_workspace
     OR b.generation<>o.binding_generation OR b.approved_branch IS DISTINCT FROM o.branch
     OR b.approved_commit<>o.parent_sha OR p.id IS NULL OR NOT p.active OR p.owner_user_id<>p_owner
     OR p.workspace_id<>p_workspace OR p.binding_id<>b.id OR p.binding_generation<>b.generation
     OR p.parent_sha<>o.parent_sha OR p.diff_sha256<>o.patch_sha256 OR p.task_id<>p_task OR p.run_id<>p_run
     OR c.id IS NULL OR c.owner_user_id<>p_owner OR c.workspace_id<>p_workspace OR c.task_id<>p_task OR c.run_id<>p_run
     OR c.phase NOT IN ('PATCH_READY','COMMIT_PENDING') OR c.cycle_json->'patch'->>'artifact_ref' IS DISTINCT FROM p.id::text
     OR c.cycle_json->'patch'->>'parent_sha' IS DISTINCT FROM p.parent_sha
     OR c.cycle_json->'patch'->>'diff_sha256' IS DISTINCT FROM p.diff_sha256
     OR c.cycle_json->'patch'->'paths' IS DISTINCT FROM to_jsonb(p.paths)
     OR c.cycle_json->'plan'->>'plan_ref' IS DISTINCT FROM o.plan_ref
     OR c.cycle_json->'plan'->>'goal_revision' IS DISTINCT FROM p_goal::text
     OR c.cycle_json->'run'->>'task_id' IS DISTINCT FROM p_task::text
     OR c.cycle_json->'run'->>'run_id' IS DISTINCT FROM p_run::text
     OR c.cycle_json->'run'->>'goal_revision' IS DISTINCT FROM p_goal::text
     OR c.cycle_json->'run'->>'lease_epoch' IS DISTINCT FROM p_lease::text
     OR c.cycle_json->'run'->>'restore_incarnation' IS DISTINCT FROM p_restore::text
     OR c.cycle_json->'run'->>'worker_ref' IS DISTINCT FROM p_worker
     OR a.id IS NULL OR a.tool_intent_id<>o.intent_id OR a.run_lease_epoch<>p_lease OR a.worker_ref<>p_worker
     OR a.status_code NOT IN ('SENDING','CONFIRMED') OR i.id IS NULL OR i.tool_key<>'git.commit'
     OR i.task_id<>p_task OR i.run_id<>p_run OR i.goal_revision<>p_goal
     OR i.status_code NOT IN ('SENDING','CONFIRMED') OR i.request_sha256<>o.request_sha256
     OR approval.id IS NULL OR approval.decision_code<>'APPROVED' OR approval.expires_at<=clock_timestamp()
     OR approval.owner_user_id<>p_owner OR approval.task_id<>p_task OR approval.run_id<>p_run
     OR approval.goal_revision<>p_goal OR approval.tool_key<>i.tool_key OR approval.request_sha256<>i.request_sha256
     OR effect.id IS NULL OR effect.effect_key<>o.effect_key OR effect.request_sha256<>i.request_sha256
     OR effect.attempt_fence<>a.fence_token OR effect.outcome_code NOT IN ('SENDING','CONFIRMED')
  THEN RAISE EXCEPTION 'GIT_RECEIPT_SCOPE_STALE' USING ERRCODE='insufficient_privilege'; END IF;
  RETURN o;
END $$;
DROP FUNCTION agent.git_promote_verified_snapshot(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,text,uuid,text,text,text,bigint,text);


-- === 0025_git_cas_heartbeat.down.sql ===
-- A heartbeat confirms only a still-SENDING operation under the original
-- authority. It never changes state or makes UNKNOWN retryable.
CREATE OR REPLACE FUNCTION agent.git_operation_heartbeat(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid
) RETURNS double precision LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE; expiry timestamptz;
BEGIN
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  IF o.state<>'ADMITTED' OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i
      ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id JOIN agent.side_effect_records e
      ON e.tenant_id=i.tenant_id AND e.tool_intent_id=i.id
    WHERE a.tenant_id=p_tenant AND a.id=o.attempt_id AND a.status_code='SENDING'
      AND i.status_code='SENDING' AND e.outcome_code='SENDING'
  ) THEN RAISE EXCEPTION 'GIT_HEARTBEAT_DENIED' USING ERRCODE='insufficient_privilege'; END IF;
  SELECT least(r.lease_expires_at, a.expires_at) INTO expiry FROM agent.runs r
    JOIN agent.approval_records a ON a.tenant_id=r.tenant_id AND a.tool_intent_id=o.intent_id
    WHERE r.tenant_id=p_tenant AND r.id=p_run;
  IF expiry IS NULL OR expiry<=clock_timestamp() THEN
    RAISE EXCEPTION 'GIT_HEARTBEAT_DENIED' USING ERRCODE='insufficient_privilege';
  END IF;
  RETURN extract(epoch FROM expiry);
END $$;
REVOKE ALL ON FUNCTION agent.git_operation_heartbeat(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_operation_heartbeat(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) TO aiagent_tool_gateway;


-- === 0024_git_cas_admission.down.sql ===
DROP FUNCTION agent.git_operation_finish_fenced(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,bytea,bytea,text,text);
DROP FUNCTION agent.git_operation_enter_cas(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,text,text);
ALTER TABLE agent.git_operations DROP CONSTRAINT git_cas_candidate_consistent;
ALTER TABLE agent.git_operations DROP COLUMN prepared_journal_sha256;
ALTER TABLE agent.git_operations DROP COLUMN candidate_tree;
ALTER TABLE agent.git_operations DROP COLUMN candidate_commit;
ALTER TABLE agent.git_operations DROP CONSTRAINT git_operations_state_check;
ALTER TABLE agent.git_operations ADD CONSTRAINT git_operations_state_check
  CHECK (state IN ('ADMITTED','RECEIPT_PERSISTED','UNKNOWN'));


-- === 0023_git_operation_heartbeat.down.sql ===
DROP FUNCTION agent.git_operation_heartbeat(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);


-- === 0022_git_receipts.down.sql ===
DROP FUNCTION agent.git_operation_fetch(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);
DROP FUNCTION agent.git_operation_finish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,bytea,bytea,text,text);
DROP FUNCTION agent.git_operation_receipt_lock(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);
DROP TABLE agent.git_operation_receipts;
ALTER TABLE agent.git_operations DROP CONSTRAINT git_operations_state_check;
ALTER TABLE agent.git_operations ADD CONSTRAINT git_operations_state_check CHECK (state IN ('ADMITTED','UNKNOWN'));


-- === 0021_git_operations.down.sql ===
DROP FUNCTION agent.git_operation_admit(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,uuid,uuid);
DROP TABLE agent.git_operations;


-- === 0020_git_branch_binding.down.sql ===
DROP TABLE agent.git_patch_artifacts;
DROP FUNCTION agent.git_patch_artifact_guard();
ALTER TABLE agent.repository_bindings DROP CONSTRAINT repository_binding_branch_valid;
ALTER TABLE agent.repository_bindings DROP COLUMN approved_branch;


-- === 0019_command_reconcile_locator.down.sql ===
DROP FUNCTION agent.command_reconcile_locator(uuid,uuid,uuid,uuid,uuid);


-- === 0018_command_test_reservation.down.sql ===
CREATE OR REPLACE FUNCTION agent.execution_issue_source_session(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint,
  p_execution uuid, p_binding text, p_session uuid, p_expires timestamptz
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF p_expires <= clock_timestamp() OR p_expires > clock_timestamp() + interval '60 seconds' THEN
    RAISE EXCEPTION 'INVALID_SOURCE_SESSION_EXPIRY' USING ERRCODE='check_violation';
  END IF;
  PERFORM agent.execution_start(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,
                                p_execution,p_binding);
  INSERT INTO agent.execution_source_sessions(tenant_id,execution_id,session_id,expires_at)
    VALUES (p_tenant,p_execution,p_session,p_expires);
END $$;
DROP TABLE agent.execution_test_reservations;


-- === 0017_command_evidence.down.sql ===
DROP FUNCTION agent.execution_fetch_command(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);
DROP FUNCTION agent.execution_finish_command(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid,text,text,bytea,bytea,text,text);
DROP TABLE agent.execution_command_receipts;


-- === 0016_scip_reconciliation.down.sql ===
DROP FUNCTION agent.reconcile_scip_artifact(uuid,uuid,uuid,uuid,uuid,uuid);
DROP FUNCTION agent.reconcile_scip_execution(uuid,uuid,uuid,uuid,uuid);


-- === 0015_source_authority.down.sql ===
DROP FUNCTION agent.execution_check_running(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text);


-- === 0014_source_session.down.sql ===
DROP FUNCTION agent.execution_mark_unknown(uuid,uuid,uuid,uuid,uuid,text);
DROP FUNCTION agent.execution_issue_source_session(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid,timestamptz);
DROP TABLE agent.execution_source_sessions;


-- === 0013_execution_authority.down.sql ===
DROP FUNCTION IF EXISTS agent.execution_finish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,text,integer,text);
DROP FUNCTION IF EXISTS agent.execution_start(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text);
DROP FUNCTION IF EXISTS agent.execution_artifact_fetch(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);
DROP FUNCTION IF EXISTS agent.execution_artifact_publish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,text,integer,text,text,bytea,bytea,timestamptz,text);
DROP FUNCTION IF EXISTS agent.execution_artifact_lock(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid);
DROP TABLE IF EXISTS agent.execution_artifacts;
DROP TABLE IF EXISTS agent.execution_instances;
DROP TABLE IF EXISTS agent.execution_recipe_approvals;
DROP TABLE IF EXISTS agent.workspace_snapshot_heads;
DROP TABLE IF EXISTS agent.workspace_snapshot_attestations;
DROP TABLE IF EXISTS agent.repository_bindings;
DROP FUNCTION IF EXISTS agent.repository_binding_guard();
DROP FUNCTION IF EXISTS agent.execution_lock_scope(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.execution_recipe_guard();
DROP FUNCTION IF EXISTS agent.execution_instance_guard();


-- === 0012_web_sessions_and_notifications.down.sql ===
-- Rollback 0012_web_sessions_and_notifications (development/test only).

ALTER TABLE agent.automation_watches
  DROP COLUMN IF EXISTS local_minute,
  DROP COLUMN IF EXISTS local_hour;

DROP TABLE IF EXISTS agent.notification_delivery_nonces;
DROP TABLE IF EXISTS agent.notification_attempts;
DROP TABLE IF EXISTS agent.notification_intents;
DROP TABLE IF EXISTS agent.notification_bindings;

DROP FUNCTION IF EXISTS agent.revoke_web_session(text);
DROP FUNCTION IF EXISTS agent.resolve_web_session(text);
DROP FUNCTION IF EXISTS agent.create_web_session(text, uuid, text, text, integer);
DROP TABLE IF EXISTS agent.web_sessions;


-- === 0011_phase5_browser_and_nli.down.sql ===
-- 0011_phase5_browser_and_nli.down.sql

REVOKE ALL ON agent.human_takeover_nonces FROM aiagent_sentinel;
DROP POLICY IF EXISTS human_takeover_nonces_sentinel_all ON agent.human_takeover_nonces;
DROP TABLE IF EXISTS agent.human_takeover_nonces;

DROP TRIGGER IF EXISTS browser_session_wipe_closed ON agent.browser_sessions;
DROP FUNCTION IF EXISTS agent.browser_session_wipe_on_close();

REVOKE EXECUTE ON FUNCTION agent.browser_session_takeover_abort(uuid, uuid, uuid) FROM aiagent_api, aiagent_ops;
REVOKE EXECUTE ON FUNCTION agent.browser_session_takeover_complete(uuid, uuid, uuid) FROM aiagent_api, aiagent_ops;
REVOKE EXECUTE ON FUNCTION agent.browser_session_takeover_set_storage(uuid, uuid, uuid, bytea, bytea, text, char, text, boolean, text) FROM aiagent_api, aiagent_ops;
REVOKE EXECUTE ON FUNCTION agent.browser_session_takeover_start(uuid, uuid, uuid, text) FROM aiagent_api, aiagent_ops;
REVOKE EXECUTE ON FUNCTION agent.browser_session_read_status(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text)
  FROM aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
REVOKE EXECUTE ON FUNCTION agent.browser_session_fetch_storage_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text)
  FROM aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
REVOKE EXECUTE ON FUNCTION agent.browser_session_record_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, text, text, boolean, boolean, bytea, bytea, text, char)
  FROM aiagent_tool_gateway, aiagent_runtime, aiagent_ops;

DROP FUNCTION IF EXISTS agent.browser_session_read_status(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text);

DROP FUNCTION IF EXISTS agent.browser_session_takeover_abort(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.browser_session_takeover_complete(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.browser_session_takeover_set_storage(uuid, uuid, uuid, bytea, bytea, text, char, text, boolean, text);
DROP FUNCTION IF EXISTS agent.browser_session_takeover_start(uuid, uuid, uuid, text);
DROP FUNCTION IF EXISTS agent.browser_session_fetch_storage_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text);
DROP FUNCTION IF EXISTS agent.browser_session_record_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, text, text, boolean, boolean, bytea, bytea, text, char);

ALTER TABLE agent.browser_sessions
  DROP CONSTRAINT IF EXISTS browser_sessions_storage_state_tuple_chk,
  DROP COLUMN IF EXISTS storage_state_sha256,
  DROP COLUMN IF EXISTS storage_state_key_id,
  DROP COLUMN IF EXISTS storage_state_ciphertext,
  DROP COLUMN IF EXISTS storage_state_nonce,
  DROP COLUMN IF EXISTS last_observation_at,
  DROP COLUMN IF EXISTS last_observation_truncated,
  DROP COLUMN IF EXISTS last_observation_text,
  DROP COLUMN IF EXISTS takeover_reason,
  DROP COLUMN IF EXISTS current_url;

DROP FUNCTION IF EXISTS agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text);
CREATE FUNCTION agent.context_policy_lock(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS TABLE(enabled boolean, recipient text, model text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT p.enabled, p.recipient, p.model
      FROM agent.task_context_policies p
     WHERE p.tenant_id = p_tenant AND p.task_id = p_task AND p.owner_user_id = p_owner
     FOR SHARE OF p;
END $$;
REVOKE ALL ON FUNCTION agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text) TO aiagent_model_gateway;

DROP FUNCTION IF EXISTS agent.context_policy(uuid, uuid, uuid, uuid, bigint, text);
CREATE FUNCTION agent.context_policy(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS TABLE(enabled boolean, recipient text, model text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT p.enabled, p.recipient, p.model FROM agent.task_context_policies p
     WHERE p.tenant_id = p_tenant AND p.task_id = p_task AND p.owner_user_id = p_owner;
END $$;
REVOKE ALL ON FUNCTION agent.context_policy(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_policy(uuid, uuid, uuid, uuid, bigint, text) TO aiagent_model_gateway;

ALTER TABLE agent.task_context_policies
  DROP COLUMN IF EXISTS semantic_verifier_mode;


-- === 0010_run_tool_budget.down.sql ===
-- Revert 0010_run_tool_budget.

ALTER TABLE agent.runs
  DROP COLUMN IF EXISTS max_tool_calls;


-- === 0009_authority_and_rls_hardening.down.sql ===
-- Revert 0009_authority_and_rls_hardening back to 0007/0008 baseline.

DROP POLICY IF EXISTS browser_session_ops_scope ON agent.browser_sessions;

DROP POLICY IF EXISTS dev_cycles_ops_scope ON agent.dev_cycles;
DROP POLICY IF EXISTS dev_cycles_api_scope ON agent.dev_cycles;
CREATE POLICY dev_cycles_api_scope ON agent.dev_cycles TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS dev_diff_claims_ops_scope ON agent.dev_diff_claims;
DROP POLICY IF EXISTS dev_diff_claims_api_scope ON agent.dev_diff_claims;
CREATE POLICY dev_diff_claims_api_scope ON agent.dev_diff_claims TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS preview_leases_ops_scope ON agent.preview_leases;
DROP POLICY IF EXISTS preview_leases_api_scope ON agent.preview_leases;
CREATE POLICY preview_leases_api_scope ON agent.preview_leases TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS automation_campaigns_ops_scope ON agent.automation_campaigns;
DROP POLICY IF EXISTS automation_campaigns_api_scope ON agent.automation_campaigns;
CREATE POLICY automation_campaigns_api_scope ON agent.automation_campaigns TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS automation_watches_ops_scope ON agent.automation_watches;
DROP POLICY IF EXISTS automation_watches_api_scope ON agent.automation_watches;
CREATE POLICY automation_watches_api_scope ON agent.automation_watches TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS automation_watch_slots_ops_scope ON agent.automation_watch_slots;
DROP POLICY IF EXISTS automation_watch_slots_api_scope ON agent.automation_watch_slots;
CREATE POLICY automation_watch_slots_api_scope ON agent.automation_watch_slots TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP FUNCTION IF EXISTS agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text);
DROP FUNCTION IF EXISTS agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text);
DROP FUNCTION IF EXISTS agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text, text);
DROP FUNCTION IF EXISTS agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text);

CREATE FUNCTION agent.browser_session_register(
  p_tenant uuid, p_session uuid, p_owner uuid, p_task uuid, p_run uuid, p_goal bigint, p_lease bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT EXISTS (
    SELECT 1 FROM agent.tasks t JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.id = p_run
     WHERE t.tenant_id = p_tenant AND t.id = p_task AND t.owner_user_id = p_owner
       AND t.goal_revision = p_goal AND t.active_run_id = p_run AND r.task_id = t.id
       AND r.lease_epoch = p_lease AND r.restore_incarnation = v_incarnation
       AND NOT r.cancel_requested AND NOT r.pause_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
  ) THEN RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation'; END IF;
  INSERT INTO agent.browser_sessions(tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state, generation, restore_incarnation)
  VALUES (p_tenant, p_session, p_owner, p_task, p_run, p_goal, p_lease, 'AGENT', 'ACTIVE', 1, v_incarnation);
END $$;

CREATE FUNCTION agent.browser_session_check(
  p_tenant uuid, p_session uuid, p_owner uuid, p_task uuid, p_run uuid, p_goal bigint, p_lease bigint, p_mode text DEFAULT 'AGENT'
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM agent.browser_sessions s JOIN agent.tasks t ON t.tenant_id = s.tenant_id AND t.id = s.task_id
      JOIN agent.runs r ON r.tenant_id = s.tenant_id AND r.id = s.run_id JOIN agent.schema_control sc ON sc.singleton
     WHERE s.tenant_id = p_tenant AND s.id = p_session AND s.owner_user_id = p_owner AND s.task_id = p_task
       AND s.run_id = p_run AND s.goal_revision = p_goal AND s.lease_epoch = p_lease AND s.mode = p_mode
       AND s.closed_at IS NULL AND s.state <> 'CLOSED' AND s.restore_incarnation = sc.restore_incarnation
       AND t.owner_user_id = p_owner AND t.goal_revision = p_goal AND r.restore_incarnation = sc.restore_incarnation
       AND NOT r.cancel_requested AND NOT r.pause_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
  ) THEN RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation'; END IF;
END $$;

CREATE FUNCTION agent.browser_session_advance(
  p_tenant uuid, p_session uuid, p_owner uuid, p_task uuid, p_old_run uuid, p_old_goal bigint, p_old_lease bigint,
  p_new_run uuid, p_new_goal bigint, p_new_lease bigint, p_mode text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE v_rows integer; v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  UPDATE agent.browser_sessions s SET run_id = p_new_run, goal_revision = p_new_goal, lease_epoch = p_new_lease, mode = p_mode, updated_at = now()
    FROM agent.tasks t, agent.runs r
   WHERE s.tenant_id = p_tenant AND s.id = p_session AND s.owner_user_id = p_owner AND s.task_id = p_task
     AND s.run_id = p_old_run AND s.goal_revision = p_old_goal AND s.lease_epoch = p_old_lease AND s.mode = 'AGENT'
     AND s.closed_at IS NULL AND s.state <> 'CLOSED' AND s.restore_incarnation = v_incarnation
     AND t.tenant_id = p_tenant AND t.id = p_task AND t.owner_user_id = p_owner AND t.goal_revision = p_new_goal
     AND r.tenant_id = p_tenant AND r.id = p_new_run AND r.task_id = p_task AND r.restore_incarnation = v_incarnation
     AND agent.scope_active(p_tenant, p_owner, t.workspace_id);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation'; END IF;
END $$;

CREATE FUNCTION agent.browser_session_revoke(
  p_tenant uuid, p_session uuid, p_owner uuid, p_task uuid, p_run uuid, p_goal bigint, p_lease bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE v_rows integer;
BEGIN
  UPDATE agent.browser_sessions s SET state = 'CLOSED', closed_at = now(), updated_at = now()
   WHERE s.tenant_id = p_tenant AND s.id = p_session AND s.owner_user_id = p_owner AND s.task_id = p_task
     AND s.run_id = p_run AND s.goal_revision = p_goal AND s.lease_epoch = p_lease AND s.closed_at IS NULL;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation'; END IF;
END $$;

REVOKE ALL ON FUNCTION agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint) TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text) TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text) TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint) TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;

ALTER TABLE agent.browser_sessions DROP COLUMN IF EXISTS worker_ref;


-- === 0008_dev_and_automation.down.sql ===
DROP TABLE IF EXISTS agent.automation_watch_slots;
DROP TABLE IF EXISTS agent.automation_watches;
DROP TABLE IF EXISTS agent.automation_campaigns;
DROP INDEX IF EXISTS agent.preview_leases_scope;
DROP TABLE IF EXISTS agent.preview_leases;
DROP TABLE IF EXISTS agent.dev_diff_claims;
DROP INDEX IF EXISTS agent.dev_cycles_scope;
DROP TABLE IF EXISTS agent.dev_cycles;


-- === 0007_browser_sessions.down.sql ===
DROP FUNCTION IF EXISTS agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint);
DROP FUNCTION IF EXISTS agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text);
DROP FUNCTION IF EXISTS agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text);
DROP FUNCTION IF EXISTS agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint);
DROP INDEX IF EXISTS agent.browser_sessions_scope;
DROP TABLE IF EXISTS agent.browser_sessions;


-- === 0006_step4_context_memory.down.sql ===
DROP FUNCTION IF EXISTS agent.gc_orphan_context_artifacts(interval);
DROP FUNCTION IF EXISTS agent.gc_expired_context_artifacts();
DROP FUNCTION IF EXISTS agent.memory_tombstone_coverage_read(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.memory_consent_lock(uuid, uuid, uuid, uuid, bigint, text, text);
DROP FUNCTION IF EXISTS agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.memory_consent_ok(uuid, uuid, uuid, uuid, bigint, text, text);
DROP FUNCTION IF EXISTS agent.context_dispatch_unresolved(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.context_policy(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.context_dispatch_finish(uuid, uuid, uuid, uuid, bigint, text, bigint, uuid, text);
DROP FUNCTION IF EXISTS agent.context_dispatch_record(uuid, uuid, uuid, uuid, bigint, text, bigint, uuid);
DROP FUNCTION IF EXISTS agent.memory_source_usable(uuid, uuid, uuid, uuid, bigint, text, uuid);
DROP FUNCTION IF EXISTS agent.memory_row(uuid, uuid, uuid, uuid, bigint, text, uuid);
DROP FUNCTION IF EXISTS agent.memory_row_current(uuid, uuid, uuid, uuid, bigint, text, uuid, bigint, text, bigint);
DROP FUNCTION IF EXISTS agent.memory_live_rows(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.memory_epoch_lock(uuid, uuid, uuid, uuid, bigint, text, bigint);
DROP FUNCTION IF EXISTS agent.memory_epoch(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.memory_artifact_ok(uuid, uuid);
DROP FUNCTION IF EXISTS agent.memory_restore_ready(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.context_artifact_revoke(uuid, uuid, uuid, uuid, bigint, text, uuid);
DROP FUNCTION IF EXISTS agent.context_artifact_live(uuid, uuid, uuid, uuid, bigint, text, uuid);
DROP FUNCTION IF EXISTS agent.context_artifact_present(uuid, uuid, uuid, uuid, bigint, text, uuid, text, text);
DROP FUNCTION IF EXISTS agent.context_artifact_fetch(uuid, uuid, uuid, uuid, bigint, text, uuid, text);
DROP FUNCTION IF EXISTS agent.context_artifact_put_user(uuid, uuid, uuid, uuid, uuid, text, text, integer, bytea, bytea, timestamptz, text);
DROP FUNCTION IF EXISTS agent.context_artifact_put(uuid, uuid, uuid, uuid, bigint, text, uuid, text, text, integer, bytea, bytea, timestamptz, text);
DROP FUNCTION IF EXISTS agent.memory_artifact_usable(uuid, uuid, uuid, uuid);

DROP TRIGGER IF EXISTS memory_consent_revision_append_only ON agent.memory_consent_revisions;
DROP TABLE IF EXISTS agent.memory_consent_revisions;
DROP TABLE IF EXISTS agent.task_context_policies;
DROP TABLE IF EXISTS agent.memory_consents;

DROP TRIGGER IF EXISTS context_dispatch_guard ON agent.context_dispatches;
DROP FUNCTION IF EXISTS agent.guard_context_dispatch();
DROP INDEX IF EXISTS agent.context_dispatch_unresolved_run;
DROP TABLE IF EXISTS agent.context_dispatches;

DROP TABLE IF EXISTS agent.memory_tombstone_coverage;
DROP TABLE IF EXISTS agent.memory_tombstone_watermarks;
DROP TABLE IF EXISTS agent.memory_restore_state;

DROP TRIGGER IF EXISTS memory_revision_append_only ON agent.memory_record_revisions;
DROP TABLE IF EXISTS agent.memory_record_revisions;
DROP TRIGGER IF EXISTS memory_record_guard ON agent.memory_records;
DROP FUNCTION IF EXISTS agent.guard_memory_record();
DROP TABLE IF EXISTS agent.memory_records;
DROP TRIGGER IF EXISTS memory_epoch_guard ON agent.memory_scope_epochs;
DROP FUNCTION IF EXISTS agent.guard_memory_epoch();
DROP TABLE IF EXISTS agent.memory_scope_epochs;

DROP TABLE IF EXISTS agent.context_artifacts;
DROP FUNCTION IF EXISTS agent.context_claim_valid(uuid, uuid, uuid, uuid, bigint, text);
DROP FUNCTION IF EXISTS agent.scope_active(uuid, uuid, uuid);


-- === 0005_roles_grants_rls.down.sql ===
-- Roles are cluster-wide and may be shared by other databases: they are not dropped, only their grants here.
DROP FUNCTION agent.gc_terminal_runs(interval);
DROP FUNCTION agent.resolve_api_token(text);
DO $$
DECLARE t text;
BEGIN
  FOR t IN SELECT tablename FROM pg_policies WHERE schemaname = 'agent' GROUP BY tablename LOOP
    EXECUTE format('DROP POLICY IF EXISTS api_tenant ON agent.%I', t);
    EXECUTE format('DROP POLICY IF EXISTS service_all ON agent.%I', t);
    EXECUTE format('ALTER TABLE agent.%I DISABLE ROW LEVEL SECURITY', t);
  END LOOP;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA agent, queue, lg_checkpoint FROM aiagent_api, aiagent_runtime, aiagent_checkpointer,
  aiagent_model_gateway, aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops;
REVOKE ALL ON SCHEMA agent, queue, lg_checkpoint FROM aiagent_api, aiagent_runtime, aiagent_checkpointer,
  aiagent_model_gateway, aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops;
REVOKE ALL ON FUNCTION lg_checkpoint.gc(interval) FROM aiagent_ops;


-- === 0004_sentinel_egress.down.sql ===
DROP TABLE agent.egress_receipts;
DROP TABLE agent.egress_permits;


-- === 0003_framework_checkpoint.down.sql ===
DROP SCHEMA lg_checkpoint CASCADE;


-- === 0002_queue_scheduler.down.sql ===
ALTER TABLE agent.tasks DROP CONSTRAINT task_schedule_fk;
DROP TABLE agent.schedule_occurrences;
DROP TABLE agent.schedules;
DROP SCHEMA queue CASCADE;


-- === 0001_core.down.sql ===
-- Down for 0001 (development/test only; production is forward-only expand/contract).
DROP SCHEMA agent CASCADE;
