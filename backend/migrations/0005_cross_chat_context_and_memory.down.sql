-- 0005_cross_chat_context_and_memory.down.sql

DO $$
DECLARE
  tbl text;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['ui_spaces', 'ui_channels', 'ui_threads'] LOOP
    EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_runtime_select', tbl);
    EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_tool_gateway_select', tbl);
  END LOOP;
END $$;

REVOKE SELECT ON agent.ui_spaces, agent.ui_channels, agent.ui_threads FROM aiagent_runtime;
REVOKE SELECT ON agent.ui_spaces, agent.ui_channels, agent.ui_threads FROM aiagent_tool_gateway;

DROP TABLE IF EXISTS agent.ui_chat_memory_chunks;
DROP TABLE IF EXISTS agent.ui_channel_compactions;

ALTER TABLE agent.ui_messages
  DROP COLUMN IF EXISTS referenced_message_ids_json,
  DROP COLUMN IF EXISTS referenced_channel_ids_json;

ALTER TABLE agent.ui_spaces
  DROP COLUMN IF EXISTS cross_chat_recall_scope;
