-- 0005_cross_chat_context_and_memory.up.sql
-- Removes fixed 20-message/16k-char history cap via per-channel/thread rolling compaction
-- snapshots and adds cross-chat direct reference persistence + indirect recall chunk index.

-- 1. Cross-chat indirect recall scope per personal chat or Space
ALTER TABLE agent.ui_spaces
  ADD COLUMN IF NOT EXISTS cross_chat_recall_scope text NOT NULL DEFAULT 'workspace'
    CHECK (cross_chat_recall_scope IN ('off', 'space', 'workspace'));

-- 2. Direct cross-chat references attached to a user message
ALTER TABLE agent.ui_messages
  ADD COLUMN IF NOT EXISTS referenced_channel_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS referenced_message_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb;

-- 3. Per-channel / per-thread rolling compaction snapshots
CREATE TABLE IF NOT EXISTS agent.ui_channel_compactions (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  space_id uuid NOT NULL REFERENCES agent.ui_spaces(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL REFERENCES agent.ui_channels(id) ON DELETE CASCADE,
  thread_id uuid REFERENCES agent.ui_threads(id) ON DELETE CASCADE,
  summary_text text NOT NULL,
  covered_message_count integer NOT NULL DEFAULT 0 CHECK (covered_message_count >= 0),
  last_covered_message_id uuid,
  last_covered_created_at timestamptz,
  token_estimate integer NOT NULL DEFAULT 0 CHECK (token_estimate >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS ui_channel_compactions_scope_uniq_idx
  ON agent.ui_channel_compactions (
    tenant_id,
    owner_user_id,
    workspace_id,
    channel_id,
    COALESCE(thread_id, '00000000-0000-0000-0000-000000000000'::uuid)
  );

CREATE INDEX IF NOT EXISTS ui_channel_compactions_owner_idx
  ON agent.ui_channel_compactions (tenant_id, owner_user_id, workspace_id, updated_at DESC);

-- 4. Cross-chat indirect recall memory chunks (hybrid FTS + optional pgvector + recency)
CREATE TABLE IF NOT EXISTS agent.ui_chat_memory_chunks (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  space_id uuid NOT NULL REFERENCES agent.ui_spaces(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL REFERENCES agent.ui_channels(id) ON DELETE CASCADE,
  thread_id uuid REFERENCES agent.ui_threads(id) ON DELETE CASCADE,
  source_message_id uuid NOT NULL REFERENCES agent.ui_messages(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('user', 'assistant')),
  chunk_text text NOT NULL,
  content_digest text NOT NULL,
  embedding_model_version text,
  vector_dims integer CHECK (vector_dims IS NULL OR vector_dims > 0),
  embedding_json jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS ui_chat_memory_chunks_msg_uniq_idx
  ON agent.ui_chat_memory_chunks (tenant_id, source_message_id);

CREATE INDEX IF NOT EXISTS ui_chat_memory_chunks_scope_idx
  ON agent.ui_chat_memory_chunks (tenant_id, owner_user_id, workspace_id, space_id, channel_id, created_at DESC);

CREATE INDEX IF NOT EXISTS ui_chat_memory_chunks_fts_idx
  ON agent.ui_chat_memory_chunks USING GIN (to_tsvector('simple', chunk_text));

DO $$
BEGIN
  IF agent.pgvector_available() THEN
    EXECUTE 'ALTER TABLE agent.ui_chat_memory_chunks ADD COLUMN IF NOT EXISTS embedding_vector vector';
  END IF;
END $$;

-- One-time idempotent backfill so pre-migration finalized messages remain searchable/recallable
INSERT INTO agent.ui_chat_memory_chunks (
  id,
  tenant_id,
  owner_user_id,
  workspace_id,
  space_id,
  channel_id,
  thread_id,
  source_message_id,
  role,
  chunk_text,
  content_digest,
  created_at,
  updated_at
)
SELECT
  gen_random_uuid(),
  m.tenant_id,
  m.owner_user_id,
  m.workspace_id,
  m.space_id,
  m.channel_id,
  m.thread_id,
  m.id,
  m.role,
  left(btrim(m.content), 2400),
  encode(sha256(convert_to(left(btrim(m.content), 2400), 'UTF8')), 'hex'),
  m.created_at,
  m.created_at
FROM agent.ui_messages m
WHERE m.role IN ('user', 'assistant')
  AND m.delivery_status = 'final'
  AND length(btrim(m.content)) > 0
ON CONFLICT (tenant_id, source_message_id) DO NOTHING;

-- 5. RLS and role grants for new tables (owner_user_id + tenant_id isolation enforced on all roles)
REVOKE ALL ON agent.ui_channel_compactions, agent.ui_chat_memory_chunks FROM PUBLIC;

ALTER TABLE agent.ui_channel_compactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.ui_channel_compactions FORCE ROW LEVEL SECURITY;

ALTER TABLE agent.ui_chat_memory_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.ui_chat_memory_chunks FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ui_channel_compactions_api_isolation ON agent.ui_channel_compactions;
CREATE POLICY ui_channel_compactions_api_isolation ON agent.ui_channel_compactions
  TO aiagent_api
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  );

DROP POLICY IF EXISTS ui_channel_compactions_runtime_rw ON agent.ui_channel_compactions;
CREATE POLICY ui_channel_compactions_runtime_rw ON agent.ui_channel_compactions
  TO aiagent_runtime
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  );

DROP POLICY IF EXISTS ui_channel_compactions_ops_read ON agent.ui_channel_compactions;
CREATE POLICY ui_channel_compactions_ops_read ON agent.ui_channel_compactions
  FOR SELECT TO aiagent_ops
  USING (true);

DROP POLICY IF EXISTS ui_chat_memory_chunks_api_isolation ON agent.ui_chat_memory_chunks;
CREATE POLICY ui_chat_memory_chunks_api_isolation ON agent.ui_chat_memory_chunks
  TO aiagent_api
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  );

DROP POLICY IF EXISTS ui_chat_memory_chunks_runtime_rw ON agent.ui_chat_memory_chunks;
CREATE POLICY ui_chat_memory_chunks_runtime_rw ON agent.ui_chat_memory_chunks
  TO aiagent_runtime
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  );

DROP POLICY IF EXISTS ui_chat_memory_chunks_tool_gateway_select ON agent.ui_chat_memory_chunks;
CREATE POLICY ui_chat_memory_chunks_tool_gateway_select ON agent.ui_chat_memory_chunks
  FOR SELECT TO aiagent_tool_gateway
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
  );

DROP POLICY IF EXISTS ui_chat_memory_chunks_ops_read ON agent.ui_chat_memory_chunks;
CREATE POLICY ui_chat_memory_chunks_ops_read ON agent.ui_chat_memory_chunks
  FOR SELECT TO aiagent_ops
  USING (true);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.ui_channel_compactions, agent.ui_chat_memory_chunks TO aiagent_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.ui_channel_compactions, agent.ui_chat_memory_chunks TO aiagent_runtime;
GRANT SELECT ON agent.ui_chat_memory_chunks TO aiagent_tool_gateway;
GRANT SELECT ON agent.ui_channel_compactions, agent.ui_chat_memory_chunks TO aiagent_ops;

-- 6. Read-only grants & owner-scoped RLS policies on ui_spaces / ui_channels / ui_threads
GRANT SELECT ON agent.ui_spaces, agent.ui_channels, agent.ui_threads TO aiagent_runtime;
GRANT SELECT ON agent.ui_spaces, agent.ui_channels, agent.ui_threads TO aiagent_tool_gateway;

DO $$
DECLARE
  tbl text;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['ui_spaces', 'ui_channels', 'ui_threads'] LOOP
    EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_runtime_select', tbl);
    EXECUTE format(
      'CREATE POLICY %I ON agent.%I FOR SELECT TO aiagent_runtime USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)',
      tbl || '_runtime_select',
      tbl
    );
    EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_tool_gateway_select', tbl);
    EXECUTE format(
      'CREATE POLICY %I ON agent.%I FOR SELECT TO aiagent_tool_gateway USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)',
      tbl || '_tool_gateway_select',
      tbl
    );
  END LOOP;
END $$;
