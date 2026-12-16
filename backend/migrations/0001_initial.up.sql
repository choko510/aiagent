-- 0001_initial.up.sql: squashed baseline schema (consolidated from 0001..0080)


-- === 0001_core.up.sql ===
-- 0001_core: canonical control-plane tables (CHAT_10 10-01 §5.2 physical v1, STEP 3 subset).
-- Applied by aiagent_core.migrate in ONE transaction together with its schema_migrations row (checksum bound by the
-- runner). Out of scope for this migration (follow-up migrations, owners not yet agreed): conversations/threads/
-- messages, artifacts/evidence, browser sessions, watches/observations/notifications, memory.
CREATE SCHEMA agent;

CREATE TABLE agent.schema_control (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  schema_version integer NOT NULL CHECK (schema_version >= 0),
  min_compatible_reader integer NOT NULL CHECK (min_compatible_reader >= 0),
  min_compatible_writer integer NOT NULL CHECK (min_compatible_writer >= 0),
  -- Restore generation (backup-upgrade-and-recovery): bumped by the operator after PITR/failover. Claims, queue
  -- pointers and gateway admissions carry it; anything minted under an older incarnation is refused.
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation BETWEEN 1 AND 9223372036854775807),
  dispatch_paused boolean NOT NULL DEFAULT false,
  changed_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO agent.schema_control(singleton, schema_version, min_compatible_reader, min_compatible_writer)
VALUES (true, 0, 0, 0);

-- ---------------------------------------------------------------- identity / scope (CHAT_09 owns policy)
CREATE TABLE agent.tenants (
  id uuid PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE TABLE agent.users (
  id uuid PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE TABLE agent.tenant_memberships (
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id),
  user_id uuid NOT NULL REFERENCES agent.users(id),
  role_code text NOT NULL DEFAULT 'member' CHECK (role_code IN ('member', 'admin')),
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz,
  PRIMARY KEY (tenant_id, user_id)
);
-- Workspace = physical scope inside a tenant (R2-05). Owned by one member.
CREATE TABLE agent.workspaces (
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id),
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id)
);
-- API bearer credentials: only the SHA-256 of the token is stored.
CREATE TABLE agent.api_credentials (
  token_sha256 char(64) PRIMARY KEY CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  FOREIGN KEY (tenant_id, workspace_id, user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);

-- ---------------------------------------------------------------- Task / Goal / Run (CHAT_01/02)
CREATE TABLE agent.tasks (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  parent_task_id uuid,
  retry_of_task_id uuid,
  created_from_schedule_id uuid,
  trigger_key text,
  profile_code text NOT NULL DEFAULT 'default' CHECK (profile_code ~ '^[a-z][a-z0-9_-]{0,63}$'),
  goal_revision bigint NOT NULL DEFAULT 1 CHECK (goal_revision BETWEEN 1 AND 9223372036854775807),
  active_run_id uuid,
  status_code text NOT NULL CHECK (status_code IN ('QUEUED','RUNNING','WAITING_INPUT','PAUSED','WAITING_RECONCILIATION',
    'CANCELLING','SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')),
  canonical_schema_version integer NOT NULL DEFAULT 1 CHECK (canonical_schema_version > 0),
  deadline_at timestamptz,
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version BETWEEN 1 AND 9223372036854775807),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, parent_task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, retry_of_task_id) REFERENCES agent.tasks(tenant_id, id),
  CHECK (retry_of_task_id IS NULL OR retry_of_task_id <> id),
  CHECK (parent_task_id IS NULL OR parent_task_id <> id)
);
CREATE INDEX tasks_by_owner ON agent.tasks (tenant_id, owner_user_id, created_at DESC);
CREATE INDEX tasks_by_status ON agent.tasks (tenant_id, status_code, updated_at DESC);
CREATE UNIQUE INDEX task_trigger_once ON agent.tasks (tenant_id, created_from_schedule_id, trigger_key)
  WHERE created_from_schedule_id IS NOT NULL AND trigger_key IS NOT NULL;

CREATE TABLE agent.task_goal_revisions (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9223372036854775807),
  goal_text text NOT NULL CHECK (length(goal_text) BETWEEN 1 AND 20000),
  goal_sha256 char(64) NOT NULL CHECK (goal_sha256 ~ '^[0-9a-f]{64}$'),
  created_by_user_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id, revision),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id)
);
ALTER TABLE agent.tasks ADD CONSTRAINT tasks_current_goal_fk FOREIGN KEY (tenant_id, id, goal_revision)
  REFERENCES agent.task_goal_revisions(tenant_id, task_id, revision) DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE agent.runs (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  attempt_no integer NOT NULL CHECK (attempt_no BETWEEN 1 AND 1000000),
  input_goal_revision bigint NOT NULL CHECK (input_goal_revision BETWEEN 1 AND 9223372036854775807),
  lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch BETWEEN 0 AND 9223372036854775807),
  lease_owner_ref text,
  lease_expires_at timestamptz,
  heartbeat_at timestamptz,
  status_code text NOT NULL CHECK (status_code IN ('CREATED','CLAIMED','RUNNING','WAITING_APPROVAL','WAITING_INPUT',
    'PAUSED','WAITING_RECONCILIATION','CANCELLING','SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED',
    'BUDGET_EXHAUSTED')),
  cancel_requested boolean NOT NULL DEFAULT false,
  pause_requested boolean NOT NULL DEFAULT false,
  state_schema_version integer NOT NULL DEFAULT 1 CHECK (state_schema_version > 0),
  -- Checkpoint HEAD: revision counter + pointer to the newest immutable entry (CAS under row lock).
  head_revision bigint NOT NULL DEFAULT 0 CHECK (head_revision BETWEEN 0 AND 9223372036854775807),
  current_checkpoint_id uuid,
  -- Derived cache pointer (LangGraph thread id). Never authoritative; discarded on mismatch.
  framework_ref text CHECK (framework_ref IS NULL OR length(framework_ref) <= 200),
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  -- Model policy / budget (Model Router 02-09, Budget 02-10; PROVISIONAL physical columns).
  allowed_models text[] NOT NULL DEFAULT '{}',
  token_budget bigint NOT NULL DEFAULT 200000 CHECK (token_budget >= 0),
  tokens_reserved bigint NOT NULL DEFAULT 0 CHECK (tokens_reserved >= 0),
  tokens_used bigint NOT NULL DEFAULT 0 CHECK (tokens_used >= 0),
  max_model_calls integer NOT NULL DEFAULT 64 CHECK (max_model_calls > 0),
  model_calls integer NOT NULL DEFAULT 0 CHECK (model_calls >= 0),
  result_text text,
  error_code text,
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version BETWEEN 1 AND 9223372036854775807),
  started_at timestamptz,
  ended_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, task_id, id),
  UNIQUE (tenant_id, task_id, attempt_no),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, input_goal_revision)
    REFERENCES agent.task_goal_revisions(tenant_id, task_id, revision)
);
ALTER TABLE agent.tasks ADD CONSTRAINT task_active_run_fk FOREIGN KEY (tenant_id, id, active_run_id)
  REFERENCES agent.runs(tenant_id, task_id, id) DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX runs_by_task ON agent.runs (tenant_id, task_id, attempt_no DESC);
CREATE INDEX runs_expired_lease ON agent.runs (lease_expires_at)
  WHERE status_code IN ('CLAIMED', 'RUNNING');

-- Append-only Checkpoint HEAD entries (canonical transcript). One row per immutable entry.
CREATE TABLE agent.run_checkpoints (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  checkpoint_revision bigint NOT NULL CHECK (checkpoint_revision BETWEEN 1 AND 9223372036854775807),
  stream text NOT NULL DEFAULT 'main' CHECK (stream ~ '^(main|summarize|subagent:[a-z0-9_-]{1,64})$'),
  entry_kind text NOT NULL CHECK (entry_kind IN ('user', 'assistant', 'tool', 'summary', 'system')),
  request_key text CHECK (request_key IS NULL OR request_key ~ '^[0-9a-f]{64}$|^seed-[0-9]+$'),
  tool_call_id text CHECK (tool_call_id IS NULL OR tool_call_id ~ '^[A-Za-z0-9_-]{1,128}$'),
  writer_ref text NOT NULL,
  writer_lease_epoch bigint NOT NULL CHECK (writer_lease_epoch BETWEEN 0 AND 9223372036854775807),
  applied_goal_revision bigint NOT NULL CHECK (applied_goal_revision BETWEEN 1 AND 9223372036854775807),
  checkpoint_schema_version integer NOT NULL DEFAULT 1 CHECK (checkpoint_schema_version > 0),
  checkpoint_json jsonb NOT NULL CHECK (jsonb_typeof(checkpoint_json) = 'object'),
  snapshot_sha256 char(64) NOT NULL CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, run_id, checkpoint_revision),
  UNIQUE (tenant_id, id, run_id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, task_id, applied_goal_revision)
    REFERENCES agent.task_goal_revisions(tenant_id, task_id, revision)
);
CREATE UNIQUE INDEX checkpoint_assistant_once ON agent.run_checkpoints (tenant_id, run_id, stream, request_key)
  WHERE entry_kind = 'assistant';
CREATE UNIQUE INDEX checkpoint_tool_once ON agent.run_checkpoints (tenant_id, run_id, tool_call_id)
  WHERE entry_kind = 'tool';
ALTER TABLE agent.runs ADD CONSTRAINT runs_checkpoint_head_fk
  FOREIGN KEY (tenant_id, current_checkpoint_id, id) REFERENCES agent.run_checkpoints(tenant_id, id, run_id)
  DEFERRABLE INITIALLY DEFERRED;

-- ---------------------------------------------------------------- Domain events (CHAT_01 01-02)
CREATE TABLE agent.event_aggregate_counters (
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id),
  aggregate_type text NOT NULL CHECK (aggregate_type IN ('task','run','watch','approval','tool','evidence','notification')),
  aggregate_id uuid NOT NULL,
  next_aggregate_sequence bigint NOT NULL DEFAULT 1 CHECK (next_aggregate_sequence BETWEEN 1 AND 9223372036854775807),
  PRIMARY KEY (tenant_id, aggregate_type, aggregate_id)
);
CREATE TABLE agent.tenant_event_counters (
  tenant_id uuid PRIMARY KEY REFERENCES agent.tenants(id),
  next_delivery_offset bigint NOT NULL DEFAULT 1 CHECK (next_delivery_offset BETWEEN 1 AND 9223372036854775807)
);
CREATE TABLE agent.domain_events (
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id),
  id uuid NOT NULL,
  aggregate_type text NOT NULL CHECK (aggregate_type IN ('task','run','watch','approval','tool','evidence','notification')),
  aggregate_id uuid NOT NULL,
  aggregate_sequence bigint NOT NULL CHECK (aggregate_sequence > 0),
  delivery_offset bigint NOT NULL CHECK (delivery_offset > 0),
  event_kind text NOT NULL CHECK (event_kind ~ '^[a-z]+\.[a-z_]+$'),
  schema_version text NOT NULL DEFAULT '1.0' CHECK (schema_version ~ '^[1-9][0-9]*[.][0-9]+$'),
  payload_schema_version text NOT NULL DEFAULT '1.0' CHECK (payload_schema_version ~ '^[1-9][0-9]*[.][0-9]+$'),
  payload_json jsonb NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
  actor_json jsonb NOT NULL CHECK (jsonb_typeof(actor_json) = 'object'),
  audience_code text NOT NULL CHECK (audience_code IN ('owner_private', 'operator_audit')),
  owner_user_id uuid,
  task_id uuid,
  run_id uuid,
  causation_event_id uuid,
  correlation_id text NOT NULL CHECK (length(correlation_id) BETWEEN 1 AND 256),
  trace_id text,
  occurred_at timestamptz NOT NULL,
  committed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, aggregate_type, aggregate_id, aggregate_sequence),
  UNIQUE (tenant_id, delivery_offset),
  FOREIGN KEY (tenant_id, aggregate_type, aggregate_id)
    REFERENCES agent.event_aggregate_counters(tenant_id, aggregate_type, aggregate_id),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, causation_event_id) REFERENCES agent.domain_events(tenant_id, id) DEFERRABLE INITIALLY DEFERRED,
  CHECK (run_id IS NULL OR task_id IS NOT NULL),
  CHECK (audience_code <> 'owner_private' OR owner_user_id IS NOT NULL)
);
CREATE INDEX domain_events_task_replay ON agent.domain_events (tenant_id, task_id, delivery_offset) WHERE task_id IS NOT NULL;
CREATE INDEX domain_events_aggregate ON agent.domain_events (tenant_id, aggregate_type, aggregate_id, aggregate_sequence DESC);

-- ---------------------------------------------------------------- Tool intent / approval / ledger (CHAT_03)
CREATE TABLE agent.tool_intents (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  tool_key text NOT NULL CHECK (tool_key ~ '^[a-z][a-z0-9_.]{0,63}$'),
  invocation_key text NOT NULL CHECK (length(invocation_key) BETWEEN 1 AND 128),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  request_schema_version integer NOT NULL DEFAULT 1 CHECK (request_schema_version > 0),
  safe_arguments_json jsonb NOT NULL CHECK (jsonb_typeof(safe_arguments_json) = 'object'),
  risk_class text NOT NULL CHECK (risk_class IN ('read', 'write_reversible', 'external_irreversible')),
  goal_revision bigint NOT NULL CHECK (goal_revision BETWEEN 1 AND 9223372036854775807),
  status_code text NOT NULL CHECK (status_code IN ('DONE','PENDING_APPROVAL','SENDING','CONFIRMED','DENIED','EXPIRED',
    'STALE_GOAL','REVOKED','CANCELLED','UNKNOWN','BUDGET_EXHAUSTED','FAILED')),
  stream text NOT NULL DEFAULT 'main',
  result_json jsonb,
  submissions integer NOT NULL DEFAULT 1 CHECK (submissions >= 1),
  policy_decision_ref text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version BETWEEN 1 AND 9223372036854775807),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, run_id, invocation_key),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, task_id, goal_revision) REFERENCES agent.task_goal_revisions(tenant_id, task_id, revision)
);
CREATE INDEX tool_intents_by_run ON agent.tool_intents (tenant_id, run_id, created_at DESC);
CREATE INDEX tool_intents_unknown ON agent.tool_intents (tenant_id, status_code) WHERE status_code IN ('UNKNOWN', 'SENDING');

CREATE TABLE agent.approval_records (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  tool_intent_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  tool_key text NOT NULL,
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  goal_revision bigint NOT NULL CHECK (goal_revision BETWEEN 1 AND 9223372036854775807),
  safe_summary text NOT NULL CHECK (length(safe_summary) <= 2000),
  decision_code text NOT NULL DEFAULT 'PENDING' CHECK (decision_code IN ('PENDING','APPROVED','REJECTED','REVOKED','EXPIRED')),
  decided_by_json jsonb,
  expires_at timestamptz NOT NULL,
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version BETWEEN 1 AND 9223372036854775807),
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, tool_intent_id),
  FOREIGN KEY (tenant_id, tool_intent_id) REFERENCES agent.tool_intents(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id)
);
CREATE INDEX approvals_pending ON agent.approval_records (tenant_id, run_id) WHERE decision_code = 'PENDING';

CREATE TABLE agent.tool_attempts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  tool_intent_id uuid NOT NULL,
  attempt_no integer NOT NULL CHECK (attempt_no > 0),
  fence_token bigint NOT NULL CHECK (fence_token BETWEEN 1 AND 9223372036854775807),
  worker_ref text NOT NULL,
  run_lease_epoch bigint NOT NULL CHECK (run_lease_epoch >= 0),
  status_code text NOT NULL CHECK (status_code IN ('SENDING', 'CONFIRMED', 'FAILED', 'UNKNOWN')),
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, tool_intent_id, attempt_no),
  UNIQUE (tenant_id, tool_intent_id, fence_token),
  FOREIGN KEY (tenant_id, tool_intent_id) REFERENCES agent.tool_intents(tenant_id, id)
);

CREATE TABLE agent.side_effect_records (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  tool_intent_id uuid NOT NULL,
  effect_key text NOT NULL CHECK (length(effect_key) BETWEEN 1 AND 200),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  outcome_code text NOT NULL CHECK (outcome_code IN ('SENDING','CONFIRMED','FAILED','UNKNOWN','RECONCILED_SENT',
    'RECONCILED_NOT_SENT')),
  attempt_fence bigint NOT NULL CHECK (attempt_fence BETWEEN 1 AND 9223372036854775807),
  external_receipt_ref text,
  egress_permit_ref text,
  last_checked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, effect_key),
  UNIQUE (tenant_id, tool_intent_id),
  FOREIGN KEY (tenant_id, tool_intent_id) REFERENCES agent.tool_intents(tenant_id, id)
);

-- ---------------------------------------------------------------- Model attempts / usage (02-09 / 10-04)
CREATE TABLE agent.model_attempts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  stream text NOT NULL,
  request_identity char(64) NOT NULL CHECK (request_identity ~ '^[0-9a-f]{64}$'),
  model_key text NOT NULL,
  provider_key text,
  run_lease_epoch bigint NOT NULL CHECK (run_lease_epoch >= 0),
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  admitted boolean NOT NULL,
  cached boolean NOT NULL DEFAULT false,
  reason_code text,
  status_code text NOT NULL CHECK (status_code IN ('DENIED','RESERVED','STREAMING','COMPLETED','FAILED','CANCELLED','REPLAYED')),
  tool_surface text[] NOT NULL DEFAULT '{}',
  tokens_reserved bigint NOT NULL DEFAULT 0 CHECK (tokens_reserved >= 0),
  input_tokens bigint CHECK (input_tokens >= 0),
  output_tokens bigint CHECK (output_tokens >= 0),
  usage_quality text NOT NULL DEFAULT 'UNKNOWN' CHECK (usage_quality IN ('MEASURED', 'ESTIMATED', 'UNKNOWN')),
  provider_attempts integer NOT NULL DEFAULT 0 CHECK (provider_attempts >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id)
);
CREATE INDEX model_attempts_by_run ON agent.model_attempts (tenant_id, run_id, created_at);

-- Provisional streamed answer text (public text only, after the Stream Privacy Gate). Never the committed answer.
CREATE TABLE agent.run_stream_chunks (
  tenant_id uuid NOT NULL,
  model_attempt_id uuid NOT NULL,
  run_id uuid NOT NULL,
  seq integer NOT NULL CHECK (seq >= 0),
  text_delta text NOT NULL CHECK (length(text_delta) <= 65536),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, model_attempt_id, seq),
  FOREIGN KEY (tenant_id, model_attempt_id) REFERENCES agent.model_attempts(tenant_id, id)
);

CREATE TABLE agent.cost_usage_records (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid,
  usage_key text NOT NULL,
  metering_kind_code text NOT NULL,
  usage_kind text NOT NULL CHECK (usage_kind IN ('MEASURED', 'ESTIMATED', 'UNKNOWN')),
  provider_key text,
  logical_call_id text,
  input_units bigint CHECK (input_units >= 0),
  output_units bigint CHECK (output_units >= 0),
  estimated_cost_micro_usd bigint CHECK (estimated_cost_micro_usd >= 0),
  measured_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, usage_key),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id)
);

-- ---------------------------------------------------------------- Outbox (10-02)
CREATE TABLE agent.outbox_messages (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  topic text NOT NULL CHECK (topic IN ('run', 'notification', 'sse')),
  dedupe_key text NOT NULL CHECK (length(dedupe_key) BETWEEN 1 AND 200),
  event_id uuid NOT NULL,
  payload_schema_version integer NOT NULL DEFAULT 1 CHECK (payload_schema_version > 0),
  safe_payload_json jsonb NOT NULL CHECK (jsonb_typeof(safe_payload_json) = 'object'),
  payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  dispatched_at timestamptz,
  dispatch_attempts integer NOT NULL DEFAULT 0 CHECK (dispatch_attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  relay_lease_epoch bigint NOT NULL DEFAULT 0 CHECK (relay_lease_epoch BETWEEN 0 AND 9223372036854775807),
  relay_owner_ref text,
  relay_lease_until timestamptz,
  last_error_code text,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, topic, dedupe_key),
  FOREIGN KEY (tenant_id, event_id) REFERENCES agent.domain_events(tenant_id, id)
);
CREATE INDEX outbox_ready ON agent.outbox_messages (next_attempt_at, id) WHERE dispatched_at IS NULL;

-- ---------------------------------------------------------------- API idempotency / audit
CREATE TABLE agent.api_idempotency (
  tenant_id uuid NOT NULL,
  actor_user_id uuid NOT NULL,
  operation_name text NOT NULL,
  operation_key text NOT NULL CHECK (length(operation_key) BETWEEN 8 AND 200),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  response_http_status integer,
  response_json jsonb,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, actor_user_id, operation_name, operation_key),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id)
);
CREATE INDEX api_idempotency_expiry ON agent.api_idempotency (expires_at);

CREATE TABLE agent.audit_records (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  subject_ref text,
  action_code text NOT NULL,
  target_type text NOT NULL,
  target_ref text,
  redacted_detail_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX audit_recent ON agent.audit_records (tenant_id, recorded_at DESC);

-- ---------------------------------------------------------------- immutability guards
-- Checkpoint HEAD entries and domain events are append-only. DELETE is allowed only inside the retention GC
-- function (session flag set by agent.gc_terminal_runs, which only the ops role may execute).
CREATE FUNCTION agent.forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('aiagent.retention_gc', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'aiagent: % on %.% is forbidden (append-only)', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER run_checkpoints_append_only BEFORE UPDATE OR DELETE ON agent.run_checkpoints
  FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation();
CREATE TRIGGER domain_events_append_only BEFORE UPDATE OR DELETE ON agent.domain_events
  FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation();
CREATE TRIGGER goal_revisions_append_only BEFORE UPDATE OR DELETE ON agent.task_goal_revisions
  FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation();

-- Terminal runs never change state again (01-03: terminal -> no transition). Enforced in the DB as well as in SQL.
CREATE FUNCTION agent.guard_terminal_run() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status_code IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')
     AND NEW.status_code IS DISTINCT FROM OLD.status_code THEN
    RAISE EXCEPTION 'aiagent: terminal run % cannot change state', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.lease_epoch < OLD.lease_epoch OR NEW.head_revision < OLD.head_revision THEN
    RAISE EXCEPTION 'aiagent: run fences are monotonic' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER runs_terminal_guard BEFORE UPDATE ON agent.runs
  FOR EACH ROW EXECUTE FUNCTION agent.guard_terminal_run();
CREATE FUNCTION agent.guard_terminal_task() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status_code IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')
     AND NEW.status_code IS DISTINCT FROM OLD.status_code THEN
    RAISE EXCEPTION 'aiagent: terminal task % cannot change state', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.goal_revision < OLD.goal_revision THEN
    RAISE EXCEPTION 'aiagent: goal revision is monotonic' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tasks_terminal_guard BEFORE UPDATE ON agent.tasks
  FOR EACH ROW EXECUTE FUNCTION agent.guard_terminal_task();


-- === 0002_queue_scheduler.up.sql ===
-- 0002_queue_scheduler: ADR-039 QueuePort (self-built PostgreSQL queue) and the Scheduler (07 scheduler spec).
-- The queue is transport only: payloads are opaque pointers (RunJobPointerV1); authority stays in agent.*.
CREATE SCHEMA queue;

CREATE TABLE queue.queues (
  name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_.]{0,63}$'),
  paused boolean NOT NULL DEFAULT false,
  max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 100),
  base_backoff_ms integer NOT NULL DEFAULT 2000 CHECK (base_backoff_ms > 0),
  max_backoff_ms integer NOT NULL DEFAULT 300000 CHECK (max_backoff_ms > 0),
  visibility_ms integer NOT NULL DEFAULT 30000 CHECK (visibility_ms >= 1000),
  per_tenant_active_limit integer NOT NULL DEFAULT 2 CHECK (per_tenant_active_limit > 0),
  global_active_limit integer NOT NULL DEFAULT 8 CHECK (global_active_limit > 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);
-- Queue names are a hardcoded allowlist: arbitrary queue names from payloads/HTML are rejected by the FK.
INSERT INTO queue.queues(name) VALUES ('run');

CREATE TABLE queue.jobs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  queue_name text NOT NULL REFERENCES queue.queues(name),
  tenant_id uuid NOT NULL,
  dedupe_key text NOT NULL CHECK (length(dedupe_key) BETWEEN 1 AND 200),
  payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object' AND pg_column_size(payload) <= 8192),
  payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'READY' CHECK (status IN ('READY', 'CLAIMED', 'DONE', 'DEAD', 'CANCELLED')),
  priority smallint NOT NULL DEFAULT 0,
  run_after timestamptz NOT NULL DEFAULT now(),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 100),
  -- Attempt fence: incremented on every claim; only the current attempt may heartbeat / ack / nack.
  attempt_fence bigint NOT NULL DEFAULT 0 CHECK (attempt_fence BETWEEN 0 AND 9223372036854775807),
  locked_by text,
  locked_until timestamptz,
  last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[A-Z0-9_]{1,64}$'),
  outcome_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  UNIQUE (queue_name, dedupe_key),
  CHECK ((status = 'CLAIMED') = (locked_until IS NOT NULL))
);
CREATE INDEX jobs_ready ON queue.jobs (queue_name, priority DESC, run_after, id) WHERE status = 'READY';
CREATE INDEX jobs_claimed ON queue.jobs (queue_name, locked_until) WHERE status = 'CLAIMED';
CREATE INDEX jobs_tenant_active ON queue.jobs (queue_name, tenant_id) WHERE status = 'CLAIMED';

CREATE TABLE queue.job_attempts (
  job_id bigint NOT NULL REFERENCES queue.jobs(id),
  attempt_fence bigint NOT NULL CHECK (attempt_fence >= 1),
  worker_ref text NOT NULL,
  claimed_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  outcome_code text,
  PRIMARY KEY (job_id, attempt_fence)
);

CREATE TABLE queue.dead_letters (
  job_id bigint PRIMARY KEY REFERENCES queue.jobs(id),
  queue_name text NOT NULL,
  tenant_id uuid NOT NULL,
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z0-9_]{1,64}$'),
  attempts integer NOT NULL,
  moved_at timestamptz NOT NULL DEFAULT now(),
  replayed_at timestamptz,
  replay_decision text
);

-- ---------------------------------------------------------------- Scheduler (CHAT_07). Schedule state is authority;
-- the occurrence row is the dedupe point (one Task per schedule slot, JQ-T07).
CREATE TABLE agent.schedules (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('one_shot', 'cron')),
  cron_expr text CHECK (cron_expr IS NULL OR length(cron_expr) BETWEEN 9 AND 120),
  timezone_id text NOT NULL CHECK (length(timezone_id) BETWEEN 1 AND 64),
  run_at timestamptz,
  goal_text text NOT NULL CHECK (length(goal_text) BETWEEN 1 AND 20000),
  profile_code text NOT NULL DEFAULT 'default',
  catchup_policy text NOT NULL DEFAULT 'latest' CHECK (catchup_policy IN ('skip', 'latest', 'all_bounded')),
  max_catchup integer NOT NULL DEFAULT 3 CHECK (max_catchup BETWEEN 1 AND 100),
  enabled boolean NOT NULL DEFAULT true,
  definition_revision bigint NOT NULL DEFAULT 1 CHECK (definition_revision BETWEEN 1 AND 9223372036854775807),
  next_fire_at timestamptz,
  last_slot_at timestamptz,
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version BETWEEN 1 AND 9223372036854775807),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  CHECK ((kind = 'cron') = (cron_expr IS NOT NULL)),
  CHECK ((kind = 'one_shot') = (run_at IS NOT NULL))
);
CREATE INDEX schedules_due ON agent.schedules (next_fire_at) WHERE enabled AND next_fire_at IS NOT NULL;
ALTER TABLE agent.tasks ADD CONSTRAINT task_schedule_fk FOREIGN KEY (tenant_id, created_from_schedule_id)
  REFERENCES agent.schedules(tenant_id, id);

CREATE TABLE agent.schedule_occurrences (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  schedule_id uuid NOT NULL,
  definition_revision bigint NOT NULL,
  slot_at timestamptz NOT NULL,
  task_id uuid NOT NULL,
  fired_at timestamptz NOT NULL DEFAULT now(),
  late_by_ms bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, schedule_id, slot_at),
  FOREIGN KEY (tenant_id, schedule_id) REFERENCES agent.schedules(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id)
);


-- === 0003_framework_checkpoint.up.sql ===
-- 0003_framework_checkpoint: dedicated schema for the LangGraph PostgreSQL checkpointer (derived cache, ADR-038).
-- DDL = langgraph-checkpoint-postgres 3.2.0 MIGRATIONS[0..9] (indexes created non-concurrently inside this TX).
-- The runtime never calls saver.setup(): its checkpointer login has DML only on this schema, no DDL anywhere.
-- A library upgrade that adds MIGRATIONS entries fails test_framework_migrations_pinned until a new migration exists.
CREATE SCHEMA lg_checkpoint;

CREATE TABLE lg_checkpoint.checkpoint_migrations (v integer PRIMARY KEY);
CREATE TABLE lg_checkpoint.checkpoints (
  thread_id text NOT NULL,
  checkpoint_ns text NOT NULL DEFAULT '',
  checkpoint_id text NOT NULL,
  parent_checkpoint_id text,
  type text,
  checkpoint jsonb NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
);
CREATE TABLE lg_checkpoint.checkpoint_blobs (
  thread_id text NOT NULL,
  checkpoint_ns text NOT NULL DEFAULT '',
  channel text NOT NULL,
  version text NOT NULL,
  type text NOT NULL,
  blob bytea,
  PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
);
CREATE TABLE lg_checkpoint.checkpoint_writes (
  thread_id text NOT NULL,
  checkpoint_ns text NOT NULL DEFAULT '',
  checkpoint_id text NOT NULL,
  task_id text NOT NULL,
  idx integer NOT NULL,
  channel text NOT NULL,
  type text,
  blob bytea NOT NULL,
  task_path text NOT NULL DEFAULT '',
  PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
);
CREATE INDEX checkpoints_thread_id_idx ON lg_checkpoint.checkpoints (thread_id);
CREATE INDEX checkpoint_blobs_thread_id_idx ON lg_checkpoint.checkpoint_blobs (thread_id);
CREATE INDEX checkpoint_writes_thread_id_idx ON lg_checkpoint.checkpoint_writes (thread_id);
INSERT INTO lg_checkpoint.checkpoint_migrations (v) SELECT generate_series(0, 9);

-- Retention / GC. Framework state of a run is garbage once the run is terminal (HEAD is canonical) or once its
-- thread is no longer the run's framework_ref (discarded derived cache). thread_id = '<run_id>:<nonce>'.
CREATE FUNCTION lg_checkpoint.gc(older_than interval) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, lg_checkpoint AS $$
DECLARE n integer := 0; m integer;
BEGIN
  CREATE TEMP TABLE IF NOT EXISTS _lg_gc(thread_id text PRIMARY KEY) ON COMMIT DROP;
  TRUNCATE _lg_gc;
  INSERT INTO _lg_gc
  SELECT DISTINCT c.thread_id FROM lg_checkpoint.checkpoints c
  LEFT JOIN agent.runs r ON r.id::text = split_part(c.thread_id, ':', 1)
  WHERE r.id IS NULL
     OR (r.framework_ref IS DISTINCT FROM c.thread_id AND r.updated_at < now() - older_than)
     OR (r.status_code IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')
         AND r.updated_at < now() - older_than);
  DELETE FROM lg_checkpoint.checkpoint_writes w USING _lg_gc g WHERE w.thread_id = g.thread_id;
  DELETE FROM lg_checkpoint.checkpoint_blobs b USING _lg_gc g WHERE b.thread_id = g.thread_id;
  DELETE FROM lg_checkpoint.checkpoints c USING _lg_gc g WHERE c.thread_id = g.thread_id;
  GET DIAGNOSTICS m = ROW_COUNT; n := n + m;
  RETURN n;
END $$;


-- === 0004_sentinel_egress.up.sql ===
-- 0004_sentinel_egress: Sentinel permits and egress transport receipts (09 sentinel-authority, network-egress-and-ssrf).
-- A permit binds ONE tool intent to ONE destination (scheme/host/port/method) for a short time. The Trusted Egress
-- re-checks the permit, the intent/approval/run state and the resolved address at send time and records a receipt.
CREATE TABLE agent.egress_permits (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  tool_intent_id uuid NOT NULL,
  run_id uuid NOT NULL,
  run_lease_epoch bigint NOT NULL CHECK (run_lease_epoch >= 1),
  scheme text NOT NULL CHECK (scheme IN ('https', 'http')),
  host text NOT NULL CHECK (host ~ '^[a-z0-9.-]{1,253}$'),
  port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  method text NOT NULL CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'CONNECT')),
  credential_recipient text,
  max_uses integer NOT NULL DEFAULT 1 CHECK (max_uses BETWEEN 1 AND 100),
  uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, tool_intent_id) REFERENCES agent.tool_intents(tenant_id, id),
  CHECK (uses <= max_uses)
);
CREATE INDEX egress_permits_by_intent ON agent.egress_permits (tenant_id, tool_intent_id);

CREATE TABLE agent.egress_receipts (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid,
  permit_id uuid,
  decision text NOT NULL CHECK (decision IN ('ALLOWED', 'DENIED')),
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z0-9_]{1,64}$'),
  host text,
  port integer,
  resolved_ip inet,
  bytes_up bigint,
  bytes_down bigint,
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX egress_receipts_recent ON agent.egress_receipts (recorded_at DESC);


-- === 0005_roles_grants_rls.up.sql ===
-- 0005_roles_grants_rls: least-privilege group roles per process and tenant Row Level Security for the API role.
-- Group roles are NOLOGIN; deploy bootstrap creates LOGIN users and grants exactly one group to each
-- (deploy/postgres/bootstrap-logins.sql). No role except the migration owner has DDL anywhere.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['aiagent_api','aiagent_runtime','aiagent_checkpointer','aiagent_model_gateway',
                           'aiagent_tool_gateway','aiagent_relay','aiagent_sentinel','aiagent_ops'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT NOCREATEDB NOCREATEROLE NOBYPASSRLS', r);
    END IF;
  END LOOP;
END $$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA agent, queue, lg_checkpoint FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agent, lg_checkpoint FROM PUBLIC;

GRANT USAGE ON SCHEMA agent TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway,
  aiagent_relay, aiagent_sentinel, aiagent_ops;
GRANT USAGE ON SCHEMA queue TO aiagent_runtime, aiagent_relay, aiagent_ops;
GRANT USAGE ON SCHEMA lg_checkpoint TO aiagent_checkpointer, aiagent_ops;

-- Shared reads needed by every control-plane service.
GRANT SELECT ON agent.schema_control, agent.tenants, agent.users, agent.tenant_memberships, agent.workspaces
  TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops;

-- Event + Outbox writers (domain mutation, event and outbox in ONE transaction).
GRANT SELECT, INSERT, UPDATE ON agent.event_aggregate_counters, agent.tenant_event_counters
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_relay;
GRANT SELECT, INSERT ON agent.domain_events TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_relay;
GRANT SELECT, INSERT ON agent.outbox_messages TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_relay;

-- API: user commands. Tenant isolation by RLS (below) + owner checks in SQL.
GRANT SELECT, INSERT ON agent.tasks, agent.runs TO aiagent_api;
GRANT SELECT, INSERT, UPDATE ON agent.api_idempotency, agent.schedules TO aiagent_api;
-- Column grants: user commands change state/goal/control flags only, never budget, model policy or fences.
GRANT UPDATE (status_code, goal_revision, active_run_id, record_version, updated_at) ON agent.tasks TO aiagent_api;
GRANT UPDATE (status_code, cancel_requested, pause_requested, ended_at, head_revision, current_checkpoint_id,
  record_version, updated_at) ON agent.runs TO aiagent_api;
GRANT SELECT, INSERT ON agent.task_goal_revisions, agent.run_checkpoints, agent.audit_records TO aiagent_api;
GRANT SELECT, UPDATE ON agent.approval_records TO aiagent_api;
GRANT SELECT ON agent.tool_intents, agent.side_effect_records, agent.model_attempts, agent.run_stream_chunks,
  agent.schedule_occurrences TO aiagent_api;

-- Runtime worker: claims/state, reads HEAD; never writes HEAD, ledger, approvals or framework schema.
GRANT SELECT ON agent.tasks, agent.task_goal_revisions, agent.run_checkpoints, agent.tool_intents,
  agent.approval_records TO aiagent_runtime;
GRANT SELECT ON agent.runs TO aiagent_runtime;
-- Column grants: the worker owns lease/state/derived-cache pointer; it can NOT touch budget, model policy, HEAD
-- pointers or restore generation (those belong to the gateways / operator).
-- The runtime may revoke a run's authority on membership/workspace disablement.
-- It MUST NOT gain UPDATE on the owner approval decision or Tool Effect Ledger.
GRANT UPDATE (status_code, cancel_requested, lease_epoch, lease_owner_ref, lease_expires_at, heartbeat_at,
  started_at, ended_at, framework_ref, result_text, error_code, record_version, updated_at)
  ON agent.runs TO aiagent_runtime;
GRANT UPDATE (status_code, active_run_id, record_version, updated_at) ON agent.tasks TO aiagent_runtime;
GRANT SELECT, UPDATE ON queue.jobs TO aiagent_runtime;
GRANT SELECT ON queue.queues TO aiagent_runtime;
GRANT SELECT, INSERT, UPDATE ON queue.job_attempts TO aiagent_runtime;
GRANT SELECT, INSERT, UPDATE ON queue.dead_letters TO aiagent_runtime;

-- Framework checkpointer login (LangGraph AsyncPostgresSaver): DML on its own schema only.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA lg_checkpoint TO aiagent_checkpointer;
REVOKE INSERT, UPDATE, DELETE ON lg_checkpoint.checkpoint_migrations FROM aiagent_checkpointer;

-- Model Gateway: admission reads, HEAD append for model answers/summaries, budget columns, attempts/usage.
GRANT SELECT ON agent.tasks, agent.task_goal_revisions, agent.runs, agent.run_checkpoints TO aiagent_model_gateway;
GRANT UPDATE (head_revision, current_checkpoint_id, tokens_reserved, tokens_used, model_calls, updated_at)
  ON agent.runs TO aiagent_model_gateway;
GRANT INSERT ON agent.run_checkpoints, agent.run_stream_chunks, agent.cost_usage_records TO aiagent_model_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.model_attempts TO aiagent_model_gateway;

-- Tool Gateway: Intent / Approval / Effect Ledger owner, HEAD append for tool results, egress permits.
GRANT SELECT ON agent.tasks, agent.task_goal_revisions, agent.runs, agent.run_checkpoints TO aiagent_tool_gateway;
-- Only the trusted Tool Gateway can settle a reconciliation-complete run.
-- It cannot modify cancel/pause flags, model budgets, or the approval decision's owner fields.
GRANT UPDATE (head_revision, current_checkpoint_id, status_code, lease_epoch, lease_expires_at,
  framework_ref, error_code, ended_at, record_version, updated_at) ON agent.runs TO aiagent_tool_gateway;
GRANT UPDATE (status_code, record_version, updated_at) ON agent.tasks TO aiagent_tool_gateway;
GRANT INSERT ON agent.run_checkpoints TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.tool_intents, agent.approval_records, agent.tool_attempts,
  agent.side_effect_records TO aiagent_tool_gateway;
GRANT SELECT ON agent.egress_permits, agent.egress_receipts TO aiagent_tool_gateway;

-- Relay + Scheduler: outbox dispatch, queue publish/maintenance, schedule occurrences -> Task/Run creation.
GRANT SELECT, UPDATE ON agent.outbox_messages TO aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON queue.jobs, queue.job_attempts, queue.dead_letters TO aiagent_relay;
GRANT SELECT, UPDATE ON queue.queues TO aiagent_relay;
GRANT SELECT, UPDATE ON agent.schedules TO aiagent_relay;
GRANT SELECT, INSERT ON agent.schedule_occurrences, agent.task_goal_revisions, agent.run_checkpoints TO aiagent_relay;
GRANT SELECT, INSERT ON agent.tasks, agent.runs TO aiagent_relay;
GRANT UPDATE (active_run_id, record_version, updated_at) ON agent.tasks TO aiagent_relay;
GRANT UPDATE (head_revision, current_checkpoint_id, updated_at) ON agent.runs TO aiagent_relay;

-- Sentinel: permit verification at send time + receipts. Read-only on the ledger.
GRANT SELECT ON agent.tool_intents, agent.approval_records, agent.runs, agent.tasks TO aiagent_sentinel;
GRANT SELECT, INSERT ON agent.egress_permits TO aiagent_sentinel;
GRANT UPDATE (uses, revoked_at) ON agent.egress_permits TO aiagent_sentinel;
GRANT INSERT ON agent.egress_receipts TO aiagent_sentinel;

-- Ops: read everything, restore incarnation / dispatch pause, DLQ decisions, retention GC.
GRANT SELECT ON ALL TABLES IN SCHEMA agent, queue TO aiagent_ops;
GRANT UPDATE (restore_incarnation, dispatch_paused, changed_at) ON agent.schema_control TO aiagent_ops;
GRANT UPDATE ON queue.queues, queue.jobs, queue.dead_letters TO aiagent_ops;
GRANT EXECUTE ON FUNCTION lg_checkpoint.gc(interval) TO aiagent_ops;

-- Retention GC for HEAD entries of terminal runs (privacy retention). Only path allowed to delete append-only rows.
CREATE FUNCTION agent.gc_terminal_runs(older_than interval) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE n integer;
BEGIN
  PERFORM set_config('aiagent.retention_gc', 'on', true);
  DELETE FROM agent.run_stream_chunks s USING agent.runs r
   WHERE s.tenant_id = r.tenant_id AND s.run_id = r.id
     AND r.status_code IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')
     AND r.ended_at < now() - older_than;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM set_config('aiagent.retention_gc', 'off', true);
  RETURN n;
END $$;
REVOKE ALL ON FUNCTION agent.gc_terminal_runs(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.gc_terminal_runs(interval) TO aiagent_ops;

-- Bearer token -> (tenant, user, workspace) before any tenant is known. Narrow SECURITY DEFINER function: the API
-- role cannot list credentials or memberships, it can only resolve a token hash it already holds.
CREATE FUNCTION agent.resolve_api_token(p_token_sha256 text)
RETURNS TABLE(tenant_id uuid, user_id uuid, workspace_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT c.tenant_id, c.user_id, c.workspace_id FROM agent.api_credentials c
  JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
  JOIN agent.tenants t ON t.id = c.tenant_id
  JOIN agent.workspaces w ON w.tenant_id = c.tenant_id AND w.id = c.workspace_id
  WHERE c.token_sha256 = p_token_sha256 AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > now())
    AND m.disabled_at IS NULL AND t.disabled_at IS NULL AND w.disabled_at IS NULL
$$;
REVOKE ALL ON FUNCTION agent.resolve_api_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_api_token(text) TO aiagent_api;

-- ------------------------------------------------------------------ Row Level Security
-- API connections run `SELECT set_config('aiagent.tenant_id', <authenticated tenant>, true)` inside each
-- transaction; without it every tenant-scoped row is invisible (fail closed). Service roles see all tenants
-- but every service query is tenant-predicated and fence-checked (tests: test_tenant_isolation_*).
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_memberships','workspaces','tasks','task_goal_revisions','runs','run_checkpoints',
    'event_aggregate_counters','tenant_event_counters','domain_events','tool_intents','approval_records',
    'tool_attempts','side_effect_records','model_attempts','run_stream_chunks','cost_usage_records',
    'outbox_messages','api_idempotency','audit_records','schedules','schedule_occurrences','egress_permits'] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_runtime, aiagent_model_gateway,
      aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;


-- === 0006_step4_context_memory.up.sql ===
-- 0006_step4_context_memory: squashed hardened schema for Context artifacts,
-- claim-bound Model Gateway access, Memory scope/records/consent history, and
-- external tombstone runtime/restore coverage (replacing intermediate 0006..0016).
--
-- The Model Gateway role NEVER holds direct DML/SELECT privileges or permissive
-- RLS policies on Context/Memory tables. Every Model Gateway operation passes
-- through a SECURITY DEFINER routine that validates the active Run lease claim.

-- ---------------------------------------------------------------- Shared authority helpers
CREATE FUNCTION agent.scope_active(p_tenant uuid, p_owner uuid, p_workspace uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT EXISTS (
    SELECT 1 FROM agent.tenants t
      JOIN agent.tenant_memberships m ON m.tenant_id = t.id AND m.user_id = p_owner
      JOIN agent.users u ON u.id = m.user_id
      JOIN agent.workspaces w ON w.tenant_id = t.id AND w.owner_user_id = m.user_id AND w.id = p_workspace
     WHERE t.id = p_tenant AND t.disabled_at IS NULL AND u.disabled_at IS NULL
       AND m.disabled_at IS NULL AND w.disabled_at IS NULL)
$$;
REVOKE ALL ON FUNCTION agent.scope_active(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.scope_active(uuid, uuid, uuid) TO
  aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway, aiagent_sentinel, aiagent_ops;

CREATE FUNCTION agent.context_claim_valid(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT EXISTS (
    SELECT 1 FROM agent.runs r
      JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id
      CROSS JOIN agent.schema_control s
     WHERE r.tenant_id = p_tenant AND r.id = p_run AND r.task_id = p_task
       AND t.owner_user_id = p_owner AND t.active_run_id = p_run
       AND r.lease_epoch = p_lease AND r.lease_owner_ref = p_worker
       AND r.lease_expires_at > clock_timestamp()
       AND r.status_code NOT IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED',
                                 'BUDGET_EXHAUSTED','CANCELLING','PAUSED')
       AND NOT r.cancel_requested AND NOT r.pause_requested
       AND r.restore_incarnation = s.restore_incarnation
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id))
$$;
REVOKE ALL ON FUNCTION agent.context_claim_valid(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_claim_valid(uuid, uuid, uuid, uuid, bigint, text) TO
  aiagent_model_gateway, aiagent_ops;

-- ---------------------------------------------------------------- Context artifacts
CREATE TABLE agent.context_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('raw', 'summary')),
  content_sha256 char(64) NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  byte_length integer NOT NULL CHECK (byte_length BETWEEN 1 AND 2000000),
  nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
  ciphertext bytea,
  key_id text NOT NULL DEFAULT 'legacy' CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  CHECK (expires_at > created_at),
  CHECK ((revoked_at IS NULL) = (ciphertext IS NOT NULL))
);
CREATE INDEX context_artifacts_expiry ON agent.context_artifacts (expires_at) WHERE revoked_at IS NULL;
ALTER TABLE agent.context_artifacts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.context_artifacts FROM PUBLIC;
GRANT SELECT ON agent.context_artifacts TO aiagent_ops;

-- ---------------------------------------------------------------- Memory scope, records & history
CREATE TABLE agent.memory_scope_epochs (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  source_epoch bigint NOT NULL DEFAULT 1 CHECK (source_epoch BETWEEN 1 AND 9223372036854775807),
  PRIMARY KEY (tenant_id, owner_user_id, task_id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id)
);

CREATE TABLE agent.memory_records (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  id uuid NOT NULL,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  source_artifact_id uuid NOT NULL,
  projection_artifact_id uuid NOT NULL,
  recipient text NOT NULL CHECK (length(recipient) BETWEEN 1 AND 256),
  consent_basis text NOT NULL CHECK (consent_basis IN ('user_explicit','approved_setting','reviewed_import')),
  observed_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, task_id) REFERENCES agent.memory_scope_epochs(tenant_id, owner_user_id, task_id),
  FOREIGN KEY (tenant_id, source_artifact_id) REFERENCES agent.context_artifacts(tenant_id, id),
  FOREIGN KEY (tenant_id, projection_artifact_id) REFERENCES agent.context_artifacts(tenant_id, id),
  CHECK (expires_at > created_at)
);
CREATE INDEX memory_records_scope ON agent.memory_records(tenant_id, owner_user_id, task_id) WHERE revoked_at IS NULL;
ALTER TABLE agent.memory_scope_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_records ENABLE ROW LEVEL SECURITY;
CREATE POLICY memory_epoch_scope ON agent.memory_scope_epochs TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.memory_tenant', true)
     AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
     AND task_id::text = current_setting('aiagent.memory_task', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.memory_tenant', true)
     AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
     AND task_id::text = current_setting('aiagent.memory_task', true));
CREATE POLICY memory_record_scope ON agent.memory_records TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.memory_tenant', true)
     AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
     AND task_id::text = current_setting('aiagent.memory_task', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.memory_tenant', true)
     AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
     AND task_id::text = current_setting('aiagent.memory_task', true));
GRANT SELECT, INSERT, UPDATE ON agent.memory_scope_epochs, agent.memory_records TO aiagent_api;
GRANT SELECT ON agent.memory_scope_epochs, agent.memory_records TO aiagent_ops;

CREATE FUNCTION agent.guard_memory_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (TG_OP = 'INSERT' AND NEW.source_epoch <> 1) OR (TG_OP = 'UPDATE' AND
    (NEW.source_epoch <> OLD.source_epoch + 1 OR (NEW.tenant_id, NEW.owner_user_id, NEW.task_id)
     IS DISTINCT FROM (OLD.tenant_id, OLD.owner_user_id, OLD.task_id))) THEN
    RAISE EXCEPTION 'invalid memory epoch transition' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER memory_epoch_guard BEFORE INSERT OR UPDATE ON agent.memory_scope_epochs
  FOR EACH ROW EXECUTE FUNCTION agent.guard_memory_epoch();

CREATE FUNCTION agent.guard_memory_record() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE n integer;
BEGIN
  PERFORM 1 FROM agent.memory_scope_epochs e WHERE e.tenant_id = NEW.tenant_id
    AND e.owner_user_id = NEW.owner_user_id AND e.task_id = NEW.task_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'memory scope missing' USING ERRCODE = 'check_violation'; END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.revision <> 1 OR NEW.revoked_at IS NOT NULL OR NOT EXISTS
      (SELECT 1 FROM agent.tasks t WHERE t.tenant_id = NEW.tenant_id AND t.id = NEW.task_id
        AND t.owner_user_id = NEW.owner_user_id) THEN
      RAISE EXCEPTION 'invalid memory owner' USING ERRCODE = 'check_violation';
    END IF;
    PERFORM 1 FROM agent.context_artifacts a WHERE a.tenant_id = NEW.tenant_id
      AND a.owner_user_id = NEW.owner_user_id AND a.task_id = NEW.task_id
      AND a.id IN (NEW.source_artifact_id, NEW.projection_artifact_id)
      AND a.kind = 'raw' AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp() FOR SHARE;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n <> (CASE WHEN NEW.source_artifact_id = NEW.projection_artifact_id THEN 1 ELSE 2 END) THEN
      RAISE EXCEPTION 'invalid memory source' USING ERRCODE = 'check_violation';
    END IF;
  ELSIF OLD.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'memory already revoked' USING ERRCODE = 'check_violation';
  ELSIF NEW.revision <> OLD.revision + 1
        AND NOT (current_setting('aiagent.memory_restore_reconcile', true) = 'on'
                 AND NEW.revision > OLD.revision) THEN
    RAISE EXCEPTION 'invalid memory revision' USING ERRCODE = 'check_violation';
  ELSIF (NEW.tenant_id, NEW.owner_user_id, NEW.task_id, NEW.id, NEW.source_artifact_id,
         NEW.projection_artifact_id, NEW.consent_basis, NEW.observed_at, NEW.created_at) IS DISTINCT FROM
        (OLD.tenant_id, OLD.owner_user_id, OLD.task_id, OLD.id, OLD.source_artifact_id,
         OLD.projection_artifact_id, OLD.consent_basis, OLD.observed_at, OLD.created_at) THEN
    RAISE EXCEPTION 'invalid memory mutation' USING ERRCODE = 'check_violation';
  END IF;
  UPDATE agent.memory_scope_epochs SET source_epoch = source_epoch + 1 WHERE tenant_id = NEW.tenant_id
    AND owner_user_id = NEW.owner_user_id AND task_id = NEW.task_id;
  RETURN NEW;
END $$;
CREATE TRIGGER memory_record_guard BEFORE INSERT OR UPDATE ON agent.memory_records
  FOR EACH ROW EXECUTE FUNCTION agent.guard_memory_record();

CREATE TABLE agent.memory_record_revisions (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  memory_id uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision >= 1),
  change_kind text NOT NULL CHECK (change_kind IN ('created','updated','revoked')),
  recipient text NOT NULL CHECK (length(recipient) BETWEEN 1 AND 256),
  consent_basis text NOT NULL CHECK (consent_basis IN ('user_explicit','approved_setting','reviewed_import')),
  expires_at timestamptz NOT NULL,
  actor_user_id uuid NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, memory_id, revision),
  FOREIGN KEY (tenant_id, memory_id) REFERENCES agent.memory_records(tenant_id, id)
);
CREATE INDEX memory_revision_task ON agent.memory_record_revisions(tenant_id, owner_user_id, task_id, recorded_at DESC);
ALTER TABLE agent.memory_record_revisions ENABLE ROW LEVEL SECURITY;
CREATE POLICY memory_revision_scope ON agent.memory_record_revisions TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.memory_tenant', true)
     AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
     AND task_id::text = current_setting('aiagent.memory_task', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.memory_tenant', true)
     AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
     AND task_id::text = current_setting('aiagent.memory_task', true));
GRANT SELECT, INSERT ON agent.memory_record_revisions TO aiagent_api;
GRANT SELECT ON agent.memory_record_revisions TO aiagent_ops;
CREATE TRIGGER memory_revision_append_only BEFORE UPDATE OR DELETE ON agent.memory_record_revisions
  FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation();

-- ---------------------------------------------------------------- Restore state & tombstones
CREATE TABLE agent.memory_restore_state (
  restore_incarnation bigint PRIMARY KEY CHECK (restore_incarnation >= 1),
  external_generation bigint NOT NULL CHECK (external_generation >= 1),
  tombstone_chain_head char(64) NOT NULL CHECK (tombstone_chain_head ~ '^[0-9a-f]{64}$'),
  observed_at timestamptz NOT NULL,
  reconciled_at timestamptz NOT NULL DEFAULT now(),
  reconciled_by text NOT NULL CHECK (length(reconciled_by) BETWEEN 1 AND 200)
);
REVOKE ALL ON agent.memory_restore_state FROM PUBLIC;
GRANT SELECT ON agent.memory_restore_state TO aiagent_api, aiagent_model_gateway, aiagent_ops;
GRANT INSERT, UPDATE ON agent.memory_restore_state TO aiagent_ops;

CREATE TABLE agent.memory_tombstone_watermarks (
  generation bigint PRIMARY KEY CHECK (generation >= 1),
  chain_head char(64) NOT NULL CHECK (chain_head ~ '^[0-9a-f]{64}$'),
  last_event_at timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON agent.memory_tombstone_watermarks TO aiagent_api, aiagent_ops;
GRANT INSERT ON agent.memory_tombstone_watermarks TO aiagent_ops;

CREATE TABLE agent.memory_tombstone_coverage (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  covered_revocation_generation bigint NOT NULL DEFAULT 0 CHECK (covered_revocation_generation >= 0),
  chain_head char(64) NOT NULL DEFAULT repeat('0', 64) CHECK (chain_head ~ '^[0-9a-f]{64}$'),
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO agent.memory_tombstone_coverage(singleton) VALUES (true);
REVOKE ALL ON agent.memory_tombstone_coverage FROM PUBLIC;
GRANT SELECT, UPDATE ON agent.memory_tombstone_coverage TO aiagent_api, aiagent_ops;

-- ---------------------------------------------------------------- Context dispatches
CREATE TABLE agent.context_dispatches (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  head_revision bigint NOT NULL,
  model_attempt_id uuid NOT NULL,
  status_code text NOT NULL CHECK (status_code IN ('ADMITTED','COMPLETED','UNKNOWN')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, run_id, head_revision),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, run_id, head_revision) REFERENCES agent.run_checkpoints(tenant_id, run_id, checkpoint_revision),
  FOREIGN KEY (tenant_id, model_attempt_id) REFERENCES agent.model_attempts(tenant_id, id)
);
CREATE UNIQUE INDEX context_dispatch_unresolved_run
  ON agent.context_dispatches(tenant_id, run_id)
  WHERE status_code IN ('ADMITTED','UNKNOWN');
ALTER TABLE agent.context_dispatches ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.context_dispatches FROM PUBLIC;
GRANT SELECT ON agent.context_dispatches TO aiagent_ops;

CREATE FUNCTION agent.guard_context_dispatch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status_code <> 'ADMITTED' OR NEW.status_code NOT IN ('COMPLETED','UNKNOWN') THEN
    RAISE EXCEPTION 'invalid context dispatch transition' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER context_dispatch_guard BEFORE UPDATE ON agent.context_dispatches
  FOR EACH ROW EXECUTE FUNCTION agent.guard_context_dispatch();

-- ---------------------------------------------------------------- User-granted Context/Memory egress policy
CREATE TABLE agent.memory_consents (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  recipient text NOT NULL CHECK (length(recipient) BETWEEN 1 AND 256),
  consent_basis text NOT NULL CHECK (consent_basis IN ('user_explicit','approved_setting','reviewed_import')),
  granted_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version >= 1),
  PRIMARY KEY (tenant_id, owner_user_id, recipient)
);
CREATE TABLE agent.task_context_policies (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  recipient text NOT NULL CHECK (length(recipient) BETWEEN 1 AND 256),
  model text NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
  enabled boolean NOT NULL DEFAULT true,
  record_version bigint NOT NULL DEFAULT 1 CHECK (record_version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id)
);
ALTER TABLE agent.memory_consents ENABLE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.memory_consents TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.memory_consents TO aiagent_ops USING (true) WITH CHECK (true);
ALTER TABLE agent.task_context_policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.task_context_policies TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.task_context_policies TO aiagent_ops USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON agent.memory_consents, agent.task_context_policies TO aiagent_api;
GRANT SELECT ON agent.memory_consents, agent.task_context_policies TO aiagent_ops;

CREATE TABLE agent.memory_consent_revisions (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  recipient text NOT NULL CHECK (length(recipient) BETWEEN 1 AND 256),
  revision bigint NOT NULL CHECK (revision >= 1),
  change_kind text NOT NULL CHECK (change_kind IN ('granted','revoked')),
  consent_basis text NOT NULL CHECK (consent_basis IN ('user_explicit','approved_setting','reviewed_import')),
  actor_user_id uuid NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, recipient, revision),
  FOREIGN KEY (tenant_id, owner_user_id, recipient)
    REFERENCES agent.memory_consents(tenant_id, owner_user_id, recipient)
);
ALTER TABLE agent.memory_consent_revisions ENABLE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.memory_consent_revisions TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.memory_consent_revisions TO aiagent_ops USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON agent.memory_consent_revisions TO aiagent_api;
GRANT SELECT ON agent.memory_consent_revisions TO aiagent_ops;
CREATE TRIGGER memory_consent_revision_append_only BEFORE UPDATE OR DELETE
  ON agent.memory_consent_revisions FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation();

-- ---------------------------------------------------------------- Claim-bound & metadata functions
CREATE FUNCTION agent.memory_artifact_usable(p_tenant uuid, p_owner uuid, p_task uuid, p_id uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT p_tenant::text = current_setting('aiagent.memory_tenant', true)
     AND p_owner::text = current_setting('aiagent.memory_owner', true)
     AND p_task::text = current_setting('aiagent.memory_task', true)
     AND EXISTS (SELECT 1 FROM agent.context_artifacts a
       WHERE a.tenant_id = p_tenant AND a.owner_user_id = p_owner AND a.task_id = p_task AND a.id = p_id
         AND a.kind = 'raw' AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp())
$$;
REVOKE ALL ON FUNCTION agent.memory_artifact_usable(uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_artifact_usable(uuid, uuid, uuid, uuid) TO aiagent_api;

CREATE FUNCTION agent.context_artifact_put(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text,
  p_id uuid, p_kind text, p_sha text, p_length integer, p_nonce bytea, p_ciphertext bytea,
  p_expires_at timestamptz, p_key_id text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF p_expires_at <= clock_timestamp() THEN RETURN NULL; END IF;
  INSERT INTO agent.context_artifacts(tenant_id, id, task_id, run_id, owner_user_id, kind, content_sha256,
    byte_length, nonce, ciphertext, expires_at, key_id)
  VALUES (p_tenant, p_id, p_task, p_run, p_owner, p_kind, p_sha, p_length, p_nonce, p_ciphertext, p_expires_at, p_key_id);
  RETURN p_id;
END $$;
REVOKE ALL ON FUNCTION agent.context_artifact_put(uuid, uuid, uuid, uuid, bigint, text, uuid, text, text, integer,
  bytea, bytea, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_artifact_put(uuid, uuid, uuid, uuid, bigint, text, uuid, text, text, integer,
  bytea, bytea, timestamptz, text) TO aiagent_model_gateway;

CREATE FUNCTION agent.context_artifact_put_user(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_id uuid, p_kind text, p_sha text, p_length integer,
  p_nonce bytea, p_ciphertext bytea, p_expires_at timestamptz, p_key_id text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  PERFORM 1 FROM agent.tasks t
   WHERE t.tenant_id = p_tenant AND t.id = p_task AND t.owner_user_id = p_owner
     AND t.active_run_id = p_run AND agent.scope_active(p_tenant, p_owner, t.workspace_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'memory scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF p_expires_at <= clock_timestamp() THEN RETURN NULL; END IF;
  INSERT INTO agent.context_artifacts(tenant_id, id, task_id, run_id, owner_user_id, kind, content_sha256,
    byte_length, nonce, ciphertext, expires_at, key_id)
  VALUES (p_tenant, p_id, p_task, p_run, p_owner, p_kind, p_sha, p_length, p_nonce, p_ciphertext,
          p_expires_at, p_key_id);
  RETURN p_id;
END $$;
REVOKE ALL ON FUNCTION agent.context_artifact_put_user(uuid, uuid, uuid, uuid, uuid, text, text, integer, bytea, bytea,
  timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_artifact_put_user(uuid, uuid, uuid, uuid, uuid, text, text, integer, bytea,
  bytea, timestamptz, text) TO aiagent_model_gateway, aiagent_api;

CREATE FUNCTION agent.context_artifact_fetch(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_id uuid, p_kind text
) RETURNS TABLE(run_id uuid, content_sha256 char(64), byte_length integer, nonce bytea, ciphertext bytea, key_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT a.run_id, a.content_sha256, a.byte_length, a.nonce, a.ciphertext, a.key_id
      FROM agent.context_artifacts a
     WHERE a.tenant_id = p_tenant AND a.owner_user_id = p_owner AND a.task_id = p_task
       AND a.id = p_id AND a.kind = p_kind AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp();
END $$;
REVOKE ALL ON FUNCTION agent.context_artifact_fetch(uuid, uuid, uuid, uuid, bigint, text, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_artifact_fetch(uuid, uuid, uuid, uuid, bigint, text, uuid, text)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.context_artifact_present(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text,
  p_id uuid, p_kind text, p_sha text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM agent.context_artifacts a
     WHERE a.tenant_id = p_tenant AND a.owner_user_id = p_owner AND a.task_id = p_task
       AND a.id = p_id AND a.kind = p_kind AND a.content_sha256 = p_sha
       AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp());
END $$;
REVOKE ALL ON FUNCTION agent.context_artifact_present(uuid, uuid, uuid, uuid, bigint, text, uuid, text, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_artifact_present(uuid, uuid, uuid, uuid, bigint, text, uuid, text, text)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.context_artifact_live(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM agent.context_artifacts a
     WHERE a.tenant_id = p_tenant AND a.owner_user_id = p_owner AND a.task_id = p_task
       AND a.id = p_id AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp());
END $$;
REVOKE ALL ON FUNCTION agent.context_artifact_live(uuid, uuid, uuid, uuid, bigint, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_artifact_live(uuid, uuid, uuid, uuid, bigint, text, uuid)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.context_artifact_revoke(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE n integer;
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  INSERT INTO agent.memory_scope_epochs(tenant_id, owner_user_id, task_id) VALUES (p_tenant, p_owner, p_task)
    ON CONFLICT DO NOTHING;
  PERFORM 1 FROM agent.memory_scope_epochs
   WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task FOR UPDATE;
  UPDATE agent.context_artifacts SET revoked_at = clock_timestamp(), ciphertext = NULL
   WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task
     AND id = p_id AND revoked_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n > 0 THEN
    UPDATE agent.memory_scope_epochs SET source_epoch = source_epoch + 1
     WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task;
  END IF;
  RETURN n > 0;
END $$;
REVOKE ALL ON FUNCTION agent.context_artifact_revoke(uuid, uuid, uuid, uuid, bigint, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_artifact_revoke(uuid, uuid, uuid, uuid, bigint, text, uuid)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_restore_ready(p_tenant uuid, p_owner uuid, p_task uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT coalesce((SELECT s.restore_incarnation = 1 OR EXISTS (
      SELECT 1 FROM agent.memory_restore_state m WHERE m.restore_incarnation = s.restore_incarnation)
    FROM agent.schema_control s), false)
$$;
REVOKE ALL ON FUNCTION agent.memory_restore_ready(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_restore_ready(uuid, uuid, uuid) TO
  aiagent_api, aiagent_model_gateway, aiagent_ops;

CREATE FUNCTION agent.memory_artifact_ok(p_tenant uuid, p_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT EXISTS (SELECT 1 FROM agent.context_artifacts a
    WHERE a.tenant_id = p_tenant AND a.id = p_id AND a.kind = 'raw'
      AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp())
$$;
REVOKE ALL ON FUNCTION agent.memory_artifact_ok(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_artifact_ok(uuid, uuid) TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_epoch(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e bigint;
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT source_epoch INTO e FROM agent.memory_scope_epochs
   WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task;
  IF e IS NULL THEN
    RAISE EXCEPTION 'memory policy unavailable' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN e;
END $$;
REVOKE ALL ON FUNCTION agent.memory_epoch(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_epoch(uuid, uuid, uuid, uuid, bigint, text) TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_epoch_lock(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_epoch bigint
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE actual bigint;
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT source_epoch INTO actual FROM agent.memory_scope_epochs
   WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task FOR UPDATE;
  RETURN coalesce(actual = p_epoch, false);
END $$;
REVOKE ALL ON FUNCTION agent.memory_epoch_lock(uuid, uuid, uuid, uuid, bigint, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_epoch_lock(uuid, uuid, uuid, uuid, bigint, text, bigint)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_live_rows(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS TABLE(id uuid, source_artifact_id uuid, projection_artifact_id uuid, recipient text,
                consent_basis text, observed_at timestamptz, expires_at timestamptz, revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT m.id, m.source_artifact_id, m.projection_artifact_id, m.recipient, m.consent_basis,
           m.observed_at, m.expires_at, m.revision
      FROM agent.memory_records m
     WHERE m.tenant_id = p_tenant AND m.owner_user_id = p_owner AND m.task_id = p_task
       AND m.revoked_at IS NULL AND m.expires_at > clock_timestamp()
       AND agent.memory_artifact_ok(m.tenant_id, m.source_artifact_id)
       AND agent.memory_artifact_ok(m.tenant_id, m.projection_artifact_id)
     ORDER BY m.created_at DESC, m.id;
END $$;
REVOKE ALL ON FUNCTION agent.memory_live_rows(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_live_rows(uuid, uuid, uuid, uuid, bigint, text) TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_row_current(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text,
  p_id uuid, p_revision bigint, p_recipient text, p_epoch bigint
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE actual bigint;
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT source_epoch INTO actual FROM agent.memory_scope_epochs
   WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task;
  RETURN coalesce(actual = p_epoch, false) AND EXISTS (
    SELECT 1 FROM agent.memory_records m
     WHERE m.tenant_id = p_tenant AND m.owner_user_id = p_owner AND m.task_id = p_task
       AND m.id = p_id AND m.revision = p_revision AND m.recipient = p_recipient
       AND m.revoked_at IS NULL AND m.expires_at > clock_timestamp()
       AND agent.memory_artifact_ok(m.tenant_id, m.source_artifact_id)
       AND agent.memory_artifact_ok(m.tenant_id, m.projection_artifact_id));
END $$;
REVOKE ALL ON FUNCTION agent.memory_row_current(uuid, uuid, uuid, uuid, bigint, text, uuid, bigint, text, bigint)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_row_current(uuid, uuid, uuid, uuid, bigint, text, uuid, bigint, text, bigint)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_row(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_id uuid
) RETURNS TABLE(id uuid, source_artifact_id uuid, projection_artifact_id uuid, recipient text,
                consent_basis text, observed_at timestamptz, expires_at timestamptz, revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT m.id, m.source_artifact_id, m.projection_artifact_id, m.recipient, m.consent_basis,
           m.observed_at, m.expires_at, m.revision
      FROM agent.memory_records m
     WHERE m.tenant_id = p_tenant AND m.owner_user_id = p_owner AND m.task_id = p_task
       AND m.id = p_id AND m.revoked_at IS NULL AND m.expires_at > clock_timestamp()
       AND agent.memory_artifact_ok(m.tenant_id, m.source_artifact_id)
       AND agent.memory_artifact_ok(m.tenant_id, m.projection_artifact_id);
END $$;
REVOKE ALL ON FUNCTION agent.memory_row(uuid, uuid, uuid, uuid, bigint, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_row(uuid, uuid, uuid, uuid, bigint, text, uuid) TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_source_usable(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN EXISTS (SELECT 1 FROM agent.context_artifacts a
    WHERE a.tenant_id = p_tenant AND a.owner_user_id = p_owner AND a.task_id = p_task
      AND a.id = p_id AND a.kind = 'raw' AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp());
END $$;
REVOKE ALL ON FUNCTION agent.memory_source_usable(uuid, uuid, uuid, uuid, bigint, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_source_usable(uuid, uuid, uuid, uuid, bigint, text, uuid)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.context_dispatch_record(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text,
  p_head bigint, p_attempt uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM agent.model_attempts a
     WHERE a.tenant_id = p_tenant AND a.task_id = p_task AND a.run_id = p_run
       AND a.id = p_attempt AND a.run_lease_epoch = p_lease AND a.admitted
  ) THEN
    RETURN false;
  END IF;
  INSERT INTO agent.context_dispatches(tenant_id, owner_user_id, task_id, run_id, head_revision, model_attempt_id,
    status_code) VALUES (p_tenant, p_owner, p_task, p_run, p_head, p_attempt, 'ADMITTED')
  ON CONFLICT DO NOTHING;
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION agent.context_dispatch_record(uuid, uuid, uuid, uuid, bigint, text, bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_dispatch_record(uuid, uuid, uuid, uuid, bigint, text, bigint, uuid)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.context_dispatch_finish(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text,
  p_head bigint, p_attempt uuid, p_status text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE a record; n integer;
BEGIN
  IF p_status NOT IN ('COMPLETED','UNKNOWN') THEN
    RAISE EXCEPTION 'invalid dispatch status' USING ERRCODE = 'check_violation';
  END IF;
  SELECT d.model_attempt_id, ma.request_identity
    INTO a
    FROM agent.context_dispatches d
    JOIN agent.model_attempts ma ON ma.tenant_id = d.tenant_id AND ma.id = d.model_attempt_id
   WHERE d.tenant_id = p_tenant AND d.owner_user_id = p_owner AND d.task_id = p_task AND d.run_id = p_run
     AND d.head_revision = p_head AND d.model_attempt_id = p_attempt AND d.status_code = 'ADMITTED'
     AND ma.task_id = p_task AND ma.run_id = p_run AND ma.run_lease_epoch = p_lease
   FOR UPDATE OF d;
  IF NOT FOUND THEN RETURN false; END IF;
  IF p_status = 'COMPLETED' THEN
    IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
       OR NOT EXISTS (
         SELECT 1 FROM agent.run_checkpoints cp
          WHERE cp.tenant_id = p_tenant AND cp.task_id = p_task AND cp.run_id = p_run
            AND cp.stream = 'main' AND cp.entry_kind = 'assistant'
            AND cp.request_key = a.request_identity AND cp.checkpoint_revision > p_head
       ) THEN
      RETURN false;
    END IF;
  END IF;
  UPDATE agent.context_dispatches SET status_code = p_status
   WHERE tenant_id = p_tenant AND owner_user_id = p_owner AND task_id = p_task AND run_id = p_run
     AND head_revision = p_head AND model_attempt_id = p_attempt AND status_code = 'ADMITTED';
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n = 1;
END $$;
REVOKE ALL ON FUNCTION agent.context_dispatch_finish(uuid, uuid, uuid, uuid, bigint, text, bigint, uuid, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_dispatch_finish(uuid, uuid, uuid, uuid, bigint, text, bigint, uuid, text)
  TO aiagent_model_gateway;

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

CREATE FUNCTION agent.context_dispatch_unresolved(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN EXISTS (SELECT 1 FROM agent.context_dispatches d
    WHERE d.tenant_id = p_tenant AND d.run_id = p_run AND d.status_code IN ('ADMITTED','UNKNOWN'));
END $$;
REVOKE ALL ON FUNCTION agent.context_dispatch_unresolved(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_dispatch_unresolved(uuid, uuid, uuid, uuid, bigint, text)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_consent_ok(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_recipient text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN EXISTS (SELECT 1 FROM agent.memory_consents m
    WHERE m.tenant_id = p_tenant AND m.owner_user_id = p_owner AND m.recipient = p_recipient
      AND m.revoked_at IS NULL);
END $$;
REVOKE ALL ON FUNCTION agent.memory_consent_ok(uuid, uuid, uuid, uuid, bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_consent_ok(uuid, uuid, uuid, uuid, bigint, text, text)
  TO aiagent_model_gateway;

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
GRANT EXECUTE ON FUNCTION agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_consent_lock(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text, p_recipient text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE granted boolean;
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT true INTO granted FROM agent.memory_consents m
   WHERE m.tenant_id = p_tenant AND m.owner_user_id = p_owner AND m.recipient = p_recipient
     AND m.revoked_at IS NULL
   FOR SHARE OF m;
  RETURN coalesce(granted, false);
END $$;
REVOKE ALL ON FUNCTION agent.memory_consent_lock(uuid, uuid, uuid, uuid, bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_consent_lock(uuid, uuid, uuid, uuid, bigint, text, text)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_tombstone_coverage_read(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS TABLE(covered_revocation_generation bigint, chain_head char(64))
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT c.covered_revocation_generation, c.chain_head
      FROM agent.memory_tombstone_coverage c WHERE c.singleton;
END $$;
REVOKE ALL ON FUNCTION agent.memory_tombstone_coverage_read(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_tombstone_coverage_read(uuid, uuid, uuid, uuid, bigint, text)
  TO aiagent_model_gateway, aiagent_ops;

-- ---------------------------------------------------------------- Privileged retention GC functions
CREATE FUNCTION agent.gc_expired_context_artifacts() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE r record; n integer; total integer := 0;
BEGIN
  FOR r IN SELECT DISTINCT tenant_id, owner_user_id, task_id FROM agent.context_artifacts
    WHERE revoked_at IS NULL AND expires_at <= clock_timestamp() ORDER BY tenant_id, owner_user_id, task_id LOOP
    INSERT INTO agent.memory_scope_epochs(tenant_id, owner_user_id, task_id) VALUES (r.tenant_id, r.owner_user_id, r.task_id)
      ON CONFLICT DO NOTHING;
    PERFORM 1 FROM agent.memory_scope_epochs WHERE tenant_id = r.tenant_id AND owner_user_id = r.owner_user_id
      AND task_id = r.task_id FOR UPDATE;
    UPDATE agent.context_artifacts SET revoked_at = clock_timestamp(), ciphertext = NULL
     WHERE tenant_id = r.tenant_id AND owner_user_id = r.owner_user_id AND task_id = r.task_id
       AND revoked_at IS NULL AND expires_at <= clock_timestamp();
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 THEN
      UPDATE agent.memory_scope_epochs SET source_epoch = source_epoch + 1
       WHERE tenant_id = r.tenant_id AND owner_user_id = r.owner_user_id AND task_id = r.task_id;
      total := total + n;
    END IF;
  END LOOP;
  RETURN total;
END $$;
REVOKE ALL ON FUNCTION agent.gc_expired_context_artifacts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.gc_expired_context_artifacts() TO aiagent_ops;

CREATE FUNCTION agent.gc_orphan_context_artifacts(older_than interval) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE r record; n integer; total integer := 0;
BEGIN
  FOR r IN
    SELECT DISTINCT a.tenant_id, a.owner_user_id, a.task_id
      FROM agent.context_artifacts a
      JOIN agent.runs ru ON ru.tenant_id = a.tenant_id AND ru.id = a.run_id
     WHERE a.revoked_at IS NULL AND a.expires_at > clock_timestamp()
       AND a.created_at < clock_timestamp() - older_than
       AND ru.status_code IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')
       AND NOT EXISTS (SELECT 1 FROM agent.memory_records m
             WHERE m.tenant_id = a.tenant_id AND m.revoked_at IS NULL
               AND m.expires_at > clock_timestamp()
               AND a.id IN (m.source_artifact_id, m.projection_artifact_id))
       AND NOT EXISTS (SELECT 1 FROM agent.run_checkpoints cp
             WHERE cp.tenant_id = a.tenant_id AND cp.run_id = a.run_id AND cp.entry_kind = 'summary'
               AND (cp.checkpoint_json->>'payloadRef' = a.id::text
                    OR cp.checkpoint_json->>'summaryRef' = a.id::text
                    OR cp.checkpoint_json->'rawRefs' ? a.id::text))
     ORDER BY a.tenant_id, a.owner_user_id, a.task_id LOOP
    INSERT INTO agent.memory_scope_epochs(tenant_id, owner_user_id, task_id)
      VALUES (r.tenant_id, r.owner_user_id, r.task_id) ON CONFLICT DO NOTHING;
    PERFORM 1 FROM agent.memory_scope_epochs
     WHERE tenant_id = r.tenant_id AND owner_user_id = r.owner_user_id AND task_id = r.task_id FOR UPDATE;
    UPDATE agent.context_artifacts a SET revoked_at = clock_timestamp(), ciphertext = NULL
      FROM agent.runs ru
     WHERE a.tenant_id = r.tenant_id AND a.owner_user_id = r.owner_user_id AND a.task_id = r.task_id
       AND ru.tenant_id = a.tenant_id AND ru.id = a.run_id
       AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp()
       AND a.created_at < clock_timestamp() - older_than
       AND ru.status_code IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')
       AND NOT EXISTS (SELECT 1 FROM agent.memory_records m
             WHERE m.tenant_id = a.tenant_id AND m.revoked_at IS NULL
               AND m.expires_at > clock_timestamp()
               AND a.id IN (m.source_artifact_id, m.projection_artifact_id))
       AND NOT EXISTS (SELECT 1 FROM agent.run_checkpoints cp
             WHERE cp.tenant_id = a.tenant_id AND cp.run_id = a.run_id AND cp.entry_kind = 'summary'
               AND (cp.checkpoint_json->>'payloadRef' = a.id::text
                    OR cp.checkpoint_json->>'summaryRef' = a.id::text
                    OR cp.checkpoint_json->'rawRefs' ? a.id::text));
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 THEN
      UPDATE agent.memory_scope_epochs SET source_epoch = source_epoch + 1
       WHERE tenant_id = r.tenant_id AND owner_user_id = r.owner_user_id AND task_id = r.task_id;
      total := total + n;
    END IF;
  END LOOP;
  RETURN total;
END $$;
REVOKE ALL ON FUNCTION agent.gc_orphan_context_artifacts(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.gc_orphan_context_artifacts(interval) TO aiagent_ops;


-- === 0007_browser_sessions.up.sql ===
-- 0007_browser_sessions: Postgres-backed fenced browser sessions for ToolGateway + BrowserSessionService.

CREATE TABLE agent.browser_sessions (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  lease_epoch bigint NOT NULL CHECK (lease_epoch >= 1),
  mode text NOT NULL DEFAULT 'AGENT' CHECK (mode IN ('AGENT', 'HUMAN')),
  state text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('STARTING', 'ACTIVE', 'PAUSED', 'RECOVERING', 'NEEDS_LOGIN', 'CLOSED')),
  generation integer NOT NULL DEFAULT 1 CHECK (generation >= 1),
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  closed_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id),
  CHECK ((state = 'CLOSED') = (closed_at IS NOT NULL))
);

CREATE INDEX browser_sessions_scope ON agent.browser_sessions (tenant_id, owner_user_id, task_id) WHERE closed_at IS NULL;

ALTER TABLE agent.browser_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.browser_sessions FROM PUBLIC;
GRANT SELECT ON agent.browser_sessions TO aiagent_ops, aiagent_sentinel;

CREATE POLICY browser_session_api_scope ON agent.browser_sessions TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));
GRANT SELECT ON agent.browser_sessions TO aiagent_api;

CREATE FUNCTION agent.browser_session_register(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM agent.tasks t
      JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.id = p_run
     WHERE t.tenant_id = p_tenant
       AND t.id = p_task
       AND t.owner_user_id = p_owner
       AND t.goal_revision = p_goal
       AND t.active_run_id = p_run
       AND r.task_id = t.id
       AND r.lease_epoch = p_lease
       AND r.restore_incarnation = v_incarnation
       AND NOT r.cancel_requested
       AND NOT r.pause_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
  ) THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;

  INSERT INTO agent.browser_sessions(
    tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state, generation, restore_incarnation
  ) VALUES (
    p_tenant, p_session, p_owner, p_task, p_run, p_goal, p_lease, 'AGENT', 'ACTIVE', 1, v_incarnation
  );
END $$;

CREATE FUNCTION agent.browser_session_check(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_mode text DEFAULT 'AGENT'
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM agent.browser_sessions s
      JOIN agent.tasks t ON t.tenant_id = s.tenant_id AND t.id = s.task_id
      JOIN agent.runs r ON r.tenant_id = s.tenant_id AND r.id = s.run_id
      JOIN agent.schema_control sc ON sc.singleton
     WHERE s.tenant_id = p_tenant
       AND s.id = p_session
       AND s.owner_user_id = p_owner
       AND s.task_id = p_task
       AND s.run_id = p_run
       AND s.goal_revision = p_goal
       AND s.lease_epoch = p_lease
       AND s.mode = p_mode
       AND s.closed_at IS NULL
       AND s.state <> 'CLOSED'
       AND s.restore_incarnation = sc.restore_incarnation
       AND t.owner_user_id = p_owner
       AND t.goal_revision = p_goal
       AND r.restore_incarnation = sc.restore_incarnation
       AND NOT r.cancel_requested
       AND NOT r.pause_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
  ) THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

CREATE FUNCTION agent.browser_session_advance(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_old_run uuid,
  p_old_goal bigint,
  p_old_lease bigint,
  p_new_run uuid,
  p_new_goal bigint,
  p_new_lease bigint,
  p_mode text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
  v_incarnation bigint;
BEGIN
  IF p_mode NOT IN ('AGENT', 'HUMAN') THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
  IF p_new_lease <= p_old_lease AND p_new_goal <= p_old_goal AND p_new_run = p_old_run THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;

  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  UPDATE agent.browser_sessions s
     SET run_id = p_new_run,
         goal_revision = p_new_goal,
         lease_epoch = p_new_lease,
         mode = p_mode,
         updated_at = now()
    FROM agent.tasks t, agent.runs r
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.task_id = p_task
     AND s.run_id = p_old_run
     AND s.goal_revision = p_old_goal
     AND s.lease_epoch = p_old_lease
     AND s.mode = 'AGENT'
     AND s.closed_at IS NULL
     AND s.state <> 'CLOSED'
     AND s.restore_incarnation = v_incarnation
     AND t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.goal_revision = p_new_goal
     AND r.tenant_id = p_tenant
     AND r.id = p_new_run
     AND r.task_id = p_task
     AND r.restore_incarnation = v_incarnation
     AND agent.scope_active(p_tenant, p_owner, t.workspace_id);

  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

CREATE FUNCTION agent.browser_session_revoke(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
BEGIN
  UPDATE agent.browser_sessions s
     SET state = 'CLOSED',
         closed_at = now(),
         updated_at = now()
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.task_id = p_task
     AND s.run_id = p_run
     AND s.goal_revision = p_goal
     AND s.lease_epoch = p_lease
     AND s.closed_at IS NULL;

  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

REVOKE ALL ON FUNCTION agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;


-- === 0008_dev_and_automation.up.sql ===
-- 0008_dev_and_automation: PostgreSQL persistence for Development cycles/previews and Automation campaigns/watches.

CREATE TABLE agent.dev_cycles (
  tenant_id uuid NOT NULL,
  id text NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 0),
  phase text NOT NULL,
  cycle_json jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id)
);

CREATE INDEX dev_cycles_scope ON agent.dev_cycles (tenant_id, owner_user_id, project_id);

CREATE TABLE agent.dev_diff_claims (
  tenant_id uuid NOT NULL,
  project_id text NOT NULL,
  diff_sha256 char(64) NOT NULL,
  cycle_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, project_id, diff_sha256)
);

CREATE TABLE agent.preview_leases (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  workspace_id uuid NOT NULL,
  commit_sha text NOT NULL,
  target_port integer NOT NULL CHECK (target_port BETWEEN 1024 AND 65535),
  token_sha256 char(64) NOT NULL,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);

CREATE INDEX preview_leases_scope ON agent.preview_leases (tenant_id, owner_user_id, project_id) WHERE status = 'ACTIVE';

CREATE TABLE agent.automation_campaigns (
  tenant_id uuid NOT NULL,
  id text NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  state text NOT NULL,
  control_version integer NOT NULL CHECK (control_version >= 1),
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  campaign_json jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES agent.workspaces(tenant_id, id)
);

CREATE TABLE agent.automation_watches (
  tenant_id uuid NOT NULL,
  watch_id text NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision >= 1),
  max_occurrences integer NOT NULL CHECK (max_occurrences >= 1),
  timezone_id text NOT NULL,
  start_utc timestamptz NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, watch_id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES agent.workspaces(tenant_id, id)
);

CREATE TABLE agent.automation_watch_slots (
  tenant_id uuid NOT NULL,
  watch_id text NOT NULL,
  slot_iso text NOT NULL,
  dedupe_key text NOT NULL,
  status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, watch_id, slot_iso),
  UNIQUE (tenant_id, dedupe_key),
  FOREIGN KEY (tenant_id, watch_id) REFERENCES agent.automation_watches(tenant_id, watch_id)
);

ALTER TABLE agent.dev_cycles ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_diff_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.preview_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.automation_campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.automation_watches ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.automation_watch_slots ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON agent.dev_cycles, agent.dev_diff_claims, agent.preview_leases, agent.automation_campaigns,
  agent.automation_watches, agent.automation_watch_slots FROM PUBLIC;

CREATE POLICY dev_cycles_api_scope ON agent.dev_cycles TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));
CREATE POLICY dev_diff_claims_api_scope ON agent.dev_diff_claims TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));
CREATE POLICY preview_leases_api_scope ON agent.preview_leases TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));
CREATE POLICY automation_campaigns_api_scope ON agent.automation_campaigns TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));
CREATE POLICY automation_watches_api_scope ON agent.automation_watches TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));
CREATE POLICY automation_watch_slots_api_scope ON agent.automation_watch_slots TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

GRANT SELECT, INSERT, UPDATE ON agent.dev_cycles, agent.dev_diff_claims, agent.preview_leases,
  agent.automation_campaigns, agent.automation_watches, agent.automation_watch_slots
  TO aiagent_api, aiagent_ops;
GRANT SELECT, INSERT, UPDATE ON agent.dev_cycles, agent.dev_diff_claims, agent.preview_leases
  TO aiagent_tool_gateway, aiagent_runtime;
GRANT SELECT, INSERT, UPDATE ON agent.automation_campaigns, agent.automation_watches, agent.automation_watch_slots
  TO aiagent_relay;


-- === 0009_authority_and_rls_hardening.up.sql ===
-- 0009_authority_and_rls_hardening: enforce live Run lease expiry/ownership in Browser fences and complete RLS policies for Dev/Automation service roles.

ALTER TABLE agent.browser_sessions
  ADD COLUMN IF NOT EXISTS worker_ref text;

DROP FUNCTION IF EXISTS agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint);
DROP FUNCTION IF EXISTS agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text);
DROP FUNCTION IF EXISTS agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text);
DROP FUNCTION IF EXISTS agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint);

CREATE FUNCTION agent.browser_session_register(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_worker text DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM agent.tasks t
      JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.id = p_run
     WHERE t.tenant_id = p_tenant
       AND t.id = p_task
       AND t.owner_user_id = p_owner
       AND t.goal_revision = p_goal
       AND t.active_run_id = p_run
       AND r.task_id = t.id
       AND r.lease_epoch = p_lease
       AND r.lease_owner_ref IS NOT NULL
       AND r.lease_expires_at IS NOT NULL
       AND r.lease_expires_at > clock_timestamp()
       AND (p_worker IS NULL OR r.lease_owner_ref = p_worker)
       AND r.restore_incarnation = v_incarnation
       AND NOT r.cancel_requested
       AND NOT r.pause_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
  ) THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;

  INSERT INTO agent.browser_sessions(
    tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state, generation, restore_incarnation, worker_ref
  ) VALUES (
    p_tenant, p_session, p_owner, p_task, p_run, p_goal, p_lease, 'AGENT', 'ACTIVE', 1, v_incarnation, p_worker
  );
END $$;

CREATE FUNCTION agent.browser_session_check(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_mode text DEFAULT 'AGENT',
  p_worker text DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM agent.browser_sessions s
      JOIN agent.tasks t ON t.tenant_id = s.tenant_id AND t.id = s.task_id
      JOIN agent.runs r ON r.tenant_id = s.tenant_id AND r.id = s.run_id
      JOIN agent.schema_control sc ON sc.singleton
     WHERE s.tenant_id = p_tenant
       AND s.id = p_session
       AND s.owner_user_id = p_owner
       AND s.task_id = p_task
       AND s.run_id = p_run
       AND s.goal_revision = p_goal
       AND s.lease_epoch = p_lease
       AND s.mode = p_mode
       AND s.closed_at IS NULL
       AND s.state <> 'CLOSED'
       AND s.restore_incarnation = sc.restore_incarnation
       AND (s.worker_ref IS NULL OR r.lease_owner_ref = s.worker_ref)
       AND t.owner_user_id = p_owner
       AND t.goal_revision = p_goal
       AND t.active_run_id = s.run_id
       AND r.lease_epoch = s.lease_epoch
       AND r.lease_owner_ref IS NOT NULL
       AND r.lease_expires_at IS NOT NULL
       AND r.lease_expires_at > clock_timestamp()
       AND (p_worker IS NULL OR r.lease_owner_ref = p_worker)
       AND r.restore_incarnation = sc.restore_incarnation
       AND NOT r.cancel_requested
       AND NOT r.pause_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
  ) THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

CREATE FUNCTION agent.browser_session_advance(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_old_run uuid,
  p_old_goal bigint,
  p_old_lease bigint,
  p_new_run uuid,
  p_new_goal bigint,
  p_new_lease bigint,
  p_mode text,
  p_new_worker text DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
  v_incarnation bigint;
BEGIN
  IF p_mode NOT IN ('AGENT', 'HUMAN') THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
  IF p_new_lease <= p_old_lease AND p_new_goal <= p_old_goal AND p_new_run = p_old_run THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;

  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  UPDATE agent.browser_sessions s
     SET run_id = p_new_run,
         goal_revision = p_new_goal,
         lease_epoch = p_new_lease,
         mode = p_mode,
         worker_ref = p_new_worker,
         updated_at = now()
    FROM agent.tasks t, agent.runs r
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.task_id = p_task
     AND s.run_id = p_old_run
     AND s.goal_revision = p_old_goal
     AND s.lease_epoch = p_old_lease
     AND s.mode = 'AGENT'
     AND s.closed_at IS NULL
     AND s.state <> 'CLOSED'
     AND s.restore_incarnation = v_incarnation
     AND t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.goal_revision = p_new_goal
     AND t.active_run_id = p_new_run
     AND r.tenant_id = p_tenant
     AND r.id = p_new_run
     AND r.task_id = p_task
     AND r.lease_epoch = p_new_lease
     AND r.lease_owner_ref IS NOT NULL
     AND r.lease_expires_at IS NOT NULL
     AND r.lease_expires_at > clock_timestamp()
     AND (p_new_worker IS NULL OR r.lease_owner_ref = p_new_worker)
     AND r.restore_incarnation = v_incarnation
     AND NOT r.cancel_requested
     AND NOT r.pause_requested
     AND r.status_code NOT IN ('CANCELLED','CANCELLING','PAUSED','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
     AND agent.scope_active(p_tenant, p_owner, t.workspace_id);

  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

CREATE FUNCTION agent.browser_session_revoke(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_worker text DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
  v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  UPDATE agent.browser_sessions s
     SET state = 'CLOSED',
         closed_at = now(),
         updated_at = now()
    FROM agent.tasks t, agent.runs r
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.task_id = p_task
     AND s.run_id = p_run
     AND s.goal_revision = p_goal
     AND s.lease_epoch = p_lease
     AND s.closed_at IS NULL
     AND s.restore_incarnation = v_incarnation
     AND (s.worker_ref IS NULL OR r.lease_owner_ref = s.worker_ref)
     AND t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.active_run_id = p_run
     AND r.tenant_id = p_tenant
     AND r.id = p_run
     AND r.task_id = p_task
     AND r.lease_epoch = p_lease
     AND r.lease_owner_ref IS NOT NULL
     AND r.lease_expires_at IS NOT NULL
     AND r.lease_expires_at > clock_timestamp()
     AND (p_worker IS NULL OR r.lease_owner_ref = p_worker)
     AND r.restore_incarnation = v_incarnation;

  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

REVOKE ALL ON FUNCTION agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION agent.browser_session_register(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_check(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_advance(uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, bigint, bigint, text, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_revoke(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;

-- Ensure browser_sessions ops/sentinel read visibility matches GRANT SELECT.
DROP POLICY IF EXISTS browser_session_ops_scope ON agent.browser_sessions;
CREATE POLICY browser_session_ops_scope ON agent.browser_sessions FOR SELECT TO aiagent_ops, aiagent_sentinel
  USING (true);

-- Complete tenant-scoped RLS policies for PR #97 Development and Automation roles.
DROP POLICY IF EXISTS dev_cycles_api_scope ON agent.dev_cycles;
CREATE POLICY dev_cycles_api_scope ON agent.dev_cycles TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS dev_cycles_ops_scope ON agent.dev_cycles;
CREATE POLICY dev_cycles_ops_scope ON agent.dev_cycles FOR SELECT TO aiagent_ops USING (true);

DROP POLICY IF EXISTS dev_diff_claims_api_scope ON agent.dev_diff_claims;
CREATE POLICY dev_diff_claims_api_scope ON agent.dev_diff_claims TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS dev_diff_claims_ops_scope ON agent.dev_diff_claims;
CREATE POLICY dev_diff_claims_ops_scope ON agent.dev_diff_claims FOR SELECT TO aiagent_ops USING (true);

DROP POLICY IF EXISTS preview_leases_api_scope ON agent.preview_leases;
CREATE POLICY preview_leases_api_scope ON agent.preview_leases TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS preview_leases_ops_scope ON agent.preview_leases;
CREATE POLICY preview_leases_ops_scope ON agent.preview_leases FOR SELECT TO aiagent_ops USING (true);

DROP POLICY IF EXISTS automation_campaigns_api_scope ON agent.automation_campaigns;
CREATE POLICY automation_campaigns_api_scope ON agent.automation_campaigns TO aiagent_api, aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS automation_campaigns_ops_scope ON agent.automation_campaigns;
CREATE POLICY automation_campaigns_ops_scope ON agent.automation_campaigns FOR SELECT TO aiagent_ops USING (true);

DROP POLICY IF EXISTS automation_watches_api_scope ON agent.automation_watches;
CREATE POLICY automation_watches_api_scope ON agent.automation_watches TO aiagent_api, aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS automation_watches_ops_scope ON agent.automation_watches;
CREATE POLICY automation_watches_ops_scope ON agent.automation_watches FOR SELECT TO aiagent_ops USING (true);

DROP POLICY IF EXISTS automation_watch_slots_api_scope ON agent.automation_watch_slots;
CREATE POLICY automation_watch_slots_api_scope ON agent.automation_watch_slots TO aiagent_api, aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS automation_watch_slots_ops_scope ON agent.automation_watch_slots;
CREATE POLICY automation_watch_slots_ops_scope ON agent.automation_watch_slots FOR SELECT TO aiagent_ops USING (true);


-- === 0010_run_tool_budget.up.sql ===
-- 0010_run_tool_budget: per-Run dedicated tool execution cap enforced atomically by Tool Gateway.

ALTER TABLE agent.runs
  ADD COLUMN IF NOT EXISTS max_tool_calls integer CHECK (max_tool_calls IS NULL OR max_tool_calls >= 1);


-- === 0011_phase5_browser_and_nli.up.sql ===
-- 0011_phase5_browser_and_nli: semantic verifier policy mode + browser HTTPS/storageState/Human Takeover state & functions.

ALTER TABLE agent.task_context_policies
  ADD COLUMN IF NOT EXISTS semantic_verifier_mode text NOT NULL DEFAULT 'HEURISTIC'
    CHECK (semantic_verifier_mode IN ('HEURISTIC', 'LLM_GATED'));

DROP FUNCTION IF EXISTS agent.context_policy(uuid, uuid, uuid, uuid, bigint, text);
CREATE FUNCTION agent.context_policy(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS TABLE(enabled boolean, recipient text, model text, semantic_verifier_mode text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT p.enabled, p.recipient, p.model, p.semantic_verifier_mode
      FROM agent.task_context_policies p
     WHERE p.tenant_id = p_tenant AND p.task_id = p_task AND p.owner_user_id = p_owner;
END $$;
REVOKE ALL ON FUNCTION agent.context_policy(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_policy(uuid, uuid, uuid, uuid, bigint, text) TO aiagent_model_gateway;

DROP FUNCTION IF EXISTS agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text);
CREATE FUNCTION agent.context_policy_lock(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text
) RETURNS TABLE(enabled boolean, recipient text, model text, semantic_verifier_mode text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT p.enabled, p.recipient, p.model, p.semantic_verifier_mode
      FROM agent.task_context_policies p
     WHERE p.tenant_id = p_tenant AND p.task_id = p_task AND p.owner_user_id = p_owner
     FOR SHARE OF p;
END $$;
REVOKE ALL ON FUNCTION agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.context_policy_lock(uuid, uuid, uuid, uuid, bigint, text) TO aiagent_model_gateway;

-- ---------------------------------------------------------------- Browser HTTPS, encrypted storageState & Takeover
ALTER TABLE agent.browser_sessions
  ADD COLUMN IF NOT EXISTS current_url text,
  ADD COLUMN IF NOT EXISTS takeover_reason text,
  ADD COLUMN IF NOT EXISTS last_observation_text text,
  ADD COLUMN IF NOT EXISTS last_observation_truncated boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS last_observation_at timestamptz,
  ADD COLUMN IF NOT EXISTS storage_state_nonce bytea,
  ADD COLUMN IF NOT EXISTS storage_state_ciphertext bytea,
  ADD COLUMN IF NOT EXISTS storage_state_key_id text,
  ADD COLUMN IF NOT EXISTS storage_state_sha256 char(64);

ALTER TABLE agent.browser_sessions
  DROP CONSTRAINT IF EXISTS browser_sessions_storage_state_tuple_chk;
ALTER TABLE agent.browser_sessions
  ADD CONSTRAINT browser_sessions_storage_state_tuple_chk CHECK (
    (
      storage_state_nonce IS NULL
      AND storage_state_ciphertext IS NULL
      AND storage_state_key_id IS NULL
      AND storage_state_sha256 IS NULL
    ) OR (
      storage_state_nonce IS NOT NULL
      AND length(storage_state_nonce) = 12
      AND storage_state_ciphertext IS NOT NULL
      AND storage_state_key_id IS NOT NULL
      AND storage_state_sha256 ~ '^[0-9a-f]{64}$'
    )
  );

CREATE FUNCTION agent.browser_session_record_state(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_mode text,
  p_worker text,
  p_state text,
  p_current_url text,
  p_takeover_reason text,
  p_obs_text text,
  p_obs_truncated boolean,
  p_update_storage boolean DEFAULT false,
  p_storage_nonce bytea DEFAULT NULL,
  p_storage_ciphertext bytea DEFAULT NULL,
  p_storage_key_id text DEFAULT NULL,
  p_storage_sha256 char(64) DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
BEGIN
  IF p_state NOT IN ('ACTIVE', 'PAUSED', 'RECOVERING', 'NEEDS_LOGIN') THEN
    RAISE EXCEPTION 'INVALID_BROWSER_STATE' USING ERRCODE = 'check_violation';
  END IF;

  PERFORM agent.browser_session_check(
    p_tenant, p_session, p_owner, p_task, p_run, p_goal, p_lease, p_mode, p_worker
  );

  UPDATE agent.browser_sessions s
     SET state = p_state,
         current_url = coalesce(p_current_url, s.current_url),
         takeover_reason = p_takeover_reason,
         last_observation_text = coalesce(p_obs_text, s.last_observation_text),
         last_observation_truncated = CASE WHEN p_obs_text IS NOT NULL THEN p_obs_truncated ELSE s.last_observation_truncated END,
         last_observation_at = CASE WHEN p_obs_text IS NOT NULL THEN now() ELSE s.last_observation_at END,
         storage_state_nonce = CASE WHEN p_update_storage THEN p_storage_nonce ELSE s.storage_state_nonce END,
         storage_state_ciphertext = CASE WHEN p_update_storage THEN p_storage_ciphertext ELSE s.storage_state_ciphertext END,
         storage_state_key_id = CASE WHEN p_update_storage THEN p_storage_key_id ELSE s.storage_state_key_id END,
         storage_state_sha256 = CASE WHEN p_update_storage THEN p_storage_sha256 ELSE s.storage_state_sha256 END,
         updated_at = now()
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.closed_at IS NULL;

  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows <> 1 THEN
    RAISE EXCEPTION 'STALE_LEASE' USING ERRCODE = 'check_violation';
  END IF;
END $$;

CREATE FUNCTION agent.browser_session_fetch_storage_state(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_mode text DEFAULT 'AGENT',
  p_worker text DEFAULT NULL
) RETURNS TABLE(
  storage_state_nonce bytea,
  storage_state_ciphertext bytea,
  storage_state_key_id text,
  storage_state_sha256 char(64)
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  PERFORM agent.browser_session_check(
    p_tenant, p_session, p_owner, p_task, p_run, p_goal, p_lease, p_mode, p_worker
  );
  RETURN QUERY
    SELECT s.storage_state_nonce, s.storage_state_ciphertext, s.storage_state_key_id, s.storage_state_sha256
      FROM agent.browser_sessions s
     WHERE s.tenant_id = p_tenant
       AND s.id = p_session
       AND s.owner_user_id = p_owner
       AND s.closed_at IS NULL;
END $$;

CREATE FUNCTION agent.browser_session_read_status(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_goal bigint,
  p_lease bigint,
  p_mode text DEFAULT 'AGENT',
  p_worker text DEFAULT NULL
) RETURNS TABLE(
  state text,
  mode text,
  generation integer,
  current_url text,
  takeover_reason text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  PERFORM agent.browser_session_check(
    p_tenant, p_session, p_owner, p_task, p_run, p_goal, p_lease, p_mode, p_worker
  );
  RETURN QUERY
    SELECT s.state, s.mode, s.generation, s.current_url, s.takeover_reason
      FROM agent.browser_sessions s
     WHERE s.tenant_id = p_tenant
       AND s.id = p_session
       AND s.owner_user_id = p_owner
       AND s.closed_at IS NULL;
END $$;

CREATE FUNCTION agent.browser_session_takeover_start(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_reason text DEFAULT 'USER_REQUESTED'
) RETURNS TABLE(generation integer, goal_revision bigint, lease_epoch bigint, state text, mode text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  RETURN QUERY
    UPDATE agent.browser_sessions s
       SET mode = 'HUMAN',
           state = 'PAUSED',
           takeover_reason = coalesce(nullif(p_reason, ''), s.takeover_reason, 'USER_REQUESTED'),
           updated_at = now()
      FROM agent.tasks t, agent.runs r
     WHERE s.tenant_id = p_tenant
       AND s.id = p_session
       AND s.owner_user_id = p_owner
       AND s.closed_at IS NULL
       AND s.state IN ('ACTIVE', 'PAUSED', 'NEEDS_LOGIN')
       AND s.restore_incarnation = v_incarnation
       AND t.tenant_id = s.tenant_id
       AND t.id = s.task_id
       AND t.owner_user_id = p_owner
       AND t.active_run_id = s.run_id
       AND r.tenant_id = s.tenant_id
       AND r.id = s.run_id
       AND r.restore_incarnation = v_incarnation
       AND NOT r.cancel_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
   RETURNING s.generation, s.goal_revision, s.lease_epoch, s.state, s.mode;
END $$;

CREATE FUNCTION agent.browser_session_takeover_complete(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid
) RETURNS TABLE(generation integer, goal_revision bigint, lease_epoch bigint, state text, mode text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_incarnation bigint;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  RETURN QUERY
    UPDATE agent.browser_sessions s
       SET mode = 'AGENT',
           state = 'ACTIVE',
           generation = s.generation + 1,
           takeover_reason = NULL,
           updated_at = now()
      FROM agent.tasks t, agent.runs r
     WHERE s.tenant_id = p_tenant
       AND s.id = p_session
       AND s.owner_user_id = p_owner
       AND s.closed_at IS NULL
       AND s.mode = 'HUMAN'
       AND s.state IN ('PAUSED', 'NEEDS_LOGIN')
       AND s.restore_incarnation = v_incarnation
       AND t.tenant_id = s.tenant_id
       AND t.id = s.task_id
       AND t.owner_user_id = p_owner
       AND t.active_run_id = s.run_id
       AND r.tenant_id = s.tenant_id
       AND r.id = s.run_id
       AND r.restore_incarnation = v_incarnation
       AND NOT r.cancel_requested
       AND r.status_code NOT IN ('CANCELLED','CANCELLING','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id)
   RETURNING s.generation, s.goal_revision, s.lease_epoch, s.state, s.mode;
END $$;

CREATE FUNCTION agent.browser_session_takeover_set_storage(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid,
  p_storage_nonce bytea,
  p_storage_ciphertext bytea,
  p_storage_key_id text,
  p_storage_sha256 char(64),
  p_obs_text text DEFAULT NULL,
  p_obs_truncated boolean DEFAULT false,
  p_current_url text DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_incarnation bigint;
  v_rows integer;
BEGIN
  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  UPDATE agent.browser_sessions s
     SET storage_state_nonce = p_storage_nonce,
         storage_state_ciphertext = p_storage_ciphertext,
         storage_state_key_id = p_storage_key_id,
         storage_state_sha256 = p_storage_sha256,
         current_url = coalesce(p_current_url, s.current_url),
         last_observation_text = coalesce(p_obs_text, s.last_observation_text),
         last_observation_truncated = CASE WHEN p_obs_text IS NOT NULL THEN p_obs_truncated ELSE s.last_observation_truncated END,
         last_observation_at = CASE WHEN p_obs_text IS NOT NULL THEN now() ELSE s.last_observation_at END,
         updated_at = now()
    FROM agent.tasks t, agent.runs r
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.closed_at IS NULL
     AND s.mode = 'HUMAN'
     AND s.state IN ('PAUSED', 'NEEDS_LOGIN')
     AND s.restore_incarnation = v_incarnation
     AND t.tenant_id = s.tenant_id
     AND t.id = s.task_id
     AND t.owner_user_id = p_owner
     AND t.active_run_id = s.run_id
     AND r.tenant_id = s.tenant_id
     AND r.id = s.run_id
     AND r.restore_incarnation = v_incarnation
     AND NOT r.cancel_requested
     AND r.status_code NOT IN ('CANCELLED','CANCELLING','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')
     AND agent.scope_active(p_tenant, p_owner, t.workspace_id);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_rows = 1;
END $$;

CREATE FUNCTION agent.browser_session_takeover_abort(
  p_tenant uuid,
  p_session uuid,
  p_owner uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
BEGIN
  UPDATE agent.browser_sessions s
     SET state = 'CLOSED',
         closed_at = now(),
         takeover_reason = 'ABORTED_BY_OWNER',
         current_url = NULL,
         last_observation_text = NULL,
         last_observation_truncated = false,
         last_observation_at = NULL,
         storage_state_nonce = NULL,
         storage_state_ciphertext = NULL,
         storage_state_key_id = NULL,
         storage_state_sha256 = NULL,
         updated_at = now()
   WHERE s.tenant_id = p_tenant
     AND s.id = p_session
     AND s.owner_user_id = p_owner
     AND s.closed_at IS NULL;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_rows = 1;
END $$;

REVOKE ALL ON FUNCTION agent.browser_session_record_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, text, text, boolean, boolean, bytea, bytea, text, char) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_fetch_storage_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_read_status(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_takeover_start(uuid, uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_takeover_set_storage(uuid, uuid, uuid, bytea, bytea, text, char, text, boolean, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_takeover_complete(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.browser_session_takeover_abort(uuid, uuid, uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION agent.browser_session_record_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, text, text, boolean, boolean, bytea, bytea, text, char)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_fetch_storage_state(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_read_status(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text)
  TO aiagent_tool_gateway, aiagent_runtime, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_takeover_start(uuid, uuid, uuid, text)
  TO aiagent_api, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_takeover_set_storage(uuid, uuid, uuid, bytea, bytea, text, char, text, boolean, text)
  TO aiagent_api, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_takeover_complete(uuid, uuid, uuid)
  TO aiagent_api, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.browser_session_takeover_abort(uuid, uuid, uuid)
  TO aiagent_api, aiagent_ops;

CREATE FUNCTION agent.browser_session_wipe_on_close() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.state = 'CLOSED' OR NEW.closed_at IS NOT NULL THEN
    NEW.current_url := NULL;
    NEW.last_observation_text := NULL;
    NEW.last_observation_truncated := false;
    NEW.last_observation_at := NULL;
    NEW.storage_state_nonce := NULL;
    NEW.storage_state_ciphertext := NULL;
    NEW.storage_state_key_id := NULL;
    NEW.storage_state_sha256 := NULL;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER browser_session_wipe_closed
  BEFORE UPDATE ON agent.browser_sessions
  FOR EACH ROW EXECUTE FUNCTION agent.browser_session_wipe_on_close();

CREATE TABLE IF NOT EXISTS agent.human_takeover_nonces (
  nonce text PRIMARY KEY,
  tenant_id uuid NOT NULL,
  session_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS human_takeover_nonces_expires_idx ON agent.human_takeover_nonces (expires_at);
ALTER TABLE agent.human_takeover_nonces ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS human_takeover_nonces_sentinel_all ON agent.human_takeover_nonces;
CREATE POLICY human_takeover_nonces_sentinel_all ON agent.human_takeover_nonces
  FOR ALL TO aiagent_sentinel USING (true) WITH CHECK (true);
REVOKE ALL ON agent.human_takeover_nonces FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON agent.human_takeover_nonces TO aiagent_sentinel;


-- === 0012_web_sessions_and_notifications.up.sql ===
-- 0012_web_sessions_and_notifications: HttpOnly Web sessions (CSRF-bound) + Notification bindings, intents, attempts & delivery nonces.

CREATE TABLE agent.web_sessions (
  id uuid NOT NULL PRIMARY KEY,
  session_sha256 char(64) NOT NULL UNIQUE CHECK (session_sha256 ~ '^[0-9a-f]{64}$'),
  csrf_token text NOT NULL CHECK (length(csrf_token) BETWEEN 32 AND 128),
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  FOREIGN KEY (tenant_id, workspace_id, user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);
CREATE INDEX web_sessions_expires_idx ON agent.web_sessions (expires_at);
CREATE INDEX web_sessions_owner_idx ON agent.web_sessions (tenant_id, user_id, expires_at DESC);

ALTER TABLE agent.web_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.web_sessions FROM PUBLIC;
CREATE POLICY web_sessions_api_tenant ON agent.web_sessions TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY web_sessions_ops_all ON agent.web_sessions TO aiagent_ops USING (true) WITH CHECK (true);
GRANT SELECT ON agent.web_sessions TO aiagent_ops;

CREATE FUNCTION agent.create_web_session(
  p_token_sha256 text,
  p_session_id uuid,
  p_session_sha256 text,
  p_csrf_token text,
  p_ttl_secs integer
) RETURNS TABLE(session_id uuid, tenant_id uuid, user_id uuid, workspace_id uuid, csrf_token text, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_tenant uuid;
  v_user uuid;
  v_workspace uuid;
  v_expires timestamptz;
BEGIN
  IF p_ttl_secs IS NULL OR p_ttl_secs < 60 OR p_ttl_secs > 604800 THEN
    RAISE EXCEPTION 'invalid session ttl' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  SELECT c.tenant_id, c.user_id, c.workspace_id
    INTO v_tenant, v_user, v_workspace
    FROM agent.api_credentials c
    JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
    JOIN agent.tenants t ON t.id = c.tenant_id
    JOIN agent.users u ON u.id = c.user_id
    JOIN agent.workspaces w ON w.tenant_id = c.tenant_id AND w.id = c.workspace_id AND w.owner_user_id = c.user_id
   WHERE c.token_sha256 = p_token_sha256
     AND c.revoked_at IS NULL
     AND (c.expires_at IS NULL OR c.expires_at > clock_timestamp())
     AND m.disabled_at IS NULL
     AND t.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
   LIMIT 1;
  IF v_tenant IS NULL THEN
    RETURN;
  END IF;
  v_expires := clock_timestamp() + make_interval(secs => p_ttl_secs);
  INSERT INTO agent.web_sessions(id, session_sha256, csrf_token, tenant_id, user_id, workspace_id, expires_at)
  VALUES (p_session_id, p_session_sha256, p_csrf_token, v_tenant, v_user, v_workspace, v_expires);
  RETURN QUERY SELECT p_session_id, v_tenant, v_user, v_workspace, p_csrf_token, v_expires;
END $$;

CREATE FUNCTION agent.resolve_web_session(p_session_sha256 text)
RETURNS TABLE(session_id uuid, tenant_id uuid, user_id uuid, workspace_id uuid, csrf_token text, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT s.id, s.tenant_id, s.user_id, s.workspace_id, s.csrf_token, s.expires_at
    FROM agent.web_sessions s
    JOIN agent.tenant_memberships m ON m.tenant_id = s.tenant_id AND m.user_id = s.user_id
    JOIN agent.tenants t ON t.id = s.tenant_id
    JOIN agent.users u ON u.id = s.user_id
    JOIN agent.workspaces w ON w.tenant_id = s.tenant_id AND w.id = s.workspace_id AND w.owner_user_id = s.user_id
   WHERE s.session_sha256 = p_session_sha256
     AND s.revoked_at IS NULL
     AND s.expires_at > clock_timestamp()
     AND m.disabled_at IS NULL
     AND t.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
$$;

CREATE FUNCTION agent.revoke_web_session(p_session_sha256 text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
BEGIN
  UPDATE agent.web_sessions
     SET revoked_at = clock_timestamp()
   WHERE session_sha256 = p_session_sha256 AND revoked_at IS NULL;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_rows = 1;
END $$;

REVOKE ALL ON FUNCTION agent.create_web_session(text, uuid, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.resolve_web_session(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.revoke_web_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.create_web_session(text, uuid, text, text, integer) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.resolve_web_session(text) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.revoke_web_session(text) TO aiagent_api;

-- ---------------------------------------------------------------- Notification Bindings & Outbox Delivery Ledger (NOT-001..016)
CREATE TABLE agent.notification_bindings (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  channel text NOT NULL CHECK (channel IN ('webhook', 'telegram')),
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
  destination_scheme text NOT NULL CHECK (destination_scheme IN ('https', 'http')),
  destination_host text NOT NULL CHECK (destination_host ~ '^[a-z0-9.-]{1,253}$'),
  destination_port integer NOT NULL CHECK (destination_port BETWEEN 1 AND 65535),
  redacted_target text NOT NULL CHECK (length(redacted_target) BETWEEN 1 AND 256),
  secret_nonce bytea NOT NULL,
  secret_ciphertext bytea NOT NULL,
  secret_key_id text NOT NULL,
  secret_sha256 char(64) NOT NULL CHECK (secret_sha256 ~ '^[0-9a-f]{64}$'),
  binding_version bigint NOT NULL DEFAULT 1 CHECK (binding_version >= 1),
  consent_granted boolean NOT NULL DEFAULT false,
  consent_version bigint NOT NULL DEFAULT 1 CHECK (consent_version >= 1),
  quiet_start_hour smallint CHECK (quiet_start_hour BETWEEN 0 AND 23),
  quiet_end_hour smallint CHECK (quiet_end_hour BETWEEN 0 AND 23),
  timezone_id text NOT NULL DEFAULT 'UTC' CHECK (length(timezone_id) BETWEEN 1 AND 64),
  opted_out_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  CHECK ((quiet_start_hour IS NULL AND quiet_end_hour IS NULL) OR (quiet_start_hour IS NOT NULL AND quiet_end_hour IS NOT NULL))
);
CREATE INDEX notification_bindings_owner_idx ON agent.notification_bindings (tenant_id, owner_user_id, created_at DESC);

CREATE TABLE agent.notification_intents (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  binding_id uuid NOT NULL,
  binding_version bigint NOT NULL CHECK (binding_version >= 1),
  consent_version bigint NOT NULL CHECK (consent_version >= 1),
  semantic_event_key text NOT NULL CHECK (length(semantic_event_key) BETWEEN 1 AND 200),
  delivery_purpose text NOT NULL DEFAULT 'alert' CHECK (length(delivery_purpose) BETWEEN 1 AND 64),
  source_kind text NOT NULL CHECK (source_kind IN ('watch', 'task', 'campaign', 'system')),
  source_ref text NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 200),
  evidence_urls_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_urls_json) = 'array'),
  observed_at timestamptz NOT NULL DEFAULT now(),
  priority text NOT NULL DEFAULT 'standard' CHECK (priority IN ('critical', 'standard', 'low')),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  summary_text text NOT NULL CHECK (length(summary_text) BETWEEN 1 AND 4000),
  status text NOT NULL DEFAULT 'QUEUED' CHECK (
    status IN ('QUEUED','DEFERRED_QUIET_HOURS','SENDING','PROVIDER_ACCEPTED','DELIVERY_UNKNOWN','FAILED','SUPPRESSED','READ')
  ),
  not_before_at timestamptz NOT NULL DEFAULT now(),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
  lease_owner_ref text,
  lease_until timestamptz,
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  last_error_code text,
  provider_receipt_ref text,
  delivered_at timestamptz,
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, binding_id, semantic_event_key, delivery_purpose),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES agent.notification_bindings(tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);
CREATE INDEX notification_intents_ready_idx
  ON agent.notification_intents (next_attempt_at, not_before_at, id)
  WHERE status IN ('QUEUED', 'DEFERRED_QUIET_HOURS');
CREATE INDEX notification_intents_owner_idx
  ON agent.notification_intents (tenant_id, owner_user_id, created_at DESC);

CREATE TABLE agent.notification_attempts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  intent_id uuid NOT NULL,
  binding_id uuid NOT NULL,
  attempt_no integer NOT NULL CHECK (attempt_no >= 1),
  send_token text NOT NULL CHECK (length(send_token) BETWEEN 8 AND 128),
  claimed_lease_epoch bigint NOT NULL CHECK (claimed_lease_epoch >= 1),
  request_path_sha256 char(64) CHECK (request_path_sha256 IS NULL OR request_path_sha256 ~ '^[0-9a-f]{64}$'),
  request_body_sha256 char(64) CHECK (request_body_sha256 IS NULL OR request_body_sha256 ~ '^[0-9a-f]{64}$'),
  permit_issued_at timestamptz,
  permit_nonce text UNIQUE CHECK (permit_nonce IS NULL OR permit_nonce ~ '^[0-9a-f]{24}$'),
  disposition text NOT NULL CHECK (
    disposition IN ('NOT_STARTED','TRANSPORT_REJECTED','PROVIDER_ACCEPTED','UNKNOWN','PERMANENT_FAILURE')
  ),
  provider_receipt_ref text,
  error_code text,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, intent_id, attempt_no),
  FOREIGN KEY (tenant_id, intent_id) REFERENCES agent.notification_intents(tenant_id, id),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES agent.notification_bindings(tenant_id, id)
);

CREATE TABLE agent.notification_delivery_nonces (
  nonce text PRIMARY KEY,
  tenant_id uuid NOT NULL,
  intent_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notification_delivery_nonces_expires_idx ON agent.notification_delivery_nonces (expires_at);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['notification_bindings','notification_intents','notification_attempts'] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('REVOKE ALL ON TABLE agent.%I FROM PUBLIC', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_sentinel, aiagent_ops
      USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;

-- Notification delivery and secrets are restricted to the API control-plane boundary and ops read-only audit;
-- Tool Gateway and Relay never receive SELECT/UPDATE access to notification_bindings secrets or intents.
GRANT SELECT, INSERT, UPDATE ON agent.notification_bindings, agent.notification_intents, agent.notification_attempts
  TO aiagent_api;
GRANT SELECT (
  tenant_id, id, owner_user_id, workspace_id, channel, destination_scheme, destination_host, destination_port,
  binding_version, consent_granted, consent_version, opted_out_at, revoked_at
) ON agent.notification_bindings TO aiagent_sentinel;
GRANT SELECT ON agent.notification_intents TO aiagent_sentinel;
GRANT SELECT (
  tenant_id, id, intent_id, binding_id, attempt_no, send_token, claimed_lease_epoch, disposition,
  request_path_sha256, request_body_sha256, permit_issued_at, permit_nonce
) ON agent.notification_attempts TO aiagent_sentinel;
GRANT UPDATE (permit_issued_at, permit_nonce) ON agent.notification_attempts TO aiagent_sentinel;
GRANT SELECT ON agent.notification_bindings, agent.notification_intents, agent.notification_attempts TO aiagent_ops;
GRANT UPDATE (dispatched_at, relay_lease_epoch, relay_owner_ref, relay_lease_until, dispatch_attempts, next_attempt_at, last_error_code)
  ON agent.outbox_messages TO aiagent_api;

ALTER TABLE agent.automation_watches
  ADD COLUMN IF NOT EXISTS local_hour smallint NOT NULL DEFAULT 9 CHECK (local_hour BETWEEN 0 AND 23),
  ADD COLUMN IF NOT EXISTS local_minute smallint NOT NULL DEFAULT 0 CHECK (local_minute BETWEEN 0 AND 59);

ALTER TABLE agent.notification_delivery_nonces ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.notification_delivery_nonces FROM PUBLIC;
CREATE POLICY notification_delivery_nonces_sentinel_all ON agent.notification_delivery_nonces
  FOR ALL TO aiagent_sentinel USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, DELETE ON agent.notification_delivery_nonces TO aiagent_sentinel;


-- === 0013_execution_authority.up.sql ===
-- Canonical B2 execution authority metadata. No Artifact bytes or service endpoint
-- is created here. Operator-provisioned bindings/recipes are distinct from
-- model proposals and are inaccessible to runtime/API writers.

-- Scope locks serialize publication/registration with membership and workspace
-- disablement. Only the trusted Tool Gateway may request this narrow lock.
CREATE FUNCTION agent.execution_lock_scope(p_tenant uuid, p_owner uuid, p_workspace uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  PERFORM 1 FROM agent.tenants WHERE id = p_tenant AND disabled_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'SCOPE_REVOKED' USING ERRCODE = 'insufficient_privilege'; END IF;
  PERFORM 1 FROM agent.users WHERE id = p_owner AND disabled_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'SCOPE_REVOKED' USING ERRCODE = 'insufficient_privilege'; END IF;
  PERFORM 1 FROM agent.tenant_memberships
    WHERE tenant_id = p_tenant AND user_id = p_owner AND disabled_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'SCOPE_REVOKED' USING ERRCODE = 'insufficient_privilege'; END IF;
  PERFORM 1 FROM agent.workspaces
    WHERE tenant_id = p_tenant AND id = p_workspace AND owner_user_id = p_owner AND disabled_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'SCOPE_REVOKED' USING ERRCODE = 'insufficient_privilege'; END IF;
END $$;
REVOKE ALL ON FUNCTION agent.execution_lock_scope(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_lock_scope(uuid, uuid, uuid) TO aiagent_tool_gateway;

CREATE TABLE agent.repository_bindings (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  repository_ref text NOT NULL CHECK (length(repository_ref) BETWEEN 3 AND 256
    AND repository_ref ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
    AND split_part(repository_ref, '/', 1) NOT IN ('.', '..')
    AND split_part(repository_ref, '/', 2) NOT IN ('.', '..')),
  approved_commit text NOT NULL CHECK (approved_commit ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  workspace_revision bigint NOT NULL CHECK (workspace_revision >= 1),
  generation bigint NOT NULL DEFAULT 1 CHECK (generation >= 1),
  lock_token smallint NOT NULL DEFAULT 0 CHECK (lock_token = 0),
  approval_ref text NOT NULL CHECK (length(approval_ref) BETWEEN 1 AND 256),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, workspace_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);

CREATE FUNCTION agent.repository_binding_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.tenant_id <> OLD.tenant_id OR NEW.id <> OLD.id OR NEW.owner_user_id <> OLD.owner_user_id
     OR NEW.workspace_id <> OLD.workspace_id OR NEW.repository_ref <> OLD.repository_ref
     OR NEW.generation <> OLD.generation + 1
     OR (NOT OLD.active AND NEW.active)
     OR NEW.workspace_revision < OLD.workspace_revision
     OR (NEW.approved_commit <> OLD.approved_commit AND NEW.workspace_revision <= OLD.workspace_revision)
  THEN
    RAISE EXCEPTION 'INVALID_BINDING_UPDATE' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER repository_binding_update_guard BEFORE UPDATE ON agent.repository_bindings
  FOR EACH ROW EXECUTE FUNCTION agent.repository_binding_guard();

CREATE TABLE agent.workspace_snapshot_attestations (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  binding_id uuid NOT NULL,
  binding_generation bigint NOT NULL CHECK (binding_generation >= 1),
  workspace_revision bigint NOT NULL CHECK (workspace_revision >= 1),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  tree_sha text NOT NULL CHECK (tree_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$' AND length(tree_sha) = length(commit_sha)),
  manifest_sha256 char(64) NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
  source_sha256 char(64) NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
  source_bytes bigint NOT NULL CHECK (source_bytes BETWEEN 1 AND 134217728),
  hash_strength text NOT NULL CHECK (hash_strength IN ('LEGACY_SHA1', 'SHA256')),
  CHECK ((length(commit_sha) = 40 AND hash_strength = 'LEGACY_SHA1') OR
         (length(commit_sha) = 64 AND hash_strength = 'SHA256')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, workspace_id, id),
  UNIQUE (tenant_id, binding_id, workspace_revision),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, workspace_id, binding_id) REFERENCES agent.repository_bindings(tenant_id, workspace_id, id)
);

CREATE TABLE agent.workspace_snapshot_heads (
  tenant_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  snapshot_id uuid NOT NULL,
  PRIMARY KEY (tenant_id, workspace_id),
  FOREIGN KEY (tenant_id, workspace_id, snapshot_id)
    REFERENCES agent.workspace_snapshot_attestations(tenant_id, workspace_id, id)
);

CREATE TABLE agent.execution_recipe_approvals (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  cycle_id text NOT NULL,
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  plan_sha256 char(64) NOT NULL CHECK (plan_sha256 ~ '^[0-9a-f]{64}$'),
  plan_json jsonb NOT NULL CHECK (jsonb_typeof(plan_json) = 'object'),
  kind text NOT NULL CHECK (kind IN ('build', 'test', 'static-check', 'index')),
  test_id text CHECK (test_id IS NULL OR length(test_id) BETWEEN 1 AND 256),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  template_sha256 char(64) NOT NULL CHECK (template_sha256 ~ '^[0-9a-f]{64}$'),
  recipe_sha256 char(64) NOT NULL CHECK (recipe_sha256 ~ '^[0-9a-f]{64}$'),
  toolchain_sha256 char(64) NOT NULL CHECK (toolchain_sha256 ~ '^[0-9a-f]{64}$'),
  image_digest text NOT NULL CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
  approval_ref text NOT NULL CHECK (length(approval_ref) BETWEEN 1 AND 256),
  active boolean NOT NULL DEFAULT true,
  lock_token smallint NOT NULL DEFAULT 0 CHECK (lock_token = 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  CHECK ((kind = 'test') = (test_id IS NOT NULL))
);

CREATE FUNCTION agent.execution_recipe_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER execution_recipe_update_guard BEFORE UPDATE ON agent.execution_recipe_approvals
  FOR EACH ROW EXECUTE FUNCTION agent.execution_recipe_guard();

CREATE TABLE agent.execution_instances (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  lease_epoch bigint NOT NULL CHECK (lease_epoch >= 0),
  worker_ref text NOT NULL CHECK (length(worker_ref) BETWEEN 1 AND 256),
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 1),
  tool_intent_id uuid NOT NULL,
  tool_attempt_id uuid NOT NULL,
  snapshot_id uuid NOT NULL,
  recipe_id uuid NOT NULL,
  binding_sha256 char(64) NOT NULL CHECK (binding_sha256 ~ '^[0-9a-f]{64}$'),
  lock_token smallint NOT NULL DEFAULT 0 CHECK (lock_token = 0),
  state text NOT NULL CHECK (state IN ('PREPARED', 'RUNNING', 'FINISHED', 'PUBLISHED', 'REVOKED', 'UNKNOWN')),
  capture_sha256 char(64) CHECK (capture_sha256 IS NULL OR capture_sha256 ~ '^[0-9a-f]{64}$'),
  capture_bytes integer CHECK (capture_bytes IS NULL OR capture_bytes BETWEEN 1 AND 4194304),
  capture_proof_sha256 char(64) CHECK (capture_proof_sha256 IS NULL OR capture_proof_sha256 ~ '^[0-9a-f]{64}$'),
  artifact_sha256 char(64) CHECK (artifact_sha256 IS NULL OR artifact_sha256 ~ '^[0-9a-f]{64}$'),
  artifact_bytes integer CHECK (artifact_bytes IS NULL OR artifact_bytes BETWEEN 1 AND 4194304),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, tool_attempt_id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, tool_intent_id) REFERENCES agent.tool_intents(tenant_id, id),
  FOREIGN KEY (tenant_id, tool_attempt_id) REFERENCES agent.tool_attempts(tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, snapshot_id) REFERENCES agent.workspace_snapshot_attestations(tenant_id, workspace_id, id),
  FOREIGN KEY (tenant_id, recipe_id) REFERENCES agent.execution_recipe_approvals(tenant_id, id),
  CHECK ((capture_sha256 IS NULL) = (capture_bytes IS NULL)),
  CHECK ((capture_sha256 IS NULL) = (capture_proof_sha256 IS NULL)),
  CHECK (state NOT IN ('FINISHED','PUBLISHED') OR capture_sha256 IS NOT NULL),
  CHECK ((artifact_sha256 IS NULL) = (artifact_bytes IS NULL)),
  CHECK (id <> tool_attempt_id),
  CHECK ((state = 'PUBLISHED') = (artifact_sha256 IS NOT NULL))
);

CREATE FUNCTION agent.execution_instance_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'PREPARED' OR NEW.capture_sha256 IS NOT NULL OR NEW.artifact_sha256 IS NOT NULL OR NEW.artifact_bytes IS NOT NULL THEN
      RAISE EXCEPTION 'INVALID_EXECUTION_INSERT' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF ROW(NEW.tenant_id, NEW.id, NEW.owner_user_id, NEW.workspace_id, NEW.task_id, NEW.run_id, NEW.goal_revision,
         NEW.lease_epoch, NEW.worker_ref, NEW.restore_incarnation, NEW.tool_intent_id, NEW.tool_attempt_id,
         NEW.snapshot_id, NEW.recipe_id, NEW.binding_sha256, NEW.created_at)
     IS DISTINCT FROM
     ROW(OLD.tenant_id, OLD.id, OLD.owner_user_id, OLD.workspace_id, OLD.task_id, OLD.run_id, OLD.goal_revision,
         OLD.lease_epoch, OLD.worker_ref, OLD.restore_incarnation, OLD.tool_intent_id, OLD.tool_attempt_id,
         OLD.snapshot_id, OLD.recipe_id, OLD.binding_sha256, OLD.created_at)
     OR (OLD.state = 'PREPARED' AND NEW.state NOT IN ('PREPARED','RUNNING','REVOKED','UNKNOWN'))
     OR (OLD.state = 'RUNNING' AND NEW.state NOT IN ('RUNNING','FINISHED','REVOKED','UNKNOWN'))
     OR (OLD.state = 'FINISHED' AND NEW.state NOT IN ('FINISHED','PUBLISHED','REVOKED','UNKNOWN'))
     OR (OLD.state IN ('PUBLISHED','REVOKED','UNKNOWN') AND NEW.state <> OLD.state)
     OR (ROW(NEW.capture_sha256,NEW.capture_bytes,NEW.capture_proof_sha256) IS DISTINCT FROM
             ROW(OLD.capture_sha256,OLD.capture_bytes,OLD.capture_proof_sha256)
         AND NOT (OLD.state='RUNNING' AND NEW.state='FINISHED' AND OLD.capture_sha256 IS NULL))
     OR (OLD.state = 'PUBLISHED' AND ROW(NEW.artifact_sha256,NEW.artifact_bytes) IS DISTINCT FROM
                                     ROW(OLD.artifact_sha256,OLD.artifact_bytes))
  THEN
    RAISE EXCEPTION 'INVALID_EXECUTION_UPDATE' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER execution_instance_update_guard BEFORE INSERT OR UPDATE ON agent.execution_instances
  FOR EACH ROW EXECUTE FUNCTION agent.execution_instance_guard();

ALTER TABLE agent.repository_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.workspace_snapshot_attestations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.workspace_snapshot_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.execution_recipe_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.execution_instances ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.repository_bindings, agent.workspace_snapshot_attestations, agent.workspace_snapshot_heads,
  agent.execution_recipe_approvals, agent.execution_instances FROM PUBLIC;

CREATE POLICY repo_binding_ops ON agent.repository_bindings TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY snapshot_ops ON agent.workspace_snapshot_attestations TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY snapshot_heads_ops ON agent.workspace_snapshot_heads TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY execution_recipes_ops ON agent.execution_recipe_approvals TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY executions_ops ON agent.execution_instances TO aiagent_ops USING (true) WITH CHECK (true);

CREATE POLICY repo_binding_gateway ON agent.repository_bindings TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY snapshot_gateway ON agent.workspace_snapshot_attestations TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY snapshot_heads_gateway ON agent.workspace_snapshot_heads TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY execution_recipes_gateway ON agent.execution_recipe_approvals TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY executions_gateway ON agent.execution_instances TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON agent.repository_bindings, agent.execution_recipe_approvals TO aiagent_ops;
GRANT SELECT ON agent.workspace_snapshot_attestations, agent.workspace_snapshot_heads, agent.execution_instances TO aiagent_ops;
-- Row locks require UPDATE privilege on at least one column. A constrained
-- dummy column permits locking but cannot change approval-bearing fields.
GRANT SELECT ON agent.repository_bindings, agent.execution_recipe_approvals TO aiagent_tool_gateway;
GRANT UPDATE (lock_token) ON agent.repository_bindings, agent.execution_recipe_approvals TO aiagent_tool_gateway;
GRANT SELECT, INSERT ON agent.workspace_snapshot_attestations TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.workspace_snapshot_heads TO aiagent_tool_gateway;
GRANT SELECT, INSERT ON agent.execution_instances TO aiagent_tool_gateway;
GRANT UPDATE (lock_token) ON agent.execution_instances TO aiagent_tool_gateway;

-- Encrypted execution Artifacts are separate from Context raw/summary and are
-- never exposed to model dispatch. The Tool Gateway has only narrow function
-- access; no process role receives direct table privileges.
CREATE TABLE agent.execution_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  execution_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  plaintext_sha256 char(64) NOT NULL CHECK (plaintext_sha256 ~ '^[0-9a-f]{64}$'),
  byte_length integer NOT NULL CHECK (byte_length BETWEEN 1 AND 4194304),
  coverage text NOT NULL CHECK (coverage IN ('VALIDATED', 'PARTIAL')),
  origin_trust text NOT NULL DEFAULT 'UNVERIFIED' CHECK (origin_trust = 'UNVERIFIED'),
  key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
  ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = byte_length + 16),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, execution_id),
  FOREIGN KEY (tenant_id, execution_id) REFERENCES agent.execution_instances(tenant_id, id),
  CHECK (expires_at > created_at)
);
ALTER TABLE agent.execution_artifacts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.execution_artifacts FROM PUBLIC;

-- The lock order is scope -> task -> run -> workspace advisory lock -> head /
-- binding -> recipe -> cycle -> attempt / intent -> execution. The caller must
-- still authenticate the Supervisor result before marking FINISHED. No public
-- receipt/FINISHED transition is supplied by this migration.
CREATE FUNCTION agent.execution_artifact_lock(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid
) RETURNS agent.execution_instances
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  t agent.tasks%ROWTYPE;
  r agent.runs%ROWTYPE;
  hint agent.execution_instances%ROWTYPE;
  e agent.execution_instances%ROWTYPE;
  snap agent.workspace_snapshot_attestations%ROWTYPE;
  binding agent.repository_bindings%ROWTYPE;
  recipe agent.execution_recipe_approvals%ROWTYPE;
  cycle agent.dev_cycles%ROWTYPE;
  attempt agent.tool_attempts%ROWTYPE;
  intent agent.tool_intents%ROWTYPE;
  current_snapshot uuid;
  incarnation bigint;
BEGIN
  PERFORM agent.execution_lock_scope(p_tenant, p_owner, p_workspace);
  SELECT * INTO t FROM agent.tasks WHERE tenant_id=p_tenant AND id=p_task FOR UPDATE;
  SELECT * INTO r FROM agent.runs WHERE tenant_id=p_tenant AND id=p_run AND task_id=p_task FOR UPDATE;
  SELECT restore_incarnation INTO incarnation FROM agent.schema_control WHERE singleton;
  IF t.id IS NULL OR r.id IS NULL OR incarnation IS NULL OR t.owner_user_id <> p_owner
     OR t.workspace_id <> p_workspace OR t.active_run_id <> p_run OR t.goal_revision <> p_goal
     OR r.lease_epoch <> p_lease OR r.lease_owner_ref IS DISTINCT FROM p_worker
     OR r.lease_expires_at IS NULL OR r.lease_expires_at <= clock_timestamp()
     OR r.restore_incarnation <> p_restore OR incarnation <> p_restore
     OR r.cancel_requested OR r.pause_requested OR r.status_code NOT IN ('CLAIMED','RUNNING')
  THEN RAISE EXCEPTION 'STALE_EXECUTION' USING ERRCODE = 'insufficient_privilege'; END IF;
  SELECT * INTO hint FROM agent.execution_instances WHERE tenant_id=p_tenant AND id=p_execution;
  IF hint.id IS NULL THEN RAISE EXCEPTION 'EXECUTION_UNAVAILABLE' USING ERRCODE = 'insufficient_privilege'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('execution-workspace:' || p_tenant::text || ':' || p_workspace::text, 0));
  SELECT h.snapshot_id INTO current_snapshot FROM agent.workspace_snapshot_heads h
    WHERE h.tenant_id=p_tenant AND h.workspace_id=p_workspace FOR UPDATE;
  SELECT * INTO snap FROM agent.workspace_snapshot_attestations
    WHERE tenant_id=p_tenant AND id=hint.snapshot_id AND workspace_id=p_workspace;
  SELECT * INTO binding FROM agent.repository_bindings
    WHERE tenant_id=p_tenant AND id=snap.binding_id FOR UPDATE;
  SELECT * INTO recipe FROM agent.execution_recipe_approvals
    WHERE tenant_id=p_tenant AND id=hint.recipe_id FOR UPDATE;
  SELECT * INTO cycle FROM agent.dev_cycles WHERE tenant_id=p_tenant AND id=recipe.cycle_id FOR UPDATE;
  SELECT a.* INTO attempt FROM agent.tool_attempts a
    JOIN agent.tool_intents i ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id
    WHERE a.tenant_id=p_tenant AND a.id=hint.tool_attempt_id FOR UPDATE OF a, i;
  SELECT * INTO intent FROM agent.tool_intents
    WHERE tenant_id=p_tenant AND id=attempt.tool_intent_id;
  SELECT * INTO e FROM agent.execution_instances WHERE tenant_id=p_tenant AND id=p_execution FOR UPDATE;
  IF e.id IS NULL OR current_snapshot IS DISTINCT FROM e.snapshot_id OR snap.id IS NULL OR binding.id IS NULL
     OR NOT binding.active OR binding.generation <> snap.binding_generation
     OR binding.workspace_revision <> snap.workspace_revision OR binding.approved_commit <> snap.commit_sha
     OR snap.owner_user_id <> p_owner OR recipe.id IS NULL OR NOT recipe.active OR recipe.goal_revision <> p_goal
     OR cycle.id IS NULL OR cycle.owner_user_id <> p_owner OR cycle.workspace_id <> p_workspace
     OR cycle.task_id <> p_task OR cycle.run_id <> p_run OR cycle.cycle_json->'plan' IS DISTINCT FROM recipe.plan_json
     OR jsonb_typeof(recipe.plan_json->'required_tests') IS DISTINCT FROM 'array'
     OR (recipe.kind = 'test' AND NOT ((recipe.plan_json->'required_tests') ? recipe.test_id))
     OR attempt.id IS NULL OR attempt.tool_intent_id <> e.tool_intent_id OR attempt.id <> e.tool_attempt_id
     OR attempt.run_lease_epoch <> p_lease OR attempt.worker_ref <> p_worker
     OR attempt.status_code NOT IN ('SENDING','CONFIRMED') OR intent.status_code NOT IN ('SENDING','CONFIRMED')
     OR intent.id IS NULL OR intent.task_id <> p_task OR intent.run_id <> p_run OR intent.goal_revision <> p_goal
     OR intent.tool_key <> 'sandbox_exec' OR intent.request_sha256 <> recipe.request_sha256
     OR e.owner_user_id <> p_owner OR e.workspace_id <> p_workspace OR e.task_id <> p_task OR e.run_id <> p_run
     OR e.goal_revision <> p_goal OR e.lease_epoch <> p_lease OR e.worker_ref <> p_worker
     OR e.restore_incarnation <> p_restore OR e.snapshot_id <> hint.snapshot_id OR e.recipe_id <> hint.recipe_id
  THEN RAISE EXCEPTION 'EXECUTION_BINDING_STALE' USING ERRCODE = 'insufficient_privilege'; END IF;
  RETURN e;
END $$;
REVOKE ALL ON FUNCTION agent.execution_artifact_lock(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;

-- These functions are callable only by the trusted Gateway owner. The Gateway
-- must authenticate the Supervisor receipt before invoking finish.
CREATE FUNCTION agent.execution_start(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid, p_binding text
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE;
BEGIN
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  IF e.state <> 'PREPARED' OR e.binding_sha256 <> p_binding OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i
      ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id
    WHERE a.tenant_id=p_tenant AND a.id=e.tool_attempt_id
      AND a.status_code='SENDING' AND i.status_code='SENDING'
  ) THEN
    RAISE EXCEPTION 'EXECUTION_NOT_PREPARED' USING ERRCODE='check_violation';
  END IF;
  UPDATE agent.execution_instances SET state='RUNNING' WHERE tenant_id=p_tenant AND id=p_execution;
END $$;
REVOKE ALL ON FUNCTION agent.execution_start(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_start(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text) TO aiagent_tool_gateway;

CREATE FUNCTION agent.execution_finish(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid,
  p_binding text, p_sha text, p_length integer, p_proof_sha text
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE;
BEGIN
  IF p_sha !~ '^[0-9a-f]{64}$' OR p_proof_sha !~ '^[0-9a-f]{64}$' OR p_length NOT BETWEEN 1 AND 4194304 THEN
    RAISE EXCEPTION 'INVALID_CAPTURE' USING ERRCODE='check_violation';
  END IF;
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  IF e.binding_sha256 <> p_binding THEN RAISE EXCEPTION 'EXECUTION_BINDING_STALE' USING ERRCODE='insufficient_privilege'; END IF;
  IF e.state='FINISHED' AND e.capture_sha256=p_sha AND e.capture_bytes=p_length AND e.capture_proof_sha256=p_proof_sha THEN RETURN; END IF;
  IF e.state <> 'RUNNING' THEN RAISE EXCEPTION 'EXECUTION_NOT_RUNNING' USING ERRCODE='check_violation'; END IF;
  UPDATE agent.execution_instances SET state='FINISHED',capture_sha256=p_sha,capture_bytes=p_length,capture_proof_sha256=p_proof_sha
    WHERE tenant_id=p_tenant AND id=p_execution;
END $$;
REVOKE ALL ON FUNCTION agent.execution_finish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,text,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_finish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,text,integer,text) TO aiagent_tool_gateway;

CREATE FUNCTION agent.execution_artifact_publish(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid,
  p_artifact uuid, p_sha text, p_length integer, p_coverage text, p_key_id text, p_nonce bytea, p_ciphertext bytea, p_expires timestamptz, p_proof_sha text
) RETURNS uuid LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE; existing agent.execution_artifacts%ROWTYPE;
BEGIN
  IF p_sha !~ '^[0-9a-f]{64}$' OR p_proof_sha !~ '^[0-9a-f]{64}$' OR p_length NOT BETWEEN 1 AND 4194304 OR p_coverage NOT IN ('VALIDATED','PARTIAL')
     OR p_key_id !~ '^[A-Za-z0-9._-]{1,64}$' OR octet_length(p_nonce) <> 12
     OR octet_length(p_ciphertext) <> p_length + 16 OR p_expires <= clock_timestamp()
     OR p_expires > clock_timestamp() + interval '30 days'
  THEN RAISE EXCEPTION 'INVALID_ARTIFACT' USING ERRCODE = 'check_violation'; END IF;
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  IF e.state = 'PUBLISHED' THEN
    SELECT * INTO existing FROM agent.execution_artifacts WHERE tenant_id=p_tenant AND execution_id=p_execution;
    IF existing.id IS NOT NULL AND existing.plaintext_sha256=p_sha AND existing.byte_length=p_length AND existing.coverage=p_coverage
       AND e.capture_proof_sha256=p_proof_sha AND existing.revoked_at IS NULL AND existing.expires_at > clock_timestamp()
    THEN RETURN existing.id; END IF;
    RAISE EXCEPTION 'ARTIFACT_CONFLICT' USING ERRCODE = 'check_violation';
  END IF;
  IF e.state <> 'FINISHED' THEN RAISE EXCEPTION 'EXECUTION_NOT_FINISHED' USING ERRCODE = 'check_violation'; END IF;
  IF e.capture_sha256 IS DISTINCT FROM p_sha OR e.capture_bytes IS DISTINCT FROM p_length
     OR e.capture_proof_sha256 IS DISTINCT FROM p_proof_sha THEN
    RAISE EXCEPTION 'CAPTURE_MISMATCH' USING ERRCODE = 'check_violation';
  END IF;
  IF p_coverage = 'VALIDATED' AND EXISTS (SELECT 1 FROM agent.workspace_snapshot_attestations s
    WHERE s.tenant_id=p_tenant AND s.id=e.snapshot_id AND s.hash_strength='LEGACY_SHA1')
  THEN RAISE EXCEPTION 'LEGACY_GIT_REQUIRES_PARTIAL' USING ERRCODE = 'check_violation'; END IF;
  INSERT INTO agent.execution_artifacts(tenant_id,id,execution_id,owner_user_id,plaintext_sha256,byte_length,
                                        coverage,key_id,nonce,ciphertext,expires_at)
    VALUES (p_tenant,p_artifact,p_execution,p_owner,p_sha,p_length,p_coverage,p_key_id,p_nonce,p_ciphertext,p_expires);
  UPDATE agent.execution_instances SET state='PUBLISHED',artifact_sha256=p_sha,artifact_bytes=p_length
    WHERE tenant_id=p_tenant AND id=p_execution;
  RETURN p_artifact;
END $$;
REVOKE ALL ON FUNCTION agent.execution_artifact_publish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,text,integer,text,text,bytea,bytea,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_artifact_publish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,text,integer,text,text,bytea,bytea,timestamptz,text) TO aiagent_tool_gateway;

CREATE FUNCTION agent.execution_artifact_fetch(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid
) RETURNS TABLE(id uuid, plaintext_sha256 char(64), byte_length integer, coverage text, key_id text, nonce bytea, ciphertext bytea)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE;
BEGIN
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  IF e.state <> 'PUBLISHED' THEN RAISE EXCEPTION 'ARTIFACT_UNAVAILABLE' USING ERRCODE = 'insufficient_privilege'; END IF;
  RETURN QUERY SELECT a.id,a.plaintext_sha256,a.byte_length,a.coverage,a.key_id,a.nonce,a.ciphertext FROM agent.execution_artifacts a
    WHERE a.tenant_id=p_tenant AND a.execution_id=p_execution AND a.owner_user_id=p_owner
      AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp()
      AND a.plaintext_sha256=e.artifact_sha256 AND a.byte_length=e.artifact_bytes;
END $$;
REVOKE ALL ON FUNCTION agent.execution_artifact_fetch(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_artifact_fetch(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) TO aiagent_tool_gateway;


-- === 0014_source_session.up.sql ===
-- One issuance per canonical Execution, committed atomically with RUNNING.
-- A lost response must not be retried as a fresh session.
CREATE TABLE agent.execution_source_sessions (
  tenant_id uuid NOT NULL,
  execution_id uuid NOT NULL,
  session_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, execution_id),
  UNIQUE (session_id),
  FOREIGN KEY (tenant_id, execution_id) REFERENCES agent.execution_instances(tenant_id, id)
);
ALTER TABLE agent.execution_source_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.execution_source_sessions FROM PUBLIC;

CREATE FUNCTION agent.execution_issue_source_session(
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
REVOKE ALL ON FUNCTION agent.execution_issue_source_session(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_issue_source_session(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid,timestamptz) TO aiagent_tool_gateway;

-- Fail closed even if the original lease has since expired. This operation can
-- only remove execution authority, never create it or undo publication.
CREATE FUNCTION agent.execution_mark_unknown(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_execution uuid, p_binding text
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE current_state text;
BEGIN
  UPDATE agent.execution_instances SET state='UNKNOWN'
    WHERE tenant_id=p_tenant AND owner_user_id=p_owner AND task_id=p_task AND run_id=p_run
      AND id=p_execution AND binding_sha256=p_binding AND state IN ('PREPARED','RUNNING','FINISHED');
  IF FOUND THEN RETURN; END IF;
  SELECT state INTO current_state FROM agent.execution_instances
    WHERE tenant_id=p_tenant AND owner_user_id=p_owner AND task_id=p_task AND run_id=p_run
      AND id=p_execution AND binding_sha256=p_binding;
  IF current_state IS DISTINCT FROM 'UNKNOWN' THEN
    RAISE EXCEPTION 'EXECUTION_UNKNOWN_UNAVAILABLE' USING ERRCODE='insufficient_privilege';
  END IF;
END $$;
REVOKE ALL ON FUNCTION agent.execution_mark_unknown(uuid,uuid,uuid,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_mark_unknown(uuid,uuid,uuid,uuid,uuid,text) TO aiagent_tool_gateway;


-- === 0015_source_authority.up.sql ===
-- A heartbeat only follows a fresh canonical scope and execution check.
CREATE FUNCTION agent.execution_check_running(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid, p_binding text
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE;
BEGIN
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  IF e.state <> 'RUNNING' OR e.binding_sha256 <> p_binding OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i
      ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id
    WHERE a.tenant_id=p_tenant AND a.id=e.tool_attempt_id
      AND a.status_code='SENDING' AND i.status_code='SENDING'
  ) THEN
    RAISE EXCEPTION 'EXECUTION_NOT_RUNNING' USING ERRCODE='insufficient_privilege';
  END IF;
END $$;
REVOKE ALL ON FUNCTION agent.execution_check_running(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_check_running(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text) TO aiagent_tool_gateway;


-- === 0016_scip_reconciliation.up.sql ===
-- Reconcile only from the canonical execution and published artifact ledger.
-- An unproven result is fenced UNKNOWN and never re-executed automatically.
CREATE FUNCTION agent.reconcile_scip_execution(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_intent uuid
) RETURNS TABLE(result_state text, artifact_id uuid)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE; a agent.execution_artifacts%ROWTYPE; matching integer;
BEGIN
  SELECT count(*) INTO matching FROM agent.execution_instances x
    JOIN agent.tool_intents i ON i.tenant_id=x.tenant_id AND i.id=x.tool_intent_id
    JOIN agent.tool_attempts t ON t.tenant_id=x.tenant_id AND t.id=x.tool_attempt_id
    JOIN agent.execution_recipe_approvals r ON r.tenant_id=x.tenant_id AND r.id=x.recipe_id AND r.kind='index'
    WHERE x.tenant_id=p_tenant AND x.owner_user_id=p_owner AND x.task_id=p_task AND x.run_id=p_run
      AND x.tool_intent_id=p_intent AND i.status_code IN ('SENDING','UNKNOWN')
      AND t.status_code IN ('SENDING','UNKNOWN');
  IF matching <> 1 THEN RETURN QUERY SELECT 'UNKNOWN'::text, NULL::uuid; RETURN; END IF;
  SELECT x.* INTO e FROM agent.execution_instances x
    JOIN agent.tool_intents i ON i.tenant_id=x.tenant_id AND i.id=x.tool_intent_id
    JOIN agent.tool_attempts t ON t.tenant_id=x.tenant_id AND t.id=x.tool_attempt_id
    JOIN agent.execution_recipe_approvals r ON r.tenant_id=x.tenant_id AND r.id=x.recipe_id AND r.kind='index'
    WHERE x.tenant_id=p_tenant AND x.owner_user_id=p_owner AND x.task_id=p_task AND x.run_id=p_run
      AND x.tool_intent_id=p_intent AND i.status_code IN ('SENDING','UNKNOWN')
      AND t.status_code IN ('SENDING','UNKNOWN') FOR UPDATE OF x;
  IF e.id IS NULL THEN RETURN QUERY SELECT 'UNKNOWN'::text, NULL::uuid; RETURN; END IF;
  IF e.state = 'PUBLISHED' THEN
    SELECT * INTO a FROM agent.execution_artifacts
      WHERE tenant_id=p_tenant AND execution_id=e.id AND owner_user_id=p_owner
        AND revoked_at IS NULL AND expires_at > clock_timestamp();
    IF a.id IS NOT NULL AND a.plaintext_sha256=e.artifact_sha256 AND a.byte_length=e.artifact_bytes
       AND e.capture_sha256=e.artifact_sha256 AND e.capture_bytes=e.artifact_bytes
       AND e.capture_proof_sha256 IS NOT NULL THEN
      RETURN QUERY SELECT 'PUBLISHED'::text, a.id; RETURN;
    END IF;
  ELSIF e.state IN ('PREPARED','RUNNING','FINISHED') THEN
    UPDATE agent.execution_instances SET state='UNKNOWN' WHERE tenant_id=p_tenant AND id=e.id;
  END IF;
  RETURN QUERY SELECT 'UNKNOWN'::text, NULL::uuid;
END $$;
REVOKE ALL ON FUNCTION agent.reconcile_scip_execution(uuid,uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.reconcile_scip_execution(uuid,uuid,uuid,uuid,uuid) TO aiagent_tool_gateway;

-- Return only the encrypted Artifact for a still-unsettled, scoped PUBLISHED
-- execution. The Gateway must authenticate/decrypt it before confirming.
CREATE FUNCTION agent.reconcile_scip_artifact(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_intent uuid, p_artifact uuid
) RETURNS TABLE(execution_id uuid, workspace_id uuid, artifact_id uuid, plaintext_sha256 text,
                byte_length integer, coverage text, key_id text, nonce bytea, ciphertext bytea)
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT e.id,e.workspace_id,a.id,a.plaintext_sha256::text,a.byte_length,a.coverage,a.key_id,a.nonce,a.ciphertext
  FROM agent.execution_instances e
  JOIN agent.tool_intents i ON i.tenant_id=e.tenant_id AND i.id=e.tool_intent_id
  JOIN agent.tool_attempts t ON t.tenant_id=e.tenant_id AND t.id=e.tool_attempt_id
  JOIN agent.execution_recipe_approvals r ON r.tenant_id=e.tenant_id AND r.id=e.recipe_id AND r.kind='index'
  JOIN agent.execution_artifacts a ON a.tenant_id=e.tenant_id AND a.execution_id=e.id
  WHERE e.tenant_id=p_tenant AND e.owner_user_id=p_owner AND e.task_id=p_task AND e.run_id=p_run
    AND e.tool_intent_id=p_intent AND e.state='PUBLISHED' AND i.status_code IN ('SENDING','UNKNOWN')
    AND t.status_code IN ('SENDING','UNKNOWN') AND a.id=p_artifact AND a.owner_user_id=p_owner
    AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp()
    AND a.plaintext_sha256=e.artifact_sha256 AND a.byte_length=e.artifact_bytes
    AND e.capture_sha256=e.artifact_sha256 AND e.capture_bytes=e.artifact_bytes
    AND e.capture_proof_sha256 IS NOT NULL
$$;
REVOKE ALL ON FUNCTION agent.reconcile_scip_artifact(uuid,uuid,uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.reconcile_scip_artifact(uuid,uuid,uuid,uuid,uuid,uuid) TO aiagent_tool_gateway;


-- === 0017_command_evidence.up.sql ===
-- Generic command evidence is distinct from SCIP Artifact storage. Raw command
-- output is never stored here; the signed body contains bounded outcome hashes.
CREATE TABLE agent.execution_command_receipts (
  tenant_id uuid NOT NULL,
  execution_id uuid NOT NULL,
  receipt_id uuid NOT NULL,
  cycle_id text NOT NULL,
  snapshot_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('build','static-check','test')),
  test_id text,
  body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
  proof bytea NOT NULL CHECK (octet_length(proof) = 64),
  body_sha256 char(64) NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  proof_sha256 char(64) NOT NULL CHECK (proof_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, execution_id),
  UNIQUE (tenant_id, receipt_id),
  FOREIGN KEY (tenant_id, execution_id) REFERENCES agent.execution_instances(tenant_id, id),
  CHECK ((kind = 'test') = (test_id IS NOT NULL))
);
CREATE UNIQUE INDEX command_test_once_per_snapshot ON agent.execution_command_receipts
  (tenant_id, cycle_id, snapshot_id, test_id) WHERE test_id IS NOT NULL;
ALTER TABLE agent.execution_command_receipts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.execution_command_receipts FROM PUBLIC;

CREATE FUNCTION agent.execution_finish_command(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid,
  p_binding text, p_receipt uuid, p_kind text, p_test_id text, p_body bytea, p_proof bytea,
  p_body_sha text, p_proof_sha text
) RETURNS uuid LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE; r agent.execution_recipe_approvals%ROWTYPE;
        prior agent.execution_command_receipts%ROWTYPE;
BEGIN
  IF p_kind NOT IN ('build','static-check','test') OR p_body_sha !~ '^[0-9a-f]{64}$'
     OR p_proof_sha !~ '^[0-9a-f]{64}$' OR octet_length(p_body) NOT BETWEEN 1 AND 16384
     OR octet_length(p_proof) <> 64 OR convert_from(p_proof,'UTF8') !~ '^[0-9a-f]{64}$'
  THEN RAISE EXCEPTION 'COMMAND_RECEIPT_INVALID' USING ERRCODE='check_violation'; END IF;
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  SELECT * INTO r FROM agent.execution_recipe_approvals WHERE tenant_id=p_tenant AND id=e.recipe_id;
  IF e.binding_sha256 <> p_binding OR r.id IS NULL OR r.kind <> p_kind OR coalesce(r.test_id,'') <> p_test_id THEN
    RAISE EXCEPTION 'COMMAND_BINDING_STALE' USING ERRCODE='insufficient_privilege';
  END IF;
  IF e.state='FINISHED' THEN
    SELECT * INTO prior FROM agent.execution_command_receipts WHERE tenant_id=p_tenant AND execution_id=e.id;
    IF prior.receipt_id IS NOT NULL AND prior.body=p_body AND prior.proof=p_proof
       AND prior.body_sha256=p_body_sha AND prior.proof_sha256=p_proof_sha THEN RETURN prior.receipt_id; END IF;
  END IF;
  IF e.state <> 'RUNNING' OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id
    WHERE a.tenant_id=p_tenant AND a.id=e.tool_attempt_id AND a.status_code='SENDING' AND i.status_code='SENDING'
  ) THEN RAISE EXCEPTION 'COMMAND_EXECUTION_NOT_RUNNING' USING ERRCODE='check_violation'; END IF;
  INSERT INTO agent.execution_command_receipts(tenant_id,execution_id,receipt_id,cycle_id,snapshot_id,kind,test_id,
                                                body,proof,body_sha256,proof_sha256)
    VALUES(p_tenant,e.id,p_receipt,r.cycle_id,e.snapshot_id,p_kind,nullif(p_test_id,''),
           p_body,p_proof,p_body_sha,p_proof_sha);
  UPDATE agent.execution_instances SET state='FINISHED',capture_sha256=p_body_sha,capture_bytes=octet_length(p_body),
    capture_proof_sha256=p_proof_sha WHERE tenant_id=p_tenant AND id=e.id;
  RETURN p_receipt;
END $$;
REVOKE ALL ON FUNCTION agent.execution_finish_command(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid,text,text,bytea,bytea,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_finish_command(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid,text,text,bytea,bytea,text,text) TO aiagent_tool_gateway;

CREATE FUNCTION agent.execution_fetch_command(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_execution uuid
) RETURNS TABLE(receipt_id uuid,kind text,test_id text,body bytea,proof bytea,body_sha256 text,proof_sha256 text)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE;
BEGIN
  e := agent.execution_artifact_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_execution);
  IF e.state <> 'FINISHED' THEN RAISE EXCEPTION 'COMMAND_RECEIPT_UNAVAILABLE' USING ERRCODE='insufficient_privilege'; END IF;
  RETURN QUERY SELECT r.receipt_id,r.kind,r.test_id,r.body,r.proof,r.body_sha256::text,r.proof_sha256::text
    FROM agent.execution_command_receipts r WHERE r.tenant_id=p_tenant AND r.execution_id=e.id
      AND r.body_sha256=e.capture_sha256 AND octet_length(r.body)=e.capture_bytes AND r.proof_sha256=e.capture_proof_sha256;
END $$;
REVOKE ALL ON FUNCTION agent.execution_fetch_command(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.execution_fetch_command(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) TO aiagent_tool_gateway;


-- === 0018_command_test_reservation.up.sql ===
-- Reserve each planned Test ID before any remote Source Session can start.
-- Reservations are permanent for the same snapshot/cycle: an uncertain run is
-- never made reusable by expiry or by deleting an execution receipt.
CREATE TABLE agent.execution_test_reservations (
  tenant_id uuid NOT NULL,
  cycle_id text NOT NULL,
  snapshot_id uuid NOT NULL,
  test_id text NOT NULL CHECK (length(test_id) BETWEEN 1 AND 256),
  execution_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, cycle_id, snapshot_id, test_id),
  UNIQUE (tenant_id, execution_id),
  FOREIGN KEY (tenant_id, execution_id) REFERENCES agent.execution_instances(tenant_id, id)
);
ALTER TABLE agent.execution_test_reservations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.execution_test_reservations FROM PUBLIC;

-- Fence concurrent old-version issuers while carrying forward all already
-- issued test sessions. Conflicting historical attempts abort migration rather
-- than silently selecting one as authoritative.
LOCK TABLE agent.execution_instances, agent.execution_source_sessions IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO agent.execution_test_reservations(tenant_id,cycle_id,snapshot_id,test_id,execution_id)
  SELECT e.tenant_id,r.cycle_id,e.snapshot_id,r.test_id,e.id
  FROM agent.execution_instances e
  JOIN agent.execution_source_sessions s ON s.tenant_id=e.tenant_id AND s.execution_id=e.id
  JOIN agent.execution_recipe_approvals r ON r.tenant_id=e.tenant_id AND r.id=e.recipe_id
  WHERE r.kind='test';

CREATE OR REPLACE FUNCTION agent.execution_issue_source_session(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint,
  p_execution uuid, p_binding text, p_session uuid, p_expires timestamptz
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE e agent.execution_instances%ROWTYPE; recipe agent.execution_recipe_approvals%ROWTYPE;
BEGIN
  IF p_expires <= clock_timestamp() OR p_expires > clock_timestamp() + interval '60 seconds' THEN
    RAISE EXCEPTION 'INVALID_SOURCE_SESSION_EXPIRY' USING ERRCODE='check_violation';
  END IF;
  PERFORM agent.execution_start(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,
                                p_execution,p_binding);
  SELECT * INTO e FROM agent.execution_instances WHERE tenant_id=p_tenant AND id=p_execution;
  SELECT * INTO recipe FROM agent.execution_recipe_approvals WHERE tenant_id=p_tenant AND id=e.recipe_id;
  IF recipe.kind='test' THEN
    INSERT INTO agent.execution_test_reservations(tenant_id,cycle_id,snapshot_id,test_id,execution_id)
      VALUES(p_tenant,recipe.cycle_id,e.snapshot_id,recipe.test_id,e.id);
  END IF;
  INSERT INTO agent.execution_source_sessions(tenant_id,execution_id,session_id,expires_at)
    VALUES (p_tenant,p_execution,p_session,p_expires);
END $$;


-- === 0019_command_reconcile_locator.up.sql ===
-- A narrow locator only; the Gateway must still re-read and authenticate the
-- receipt under the original live Run/Lease before confirming any outcome.
CREATE FUNCTION agent.command_reconcile_locator(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_intent uuid
) RETURNS TABLE(execution_id uuid, receipt_id uuid)
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT e.id, r.receipt_id FROM agent.execution_instances e
  JOIN agent.execution_command_receipts r ON r.tenant_id=e.tenant_id AND r.execution_id=e.id
  JOIN agent.tool_intents i ON i.tenant_id=e.tenant_id AND i.id=e.tool_intent_id
  JOIN agent.tool_attempts a ON a.tenant_id=e.tenant_id AND a.id=e.tool_attempt_id
  JOIN agent.execution_recipe_approvals p ON p.tenant_id=e.tenant_id AND p.id=e.recipe_id
  WHERE e.tenant_id=p_tenant AND e.owner_user_id=p_owner AND e.task_id=p_task AND e.run_id=p_run
    AND e.tool_intent_id=p_intent AND e.state='FINISHED' AND i.status_code='SENDING' AND a.status_code='SENDING'
    AND p.kind IN ('build','static-check','test') AND r.kind=p.kind AND r.test_id IS NOT DISTINCT FROM p.test_id
    AND r.snapshot_id=e.snapshot_id AND r.cycle_id=p.cycle_id AND r.body_sha256=e.capture_sha256
    AND octet_length(r.body)=e.capture_bytes AND r.proof_sha256=e.capture_proof_sha256
$$;
REVOKE ALL ON FUNCTION agent.command_reconcile_locator(uuid,uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.command_reconcile_locator(uuid,uuid,uuid,uuid,uuid) TO aiagent_tool_gateway;


-- === 0020_git_branch_binding.up.sql ===
-- Existing bindings remain read-only for Git commits until an operator explicitly
-- provisions a branch. Changing a binding already requires a new generation.
ALTER TABLE agent.repository_bindings ADD COLUMN approved_branch text;
ALTER TABLE agent.repository_bindings ADD CONSTRAINT repository_binding_branch_valid CHECK (
  approved_branch IS NULL OR (
    length(approved_branch) BETWEEN 1 AND 200
    AND approved_branch ~ '^[A-Za-z0-9][A-Za-z0-9._/-]*$'
    AND lower(approved_branch) NOT IN ('main', 'master', 'head')
    AND approved_branch NOT LIKE '%..%'
    AND approved_branch NOT LIKE '%//%'
    AND approved_branch NOT LIKE '%/'
    AND approved_branch NOT LIKE '%.'
    AND approved_branch !~ '(^|/)\.'
    AND approved_branch !~ '\.lock(/|$)'
  )
);

-- Patch bytes are encrypted by the trusted artifact owner before insertion.
-- Only an operator can register or revoke an artifact; a model cannot approve it.
CREATE TABLE agent.git_patch_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  binding_id uuid NOT NULL,
  binding_generation bigint NOT NULL CHECK (binding_generation >= 1),
  cycle_id text NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  parent_sha text NOT NULL CHECK (parent_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  diff_sha256 text NOT NULL CHECK (diff_sha256 ~ '^[0-9a-f]{64}$'),
  paths text[] NOT NULL CHECK (cardinality(paths) BETWEEN 1 AND 512),
  byte_length integer NOT NULL CHECK (byte_length BETWEEN 1 AND 4194304),
  key_id text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 64),
  nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
  ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = byte_length + 16),
  active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (key_id, nonce),
  FOREIGN KEY (tenant_id, workspace_id, binding_id)
    REFERENCES agent.repository_bindings(tenant_id, workspace_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id)
);

CREATE FUNCTION agent.git_patch_artifact_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - 'active') IS DISTINCT FROM (to_jsonb(OLD) - 'active')
     OR NOT OLD.active OR NEW.active THEN
    RAISE EXCEPTION 'IMMUTABLE_PATCH_ARTIFACT' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER git_patch_artifact_update_guard BEFORE UPDATE ON agent.git_patch_artifacts
  FOR EACH ROW EXECUTE FUNCTION agent.git_patch_artifact_guard();
ALTER TABLE agent.git_patch_artifacts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.git_patch_artifacts FROM PUBLIC;
CREATE POLICY git_patch_ops ON agent.git_patch_artifacts TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY git_patch_gateway ON agent.git_patch_artifacts FOR SELECT TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE ON agent.git_patch_artifacts TO aiagent_ops;
GRANT SELECT ON agent.git_patch_artifacts TO aiagent_tool_gateway;


-- === 0021_git_operations.up.sql ===
-- Durable, one-operation-per-effect fence. Direct insertion is disabled;
-- the narrow Gateway owner function validates canonical admission atomically.
CREATE TABLE agent.git_operations (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  intent_id uuid NOT NULL,
  attempt_id uuid NOT NULL,
  effect_key text NOT NULL CHECK (length(effect_key) BETWEEN 1 AND 200),
  binding_id uuid NOT NULL,
  binding_generation bigint NOT NULL CHECK (binding_generation >= 1),
  patch_id uuid NOT NULL,
  branch text NOT NULL CHECK (length(branch) BETWEEN 1 AND 200),
  parent_sha text NOT NULL CHECK (parent_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  patch_sha256 text NOT NULL CHECK (patch_sha256 ~ '^[0-9a-f]{64}$'),
  cycle_id text NOT NULL CHECK (length(cycle_id) BETWEEN 1 AND 200),
  plan_ref text NOT NULL CHECK (length(plan_ref) BETWEEN 1 AND 256),
  request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  state text NOT NULL DEFAULT 'ADMITTED' CHECK (state IN ('ADMITTED', 'UNKNOWN')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, effect_key),
  UNIQUE (tenant_id, intent_id),
  UNIQUE (tenant_id, attempt_id),
  FOREIGN KEY (tenant_id, intent_id) REFERENCES agent.tool_intents(tenant_id, id),
  FOREIGN KEY (tenant_id, attempt_id) REFERENCES agent.tool_attempts(tenant_id, id),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES agent.repository_bindings(tenant_id, id),
  FOREIGN KEY (tenant_id, patch_id) REFERENCES agent.git_patch_artifacts(tenant_id, id)
);
ALTER TABLE agent.git_operations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.git_operations FROM PUBLIC;
CREATE POLICY git_operation_gateway_read ON agent.git_operations FOR SELECT TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
GRANT SELECT ON agent.git_operations TO aiagent_tool_gateway;

-- This function reserves an operation only; it never authorizes a worker or
-- executes Git. Re-delivery must reconcile, never reissue the side effect.
CREATE FUNCTION agent.git_operation_admit(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint,
  p_attempt uuid, p_binding uuid, p_patch uuid, p_operation uuid
) RETURNS uuid LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  t agent.tasks%ROWTYPE;
  r agent.runs%ROWTYPE;
  b agent.repository_bindings%ROWTYPE;
  p agent.git_patch_artifacts%ROWTYPE;
  c agent.dev_cycles%ROWTYPE;
  a agent.tool_attempts%ROWTYPE;
  i agent.tool_intents%ROWTYPE;
  approval agent.approval_records%ROWTYPE;
  effect agent.side_effect_records%ROWTYPE;
  incarnation bigint;
BEGIN
  PERFORM agent.execution_lock_scope(p_tenant, p_owner, p_workspace);
  SELECT * INTO t FROM agent.tasks WHERE tenant_id=p_tenant AND id=p_task FOR UPDATE;
  SELECT * INTO r FROM agent.runs WHERE tenant_id=p_tenant AND id=p_run AND task_id=p_task FOR UPDATE;
  SELECT restore_incarnation INTO incarnation FROM agent.schema_control WHERE singleton;
  IF t.id IS NULL OR r.id IS NULL OR incarnation IS NULL OR t.owner_user_id<>p_owner
     OR t.workspace_id<>p_workspace OR t.active_run_id<>p_run OR t.goal_revision<>p_goal
     OR r.lease_epoch<>p_lease OR r.lease_owner_ref IS DISTINCT FROM p_worker
     OR r.lease_expires_at IS NULL OR r.lease_expires_at<=clock_timestamp()
     OR r.restore_incarnation<>p_restore OR incarnation<>p_restore
     OR r.cancel_requested OR r.pause_requested OR r.status_code NOT IN ('CLAIMED','RUNNING')
  THEN RAISE EXCEPTION 'STALE_GIT_OPERATION' USING ERRCODE='insufficient_privilege'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('execution-workspace:' || p_tenant::text || ':' || p_workspace::text, 0));
  SELECT * INTO b FROM agent.repository_bindings WHERE tenant_id=p_tenant AND id=p_binding FOR UPDATE;
  SELECT * INTO p FROM agent.git_patch_artifacts WHERE tenant_id=p_tenant AND id=p_patch FOR UPDATE;
  SELECT * INTO c FROM agent.dev_cycles WHERE tenant_id=p_tenant AND id=p.cycle_id FOR UPDATE;
  SELECT * INTO a FROM agent.tool_attempts WHERE tenant_id=p_tenant AND id=p_attempt FOR UPDATE;
  SELECT * INTO i FROM agent.tool_intents WHERE tenant_id=p_tenant AND id=a.tool_intent_id FOR UPDATE;
  SELECT * INTO approval FROM agent.approval_records WHERE tenant_id=p_tenant AND tool_intent_id=i.id FOR SHARE;
  SELECT * INTO effect FROM agent.side_effect_records WHERE tenant_id=p_tenant AND tool_intent_id=i.id FOR UPDATE;
  IF b.id IS NULL OR NOT b.active OR b.owner_user_id<>p_owner OR b.workspace_id<>p_workspace
     OR b.approved_branch IS NULL OR p.id IS NULL OR NOT p.active OR p.owner_user_id<>p_owner
     OR p.workspace_id<>p_workspace OR p.binding_id<>b.id OR p.binding_generation<>b.generation
     OR p.parent_sha<>b.approved_commit OR p.task_id<>p_task OR p.run_id<>p_run
     OR c.id IS NULL OR c.owner_user_id<>p_owner OR c.workspace_id<>p_workspace
     OR c.task_id<>p_task OR c.run_id<>p_run OR c.phase NOT IN ('PATCH_READY','COMMIT_PENDING')
     OR c.cycle_json->'patch'->>'artifact_ref' IS DISTINCT FROM p.id::text
     OR c.cycle_json->'patch'->>'parent_sha' IS DISTINCT FROM p.parent_sha
     OR c.cycle_json->'patch'->>'diff_sha256' IS DISTINCT FROM p.diff_sha256
     OR c.cycle_json->'patch'->'paths' IS DISTINCT FROM to_jsonb(p.paths)
     OR c.cycle_json->'plan'->>'plan_ref' IS NULL
     OR c.cycle_json->'plan'->>'goal_revision' IS DISTINCT FROM p_goal::text
     OR c.cycle_json->'run'->>'task_id' IS DISTINCT FROM p_task::text
     OR c.cycle_json->'run'->>'run_id' IS DISTINCT FROM p_run::text
     OR c.cycle_json->'run'->>'goal_revision' IS DISTINCT FROM p_goal::text
     OR c.cycle_json->'run'->>'lease_epoch' IS DISTINCT FROM p_lease::text
     OR c.cycle_json->'run'->>'worker_ref' IS DISTINCT FROM p_worker
     OR c.cycle_json->'run'->>'restore_incarnation' IS DISTINCT FROM p_restore::text
     OR a.id IS NULL OR a.status_code<>'SENDING' OR a.run_lease_epoch<>p_lease OR a.worker_ref<>p_worker
     OR i.id IS NULL OR i.tool_key<>'git.commit' OR i.status_code<>'SENDING'
     OR i.task_id<>p_task OR i.run_id<>p_run OR i.goal_revision<>p_goal
     OR i.safe_arguments_json->>'bindingId' IS DISTINCT FROM b.id::text
     OR i.safe_arguments_json->>'bindingGeneration' IS DISTINCT FROM b.generation::text
     OR i.safe_arguments_json->>'patchId' IS DISTINCT FROM p.id::text
     OR i.safe_arguments_json->>'cycleId' IS DISTINCT FROM c.id
     OR i.safe_arguments_json->>'planRef' IS DISTINCT FROM c.cycle_json->'plan'->>'plan_ref'
     OR i.safe_arguments_json->>'branch' IS DISTINCT FROM b.approved_branch
     OR i.safe_arguments_json->>'parent' IS DISTINCT FROM p.parent_sha
     OR i.safe_arguments_json->>'patchSha256' IS DISTINCT FROM p.diff_sha256
     OR i.safe_arguments_json->'paths' IS DISTINCT FROM to_jsonb(p.paths)
     OR approval.id IS NULL OR approval.decision_code<>'APPROVED' OR approval.expires_at<=clock_timestamp()
     OR approval.owner_user_id<>p_owner OR approval.goal_revision<>p_goal
     OR approval.task_id<>p_task OR approval.run_id<>p_run
     OR approval.tool_key<>i.tool_key OR approval.request_sha256<>i.request_sha256
     OR effect.id IS NULL OR effect.outcome_code<>'SENDING' OR effect.attempt_fence<>a.fence_token
     OR effect.request_sha256<>i.request_sha256 OR effect.effect_key<>p_tenant::text || ':' || i.id::text
  THEN RAISE EXCEPTION 'GIT_OPERATION_DENIED' USING ERRCODE='insufficient_privilege'; END IF;
  INSERT INTO agent.git_operations(tenant_id,id,intent_id,attempt_id,effect_key,binding_id,binding_generation,
    patch_id,branch,parent_sha,patch_sha256,cycle_id,plan_ref,request_sha256)
  VALUES (p_tenant,p_operation,i.id,a.id,effect.effect_key,b.id,b.generation,p.id,b.approved_branch,
    p.parent_sha,p.diff_sha256,c.id,c.cycle_json->'plan'->>'plan_ref',i.request_sha256);
  RETURN p_operation;
END $$;
REVOKE ALL ON FUNCTION agent.git_operation_admit(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_operation_admit(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,uuid,uuid) TO aiagent_tool_gateway;


-- === 0022_git_receipts.up.sql ===
-- Git receipts are distinct from command and SCIP artifacts. The Gateway must
-- authenticate the isolated worker response before invoking this DB boundary.
ALTER TABLE agent.git_operations DROP CONSTRAINT git_operations_state_check;
ALTER TABLE agent.git_operations ADD CONSTRAINT git_operations_state_check
  CHECK (state IN ('ADMITTED', 'RECEIPT_PERSISTED', 'UNKNOWN'));

CREATE TABLE agent.git_operation_receipts (
  tenant_id uuid NOT NULL,
  operation_id uuid NOT NULL,
  receipt_id uuid NOT NULL,
  body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
  proof bytea NOT NULL CHECK (octet_length(proof) = 64),
  body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  proof_sha256 text NOT NULL CHECK (proof_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, operation_id),
  UNIQUE (tenant_id, receipt_id),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES agent.git_operations(tenant_id, id)
);
ALTER TABLE agent.git_operation_receipts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.git_operation_receipts FROM PUBLIC;

-- Lock in the same order as git_operation_admit. This function is private to
-- SECURITY DEFINER receipt operations; it does not authorize a new Git send.
CREATE FUNCTION agent.git_operation_receipt_lock(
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
REVOKE ALL ON FUNCTION agent.git_operation_receipt_lock(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;

CREATE FUNCTION agent.git_operation_finish(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid,
  p_receipt uuid, p_body bytea, p_proof bytea, p_body_sha text, p_proof_sha text
) RETURNS uuid LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE; prior agent.git_operation_receipts%ROWTYPE; payload jsonb;
BEGIN
  IF octet_length(p_body) NOT BETWEEN 1 AND 16384 OR octet_length(p_proof)<>64
     OR convert_from(p_proof,'UTF8') !~ '^[0-9a-f]{64}$'
     OR p_body_sha !~ '^[0-9a-f]{64}$' OR p_proof_sha !~ '^[0-9a-f]{64}$'
  THEN RAISE EXCEPTION 'GIT_RECEIPT_INVALID' USING ERRCODE='check_violation'; END IF;
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  payload := convert_from(p_body,'UTF8')::jsonb;
  IF jsonb_typeof(payload) IS DISTINCT FROM 'object'
     OR payload->>'operation' IS DISTINCT FROM o.id::text OR payload->>'tenant' IS DISTINCT FROM p_tenant::text
     OR payload->>'owner' IS DISTINCT FROM p_owner::text OR payload->>'workspace' IS DISTINCT FROM p_workspace::text
     OR payload->>'task' IS DISTINCT FROM p_task::text OR payload->>'run' IS DISTINCT FROM p_run::text
     OR payload->>'goal' IS DISTINCT FROM p_goal::text OR payload->>'lease' IS DISTINCT FROM p_lease::text
     OR payload->>'restore' IS DISTINCT FROM p_restore::text OR payload->>'worker_ref' IS DISTINCT FROM p_worker
     OR payload->>'intent' IS DISTINCT FROM o.intent_id::text OR payload->>'attempt' IS DISTINCT FROM o.attempt_id::text
     OR payload->>'effect_key' IS DISTINCT FROM o.effect_key OR payload->>'binding' IS DISTINCT FROM o.binding_id::text
     OR payload->>'generation' IS DISTINCT FROM o.binding_generation::text OR payload->>'branch' IS DISTINCT FROM o.branch
     OR payload->>'patch_id' IS DISTINCT FROM o.patch_id::text OR payload->>'patch_sha256' IS DISTINCT FROM o.patch_sha256
     OR payload->>'cycle_id' IS DISTINCT FROM o.cycle_id OR payload->>'plan_ref' IS DISTINCT FROM o.plan_ref
     OR payload->>'parent' IS DISTINCT FROM o.parent_sha OR payload->>'request_sha256' IS DISTINCT FROM o.request_sha256
     OR payload->>'cas' IS DISTINCT FROM 'CONFIRMED' OR coalesce(payload->>'commit','') !~ '^[0-9a-f]{40}$'
     OR coalesce(payload->>'tree','') !~ '^[0-9a-f]{40}$' OR coalesce(length(payload->>'worker_id'),0)=0
  THEN RAISE EXCEPTION 'GIT_RECEIPT_SCOPE_MISMATCH' USING ERRCODE='insufficient_privilege'; END IF;
  IF o.state='RECEIPT_PERSISTED' THEN
    SELECT * INTO prior FROM agent.git_operation_receipts WHERE tenant_id=p_tenant AND operation_id=o.id;
    IF prior.receipt_id IS NOT NULL AND prior.body=p_body AND prior.proof=p_proof
       AND prior.body_sha256=p_body_sha AND prior.proof_sha256=p_proof_sha THEN RETURN prior.receipt_id; END IF;
  END IF;
  IF o.state<>'ADMITTED' OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i
      ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id WHERE a.tenant_id=p_tenant AND a.id=o.attempt_id
      AND a.status_code='SENDING' AND i.status_code='SENDING'
  ) THEN RAISE EXCEPTION 'GIT_OPERATION_NOT_ADMITTED' USING ERRCODE='check_violation'; END IF;
  INSERT INTO agent.git_operation_receipts(tenant_id,operation_id,receipt_id,body,proof,body_sha256,proof_sha256)
    VALUES(p_tenant,o.id,p_receipt,p_body,p_proof,p_body_sha,p_proof_sha);
  UPDATE agent.git_operations SET state='RECEIPT_PERSISTED' WHERE tenant_id=p_tenant AND id=o.id;
  RETURN p_receipt;
END $$;
REVOKE ALL ON FUNCTION agent.git_operation_finish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,bytea,bytea,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_operation_finish(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,bytea,bytea,text,text) TO aiagent_tool_gateway;

CREATE FUNCTION agent.git_operation_fetch(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid
) RETURNS TABLE(receipt_id uuid,body bytea,proof bytea,body_sha256 text,proof_sha256 text)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE;
BEGIN
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  IF o.state<>'RECEIPT_PERSISTED' THEN RAISE EXCEPTION 'GIT_RECEIPT_UNAVAILABLE' USING ERRCODE='insufficient_privilege'; END IF;
  RETURN QUERY SELECT r.receipt_id,r.body,r.proof,r.body_sha256,r.proof_sha256
    FROM agent.git_operation_receipts r WHERE r.tenant_id=p_tenant AND r.operation_id=o.id;
END $$;
REVOKE ALL ON FUNCTION agent.git_operation_fetch(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_operation_fetch(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) TO aiagent_tool_gateway;


-- === 0023_git_operation_heartbeat.up.sql ===
-- A heartbeat confirms only a still-SENDING operation under the original
-- authority. It never changes state or makes UNKNOWN retryable.
CREATE FUNCTION agent.git_operation_heartbeat(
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


-- === 0024_git_cas_admission.up.sql ===
-- The transition is an irrevocable *admission*, not proof of a Git ref update.
-- A caller must first authenticate the Worker's durable PREPARED journal.
-- Any interruption after this transition remains UNKNOWN and is not retried.
ALTER TABLE agent.git_operations DROP CONSTRAINT git_operations_state_check;
ALTER TABLE agent.git_operations ADD CONSTRAINT git_operations_state_check
  CHECK (state IN ('ADMITTED','CAS_PENDING','RECEIPT_PERSISTED','UNKNOWN'));
ALTER TABLE agent.git_operations ADD COLUMN candidate_commit text;
ALTER TABLE agent.git_operations ADD COLUMN candidate_tree text;
ALTER TABLE agent.git_operations ADD COLUMN prepared_journal_sha256 text;
ALTER TABLE agent.git_operations ADD CONSTRAINT git_cas_candidate_consistent CHECK (
  (state <> 'CAS_PENDING' AND candidate_commit IS NULL AND candidate_tree IS NULL AND prepared_journal_sha256 IS NULL)
  OR (candidate_commit IS NOT NULL AND candidate_tree IS NOT NULL AND prepared_journal_sha256 IS NOT NULL
      AND candidate_commit ~ '^[0-9a-f]{40}$' AND candidate_tree ~ '^[0-9a-f]{40}$'
      AND prepared_journal_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE FUNCTION agent.git_operation_enter_cas(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid,
  p_commit text, p_tree text, p_journal_sha text
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE;
BEGIN
  IF p_commit !~ '^[0-9a-f]{40}$' OR p_tree !~ '^[0-9a-f]{40}$' OR p_journal_sha !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'INVALID_GIT_CANDIDATE' USING ERRCODE='check_violation';
  END IF;
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  IF o.state<>'ADMITTED' OR o.parent_sha=p_commit OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i
      ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id JOIN agent.side_effect_records e
      ON e.tenant_id=i.tenant_id AND e.tool_intent_id=i.id
    WHERE a.tenant_id=p_tenant AND a.id=o.attempt_id AND a.status_code='SENDING'
      AND i.status_code='SENDING' AND e.outcome_code='SENDING'
  ) THEN RAISE EXCEPTION 'GIT_CAS_NOT_ADMITTED' USING ERRCODE='insufficient_privilege'; END IF;
  UPDATE agent.git_operations SET state='CAS_PENDING',candidate_commit=p_commit,candidate_tree=p_tree,
    prepared_journal_sha256=p_journal_sha WHERE tenant_id=p_tenant AND id=o.id;
END $$;
REVOKE ALL ON FUNCTION agent.git_operation_enter_cas(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_operation_enter_cas(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,text,text) TO aiagent_tool_gateway;

-- Fenced receipts require the exact journal-bound CAS candidate.
CREATE FUNCTION agent.git_operation_finish_fenced(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid,
  p_receipt uuid, p_body bytea, p_proof bytea, p_body_sha text, p_proof_sha text
) RETURNS uuid LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE; prior agent.git_operation_receipts%ROWTYPE; payload jsonb;
BEGIN
  IF octet_length(p_body) NOT BETWEEN 1 AND 16384 OR octet_length(p_proof)<>64
     OR convert_from(p_proof,'UTF8') !~ '^[0-9a-f]{64}$'
     OR p_body_sha !~ '^[0-9a-f]{64}$' OR p_proof_sha !~ '^[0-9a-f]{64}$'
  THEN RAISE EXCEPTION 'GIT_RECEIPT_INVALID' USING ERRCODE='check_violation'; END IF;
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  payload := convert_from(p_body,'UTF8')::jsonb;
  IF jsonb_typeof(payload) IS DISTINCT FROM 'object'
     OR payload->>'operation' IS DISTINCT FROM o.id::text OR payload->>'tenant' IS DISTINCT FROM p_tenant::text
     OR payload->>'owner' IS DISTINCT FROM p_owner::text OR payload->>'workspace' IS DISTINCT FROM p_workspace::text
     OR payload->>'task' IS DISTINCT FROM p_task::text OR payload->>'run' IS DISTINCT FROM p_run::text
     OR payload->>'goal' IS DISTINCT FROM p_goal::text OR payload->>'lease' IS DISTINCT FROM p_lease::text
     OR payload->>'restore' IS DISTINCT FROM p_restore::text OR payload->>'worker_ref' IS DISTINCT FROM p_worker
     OR payload->>'intent' IS DISTINCT FROM o.intent_id::text OR payload->>'attempt' IS DISTINCT FROM o.attempt_id::text
     OR payload->>'effect_key' IS DISTINCT FROM o.effect_key OR payload->>'binding' IS DISTINCT FROM o.binding_id::text
     OR payload->>'generation' IS DISTINCT FROM o.binding_generation::text OR payload->>'branch' IS DISTINCT FROM o.branch
     OR payload->>'patch_id' IS DISTINCT FROM o.patch_id::text OR payload->>'patch_sha256' IS DISTINCT FROM o.patch_sha256
     OR payload->>'cycle_id' IS DISTINCT FROM o.cycle_id OR payload->>'plan_ref' IS DISTINCT FROM o.plan_ref
     OR payload->>'parent' IS DISTINCT FROM o.parent_sha OR payload->>'request_sha256' IS DISTINCT FROM o.request_sha256
     OR payload->>'cas' IS DISTINCT FROM 'CONFIRMED' OR coalesce(payload->>'commit','') !~ '^[0-9a-f]{40}$'
     OR coalesce(payload->>'tree','') !~ '^[0-9a-f]{40}$' OR coalesce(length(payload->>'worker_id'),0)=0
  THEN RAISE EXCEPTION 'GIT_RECEIPT_SCOPE_MISMATCH' USING ERRCODE='insufficient_privilege'; END IF;
  IF o.state='RECEIPT_PERSISTED' THEN
    SELECT * INTO prior FROM agent.git_operation_receipts WHERE tenant_id=p_tenant AND operation_id=o.id;
    IF prior.receipt_id IS NOT NULL AND prior.body=p_body AND prior.proof=p_proof
       AND prior.body_sha256=p_body_sha AND prior.proof_sha256=p_proof_sha THEN RETURN prior.receipt_id; END IF;
  END IF;
  IF o.state<>'CAS_PENDING' OR payload->>'commit' IS DISTINCT FROM o.candidate_commit
     OR payload->>'tree' IS DISTINCT FROM o.candidate_tree OR NOT EXISTS (
    SELECT 1 FROM agent.tool_attempts a JOIN agent.tool_intents i
      ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id WHERE a.tenant_id=p_tenant AND a.id=o.attempt_id
      AND a.status_code='SENDING' AND i.status_code='SENDING'
  ) THEN RAISE EXCEPTION 'GIT_OPERATION_NOT_ADMITTED' USING ERRCODE='check_violation'; END IF;
  INSERT INTO agent.git_operation_receipts(tenant_id,operation_id,receipt_id,body,proof,body_sha256,proof_sha256)
    VALUES(p_tenant,o.id,p_receipt,p_body,p_proof,p_body_sha,p_proof_sha);
  UPDATE agent.git_operations SET state='RECEIPT_PERSISTED' WHERE tenant_id=p_tenant AND id=o.id;
  RETURN p_receipt;
END $$;
REVOKE ALL ON FUNCTION agent.git_operation_finish_fenced(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,bytea,bytea,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_operation_finish_fenced(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,bytea,bytea,text,text) TO aiagent_tool_gateway;


-- === 0025_git_cas_heartbeat.up.sql ===
-- A heartbeat confirms only a still-SENDING operation under the original
-- authority. It never changes state or makes UNKNOWN retryable.
CREATE OR REPLACE FUNCTION agent.git_operation_heartbeat(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid
) RETURNS double precision LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE; expiry timestamptz;
BEGIN
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  IF o.state NOT IN ('ADMITTED','CAS_PENDING') OR NOT EXISTS (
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


-- === 0026_git_snapshot_promotion.up.sql ===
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

-- Gateway must first authenticate the stored receipt and independently stage
-- the full new Git projection. This transaction fences all authorities again.
CREATE FUNCTION agent.git_promote_verified_snapshot(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint, p_operation uuid,
  p_receipt uuid, p_body_sha text, p_snapshot uuid, p_tree text,
  p_manifest_sha text, p_source_sha text, p_source_bytes bigint, p_strength text
) RETURNS uuid LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE o agent.git_operations%ROWTYPE; b agent.repository_bindings%ROWTYPE;
        gr agent.git_operation_receipts%ROWTYPE; c agent.dev_cycles%ROWTYPE;
        prior_snapshot agent.workspace_snapshot_attestations%ROWTYPE; payload jsonb;
BEGIN
  IF p_body_sha !~ '^[0-9a-f]{64}$' OR p_manifest_sha !~ '^[0-9a-f]{64}$'
     OR p_source_sha !~ '^[0-9a-f]{64}$' OR p_tree !~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
     OR p_source_bytes NOT BETWEEN 1 AND 134217728 OR p_strength NOT IN ('LEGACY_SHA1','SHA256')
  THEN RAISE EXCEPTION 'INVALID_GIT_SNAPSHOT' USING ERRCODE='check_violation'; END IF;
  o := agent.git_operation_receipt_lock(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,p_restore,p_operation);
  SELECT * INTO b FROM agent.repository_bindings WHERE tenant_id=p_tenant AND id=o.binding_id;
  SELECT * INTO c FROM agent.dev_cycles WHERE tenant_id=p_tenant AND id=o.cycle_id;
  SELECT * INTO gr FROM agent.git_operation_receipts WHERE tenant_id=p_tenant AND operation_id=o.id;
  SELECT s.* INTO prior_snapshot FROM agent.workspace_snapshot_heads h
    JOIN agent.workspace_snapshot_attestations s ON s.tenant_id=h.tenant_id AND s.id=h.snapshot_id
    WHERE h.tenant_id=p_tenant AND h.workspace_id=p_workspace FOR UPDATE OF h;
  IF gr.receipt_id IS NULL OR gr.receipt_id<>p_receipt OR gr.body_sha256<>p_body_sha THEN
    RAISE EXCEPTION 'GIT_SNAPSHOT_RECEIPT_MISMATCH' USING ERRCODE='insufficient_privilege';
  END IF;
  payload := convert_from(gr.body,'UTF8')::jsonb;
  IF o.state<>'RECEIPT_PERSISTED' OR c.phase<>'COMMITTED' OR prior_snapshot.id IS NULL
     OR prior_snapshot.owner_user_id<>p_owner OR prior_snapshot.binding_id<>b.id
     OR prior_snapshot.binding_generation<>b.generation OR prior_snapshot.workspace_revision<>b.workspace_revision
     OR prior_snapshot.commit_sha<>o.parent_sha OR o.candidate_commit IS NULL
     OR o.candidate_tree IS NULL OR o.prepared_journal_sha256 IS NULL
     OR payload->>'commit' IS DISTINCT FROM o.candidate_commit OR payload->>'tree' IS DISTINCT FROM o.candidate_tree
     OR p_tree IS DISTINCT FROM o.candidate_tree OR c.cycle_json->'commit'->>'commit_sha' IS DISTINCT FROM o.candidate_commit
     OR c.cycle_json->'commit'->>'receipt_ref' IS DISTINCT FROM 'git:' || p_receipt::text
     OR NOT EXISTS (SELECT 1 FROM agent.tool_intents i JOIN agent.tool_attempts a
       ON a.tenant_id=i.tenant_id AND a.tool_intent_id=i.id JOIN agent.side_effect_records e
       ON e.tenant_id=i.tenant_id AND e.tool_intent_id=i.id
       WHERE i.tenant_id=p_tenant AND i.id=o.intent_id AND a.id=o.attempt_id
         AND i.status_code='CONFIRMED' AND a.status_code='CONFIRMED' AND e.outcome_code='CONFIRMED'
         AND e.external_receipt_ref='git:' || p_receipt::text)
  THEN RAISE EXCEPTION 'GIT_SNAPSHOT_NOT_CONFIRMED' USING ERRCODE='insufficient_privilege'; END IF;
  UPDATE agent.repository_bindings SET approved_commit=o.candidate_commit, generation=generation+1,
    workspace_revision=workspace_revision+1 WHERE tenant_id=p_tenant AND id=b.id;
  INSERT INTO agent.workspace_snapshot_attestations(tenant_id,id,owner_user_id,workspace_id,binding_id,
    binding_generation,workspace_revision,commit_sha,tree_sha,manifest_sha256,source_sha256,source_bytes,hash_strength)
  VALUES (p_tenant,p_snapshot,p_owner,p_workspace,b.id,b.generation+1,b.workspace_revision+1,o.candidate_commit,
    p_tree,p_manifest_sha,p_source_sha,p_source_bytes,p_strength);
  INSERT INTO agent.workspace_snapshot_heads(tenant_id,workspace_id,snapshot_id) VALUES (p_tenant,p_workspace,p_snapshot)
    ON CONFLICT (tenant_id,workspace_id) DO UPDATE SET snapshot_id=excluded.snapshot_id;
  RETURN p_snapshot;
END $$;
REVOKE ALL ON FUNCTION agent.git_promote_verified_snapshot(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,text,uuid,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_promote_verified_snapshot(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,uuid,text,uuid,text,text,text,bigint,text) TO aiagent_tool_gateway;


-- === 0027_git_recovery_scope.up.sql ===
-- Read-only recovery scope; never settles or retries UNKNOWN.
CREATE FUNCTION agent.git_recovery_scope(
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
  IF o.id IS NULL OR o.state <> 'CAS_PENDING' OR b.id IS NULL OR NOT b.active OR b.owner_user_id<>p_owner OR b.workspace_id<>p_workspace
     OR b.generation<>o.binding_generation OR b.approved_branch IS DISTINCT FROM o.branch
     OR b.approved_commit<>o.parent_sha OR p.id IS NULL OR NOT p.active OR p.owner_user_id<>p_owner
     OR p.workspace_id<>p_workspace OR p.binding_id<>b.id OR p.binding_generation<>b.generation
     OR p.parent_sha<>o.parent_sha OR p.diff_sha256<>o.patch_sha256 OR p.task_id<>p_task OR p.run_id<>p_run
     OR c.id IS NULL OR c.owner_user_id<>p_owner OR c.workspace_id<>p_workspace OR c.task_id<>p_task OR c.run_id<>p_run
     OR c.phase NOT IN ('PATCH_READY','COMMIT_PENDING','UNKNOWN_EXTERNAL_EFFECT')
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
     OR a.status_code <> 'UNKNOWN' OR i.id IS NULL OR i.tool_key<>'git.commit'
     OR i.task_id<>p_task OR i.run_id<>p_run OR i.goal_revision<>p_goal
     OR i.status_code <> 'UNKNOWN' OR i.request_sha256<>o.request_sha256
     OR approval.id IS NULL OR approval.decision_code<>'APPROVED' OR approval.expires_at<=clock_timestamp()
     OR approval.owner_user_id<>p_owner OR approval.task_id<>p_task OR approval.run_id<>p_run
     OR approval.goal_revision<>p_goal OR approval.tool_key<>i.tool_key OR approval.request_sha256<>i.request_sha256
     OR effect.id IS NULL OR effect.effect_key<>o.effect_key OR effect.request_sha256<>i.request_sha256
     OR effect.attempt_fence<>a.fence_token OR effect.outcome_code <> 'UNKNOWN'
  THEN RAISE EXCEPTION 'GIT_RECEIPT_SCOPE_STALE' USING ERRCODE='insufficient_privilege'; END IF;
  RETURN o;
END $$;
REVOKE ALL ON FUNCTION agent.git_recovery_scope(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.git_recovery_scope(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid) TO aiagent_tool_gateway;


-- === 0028_git_confirmed_recovery.up.sql ===
-- Read an already-confirmed Git receipt for its persisted Workflow intent.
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
     OR c.phase NOT IN ('PATCH_READY','COMMIT_PENDING','COMMITTED','UNKNOWN_EXTERNAL_EFFECT')
     OR (c.phase='UNKNOWN_EXTERNAL_EFFECT' AND (
       o.state<>'RECEIPT_PERSISTED' OR i.status_code<>'CONFIRMED' OR a.status_code<>'CONFIRMED'
       OR effect.outcome_code<>'CONFIRMED' OR c.cycle_json->>'commit_intent_ref' IS DISTINCT FROM i.invocation_key
       OR NOT EXISTS (SELECT 1 FROM agent.git_operation_receipts gr
         WHERE gr.tenant_id=p_tenant AND gr.operation_id=o.id
           AND effect.external_receipt_ref='git:' || gr.receipt_id::text)
     ))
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


-- === 0029_autonomous_development.up.sql ===
-- 0029_autonomous_development: Autonomous Software Development application layer (DEV-01..DEV-14).
-- Built on top of 0013..0028 execution & isolated Git CAS authority; never redefines Task, Run,
-- Approval, Tool Intent, Execution Authority, or Git Operation ownership.

CREATE TABLE agent.dev_projects (
  tenant_id uuid NOT NULL,
  id text NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  name text NOT NULL,
  repository text NOT NULL CHECK (repository ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
  default_branch text NOT NULL,
  framework text NOT NULL DEFAULT 'web',
  repository_binding_id uuid,
  github_api_base text,
  preferences_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, workspace_id, repository, default_branch),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES agent.workspaces(tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, repository_binding_id)
    REFERENCES agent.repository_bindings(tenant_id, workspace_id, id)
);

CREATE INDEX dev_projects_owner_idx ON agent.dev_projects (tenant_id, owner_user_id, created_at DESC);

-- Narrow SECURITY DEFINER authority helper verifying an active operator-provisioned repository_binding
-- without granting raw SELECT on agent.repository_bindings to least-privilege API/Sentinel roles (R2-02).
CREATE FUNCTION agent.verify_dev_repository_binding(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_binding uuid,
  p_repository text,
  p_branch text DEFAULT NULL
) RETURNS TABLE(
  binding_id uuid,
  binding_generation bigint,
  approved_commit text,
  approved_branch text,
  repository_ref text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT b.id, b.generation, b.approved_commit, b.approved_branch, b.repository_ref
    FROM agent.repository_bindings b
   WHERE b.tenant_id = p_tenant
     AND b.id = p_binding
     AND b.owner_user_id = p_owner
     AND b.workspace_id = p_workspace
     AND b.repository_ref = p_repository
     AND b.active = true
     AND (p_branch IS NULL OR b.approved_branch IS NULL OR b.approved_branch = p_branch);
END $$;
REVOKE ALL ON FUNCTION agent.verify_dev_repository_binding(uuid, uuid, uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.verify_dev_repository_binding(uuid, uuid, uuid, uuid, text, text)
  TO aiagent_api, aiagent_tool_gateway, aiagent_sentinel, aiagent_ops;

-- Narrow SECURITY DEFINER authority helper verifying a non-revoked, unexpired reviewer artifact
-- in agent.context_artifacts without exposing ciphertext to least-privilege API/runtime roles (R3-06).
CREATE FUNCTION agent.verify_dev_review_source_artifact(
  p_tenant uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_artifact uuid
) RETURNS TABLE(
  artifact_id uuid,
  kind text,
  content_sha256 char(64),
  byte_length integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  RETURN QUERY
  SELECT a.id, a.kind, a.content_sha256, a.byte_length
    FROM agent.context_artifacts a
   WHERE a.tenant_id = p_tenant
     AND a.id = p_artifact
     AND a.owner_user_id = p_owner
     AND a.task_id = p_task
     AND a.run_id = p_run
     AND a.revoked_at IS NULL
     AND a.ciphertext IS NOT NULL
     AND a.expires_at > clock_timestamp();
END $$;
REVOKE ALL ON FUNCTION agent.verify_dev_review_source_artifact(uuid, uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.verify_dev_review_source_artifact(uuid, uuid, uuid, uuid, uuid)
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;

-- Narrow SECURITY DEFINER authority helper verifying a persisted raw Demo render artifact in
-- agent.context_artifacts without exposing ciphertext to least-privilege API/runtime roles (R4-05).
CREATE FUNCTION agent.verify_dev_demo_source_artifact(
  p_tenant uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid,
  p_artifact uuid
) RETURNS TABLE(
  artifact_id uuid,
  kind text,
  content_sha256 char(64),
  byte_length integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  RETURN QUERY
  SELECT a.id, a.kind, a.content_sha256, a.byte_length
    FROM agent.context_artifacts a
   WHERE a.tenant_id = p_tenant
     AND a.id = p_artifact
     AND a.owner_user_id = p_owner
     AND a.task_id = p_task
     AND a.run_id = p_run
     AND a.kind = 'raw'
     AND a.revoked_at IS NULL
     AND a.ciphertext IS NOT NULL
     AND a.expires_at > clock_timestamp();
END $$;
REVOKE ALL ON FUNCTION agent.verify_dev_demo_source_artifact(uuid, uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.verify_dev_demo_source_artifact(uuid, uuid, uuid, uuid, uuid)
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;

CREATE TABLE agent.dev_demo_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  source_artifact_id uuid NOT NULL,
  candidate_id text NOT NULL,
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[a-f0-9]{40,64}$'),
  viewport text NOT NULL CHECK (viewport ~ '^[0-9]{2,5}x[0-9]{2,5}(@[a-z0-9_-]{1,16})?$'),
  fixture_ref text NOT NULL CHECK (length(fixture_ref) BETWEEN 1 AND 256),
  content_sha256 char(64) NOT NULL CHECK (content_sha256 ~ '^[a-f0-9]{64}$'),
  byte_length integer NOT NULL CHECK (byte_length BETWEEN 1 AND 2000000),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, source_artifact_id) REFERENCES agent.context_artifacts(tenant_id, id)
);

CREATE INDEX dev_demo_artifacts_cycle_idx
  ON agent.dev_demo_artifacts (tenant_id, cycle_id, candidate_id, created_at DESC);

CREATE TABLE agent.dev_design_decisions (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  design_revision integer NOT NULL DEFAULT 1 CHECK (design_revision >= 1),
  design_policy text NOT NULL CHECK (design_policy IN ('AUTO_RECOMMEND', 'REQUIRE_USER_SELECTION')),
  demo_acceptance_policy text NOT NULL CHECK (demo_acceptance_policy IN ('REQUIRE_USER_APPROVAL', 'PREAUTHORIZED_BOUNDED_AUTO')),
  candidates_json jsonb NOT NULL,
  recommended_candidate_id text,
  selected_candidate_id text,
  demo_decision text NOT NULL DEFAULT 'PENDING' CHECK (demo_decision IN ('PENDING', 'APPROVED', 'REVISION_REQUESTED', 'REJECTED')),
  demo_render_artifact_id uuid,
  demo_artifact_ref text,
  demo_artifact_sha256 char(64) CHECK (demo_artifact_sha256 IS NULL OR demo_artifact_sha256 ~ '^[a-f0-9]{64}$'),
  demo_viewport text,
  demo_fixture_ref text,
  demo_commit_sha text CHECK (demo_commit_sha IS NULL OR demo_commit_sha ~ '^[a-f0-9]{40,64}$'),
  demo_snapshot_digest char(64) CHECK (demo_snapshot_digest IS NULL OR demo_snapshot_digest ~ '^[a-f0-9]{64}$'),
  feedback text,
  decided_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, cycle_id, design_revision),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, demo_render_artifact_id) REFERENCES agent.dev_demo_artifacts(tenant_id, id)
);

CREATE INDEX dev_design_decisions_cycle_idx ON agent.dev_design_decisions (tenant_id, cycle_id, design_revision DESC);

CREATE TABLE agent.dev_pr_records (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  repository text NOT NULL CHECK (repository ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
  branch text NOT NULL,
  head_sha text NOT NULL CHECK (head_sha ~ '^[a-f0-9]{40,64}$'),
  pr_number integer CHECK (pr_number IS NULL OR pr_number >= 1),
  pr_url text,
  idempotency_key text NOT NULL,
  intent_id uuid,
  git_push_receipt_ref text,
  required_checks_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  effect_status text NOT NULL DEFAULT 'PENDING' CHECK (effect_status IN ('PENDING', 'CONFIRMED', 'EFFECT_UNKNOWN', 'FAILED')),
  ci_state text NOT NULL DEFAULT 'UNKNOWN' CHECK (ci_state IN ('UNKNOWN', 'PENDING', 'PASS', 'FAIL', 'CONFLICT', 'STALE_HEAD', 'ESCALATED_LIMIT_REACHED')),
  repair_attempts integer NOT NULL DEFAULT 0 CHECK (repair_attempts >= 0),
  max_repair_attempts integer NOT NULL DEFAULT 3 CHECK (max_repair_attempts >= 1),
  last_error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, intent_id) REFERENCES agent.tool_intents(tenant_id, id)
);

CREATE UNIQUE INDEX dev_pr_records_intent_uniq ON agent.dev_pr_records (tenant_id, intent_id) WHERE intent_id IS NOT NULL;
CREATE INDEX dev_pr_records_project_idx ON agent.dev_pr_records (tenant_id, project_id, created_at DESC);

CREATE TABLE agent.dev_preview_instances (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  workspace_id uuid NOT NULL,
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[a-f0-9]{40,64}$'),
  target_port integer NOT NULL CHECK (target_port BETWEEN 1024 AND 65535),
  endpoint_ref text NOT NULL CHECK (length(endpoint_ref) BETWEEN 1 AND 256),
  runner_kind text NOT NULL DEFAULT 'sandbox_cell' CHECK (runner_kind IN ('isolated_worker', 'sandbox_cell')),
  process_attestation_sha256 char(64) NOT NULL CHECK (process_attestation_sha256 ~ '^[a-f0-9]{64}$'),
  generation bigint NOT NULL DEFAULT 1 CHECK (generation >= 1),
  launch_nonce text NOT NULL UNIQUE CHECK (length(launch_nonce) BETWEEN 16 AND 128),
  issued_at timestamptz NOT NULL,
  receipt_expires_at timestamptz NOT NULL,
  launch_receipt_hmac char(64) NOT NULL CHECK (launch_receipt_hmac ~ '^[0-9a-f]{64}$'),
  heartbeat_expires_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'RUNNING' CHECK (status IN ('RUNNING', 'STOPPED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  stopped_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES agent.workspaces(tenant_id, id),
  CHECK (receipt_expires_at > issued_at)
);

CREATE INDEX dev_preview_instances_active_idx
  ON agent.dev_preview_instances (tenant_id, owner_user_id, project_id, cycle_id, target_port)
  WHERE status = 'RUNNING';

CREATE UNIQUE INDEX dev_preview_instances_running_port_uniq
  ON agent.dev_preview_instances (tenant_id, owner_user_id, workspace_id, target_port)
  WHERE status = 'RUNNING';

CREATE UNIQUE INDEX dev_preview_instances_running_endpoint_uniq
  ON agent.dev_preview_instances (endpoint_ref)
  WHERE status = 'RUNNING';

ALTER TABLE agent.preview_leases
  ADD COLUMN IF NOT EXISTS cycle_id text,
  ADD COLUMN IF NOT EXISTS preview_instance_id uuid,
  ADD COLUMN IF NOT EXISTS instance_generation bigint NOT NULL DEFAULT 1;

-- Authoritative Reviewer Assignment ledger binding an independent reviewer Task/Run to a specific
-- Cycle, Role, Target SHA, Artifact Kind, and execution purpose (R4-06).
CREATE TABLE agent.dev_review_assignments (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  builder_task_id uuid NOT NULL,
  reviewer_task_id uuid NOT NULL,
  reviewer_run_id uuid NOT NULL,
  reviewer_role text NOT NULL CHECK (reviewer_role IN ('functional', 'security', 'ui-e2e')),
  target_sha text NOT NULL CHECK (target_sha ~ '^[a-f0-9]{40,64}$'),
  expected_artifact_kind text NOT NULL DEFAULT 'raw' CHECK (expected_artifact_kind IN ('raw', 'summary')),
  purpose text NOT NULL DEFAULT 'independent_code_review' CHECK (purpose = 'independent_code_review'),
  status text NOT NULL DEFAULT 'ASSIGNED' CHECK (status IN ('ASSIGNED', 'COMPLETED', 'REVOKED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, reviewer_task_id, reviewer_run_id),
  CHECK (builder_task_id <> reviewer_task_id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, reviewer_task_id, reviewer_run_id) REFERENCES agent.runs(tenant_id, task_id, id)
);

CREATE INDEX dev_review_assignments_cycle_idx
  ON agent.dev_review_assignments (tenant_id, project_id, cycle_id, target_sha, reviewer_role);

CREATE TABLE agent.dev_review_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  assignment_id uuid NOT NULL,
  source_artifact_id uuid NOT NULL,
  reviewer_role text NOT NULL CHECK (reviewer_role IN ('functional', 'security', 'ui-e2e')),
  target_sha text NOT NULL CHECK (target_sha ~ '^[a-f0-9]{40,64}$'),
  evidence_sha256 char(64) NOT NULL CHECK (evidence_sha256 ~ '^[a-f0-9]{64}$'),
  verdict_digest_sha256 char(64) NOT NULL CHECK (verdict_digest_sha256 ~ '^[a-f0-9]{64}$'),
  passed boolean NOT NULL,
  findings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs(tenant_id, task_id, id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, assignment_id) REFERENCES agent.dev_review_assignments(tenant_id, id),
  FOREIGN KEY (tenant_id, source_artifact_id) REFERENCES agent.context_artifacts(tenant_id, id)
);

CREATE INDEX dev_review_artifacts_lookup_idx
  ON agent.dev_review_artifacts (tenant_id, project_id, cycle_id, target_sha, reviewer_role);

CREATE TABLE agent.dev_debug_findings (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  preview_lease_id uuid,
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[a-f0-9]{40,64}$'),
  source_url_redacted text NOT NULL,
  console_errors_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  network_errors_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  layout_issues_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  repro_test_id text,
  repro_before_fail_digest char(64) CHECK (repro_before_fail_digest IS NULL OR repro_before_fail_digest ~ '^[a-f0-9]{64}$'),
  repro_after_pass_digest char(64) CHECK (repro_after_pass_digest IS NULL OR repro_after_pass_digest ~ '^[a-f0-9]{64}$'),
  trace_artifact_id uuid,
  status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'FIXED', 'VERIFIED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id)
);

CREATE INDEX dev_debug_findings_cycle_idx ON agent.dev_debug_findings (tenant_id, cycle_id, created_at DESC);

-- Optional path + body digest binding on Sentinel egress permits (derived server-side for dev_github_pr).
ALTER TABLE agent.egress_permits
  ADD COLUMN IF NOT EXISTS target_path text,
  ADD COLUMN IF NOT EXISTS body_sha256 char(64) CHECK (body_sha256 IS NULL OR body_sha256 ~ '^[0-9a-f]{64}$');

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'dev_projects',
    'dev_demo_artifacts',
    'dev_design_decisions',
    'dev_pr_records',
    'dev_preview_instances',
    'dev_review_assignments',
    'dev_review_artifacts',
    'dev_debug_findings'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('REVOKE ALL ON TABLE agent.%I FROM PUBLIC', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY runtime_all ON agent.%I TO aiagent_runtime, aiagent_tool_gateway, aiagent_ops
      USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE ON
  agent.dev_projects,
  agent.dev_demo_artifacts,
  agent.dev_design_decisions,
  agent.dev_pr_records,
  agent.dev_preview_instances,
  agent.dev_review_assignments,
  agent.dev_review_artifacts,
  agent.dev_debug_findings
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway;
GRANT SELECT ON
  agent.dev_projects,
  agent.dev_demo_artifacts,
  agent.dev_design_decisions,
  agent.dev_pr_records,
  agent.dev_preview_instances,
  agent.dev_review_assignments,
  agent.dev_review_artifacts,
  agent.dev_debug_findings
  TO aiagent_ops;


-- === 0030_mcp_authority.up.sql ===
-- 0030_mcp_authority: Durable MCP authority, policy records, and pending intents (MCP-J01 / MCP-J04).

CREATE TABLE agent.mcp_run_authority (
  run_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid NOT NULL,
  lease_epoch bigint NOT NULL CHECK (lease_epoch >= 0),
  goal_revision bigint NOT NULL CHECK (goal_revision >= 0),
  restore_incarnation bigint NOT NULL DEFAULT 0 CHECK (restore_incarnation >= 0),
  state text NOT NULL CHECK (state IN ('ACTIVE','REVOKED','TERMINAL')),
  revision bigint NOT NULL DEFAULT 1,
  revoked_reason text,
  admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id) ON DELETE RESTRICT
);
ALTER TABLE agent.mcp_run_authority ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_run_authority_scope ON agent.mcp_run_authority TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_run_authority_ops ON agent.mcp_run_authority FOR SELECT TO aiagent_ops, aiagent_sentinel, aiagent_model_gateway USING (true);
GRANT SELECT ON agent.mcp_run_authority TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_sentinel, aiagent_model_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.mcp_run_authority TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_provider_state (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  provider_id text NOT NULL,
  generation bigint NOT NULL CHECK (generation >= 1),
  config_epoch bigint NOT NULL CHECK (config_epoch >= 0),
  invalidation_epoch bigint NOT NULL CHECK (invalidation_epoch >= 0),
  surface_digest text NOT NULL,
  endpoint_fingerprint text NOT NULL,
  credential_version integer NOT NULL CHECK (credential_version >= 1),
  policy_revision integer NOT NULL CHECK (policy_revision >= 1),
  protocol_revision text NOT NULL,
  snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
  expires_at timestamptz NOT NULL,
  revoked boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, owner_user_id, provider_id),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
ALTER TABLE agent.mcp_provider_state ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_provider_state_scope ON agent.mcp_provider_state TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_provider_state_ops ON agent.mcp_provider_state FOR SELECT TO aiagent_ops, aiagent_sentinel, aiagent_model_gateway USING (true);
GRANT SELECT ON agent.mcp_provider_state TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_sentinel, aiagent_model_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.mcp_provider_state TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_snapshot_history (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  provider_id text NOT NULL,
  generation bigint NOT NULL CHECK (generation >= 1),
  snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
  published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, owner_user_id, provider_id, generation)
);
ALTER TABLE agent.mcp_snapshot_history ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_snapshot_history_scope ON agent.mcp_snapshot_history TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_snapshot_history_ops ON agent.mcp_snapshot_history FOR SELECT TO aiagent_ops, aiagent_sentinel, aiagent_model_gateway USING (true);
GRANT SELECT ON agent.mcp_snapshot_history TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_sentinel, aiagent_model_gateway;
GRANT SELECT, INSERT ON agent.mcp_snapshot_history TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_run_pins (
  run_id uuid NOT NULL REFERENCES agent.mcp_run_authority(run_id) ON DELETE RESTRICT,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  provider_id text NOT NULL,
  generation bigint NOT NULL CHECK (generation >= 1),
  surface_digest text NOT NULL,
  policy_revision integer NOT NULL CHECK (policy_revision >= 1),
  credential_version integer NOT NULL CHECK (credential_version >= 1),
  endpoint_fingerprint text NOT NULL,
  config_epoch bigint NOT NULL CHECK (config_epoch >= 0),
  invalidation_epoch bigint NOT NULL CHECK (invalidation_epoch >= 0),
  pinned_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked boolean NOT NULL DEFAULT false,
  PRIMARY KEY (run_id, tenant_id, owner_user_id, provider_id)
);
ALTER TABLE agent.mcp_run_pins ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_run_pins_scope ON agent.mcp_run_pins TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_run_pins_ops ON agent.mcp_run_pins FOR SELECT TO aiagent_ops, aiagent_sentinel, aiagent_model_gateway USING (true);
GRANT SELECT ON agent.mcp_run_pins TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_sentinel, aiagent_model_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.mcp_run_pins TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_policy_state (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  provider_id text NOT NULL,
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  digest text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, owner_user_id, provider_id),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
ALTER TABLE agent.mcp_policy_state ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_policy_state_scope ON agent.mcp_policy_state TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_policy_state_ops ON agent.mcp_policy_state FOR SELECT TO aiagent_ops USING (true);
GRANT SELECT ON agent.mcp_policy_state TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE ON agent.mcp_policy_state TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_policy_records (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  provider_id text NOT NULL,
  tool_name text NOT NULL,
  revision bigint NOT NULL CHECK (revision >= 1),
  digest text NOT NULL,
  record jsonb NOT NULL CHECK (jsonb_typeof(record) = 'object'),
  installed_by_actor_id text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('human_admin','owner','ops')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, owner_user_id, provider_id, tool_name, revision)
);
ALTER TABLE agent.mcp_policy_records ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_policy_records_scope ON agent.mcp_policy_records TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_policy_records_ops ON agent.mcp_policy_records FOR SELECT TO aiagent_ops, aiagent_sentinel USING (true);
GRANT SELECT ON agent.mcp_policy_records TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_sentinel;
GRANT SELECT, INSERT ON agent.mcp_policy_records TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_pending_intents (
  tenant_id uuid NOT NULL,
  run_id uuid NOT NULL,
  tool_call_id text NOT NULL,
  tool_intent_id uuid,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid NOT NULL,
  lease_epoch bigint NOT NULL CHECK (lease_epoch >= 0),
  goal_revision bigint NOT NULL CHECK (goal_revision >= 0),
  provider_id text NOT NULL,
  alias text NOT NULL,
  endpoint_scheme text NOT NULL,
  endpoint_host text NOT NULL,
  endpoint_port integer NOT NULL CHECK (endpoint_port BETWEEN 1 AND 65535),
  risk_class text NOT NULL,
  approval_required boolean NOT NULL,
  arguments_digest text NOT NULL,
  spec_json jsonb NOT NULL CHECK (jsonb_typeof(spec_json) = 'object'),
  tool_ref_json jsonb NOT NULL CHECK (jsonb_typeof(tool_ref_json) = 'object'),
  entry_json jsonb NOT NULL CHECK (jsonb_typeof(entry_json) = 'object'),
  deadline_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, run_id, tool_call_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX mcp_pending_intents_by_intent
  ON agent.mcp_pending_intents (tenant_id, tool_intent_id)
  WHERE tool_intent_id IS NOT NULL;
ALTER TABLE agent.mcp_pending_intents ENABLE ROW LEVEL SECURITY;
CREATE POLICY mcp_pending_intents_scope ON agent.mcp_pending_intents TO aiagent_api, aiagent_runtime, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mcp_pending_intents_ops ON agent.mcp_pending_intents FOR SELECT TO aiagent_ops, aiagent_sentinel, aiagent_model_gateway USING (true);
GRANT SELECT ON agent.mcp_pending_intents TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_sentinel, aiagent_model_gateway;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.mcp_pending_intents TO aiagent_tool_gateway;

CREATE TABLE agent.mcp_control_nonces (
  nonce text PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
  provider_id text NOT NULL,
  purpose text NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mcp_control_nonces_expires_idx ON agent.mcp_control_nonces (expires_at);
ALTER TABLE agent.mcp_control_nonces ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.mcp_control_nonces FROM PUBLIC;
CREATE POLICY mcp_control_nonces_sentinel_all ON agent.mcp_control_nonces
  FOR ALL TO aiagent_sentinel USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, DELETE ON agent.mcp_control_nonces TO aiagent_sentinel;


-- === 0031_skill_lifecycle.up.sql ===
-- 0031_skill_lifecycle: immutable Skill releases, installations, receipts and run pins.
-- Tenant RLS is FORCED on every table. Release rows are immutable except state/revocation fields guarded by the API.
CREATE TABLE agent.skill_releases (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  skill_name text NOT NULL CHECK (skill_name ~ '^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$'),
  version text NOT NULL CHECK (version ~ '^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$'),
  content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('DISCOVERED','DOWNLOADING','QUARANTINED','VALIDATING','VALIDATED',
    'STAGED_FOR_REVIEW','REJECTED','RETIRED','REVOKED')),
  trust_level text NOT NULL CHECK (trust_level IN ('built_in','user_reviewed','third_party_untrusted')),
  scan_digest char(64) NOT NULL CHECK (scan_digest ~ '^[0-9a-f]{64}$'),
  scan jsonb NOT NULL,
  manifest jsonb NOT NULL,
  publisher_id text,
  publisher_handle text,
  publisher_verified boolean NOT NULL DEFAULT false,
  signature_status text NOT NULL DEFAULT 'absent' CHECK (signature_status IN ('absent','unverified','verified','invalid')),
  source_kind text NOT NULL CHECK (source_kind IN ('builtin','upload','github','clawhub','generated')),
  source_commit_sha char(40),
  artifact_digest char(64),
  created_at timestamptz NOT NULL,
  validated_at timestamptz,
  revoked_at timestamptz,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, owner_user_id),
  UNIQUE (tenant_id, owner_user_id, content_digest),
  UNIQUE (tenant_id, owner_user_id, skill_name, version)
);
CREATE INDEX skill_releases_tenant_name_idx ON agent.skill_releases (tenant_id, skill_name, created_at DESC);

CREATE TABLE agent.skill_installations (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  skill_name text NOT NULL,
  release_id uuid NOT NULL,
  desired text NOT NULL CHECK (desired IN ('disabled','enabled')),
  effective text NOT NULL CHECK (effective IN ('NOT_INSTALLED','INSTALLING','INSTALLED_DISABLED','ENABLING',
    'ENABLED','SUSPENDED','UPDATING','ROLLING_BACK','REMOVING','REMOVED','REVOKED')),
  record_version integer NOT NULL CHECK (record_version > 0),
  activation_generation integer NOT NULL DEFAULT 0 CHECK (activation_generation >= 0),
  revocation_epoch integer NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
  policy_revision text NOT NULL,
  approved_release_digest char(64),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  revoked_at timestamptz,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, release_id, owner_user_id)
    REFERENCES agent.skill_releases (tenant_id, id, owner_user_id)
);
CREATE UNIQUE INDEX skill_installations_owner_name_uq
  ON agent.skill_installations (tenant_id, owner_user_id, skill_name)
  WHERE effective <> 'REMOVED';

CREATE TABLE agent.skill_installation_history (
  tenant_id uuid NOT NULL,
  installation_id uuid NOT NULL,
  release_id uuid NOT NULL,
  replaced_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, installation_id, release_id),
  FOREIGN KEY (tenant_id, installation_id) REFERENCES agent.skill_installations (tenant_id, id),
  FOREIGN KEY (tenant_id, release_id) REFERENCES agent.skill_releases (tenant_id, id)
);

CREATE TABLE agent.skill_receipts (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  actor_user_id uuid NOT NULL,
  request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
  payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
  action text NOT NULL CHECK (action IN ('ingest','approve','install','enable','disable','update','rollback','remove','revoke','pin')),
  installation_id uuid,
  release_id uuid,
  result jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  UNIQUE (tenant_id, actor_user_id, request_id)
);

CREATE TABLE agent.skill_run_pins (
  tenant_id uuid NOT NULL,
  run_id uuid NOT NULL,
  installation_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  release_id uuid NOT NULL,
  content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
  activation_generation integer NOT NULL,
  revocation_epoch integer NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
  policy_revision text NOT NULL,
  capability_digest char(64) NOT NULL,
  dependency_digest char(64) NOT NULL,
  dependency_snapshot_digest char(64) NOT NULL,
  dependency_snapshot jsonb NOT NULL,
  skill_surface_digest char(64) NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, run_id, installation_id),
  FOREIGN KEY (tenant_id, installation_id, owner_user_id)
    REFERENCES agent.skill_installations (tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, release_id, owner_user_id)
    REFERENCES agent.skill_releases (tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs (tenant_id, id)
);

CREATE TABLE agent.skill_approvals (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  actor_user_id uuid NOT NULL,
  action text NOT NULL CHECK (action IN ('install','enable','update','rollback')),
  release_id uuid NOT NULL,
  content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
  publisher_id text,
  capability_digest char(64) NOT NULL,
  policy_revision text NOT NULL,
  scan_digest char(64) NOT NULL CHECK (scan_digest ~ '^[0-9a-f]{64}$'),
  request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
  expected_installation_revision integer NOT NULL CHECK (expected_installation_revision >= 0),
  installation_id uuid,
  target_release_id uuid,
  enable_after boolean NOT NULL DEFAULT false,
  reenable boolean NOT NULL DEFAULT false,
  binding_digest char(64) NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'APPROVED' CHECK (status IN ('APPROVED','CONSUMED','REVOKED')),
  consumed_at timestamptz,
  consumed_by_request_id text,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, release_id, owner_user_id)
    REFERENCES agent.skill_releases (tenant_id, id, owner_user_id),
  CHECK (expires_at > created_at)
);
CREATE INDEX skill_approvals_tenant_release_idx ON agent.skill_approvals (tenant_id, release_id, status);

CREATE TABLE agent.skill_audit_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid NOT NULL,
  actor_user_id uuid NOT NULL,
  action text NOT NULL,
  installation_id uuid,
  release_id uuid,
  detail jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX skill_audit_tenant_created_idx ON agent.skill_audit_events (tenant_id, created_at DESC);

CREATE TABLE agent.skill_run_surfaces (
  tenant_id uuid NOT NULL,
  run_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  profile_code text NOT NULL,
  surface_digest char(64) NOT NULL CHECK (surface_digest ~ '^[0-9a-f]{64}$'),
  pinned_entries jsonb NOT NULL CHECK (jsonb_typeof(pinned_entries) = 'array'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, run_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs (tenant_id, id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['skill_releases','skill_installations','skill_run_pins','skill_approvals','skill_run_surfaces'] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON agent.%I USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid AND (nullif(current_setting(''aiagent.owner_user_id'', true), '''') IS NULL OR owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)) WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid AND (nullif(current_setting(''aiagent.owner_user_id'', true), '''') IS NULL OR owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid))',
      t
    );
    EXECUTE format('CREATE POLICY ops_read ON agent.%I FOR SELECT TO aiagent_ops USING (true)', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['skill_installation_history','skill_receipts','skill_audit_events'] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON agent.%I USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid)', t);
    EXECUTE format('CREATE POLICY ops_read ON agent.%I FOR SELECT TO aiagent_ops USING (true)', t);
  END LOOP;
END $$;

GRANT SELECT, INSERT ON agent.skill_releases TO aiagent_api;
GRANT UPDATE (state, revoked_at) ON agent.skill_releases TO aiagent_api;
GRANT SELECT, INSERT, UPDATE ON agent.skill_installations TO aiagent_api;
GRANT SELECT, INSERT ON agent.skill_approvals TO aiagent_api;
GRANT UPDATE (status, consumed_at, consumed_by_request_id) ON agent.skill_approvals TO aiagent_api;
GRANT SELECT, INSERT ON agent.skill_receipts, agent.skill_installation_history, agent.skill_run_pins, agent.skill_run_surfaces TO aiagent_api;
GRANT INSERT ON agent.skill_audit_events TO aiagent_api, aiagent_tool_gateway;
GRANT SELECT ON agent.skill_releases, agent.skill_installations, agent.skill_run_pins, agent.skill_run_surfaces TO aiagent_runtime, aiagent_tool_gateway, aiagent_model_gateway, aiagent_ops;
GRANT INSERT ON agent.skill_run_pins, agent.skill_run_surfaces TO aiagent_tool_gateway;
GRANT USAGE, SELECT ON SEQUENCE agent.skill_audit_events_id_seq TO aiagent_api, aiagent_tool_gateway;


-- === 0032_multimodal_ingestion.up.sql ===
-- 0032_multimodal_ingestion: MMI upload/artifact/job metadata. PROVISIONAL: table names are MMI-local and do not
-- redefine canonical Artifact/Observation/Evidence contracts. Raw bytes live in an owner-scoped quarantine blob root;
-- only server-generated storage keys are persisted. PR #122 also claims 0029; merge order must renumber one branch.
CREATE TABLE agent.mmi_upload_sessions (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  original_filename text NOT NULL CHECK (length(original_filename) BETWEEN 1 AND 255),
  declared_media_type text NOT NULL CHECK (length(declared_media_type) BETWEEN 1 AND 128),
  expected_bytes bigint NOT NULL CHECK (expected_bytes BETWEEN 1 AND 20971520),
  received_bytes bigint NOT NULL DEFAULT 0 CHECK (received_bytes >= 0),
  content_sha256 char(64) NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','completed','aborted')),
  artifact_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, idempotency_key),
  CHECK (expires_at > created_at),
  CHECK (received_bytes <= expected_bytes),
  CHECK ((state = 'completed') = (artifact_id IS NOT NULL))
);
CREATE TABLE agent.mmi_upload_chunks (
  tenant_id uuid NOT NULL,
  upload_id uuid NOT NULL,
  chunk_index integer NOT NULL CHECK (chunk_index BETWEEN 0 AND 65535),
  byte_length integer NOT NULL CHECK (byte_length BETWEEN 1 AND 1048576),
  chunk_sha256 char(64) NOT NULL CHECK (chunk_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, upload_id, chunk_index),
  FOREIGN KEY (tenant_id, upload_id) REFERENCES agent.mmi_upload_sessions(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE agent.mmi_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  original_filename text NOT NULL CHECK (length(original_filename) BETWEEN 1 AND 255),
  declared_media_type text NOT NULL CHECK (length(declared_media_type) BETWEEN 1 AND 128),
  detected_format text NOT NULL CHECK (detected_format IN ('pdf','png','jpeg','webp','csv','tsv','xlsx','docx','pptx')),
  content_sha256 char(64) NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  byte_length bigint NOT NULL CHECK (byte_length BETWEEN 1 AND 20971520),
  storage_key text NOT NULL CHECK (storage_key ~ '^[0-9a-f-]{36}/[0-9a-f-]{36}\.bin$'),
  quarantine_state text NOT NULL DEFAULT 'quarantined' CHECK (quarantine_state IN ('quarantined','admitted','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, storage_key),
  CHECK (expires_at > created_at),
  CHECK ((quarantine_state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE TABLE agent.mmi_parse_jobs (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  artifact_id uuid NOT NULL,
  parse_key char(64) NOT NULL CHECK (parse_key ~ '^[0-9a-f]{64}$'),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  request_json jsonb NOT NULL,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','leased','succeeded','failed','cancelled')),
  lease_owner text CHECK (lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 128),
  lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
  lease_expires_at timestamptz,
  outcome_json jsonb,
  document_json jsonb,
  error_code text,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, parse_key),
  FOREIGN KEY (tenant_id, artifact_id) REFERENCES agent.mmi_artifacts(tenant_id, id),
  CHECK (expires_at > created_at),
  CHECK (status <> 'leased' OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)),
  CHECK (status <> 'succeeded' OR outcome_json IS NOT NULL)
);
CREATE INDEX mmi_parse_jobs_queue ON agent.mmi_parse_jobs (status, lease_expires_at) WHERE status IN ('queued','leased');
CREATE INDEX mmi_artifacts_owner ON agent.mmi_artifacts (tenant_id, owner_user_id, created_at DESC);

ALTER TABLE agent.mmi_upload_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_upload_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_parse_jobs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.mmi_upload_sessions, agent.mmi_upload_chunks, agent.mmi_artifacts, agent.mmi_parse_jobs FROM PUBLIC;
CREATE POLICY mmi_upload_tenant ON agent.mmi_upload_sessions TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mmi_chunk_tenant ON agent.mmi_upload_chunks TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mmi_artifact_tenant ON agent.mmi_artifacts TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mmi_job_tenant ON agent.mmi_parse_jobs TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE ON agent.mmi_upload_sessions, agent.mmi_upload_chunks, agent.mmi_artifacts, agent.mmi_parse_jobs TO aiagent_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.mmi_upload_sessions, agent.mmi_upload_chunks, agent.mmi_artifacts, agent.mmi_parse_jobs TO aiagent_ops;
CREATE POLICY mmi_ops_all ON agent.mmi_upload_sessions TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY mmi_chunk_ops_all ON agent.mmi_upload_chunks TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY mmi_artifact_ops_all ON agent.mmi_artifacts TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY mmi_job_ops_all ON agent.mmi_parse_jobs TO aiagent_ops USING (true) WITH CHECK (true);
GRANT SELECT ON agent.mmi_upload_sessions, agent.mmi_upload_chunks, agent.mmi_artifacts, agent.mmi_parse_jobs TO aiagent_tool_gateway;
GRANT SELECT ON agent.mmi_artifacts, agent.mmi_parse_jobs TO aiagent_model_gateway;
CREATE POLICY mmi_artifact_gateway_read ON agent.mmi_artifacts FOR SELECT TO aiagent_tool_gateway, aiagent_model_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY mmi_job_gateway_read ON agent.mmi_parse_jobs FOR SELECT TO aiagent_tool_gateway, aiagent_model_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);


-- === 0033_device_gateway_authority.up.sql ===
-- 0033_device_gateway_authority: PROVISIONAL production tables for local device pairing,
-- granular user consents, claim epochs, and single-use dispatch / StartPermit authority.
-- Distinct from `backend/device_gateway/tests/schema.sql` (`device_gateway` test fixture schema).

CREATE TABLE agent.device_identities (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  device_id uuid NOT NULL,
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
  origin text NOT NULL CHECK (length(origin) BETWEEN 1 AND 512),
  public_key bytea CHECK (public_key IS NULL OR octet_length(public_key) = 32),
  binding_digest bytea CHECK (binding_digest IS NULL OR octet_length(binding_digest) = 32),
  device_claim_epoch bigint NOT NULL DEFAULT 1 CHECK (device_claim_epoch >= 1),
  connection_generation bigint NOT NULL DEFAULT 0 CHECK (connection_generation >= 0),
  revocation_generation bigint NOT NULL DEFAULT 0 CHECK (revocation_generation >= 0),
  authority_incarnation bigint NOT NULL DEFAULT 0 CHECK (authority_incarnation >= 0),
  online boolean NOT NULL DEFAULT false,
  paused boolean NOT NULL DEFAULT false,
  emergency_stopped boolean NOT NULL DEFAULT false,
  revoked boolean NOT NULL DEFAULT false,
  last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, device_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id)
);

CREATE TABLE agent.device_pairing_requests (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  identity_id uuid NOT NULL,
  device_id uuid NOT NULL,
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
  origin text NOT NULL CHECK (length(origin) BETWEEN 1 AND 512),
  token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
  nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
  verification_code_digest bytea CHECK (verification_code_digest IS NULL OR octet_length(verification_code_digest) = 32),
  public_key bytea CHECK (public_key IS NULL OR octet_length(public_key) = 32),
  binding_digest bytea CHECK (binding_digest IS NULL OR octet_length(binding_digest) = 32),
  state text NOT NULL DEFAULT 'WAITING_DEVICE' CHECK (state IN ('WAITING_DEVICE','WAITING_APPROVAL','APPROVED','CONSUMED','LOCKED','EXPIRED')),
  failures integer NOT NULL DEFAULT 0 CHECK (failures BETWEEN 0 AND 5),
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id),
  CHECK (expires_at > issued_at)
);

CREATE TABLE agent.device_consents (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  device_id uuid NOT NULL,
  capability_kind text NOT NULL CHECK (capability_kind IN (
    'desktop_enumerate','desktop_capture_roi','desktop_ocr','desktop_save',
    'desktop_cloud_send','desktop_input','cua_action','chrome_action',
    'build_recipe','android_adb'
  )),
  target_scope_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(target_scope_json) = 'object'),
  granted boolean NOT NULL DEFAULT false,
  consent_version bigint NOT NULL DEFAULT 1 CHECK (consent_version >= 1),
  expires_at timestamptz,
  revoked_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, device_id, capability_kind),
  FOREIGN KEY (tenant_id, owner_user_id, device_id)
    REFERENCES agent.device_identities(tenant_id, owner_user_id, device_id)
);

CREATE TABLE agent.device_dispatches (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  device_id uuid NOT NULL,
  tool_intent_id uuid NOT NULL,
  run_id uuid NOT NULL,
  attempt_id uuid NOT NULL,
  device_claim_epoch bigint NOT NULL CHECK (device_claim_epoch >= 1),
  lease_epoch bigint NOT NULL CHECK (lease_epoch >= 0),
  operation text NOT NULL CHECK (length(operation) BETWEEN 1 AND 128),
  target_fingerprint char(64) NOT NULL CHECK (target_fingerprint ~ '^[0-9a-f]{64}$'),
  args_sha256 char(64) NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
  permit_nonce char(64) NOT NULL CHECK (permit_nonce ~ '^[0-9a-f]{64}$'),
  window_identity text,
  window_generation text,
  status text NOT NULL DEFAULT 'PERMITTED' CHECK (status IN ('PERMITTED','DISPATCHED','COMPLETED','FAILED','UNKNOWN','EXPIRED','REVOKED')),
  receipt_ref text,
  result_json jsonb,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, permit_nonce),
  UNIQUE (tenant_id, tool_intent_id, attempt_id),
  FOREIGN KEY (tenant_id, owner_user_id, device_id)
    REFERENCES agent.device_identities(tenant_id, owner_user_id, device_id),
  FOREIGN KEY (tenant_id, tool_intent_id)
    REFERENCES agent.tool_intents(tenant_id, id),
  CHECK (expires_at > created_at)
);

CREATE INDEX device_identities_owner_idx ON agent.device_identities (tenant_id, owner_user_id, created_at DESC);
CREATE INDEX device_pairing_expiry_idx ON agent.device_pairing_requests (tenant_id, owner_user_id, expires_at);
CREATE INDEX device_consents_device_idx ON agent.device_consents (tenant_id, owner_user_id, device_id);
CREATE INDEX device_dispatches_intent_idx ON agent.device_dispatches (tenant_id, tool_intent_id, status);

ALTER TABLE agent.device_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.device_pairing_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.device_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.device_dispatches ENABLE ROW LEVEL SECURITY;

ALTER TABLE agent.device_identities FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.device_pairing_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.device_consents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.device_dispatches FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.device_identities, agent.device_pairing_requests, agent.device_consents, agent.device_dispatches FROM PUBLIC;

CREATE POLICY device_identities_api_tenant ON agent.device_identities TO aiagent_api, aiagent_tool_gateway, aiagent_sentinel
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_pairing_api_tenant ON agent.device_pairing_requests TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_consents_api_tenant ON agent.device_consents TO aiagent_api, aiagent_tool_gateway, aiagent_sentinel
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_dispatches_tenant ON agent.device_dispatches TO aiagent_api, aiagent_tool_gateway, aiagent_sentinel
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_identities_ops_all ON agent.device_identities TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY device_pairing_ops_all ON agent.device_pairing_requests TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY device_consents_ops_all ON agent.device_consents TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY device_dispatches_ops_all ON agent.device_dispatches TO aiagent_ops USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON agent.device_identities, agent.device_pairing_requests, agent.device_consents TO aiagent_api;
GRANT SELECT ON agent.device_dispatches TO aiagent_api;
GRANT UPDATE (status, updated_at) ON agent.device_dispatches TO aiagent_api;

GRANT SELECT ON agent.device_identities, agent.device_consents TO aiagent_tool_gateway;
GRANT UPDATE (device_claim_epoch, online, last_seen_at, updated_at) ON agent.device_identities TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.device_dispatches TO aiagent_tool_gateway;

GRANT SELECT ON agent.device_identities, agent.device_consents, agent.device_dispatches TO aiagent_sentinel;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.device_identities, agent.device_pairing_requests, agent.device_consents, agent.device_dispatches TO aiagent_ops;


-- === 0034_artifact_generation.up.sql ===
-- 0033_artifact_generation: PROVISIONAL AI-02 generated artifact metadata, versions, and bounded jobs.
-- Raw artifact bytes live in an encrypted owner-scoped blob root; only server-generated opaque storage keys are stored.
CREATE TABLE agent.generated_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid,
  run_id uuid,
  version_group_id uuid NOT NULL,
  version_number integer NOT NULL CHECK (version_number >= 1),
  parent_artifact_id uuid,
  format text NOT NULL CHECK (format IN ('docx','xlsx','pptx','pdf','png','svg','html')),
  mime_type text NOT NULL CHECK (length(mime_type) BETWEEN 1 AND 128),
  file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
  byte_length bigint NOT NULL CHECK (byte_length >= 1),
  content_sha256 char(64) NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  storage_key text NOT NULL CHECK (storage_key ~ '^[0-9a-f-]{36}/[0-9a-f-]{36}\.bin$'),
  renderer text NOT NULL CHECK (length(renderer) BETWEEN 1 AND 64),
  renderer_version text NOT NULL CHECK (length(renderer_version) BETWEEN 1 AND 64),
  font_status text NOT NULL CHECK (length(font_status) BETWEEN 1 AND 128),
  status text NOT NULL DEFAULT 'verified' CHECK (status IN ('verified','revoked')),
  manifest_json jsonb NOT NULL,
  inspection_json jsonb NOT NULL,
  plan_json jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, storage_key),
  UNIQUE (tenant_id, version_group_id, version_number),
  FOREIGN KEY (tenant_id, parent_artifact_id) REFERENCES agent.generated_artifacts(tenant_id, id),
  CHECK (expires_at > created_at),
  CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE agent.generated_artifact_jobs (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid,
  run_id uuid,
  idempotency_key text CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 256),
  format text NOT NULL CHECK (format IN ('docx','xlsx','pptx','pdf','png','svg','html')),
  parent_artifact_id uuid,
  status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','done','failed','cancelled','timed_out')),
  artifact_id uuid,
  error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, idempotency_key),
  FOREIGN KEY (tenant_id, artifact_id) REFERENCES agent.generated_artifacts(tenant_id, id),
  CHECK ((status = 'done') = (artifact_id IS NOT NULL))
);

CREATE INDEX generated_artifacts_owner ON agent.generated_artifacts (tenant_id, owner_user_id, workspace_id, created_at DESC);
CREATE INDEX generated_artifacts_group ON agent.generated_artifacts (tenant_id, version_group_id, version_number ASC);
CREATE INDEX generated_artifact_jobs_owner ON agent.generated_artifact_jobs (tenant_id, owner_user_id, created_at DESC);

ALTER TABLE agent.generated_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.generated_artifact_jobs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.generated_artifacts, agent.generated_artifact_jobs FROM PUBLIC;

CREATE POLICY artgen_artifact_tenant ON agent.generated_artifacts TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY artgen_job_tenant ON agent.generated_artifact_jobs TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON agent.generated_artifacts, agent.generated_artifact_jobs TO aiagent_api, aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.generated_artifacts, agent.generated_artifact_jobs TO aiagent_ops;
CREATE POLICY artgen_artifact_ops_all ON agent.generated_artifacts TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY artgen_job_ops_all ON agent.generated_artifact_jobs TO aiagent_ops USING (true) WITH CHECK (true);

GRANT SELECT ON agent.generated_artifacts, agent.generated_artifact_jobs TO aiagent_model_gateway;
CREATE POLICY artgen_artifact_model_read ON agent.generated_artifacts FOR SELECT TO aiagent_model_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY artgen_job_model_read ON agent.generated_artifact_jobs FOR SELECT TO aiagent_model_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);


-- === 0035_connector_framework.up.sql ===
-- 0033_connector_framework (PROVISIONAL): AI-05 Connector Framework lifecycle, connection state,
-- AEAD-sealed credential refs (NEVER plaintext tokens/cookies!), and single-use OAuth PKCE state.
-- Renumber if merged behind another branch claiming 0033.

CREATE TABLE agent.connector_manifests (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
  version text NOT NULL CHECK (version ~ '^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$'),
  manifest_digest char(64) NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
  manifest_json jsonb NOT NULL CHECK (jsonb_typeof(manifest_json) = 'object'),
  stage text NOT NULL DEFAULT 'staged' CHECK (
    stage IN ('staged','reviewed','activated','published','disabled','revoked','quarantined')
  ),
  activation_revision integer NOT NULL DEFAULT 0 CHECK (activation_revision >= 0),
  revocation_epoch integer NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
  tos_approved boolean NOT NULL DEFAULT true,
  compliance_expires_at timestamptz NOT NULL,
  reviewed_by text CHECK (reviewed_by IS NULL OR length(reviewed_by) BETWEEN 1 AND 128),
  reviewed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, workspace_id, provider_id, version),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);
CREATE INDEX connector_manifests_lookup_idx
  ON agent.connector_manifests (tenant_id, owner_user_id, workspace_id, provider_id, stage);

CREATE TABLE agent.connector_credential_refs (
  tenant_id uuid NOT NULL,
  credential_ref text NOT NULL CHECK (length(credential_ref) BETWEEN 1 AND 128),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
  credential_type text NOT NULL CHECK (credential_type IN ('api_key','oauth2','session_ref')),
  bound_origin text NOT NULL CHECK (length(bound_origin) BETWEEN 8 AND 512),
  granted_scopes text[] NOT NULL CHECK (cardinality(granted_scopes) >= 1),
  secret_version integer NOT NULL DEFAULT 1 CHECK (secret_version >= 1),
  key_version text NOT NULL CHECK (length(key_version) BETWEEN 1 AND 64),
  sealed_nonce bytea,
  sealed_ciphertext bytea,
  state text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE','ROTATING','AUTH_REQUIRED','REVOKED')),
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, credential_ref),
  CHECK ((state = 'REVOKED') = (revoked_at IS NOT NULL)),
  CHECK (state = 'REVOKED' OR (sealed_nonce IS NOT NULL AND sealed_ciphertext IS NOT NULL)),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);
CREATE INDEX connector_cred_refs_owner_idx
  ON agent.connector_credential_refs (tenant_id, owner_user_id, workspace_id, provider_id);

CREATE TABLE agent.connector_connections (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
  credential_ref text,
  credential_type text NOT NULL CHECK (credential_type IN ('none','api_key','oauth2','session_ref')),
  bound_origin text NOT NULL CHECK (length(bound_origin) BETWEEN 8 AND 512),
  granted_scopes text[] NOT NULL DEFAULT '{}'::text[],
  status text NOT NULL DEFAULT 'disconnected' CHECK (
    status IN ('disconnected','active','auth_required','revoked','unavailable','unhealthy')
  ),
  enabled boolean NOT NULL DEFAULT true,
  last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) BETWEEN 1 AND 128),
  last_health_at timestamptz,
  last_observed_at timestamptz,
  version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, workspace_id, provider_id),
  FOREIGN KEY (tenant_id, credential_ref)
    REFERENCES agent.connector_credential_refs (tenant_id, credential_ref),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);
CREATE INDEX connector_connections_owner_idx
  ON agent.connector_connections (tenant_id, owner_user_id, workspace_id, status);

CREATE TABLE agent.connector_oauth_states (
  tenant_id uuid NOT NULL,
  state_token_sha256 char(64) NOT NULL CHECK (state_token_sha256 ~ '^[0-9a-f]{64}$'),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
  redirect_uri text NOT NULL CHECK (length(redirect_uri) BETWEEN 8 AND 512),
  requested_scopes text[] NOT NULL CHECK (cardinality(requested_scopes) >= 1),
  code_challenge text NOT NULL CHECK (length(code_challenge) BETWEEN 43 AND 128),
  code_challenge_method text NOT NULL CHECK (code_challenge_method = 'S256'),
  sealed_verifier_nonce bytea NOT NULL,
  sealed_verifier_ciphertext bytea NOT NULL,
  key_version text NOT NULL CHECK (length(key_version) BETWEEN 1 AND 64),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, state_token_sha256),
  CHECK (expires_at > created_at),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

REVOKE ALL ON agent.connector_manifests, agent.connector_credential_refs,
  agent.connector_connections, agent.connector_oauth_states FROM PUBLIC;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'connector_manifests',
    'connector_credential_refs',
    'connector_connections',
    'connector_oauth_states'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY connector_tenant_isolation ON agent.%I TO aiagent_api, aiagent_tool_gateway, aiagent_model_gateway '
      'USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND (nullif(current_setting(''aiagent.owner_user_id'', true), '''') IS NULL '
      'OR owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)) '
      'WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND (nullif(current_setting(''aiagent.owner_user_id'', true), '''') IS NULL '
      'OR owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid))',
      t
    );
    EXECUTE format('CREATE POLICY connector_ops_read ON agent.%I FOR SELECT TO aiagent_ops USING (true)', t);
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE ON agent.connector_manifests, agent.connector_credential_refs,
  agent.connector_connections, agent.connector_oauth_states TO aiagent_api;
GRANT SELECT ON agent.connector_manifests TO aiagent_tool_gateway, aiagent_model_gateway;
GRANT SELECT, UPDATE ON agent.connector_connections, agent.connector_credential_refs TO aiagent_tool_gateway;
GRANT SELECT ON agent.connector_connections TO aiagent_model_gateway;
GRANT SELECT ON agent.connector_manifests, agent.connector_credential_refs,
  agent.connector_connections, agent.connector_oauth_states TO aiagent_ops;


-- === 0036_intelligence_foundation.up.sql ===
-- 0033_intelligence_foundation (PROVISIONAL): owner-scoped Intelligence Foundation tables
-- (Entity Resolution mappings, Source Reliability receipts, Assessments, Discovery Plans).
-- Does not redefine canonical CHAT_01 Artifact/Observation/Evidence tables.

CREATE TABLE agent.intel_source_records (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  source_id text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 128),
  listing_id text NOT NULL CHECK (length(listing_id) BETWEEN 1 AND 256),
  extractor_revision text NOT NULL CHECK (length(extractor_revision) BETWEEN 1 AND 128),
  entity_kind text NOT NULL CHECK (entity_kind IN ('product','hotel_property','hotel_rate','organization','retailer_storefront','public_person','service','topic')),
  record_json jsonb NOT NULL,
  evidence_ref_json jsonb NOT NULL,
  fetched_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, source_id, listing_id, extractor_revision)
);

CREATE TABLE agent.intel_entity_mappings (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  canonical_entity_id text NOT NULL CHECK (length(canonical_entity_id) BETWEEN 1 AND 128),
  entity_kind text NOT NULL CHECK (entity_kind IN ('product','hotel_property','hotel_rate','organization','retailer_storefront','public_person','service','topic')),
  pair_key char(64) NOT NULL CHECK (pair_key ~ '^[0-9a-f]{64}$'),
  revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  status text NOT NULL CHECK (status IN ('ACTIVE','SPLIT','UNDONE','STALE')),
  decision text NOT NULL CHECK (decision IN ('MATCH','REVIEW','UNRESOLVED','REJECT')),
  mapping_json jsonb NOT NULL,
  supersedes_mapping_id uuid,
  created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, pair_key, revision)
);

CREATE TABLE agent.intel_reliability_receipts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  source_key_digest char(64) NOT NULL CHECK (source_key_digest ~ '^[0-9a-f]{64}$'),
  attempt_id text NOT NULL CHECK (length(attempt_id) BETWEEN 1 AND 256),
  outcome text NOT NULL CHECK (outcome IN ('SUCCESS','NO_DATA','HTTP_429','HTTP_403','TIMEOUT','PARSER_ERROR','REVOKED','UNKNOWN')),
  receipt_json jsonb NOT NULL,
  fetched_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, source_key_digest, attempt_id)
);

CREATE TABLE agent.intel_assessments (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('trend','decision_risk','analysis')),
  entity_id text NOT NULL CHECK (length(entity_id) BETWEEN 1 AND 128),
  mapping_revision integer NOT NULL CHECK (mapping_revision >= 1),
  input_digest char(64) NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
  status text NOT NULL CHECK (length(status) BETWEEN 1 AND 64),
  payload_json jsonb NOT NULL,
  stale_reason text,
  invalidated_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_user_id, kind, input_digest)
);

CREATE TABLE agent.intel_radar_plans (
  tenant_id uuid NOT NULL,
  id text NOT NULL CHECK (length(id) BETWEEN 1 AND 128),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  goal_revision integer NOT NULL CHECK (goal_revision >= 1),
  plan_revision integer NOT NULL DEFAULT 1 CHECK (plan_revision >= 1),
  status text NOT NULL CHECK (status IN ('QUEUED','PLANNED','RUNNING','VERIFYING','PARTIAL','COMPLETED','COMPLETED_EMPTY','EXHAUSTED','CANCELLED','FAILED')),
  plan_json jsonb NOT NULL,
  outcome_json jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE INDEX intel_source_records_owner_idx ON agent.intel_source_records (tenant_id, owner_user_id, workspace_id, created_at DESC);
CREATE INDEX intel_entity_mappings_owner_idx ON agent.intel_entity_mappings (tenant_id, owner_user_id, workspace_id, status, created_at DESC);
CREATE INDEX intel_assessments_entity_idx ON agent.intel_assessments (tenant_id, owner_user_id, workspace_id, entity_id);

ALTER TABLE agent.intel_source_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.intel_entity_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.intel_reliability_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.intel_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.intel_radar_plans ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON
  agent.intel_source_records,
  agent.intel_entity_mappings,
  agent.intel_reliability_receipts,
  agent.intel_assessments,
  agent.intel_radar_plans
FROM PUBLIC;

CREATE POLICY intel_source_records_tenant ON agent.intel_source_records
  TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY intel_entity_mappings_tenant ON agent.intel_entity_mappings
  TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY intel_reliability_receipts_tenant ON agent.intel_reliability_receipts
  TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY intel_assessments_tenant ON agent.intel_assessments
  TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY intel_radar_plans_tenant ON agent.intel_radar_plans
  TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY intel_source_records_ops ON agent.intel_source_records TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY intel_entity_mappings_ops ON agent.intel_entity_mappings TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY intel_reliability_receipts_ops ON agent.intel_reliability_receipts TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY intel_assessments_ops ON agent.intel_assessments TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY intel_radar_plans_ops ON agent.intel_radar_plans TO aiagent_ops USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON
  agent.intel_source_records,
  agent.intel_entity_mappings,
  agent.intel_reliability_receipts,
  agent.intel_assessments,
  agent.intel_radar_plans
TO aiagent_api, aiagent_tool_gateway;

GRANT SELECT, INSERT, UPDATE, DELETE ON
  agent.intel_source_records,
  agent.intel_entity_mappings,
  agent.intel_reliability_receipts,
  agent.intel_assessments,
  agent.intel_radar_plans
TO aiagent_ops;


-- === 0037_change_intelligence.up.sql ===
-- 0033_change_intelligence (PROVISIONAL): versioned Change Intelligence baselines and immutable decision lineage.
-- Reuses agent.automation_watches and agent.notification_intents / agent.outbox_messages without duplicating Watch/Outbox.

CREATE TABLE agent.watch_change_baselines (
  tenant_id uuid NOT NULL,
  watch_id text NOT NULL,
  series_digest char(64) NOT NULL CHECK (series_digest ~ '^[0-9a-f]{64}$'),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  watch_definition_revision bigint NOT NULL CHECK (watch_definition_revision >= 1),
  version bigint NOT NULL CHECK (version >= 1),
  series_scope_json jsonb NOT NULL,
  policy_json jsonb NOT NULL,
  snapshot_id text NOT NULL CHECK (length(snapshot_id) BETWEEN 1 AND 256),
  observation_id text NOT NULL CHECK (length(observation_id) BETWEEN 1 AND 256),
  source_at timestamptz,
  observed_at timestamptz NOT NULL,
  retrieved_at timestamptz NOT NULL,
  etag_hash text,
  evidence_ref text,
  fields_json jsonb NOT NULL,
  last_notified_at timestamptz,
  last_notified_fields_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  pending_debounce_count integer NOT NULL DEFAULT 0 CHECK (pending_debounce_count >= 0),
  pending_debounce_digest text,
  rebaselined_from_version bigint,
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, watch_id, series_digest),
  FOREIGN KEY (tenant_id, watch_id) REFERENCES agent.automation_watches(tenant_id, watch_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);

CREATE TABLE agent.watch_change_decisions (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  watch_id text NOT NULL,
  series_digest char(64) NOT NULL CHECK (series_digest ~ '^[0-9a-f]{64}$'),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  watch_definition_revision bigint NOT NULL CHECK (watch_definition_revision >= 1),
  observation_id text NOT NULL CHECK (length(observation_id) BETWEEN 1 AND 256),
  previous_snapshot_id text,
  current_snapshot_id text NOT NULL CHECK (length(current_snapshot_id) BETWEEN 1 AND 256),
  outcome text NOT NULL CHECK (
    outcome IN (
      'seed','changed','unchanged','suppressed','unknown','stale',
      'unavailable','unauthorized','extraction_failed','scope_mismatch',
      'out_of_order','blocked','duplicate'
    )
  ),
  should_notify boolean NOT NULL DEFAULT false,
  baseline_updated boolean NOT NULL DEFAULT false,
  new_baseline_version bigint,
  semantic_event_key text,
  freshness_status text NOT NULL CHECK (freshness_status IN ('fresh','stale','unverified','not_modified','failed')),
  source_at timestamptz,
  retrieved_at timestamptz NOT NULL,
  observed_at timestamptz,
  evaluated_at timestamptz NOT NULL DEFAULT now(),
  changed_fields_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  noise_fields_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  reason_codes_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  evidence_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  decision_json jsonb NOT NULL,
  error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, watch_id, observation_id, watch_definition_revision),
  FOREIGN KEY (tenant_id, watch_id) REFERENCES agent.automation_watches(tenant_id, watch_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);

CREATE INDEX watch_change_baselines_owner_idx
  ON agent.watch_change_baselines (tenant_id, owner_user_id, updated_at DESC);
CREATE INDEX watch_change_decisions_watch_idx
  ON agent.watch_change_decisions (tenant_id, watch_id, evaluated_at DESC, id DESC);

ALTER TABLE agent.watch_change_baselines ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.watch_change_decisions ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON agent.watch_change_baselines, agent.watch_change_decisions FROM PUBLIC;

CREATE POLICY watch_change_baselines_tenant ON agent.watch_change_baselines TO aiagent_api, aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY watch_change_decisions_tenant ON agent.watch_change_decisions TO aiagent_api, aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY watch_change_baselines_ops_all ON agent.watch_change_baselines TO aiagent_ops
  USING (true) WITH CHECK (true);
CREATE POLICY watch_change_decisions_ops_all ON agent.watch_change_decisions TO aiagent_ops
  USING (true) WITH CHECK (true);

CREATE POLICY watch_change_baselines_gateway_read ON agent.watch_change_baselines FOR SELECT TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY watch_change_decisions_gateway_read ON agent.watch_change_decisions FOR SELECT TO aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON agent.watch_change_baselines TO aiagent_api, aiagent_relay;
GRANT SELECT, INSERT ON agent.watch_change_decisions TO aiagent_api, aiagent_relay;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.watch_change_baselines, agent.watch_change_decisions TO aiagent_ops;
GRANT SELECT ON agent.watch_change_baselines, agent.watch_change_decisions TO aiagent_tool_gateway;


-- === 0038_event_ingestion.up.sql ===
-- 0033_event_ingestion (PROVISIONAL AI-08): Event subscriptions, durable ingress inbox, and fenced task dispatch ledger.
-- External events remain UNTRUSTED DATA; they never redefine canonical DomainEvent envelopes or bypass Tool/Approval/Sentinel.
CREATE TABLE agent.event_subscriptions (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  subscription_ref text NOT NULL UNIQUE CHECK (length(subscription_ref) BETWEEN 16 AND 128),
  provider text NOT NULL CHECK (provider IN ('github', 'x', 'gmail', 'webhook')),
  transport text NOT NULL CHECK (transport IN ('signed_webhook', 'connector_poll', 'connector_stream')),
  provider_stable_identity text NOT NULL CHECK (length(provider_stable_identity) BETWEEN 1 AND 256),
  display_hint text CHECK (display_hint IS NULL OR length(display_hint) BETWEEN 1 AND 256),
  event_types_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(event_types_json) = 'array'),
  filter_rules_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(filter_rules_json) = 'object'),
  goal_template text NOT NULL CHECK (length(goal_template) BETWEEN 1 AND 2000),
  profile_code text NOT NULL DEFAULT 'default' CHECK (profile_code ~ '^[a-z][a-z0-9_-]{0,63}$'),
  budget_cap_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(budget_cap_json) = 'object'),
  purpose text NOT NULL DEFAULT '' CHECK (length(purpose) <= 512),
  consent_ref text CHECK (consent_ref IS NULL OR length(consent_ref) <= 128),
  status text NOT NULL DEFAULT 'disabled' CHECK (status IN ('disabled', 'enabled', 'paused', 'revoked')),
  eligibility_state text NOT NULL DEFAULT 'ok' CHECK (eligibility_state IN ('ok', 'auth_required', 'blocked_eligibility')),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  generation bigint NOT NULL DEFAULT 1 CHECK (generation >= 1),
  secret_version bigint NOT NULL DEFAULT 1 CHECK (secret_version >= 1),
  secret_nonce bytea,
  secret_ciphertext bytea,
  secret_key_id text,
  secret_sha256 char(64) CHECK (secret_sha256 IS NULL OR secret_sha256 ~ '^[0-9a-f]{64}$'),
  prev_secret_version bigint CHECK (prev_secret_version IS NULL OR prev_secret_version >= 1),
  prev_secret_nonce bytea,
  prev_secret_ciphertext bytea,
  prev_secret_key_id text,
  prev_secret_sha256 char(64) CHECK (prev_secret_sha256 IS NULL OR prev_secret_sha256 ~ '^[0-9a-f]{64}$'),
  prev_secret_expires_at timestamptz,
  cursor_json jsonb,
  last_delivery_at timestamptz,
  last_dispatch_at timestamptz,
  last_error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX event_subscriptions_owner_idx ON agent.event_subscriptions (tenant_id, owner_user_id, created_at DESC);

CREATE TABLE agent.event_ingress_receipts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  subscription_id uuid NOT NULL,
  subscription_generation bigint NOT NULL CHECK (subscription_generation >= 1),
  subscription_revision bigint NOT NULL CHECK (subscription_revision >= 1),
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  provider text NOT NULL CHECK (provider IN ('github', 'x', 'gmail', 'webhook')),
  transport text NOT NULL CHECK (transport IN ('signed_webhook', 'connector_poll', 'connector_stream')),
  delivery_id text NOT NULL CHECK (length(delivery_id) BETWEEN 1 AND 256),
  body_sha256 char(64) NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  signature_key_version bigint,
  content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 128),
  payload_bytes integer NOT NULL CHECK (payload_bytes BETWEEN 0 AND 65536),
  minimized_payload_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  state text NOT NULL DEFAULT 'pending' CHECK (
    state IN ('pending', 'leased', 'dispatched', 'filtered_out', 'blocked', 'quarantined', 'dead_letter')
  ),
  claim_owner text CHECK (claim_owner IS NULL OR length(claim_owner) BETWEEN 1 AND 128),
  lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
  lease_expires_at timestamptz,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  next_retry_at timestamptz NOT NULL DEFAULT now(),
  dead_lettered_at timestamptz,
  last_error_code text,
  source_created_at timestamptz,
  fetched_at timestamptz,
  received_at timestamptz NOT NULL DEFAULT now(),
  committed_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, subscription_id, provider, delivery_id),
  FOREIGN KEY (tenant_id, subscription_id) REFERENCES agent.event_subscriptions(tenant_id, id),
  CHECK (state <> 'leased' OR (claim_owner IS NOT NULL AND lease_expires_at IS NOT NULL)),
  CHECK ((state = 'dead_letter') = (dead_lettered_at IS NOT NULL))
);
CREATE INDEX event_ingress_inbox_idx
  ON agent.event_ingress_receipts (next_retry_at, lease_expires_at, received_at, id)
  WHERE state IN ('pending', 'leased');
CREATE INDEX event_ingress_sub_idx
  ON agent.event_ingress_receipts (tenant_id, subscription_id, committed_at DESC);

CREATE TABLE agent.event_dispatch_receipts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  subscription_id uuid NOT NULL,
  subscription_generation bigint NOT NULL CHECK (subscription_generation >= 1),
  subscription_revision bigint NOT NULL CHECK (subscription_revision >= 1),
  receipt_id uuid NOT NULL,
  provider text NOT NULL CHECK (provider IN ('github', 'x', 'gmail', 'webhook')),
  delivery_id text NOT NULL CHECK (length(delivery_id) BETWEEN 1 AND 256),
  idempotency_key char(64) NOT NULL CHECK (idempotency_key ~ '^[0-9a-f]{64}$'),
  decision text NOT NULL CHECK (decision IN ('dispatch', 'filtered_out', 'blocked', 'quarantined')),
  reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
  task_id uuid,
  run_id uuid,
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 1),
  dispatched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, subscription_id, subscription_generation, provider, delivery_id),
  UNIQUE (tenant_id, idempotency_key),
  UNIQUE (tenant_id, receipt_id),
  FOREIGN KEY (tenant_id, subscription_id) REFERENCES agent.event_subscriptions(tenant_id, id),
  FOREIGN KEY (tenant_id, receipt_id) REFERENCES agent.event_ingress_receipts(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  CHECK (decision <> 'dispatch' OR (task_id IS NOT NULL AND run_id IS NOT NULL))
);
CREATE INDEX event_dispatch_sub_idx
  ON agent.event_dispatch_receipts (tenant_id, subscription_id, dispatched_at DESC);

-- Narrow SECURITY DEFINER resolver for unauthenticated signature-verified webhook ingress.
-- Maps an opaque subscription_ref to its server-owned scope only when tenant/member/user/workspace remain active.
CREATE FUNCTION agent.resolve_event_subscription_ref(p_subscription_ref text)
RETURNS TABLE(
  tenant_id uuid,
  subscription_id uuid,
  owner_user_id uuid,
  workspace_id uuid,
  provider text,
  transport text,
  status text,
  eligibility_state text,
  generation bigint,
  revision bigint
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT s.tenant_id, s.id, s.owner_user_id, s.workspace_id, s.provider, s.transport,
         s.status, s.eligibility_state, s.generation, s.revision
    FROM agent.event_subscriptions s
    JOIN agent.tenants t ON t.id = s.tenant_id
    JOIN agent.tenant_memberships m ON m.tenant_id = s.tenant_id AND m.user_id = s.owner_user_id
    JOIN agent.users u ON u.id = s.owner_user_id
    JOIN agent.workspaces w ON w.tenant_id = s.tenant_id AND w.id = s.workspace_id AND w.owner_user_id = s.owner_user_id
   WHERE s.subscription_ref = p_subscription_ref
     AND t.disabled_at IS NULL
     AND m.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
   LIMIT 1
$$;
REVOKE ALL ON FUNCTION agent.resolve_event_subscription_ref(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_event_subscription_ref(text) TO aiagent_api, aiagent_runtime, aiagent_ops;

ALTER TABLE agent.event_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.event_ingress_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.event_dispatch_receipts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.event_subscriptions, agent.event_ingress_receipts, agent.event_dispatch_receipts FROM PUBLIC;

CREATE POLICY event_sub_api_tenant ON agent.event_subscriptions TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY event_ingress_api_tenant ON agent.event_ingress_receipts TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY event_dispatch_api_tenant ON agent.event_dispatch_receipts TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY event_sub_service_all ON agent.event_subscriptions TO aiagent_runtime, aiagent_ops
  USING (true) WITH CHECK (true);
CREATE POLICY event_ingress_service_all ON agent.event_ingress_receipts TO aiagent_runtime, aiagent_ops
  USING (true) WITH CHECK (true);
CREATE POLICY event_dispatch_service_all ON agent.event_dispatch_receipts TO aiagent_runtime, aiagent_ops
  USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON agent.event_subscriptions, agent.event_ingress_receipts, agent.event_dispatch_receipts
  TO aiagent_api, aiagent_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.event_subscriptions, agent.event_ingress_receipts, agent.event_dispatch_receipts
  TO aiagent_ops;


-- === 0039_next_wave_hardening.up.sql ===
-- 0039_next_wave_hardening: atomic request binding, shared web extraction artifact store,
-- change observation digest verification, and webhook body replay index.

ALTER TABLE agent.generated_artifact_jobs
  ADD COLUMN IF NOT EXISTS request_digest char(64)
  CHECK (request_digest IS NULL OR request_digest ~ '^[0-9a-f]{64}$');

CREATE TABLE agent.web_extraction_artifacts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provenance_kind text NOT NULL CHECK (provenance_kind IN ('SERVER_FETCH', 'SERVER_BROWSER', 'USER_PROVIDED')),
  source_kind text NOT NULL CHECK (source_kind IN ('http_fetch', 'browser_snapshot', 'stored_artifact', 'user_upload')),
  base_url text NOT NULL CHECK (length(base_url) BETWEEN 1 AND 2048),
  status_code integer NOT NULL CHECK (status_code BETWEEN 100 AND 599),
  content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 256),
  encoding text CHECK (encoding IS NULL OR length(encoding) BETWEEN 1 AND 64),
  truncated boolean NOT NULL DEFAULT false,
  fetched_at timestamptz NOT NULL,
  source_digest char(64) NOT NULL CHECK (source_digest ~ '^[0-9a-f]{64}$'),
  byte_length bigint NOT NULL CHECK (byte_length >= 0),
  content_bytes bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE INDEX web_extraction_artifacts_owner_idx
  ON agent.web_extraction_artifacts (tenant_id, owner_user_id, workspace_id, created_at DESC);

ALTER TABLE agent.web_extraction_artifacts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.web_extraction_artifacts FROM PUBLIC;

CREATE POLICY web_extraction_artifacts_tenant ON agent.web_extraction_artifacts TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY web_extraction_artifacts_ops_all ON agent.web_extraction_artifacts TO aiagent_ops
  USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.web_extraction_artifacts TO aiagent_api, aiagent_tool_gateway, aiagent_ops;

ALTER TABLE agent.watch_change_decisions
  ADD COLUMN IF NOT EXISTS snapshot_digest char(64)
  CHECK (snapshot_digest IS NULL OR snapshot_digest ~ '^[0-9a-f]{64}$');

CREATE INDEX IF NOT EXISTS event_ingress_body_dedupe_idx
  ON agent.event_ingress_receipts (tenant_id, subscription_id, body_sha256, received_at DESC);


-- === 0040_next_wave_r2_hardening.up.sql ===
-- 0040_next_wave_r2_hardening: atomic persistent GitHub body deduplication (M2 / R2-03).
CREATE UNIQUE INDEX IF NOT EXISTS event_ingress_github_body_uniq_idx
  ON agent.event_ingress_receipts (tenant_id, subscription_id, body_sha256)
  WHERE provider = 'github';


-- === 0041_device_live_relay.up.sql ===
-- 0041_device_live_relay: production WSS connection challenges, active sessions,
-- and relay grants/RLS binding `backend/device_gateway/` to `agent.device_*` (`0033`).

CREATE TABLE agent.device_connection_challenges (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  identity_id uuid NOT NULL,
  nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
  channel_digest bytea NOT NULL CHECK (octet_length(channel_digest) = 32),
  generation bigint NOT NULL CHECK (generation > 0),
  issued_ms bigint NOT NULL,
  expires_ms bigint NOT NULL,
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 0),
  revocation_generation bigint NOT NULL CHECK (revocation_generation >= 0),
  used boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, identity_id, channel_digest),
  FOREIGN KEY (tenant_id, identity_id)
    REFERENCES agent.device_identities(tenant_id, id) ON DELETE CASCADE,
  CHECK (expires_ms > issued_ms)
);

CREATE TABLE agent.device_connection_sessions (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  identity_id uuid NOT NULL,
  generation bigint NOT NULL CHECK (generation > 0),
  token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
  channel_digest bytea NOT NULL CHECK (octet_length(channel_digest) = 32),
  expires_ms bigint NOT NULL,
  last_heartbeat_ms bigint NOT NULL,
  heartbeat_sequence bigint NOT NULL DEFAULT 0 CHECK (heartbeat_sequence >= 0),
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 0),
  revocation_generation bigint NOT NULL CHECK (revocation_generation >= 0),
  valid boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, identity_id),
  FOREIGN KEY (tenant_id, identity_id)
    REFERENCES agent.device_identities(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX device_conn_challenges_expiry_idx
  ON agent.device_connection_challenges (tenant_id, owner_user_id, expires_ms, identity_id);
CREATE INDEX device_conn_sessions_valid_idx
  ON agent.device_connection_sessions (tenant_id, owner_user_id, valid, expires_ms);

ALTER TABLE agent.device_connection_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.device_connection_sessions ENABLE ROW LEVEL SECURITY;

ALTER TABLE agent.device_connection_challenges FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.device_connection_sessions FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.device_connection_challenges, agent.device_connection_sessions FROM PUBLIC;

CREATE POLICY device_conn_challenges_tenant ON agent.device_connection_challenges
  TO aiagent_api, aiagent_tool_gateway, aiagent_relay, aiagent_sentinel
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_conn_sessions_tenant ON agent.device_connection_sessions
  TO aiagent_api, aiagent_tool_gateway, aiagent_relay, aiagent_sentinel
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_conn_challenges_ops_all ON agent.device_connection_challenges
  TO aiagent_ops USING (true) WITH CHECK (true);

CREATE POLICY device_conn_sessions_ops_all ON agent.device_connection_sessions
  TO aiagent_ops USING (true) WITH CHECK (true);

CREATE POLICY device_identities_relay_tenant ON agent.device_identities
  TO aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON agent.device_connection_challenges, agent.device_connection_sessions
  TO aiagent_tool_gateway, aiagent_relay, aiagent_ops;

GRANT SELECT ON agent.device_connection_challenges, agent.device_connection_sessions TO aiagent_api, aiagent_sentinel;
GRANT UPDATE (used) ON agent.device_connection_challenges TO aiagent_api;
GRANT UPDATE (valid, updated_at) ON agent.device_connection_sessions TO aiagent_api;

GRANT SELECT ON agent.device_identities TO aiagent_relay;
GRANT UPDATE (connection_generation, authority_incarnation, online, last_seen_at, updated_at)
  ON agent.device_identities TO aiagent_tool_gateway, aiagent_relay;


-- === 0042_connector_mcp_live.up.sql ===
-- 0041_connector_mcp_live: Sentinel connector control nonces & authoritative read grants,
-- plus AEAD-encrypted MCP credential refs (AI-03).

CREATE TABLE agent.connector_control_nonces (
  nonce text PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provider_id text NOT NULL,
  operation text NOT NULL CHECK (operation IN ('oauth_exchange', 'oauth_refresh', 'connection_test')),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX connector_control_nonces_expires_idx ON agent.connector_control_nonces (expires_at);
ALTER TABLE agent.connector_control_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_control_nonces FORCE ROW LEVEL SECURITY;
REVOKE ALL ON agent.connector_control_nonces FROM PUBLIC;
CREATE POLICY connector_control_nonces_sentinel_all ON agent.connector_control_nonces
  FOR ALL TO aiagent_sentinel USING (true) WITH CHECK (true);
CREATE POLICY connector_control_nonces_ops_read ON agent.connector_control_nonces
  FOR SELECT TO aiagent_ops USING (true);
GRANT SELECT, INSERT, DELETE ON agent.connector_control_nonces TO aiagent_sentinel;
GRANT SELECT ON agent.connector_control_nonces TO aiagent_ops;

-- Authoritative Sentinel read access on connector manifests, connections, and OAuth states (never credential_refs).
CREATE POLICY connector_sentinel_read ON agent.connector_manifests
  FOR SELECT TO aiagent_sentinel USING (true);
CREATE POLICY connector_sentinel_read ON agent.connector_connections
  FOR SELECT TO aiagent_sentinel USING (true);
CREATE POLICY connector_sentinel_read ON agent.connector_oauth_states
  FOR SELECT TO aiagent_sentinel USING (true);
GRANT SELECT ON agent.connector_manifests, agent.connector_connections, agent.connector_oauth_states
  TO aiagent_sentinel;

-- AEAD-encrypted MCP provider credential refs (NEVER plaintext tokens/secrets).
CREATE TABLE agent.mcp_credential_refs (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  credential_binding_ref text NOT NULL CHECK (length(credential_binding_ref) BETWEEN 1 AND 256),
  provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9_-]{2,63}$'),
  auth_mode text NOT NULL CHECK (auth_mode IN ('bearer', 'api_key_header')),
  header_name text NOT NULL CHECK (length(header_name) BETWEEN 1 AND 64),
  bound_origin text NOT NULL CHECK (length(bound_origin) BETWEEN 8 AND 512),
  credential_version integer NOT NULL DEFAULT 1 CHECK (credential_version >= 1),
  key_version text NOT NULL CHECK (length(key_version) BETWEEN 1 AND 64),
  sealed_nonce bytea,
  sealed_ciphertext bytea,
  state text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'REVOKED')),
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, owner_user_id, credential_binding_ref),
  UNIQUE (tenant_id, owner_user_id, provider_id, credential_binding_ref),
  CHECK ((state = 'REVOKED') = (revoked_at IS NOT NULL)),
  CHECK (state = 'REVOKED' OR (sealed_nonce IS NOT NULL AND sealed_ciphertext IS NOT NULL)),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES agent.tenant_memberships(tenant_id, user_id) ON DELETE RESTRICT
);
CREATE INDEX mcp_credential_refs_provider_idx
  ON agent.mcp_credential_refs (tenant_id, owner_user_id, provider_id);

REVOKE ALL ON agent.mcp_credential_refs FROM PUBLIC;
ALTER TABLE agent.mcp_credential_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.mcp_credential_refs FORCE ROW LEVEL SECURITY;

CREATE POLICY mcp_credential_refs_scope ON agent.mcp_credential_refs
  TO aiagent_api, aiagent_tool_gateway
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND (
      nullif(current_setting('aiagent.owner_user_id', true), '') IS NULL
      OR owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    )
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND (
      nullif(current_setting('aiagent.owner_user_id', true), '') IS NULL
      OR owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    )
  );
CREATE POLICY mcp_credential_refs_ops_read ON agent.mcp_credential_refs
  FOR SELECT TO aiagent_ops USING (true);

GRANT SELECT, INSERT, UPDATE ON agent.mcp_credential_refs TO aiagent_api;
GRANT SELECT, UPDATE ON agent.mcp_credential_refs TO aiagent_tool_gateway;
GRANT SELECT ON agent.mcp_credential_refs TO aiagent_ops;


-- === 0043_artifact_storage_and_mmi_verification.up.sql ===
-- 0041_artifact_storage_and_mmi_verification: metadata encryption markers, key rotation versioning,
-- retention timestamps, parent/image hash lineage, request_digest enforcement/audit, and MMI independent verifier metadata.

ALTER TABLE agent.generated_artifacts
  ADD COLUMN IF NOT EXISTS metadata_encrypted boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS key_version text CHECK (key_version IS NULL OR length(key_version) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS retention_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS source_parent_sha256 char(64) CHECK (source_parent_sha256 IS NULL OR source_parent_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN IF NOT EXISTS image_deps_sha256 jsonb NOT NULL DEFAULT '{}'::jsonb;

UPDATE agent.generated_artifacts
  SET retention_expires_at = expires_at
  WHERE retention_expires_at IS NULL;

ALTER TABLE agent.generated_artifacts
  DROP CONSTRAINT IF EXISTS generated_artifacts_retention_chk;
ALTER TABLE agent.generated_artifacts
  ADD CONSTRAINT generated_artifacts_retention_chk
  CHECK (retention_expires_at IS NULL OR retention_expires_at > created_at);

CREATE INDEX IF NOT EXISTS generated_artifacts_retention_idx
  ON agent.generated_artifacts (tenant_id, expires_at)
  WHERE status <> 'revoked';

ALTER TABLE agent.generated_artifact_jobs
  ADD COLUMN IF NOT EXISTS idempotency_conflict_count integer NOT NULL DEFAULT 0 CHECK (idempotency_conflict_count >= 0),
  ADD COLUMN IF NOT EXISTS last_conflict_at timestamptz;

ALTER TABLE agent.generated_artifact_jobs
  DROP CONSTRAINT IF EXISTS generated_artifact_jobs_request_digest_chk;
ALTER TABLE agent.generated_artifact_jobs
  ADD CONSTRAINT generated_artifact_jobs_request_digest_chk
  CHECK (idempotency_key IS NULL OR request_digest IS NOT NULL) NOT VALID;

ALTER TABLE agent.mmi_artifacts
  ADD COLUMN IF NOT EXISTS metadata_encrypted boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS key_version text CHECK (key_version IS NULL OR length(key_version) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS retention_expires_at timestamptz;

UPDATE agent.mmi_artifacts
  SET retention_expires_at = expires_at
  WHERE retention_expires_at IS NULL;

ALTER TABLE agent.mmi_artifacts
  DROP CONSTRAINT IF EXISTS mmi_artifacts_retention_chk;
ALTER TABLE agent.mmi_artifacts
  ADD CONSTRAINT mmi_artifacts_retention_chk
  CHECK (retention_expires_at IS NULL OR retention_expires_at > created_at);

CREATE INDEX IF NOT EXISTS mmi_artifacts_retention_idx
  ON agent.mmi_artifacts (tenant_id, expires_at)
  WHERE quarantine_state <> 'revoked';

ALTER TABLE agent.mmi_parse_jobs
  ADD COLUMN IF NOT EXISTS metadata_encrypted boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS key_version text CHECK (key_version IS NULL OR length(key_version) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS verification_version text CHECK (verification_version IS NULL OR length(verification_version) BETWEEN 1 AND 32),
  ADD COLUMN IF NOT EXISTS verification_summary_json jsonb;


-- === 0044_intelligence_wex_canonical.up.sql ===
-- 0041_intelligence_wex_canonical:
-- 1. Fix 0036 workspace collision bug by scoping UNIQUE constraints to workspace_id.
-- 2. Extend agent.web_extraction_artifacts (0039) with TTL/revocation/encryption metadata
--    while keeping backwards compatibility with existing plaintext rows.
-- 3. Add durable agent.web_extraction_jobs table with FORCE RLS and least-privilege grants.

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT
      c.conrelid::regclass AS tbl,
      c.conname AS con_name
    FROM pg_constraint c
    JOIN pg_class cl ON cl.oid = c.conrelid
    JOIN pg_namespace ns ON ns.oid = cl.relnamespace
    WHERE ns.nspname = 'agent'
      AND cl.relname IN (
        'intel_source_records',
        'intel_entity_mappings',
        'intel_reliability_receipts',
        'intel_assessments'
      )
      AND c.contype = 'u'
      AND NOT EXISTS (
        SELECT 1
        FROM unnest(c.conkey) AS k(attnum)
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
        WHERE a.attname = 'workspace_id'
      )
  LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', r.tbl, r.con_name);
  END LOOP;
END
$$;

ALTER TABLE agent.intel_source_records
  ADD CONSTRAINT intel_source_records_ws_uniq
  UNIQUE (tenant_id, owner_user_id, workspace_id, source_id, listing_id, extractor_revision);

ALTER TABLE agent.intel_entity_mappings
  ADD CONSTRAINT intel_entity_mappings_ws_uniq
  UNIQUE (tenant_id, owner_user_id, workspace_id, pair_key, revision);

ALTER TABLE agent.intel_reliability_receipts
  ADD CONSTRAINT intel_reliability_receipts_ws_uniq
  UNIQUE (tenant_id, owner_user_id, workspace_id, source_key_digest, attempt_id);

ALTER TABLE agent.intel_assessments
  ADD CONSTRAINT intel_assessments_ws_uniq
  UNIQUE (tenant_id, owner_user_id, workspace_id, kind, input_digest);

ALTER TABLE agent.web_extraction_artifacts
  ADD COLUMN IF NOT EXISTS expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS revoked_at timestamptz,
  ADD COLUMN IF NOT EXISTS key_id text,
  ADD COLUMN IF NOT EXISTS nonce bytea,
  ADD COLUMN IF NOT EXISTS encrypted_content bytea;

ALTER TABLE agent.web_extraction_artifacts
  ADD CONSTRAINT web_extraction_artifacts_key_id_chk
    CHECK (key_id IS NULL OR length(key_id) BETWEEN 1 AND 64),
  ADD CONSTRAINT web_extraction_artifacts_nonce_chk
    CHECK (nonce IS NULL OR octet_length(nonce) = 12),
  ADD CONSTRAINT web_extraction_artifacts_enc_chk
    CHECK (
      (encrypted_content IS NULL AND key_id IS NULL AND nonce IS NULL)
      OR (encrypted_content IS NOT NULL AND key_id IS NOT NULL AND nonce IS NOT NULL)
    );

CREATE INDEX IF NOT EXISTS web_extraction_artifacts_expires_idx
  ON agent.web_extraction_artifacts (expires_at)
  WHERE expires_at IS NOT NULL;

CREATE TABLE agent.web_extraction_jobs (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  artifact_id uuid NOT NULL,
  status text NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'CANCELLED', 'FAILED')),
  error_code text CHECK (error_code IS NULL OR length(error_code) BETWEEN 1 AND 128),
  cancel_requested boolean NOT NULL DEFAULT false,
  result_json jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, artifact_id) REFERENCES agent.web_extraction_artifacts(tenant_id, id)
);

CREATE INDEX web_extraction_jobs_owner_idx
  ON agent.web_extraction_jobs (tenant_id, owner_user_id, workspace_id, created_at DESC);

ALTER TABLE agent.web_extraction_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.web_extraction_jobs FORCE ROW LEVEL SECURITY;
REVOKE ALL ON agent.web_extraction_jobs FROM PUBLIC;

CREATE POLICY web_extraction_jobs_tenant ON agent.web_extraction_jobs
  TO aiagent_api, aiagent_tool_gateway
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY web_extraction_jobs_ops_all ON agent.web_extraction_jobs
  TO aiagent_ops
  USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON agent.web_extraction_jobs TO aiagent_api, aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.web_extraction_jobs TO aiagent_ops;


-- === 0045_watch_event_automation_live.up.sql ===
-- 0041_watch_event_automation_live: Live Watch->Task->Observation->Change->Outbox schema,
-- EventWorkerSupervisor health table, and least-privilege grants/RLS for aiagent_relay.
--
-- NOTE on upgrading pre-v40 databases before 0040 (event_ingress_github_body_uniq_idx):
-- 0040 is immutable and left completely unchanged. Operators upgrading pre-v40 DBs should first run:
--   SELECT * FROM agent.find_pre_v40_github_body_duplicates();
-- (or run the underlying GROUP BY tenant_id, subscription_id, body_sha256 WHERE provider='github' HAVING count(*) > 1)
-- and archive/dedupe any legacy colliding rows before applying 0040.

CREATE FUNCTION agent.find_pre_v40_github_body_duplicates()
RETURNS TABLE(tenant_id uuid, subscription_id uuid, body_sha256 char(64), row_count bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT r.tenant_id, r.subscription_id, r.body_sha256, count(*)::bigint AS row_count
    FROM agent.event_ingress_receipts r
   WHERE r.provider = 'github'
   GROUP BY r.tenant_id, r.subscription_id, r.body_sha256
  HAVING count(*) > 1
$$;
REVOKE ALL ON FUNCTION agent.find_pre_v40_github_body_duplicates() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.find_pre_v40_github_body_duplicates() TO aiagent_ops;

ALTER TABLE agent.automation_watches
  ADD COLUMN IF NOT EXISTS target_url text
    CHECK (target_url IS NULL OR (length(target_url) BETWEEN 1 AND 2048 AND target_url ~ '^https?://')),
  ADD COLUMN IF NOT EXISTS source_config_json jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(source_config_json) = 'object'),
  ADD COLUMN IF NOT EXISTS extraction_spec_json jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(extraction_spec_json) = 'object'),
  ADD COLUMN IF NOT EXISTS change_policy_json jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(change_policy_json) = 'object'),
  ADD COLUMN IF NOT EXISTS notification_binding_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(notification_binding_ids_json) = 'array'),
  ADD COLUMN IF NOT EXISTS profile_code text NOT NULL DEFAULT 'default'
    CHECK (profile_code ~ '^[a-z][a-z0-9_-]{0,63}$'),
  ADD COLUMN IF NOT EXISTS auto_dispatch_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE agent.automation_watch_slots
  ADD COLUMN IF NOT EXISTS task_id uuid,
  ADD COLUMN IF NOT EXISTS run_id uuid,
  ADD COLUMN IF NOT EXISTS decision_id uuid;

ALTER TABLE agent.automation_watch_slots
  ADD CONSTRAINT automation_watch_slots_task_fk
    FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id),
  ADD CONSTRAINT automation_watch_slots_decision_fk
    FOREIGN KEY (tenant_id, decision_id) REFERENCES agent.watch_change_decisions(tenant_id, id);

CREATE TABLE agent.event_worker_health (
  worker_id text PRIMARY KEY CHECK (length(worker_id) BETWEEN 1 AND 128),
  process_role text NOT NULL CHECK (process_role IN ('api', 'relay', 'worker', 'test')),
  mode text NOT NULL CHECK (mode IN ('running', 'manual_only', 'stopped', 'degraded')),
  started_at timestamptz NOT NULL DEFAULT now(),
  last_poll_at timestamptz,
  last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
  stopped_at timestamptz,
  lag_seconds double precision NOT NULL DEFAULT 0.0 CHECK (lag_seconds >= 0.0),
  pending_count integer NOT NULL DEFAULT 0 CHECK (pending_count >= 0),
  dead_letter_count integer NOT NULL DEFAULT 0 CHECK (dead_letter_count >= 0),
  processed_count bigint NOT NULL DEFAULT 0 CHECK (processed_count >= 0),
  error_count bigint NOT NULL DEFAULT 0 CHECK (error_count >= 0),
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 512),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE agent.event_worker_health ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.event_worker_health FROM PUBLIC;

CREATE POLICY event_worker_health_service ON agent.event_worker_health
  TO aiagent_api, aiagent_relay, aiagent_ops
  USING (true) WITH CHECK (true);
CREATE POLICY event_worker_health_runtime_read ON agent.event_worker_health
  FOR SELECT TO aiagent_runtime USING (true);

GRANT SELECT, INSERT, UPDATE ON agent.event_worker_health TO aiagent_api, aiagent_relay;
GRANT SELECT ON agent.event_worker_health TO aiagent_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.event_worker_health TO aiagent_ops;

-- Least-privilege grants for aiagent_relay on event ingestion tables (never exposing webhook signing secrets).
GRANT SELECT (
  tenant_id, id, owner_user_id, workspace_id, subscription_ref, provider, transport,
  provider_stable_identity, display_hint, event_types_json, filter_rules_json,
  goal_template, profile_code, budget_cap_json, purpose, consent_ref,
  status, eligibility_state, revision, generation, secret_version, prev_secret_expires_at,
  cursor_json, last_delivery_at, last_dispatch_at, last_error_code,
  created_at, updated_at, revoked_at
) ON agent.event_subscriptions TO aiagent_relay;
GRANT UPDATE (
  cursor_json, eligibility_state, last_delivery_at, last_dispatch_at, last_error_code, updated_at
) ON agent.event_subscriptions TO aiagent_relay;
GRANT SELECT, UPDATE ON agent.event_ingress_receipts TO aiagent_relay;
GRANT SELECT, INSERT ON agent.event_dispatch_receipts TO aiagent_relay;

CREATE POLICY event_sub_relay_tenant ON agent.event_subscriptions TO aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY event_ingress_relay_tenant ON agent.event_ingress_receipts TO aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY event_dispatch_relay_tenant ON agent.event_dispatch_receipts TO aiagent_relay
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

-- Narrow SECURITY DEFINER helpers so aiagent_relay can re-verify consented bindings and enqueue
-- notification intents inside the same Watch evaluation TX without direct SELECT on binding secrets.
CREATE FUNCTION agent.list_consented_notification_binding_ids(
  p_tenant_id uuid,
  p_owner_user_id uuid,
  p_workspace_id uuid
) RETURNS TABLE(id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
  SELECT b.id
    FROM agent.notification_bindings b
   WHERE b.tenant_id = p_tenant_id
     AND b.owner_user_id = p_owner_user_id
     AND b.workspace_id = p_workspace_id
     AND b.consent_granted = true
     AND b.opted_out_at IS NULL
     AND b.revoked_at IS NULL;
END $$;

CREATE FUNCTION agent.verify_notification_binding_for_enqueue(
  p_tenant_id uuid,
  p_binding_id uuid,
  p_owner_user_id uuid,
  p_workspace_id uuid
) RETURNS TABLE(
  id uuid,
  binding_version bigint,
  consent_granted boolean,
  consent_version bigint,
  opted_out_at timestamptz,
  revoked_at timestamptz,
  quiet_start_hour smallint,
  quiet_end_hour smallint,
  timezone_id text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
  SELECT b.id, b.binding_version, b.consent_granted, b.consent_version,
         b.opted_out_at, b.revoked_at, b.quiet_start_hour, b.quiet_end_hour, b.timezone_id
    FROM agent.notification_bindings b
   WHERE b.tenant_id = p_tenant_id
     AND b.id = p_binding_id
     AND b.owner_user_id = p_owner_user_id
     AND b.workspace_id = p_workspace_id
   FOR SHARE;
END $$;

CREATE FUNCTION agent.insert_notification_intent_tx(
  p_tenant_id uuid,
  p_intent_id uuid,
  p_owner_user_id uuid,
  p_workspace_id uuid,
  p_binding_id uuid,
  p_binding_version bigint,
  p_consent_version bigint,
  p_semantic_event_key text,
  p_delivery_purpose text,
  p_source_kind text,
  p_source_ref text,
  p_evidence_urls_json jsonb,
  p_observed_at timestamptz,
  p_priority text,
  p_title text,
  p_summary_text text,
  p_status text,
  p_not_before_at timestamptz,
  p_next_attempt_at timestamptz,
  p_restore_incarnation bigint
) RETURNS SETOF agent.notification_intents
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_ok boolean;
  v_row agent.notification_intents%ROWTYPE;
BEGIN
  IF nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT EXISTS(
    SELECT 1 FROM agent.notification_bindings b
     WHERE b.tenant_id = p_tenant_id
       AND b.id = p_binding_id
       AND b.owner_user_id = p_owner_user_id
       AND b.workspace_id = p_workspace_id
       AND b.consent_granted = true
       AND b.opted_out_at IS NULL
       AND b.revoked_at IS NULL
  ) INTO v_ok;
  IF NOT v_ok THEN
    RAISE EXCEPTION 'notification consent required' USING ERRCODE = 'insufficient_privilege';
  END IF;

  INSERT INTO agent.notification_intents(
    tenant_id, id, owner_user_id, workspace_id, binding_id, binding_version, consent_version,
    semantic_event_key, delivery_purpose, source_kind, source_ref, evidence_urls_json, observed_at,
    priority, title, summary_text, status, not_before_at, next_attempt_at, restore_incarnation
  ) VALUES (
    p_tenant_id, p_intent_id, p_owner_user_id, p_workspace_id, p_binding_id, p_binding_version, p_consent_version,
    p_semantic_event_key, p_delivery_purpose, p_source_kind, p_source_ref, p_evidence_urls_json, p_observed_at,
    p_priority, p_title, p_summary_text, p_status, p_not_before_at, p_next_attempt_at, p_restore_incarnation
  )
  ON CONFLICT (tenant_id, owner_user_id, binding_id, semantic_event_key, delivery_purpose) DO NOTHING
  RETURNING * INTO v_row;

  IF v_row.id IS NOT NULL THEN
    RETURN NEXT v_row;
    RETURN;
  END IF;

  RETURN QUERY
  SELECT * FROM agent.notification_intents i
   WHERE i.tenant_id = p_tenant_id
     AND i.owner_user_id = p_owner_user_id
     AND i.binding_id = p_binding_id
     AND i.semantic_event_key = p_semantic_event_key
     AND i.delivery_purpose = p_delivery_purpose;
END $$;

REVOKE ALL ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid)
  TO aiagent_api, aiagent_relay, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid)
  TO aiagent_api, aiagent_relay, aiagent_ops;
GRANT EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) TO aiagent_api, aiagent_relay, aiagent_ops;


-- === 0046_marketplace_catalog_and_mcp_registry.up.sql ===
-- 0041_marketplace_catalog_and_mcp_registry: MCP registered provider catalog,
-- marketplace async job receipts, audit events, and Sentinel marketplace egress nonces.
-- Tenant/owner/workspace RLS is FORCED on every user-scoped table.

CREATE TABLE agent.mcp_registered_providers (
  id uuid NOT NULL,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9_-]{2,63}$'),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
  source_kind text NOT NULL CHECK (source_kind IN ('official_mcp_registry','manual','connector_linked')),
  catalog_identity text CHECK (catalog_identity IS NULL OR length(catalog_identity) BETWEEN 1 AND 256),
  source_url text CHECK (source_url IS NULL OR length(source_url) BETWEEN 8 AND 2048),
  endpoint_url text NOT NULL CHECK (length(endpoint_url) BETWEEN 8 AND 2048),
  endpoint_fingerprint char(32) NOT NULL CHECK (endpoint_fingerprint ~ '^[0-9a-f]{32}$'),
  transport text NOT NULL DEFAULT 'streamable_http' CHECK (transport = 'streamable_http'),
  pinned_version text NOT NULL CHECK (length(pinned_version) BETWEEN 1 AND 128 AND lower(pinned_version) <> 'latest'),
  manifest_digest char(64) NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
  schema_digest char(64) NOT NULL CHECK (schema_digest ~ '^[0-9a-f]{64}$'),
  manifest_json jsonb NOT NULL CHECK (jsonb_typeof(manifest_json) = 'object'),
  allowed_tools text[] NOT NULL DEFAULT '{}'::text[],
  vetting_status text NOT NULL DEFAULT 'pending' CHECK (vetting_status IN ('pending','vetted','rejected','quarantined')),
  approval_status text NOT NULL DEFAULT 'pending' CHECK (approval_status IN ('pending','approved','rejected','revoked')),
  approved_by_user_id uuid,
  approved_by_role text CHECK (approved_by_role IS NULL OR approved_by_role IN ('human_admin','owner')),
  approved_at timestamptz,
  approval_digest char(64) CHECK (approval_digest IS NULL OR approval_digest ~ '^[0-9a-f]{64}$'),
  desired_state text NOT NULL DEFAULT 'disabled' CHECK (desired_state IN ('disabled','enabled')),
  effective_state text NOT NULL DEFAULT 'registered_disabled' CHECK (
    effective_state IN ('registered_disabled','enabled','disabled','revoked','quarantined','auth_required')
  ),
  auth_mode text NOT NULL DEFAULT 'none' CHECK (auth_mode IN ('none','bearer','api_key_header','oauth2')),
  connector_provider_id text CHECK (
    connector_provider_id IS NULL OR connector_provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'
  ),
  credential_binding_ref text CHECK (credential_binding_ref IS NULL OR length(credential_binding_ref) BETWEEN 1 AND 256),
  credential_version integer NOT NULL DEFAULT 1 CHECK (credential_version >= 1),
  policy_revision integer NOT NULL DEFAULT 1 CHECK (policy_revision >= 1),
  record_version integer NOT NULL DEFAULT 1 CHECK (record_version >= 1),
  revocation_epoch integer NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
  generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, provider_id),
  UNIQUE (tenant_id, id),
  CHECK ((effective_state = 'revoked') = (revoked_at IS NOT NULL)),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX mcp_registered_providers_ws_idx
  ON agent.mcp_registered_providers (tenant_id, owner_user_id, workspace_id, effective_state);

CREATE TABLE agent.mcp_provider_audit_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  actor_user_id uuid NOT NULL,
  provider_id text NOT NULL,
  action text NOT NULL,
  record_version integer NOT NULL CHECK (record_version >= 0),
  revocation_epoch integer NOT NULL CHECK (revocation_epoch >= 0),
  detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object'),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mcp_provider_audit_lookup_idx
  ON agent.mcp_provider_audit_events (tenant_id, owner_user_id, provider_id, created_at DESC);

CREATE TABLE agent.marketplace_jobs (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('skill_ingest','skill_install','skill_update','mcp_register','mcp_discover')),
  status text NOT NULL CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  target_ref text NOT NULL CHECK (length(target_ref) BETWEEN 1 AND 512),
  progress_pct integer NOT NULL DEFAULT 0 CHECK (progress_pct BETWEEN 0 AND 100),
  result_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(result_json) = 'object'),
  error_code text,
  error_detail text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, owner_user_id, idempotency_key),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX marketplace_jobs_owner_idx
  ON agent.marketplace_jobs (tenant_id, owner_user_id, created_at DESC);

CREATE TABLE agent.marketplace_egress_nonces (
  nonce text PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX marketplace_egress_nonces_expires_idx ON agent.marketplace_egress_nonces (expires_at);

REVOKE ALL ON agent.mcp_registered_providers, agent.mcp_provider_audit_events,
  agent.marketplace_jobs, agent.marketplace_egress_nonces FROM PUBLIC;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['mcp_registered_providers','mcp_provider_audit_events','marketplace_jobs'] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY marketplace_tenant_isolation ON agent.%I TO aiagent_api, aiagent_tool_gateway, aiagent_model_gateway, aiagent_runtime '
      'USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND (nullif(current_setting(''aiagent.owner_user_id'', true), '''') IS NULL '
      'OR owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)) '
      'WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND (nullif(current_setting(''aiagent.owner_user_id'', true), '''') IS NULL '
      'OR owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid))',
      t
    );
    EXECUTE format(
      'CREATE POLICY marketplace_ops_read ON agent.%I FOR SELECT TO aiagent_ops, aiagent_sentinel USING (true)',
      t
    );
  END LOOP;
END $$;

ALTER TABLE agent.marketplace_egress_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.marketplace_egress_nonces FORCE ROW LEVEL SECURITY;
CREATE POLICY marketplace_egress_nonces_sentinel_all ON agent.marketplace_egress_nonces
  FOR ALL TO aiagent_sentinel USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON agent.mcp_registered_providers, agent.marketplace_jobs TO aiagent_api;
GRANT SELECT, INSERT ON agent.mcp_provider_audit_events TO aiagent_api;
GRANT SELECT ON agent.mcp_registered_providers TO aiagent_tool_gateway, aiagent_model_gateway, aiagent_runtime, aiagent_sentinel, aiagent_ops;
GRANT SELECT ON agent.mcp_provider_audit_events, agent.marketplace_jobs TO aiagent_ops;
GRANT USAGE, SELECT ON SEQUENCE agent.mcp_provider_audit_events_id_seq TO aiagent_api;
GRANT SELECT, INSERT, DELETE ON agent.marketplace_egress_nonces TO aiagent_sentinel;


-- === 0047_mem0_semantic_index.up.sql ===
-- 0041_mem0_semantic_index: durable semantic index jobs/cursors/receipts and non-plaintext vector table.
--
-- Security & at-rest boundary:
--   * Plaintext Memory text remains AES-256-GCM encrypted in agent.context_artifacts.
--   * agent.memory_semantic_vectors stores ONLY scope/revision/epoch/incarnation/model_version,
--     content_digest (SHA-256) and vector payload — NEVER plaintext, PII, secrets, or keys.
--   * Searchable dense embeddings are derived representations; therefore semantic indexing is
--     default-OFF, hard-off in production, consent-gated, and purged on revocation/rebuild.
--   * Optional pgvector compatibility: standard postgres:16 ships without pgvector. The DO block
--     below enables pgvector only when available to the migration owner and NEVER executes DDL at
--     application startup. When vector is absent, runtime probes degrade cleanly to keyword search.

CREATE TABLE agent.memory_index_jobs (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  memory_id uuid NOT NULL,
  job_kind text NOT NULL CHECK (job_kind IN ('upsert', 'delete', 'reindex')),
  target_revision bigint NOT NULL CHECK (target_revision >= 1),
  target_source_epoch bigint NOT NULL CHECK (target_source_epoch >= 1),
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 1),
  embedding_model_version text NOT NULL CHECK (length(embedding_model_version) BETWEEN 1 AND 128),
  status text NOT NULL DEFAULT 'pending' CHECK (
    status IN ('pending', 'processing', 'succeeded', 'rejected_stale', 'failed', 'dead_letter')
  ),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) BETWEEN 1 AND 128),
  lease_owner text CHECK (lease_owner IS NULL OR length(lease_owner) BETWEEN 1 AND 128),
  lease_expires_at timestamptz,
  next_retry_at timestamptz NOT NULL DEFAULT now(),
  dedupe_key text NOT NULL CHECK (length(dedupe_key) BETWEEN 1 AND 256),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, dedupe_key),
  FOREIGN KEY (tenant_id, memory_id) REFERENCES agent.memory_records(tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, task_id) REFERENCES agent.memory_scope_epochs(tenant_id, owner_user_id, task_id),
  CHECK (status <> 'processing' OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL))
);

CREATE INDEX memory_index_jobs_claim_idx
  ON agent.memory_index_jobs (next_retry_at, created_at, id)
  WHERE status IN ('pending', 'processing');

CREATE INDEX memory_index_jobs_memory_idx
  ON agent.memory_index_jobs (tenant_id, owner_user_id, task_id, memory_id, target_revision DESC);

CREATE TABLE agent.memory_index_cursors (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  embedding_model_version text NOT NULL CHECK (length(embedding_model_version) BETWEEN 1 AND 128),
  last_indexed_source_epoch bigint NOT NULL DEFAULT 0 CHECK (last_indexed_source_epoch >= 0),
  restore_incarnation bigint NOT NULL DEFAULT 1 CHECK (restore_incarnation >= 1),
  rebuild_requested_at timestamptz,
  last_rebuilt_at timestamptz,
  status text NOT NULL DEFAULT 'idle' CHECK (status IN ('idle', 'rebuilding', 'ready', 'degraded')),
  last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) BETWEEN 1 AND 128),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, task_id, embedding_model_version),
  FOREIGN KEY (tenant_id, owner_user_id, task_id) REFERENCES agent.memory_scope_epochs(tenant_id, owner_user_id, task_id)
);

CREATE TABLE agent.memory_index_receipts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  job_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  memory_id uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision >= 1),
  source_epoch bigint NOT NULL CHECK (source_epoch >= 1),
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 1),
  embedding_model_version text NOT NULL CHECK (length(embedding_model_version) BETWEEN 1 AND 128),
  outcome text NOT NULL CHECK (outcome IN ('indexed', 'deleted', 'rejected_stale', 'failed')),
  reason_code text CHECK (reason_code IS NULL OR length(reason_code) BETWEEN 1 AND 128),
  content_digest char(64) CHECK (content_digest IS NULL OR content_digest ~ '^[0-9a-f]{64}$'),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, job_id),
  FOREIGN KEY (tenant_id, job_id) REFERENCES agent.memory_index_jobs(tenant_id, id)
);

CREATE INDEX memory_index_receipts_owner_idx
  ON agent.memory_index_receipts (tenant_id, owner_user_id, task_id, recorded_at DESC);

CREATE TABLE agent.memory_semantic_vectors (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  task_id uuid NOT NULL,
  memory_id uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision >= 1),
  source_epoch bigint NOT NULL CHECK (source_epoch >= 1),
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 1),
  embedding_model_version text NOT NULL CHECK (length(embedding_model_version) BETWEEN 1 AND 128),
  content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
  vector_dims integer NOT NULL CHECK (vector_dims BETWEEN 1 AND 4096),
  embedding_json jsonb NOT NULL CHECK (jsonb_typeof(embedding_json) = 'array'),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, memory_id, embedding_model_version),
  FOREIGN KEY (tenant_id, memory_id) REFERENCES agent.memory_records(tenant_id, id),
  FOREIGN KEY (tenant_id, owner_user_id, task_id) REFERENCES agent.memory_scope_epochs(tenant_id, owner_user_id, task_id)
);

CREATE INDEX memory_semantic_vectors_scope_idx
  ON agent.memory_semantic_vectors (tenant_id, owner_user_id, task_id, embedding_model_version, restore_incarnation);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN
    BEGIN
      CREATE EXTENSION IF NOT EXISTS vector;
    EXCEPTION WHEN insufficient_privilege OR undefined_file OR feature_not_supported THEN
      NULL;
    END;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
    ALTER TABLE agent.memory_semantic_vectors ADD COLUMN IF NOT EXISTS embedding_vector vector;
  END IF;
END $$;

-- ---------------------------------------------------------------- FORCE RLS & least-privilege grants
ALTER TABLE agent.memory_index_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_index_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_index_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_index_cursors FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_index_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_index_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_semantic_vectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_semantic_vectors FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.memory_index_jobs, agent.memory_index_cursors,
  agent.memory_index_receipts, agent.memory_semantic_vectors FROM PUBLIC;

CREATE POLICY memory_index_jobs_api_scope ON agent.memory_index_jobs TO aiagent_api
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = coalesce(
      nullif(current_setting('aiagent.memory_owner', true), ''),
      nullif(current_setting('aiagent.owner_user_id', true), '')
    )::uuid
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = coalesce(
      nullif(current_setting('aiagent.memory_owner', true), ''),
      nullif(current_setting('aiagent.owner_user_id', true), '')
    )::uuid
  );

CREATE POLICY memory_index_cursors_api_scope ON agent.memory_index_cursors TO aiagent_api
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = coalesce(
      nullif(current_setting('aiagent.memory_owner', true), ''),
      nullif(current_setting('aiagent.owner_user_id', true), '')
    )::uuid
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = coalesce(
      nullif(current_setting('aiagent.memory_owner', true), ''),
      nullif(current_setting('aiagent.owner_user_id', true), '')
    )::uuid
  );

CREATE POLICY memory_index_receipts_api_scope ON agent.memory_index_receipts TO aiagent_api
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND owner_user_id = coalesce(
      nullif(current_setting('aiagent.memory_owner', true), ''),
      nullif(current_setting('aiagent.owner_user_id', true), '')
    )::uuid
  );

CREATE POLICY memory_semantic_vectors_api_deny ON agent.memory_semantic_vectors TO aiagent_api
  USING (false) WITH CHECK (false);

CREATE POLICY memory_index_jobs_ops_all ON agent.memory_index_jobs TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY memory_index_cursors_ops_all ON agent.memory_index_cursors TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY memory_index_receipts_ops_all ON agent.memory_index_receipts TO aiagent_ops USING (true) WITH CHECK (true);
CREATE POLICY memory_semantic_vectors_ops_all ON agent.memory_semantic_vectors TO aiagent_ops USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON agent.memory_index_jobs, agent.memory_index_cursors TO aiagent_api;
GRANT SELECT ON agent.memory_index_receipts TO aiagent_api;
GRANT SELECT, DELETE ON agent.memory_index_jobs, agent.memory_index_cursors,
  agent.memory_index_receipts, agent.memory_semantic_vectors TO aiagent_ops;

-- ---------------------------------------------------------------- SECURITY DEFINER routines (Model Gateway)
CREATE FUNCTION agent.pgvector_available() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')
     AND EXISTS (
       SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'agent' AND table_name = 'memory_semantic_vectors' AND column_name = 'embedding_vector'
     )
$$;
REVOKE ALL ON FUNCTION agent.pgvector_available() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.pgvector_available() TO
  aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_ops;

CREATE FUNCTION agent.memory_index_claim_jobs(
  p_worker text, p_limit integer DEFAULT 20, p_lease_seconds integer DEFAULT 60
) RETURNS TABLE(
  tenant_id uuid,
  job_id uuid,
  owner_user_id uuid,
  task_id uuid,
  memory_id uuid,
  job_kind text,
  target_revision bigint,
  target_source_epoch bigint,
  restore_incarnation bigint,
  embedding_model_version text,
  attempts integer,
  max_attempts integer
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE bounded_limit integer := greatest(1, least(coalesce(p_limit, 20), 100));
DECLARE bounded_lease integer := greatest(5, least(coalesce(p_lease_seconds, 60), 600));
BEGIN
  IF p_worker IS NULL OR length(trim(p_worker)) = 0 OR length(p_worker) > 128 THEN
    RAISE EXCEPTION 'invalid worker id' USING ERRCODE = 'check_violation';
  END IF;
  RETURN QUERY
    WITH picked AS (
      SELECT j.tenant_id, j.id
        FROM agent.memory_index_jobs j
       WHERE (j.status = 'pending' AND j.next_retry_at <= clock_timestamp())
          OR (j.status = 'processing' AND j.lease_expires_at <= clock_timestamp())
       ORDER BY j.next_retry_at ASC, j.created_at ASC, j.id ASC
       LIMIT bounded_limit
       FOR UPDATE OF j SKIP LOCKED
    ),
    updated AS (
      UPDATE agent.memory_index_jobs j
         SET status = 'processing',
             lease_owner = p_worker,
             lease_expires_at = clock_timestamp() + make_interval(secs => bounded_lease),
             attempts = j.attempts + 1,
             updated_at = now()
        FROM picked p
       WHERE j.tenant_id = p.tenant_id AND j.id = p.id
       RETURNING j.tenant_id, j.id AS job_id, j.owner_user_id, j.task_id, j.memory_id,
                 j.job_kind, j.target_revision, j.target_source_epoch, j.restore_incarnation,
                 j.embedding_model_version, j.attempts, j.max_attempts
    )
    SELECT * FROM updated;
END $$;
REVOKE ALL ON FUNCTION agent.memory_index_claim_jobs(text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_index_claim_jobs(text, integer, integer) TO aiagent_model_gateway, aiagent_ops;

CREATE FUNCTION agent.memory_index_fetch_ciphertext(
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
     WHERE newer.tenant_id = p_tenant AND newer.memory_id = p_memory AND newer.id <> p_job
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
REVOKE ALL ON FUNCTION agent.memory_index_fetch_ciphertext(uuid, uuid, uuid, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_index_fetch_ciphertext(uuid, uuid, uuid, uuid, uuid, text)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_index_commit_vector(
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
REVOKE ALL ON FUNCTION agent.memory_index_commit_vector(uuid, uuid, text, char(64), integer, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_index_commit_vector(uuid, uuid, text, char(64), integer, jsonb)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_index_complete_delete(
  p_tenant uuid, p_job uuid, p_worker text, p_reason text DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE j record;
DECLARE rec_id uuid;
BEGIN
  SELECT * INTO j FROM agent.memory_index_jobs jb
   WHERE jb.tenant_id = p_tenant AND jb.id = p_job
     AND jb.status = 'processing' AND jb.lease_owner = p_worker AND jb.lease_expires_at > clock_timestamp()
   FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'invalid_lease';
  END IF;
  DELETE FROM agent.memory_semantic_vectors v
   WHERE v.tenant_id = p_tenant AND v.memory_id = j.memory_id;
  UPDATE agent.memory_index_jobs
     SET status = 'succeeded', last_error_code = p_reason,
         lease_owner = NULL, lease_expires_at = NULL, completed_at = now(), updated_at = now()
   WHERE tenant_id = p_tenant AND id = j.id;
  rec_id := (md5(j.id::text || ':receipt'))::uuid;
  INSERT INTO agent.memory_index_receipts(
    tenant_id, id, job_id, owner_user_id, task_id, memory_id, revision, source_epoch,
    restore_incarnation, embedding_model_version, outcome, reason_code, content_digest
  ) VALUES (
    p_tenant, rec_id, j.id, j.owner_user_id, j.task_id, j.memory_id, j.target_revision,
    j.target_source_epoch, j.restore_incarnation, j.embedding_model_version, 'deleted', p_reason, NULL
  ) ON CONFLICT DO NOTHING;
  RETURN 'deleted';
END $$;
REVOKE ALL ON FUNCTION agent.memory_index_complete_delete(uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_index_complete_delete(uuid, uuid, text, text) TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_index_fail_job(
  p_tenant uuid, p_job uuid, p_worker text, p_error_code text, p_stale boolean DEFAULT false
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE j record;
DECLARE next_status text;
DECLARE rec_id uuid;
BEGIN
  SELECT * INTO j FROM agent.memory_index_jobs jb
   WHERE jb.tenant_id = p_tenant AND jb.id = p_job
     AND jb.status = 'processing' AND jb.lease_owner = p_worker
   FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'invalid_lease';
  END IF;
  IF p_stale THEN
    next_status := 'rejected_stale';
  ELSIF j.attempts >= j.max_attempts THEN
    next_status := 'dead_letter';
  ELSE
    next_status := 'pending';
  END IF;
  UPDATE agent.memory_index_jobs
     SET status = next_status,
         last_error_code = left(coalesce(p_error_code, 'INDEX_ERROR'), 128),
         lease_owner = NULL,
         lease_expires_at = NULL,
         next_retry_at = CASE WHEN next_status = 'pending'
                              THEN clock_timestamp() + make_interval(secs => least(60, 2 * greatest(1, j.attempts)))
                              ELSE next_retry_at END,
         completed_at = CASE WHEN next_status IN ('rejected_stale', 'dead_letter') THEN now() ELSE NULL END,
         updated_at = now()
   WHERE tenant_id = p_tenant AND id = j.id;
  IF next_status IN ('rejected_stale', 'dead_letter') THEN
    rec_id := (md5(j.id::text || ':receipt'))::uuid;
    INSERT INTO agent.memory_index_receipts(
      tenant_id, id, job_id, owner_user_id, task_id, memory_id, revision, source_epoch,
      restore_incarnation, embedding_model_version, outcome, reason_code, content_digest
    ) VALUES (
      p_tenant, rec_id, j.id, j.owner_user_id, j.task_id, j.memory_id, j.target_revision,
      j.target_source_epoch, j.restore_incarnation, j.embedding_model_version,
      CASE WHEN next_status = 'rejected_stale' THEN 'rejected_stale' ELSE 'failed' END,
      left(coalesce(p_error_code, 'INDEX_ERROR'), 128),
      NULL
    ) ON CONFLICT DO NOTHING;
  END IF;
  RETURN next_status;
END $$;
REVOKE ALL ON FUNCTION agent.memory_index_fail_job(uuid, uuid, text, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_index_fail_job(uuid, uuid, text, text, boolean) TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_semantic_candidates(
  p_tenant uuid, p_owner uuid, p_task uuid, p_run uuid, p_lease bigint, p_worker text,
  p_model_version text, p_query_vector jsonb, p_limit integer DEFAULT 40
) RETURNS TABLE(
  memory_id uuid,
  revision bigint,
  source_epoch bigint,
  embedding_model_version text,
  content_digest char(64),
  score double precision
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE bounded_limit integer := greatest(1, least(coalesce(p_limit, 40), 80));
DECLARE cur_inc bigint;
BEGIN
  IF NOT agent.context_claim_valid(p_tenant, p_owner, p_task, p_run, p_lease, p_worker)
     OR NOT agent.memory_restore_ready(p_tenant, p_owner, p_task) THEN
    RAISE EXCEPTION 'context claim denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.pgvector_available() THEN
    RAISE EXCEPTION 'PGVECTOR_UNAVAILABLE' USING ERRCODE = 'feature_not_supported';
  END IF;
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  RETURN QUERY EXECUTE
    'SELECT v.memory_id, v.revision, v.source_epoch, v.embedding_model_version, v.content_digest,'
    || ' greatest(0.0::double precision, 1.0::double precision - (v.embedding_vector <=> ($1)::vector)::double precision) AS score'
    || ' FROM agent.memory_semantic_vectors v'
    || ' JOIN agent.memory_records m ON m.tenant_id = v.tenant_id AND m.id = v.memory_id'
    || ' WHERE v.tenant_id = $2 AND v.owner_user_id = $3 AND v.task_id = $4'
    || '   AND v.embedding_model_version = $5 AND v.restore_incarnation = $6'
    || '   AND v.embedding_vector IS NOT NULL'
    || '   AND m.revoked_at IS NULL AND m.expires_at > clock_timestamp()'
    || '   AND m.revision = v.revision'
    || ' ORDER BY v.embedding_vector <=> ($1)::vector ASC, v.memory_id ASC'
    || ' LIMIT $7'
    USING p_query_vector::text, p_tenant, p_owner, p_task, p_model_version, cur_inc, bounded_limit;
END $$;
REVOKE ALL ON FUNCTION agent.memory_semantic_candidates(uuid, uuid, uuid, uuid, bigint, text, text, jsonb, integer)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_semantic_candidates(uuid, uuid, uuid, uuid, bigint, text, text, jsonb, integer)
  TO aiagent_model_gateway;


-- === 0048_wave3_r1_remediation.up.sql ===
-- 0048_wave3_r1_remediation:
-- 1. MKT-02: Bind workspace_id into agent.marketplace_egress_nonces ledger.
-- 2. MEM-02: Tighten agent.memory_index_fetch_ciphertext and agent.memory_index_commit_vector
--    to enforce task source_epoch monotonicity (cur_epoch >= target_source_epoch), per-record
--    non-revocation/expiry, projection & source_artifact non-revocation/non-expiry,
--    per-memory newer job suppression, and commit-time recipient consent verification.
-- Keeps migrations 0001..0047 strictly immutable.

ALTER TABLE agent.marketplace_egress_nonces
  ADD COLUMN IF NOT EXISTS workspace_id uuid;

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
  IF m.source_artifact_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM agent.context_artifacts src
     WHERE src.tenant_id = p_tenant AND src.owner_user_id = p_owner AND src.task_id = p_task
       AND src.id = m.source_artifact_id
       AND src.revoked_at IS NULL AND src.expires_at > clock_timestamp()
  ) THEN
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1 FROM agent.memory_index_jobs newer
     WHERE newer.tenant_id = p_tenant AND newer.memory_id = p_memory AND newer.id <> p_job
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
DECLARE m_found boolean := false;
DECLARE m_revoked boolean := false;
DECLARE cur_epoch bigint;
DECLARE cur_inc bigint;
DECLARE newer_exists boolean;
DECLARE proj_ok boolean := false;
DECLARE src_ok boolean := false;
DECLARE consent_ok boolean := false;
DECLARE emb_recipient text;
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
  m_found := FOUND;
  IF m_found THEN
    m_revoked := (m.revoked_at IS NOT NULL);
    SELECT EXISTS (
      SELECT 1 FROM agent.context_artifacts pa
       WHERE pa.tenant_id = p_tenant AND pa.owner_user_id = j.owner_user_id AND pa.task_id = j.task_id
         AND pa.id = m.projection_artifact_id AND pa.kind = 'raw'
         AND pa.revoked_at IS NULL AND pa.expires_at > clock_timestamp()
    ) INTO proj_ok;
    IF m.source_artifact_id IS NULL THEN
      src_ok := true;
    ELSE
      SELECT EXISTS (
        SELECT 1 FROM agent.context_artifacts sa
         WHERE sa.tenant_id = p_tenant AND sa.owner_user_id = j.owner_user_id AND sa.task_id = j.task_id
           AND sa.id = m.source_artifact_id
           AND sa.revoked_at IS NULL AND sa.expires_at > clock_timestamp()
      ) INTO src_ok;
    END IF;
    emb_recipient := split_part(j.embedding_model_version, ':', 1);
    IF emb_recipient IN ('fake', 'local') THEN
      consent_ok := true;
    ELSE
      SELECT EXISTS (
        SELECT 1 FROM agent.memory_consents mc
         WHERE mc.tenant_id = p_tenant AND mc.owner_user_id = j.owner_user_id
           AND mc.recipient = emb_recipient
           AND mc.revoked_at IS NULL
      ) INTO consent_ok;
    END IF;
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM agent.memory_index_jobs newer
     WHERE newer.tenant_id = p_tenant AND newer.memory_id = j.memory_id AND newer.id <> j.id
       AND (newer.target_revision > j.target_revision
            OR (newer.target_revision = j.target_revision AND newer.job_kind = 'delete')
            OR newer.target_source_epoch > j.target_source_epoch)
  ) INTO newer_exists;
  IF NOT m_found OR m_revoked OR m.expires_at <= clock_timestamp()
     OR m.revision <> j.target_revision
     OR cur_inc IS NULL OR cur_inc <> j.restore_incarnation
     OR cur_epoch IS NULL OR cur_epoch < j.target_source_epoch
     OR newer_exists
     OR NOT proj_ok OR NOT src_ok OR NOT consent_ok
     OR NOT agent.memory_restore_ready(p_tenant, j.owner_user_id, j.task_id)
     OR NOT agent.scope_active(p_tenant, j.owner_user_id, m.workspace_id) THEN
    DELETE FROM agent.memory_semantic_vectors v
     WHERE v.tenant_id = p_tenant AND v.memory_id = j.memory_id
       AND (m_revoked OR NOT m_found OR NOT consent_ok OR NOT src_ok OR NOT proj_ok OR v.revision <= j.target_revision);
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


-- === 0049_ntlint_channel.up.sql ===
-- This is a replay fence, not a disclosure approval or permission to send.
ALTER TABLE agent.execution_source_sessions
  ADD COLUMN ntlint_channel_consumed_at timestamptz;

CREATE FUNCTION agent.ntlint_consume_source_channel(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_task uuid, p_run uuid,
  p_goal bigint, p_lease bigint, p_worker text, p_restore bigint,
  p_execution uuid, p_binding text, p_session uuid
) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  -- Reuse the canonical lock order and current Run, attempt and snapshot checks.
  PERFORM agent.execution_check_running(p_tenant,p_owner,p_workspace,p_task,p_run,p_goal,p_lease,p_worker,
                                        p_restore,p_execution,p_binding);
  UPDATE agent.execution_source_sessions
     SET ntlint_channel_consumed_at=clock_timestamp()
   WHERE tenant_id=p_tenant AND execution_id=p_execution AND session_id=p_session
     AND expires_at > clock_timestamp() AND ntlint_channel_consumed_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NTLINT_CHANNEL_UNAVAILABLE' USING ERRCODE='insufficient_privilege';
  END IF;
END $$;
REVOKE ALL ON FUNCTION agent.ntlint_consume_source_channel(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.ntlint_consume_source_channel(uuid,uuid,uuid,uuid,uuid,bigint,bigint,text,bigint,uuid,text,uuid) TO aiagent_tool_gateway;


-- === 0050_ntlint_dry_run_history.up.sql ===
-- Keep a small, sanitized result index after the Run lease ends. Receipt bodies
-- and source remain in their existing stores and remain subject to lease checks.
CREATE TABLE agent.ntlint_dry_run_history (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  project_id text NOT NULL,
  cycle_id text NOT NULL,
  run_id uuid NOT NULL,
  snapshot_id uuid NOT NULL,
  manifest_sha256 char(64) NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  recipe_id uuid NOT NULL,
  execution_id uuid NOT NULL,
  receipt_id uuid NOT NULL,
  body_sha256 char(64) NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  arm text NOT NULL CHECK (arm IN ('bare','file')),
  paths_json jsonb NOT NULL CHECK (jsonb_typeof(paths_json) = 'array' AND jsonb_array_length(paths_json) BETWEEN 1 AND 55),
  status text NOT NULL CHECK (status IN ('ESTIMATED','NO_TESTS')),
  test_count integer NOT NULL CHECK (test_count BETWEEN 0 AND 10000000),
  file_count integer NOT NULL CHECK (file_count BETWEEN 1 AND 55),
  question_count integer NOT NULL CHECK (question_count BETWEEN 0 AND 10000000),
  estimated_input_tokens bigint NOT NULL CHECK (estimated_input_tokens BETWEEN 0 AND 10000000),
  displayed_usd text NOT NULL CHECK (displayed_usd ~ '^[0-9]{1,8}[.][0-9]{4}$'),
  displayed_usd_per_million text NOT NULL CHECK (displayed_usd_per_million ~ '^[0-9]{1,8}([.][0-9]{1,8})?$'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, execution_id),
  UNIQUE (tenant_id, receipt_id),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES agent.dev_projects(tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES agent.dev_cycles(tenant_id, id),
  FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id, snapshot_id)
    REFERENCES agent.workspace_snapshot_attestations(tenant_id, workspace_id, id),
  FOREIGN KEY (tenant_id, recipe_id) REFERENCES agent.execution_recipe_approvals(tenant_id, id),
  FOREIGN KEY (tenant_id, execution_id) REFERENCES agent.execution_instances(tenant_id, id),
  FOREIGN KEY (tenant_id, receipt_id) REFERENCES agent.execution_command_receipts(tenant_id, receipt_id),
  CHECK (file_count = jsonb_array_length(paths_json))
);

CREATE INDEX ntlint_dry_run_history_scope
  ON agent.ntlint_dry_run_history (tenant_id, owner_user_id, workspace_id, project_id, cycle_id, created_at DESC);

ALTER TABLE agent.ntlint_dry_run_history ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.ntlint_dry_run_history FROM PUBLIC;

CREATE FUNCTION agent.ntlint_dry_run_history_record(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_project text, p_cycle text,
  p_snapshot uuid, p_manifest char(64), p_commit text, p_recipe uuid,
  p_execution uuid, p_receipt uuid, p_body_sha char(64), p_arm text, p_paths jsonb,
  p_status text, p_tests integer, p_files integer, p_questions integer,
  p_tokens bigint, p_usd text, p_rate text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE distinct_paths bigint;
BEGIN
  IF p_tenant IS NULL OR p_owner IS NULL OR p_workspace IS NULL OR p_project IS NULL OR p_cycle IS NULL
     OR p_snapshot IS NULL OR p_manifest IS NULL OR p_commit IS NULL OR p_recipe IS NULL
     OR p_execution IS NULL OR p_receipt IS NULL OR p_body_sha IS NULL OR p_arm IS NULL
     OR p_paths IS NULL OR p_status IS NULL OR p_tests IS NULL OR p_files IS NULL
     OR p_questions IS NULL OR p_tokens IS NULL OR p_usd IS NULL OR p_rate IS NULL
     OR NOT agent.scope_active(p_tenant, p_owner, p_workspace)
     OR p_arm NOT IN ('bare','file') OR p_status NOT IN ('ESTIMATED','NO_TESTS')
     OR p_manifest !~ '^[0-9a-f]{64}$' OR p_body_sha !~ '^[0-9a-f]{64}$'
     OR p_commit !~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
     OR jsonb_typeof(p_paths) <> 'array' OR jsonb_array_length(p_paths) NOT BETWEEN 1 AND 55
     OR p_tests NOT BETWEEN 0 AND 10000000 OR p_files NOT BETWEEN 1 AND 55
     OR p_questions NOT BETWEEN 0 AND 10000000 OR p_tokens NOT BETWEEN 0 AND 10000000
     OR p_usd !~ '^[0-9]{1,8}[.][0-9]{4}$'
     OR p_rate !~ '^[0-9]{1,8}([.][0-9]{1,8})?$'
  THEN RAISE EXCEPTION 'NTLINT_HISTORY_INVALID' USING ERRCODE='check_violation'; END IF;

  SELECT count(DISTINCT value #>> '{}') INTO distinct_paths
    FROM jsonb_array_elements(p_paths) AS x(value)
   WHERE jsonb_typeof(value) = 'string';
  IF distinct_paths <> jsonb_array_length(p_paths) OR p_files <> jsonb_array_length(p_paths) THEN
    RAISE EXCEPTION 'NTLINT_HISTORY_INVALID' USING ERRCODE='check_violation';
  END IF;

  -- The signed receipt and completed canonical execution must still be present
  -- when the summary is written. Current snapshot and operator recipe are
  -- checked here as well as by the trusted Python adapter.
  IF NOT EXISTS (
    SELECT 1
      FROM agent.dev_cycles cy
      JOIN agent.dev_projects p ON p.tenant_id=cy.tenant_id AND p.id=cy.project_id
      JOIN agent.workspace_snapshot_heads sh ON sh.tenant_id=cy.tenant_id AND sh.workspace_id=cy.workspace_id
      JOIN agent.workspace_snapshot_attestations s
        ON s.tenant_id=sh.tenant_id AND s.workspace_id=sh.workspace_id AND s.id=sh.snapshot_id
      JOIN agent.repository_bindings b ON b.tenant_id=s.tenant_id AND b.id=s.binding_id
      JOIN agent.execution_instances e ON e.tenant_id=cy.tenant_id AND e.id=p_execution
      JOIN agent.execution_command_receipts r
        ON r.tenant_id=e.tenant_id AND r.execution_id=e.id AND r.receipt_id=p_receipt
      JOIN agent.execution_recipe_approvals a
        ON a.tenant_id=e.tenant_id AND a.id=e.recipe_id
      JOIN agent.tool_intents i ON i.tenant_id=e.tenant_id AND i.id=e.tool_intent_id
     WHERE cy.tenant_id=p_tenant AND cy.id=p_cycle AND cy.owner_user_id=p_owner
       AND cy.workspace_id=p_workspace AND cy.project_id=p_project AND cy.run_id=e.run_id
       AND cy.task_id=e.task_id AND cy.phase IN ('COMMITTED','REVIEWING','CODE_READY')
       AND cy.cycle_json #>> '{commit,commit_sha}'=p_commit
       AND p.status='ACTIVE' AND p.owner_user_id=p_owner AND p.workspace_id=p_workspace
       AND sh.snapshot_id=p_snapshot AND s.owner_user_id=p_owner AND s.manifest_sha256=p_manifest
       AND s.commit_sha=p_commit AND b.active AND b.owner_user_id=p_owner
       AND b.generation=s.binding_generation AND b.workspace_revision=s.workspace_revision
       AND b.approved_commit=s.commit_sha
       AND e.owner_user_id=p_owner AND e.workspace_id=p_workspace AND e.snapshot_id=p_snapshot
       AND e.recipe_id=p_recipe AND e.state IN ('FINISHED','PUBLISHED')
       AND r.kind='static-check' AND r.test_id IS NULL AND r.body_sha256=p_body_sha
       AND a.cycle_id=p_cycle AND a.active AND a.kind='static-check' AND a.test_id IS NULL
       AND i.status_code='CONFIRMED'
  ) THEN RAISE EXCEPTION 'NTLINT_HISTORY_SCOPE_UNAVAILABLE' USING ERRCODE='insufficient_privilege'; END IF;

  INSERT INTO agent.ntlint_dry_run_history (
    tenant_id,owner_user_id,workspace_id,project_id,cycle_id,run_id,snapshot_id,manifest_sha256,
    commit_sha,recipe_id,execution_id,receipt_id,body_sha256,arm,paths_json,status,test_count,
    file_count,question_count,estimated_input_tokens,displayed_usd,displayed_usd_per_million
  )
  VALUES (
    p_tenant,p_owner,p_workspace,p_project,p_cycle,
    (SELECT run_id FROM agent.execution_instances WHERE tenant_id=p_tenant AND id=p_execution),
    p_snapshot,p_manifest,p_commit,p_recipe,p_execution,p_receipt,p_body_sha,p_arm,p_paths,p_status,
    p_tests,p_files,p_questions,p_tokens,p_usd,p_rate
  ) ON CONFLICT (tenant_id,execution_id) DO NOTHING;
END $$;

REVOKE ALL ON FUNCTION agent.ntlint_dry_run_history_record(
  uuid,uuid,uuid,text,text,uuid,char,text,uuid,uuid,uuid,char,text,jsonb,text,integer,integer,integer,bigint,text,text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.ntlint_dry_run_history_record(
  uuid,uuid,uuid,text,text,uuid,char,text,uuid,uuid,uuid,char,text,jsonb,text,integer,integer,integer,bigint,text,text
) TO aiagent_tool_gateway;

CREATE FUNCTION agent.ntlint_dry_run_history_list(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_project text, p_cycle text,
  p_snapshot uuid, p_manifest char(64), p_commit text
) RETURNS TABLE (
  status text, commit_sha text, paths_json jsonb, execution_id uuid, receipt_id uuid,
  tests integer, files integer, questions integer, estimated_input_tokens bigint,
  displayed_usd text, displayed_usd_per_million text, created_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT h.status,h.commit_sha,h.paths_json,h.execution_id,h.receipt_id,h.test_count,h.file_count,
         h.question_count,h.estimated_input_tokens,h.displayed_usd,h.displayed_usd_per_million,
         to_char(h.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    FROM agent.ntlint_dry_run_history h
    JOIN agent.dev_cycles cy ON cy.tenant_id=h.tenant_id AND cy.id=h.cycle_id
    JOIN agent.dev_projects p ON p.tenant_id=cy.tenant_id AND p.id=cy.project_id
    JOIN agent.workspace_snapshot_heads sh ON sh.tenant_id=h.tenant_id AND sh.workspace_id=h.workspace_id
    JOIN agent.workspace_snapshot_attestations s
      ON s.tenant_id=sh.tenant_id AND s.workspace_id=sh.workspace_id AND s.id=sh.snapshot_id
    JOIN agent.repository_bindings b ON b.tenant_id=s.tenant_id AND b.id=s.binding_id
    JOIN agent.execution_instances e ON e.tenant_id=h.tenant_id AND e.id=h.execution_id
    JOIN agent.execution_command_receipts r
      ON r.tenant_id=e.tenant_id AND r.execution_id=e.id AND r.receipt_id=h.receipt_id
    JOIN agent.execution_recipe_approvals a ON a.tenant_id=e.tenant_id AND a.id=e.recipe_id
   WHERE agent.scope_active(p_tenant,p_owner,p_workspace)
     AND h.tenant_id=p_tenant AND h.owner_user_id=p_owner AND h.workspace_id=p_workspace
     AND h.project_id=p_project AND h.cycle_id=p_cycle AND h.snapshot_id=p_snapshot
     AND h.manifest_sha256=p_manifest AND h.commit_sha=p_commit
     AND cy.owner_user_id=p_owner AND cy.workspace_id=p_workspace AND cy.project_id=p_project
     AND cy.phase IN ('COMMITTED','REVIEWING','CODE_READY') AND cy.cycle_json #>> '{commit,commit_sha}'=p_commit
     AND p.status='ACTIVE' AND p.owner_user_id=p_owner AND p.workspace_id=p_workspace
     AND sh.snapshot_id=p_snapshot AND s.owner_user_id=p_owner AND s.manifest_sha256=p_manifest
     AND s.commit_sha=p_commit AND b.active AND b.owner_user_id=p_owner
     AND b.generation=s.binding_generation AND b.workspace_revision=s.workspace_revision AND b.approved_commit=s.commit_sha
     AND e.owner_user_id=p_owner AND e.workspace_id=p_workspace AND e.run_id=h.run_id
     AND e.snapshot_id=p_snapshot AND e.recipe_id=h.recipe_id AND e.state IN ('FINISHED','PUBLISHED')
     AND r.body_sha256=h.body_sha256 AND r.kind='static-check' AND r.test_id IS NULL
     AND a.cycle_id=p_cycle AND a.active AND a.kind='static-check' AND a.test_id IS NULL
   ORDER BY h.created_at DESC LIMIT 50
$$;

REVOKE ALL ON FUNCTION agent.ntlint_dry_run_history_list(uuid,uuid,uuid,text,text,uuid,char,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.ntlint_dry_run_history_list(uuid,uuid,uuid,text,text,uuid,char,text)
  TO aiagent_tool_gateway;


-- === 0051_ntlint_recipe_scope_metadata.up.sql ===
-- Retain only the already operator-approved dry-run path list and arm so the
-- Development UI can present a selectable, preapproved recipe. These fields
-- never authorize execution; callers must recompute the normal
-- request/template/recipe digests.
ALTER TABLE agent.execution_recipe_approvals
  ADD COLUMN ntlint_paths_json jsonb,
  ADD COLUMN ntlint_arm text,
  ADD CONSTRAINT execution_recipe_ntlint_metadata CHECK (
    (ntlint_paths_json IS NULL) = (ntlint_arm IS NULL)
    AND (
      ntlint_paths_json IS NULL
      OR CASE
        WHEN kind <> 'static-check' OR test_id IS NOT NULL OR ntlint_arm NOT IN ('bare','file') THEN false
        WHEN jsonb_typeof(ntlint_paths_json) <> 'array' THEN false
        ELSE jsonb_array_length(ntlint_paths_json) BETWEEN 1 AND 55
      END
    )
  );

CREATE OR REPLACE FUNCTION agent.execution_recipe_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF ROW(NEW.tenant_id, NEW.id, NEW.cycle_id, NEW.goal_revision, NEW.plan_sha256, NEW.plan_json, NEW.kind, NEW.test_id,
         NEW.request_sha256, NEW.template_sha256, NEW.recipe_sha256, NEW.toolchain_sha256, NEW.image_digest, NEW.approval_ref,
         NEW.ntlint_paths_json, NEW.ntlint_arm, NEW.created_at)
     IS DISTINCT FROM
     ROW(OLD.tenant_id, OLD.id, OLD.cycle_id, OLD.goal_revision, OLD.plan_sha256, OLD.plan_json, OLD.kind, OLD.test_id,
         OLD.request_sha256, OLD.template_sha256, OLD.recipe_sha256, OLD.toolchain_sha256, OLD.image_digest, OLD.approval_ref,
         OLD.ntlint_paths_json, OLD.ntlint_arm, OLD.created_at)
     OR (NOT OLD.active AND NEW.active)
  THEN
    RAISE EXCEPTION 'INVALID_RECIPE_UPDATE' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;


-- === 0052_ntlint_dry_run_history_get.up.sql ===
-- Replay lookup is keyed by its canonical execution, independent of the
-- newest-50 display page. It uses the same scope and revocation joins.
CREATE FUNCTION agent.ntlint_dry_run_history_get(
  p_tenant uuid, p_owner uuid, p_workspace uuid, p_project text, p_cycle text,
  p_snapshot uuid, p_manifest char(64), p_commit text, p_execution uuid
) RETURNS TABLE (
  status text, commit_sha text, paths_json jsonb, execution_id uuid, receipt_id uuid,
  tests integer, files integer, questions integer, estimated_input_tokens bigint,
  displayed_usd text, displayed_usd_per_million text, created_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT h.status,h.commit_sha,h.paths_json,h.execution_id,h.receipt_id,h.test_count,h.file_count,
         h.question_count,h.estimated_input_tokens,h.displayed_usd,h.displayed_usd_per_million,
         to_char(h.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    FROM agent.ntlint_dry_run_history h
    JOIN agent.dev_cycles cy ON cy.tenant_id=h.tenant_id AND cy.id=h.cycle_id
    JOIN agent.dev_projects p ON p.tenant_id=cy.tenant_id AND p.id=cy.project_id
    JOIN agent.workspace_snapshot_heads sh ON sh.tenant_id=h.tenant_id AND sh.workspace_id=h.workspace_id
    JOIN agent.workspace_snapshot_attestations s
      ON s.tenant_id=sh.tenant_id AND s.workspace_id=sh.workspace_id AND s.id=sh.snapshot_id
    JOIN agent.repository_bindings b ON b.tenant_id=s.tenant_id AND b.id=s.binding_id
    JOIN agent.execution_instances e ON e.tenant_id=h.tenant_id AND e.id=h.execution_id
    JOIN agent.execution_command_receipts r
      ON r.tenant_id=e.tenant_id AND r.execution_id=e.id AND r.receipt_id=h.receipt_id
    JOIN agent.execution_recipe_approvals a ON a.tenant_id=e.tenant_id AND a.id=e.recipe_id
   WHERE agent.scope_active(p_tenant,p_owner,p_workspace)
     AND h.tenant_id=p_tenant AND h.owner_user_id=p_owner AND h.workspace_id=p_workspace
     AND h.project_id=p_project AND h.cycle_id=p_cycle AND h.snapshot_id=p_snapshot
     AND h.manifest_sha256=p_manifest AND h.commit_sha=p_commit AND h.execution_id=p_execution
     AND cy.owner_user_id=p_owner AND cy.workspace_id=p_workspace AND cy.project_id=p_project
     AND cy.phase IN ('COMMITTED','REVIEWING','CODE_READY') AND cy.cycle_json #>> '{commit,commit_sha}'=p_commit
     AND p.status='ACTIVE' AND p.owner_user_id=p_owner AND p.workspace_id=p_workspace
     AND sh.snapshot_id=p_snapshot AND s.owner_user_id=p_owner AND s.manifest_sha256=p_manifest
     AND s.commit_sha=p_commit AND b.active AND b.owner_user_id=p_owner
     AND b.generation=s.binding_generation AND b.workspace_revision=s.workspace_revision AND b.approved_commit=s.commit_sha
     AND e.owner_user_id=p_owner AND e.workspace_id=p_workspace AND e.run_id=h.run_id
     AND e.snapshot_id=p_snapshot AND e.recipe_id=h.recipe_id AND e.state IN ('FINISHED','PUBLISHED')
     AND r.body_sha256=h.body_sha256 AND r.kind='static-check' AND r.test_id IS NULL
     AND a.cycle_id=p_cycle AND a.active AND a.kind='static-check' AND a.test_id IS NULL
   LIMIT 1
$$;

REVOKE ALL ON FUNCTION agent.ntlint_dry_run_history_get(uuid,uuid,uuid,text,text,uuid,char,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.ntlint_dry_run_history_get(uuid,uuid,uuid,text,text,uuid,char,text,uuid)
  TO aiagent_tool_gateway;


-- === 0053_backend_completion_durable.up.sql ===
-- 0053_backend_completion_durable: Durable PostgreSQL storage for Feedback Learning (BE-08),
-- Persistent Goals + Atomic Leases/Fencing (BE-16/17), Event Deduplication (BE-20), and
-- Notification Intelligence Digest Queue (BE-21) with tenant RLS and least-privilege grants.

CREATE TABLE agent.feedback_learning_entries (
  tenant_id uuid NOT NULL,
  entry_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  scope text NOT NULL CHECK (scope IN ('task', 'watch', 'project', 'workspace', 'user')),
  scope_id text NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 256),
  entry_key text NOT NULL CHECK (length(entry_key) BETWEEN 1 AND 128),
  version integer NOT NULL CHECK (version >= 1),
  intent text NOT NULL CHECK (intent IN ('preference', 'correction', 'rating', 'exclusion')),
  value_json jsonb,
  content_hash text NOT NULL DEFAULT '',
  active boolean NOT NULL DEFAULT true,
  prior_version integer,
  source_task_id text,
  evidence_id text,
  reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, scope, scope_id, entry_key, version)
);

CREATE INDEX feedback_learning_latest_idx
  ON agent.feedback_learning_entries (tenant_id, scope, scope_id, entry_key, version DESC);

CREATE TABLE agent.persistent_goals (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  objective text NOT NULL CHECK (length(objective) BETWEEN 1 AND 4000),
  constraints_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  budget_micro_usd bigint NOT NULL CHECK (budget_micro_usd >= 0),
  reserved_micro_usd bigint NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
  spent_micro_usd bigint NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
  progress double precision NOT NULL DEFAULT 0.0 CHECK (progress >= 0.0 AND progress <= 1.0),
  revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'paused', 'sleeping_budget', 'completed', 'cancelled')),
  active_task_id text,
  last_state_fingerprint text NOT NULL DEFAULT '',
  lease_owner text,
  lease_token bigint NOT NULL DEFAULT 0 CHECK (lease_token >= 0),
  lease_expires_at timestamptz,
  next_eval_at timestamptz NOT NULL DEFAULT now(),
  deadline_at timestamptz,
  priority integer NOT NULL DEFAULT 50,
  completed_cycles integer NOT NULL DEFAULT 0 CHECK (completed_cycles >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE INDEX persistent_goals_due_idx
  ON agent.persistent_goals (state, next_eval_at, priority DESC);

CREATE TABLE agent.persistent_goal_events (
  tenant_id uuid NOT NULL,
  goal_id uuid NOT NULL,
  logical_event_key text NOT NULL CHECK (length(logical_event_key) BETWEEN 1 AND 256),
  task_id text NOT NULL,
  dispatched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, goal_id, logical_event_key),
  FOREIGN KEY (tenant_id, goal_id) REFERENCES agent.persistent_goals (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE agent.notification_digest_queue (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  destination_id text NOT NULL CHECK (length(destination_id) BETWEEN 1 AND 256),
  dedup_key text NOT NULL CHECK (length(dedup_key) BETWEEN 1 AND 256),
  intent text NOT NULL CHECK (intent IN ('required_alert', 'action_approval', 'opportunity', 'digest_update', 'low_priority')),
  title text NOT NULL,
  body text NOT NULL,
  user_required boolean NOT NULL DEFAULT false,
  action text NOT NULL CHECK (action IN ('deliver_now', 'defer_digest', 'suppress')),
  priority integer NOT NULL DEFAULT 50,
  suppression_reason text,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  flushed_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, destination_id, dedup_key)
);

GRANT SELECT, INSERT ON agent.feedback_learning_entries TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.persistent_goals TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT ON agent.persistent_goal_events TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.notification_digest_queue TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT ON agent.feedback_learning_entries, agent.persistent_goals, agent.persistent_goal_events,
  agent.notification_digest_queue TO aiagent_ops;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'feedback_learning_entries',
    'persistent_goals',
    'persistent_goal_events',
    'notification_digest_queue'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_runtime, aiagent_model_gateway,
      aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;


-- === 0054_r2_authority_and_settlement.up.sql ===
-- 0054_r2_authority_and_settlement: Idempotent goal settlements (R2-04), durable Telegram
-- pairing/challenges/replay defense (R2-3), and strict tenant/owner/workspace constraints (R2-03).

CREATE TABLE agent.persistent_goal_settlements (
  tenant_id uuid NOT NULL,
  goal_id uuid NOT NULL,
  settlement_key text NOT NULL CHECK (length(settlement_key) BETWEEN 1 AND 256),
  task_id text NOT NULL,
  lease_token bigint NOT NULL CHECK (lease_token >= 1),
  released_reservation_micro_usd bigint NOT NULL DEFAULT 0 CHECK (released_reservation_micro_usd >= 0),
  actual_spend_micro_usd bigint NOT NULL DEFAULT 0 CHECK (actual_spend_micro_usd >= 0),
  settled_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, goal_id, settlement_key),
  FOREIGN KEY (tenant_id, goal_id) REFERENCES agent.persistent_goals (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE agent.telegram_pairing_challenges (
  tenant_id uuid NOT NULL,
  nonce text NOT NULL CHECK (length(nonce) BETWEEN 8 AND 128),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, nonce)
);

CREATE TABLE agent.telegram_pairings (
  tenant_id uuid NOT NULL,
  chat_id bigint NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  active boolean NOT NULL DEFAULT true,
  paired_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, chat_id)
);

CREATE TABLE agent.telegram_seen_updates (
  tenant_id uuid NOT NULL,
  chat_id bigint NOT NULL,
  update_id bigint NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, chat_id, update_id)
);

GRANT SELECT, INSERT ON agent.persistent_goal_settlements TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.telegram_pairing_challenges, agent.telegram_pairings TO aiagent_api, aiagent_runtime;
GRANT SELECT, INSERT ON agent.telegram_seen_updates TO aiagent_api, aiagent_runtime;
GRANT SELECT ON agent.persistent_goal_settlements, agent.telegram_pairing_challenges,
  agent.telegram_pairings, agent.telegram_seen_updates TO aiagent_ops;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'persistent_goal_settlements',
    'telegram_pairing_challenges',
    'telegram_pairings',
    'telegram_seen_updates'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_runtime, aiagent_model_gateway,
      aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;


-- === 0055_r4_goal_kinds_and_cost_fn.up.sql ===
-- 0055_r4_goal_kinds_and_cost_fn: Goal kinds (preventing fixed-cycle completion of continuous goals),
-- durable pending settlements for crash reconciliation (R4-6), narrow SECURITY DEFINER verified spend
-- reader over agent.cost_usage_records, and canonical memory consent check (R4-2).

ALTER TABLE agent.persistent_goals
  ADD COLUMN IF NOT EXISTS goal_kind text NOT NULL DEFAULT 'until_stopped'
    CHECK (goal_kind IN ('one_shot', 'continuous_monitor', 'periodic', 'deadline_bound', 'until_stopped')),
  ADD COLUMN IF NOT EXISTS target_cycles integer CHECK (target_cycles IS NULL OR target_cycles >= 1);

CREATE TABLE agent.persistent_goal_pending_settlements (
  tenant_id uuid NOT NULL,
  goal_id uuid NOT NULL,
  run_id uuid NOT NULL,
  task_id text NOT NULL,
  terminal_status text NOT NULL,
  error_reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  settled_at timestamptz,
  PRIMARY KEY (tenant_id, goal_id, run_id),
  FOREIGN KEY (tenant_id, goal_id) REFERENCES agent.persistent_goals (tenant_id, id) ON DELETE CASCADE
);

GRANT SELECT, INSERT, UPDATE ON agent.persistent_goal_pending_settlements TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT ON agent.persistent_goal_pending_settlements TO aiagent_ops;

ALTER TABLE agent.persistent_goal_pending_settlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.persistent_goal_pending_settlements FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.persistent_goal_pending_settlements TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.persistent_goal_pending_settlements TO aiagent_runtime, aiagent_model_gateway,
  aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true);

-- Narrow SECURITY DEFINER function: returns verified spend from canonical agent.cost_usage_records
-- without widening table-level SELECT grants on cost_usage_records.
CREATE FUNCTION agent.verified_run_spend_micro_usd(p_tenant uuid, p_run uuid)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT COALESCE(SUM(estimated_cost_micro_usd), 0)::bigint
    FROM agent.cost_usage_records
   WHERE tenant_id = p_tenant
     AND run_id = p_run
     AND usage_kind IN ('MEASURED', 'ESTIMATED')
     AND estimated_cost_micro_usd IS NOT NULL
$$;
REVOKE ALL ON FUNCTION agent.verified_run_spend_micro_usd(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.verified_run_spend_micro_usd(uuid, uuid)
  TO aiagent_runtime, aiagent_relay, aiagent_ops;

-- Narrow SECURITY DEFINER function: checks canonical agent.memory_consents on server side (R4-2)
-- so API/Runtime never trust client-supplied consent_granted booleans.
CREATE FUNCTION agent.memory_consent_granted(p_tenant uuid, p_owner uuid, p_recipient text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT EXISTS (
    SELECT 1
      FROM agent.memory_consents
     WHERE tenant_id = p_tenant
       AND owner_user_id = p_owner
       AND recipient = p_recipient
       AND revoked_at IS NULL
  )
$$;
REVOKE ALL ON FUNCTION agent.memory_consent_granted(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_consent_granted(uuid, uuid, text)
  TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;


-- === 0056_r5_unknown_usage_guard.up.sql ===
-- 0056_r5_unknown_usage_guard: Narrow SECURITY DEFINER function to detect UNKNOWN cost usage
-- for a run so persistent goal settlement never finalizes UNKNOWN usage as 0 spend (R5-4).

CREATE FUNCTION agent.run_has_unknown_usage(p_tenant uuid, p_run uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT EXISTS (
    SELECT 1
      FROM agent.cost_usage_records
     WHERE tenant_id = p_tenant
       AND run_id = p_run
       AND (usage_kind = 'UNKNOWN' OR estimated_cost_micro_usd IS NULL)
  )
$$;
REVOKE ALL ON FUNCTION agent.run_has_unknown_usage(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.run_has_unknown_usage(uuid, uuid)
  TO aiagent_runtime, aiagent_relay, aiagent_ops;


-- === 0057_r6_residual_closure.up.sql ===
-- 0057_r6_residual_closure:
-- R6-A (A-02): Durable bounded queue 'memory_extract' for post-task automatic Mem0 extraction.
-- R6-B (B-01/B-02/B-03): Per-run max_cost_micro_usd budget cap, atomic goal reservation & revision
-- binding, stuck-pending escalation metadata, periodic/criteria goal columns, and 5-state
-- SECURITY DEFINER cost settlement summary (VERIFIED/ESTIMATED/UNKNOWN/PENDING/ZERO_COST).

INSERT INTO queue.queues (
  name, visibility_ms, max_attempts, base_backoff_ms, max_backoff_ms,
  per_tenant_active_limit, global_active_limit
) VALUES (
  'memory_extract', 60000, 3, 2000, 30000, 2, 8
) ON CONFLICT (name) DO NOTHING;

ALTER TABLE agent.runs
  ADD COLUMN IF NOT EXISTS max_cost_micro_usd bigint
    CHECK (max_cost_micro_usd IS NULL OR max_cost_micro_usd >= 0);

ALTER TABLE agent.persistent_goals
  ADD COLUMN IF NOT EXISTS active_reservation_id uuid,
  ADD COLUMN IF NOT EXISTS active_reservation_micro_usd bigint NOT NULL DEFAULT 0
    CHECK (active_reservation_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS active_goal_revision integer
    CHECK (active_goal_revision IS NULL OR active_goal_revision >= 1),
  ADD COLUMN IF NOT EXISTS eval_interval_seconds integer
    CHECK (eval_interval_seconds IS NULL OR eval_interval_seconds >= 10),
  ADD COLUMN IF NOT EXISTS cron_expr text
    CHECK (cron_expr IS NULL OR length(cron_expr) BETWEEN 9 AND 128),
  ADD COLUMN IF NOT EXISTS achievement_criteria_json jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(achievement_criteria_json) = 'array');

ALTER TABLE agent.persistent_goal_settlements
  ADD COLUMN IF NOT EXISTS reservation_id uuid,
  ADD COLUMN IF NOT EXISTS settlement_status text NOT NULL DEFAULT 'VERIFIED'
    CHECK (settlement_status IN ('VERIFIED', 'ESTIMATED', 'UNKNOWN', 'PENDING', 'ZERO_COST'));

ALTER TABLE agent.persistent_goal_pending_settlements
  ADD COLUMN IF NOT EXISTS attempt_count integer NOT NULL DEFAULT 0
    CHECK (attempt_count >= 0),
  ADD COLUMN IF NOT EXISTS last_attempt_at timestamptz,
  ADD COLUMN IF NOT EXISTS next_retry_at timestamptz,
  ADD COLUMN IF NOT EXISTS escalated_at timestamptz;

CREATE INDEX IF NOT EXISTS persistent_goal_pending_due_idx
  ON agent.persistent_goal_pending_settlements (next_retry_at, created_at)
  WHERE settled_at IS NULL;

CREATE FUNCTION agent.run_cost_settlement_summary(p_tenant uuid, p_run uuid)
RETURNS TABLE (
  settlement_status text,
  spend_micro_usd bigint,
  attempt_count bigint,
  usage_count bigint
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  WITH attempts AS (
    SELECT id, status_code, provider_attempts
      FROM agent.model_attempts
     WHERE tenant_id = p_tenant
       AND run_id = p_run
       AND admitted = true
       AND cached = false
  ),
  usage_rows AS (
    SELECT usage_key, usage_kind, estimated_cost_micro_usd
      FROM agent.cost_usage_records
     WHERE tenant_id = p_tenant
       AND run_id = p_run
  ),
  agg AS (
    SELECT
      (SELECT COUNT(*) FROM attempts)::bigint AS a_cnt,
      (SELECT COUNT(*) FROM usage_rows)::bigint AS u_cnt,
      EXISTS (
        SELECT 1 FROM usage_rows
         WHERE usage_kind = 'UNKNOWN' OR estimated_cost_micro_usd IS NULL
      ) AS has_unknown,
      EXISTS (
        SELECT 1 FROM attempts a
         WHERE a.status_code IN ('RESERVED', 'STREAMING')
            OR (
              a.status_code IN ('COMPLETED', 'FAILED')
              AND a.provider_attempts > 0
              AND NOT EXISTS (
                SELECT 1 FROM usage_rows u
                 WHERE u.usage_key = 'model:' || a.id::text
              )
            )
      ) AS has_pending,
      EXISTS (
        SELECT 1 FROM usage_rows WHERE usage_kind = 'ESTIMATED'
      ) AS has_estimated,
      COALESCE((
        SELECT SUM(estimated_cost_micro_usd)
          FROM usage_rows
         WHERE usage_kind IN ('MEASURED', 'ESTIMATED')
           AND estimated_cost_micro_usd IS NOT NULL
      ), 0)::bigint AS total_spend
  )
  SELECT
    CASE
      WHEN has_unknown THEN 'UNKNOWN'
      WHEN has_pending THEN 'PENDING'
      WHEN u_cnt = 0 AND a_cnt = 0 THEN 'ZERO_COST'
      WHEN u_cnt = 0 THEN 'ZERO_COST'
      WHEN has_estimated THEN 'ESTIMATED'
      ELSE 'VERIFIED'
    END AS settlement_status,
    total_spend AS spend_micro_usd,
    a_cnt AS attempt_count,
    u_cnt AS usage_count
  FROM agg;
$$;

REVOKE ALL ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid)
  TO aiagent_runtime, aiagent_relay, aiagent_ops;

ALTER TABLE agent.outbox_messages DROP CONSTRAINT IF EXISTS outbox_messages_topic_check;
ALTER TABLE agent.outbox_messages
  ADD CONSTRAINT outbox_messages_topic_check
  CHECK (topic IN ('run', 'notification', 'sse', 'memory_extract'));


-- === 0058_r6_memory_and_c_closure.up.sql ===
-- 0058_r6_memory_and_c_closure:
-- R6-A (A-02): agent.memory_extract_fetch_run_source (finished-run extraction without claim forgery)
-- R6-A (A-04): agent.memory_semantic_candidates_owner (owner-scoped pgvector search with canonical re-authorization)
-- R6-C (C-02): agent.learned_browser_actions (durable PostgreSQL store for learned browser action macros)

CREATE FUNCTION agent.memory_extract_fetch_run_source(
  p_tenant uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid
) RETURNS TABLE (
  workspace_id uuid,
  goal_revision bigint,
  result_text text,
  consent_ok boolean,
  restore_incarnation bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE cur_inc bigint;
BEGIN
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  RETURN QUERY
    SELECT t.workspace_id,
           t.goal_revision,
           r.result_text,
           agent.memory_consent_granted(p_tenant, p_owner, 'managed_mem0') AS consent_ok,
           cur_inc AS restore_incarnation
      FROM agent.tasks t
      JOIN agent.runs r
        ON r.tenant_id = t.tenant_id AND r.task_id = t.id AND r.id = p_run
     WHERE t.tenant_id = p_tenant
       AND t.id = p_task
       AND t.owner_user_id = p_owner
       AND r.status_code = 'SUCCEEDED'
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id);
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_fetch_run_source(uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_fetch_run_source(uuid, uuid, uuid, uuid)
  TO aiagent_model_gateway, aiagent_runtime, aiagent_relay;

CREATE FUNCTION agent.memory_semantic_candidates_owner(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_model_version text,
  p_query_vector jsonb,
  p_limit integer DEFAULT 20,
  p_task uuid DEFAULT NULL
) RETURNS TABLE (
  memory_id uuid,
  task_id uuid,
  revision bigint,
  source_epoch bigint,
  embedding_model_version text,
  content_digest char(64),
  score double precision
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE bounded_limit integer := greatest(1, least(coalesce(p_limit, 20), 80));
DECLARE cur_inc bigint;
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'owner scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.pgvector_available() THEN
    RAISE EXCEPTION 'PGVECTOR_UNAVAILABLE' USING ERRCODE = 'feature_not_supported';
  END IF;
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  RETURN QUERY EXECUTE
    'SELECT v.memory_id, v.task_id, v.revision, v.source_epoch, v.embedding_model_version, v.content_digest,'
    || ' greatest(0.0::double precision, 1.0::double precision - (v.embedding_vector <=> ($1)::vector)::double precision) AS score'
    || ' FROM agent.memory_semantic_vectors v'
    || ' JOIN agent.memory_records m ON m.tenant_id = v.tenant_id AND m.id = v.memory_id'
    || ' WHERE v.tenant_id = $2 AND v.owner_user_id = $3'
    || '   AND ($4::uuid IS NULL OR v.task_id = $4::uuid)'
    || '   AND v.embedding_model_version = $5 AND v.restore_incarnation = $6'
    || '   AND v.embedding_vector IS NOT NULL'
    || '   AND m.revoked_at IS NULL AND m.expires_at > clock_timestamp()'
    || '   AND m.revision = v.revision'
    || '   AND agent.memory_consent_granted($2, $3, m.recipient)'
    || ' ORDER BY v.embedding_vector <=> ($1)::vector ASC, v.memory_id ASC'
    || ' LIMIT $7'
    USING p_query_vector::text, p_tenant, p_owner, p_task, p_model_version, cur_inc, bounded_limit;
END $$;
REVOKE ALL ON FUNCTION agent.memory_semantic_candidates_owner(uuid, uuid, uuid, text, jsonb, integer, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_semantic_candidates_owner(uuid, uuid, uuid, text, jsonb, integer, uuid)
  TO aiagent_model_gateway, aiagent_api;

CREATE TABLE agent.learned_browser_actions (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  origin text NOT NULL CHECK (length(origin) BETWEEN 1 AND 512),
  action_name text NOT NULL CHECK (length(action_name) BETWEEN 1 AND 128),
  dom_fingerprint text NOT NULL CHECK (length(dom_fingerprint) BETWEEN 1 AND 128),
  steps_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(steps_json) = 'array'),
  active boolean NOT NULL DEFAULT true,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

GRANT SELECT, INSERT, UPDATE ON agent.learned_browser_actions TO aiagent_api, aiagent_tool_gateway, aiagent_runtime;
GRANT SELECT ON agent.learned_browser_actions TO aiagent_ops;

ALTER TABLE agent.learned_browser_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.learned_browser_actions FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.learned_browser_actions TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.learned_browser_actions TO aiagent_runtime, aiagent_model_gateway,
  aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true);


-- === 0059_r7_execution_closure.up.sql ===
-- 0059_r7_execution_closure:
-- R7-01: Least-privilege queue & canonical commit authority for MemoryExtractionWorker under aiagent_model_gateway,
--        plus full conversation transcript fetch (goal_text + run_checkpoints + result_text).
-- R7-03: Enforce workspace_id isolation in agent.memory_semantic_candidates_owner and add authorized
--        owner ciphertext reader for real decrypted keyword fallback on embedding/pgvector failure.

GRANT USAGE ON SCHEMA queue TO aiagent_model_gateway;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA queue TO aiagent_model_gateway;
GRANT SELECT, UPDATE ON queue.jobs, queue.queues TO aiagent_model_gateway;
GRANT SELECT, INSERT, UPDATE ON queue.job_attempts, queue.dead_letters TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_extract_fetch_run_context(
  p_tenant uuid,
  p_owner uuid,
  p_task uuid,
  p_run uuid
) RETURNS TABLE (
  workspace_id uuid,
  goal_revision bigint,
  goal_text text,
  transcript_json jsonb,
  result_text text,
  consent_ok boolean,
  restore_incarnation bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE cur_inc bigint;
BEGIN
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  RETURN QUERY
    SELECT t.workspace_id,
           t.goal_revision,
           COALESCE(
             (SELECT g.goal_text FROM agent.task_goal_revisions g
               WHERE g.tenant_id = t.tenant_id AND g.task_id = t.id
               ORDER BY g.revision DESC LIMIT 1),
             ''
           ) AS goal_text,
           COALESCE(
             (SELECT jsonb_agg(cp.checkpoint_json ORDER BY cp.checkpoint_revision ASC)
                FROM agent.run_checkpoints cp
               WHERE cp.tenant_id = t.tenant_id AND cp.run_id = r.id AND cp.stream = 'main'),
             '[]'::jsonb
           ) AS transcript_json,
           COALESCE(r.result_text, '') AS result_text,
           agent.memory_consent_granted(p_tenant, p_owner, 'managed_mem0') AS consent_ok,
           cur_inc AS restore_incarnation
      FROM agent.tasks t
      JOIN agent.runs r
        ON r.tenant_id = t.tenant_id AND r.task_id = t.id AND r.id = p_run
     WHERE t.tenant_id = p_tenant
       AND t.id = p_task
       AND t.owner_user_id = p_owner
       AND r.status_code = 'SUCCEEDED'
       AND agent.scope_active(p_tenant, p_owner, t.workspace_id);
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_fetch_run_context(uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_fetch_run_context(uuid, uuid, uuid, uuid)
  TO aiagent_model_gateway, aiagent_runtime, aiagent_relay;

CREATE FUNCTION agent.memory_extract_commit_canonical(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_memory_id uuid,
  p_artifact_id uuid,
  p_recipient text,
  p_consent_basis text,
  p_observed_at timestamptz,
  p_expires_at timestamptz,
  p_model_version text,
  p_enqueue_index boolean DEFAULT true
) RETURNS TABLE (
  memory_id uuid,
  source_epoch bigint,
  created boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  cur_inc bigint;
  cur_epoch bigint;
  job_id uuid;
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.memory_consent_granted(p_tenant, p_owner, p_recipient) THEN
    RAISE EXCEPTION 'memory consent denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM agent.tasks
     WHERE tenant_id = p_tenant AND id = p_task AND owner_user_id = p_owner AND workspace_id = p_workspace
  ) THEN
    RAISE EXCEPTION 'task scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.memory_artifact_usable(p_tenant, p_owner, p_task, p_artifact_id) THEN
    RAISE EXCEPTION 'memory artifact unavailable' USING ERRCODE = 'no_data_found';
  END IF;

  INSERT INTO agent.memory_scope_epochs (tenant_id, owner_user_id, task_id)
  VALUES (p_tenant, p_owner, p_task)
  ON CONFLICT DO NOTHING;

  SELECT mse.source_epoch INTO cur_epoch
    FROM agent.memory_scope_epochs mse
   WHERE mse.tenant_id = p_tenant AND mse.owner_user_id = p_owner AND mse.task_id = p_task
     FOR UPDATE;

  INSERT INTO agent.memory_records (
    tenant_id, owner_user_id, task_id, id, source_artifact_id, projection_artifact_id,
    recipient, consent_basis, observed_at, expires_at
  ) VALUES (
    p_tenant, p_owner, p_task, p_memory_id, p_artifact_id, p_artifact_id,
    p_recipient, p_consent_basis, p_observed_at, p_expires_at
  );

  INSERT INTO agent.memory_record_revisions (
    tenant_id, owner_user_id, task_id, memory_id, revision, change_kind,
    recipient, consent_basis, expires_at, actor_user_id
  ) VALUES (
    p_tenant, p_owner, p_task, p_memory_id, 1, 'created',
    p_recipient, p_consent_basis, p_expires_at, p_owner
  );

  IF p_enqueue_index THEN
    SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
    job_id := gen_random_uuid();
    INSERT INTO agent.memory_index_jobs (
      tenant_id, id, owner_user_id, task_id, memory_id, job_kind,
      target_revision, target_source_epoch, restore_incarnation, embedding_model_version, dedupe_key
    ) VALUES (
      p_tenant, job_id, p_owner, p_task, p_memory_id, 'upsert',
      1, cur_epoch, cur_inc, p_model_version,
      left('upsert:' || p_memory_id::text || ':1:' || cur_epoch::text || ':' || cur_inc::text || ':' || p_model_version, 256)
    ) ON CONFLICT (tenant_id, dedupe_key) DO NOTHING;
  END IF;

  RETURN QUERY SELECT p_memory_id, cur_epoch, true;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_commit_canonical(uuid, uuid, uuid, uuid, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_commit_canonical(uuid, uuid, uuid, uuid, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean)
  TO aiagent_model_gateway;

-- R7-03: Enforce workspace_id isolation in owner-scoped semantic search
CREATE OR REPLACE FUNCTION agent.memory_semantic_candidates_owner(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_model_version text,
  p_query_vector jsonb,
  p_limit integer DEFAULT 20,
  p_task uuid DEFAULT NULL
) RETURNS TABLE (
  memory_id uuid,
  task_id uuid,
  revision bigint,
  source_epoch bigint,
  embedding_model_version text,
  content_digest char(64),
  score double precision
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE bounded_limit integer := greatest(1, least(coalesce(p_limit, 20), 80));
DECLARE cur_inc bigint;
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'owner scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.pgvector_available() THEN
    RAISE EXCEPTION 'PGVECTOR_UNAVAILABLE' USING ERRCODE = 'feature_not_supported';
  END IF;
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;
  RETURN QUERY EXECUTE
    'SELECT v.memory_id, v.task_id, v.revision, v.source_epoch, v.embedding_model_version, v.content_digest,'
    || ' greatest(0.0::double precision, 1.0::double precision - (v.embedding_vector <=> ($1)::vector)::double precision) AS score'
    || ' FROM agent.memory_semantic_vectors v'
    || ' JOIN agent.memory_records m ON m.tenant_id = v.tenant_id AND m.id = v.memory_id'
    || ' JOIN agent.tasks t ON t.tenant_id = m.tenant_id AND t.id = m.task_id'
    || ' WHERE v.tenant_id = $2 AND v.owner_user_id = $3 AND t.workspace_id = $4'
    || '   AND ($5::uuid IS NULL OR v.task_id = $5::uuid)'
    || '   AND v.embedding_model_version = $6 AND v.restore_incarnation = $7'
    || '   AND v.embedding_vector IS NOT NULL'
    || '   AND m.revoked_at IS NULL AND m.expires_at > clock_timestamp()'
    || '   AND m.revision = v.revision'
    || '   AND agent.memory_consent_granted($2, $3, m.recipient)'
    || ' ORDER BY v.embedding_vector <=> ($1)::vector ASC, v.memory_id ASC'
    || ' LIMIT $8'
    USING p_query_vector::text, p_tenant, p_owner, p_workspace, p_task, p_model_version, cur_inc, bounded_limit;
END $$;

-- R7-03: Authorized owner ciphertext reader for real keyword fallback when embedding/pgvector is unavailable
CREATE FUNCTION agent.memory_owner_fetch_authorized_ciphertexts(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid DEFAULT NULL,
  p_limit integer DEFAULT 40
) RETURNS TABLE (
  memory_id uuid,
  task_id uuid,
  run_id uuid,
  revision bigint,
  projection_artifact_id uuid,
  key_id text,
  nonce bytea,
  ciphertext bytea,
  content_sha256 char(64),
  byte_length integer
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE bounded_limit integer := greatest(1, least(coalesce(p_limit, 40), 100));
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'owner scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN QUERY
    SELECT m.id AS memory_id,
           m.task_id,
           a.run_id,
           m.revision,
           m.projection_artifact_id,
           a.key_id,
           a.nonce,
           a.ciphertext,
           a.content_sha256,
           a.byte_length
      FROM agent.memory_records m
      JOIN agent.tasks t ON t.tenant_id = m.tenant_id AND t.id = m.task_id
      JOIN agent.context_artifacts a
        ON a.tenant_id = m.tenant_id AND a.id = m.projection_artifact_id
     WHERE m.tenant_id = p_tenant
       AND m.owner_user_id = p_owner
       AND t.workspace_id = p_workspace
       AND (p_task IS NULL OR m.task_id = p_task)
       AND m.revoked_at IS NULL
       AND m.expires_at > clock_timestamp()
       AND a.revoked_at IS NULL
       AND agent.memory_consent_granted(p_tenant, p_owner, m.recipient)
     ORDER BY m.observed_at DESC, m.id DESC
     LIMIT bounded_limit;
END $$;
REVOKE ALL ON FUNCTION agent.memory_owner_fetch_authorized_ciphertexts(uuid, uuid, uuid, uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_owner_fetch_authorized_ciphertexts(uuid, uuid, uuid, uuid, integer)
  TO aiagent_model_gateway;


-- === 0060_r8_idempotent_memory_commit.up.sql ===
-- 0060_r8_idempotent_memory_commit:
-- P1-04: Durable idempotency ledger for canonical memory extraction commits so a worker crash
-- after DB commit and before queue ACK never inserts duplicate agent.memory_records rows.

CREATE TABLE agent.memory_extraction_idempotency (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  source_revision bigint NOT NULL CHECK (source_revision >= 1),
  content_digest text NOT NULL CHECK (length(content_digest) BETWEEN 8 AND 128),
  memory_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id, run_id, source_revision, content_digest),
  FOREIGN KEY (tenant_id, memory_id) REFERENCES agent.memory_records (tenant_id, id) ON DELETE CASCADE
);

GRANT SELECT, INSERT ON agent.memory_extraction_idempotency TO aiagent_model_gateway, aiagent_api, aiagent_runtime;
GRANT SELECT ON agent.memory_extraction_idempotency TO aiagent_ops;

ALTER TABLE agent.memory_extraction_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_extraction_idempotency FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.memory_extraction_idempotency TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.memory_extraction_idempotency TO aiagent_runtime, aiagent_model_gateway,
  aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true);

CREATE FUNCTION agent.memory_extract_commit_canonical_idempotent(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_content_digest text,
  p_memory_id uuid,
  p_artifact_id uuid,
  p_recipient text,
  p_consent_basis text,
  p_observed_at timestamptz,
  p_expires_at timestamptz,
  p_model_version text,
  p_enqueue_index boolean DEFAULT true
) RETURNS TABLE (
  memory_id uuid,
  source_epoch bigint,
  created boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  existing_mem uuid;
  cur_epoch bigint;
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.memory_consent_granted(p_tenant, p_owner, p_recipient) THEN
    RAISE EXCEPTION 'memory consent denied' USING ERRCODE = 'insufficient_privilege';
  END IF;

  SELECT e.memory_id INTO existing_mem
    FROM agent.memory_extraction_idempotency e
   WHERE e.tenant_id = p_tenant
     AND e.task_id = p_task
     AND e.run_id = p_run
     AND e.source_revision = p_source_revision
     AND e.content_digest = p_content_digest;

  IF existing_mem IS NOT NULL THEN
    SELECT COALESCE(mse.source_epoch, 1) INTO cur_epoch
      FROM agent.memory_scope_epochs mse
     WHERE mse.tenant_id = p_tenant AND mse.owner_user_id = p_owner AND mse.task_id = p_task;
    RETURN QUERY SELECT existing_mem, COALESCE(cur_epoch, 1::bigint), false;
    RETURN;
  END IF;

  SELECT c.memory_id, c.source_epoch INTO existing_mem, cur_epoch
    FROM agent.memory_extract_commit_canonical(
      p_tenant, p_owner, p_workspace, p_task, p_memory_id, p_artifact_id,
      p_recipient, p_consent_basis, p_observed_at, p_expires_at, p_model_version, p_enqueue_index
    ) c;

  INSERT INTO agent.memory_extraction_idempotency (
    tenant_id, task_id, run_id, source_revision, content_digest, memory_id
  ) VALUES (
    p_tenant, p_task, p_run, p_source_revision, p_content_digest, existing_mem
  ) ON CONFLICT DO NOTHING;

  RETURN QUERY SELECT existing_mem, cur_epoch, true;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_commit_canonical_idempotent(uuid, uuid, uuid, uuid, uuid, bigint, text, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_commit_canonical_idempotent(uuid, uuid, uuid, uuid, uuid, bigint, text, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean)
  TO aiagent_model_gateway;


-- === 0061_r9_extraction_idempotency_and_authority.up.sql ===
-- 0061_r9_extraction_idempotency_and_authority:
-- R9-02/R9-04: Durable execution state machine for background memory extraction (preventing duplicate
-- LLM calls, handling UNKNOWN after provider dispatch, and fencing concurrent workers), advisory-locked
-- idempotent canonical commit, and least-privilege grants for aiagent_model_gateway.

CREATE TABLE agent.memory_extraction_executions (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  run_id uuid NOT NULL,
  source_revision bigint NOT NULL CHECK (source_revision >= 1),
  status text NOT NULL CHECK (status IN ('IN_FLIGHT', 'EXTRACTED', 'UNKNOWN', 'COMPLETED')),
  worker_id text,
  lease_until timestamptz,
  restore_incarnation bigint NOT NULL CHECK (restore_incarnation >= 1),
  facts_json jsonb,
  attempt_id uuid,
  cost_micro_usd bigint CHECK (cost_micro_usd IS NULL OR cost_micro_usd >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id, run_id, source_revision),
  FOREIGN KEY (tenant_id, task_id, run_id) REFERENCES agent.runs (tenant_id, task_id, id) ON DELETE CASCADE
);

GRANT SELECT, INSERT, UPDATE ON agent.memory_extraction_executions TO aiagent_model_gateway;
GRANT SELECT ON agent.memory_extraction_executions TO aiagent_api, aiagent_runtime, aiagent_ops;

ALTER TABLE agent.memory_extraction_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.memory_extraction_executions FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.memory_extraction_executions TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.memory_extraction_executions TO aiagent_runtime, aiagent_model_gateway,
  aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true);

CREATE FUNCTION agent.memory_extract_acquire_execution(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_expected_incarnation bigint,
  p_worker_id text,
  p_lease_seconds integer DEFAULT 120
) RETURNS TABLE (
  decision text,
  facts_json jsonb,
  restore_incarnation bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  cur_inc bigint;
  cur_goal_rev bigint;
  existing_rec agent.memory_extraction_executions%ROWTYPE;
  bounded_lease integer := greatest(10, least(coalesce(p_lease_seconds, 120), 600));
BEGIN
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;

  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, NULL::jsonb, cur_inc;
    RETURN;
  END IF;

  IF NOT agent.memory_consent_granted(p_tenant, p_owner, 'managed_mem0') THEN
    RETURN QUERY SELECT 'DENIED_CONSENT'::text, NULL::jsonb, cur_inc;
    RETURN;
  END IF;

  SELECT t.goal_revision INTO cur_goal_rev
    FROM agent.tasks t
    JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.task_id = t.id AND r.id = p_run
   WHERE t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.workspace_id = p_workspace
     AND r.status_code = 'SUCCEEDED';

  IF cur_goal_rev IS NULL THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, NULL::jsonb, cur_inc;
    RETURN;
  END IF;

  IF cur_goal_rev <> p_source_revision THEN
    RETURN QUERY SELECT 'STALE_REVISION'::text, NULL::jsonb, cur_inc;
    RETURN;
  END IF;

  IF p_expected_incarnation > 0 AND cur_inc <> p_expected_incarnation THEN
    RETURN QUERY SELECT 'STALE_INCARNATION'::text, NULL::jsonb, cur_inc;
    RETURN;
  END IF;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'mem_extract_exec:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':' || p_source_revision::text,
      0
    )
  );

  SELECT * INTO existing_rec
    FROM agent.memory_extraction_executions e
   WHERE e.tenant_id = p_tenant
     AND e.task_id = p_task
     AND e.run_id = p_run
     AND e.source_revision = p_source_revision
     FOR UPDATE;

  IF FOUND THEN
    IF existing_rec.status = 'COMPLETED' THEN
      RETURN QUERY SELECT 'SKIP_COMPLETED'::text, NULL::jsonb, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'UNKNOWN' THEN
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, NULL::jsonb, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'EXTRACTED' THEN
      UPDATE agent.memory_extraction_executions
         SET worker_id = p_worker_id,
             lease_until = now() + make_interval(secs => bounded_lease),
             restore_incarnation = cur_inc,
             updated_at = now()
       WHERE tenant_id = p_tenant
         AND task_id = p_task
         AND run_id = p_run
         AND source_revision = p_source_revision;
      RETURN QUERY SELECT 'REUSE_EXTRACTED'::text, existing_rec.facts_json, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'IN_FLIGHT'
       AND existing_rec.lease_until IS NOT NULL
       AND existing_rec.lease_until > now()
       AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
      RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, NULL::jsonb, cur_inc;
      RETURN;
    END IF;
    UPDATE agent.memory_extraction_executions
       SET status = 'IN_FLIGHT',
           worker_id = p_worker_id,
           lease_until = now() + make_interval(secs => bounded_lease),
           restore_incarnation = cur_inc,
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
    RETURN QUERY SELECT 'PROCEED'::text, NULL::jsonb, cur_inc;
    RETURN;
  END IF;

  INSERT INTO agent.memory_extraction_executions (
    tenant_id, task_id, run_id, source_revision, status, worker_id,
    lease_until, restore_incarnation, facts_json, attempt_id, cost_micro_usd, updated_at
  ) VALUES (
    p_tenant, p_task, p_run, p_source_revision, 'IN_FLIGHT', p_worker_id,
    now() + make_interval(secs => bounded_lease), cur_inc, NULL, NULL, NULL, now()
  );

  RETURN QUERY SELECT 'PROCEED'::text, NULL::jsonb, cur_inc;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.memory_extract_record_execution_state(
  p_tenant uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_worker_id text,
  p_action text,
  p_facts_json jsonb DEFAULT NULL,
  p_attempt_id uuid DEFAULT NULL,
  p_cost_micro_usd bigint DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  affected integer := 0;
BEGIN
  IF p_action NOT IN ('RELEASE', 'EXTRACTED', 'UNKNOWN', 'COMPLETED') THEN
    RAISE EXCEPTION 'invalid execution state action: %', p_action USING ERRCODE = 'invalid_parameter_value';
  END IF;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'mem_extract_exec:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':' || p_source_revision::text,
      0
    )
  );

  IF p_action = 'RELEASE' THEN
    DELETE FROM agent.memory_extraction_executions
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND worker_id = p_worker_id
       AND status = 'IN_FLIGHT';
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected > 0;
  END IF;

  UPDATE agent.memory_extraction_executions
     SET status = p_action,
         facts_json = COALESCE(p_facts_json, facts_json),
         attempt_id = COALESCE(p_attempt_id, attempt_id),
         cost_micro_usd = COALESCE(p_cost_micro_usd, cost_micro_usd),
         lease_until = CASE WHEN p_action IN ('COMPLETED', 'UNKNOWN') THEN NULL ELSE lease_until END,
         updated_at = now()
   WHERE tenant_id = p_tenant
     AND task_id = p_task
     AND run_id = p_run
     AND source_revision = p_source_revision
     AND worker_id = p_worker_id;
  GET DIAGNOSTICS affected = ROW_COUNT;
  RETURN affected > 0;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, jsonb, uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, jsonb, uuid, bigint)
  TO aiagent_model_gateway;

CREATE OR REPLACE FUNCTION agent.memory_extract_commit_canonical_idempotent(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_content_digest text,
  p_memory_id uuid,
  p_artifact_id uuid,
  p_recipient text,
  p_consent_basis text,
  p_observed_at timestamptz,
  p_expires_at timestamptz,
  p_model_version text,
  p_enqueue_index boolean DEFAULT true
) RETURNS TABLE (
  memory_id uuid,
  source_epoch bigint,
  created boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  existing_mem uuid;
  cur_epoch bigint;
BEGIN
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'scope denied' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT agent.memory_consent_granted(p_tenant, p_owner, p_recipient) THEN
    RAISE EXCEPTION 'memory consent denied' USING ERRCODE = 'insufficient_privilege';
  END IF;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'mem_extract_commit:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':'
      || p_source_revision::text || ':' || p_content_digest,
      0
    )
  );

  SELECT e.memory_id INTO existing_mem
    FROM agent.memory_extraction_idempotency e
   WHERE e.tenant_id = p_tenant
     AND e.task_id = p_task
     AND e.run_id = p_run
     AND e.source_revision = p_source_revision
     AND e.content_digest = p_content_digest;

  IF existing_mem IS NOT NULL THEN
    SELECT COALESCE(mse.source_epoch, 1) INTO cur_epoch
      FROM agent.memory_scope_epochs mse
     WHERE mse.tenant_id = p_tenant AND mse.owner_user_id = p_owner AND mse.task_id = p_task;
    RETURN QUERY SELECT existing_mem, COALESCE(cur_epoch, 1::bigint), false;
    RETURN;
  END IF;

  SELECT c.memory_id, c.source_epoch INTO existing_mem, cur_epoch
    FROM agent.memory_extract_commit_canonical(
      p_tenant, p_owner, p_workspace, p_task, p_memory_id, p_artifact_id,
      p_recipient, p_consent_basis, p_observed_at, p_expires_at, p_model_version, p_enqueue_index
    ) c;

  INSERT INTO agent.memory_extraction_idempotency (
    tenant_id, task_id, run_id, source_revision, content_digest, memory_id
  ) VALUES (
    p_tenant, p_task, p_run, p_source_revision, p_content_digest, existing_mem
  ) ON CONFLICT DO NOTHING;

  RETURN QUERY SELECT existing_mem, cur_epoch, true;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_commit_canonical_idempotent(uuid, uuid, uuid, uuid, uuid, bigint, text, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_commit_canonical_idempotent(uuid, uuid, uuid, uuid, uuid, bigint, text, uuid, uuid, text, text, timestamptz, timestamptz, text, boolean)
  TO aiagent_model_gateway;

GRANT EXECUTE ON FUNCTION agent.memory_consent_granted(uuid, uuid, text) TO aiagent_model_gateway;
GRANT SELECT ON agent.cost_usage_records TO aiagent_model_gateway;

-- R9-05: pgvector installs the vector type and <=> operator in public schema; include public in search_path
-- for the three SECURITY DEFINER routines that cast/compare ::vector so real pgvector indexing & search work.
ALTER FUNCTION agent.memory_index_commit_vector(uuid, uuid, text, character, integer, jsonb)
  SET search_path = pg_catalog, agent, public;
ALTER FUNCTION agent.memory_semantic_candidates(uuid, uuid, uuid, uuid, bigint, text, text, jsonb, integer)
  SET search_path = pg_catalog, agent, public;
ALTER FUNCTION agent.memory_semantic_candidates_owner(uuid, uuid, uuid, text, jsonb, integer, uuid)
  SET search_path = pg_catalog, agent, public;


-- === 0062_r9_final_safety_hotfix.up.sql ===
-- 0062_r9_final_safety_hotfix:
-- 1. Extraction Data Protection: encrypt extracted facts via existing KeyRing (no plaintext facts_json),
--    enforce erasure on COMPLETED / consent revoke / retention expiry, preserve EXTRACTED recovery.
-- 2. Crash-Safe Extraction: distinguish IN_FLIGHT (unsent) vs DISPATCHED (sent to provider), park
--    expired DISPATCHED as UNKNOWN without resending, and enforce lease/fence on EXTRACTED recovery.
-- 3. Background Cost Enforcement: atomic pre-send cost reservation bound to persistent_goals budget
--    (with terminal-goal freeze) and explicit memory/daily budget via existing cost_usage_records.

-- 1 & 2. Extend agent.memory_extraction_executions with encrypted fact columns, expiry, and DISPATCHED state
ALTER TABLE agent.memory_extraction_executions
  ADD COLUMN IF NOT EXISTS dispatched_at timestamptz,
  ADD COLUMN IF NOT EXISTS facts_key_id text,
  ADD COLUMN IF NOT EXISTS facts_nonce bytea,
  ADD COLUMN IF NOT EXISTS facts_ciphertext bytea,
  ADD COLUMN IF NOT EXISTS facts_expires_at timestamptz;

-- Clear any legacy plaintext facts_json rows
UPDATE agent.memory_extraction_executions SET facts_json = NULL WHERE facts_json IS NOT NULL;

ALTER TABLE agent.memory_extraction_executions
  DROP CONSTRAINT IF EXISTS memory_extraction_executions_status_check;
ALTER TABLE agent.memory_extraction_executions
  ADD CONSTRAINT memory_extraction_executions_status_check
  CHECK (status IN ('IN_FLIGHT', 'DISPATCHED', 'EXTRACTED', 'UNKNOWN', 'COMPLETED'));

ALTER TABLE agent.memory_extraction_executions
  DROP CONSTRAINT IF EXISTS memory_extraction_executions_no_plaintext_facts_check;
ALTER TABLE agent.memory_extraction_executions
  ADD CONSTRAINT memory_extraction_executions_no_plaintext_facts_check
  CHECK (facts_json IS NULL);

-- Purge helper for consent revoke & retention expiry
CREATE OR REPLACE FUNCTION agent.memory_extract_purge_owner_facts(
  p_tenant uuid,
  p_owner uuid
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE affected integer := 0;
BEGIN
  UPDATE agent.memory_extraction_executions e
     SET facts_json = NULL,
         facts_key_id = NULL,
         facts_nonce = NULL,
         facts_ciphertext = NULL,
         facts_expires_at = NULL,
         status = CASE WHEN e.status = 'EXTRACTED' THEN 'UNKNOWN' ELSE e.status END,
         lease_until = CASE WHEN e.status = 'EXTRACTED' THEN NULL ELSE e.lease_until END,
         updated_at = now()
    FROM agent.tasks t
   WHERE t.tenant_id = e.tenant_id
     AND t.id = e.task_id
     AND e.tenant_id = p_tenant
     AND t.owner_user_id = p_owner
     AND (e.facts_ciphertext IS NOT NULL OR e.facts_json IS NOT NULL OR e.status = 'EXTRACTED');
  GET DIAGNOSTICS affected = ROW_COUNT;
  RETURN affected;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_purge_owner_facts(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_purge_owner_facts(uuid, uuid)
  TO aiagent_api, aiagent_model_gateway, aiagent_ops;

CREATE OR REPLACE FUNCTION agent.memory_extract_purge_expired_facts(
  p_limit integer DEFAULT 200
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  affected integer := 0;
  bounded_limit integer := greatest(1, least(coalesce(p_limit, 200), 1000));
BEGIN
  WITH expired AS (
    SELECT tenant_id, task_id, run_id, source_revision
      FROM agent.memory_extraction_executions
     WHERE facts_expires_at IS NOT NULL
       AND facts_expires_at <= now()
       AND (facts_ciphertext IS NOT NULL OR facts_json IS NOT NULL OR status = 'EXTRACTED')
     ORDER BY facts_expires_at ASC
     LIMIT bounded_limit
     FOR UPDATE SKIP LOCKED
  )
  UPDATE agent.memory_extraction_executions e
     SET facts_json = NULL,
         facts_key_id = NULL,
         facts_nonce = NULL,
         facts_ciphertext = NULL,
         facts_expires_at = NULL,
         status = CASE WHEN e.status = 'EXTRACTED' THEN 'UNKNOWN' ELSE e.status END,
         lease_until = CASE WHEN e.status = 'EXTRACTED' THEN NULL ELSE e.lease_until END,
         updated_at = now()
    FROM expired x
   WHERE e.tenant_id = x.tenant_id
     AND e.task_id = x.task_id
     AND e.run_id = x.run_id
     AND e.source_revision = x.source_revision;
  GET DIAGNOSTICS affected = ROW_COUNT;
  RETURN affected;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_purge_expired_facts(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_purge_expired_facts(integer)
  TO aiagent_model_gateway, aiagent_ops;

-- Replace acquire & state transition routines with encrypted ciphertext + DISPATCHED + EXTRACTED lease/fence
DROP FUNCTION IF EXISTS agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer);
CREATE FUNCTION agent.memory_extract_acquire_execution(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_expected_incarnation bigint,
  p_worker_id text,
  p_lease_seconds integer DEFAULT 120
) RETURNS TABLE (
  decision text,
  facts_key_id text,
  facts_nonce bytea,
  facts_ciphertext bytea,
  restore_incarnation bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  cur_inc bigint;
  cur_goal_rev bigint;
  existing_rec agent.memory_extraction_executions%ROWTYPE;
  bounded_lease integer := greatest(10, least(coalesce(p_lease_seconds, 120), 600));
BEGIN
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'mem_extract_exec:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':' || p_source_revision::text,
      0
    )
  );

  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    PERFORM agent.memory_extract_purge_owner_facts(p_tenant, p_owner);
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
    RETURN;
  END IF;

  IF NOT agent.memory_consent_granted(p_tenant, p_owner, 'managed_mem0') THEN
    PERFORM agent.memory_extract_purge_owner_facts(p_tenant, p_owner);
    RETURN QUERY SELECT 'DENIED_CONSENT'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
    RETURN;
  END IF;

  SELECT t.goal_revision INTO cur_goal_rev
    FROM agent.tasks t
    JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.task_id = t.id AND r.id = p_run
   WHERE t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.workspace_id = p_workspace
     AND r.status_code = 'SUCCEEDED';

  IF cur_goal_rev IS NULL THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
    RETURN;
  END IF;

  IF cur_goal_rev <> p_source_revision THEN
    RETURN QUERY SELECT 'STALE_REVISION'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
    RETURN;
  END IF;

  IF p_expected_incarnation > 0 AND cur_inc <> p_expected_incarnation THEN
    RETURN QUERY SELECT 'STALE_INCARNATION'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
    RETURN;
  END IF;

  SELECT * INTO existing_rec
    FROM agent.memory_extraction_executions e
   WHERE e.tenant_id = p_tenant
     AND e.task_id = p_task
     AND e.run_id = p_run
     AND e.source_revision = p_source_revision
     FOR UPDATE;

  IF FOUND THEN
    IF existing_rec.status = 'COMPLETED' THEN
      RETURN QUERY SELECT 'SKIP_COMPLETED'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'UNKNOWN' THEN
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'DISPATCHED' THEN
      -- Crash-Safe Extraction: never resend after provider dispatch!
      IF existing_rec.lease_until IS NOT NULL
         AND existing_rec.lease_until > now()
         AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
        RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
        RETURN;
      END IF;
      -- Lease expired or worker crashed after provider dispatch -> park UNKNOWN
      UPDATE agent.memory_extraction_executions
         SET status = 'UNKNOWN',
             lease_until = NULL,
             facts_json = NULL,
             facts_key_id = NULL,
             facts_nonce = NULL,
             facts_ciphertext = NULL,
             facts_expires_at = NULL,
             updated_at = now()
       WHERE tenant_id = p_tenant
         AND task_id = p_task
         AND run_id = p_run
         AND source_revision = p_source_revision;
      IF existing_rec.attempt_id IS NOT NULL THEN
        UPDATE agent.model_attempts
           SET status_code = 'FAILED',
               usage_quality = 'UNKNOWN',
               reason_code = 'BACKGROUND_EXTRACTION_CRASH_UNKNOWN',
               finished_at = COALESCE(finished_at, now())
         WHERE tenant_id = p_tenant
           AND id = existing_rec.attempt_id
           AND status_code IN ('RESERVED', 'STREAMING');
        INSERT INTO agent.cost_usage_records(
          tenant_id, id, task_id, run_id, usage_key, metering_kind_code, usage_kind,
          provider_key, logical_call_id, input_units, output_units, estimated_cost_micro_usd
        ) VALUES (
          p_tenant, gen_random_uuid(), p_task, p_run,
          'bg_extract:' || existing_rec.attempt_id::text,
          'model_memory_extract_tokens', 'UNKNOWN', NULL, existing_rec.attempt_id::text, NULL, NULL, NULL
        ) ON CONFLICT DO NOTHING;
        PERFORM agent.background_cost_settle(p_tenant, existing_rec.attempt_id, 'UNKNOWN', NULL);
      END IF;
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'EXTRACTED' THEN
      -- Enforce retention expiry before reuse
      IF existing_rec.facts_expires_at IS NOT NULL AND existing_rec.facts_expires_at <= now() THEN
        UPDATE agent.memory_extraction_executions
           SET status = 'UNKNOWN',
               lease_until = NULL,
               facts_json = NULL,
               facts_key_id = NULL,
               facts_nonce = NULL,
               facts_ciphertext = NULL,
               facts_expires_at = NULL,
               updated_at = now()
         WHERE tenant_id = p_tenant
           AND task_id = p_task
           AND run_id = p_run
           AND source_revision = p_source_revision;
        RETURN QUERY SELECT 'PARK_UNKNOWN'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
        RETURN;
      END IF;
      -- Enforce lease & fence on EXTRACTED recovery
      IF existing_rec.lease_until IS NOT NULL
         AND existing_rec.lease_until > now()
         AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
        RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
        RETURN;
      END IF;
      UPDATE agent.memory_extraction_executions
         SET worker_id = p_worker_id,
             lease_until = now() + make_interval(secs => bounded_lease),
             restore_incarnation = cur_inc,
             updated_at = now()
       WHERE tenant_id = p_tenant
         AND task_id = p_task
         AND run_id = p_run
         AND source_revision = p_source_revision;
      RETURN QUERY SELECT 'REUSE_EXTRACTED'::text, existing_rec.facts_key_id, existing_rec.facts_nonce, existing_rec.facts_ciphertext, cur_inc;
      RETURN;
    END IF;
    -- status = 'IN_FLIGHT' (unsent to provider)
    IF existing_rec.lease_until IS NOT NULL
       AND existing_rec.lease_until > now()
       AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
      RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
      RETURN;
    END IF;
    UPDATE agent.memory_extraction_executions
       SET status = 'IN_FLIGHT',
           worker_id = p_worker_id,
           lease_until = now() + make_interval(secs => bounded_lease),
           restore_incarnation = cur_inc,
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
    RETURN QUERY SELECT 'PROCEED'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
    RETURN;
  END IF;

  INSERT INTO agent.memory_extraction_executions (
    tenant_id, task_id, run_id, source_revision, status, worker_id,
    lease_until, restore_incarnation, facts_json, attempt_id, cost_micro_usd, updated_at
  ) VALUES (
    p_tenant, p_task, p_run, p_source_revision, 'IN_FLIGHT', p_worker_id,
    now() + make_interval(secs => bounded_lease), cur_inc, NULL, NULL, NULL, now()
  );

  RETURN QUERY SELECT 'PROCEED'::text, NULL::text, NULL::bytea, NULL::bytea, cur_inc;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer)
  TO aiagent_model_gateway;

DROP FUNCTION IF EXISTS agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, jsonb, uuid, bigint);
CREATE FUNCTION agent.memory_extract_record_execution_state(
  p_tenant uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_worker_id text,
  p_action text,
  p_facts_key_id text DEFAULT NULL,
  p_facts_nonce bytea DEFAULT NULL,
  p_facts_ciphertext bytea DEFAULT NULL,
  p_facts_expires_at timestamptz DEFAULT NULL,
  p_attempt_id uuid DEFAULT NULL,
  p_cost_micro_usd bigint DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  affected integer := 0;
BEGIN
  IF p_action NOT IN ('RELEASE', 'DISPATCHED', 'EXTRACTED', 'UNKNOWN', 'COMPLETED') THEN
    RAISE EXCEPTION 'invalid execution state action: %', p_action USING ERRCODE = 'invalid_parameter_value';
  END IF;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'mem_extract_exec:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':' || p_source_revision::text,
      0
    )
  );

  IF p_action = 'RELEASE' THEN
    DELETE FROM agent.memory_extraction_executions
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND worker_id = p_worker_id
       AND status = 'IN_FLIGHT';
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected > 0;
  END IF;

  IF p_action = 'DISPATCHED' THEN
    UPDATE agent.memory_extraction_executions
       SET status = 'DISPATCHED',
           dispatched_at = now(),
           attempt_id = COALESCE(p_attempt_id, attempt_id),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND worker_id = p_worker_id
       AND status = 'IN_FLIGHT';
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected > 0;
  END IF;

  IF p_action = 'EXTRACTED' THEN
    UPDATE agent.memory_extraction_executions
       SET status = 'EXTRACTED',
           facts_json = NULL,
           facts_key_id = p_facts_key_id,
           facts_nonce = p_facts_nonce,
           facts_ciphertext = p_facts_ciphertext,
           facts_expires_at = COALESCE(p_facts_expires_at, now() + interval '24 hours'),
           attempt_id = COALESCE(p_attempt_id, attempt_id),
           cost_micro_usd = COALESCE(p_cost_micro_usd, cost_micro_usd),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND worker_id = p_worker_id
       AND status IN ('IN_FLIGHT', 'DISPATCHED');
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected > 0;
  END IF;

  -- COMPLETED or UNKNOWN: unconditionally erase stored encrypted facts & clear lease
  UPDATE agent.memory_extraction_executions
     SET status = p_action,
         facts_json = NULL,
         facts_key_id = NULL,
         facts_nonce = NULL,
         facts_ciphertext = NULL,
         facts_expires_at = NULL,
         attempt_id = COALESCE(p_attempt_id, attempt_id),
         cost_micro_usd = COALESCE(p_cost_micro_usd, cost_micro_usd),
         lease_until = NULL,
         updated_at = now()
   WHERE tenant_id = p_tenant
     AND task_id = p_task
     AND run_id = p_run
     AND source_revision = p_source_revision
     AND worker_id = p_worker_id;
  GET DIAGNOSTICS affected = ROW_COUNT;
  RETURN affected > 0;
END $$;
REVOKE ALL ON FUNCTION agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, text, bytea, bytea, timestamptz, uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.memory_extract_record_execution_state(uuid, uuid, uuid, bigint, text, text, text, bytea, bytea, timestamptz, uuid, bigint)
  TO aiagent_model_gateway;

-- 3. Background Cost Enforcement (bound to existing agent.cost_usage_records & agent.persistent_goals)
CREATE TABLE agent.background_cost_reservations (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  task_id uuid,
  run_id uuid,
  goal_id uuid,
  purpose text NOT NULL CHECK (purpose IN ('memory_extract', 'memory_search')),
  reserved_micro_usd bigint NOT NULL CHECK (reserved_micro_usd >= 0),
  settled_micro_usd bigint CHECK (settled_micro_usd IS NULL OR settled_micro_usd >= 0),
  status text NOT NULL CHECK (status IN ('RESERVED', 'SETTLED', 'RELEASED', 'UNKNOWN')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE INDEX background_cost_reservations_active_idx
  ON agent.background_cost_reservations (tenant_id, created_at)
  WHERE status IN ('RESERVED', 'UNKNOWN');

GRANT SELECT, INSERT, UPDATE ON agent.background_cost_reservations TO aiagent_model_gateway;
GRANT SELECT ON agent.background_cost_reservations TO aiagent_api, aiagent_runtime, aiagent_ops;

ALTER TABLE agent.background_cost_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.background_cost_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tenant ON agent.background_cost_reservations TO aiagent_api
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);
CREATE POLICY service_all ON agent.background_cost_reservations TO aiagent_runtime, aiagent_model_gateway,
  aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true);

CREATE FUNCTION agent.background_cost_reserve(
  p_tenant uuid,
  p_reservation_id uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_purpose text,
  p_reserve_micro_usd bigint,
  p_memory_daily_limit_micro_usd bigint DEFAULT NULL,
  p_tenant_daily_limit_micro_usd bigint DEFAULT NULL
) RETURNS TABLE (
  decision text,
  goal_id uuid,
  reason_code text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_goal agent.persistent_goals%ROWTYPE;
  v_goal_id uuid := NULL;
  v_mem_spent bigint := 0;
  v_tenant_spent bigint := 0;
  v_open_reserved bigint := 0;
  v_settled_unanchored bigint := 0;
  v_req bigint := greatest(0, coalesce(p_reserve_micro_usd, 0));
BEGIN
  IF p_purpose NOT IN ('memory_extract', 'memory_search') THEN
    RAISE EXCEPTION 'invalid background cost purpose: %', p_purpose USING ERRCODE = 'invalid_parameter_value';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('bg_cost_budget:' || p_tenant::text, 0));

  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN QUERY SELECT 'DENIED'::text, NULL::uuid, 'SCOPE_DENIED'::text;
    RETURN;
  END IF;

  -- Bind to persistent_goals if task belongs to a goal (enforce terminal-goal freeze & goal budget)
  IF p_task IS NOT NULL THEN
    SELECT g.* INTO v_goal
      FROM agent.persistent_goals g
     WHERE g.tenant_id = p_tenant
       AND (
         g.active_task_id = p_task::text
         OR EXISTS (
           SELECT 1 FROM agent.persistent_goal_settlements s
            WHERE s.tenant_id = p_tenant AND s.goal_id = g.id AND s.task_id = p_task::text
         )
         OR EXISTS (
           SELECT 1 FROM agent.persistent_goal_pending_settlements ps
            WHERE ps.tenant_id = p_tenant AND ps.goal_id = g.id AND ps.task_id = p_task::text
         )
       )
     ORDER BY g.updated_at DESC
     LIMIT 1
     FOR UPDATE;

    IF FOUND THEN
      v_goal_id := v_goal.id;
      IF v_goal.state <> 'active' THEN
        RETURN QUERY SELECT 'DENIED'::text, v_goal_id, 'TERMINAL_GOAL_BUDGET_FROZEN'::text;
        RETURN;
      END IF;
      IF v_goal.spent_micro_usd + v_goal.reserved_micro_usd + v_req > v_goal.budget_micro_usd THEN
        RETURN QUERY SELECT 'DENIED'::text, v_goal_id, 'GOAL_BUDGET_EXHAUSTED'::text;
        RETURN;
      END IF;
    END IF;
  END IF;

  -- Sum open RESERVED + parked UNKNOWN background reservations for today
  SELECT COALESCE(SUM(r.reserved_micro_usd), 0) INTO v_open_reserved
    FROM agent.background_cost_reservations r
   WHERE r.tenant_id = p_tenant
     AND r.status IN ('RESERVED', 'UNKNOWN')
     AND r.created_at >= date_trunc('day', now());

  -- Also include SETTLED owner-level (task_id IS NULL) background reservations not written to cost_usage_records
  SELECT COALESCE(SUM(COALESCE(r.settled_micro_usd, r.reserved_micro_usd)), 0) INTO v_settled_unanchored
    FROM agent.background_cost_reservations r
   WHERE r.tenant_id = p_tenant
     AND r.status = 'SETTLED'
     AND r.task_id IS NULL
     AND r.created_at >= date_trunc('day', now());

  IF p_memory_daily_limit_micro_usd IS NOT NULL THEN
    SELECT COALESCE(SUM(c.estimated_cost_micro_usd), 0) INTO v_mem_spent
      FROM agent.cost_usage_records c
     WHERE c.tenant_id = p_tenant
       AND c.metering_kind_code IN ('model_memory_extract_tokens', 'model_embed_tokens', 'model_memory_search_tokens')
       AND c.measured_at >= date_trunc('day', now());
    IF v_mem_spent + v_settled_unanchored + v_open_reserved + v_req > p_memory_daily_limit_micro_usd THEN
      RETURN QUERY SELECT 'DENIED'::text, v_goal_id, 'MEMORY_BUDGET_EXHAUSTED'::text;
      RETURN;
    END IF;
  END IF;

  IF p_tenant_daily_limit_micro_usd IS NOT NULL THEN
    SELECT COALESCE(SUM(c.estimated_cost_micro_usd), 0) INTO v_tenant_spent
      FROM agent.cost_usage_records c
     WHERE c.tenant_id = p_tenant
       AND c.measured_at >= date_trunc('day', now());
    IF v_tenant_spent + v_settled_unanchored + v_open_reserved + v_req > p_tenant_daily_limit_micro_usd THEN
      RETURN QUERY SELECT 'DENIED'::text, v_goal_id, 'DAILY_COST_LIMIT_EXCEEDED'::text;
      RETURN;
    END IF;
  END IF;

  IF v_goal_id IS NOT NULL AND v_req > 0 THEN
    UPDATE agent.persistent_goals
       SET reserved_micro_usd = reserved_micro_usd + v_req,
           updated_at = now()
     WHERE tenant_id = p_tenant AND id = v_goal_id;
  END IF;

  INSERT INTO agent.background_cost_reservations (
    tenant_id, id, owner_user_id, workspace_id, task_id, run_id, goal_id,
    purpose, reserved_micro_usd, settled_micro_usd, status, created_at, updated_at
  ) VALUES (
    p_tenant, p_reservation_id, p_owner, p_workspace, p_task, p_run, v_goal_id,
    p_purpose, v_req, NULL, 'RESERVED', now(), now()
  );

  RETURN QUERY SELECT 'ADMITTED'::text, v_goal_id, NULL::text;
END $$;
REVOKE ALL ON FUNCTION agent.background_cost_reserve(uuid, uuid, uuid, uuid, uuid, uuid, text, bigint, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.background_cost_reserve(uuid, uuid, uuid, uuid, uuid, uuid, text, bigint, bigint, bigint)
  TO aiagent_model_gateway;

CREATE FUNCTION agent.background_cost_settle(
  p_tenant uuid,
  p_reservation_id uuid,
  p_action text,
  p_actual_micro_usd bigint DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  rec agent.background_cost_reservations%ROWTYPE;
  v_actual bigint;
BEGIN
  IF p_action NOT IN ('SETTLE', 'RELEASE', 'UNKNOWN') THEN
    RAISE EXCEPTION 'invalid background cost settle action: %', p_action USING ERRCODE = 'invalid_parameter_value';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('bg_cost_budget:' || p_tenant::text, 0));

  SELECT * INTO rec
    FROM agent.background_cost_reservations
   WHERE tenant_id = p_tenant AND id = p_reservation_id
     FOR UPDATE;

  IF NOT FOUND OR rec.status <> 'RESERVED' THEN
    RETURN false;
  END IF;

  IF p_action = 'RELEASE' THEN
    UPDATE agent.background_cost_reservations
       SET status = 'RELEASED', updated_at = now()
     WHERE tenant_id = p_tenant AND id = p_reservation_id;
    IF rec.goal_id IS NOT NULL AND rec.reserved_micro_usd > 0 THEN
      UPDATE agent.persistent_goals
         SET reserved_micro_usd = GREATEST(0, reserved_micro_usd - rec.reserved_micro_usd),
             updated_at = now()
       WHERE tenant_id = p_tenant AND id = rec.goal_id;
    END IF;
    RETURN true;
  END IF;

  IF p_action = 'UNKNOWN' THEN
    -- Keep reserved_micro_usd parked on both background_cost_reservations and persistent_goals
    UPDATE agent.background_cost_reservations
       SET status = 'UNKNOWN', settled_micro_usd = NULL, updated_at = now()
     WHERE tenant_id = p_tenant AND id = p_reservation_id;
    RETURN true;
  END IF;

  -- SETTLE
  v_actual := greatest(0, coalesce(p_actual_micro_usd, rec.reserved_micro_usd));
  UPDATE agent.background_cost_reservations
     SET status = 'SETTLED', settled_micro_usd = v_actual, updated_at = now()
   WHERE tenant_id = p_tenant AND id = p_reservation_id;

  IF rec.goal_id IS NOT NULL THEN
    UPDATE agent.persistent_goals
       SET reserved_micro_usd = GREATEST(0, reserved_micro_usd - rec.reserved_micro_usd),
           spent_micro_usd = spent_micro_usd + v_actual,
           updated_at = now()
     WHERE tenant_id = p_tenant AND id = rec.goal_id;
  END IF;
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION agent.background_cost_settle(uuid, uuid, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.background_cost_settle(uuid, uuid, text, bigint)
  TO aiagent_model_gateway;


-- === 0063_ui_spaces_v8.up.sql ===
-- 0063_ui_spaces_v8: Additive UI Spaces V8 tables (personal chats, spaces, channels,
-- threads, messages, notes, and space promotion proposals).
-- Every table is strictly scoped by (tenant_id, owner_user_id, workspace_id) with
-- FORCED Row Level Security and least-privilege grants for aiagent_api / aiagent_ops.

CREATE TABLE agent.ui_spaces (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('personal','space')),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  icon text CHECK (icon IS NULL OR length(icon) <= 32),
  accent text CHECK (accent IS NULL OR length(accent) <= 64),
  description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
  pinned boolean NOT NULL DEFAULT false,
  archived boolean NOT NULL DEFAULT false,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_spaces_scope_idx
  ON agent.ui_spaces (tenant_id, owner_user_id, workspace_id, kind, updated_at DESC)
  WHERE deleted_at IS NULL;

CREATE TABLE agent.ui_channels (
  id uuid PRIMARY KEY,
  space_id uuid NOT NULL REFERENCES agent.ui_spaces(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('main','channel')),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
  origin_channel_id uuid REFERENCES agent.ui_channels(id) ON DELETE SET NULL,
  origin_message_id uuid,
  is_default boolean NOT NULL DEFAULT false,
  pinned boolean NOT NULL DEFAULT false,
  archived boolean NOT NULL DEFAULT false,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_channels_space_idx
  ON agent.ui_channels (tenant_id, owner_user_id, space_id, updated_at DESC)
  WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX ui_channels_one_default_idx
  ON agent.ui_channels (space_id)
  WHERE is_default AND deleted_at IS NULL;

CREATE TABLE agent.ui_threads (
  id uuid PRIMARY KEY,
  space_id uuid NOT NULL REFERENCES agent.ui_spaces(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL REFERENCES agent.ui_channels(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  origin_message_id uuid,
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_threads_channel_idx
  ON agent.ui_threads (tenant_id, owner_user_id, channel_id, updated_at DESC);

CREATE TABLE agent.ui_messages (
  id uuid PRIMARY KEY,
  space_id uuid NOT NULL REFERENCES agent.ui_spaces(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL REFERENCES agent.ui_channels(id) ON DELETE CASCADE,
  thread_id uuid REFERENCES agent.ui_threads(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  role text NOT NULL CHECK (role IN ('user','assistant','system')),
  content text NOT NULL CHECK (length(content) <= 40000),
  task_id uuid,
  run_id uuid,
  artifact_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(artifact_ids_json) = 'array'),
  ui_surface_json jsonb CHECK (ui_surface_json IS NULL OR jsonb_typeof(ui_surface_json) = 'object'),
  proposal_id uuid,
  idempotency_key text CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 128),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX ui_messages_idem_uniq_idx
  ON agent.ui_messages (tenant_id, owner_user_id, channel_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX ui_messages_channel_idx
  ON agent.ui_messages (tenant_id, owner_user_id, channel_id, thread_id, created_at ASC);
CREATE INDEX ui_messages_task_idx
  ON agent.ui_messages (tenant_id, owner_user_id, task_id)
  WHERE task_id IS NOT NULL;

CREATE TABLE agent.ui_notes (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  scope_kind text NOT NULL CHECK (scope_kind IN ('personal_chat','space','channel','thread')),
  scope_id uuid NOT NULL,
  source_message_id uuid,
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
  body text NOT NULL CHECK (length(body) <= 20000),
  share_scope text NOT NULL DEFAULT 'private' CHECK (share_scope IN ('private','space','channel')),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_notes_scope_idx
  ON agent.ui_notes (tenant_id, owner_user_id, scope_kind, scope_id, updated_at DESC);

CREATE TABLE agent.ui_space_proposals (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  source_channel_id uuid NOT NULL REFERENCES agent.ui_channels(id) ON DELETE CASCADE,
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
  payload_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload_json) = 'object'),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','dismissed')),
  created_space_id uuid REFERENCES agent.ui_spaces(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  UNIQUE (tenant_id, owner_user_id, idempotency_key),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_space_proposals_channel_idx
  ON agent.ui_space_proposals (tenant_id, owner_user_id, source_channel_id, created_at DESC);

REVOKE ALL ON agent.ui_spaces, agent.ui_channels, agent.ui_threads,
  agent.ui_messages, agent.ui_notes, agent.ui_space_proposals FROM PUBLIC;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ui_spaces','ui_channels','ui_threads','ui_messages','ui_notes','ui_space_proposals'] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY ui_spaces_tenant_isolation ON agent.%I TO aiagent_api '
      'USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL '
      'AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid) '
      'WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL '
      'AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)',
      t
    );
    EXECUTE format(
      'CREATE POLICY ui_spaces_ops_read ON agent.%I FOR SELECT TO aiagent_ops USING (true)',
      t
    );
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.ui_spaces, agent.ui_channels, agent.ui_threads,
  agent.ui_messages, agent.ui_notes, agent.ui_space_proposals TO aiagent_api;
GRANT SELECT ON agent.ui_spaces, agent.ui_channels, agent.ui_threads,
  agent.ui_messages, agent.ui_notes, agent.ui_space_proposals TO aiagent_ops;


-- === 0064_ui_customization_releases.up.sql ===
-- 0064_ui_customization_releases: Additive AI Customization Studio drafts, releases,
-- workspace install slots, and revocation epoch fence (Tier 0 / Tier 1 only; WASM disabled).
-- Every table is strictly scoped by (tenant_id, owner_user_id, workspace_id) with
-- FORCED Row Level Security and least-privilege grants for aiagent_api / aiagent_ops.

CREATE TABLE agent.ui_customization_drafts (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  package_kind text NOT NULL CHECK (package_kind IN ('client-theme','client-ui','ephemeral-reply')),
  target_scope text NOT NULL DEFAULT 'workspace' CHECK (length(target_scope) BETWEEN 1 AND 128),
  prompt_text text NOT NULL CHECK (length(prompt_text) BETWEEN 1 AND 8000),
  status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','VALIDATING','REJECTED','PREVIEW_READY')),
  repair_attempts integer NOT NULL DEFAULT 0 CHECK (repair_attempts >= 0 AND repair_attempts <= 3),
  error_log_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(error_log_json) = 'array'),
  candidate_artifact_json jsonb CHECK (candidate_artifact_json IS NULL OR jsonb_typeof(candidate_artifact_json) = 'object'),
  capability_requests_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(capability_requests_json) = 'array'),
  artifact_sha256 text CHECK (artifact_sha256 IS NULL OR length(artifact_sha256) = 64),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_customization_drafts_scope_idx
  ON agent.ui_customization_drafts (tenant_id, owner_user_id, workspace_id, created_at DESC);

CREATE TABLE agent.ui_customization_releases (
  id uuid PRIMARY KEY,
  draft_id uuid REFERENCES agent.ui_customization_drafts(id) ON DELETE SET NULL,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  package_kind text NOT NULL CHECK (package_kind IN ('client-theme','client-ui')),
  extension_id text NOT NULL CHECK (length(extension_id) BETWEEN 1 AND 128),
  version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
  status text NOT NULL CHECK (
    status IN (
      'DRAFT',
      'VALIDATING',
      'REJECTED',
      'PREVIEW_READY',
      'USER_APPROVED',
      'INSTALLED_DISABLED',
      'ACTIVE',
      'DISABLED',
      'QUARANTINED',
      'REVOKED'
    )
  ),
  artifact_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(artifact_json) = 'object'),
  artifact_sha256 text CHECK (artifact_sha256 IS NULL OR length(artifact_sha256) = 64),
  requested_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(requested_capabilities_json) = 'array'),
  approved_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(approved_capabilities_json) = 'array'),
  is_lkg boolean NOT NULL DEFAULT false,
  crash_count integer NOT NULL DEFAULT 0 CHECK (crash_count >= 0),
  quarantine_reason text CHECK (quarantine_reason IS NULL OR length(quarantine_reason) <= 1000),
  revocation_epoch bigint NOT NULL DEFAULT 0 CHECK (revocation_epoch >= 0),
  approved_at timestamptz,
  activated_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_customization_releases_scope_idx
  ON agent.ui_customization_releases (tenant_id, owner_user_id, workspace_id, package_kind, updated_at DESC);
CREATE INDEX ui_customization_releases_ext_idx
  ON agent.ui_customization_releases (tenant_id, owner_user_id, workspace_id, extension_id, version);

CREATE TABLE agent.ui_customization_installs (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  package_kind text NOT NULL CHECK (package_kind IN ('client-theme','client-ui')),
  active_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  lkg_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  previous_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  revocation_epoch bigint NOT NULL DEFAULT 1 CHECK (revocation_epoch >= 1),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id, package_kind),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);

CREATE TABLE agent.ui_customization_revocations (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  release_id uuid NOT NULL REFERENCES agent.ui_customization_releases(id) ON DELETE CASCADE,
  revocation_epoch bigint NOT NULL CHECK (revocation_epoch >= 1),
  reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_customization_revocations_scope_idx
  ON agent.ui_customization_revocations (tenant_id, owner_user_id, workspace_id, revocation_epoch DESC);

REVOKE ALL ON agent.ui_customization_drafts, agent.ui_customization_releases,
  agent.ui_customization_installs, agent.ui_customization_revocations FROM PUBLIC;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'ui_customization_drafts',
    'ui_customization_releases',
    'ui_customization_installs',
    'ui_customization_revocations'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY ui_customization_tenant_isolation ON agent.%I TO aiagent_api '
      'USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL '
      'AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid) '
      'WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL '
      'AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)',
      t
    );
    EXECUTE format(
      'CREATE POLICY ui_customization_ops_read ON agent.%I FOR SELECT TO aiagent_ops USING (true)',
      t
    );
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.ui_customization_drafts, agent.ui_customization_releases,
  agent.ui_customization_installs, agent.ui_customization_revocations TO aiagent_api;
GRANT SELECT ON agent.ui_customization_drafts, agent.ui_customization_releases,
  agent.ui_customization_installs, agent.ui_customization_revocations TO aiagent_ops;


-- === 0065_ui_chat_runtime_and_cursor.up.sql ===
-- 0065_ui_chat_runtime_and_cursor: Additive columns, cursor-pagination indexes,
-- and least-privilege runtime/tool-gateway access on agent.ui_messages.
-- Migrations 0001-0064 remain unmodified.

ALTER TABLE agent.ui_messages
  ADD COLUMN IF NOT EXISTS reply_to_message_id uuid REFERENCES agent.ui_messages(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS delivery_status text NOT NULL DEFAULT 'final'
    CHECK (delivery_status IN ('pending','streaming','final','failed')),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE UNIQUE INDEX IF NOT EXISTS ui_messages_one_assistant_per_run_idx
  ON agent.ui_messages (tenant_id, owner_user_id, run_id)
  WHERE role = 'assistant' AND run_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ui_messages_run_lookup_idx
  ON agent.ui_messages (tenant_id, run_id, role)
  WHERE run_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ui_messages_channel_cursor_idx
  ON agent.ui_messages (tenant_id, owner_user_id, workspace_id, channel_id, created_at DESC, id DESC)
  WHERE thread_id IS NULL;

CREATE INDEX IF NOT EXISTS ui_messages_thread_cursor_idx
  ON agent.ui_messages (tenant_id, owner_user_id, workspace_id, thread_id, created_at DESC, id DESC)
  WHERE thread_id IS NOT NULL;

-- Runtime worker needs to read originating user rows and atomically upsert final
-- assistant replies keyed by (tenant_id, owner_user_id, run_id).
GRANT SELECT, INSERT, UPDATE ON agent.ui_messages TO aiagent_runtime;

CREATE POLICY ui_messages_runtime_select ON agent.ui_messages
  FOR SELECT TO aiagent_runtime
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
  );

CREATE POLICY ui_messages_runtime_insert ON agent.ui_messages
  FOR INSERT TO aiagent_runtime
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND nullif(current_setting('aiagent.owner_user_id', true), '')::uuid IS NOT NULL
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    AND role = 'assistant'
    AND task_id IS NOT NULL
    AND run_id IS NOT NULL
  );

CREATE POLICY ui_messages_runtime_update ON agent.ui_messages
  FOR UPDATE TO aiagent_runtime
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND nullif(current_setting('aiagent.owner_user_id', true), '')::uuid IS NOT NULL
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    AND role = 'assistant'
    AND run_id IS NOT NULL
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    AND nullif(current_setting('aiagent.owner_user_id', true), '')::uuid IS NOT NULL
    AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    AND role = 'assistant'
    AND task_id IS NOT NULL
    AND run_id IS NOT NULL
  );

-- Tool Gateway needs read-only inspection of attached artifact_ids_json for a claimed run.
GRANT SELECT ON agent.ui_messages TO aiagent_tool_gateway;

CREATE POLICY ui_messages_tool_gateway_select ON agent.ui_messages
  FOR SELECT TO aiagent_tool_gateway
  USING (
    tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
  );


-- === 0066_ui_customization_platform_v2.up.sql ===
-- 0066_ui_customization_platform_v2: AI Customization Platform 2.0 canonical 8-table schema
-- (single-row per-workspace CAS/revocation head mutex, multi-extension installations,
-- immutable config snapshots, normalized release dependencies, per-device sync state,
-- namespaced extension KV storage with 16 KiB per-key cap, and immutable marketplace packages).
-- Every table is strictly scoped by (tenant_id, owner_user_id, workspace_id) with
-- FORCED Row Level Security and least-privilege grants for aiagent_api / aiagent_ops.

CREATE TABLE agent.ui_workspace_config_head (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  config_revision bigint NOT NULL DEFAULT 1 CHECK (config_revision >= 1),
  revocation_epoch bigint NOT NULL DEFAULT 1 CHECK (revocation_epoch >= 1),
  active_snapshot_id uuid,
  lkg_snapshot_id uuid,
  host_policy_version text NOT NULL DEFAULT '2.0' CHECK (length(host_policy_version) BETWEEN 1 AND 64),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);

CREATE TABLE agent.ui_extension_installations (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  extension_id text NOT NULL CHECK (length(extension_id) BETWEEN 1 AND 128),
  active_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  lkg_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  previous_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  package_kind text NOT NULL CHECK (package_kind IN ('client-theme','client-ui')),
  enabled boolean NOT NULL DEFAULT false,
  pinned_version text CHECK (pinned_version IS NULL OR length(pinned_version) BETWEEN 1 AND 64),
  auto_update_policy text NOT NULL DEFAULT 'manual' CHECK (auto_update_policy IN ('manual','patch_no_perm_increase')),
  install_source text NOT NULL DEFAULT 'studio' CHECK (install_source IN ('studio','marketplace','import','builtin')),
  source_provenance_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(source_provenance_json) = 'object'),
  user_settings_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(user_settings_json) = 'object'),
  quarantined boolean NOT NULL DEFAULT false,
  quarantine_reason text CHECK (quarantine_reason IS NULL OR length(quarantine_reason) <= 1000),
  crash_count integer NOT NULL DEFAULT 0 CHECK (crash_count >= 0),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id, extension_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_extension_installations_scope_enabled_idx
  ON agent.ui_extension_installations (tenant_id, owner_user_id, workspace_id, package_kind, enabled);

CREATE TABLE agent.ui_config_snapshots (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  parent_revision bigint NOT NULL DEFAULT 0 CHECK (parent_revision >= 0),
  config_revision bigint NOT NULL CHECK (config_revision >= 1),
  snapshot_sha256 text NOT NULL CHECK (length(snapshot_sha256) = 64),
  theme_release_id uuid REFERENCES agent.ui_customization_releases(id) ON DELETE SET NULL,
  theme_sha256 text CHECK (theme_sha256 IS NULL OR length(theme_sha256) = 64),
  active_releases_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(active_releases_json) = 'array'),
  composition_plan_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(composition_plan_json) = 'object'),
  diagnostics_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(diagnostics_json) = 'array'),
  host_policy_version text NOT NULL DEFAULT '2.0' CHECK (length(host_policy_version) BETWEEN 1 AND 64),
  revocation_epoch bigint NOT NULL DEFAULT 1 CHECK (revocation_epoch >= 1),
  status text NOT NULL CHECK (status IN ('CANDIDATE','ACTIVE','LKG','ROLLED_BACK','REVOKED')),
  is_lkg boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  UNIQUE (tenant_id, owner_user_id, workspace_id, config_revision),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_config_snapshots_scope_idx
  ON agent.ui_config_snapshots (tenant_id, owner_user_id, workspace_id, config_revision DESC);

ALTER TABLE agent.ui_workspace_config_head
  ADD CONSTRAINT ui_workspace_config_head_active_snapshot_fk
    FOREIGN KEY (active_snapshot_id) REFERENCES agent.ui_config_snapshots(id) ON DELETE SET NULL,
  ADD CONSTRAINT ui_workspace_config_head_lkg_snapshot_fk
    FOREIGN KEY (lkg_snapshot_id) REFERENCES agent.ui_config_snapshots(id) ON DELETE SET NULL;

CREATE TABLE agent.ui_release_dependencies (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  release_id uuid NOT NULL REFERENCES agent.ui_customization_releases(id) ON DELETE CASCADE,
  depends_on_extension_id text NOT NULL CHECK (length(depends_on_extension_id) BETWEEN 1 AND 128),
  version_range text NOT NULL CHECK (length(version_range) BETWEEN 1 AND 128),
  optional boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id, release_id, depends_on_extension_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_release_dependencies_reverse_idx
  ON agent.ui_release_dependencies (tenant_id, owner_user_id, workspace_id, depends_on_extension_id);

CREATE TABLE agent.ui_device_sync_state (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  device_id text NOT NULL CHECK (length(device_id) BETWEEN 1 AND 128),
  platform text NOT NULL CHECK (platform IN ('windows','web','android','ios')),
  applied_snapshot_id uuid REFERENCES agent.ui_config_snapshots(id) ON DELETE SET NULL,
  applied_config_revision bigint NOT NULL DEFAULT 0 CHECK (applied_config_revision >= 0),
  applied_revocation_epoch bigint NOT NULL DEFAULT 0 CHECK (applied_revocation_epoch >= 0),
  safe_mode_active boolean NOT NULL DEFAULT false,
  device_overrides_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(device_overrides_json) = 'object'),
  last_synced_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id, device_id),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);

CREATE TABLE agent.ui_extension_storage (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  extension_id text NOT NULL CHECK (length(extension_id) BETWEEN 1 AND 128),
  storage_key text NOT NULL CHECK (length(storage_key) BETWEEN 1 AND 128),
  value_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(value_json::text) <= 16384),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id, extension_id, storage_key),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);

CREATE TABLE agent.ui_extension_marketplace_packages (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  extension_id text NOT NULL CHECK (length(extension_id) BETWEEN 1 AND 128),
  version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
  package_kind text NOT NULL CHECK (package_kind IN ('client-theme','client-ui')),
  visibility text NOT NULL DEFAULT 'private' CHECK (visibility IN ('private','workspace','curated')),
  publisher text NOT NULL CHECK (length(publisher) BETWEEN 1 AND 256),
  license text NOT NULL DEFAULT 'UNLICENSED' CHECK (length(license) BETWEEN 1 AND 128),
  provenance_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(provenance_json) = 'object'),
  manifest_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(manifest_json) = 'object'),
  artifact_sha256 text NOT NULL CHECK (length(artifact_sha256) = 64),
  published_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, owner_user_id, workspace_id, extension_id, version),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_extension_marketplace_packages_scope_idx
  ON agent.ui_extension_marketplace_packages (tenant_id, owner_user_id, workspace_id, package_kind, published_at DESC);

CREATE TABLE agent.ui_capability_runtime_guard (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  guard_kind text NOT NULL CHECK (guard_kind IN ('rate_limit','idempotency')),
  guard_key text NOT NULL CHECK (length(guard_key) BETWEEN 1 AND 256),
  payload_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload_json) = 'object' AND octet_length(payload_json::text) <= 65536),
  expires_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, owner_user_id, workspace_id, guard_kind, guard_key),
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE RESTRICT
);
CREATE INDEX ui_capability_runtime_guard_expires_idx
  ON agent.ui_capability_runtime_guard (tenant_id, owner_user_id, workspace_id, guard_kind, expires_at);

-- Data preservation & backfill from 0064 legacy installs
INSERT INTO agent.ui_workspace_config_head (
  tenant_id,
  owner_user_id,
  workspace_id,
  config_revision,
  revocation_epoch,
  updated_at
)
SELECT
  tenant_id,
  owner_user_id,
  workspace_id,
  GREATEST(MAX(revision), 1),
  GREATEST(MAX(revocation_epoch), 1),
  MAX(updated_at)
FROM agent.ui_customization_installs
GROUP BY tenant_id, owner_user_id, workspace_id
ON CONFLICT (tenant_id, owner_user_id, workspace_id) DO NOTHING;

INSERT INTO agent.ui_extension_installations (
  tenant_id,
  owner_user_id,
  workspace_id,
  extension_id,
  active_release_id,
  lkg_release_id,
  previous_release_id,
  package_kind,
  enabled,
  quarantined,
  quarantine_reason,
  crash_count,
  revision,
  updated_at
)
SELECT
  i.tenant_id,
  i.owner_user_id,
  i.workspace_id,
  r.extension_id,
  i.active_release_id,
  i.lkg_release_id,
  i.previous_release_id,
  i.package_kind,
  (i.active_release_id IS NOT NULL),
  (r.status = 'QUARANTINED'),
  r.quarantine_reason,
  r.crash_count,
  i.revision,
  i.updated_at
FROM agent.ui_customization_installs i
JOIN agent.ui_customization_releases r
  ON r.id = COALESCE(i.active_release_id, i.lkg_release_id, i.previous_release_id)
 AND r.tenant_id = i.tenant_id
 AND r.owner_user_id = i.owner_user_id
 AND r.workspace_id = i.workspace_id
ON CONFLICT (tenant_id, owner_user_id, workspace_id, extension_id) DO NOTHING;

REVOKE ALL ON
  agent.ui_workspace_config_head,
  agent.ui_extension_installations,
  agent.ui_config_snapshots,
  agent.ui_release_dependencies,
  agent.ui_device_sync_state,
  agent.ui_extension_storage,
  agent.ui_extension_marketplace_packages,
  agent.ui_capability_runtime_guard
FROM PUBLIC;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'ui_workspace_config_head',
    'ui_extension_installations',
    'ui_config_snapshots',
    'ui_release_dependencies',
    'ui_device_sync_state',
    'ui_extension_storage',
    'ui_extension_marketplace_packages',
    'ui_capability_runtime_guard'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY ui_customization_v2_tenant_isolation ON agent.%I TO aiagent_api '
      'USING (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL '
      'AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid) '
      'WITH CHECK (tenant_id = nullif(current_setting(''aiagent.tenant_id'', true), '''')::uuid '
      'AND nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid IS NOT NULL '
      'AND owner_user_id = nullif(current_setting(''aiagent.owner_user_id'', true), '''')::uuid)',
      t
    );
    EXECUTE format(
      'CREATE POLICY ui_customization_v2_ops_read ON agent.%I FOR SELECT TO aiagent_ops USING (true)',
      t
    );
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON
  agent.ui_workspace_config_head,
  agent.ui_extension_installations,
  agent.ui_config_snapshots,
  agent.ui_release_dependencies,
  agent.ui_device_sync_state,
  agent.ui_extension_storage,
  agent.ui_extension_marketplace_packages,
  agent.ui_capability_runtime_guard
TO aiagent_api;

GRANT SELECT ON
  agent.ui_workspace_config_head,
  agent.ui_extension_installations,
  agent.ui_config_snapshots,
  agent.ui_release_dependencies,
  agent.ui_device_sync_state,
  agent.ui_extension_storage,
  agent.ui_extension_marketplace_packages,
  agent.ui_capability_runtime_guard
TO aiagent_ops;


-- === 0067_r17_x_connector_sentinel_authority.up.sql ===
-- 0067_r17_x_connector_sentinel_authority: Allow x_connector_runtime nonces in Sentinel,
-- grant Sentinel least-privilege metadata-only read access to credential_refs & event_subscriptions,
-- and provide SECURITY DEFINER browser handoff provisioning RPC for least-privilege aiagent_api.

ALTER TABLE agent.connector_control_nonces
  DROP CONSTRAINT IF EXISTS connector_control_nonces_operation_check;

ALTER TABLE agent.connector_control_nonces
  ADD CONSTRAINT connector_control_nonces_operation_check
  CHECK (operation IN ('oauth_exchange', 'oauth_refresh', 'connection_test', 'x_connector_runtime'));

-- Least-privilege metadata-only SELECT on connector_credential_refs for Sentinel
-- (strictly excludes sealed_nonce and sealed_ciphertext).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'agent'
      AND tablename = 'connector_credential_refs'
      AND policyname = 'connector_credential_refs_sentinel_meta_read'
  ) THEN
    CREATE POLICY connector_credential_refs_sentinel_meta_read
      ON agent.connector_credential_refs
      FOR SELECT TO aiagent_sentinel
      USING (true);
  END IF;
END $$;

GRANT SELECT (
  tenant_id,
  owner_user_id,
  workspace_id,
  credential_ref,
  provider_id,
  credential_type,
  bound_origin,
  granted_scopes,
  secret_version,
  state,
  expires_at,
  revoked_at
) ON agent.connector_credential_refs TO aiagent_sentinel;

-- Least-privilege column-limited SELECT on event_subscriptions for Sentinel
-- (strictly excludes encrypted webhook secret_nonce / secret_ciphertext columns).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'agent'
      AND tablename = 'event_subscriptions'
      AND policyname = 'event_subscriptions_sentinel_read'
  ) THEN
    CREATE POLICY event_subscriptions_sentinel_read
      ON agent.event_subscriptions
      FOR SELECT TO aiagent_sentinel
      USING (true);
  END IF;
END $$;

GRANT SELECT (
  tenant_id,
  id,
  owner_user_id,
  workspace_id,
  provider,
  transport,
  status,
  eligibility_state,
  revoked_at,
  generation,
  filter_rules_json,
  purpose
) ON agent.event_subscriptions TO aiagent_sentinel;

-- Least-privilege SECURITY DEFINER RPC for provisioning a dedicated X browser handoff session
-- from aiagent_api without widening table-level INSERT/UPDATE privileges on agent.runs or agent.browser_sessions.
CREATE OR REPLACE FUNCTION agent.browser_session_provision_handoff(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_session uuid,
  p_task uuid,
  p_run uuid,
  p_provider text,
  p_login_url text DEFAULT 'https://x.com/i/flow/login'
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_incarnation bigint;
  v_worker text;
  v_ctx_tenant text;
BEGIN
  v_ctx_tenant := nullif(current_setting('aiagent.tenant_id', true), '');
  IF v_ctx_tenant IS NULL OR v_ctx_tenant::uuid <> p_tenant THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = 'insufficient_privilege';
  END IF;

  IF p_provider NOT IN ('twifork', 'twscrape') THEN
    RAISE EXCEPTION 'INVALID_HANDOFF_PROVIDER' USING ERRCODE = 'check_violation';
  END IF;

  IF p_login_url IS NULL OR p_login_url NOT LIKE 'https://x.com/%' THEN
    RAISE EXCEPTION 'INVALID_HANDOFF_LOGIN_URL' USING ERRCODE = 'check_violation';
  END IF;

  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RAISE EXCEPTION 'INACTIVE_SCOPE' USING ERRCODE = 'check_violation';
  END IF;

  SELECT restore_incarnation INTO v_incarnation FROM agent.schema_control WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONTROL_MISSING' USING ERRCODE = 'check_violation';
  END IF;

  v_worker := 'x_handoff_provision:' || p_provider;

  INSERT INTO agent.tasks(tenant_id, id, owner_user_id, workspace_id, profile_code, status_code, goal_revision)
  VALUES (p_tenant, p_task, p_owner, p_workspace, 'default', 'RUNNING', 1);

  INSERT INTO agent.task_goal_revisions(
    tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id
  ) VALUES (
    p_tenant, p_task, 1, 'x-handoff:' || p_provider, repeat('0', 64), p_owner
  );

  INSERT INTO agent.runs(
    tenant_id, id, task_id, attempt_no, input_goal_revision, status_code,
    lease_epoch, lease_owner_ref, lease_expires_at, restore_incarnation
  ) VALUES (
    p_tenant, p_run, p_task, 1, 1, 'RUNNING',
    1, v_worker, clock_timestamp() + interval '15 minutes', v_incarnation
  );

  UPDATE agent.tasks SET active_run_id = p_run WHERE tenant_id = p_tenant AND id = p_task;

  PERFORM agent.browser_session_register(p_tenant, p_session, p_owner, p_task, p_run, 1, 1, v_worker);

  UPDATE agent.browser_sessions
     SET current_url = p_login_url
   WHERE tenant_id = p_tenant AND id = p_session;
END $$;

REVOKE ALL ON FUNCTION agent.browser_session_provision_handoff(uuid, uuid, uuid, uuid, uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.browser_session_provision_handoff(uuid, uuid, uuid, uuid, uuid, uuid, text, text)
  TO aiagent_api, aiagent_tool_gateway, aiagent_runtime, aiagent_ops;


-- === 0068_device_consents_workspace_read_native.up.sql ===
-- 0068: Allow 'workspace_read_native' capability_kind in agent.device_consents (R11-05).
-- Additive forward-only constraint update aligning PostgreSQL schema with ALLOWED_CAPABILITY_KINDS.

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
        'android_adb',
        'workspace_read_native'
    ));

-- Permit aiagent_tool_gateway to take SELECT ... FOR SHARE row locks on agent.device_consents
-- (PostgreSQL requires UPDATE privilege on at least one column for FOR SHARE).
GRANT UPDATE (updated_at) ON agent.device_consents TO aiagent_tool_gateway;


-- === 0069_mmi_artifacts_audio_video_formats.up.sql ===
-- 0069_mmi_artifacts_audio_video_formats: Allow isolated ASR audio/video formats in agent.mmi_artifacts.detected_format.
ALTER TABLE agent.mmi_artifacts
  DROP CONSTRAINT IF EXISTS mmi_artifacts_detected_format_check;

ALTER TABLE agent.mmi_artifacts
  ADD CONSTRAINT mmi_artifacts_detected_format_check
  CHECK (detected_format IN (
    'pdf','png','jpeg','webp','csv','tsv','xlsx','docx','pptx',
    'wav','mp3','m4a','flac','ogg','webm','mp4','mkv','mov'
  ));


-- === 0070_device_gateway_pairing_rls.up.sql ===
-- 0069_device_gateway_pairing_rls: Unify API Pairing and Device Gateway WSS Pairing (R11-05).
-- Adds single-use `wss_consumed_at` replay fence on `agent.device_pairing_requests`
-- and grants least-privilege tenant-scoped RLS SELECT + column-scoped UPDATE to
-- `aiagent_relay` and `aiagent_tool_gateway` (no INSERT or DELETE).

ALTER TABLE agent.device_pairing_requests
    ADD COLUMN IF NOT EXISTS wss_consumed_at timestamptz;

CREATE POLICY device_pairing_relay_tenant ON agent.device_pairing_requests
    TO aiagent_relay, aiagent_tool_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT ON agent.device_pairing_requests TO aiagent_relay, aiagent_tool_gateway;
GRANT UPDATE (public_key, binding_digest, verification_code_digest, state, failures, consumed_at, wss_consumed_at)
    ON agent.device_pairing_requests TO aiagent_relay, aiagent_tool_gateway;


-- === 0071_camp_k2_privacy_lifecycle.up.sql ===
-- 0071_camp_k2_privacy_lifecycle: CAMP-K Phase K2 Privacy Lifecycle Tables (SPEC-GAP-0105, R16-01..R16-05).
-- Adds tenant-isolated, FORCE-RLS-enforced tables for Legal Holds (with expiry & scope propagation),
-- opt-in Retention Policies, durable DSAR Export / Multi-store Erasure / Retention GC jobs,
-- per-store erasure step plans, durable restore-reappearance prevention tombstones,
-- and durable retention scheduler cursors.

CREATE TABLE IF NOT EXISTS agent.privacy_legal_holds (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    subject_type text NOT NULL CHECK (subject_type IN ('user', 'workspace', 'tenant')),
    subject_id uuid NOT NULL,
    reason text NOT NULL,
    placed_by uuid NOT NULL,
    placed_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    scope_propagation text NOT NULL DEFAULT 'cascade' CHECK (scope_propagation IN ('cascade', 'strict')),
    released_at timestamptz,
    released_by uuid,
    metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_privacy_legal_holds_active
    ON agent.privacy_legal_holds (tenant_id, subject_type, subject_id)
    WHERE released_at IS NULL;

CREATE TABLE IF NOT EXISTS agent.privacy_retention_policies (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    data_category text NOT NULL CHECK (data_category IN (
        'messages', 'runs', 'domain_events', 'artifacts', 'memories', 'audit_logs', 'privacy_jobs'
    )),
    retention_days integer NOT NULL CHECK (retention_days >= 1 AND retention_days <= 3650),
    enabled boolean NOT NULL DEFAULT false,
    updated_by uuid NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, data_category)
);

CREATE TABLE IF NOT EXISTS agent.privacy_jobs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    workspace_id uuid,
    kind text NOT NULL CHECK (kind IN ('dsar_export', 'erasure', 'retention_gc')),
    subject_type text NOT NULL CHECK (subject_type IN ('user', 'workspace', 'tenant')),
    subject_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN (
        'previewed', 'queued', 'running', 'partial', 'retryable',
        'completed', 'blocked_legal_hold', 'cancelled', 'failed'
    )),
    confirm_token_sha256 text,
    confirm_token_expires_at timestamptz,
    preview_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    receipt_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    progress_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    artifact_path text,
    artifact_sha256 text,
    artifact_bytes bigint,
    artifact_expires_at timestamptz,
    lease_owner text,
    lease_expires_at timestamptz,
    cancel_requested_at timestamptz,
    error_code text,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_privacy_jobs_tenant_created
    ON agent.privacy_jobs (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_privacy_jobs_pending
    ON agent.privacy_jobs (status, lease_expires_at)
    WHERE status IN ('queued', 'running', 'partial', 'retryable');

CREATE TABLE IF NOT EXISTS agent.privacy_erasure_steps (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    job_id uuid NOT NULL REFERENCES agent.privacy_jobs(id) ON DELETE CASCADE,
    store_id text NOT NULL,
    store_kind text NOT NULL CHECK (store_kind IN ('postgres', 'blob_store', 'tombstone_log', 'audit_log')),
    status text NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed', 'retryable')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    lease_owner text,
    lease_expires_at timestamptz,
    deleted_count integer NOT NULL DEFAULT 0 CHECK (deleted_count >= 0),
    verified_count integer NOT NULL DEFAULT 0 CHECK (verified_count >= 0),
    last_error text,
    metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (job_id, store_id)
);

CREATE INDEX IF NOT EXISTS idx_privacy_erasure_steps_job
    ON agent.privacy_erasure_steps (tenant_id, job_id, status);

CREATE TABLE IF NOT EXISTS agent.privacy_erasure_tombstones (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    subject_type text NOT NULL CHECK (subject_type IN ('user', 'workspace', 'tenant')),
    subject_id uuid NOT NULL,
    store_id text NOT NULL,
    erased_at timestamptz NOT NULL DEFAULT now(),
    job_id uuid NOT NULL REFERENCES agent.privacy_jobs(id) ON DELETE CASCADE,
    receipt_sha256 text NOT NULL,
    UNIQUE (tenant_id, subject_type, subject_id, store_id, job_id)
);

CREATE INDEX IF NOT EXISTS idx_privacy_erasure_tombstones_subject
    ON agent.privacy_erasure_tombstones (tenant_id, subject_type, subject_id, store_id);

CREATE TABLE IF NOT EXISTS agent.privacy_retention_cursors (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    data_category text NOT NULL CHECK (data_category IN (
        'messages', 'runs', 'domain_events', 'artifacts', 'memories', 'audit_logs', 'privacy_jobs'
    )),
    cursor_ts timestamptz,
    cursor_id uuid,
    lease_owner text,
    lease_expires_at timestamptz,
    retry_count integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    last_run_at timestamptz,
    last_error text,
    status text NOT NULL DEFAULT 'idle' CHECK (status IN (
        'idle', 'running', 'completed', 'blocked_legal_hold', 'retryable', 'failed'
    )),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, data_category)
);

CREATE INDEX IF NOT EXISTS idx_privacy_retention_cursors_tenant
    ON agent.privacy_retention_cursors (tenant_id, status, updated_at);

-- Strict tenant isolation with FORCE ROW LEVEL SECURITY on all privacy tables.
ALTER TABLE agent.privacy_legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_legal_holds FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_retention_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_erasure_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_erasure_steps FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_erasure_tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_erasure_tombstones FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_retention_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.privacy_retention_cursors FORCE ROW LEVEL SECURITY;

CREATE POLICY privacy_legal_holds_tenant_iso ON agent.privacy_legal_holds
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_retention_policies_tenant_iso ON agent.privacy_retention_policies
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_jobs_tenant_iso ON agent.privacy_jobs
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_erasure_steps_tenant_iso ON agent.privacy_erasure_steps
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_erasure_tombstones_tenant_iso ON agent.privacy_erasure_tombstones
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_retention_cursors_tenant_iso ON agent.privacy_retention_cursors
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON agent.privacy_legal_holds TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.privacy_legal_holds TO aiagent_runtime;

GRANT SELECT, INSERT, UPDATE ON agent.privacy_retention_policies TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.privacy_retention_policies TO aiagent_runtime;

GRANT SELECT, INSERT, UPDATE ON agent.privacy_jobs TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE ON agent.privacy_erasure_steps TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT ON agent.privacy_erasure_tombstones TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE ON agent.privacy_retention_cursors TO aiagent_api, aiagent_runtime, aiagent_ops;

-- Narrow tenant-scoped policies & grants so aiagent_runtime worker can execute
-- queued DSAR exports, erasure resume, and opt-in retention GC strictly inside tenant context.
CREATE POLICY privacy_runtime_ui_messages_delete ON agent.ui_messages
    FOR DELETE TO aiagent_runtime
    USING (
        tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
        AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    );

CREATE POLICY privacy_runtime_ui_notes_scope ON agent.ui_notes
    FOR ALL TO aiagent_runtime
    USING (
        tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
        AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    )
    WITH CHECK (
        tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
        AND owner_user_id = nullif(current_setting('aiagent.owner_user_id', true), '')::uuid
    );

CREATE POLICY privacy_runtime_web_extraction_scope ON agent.web_extraction_artifacts
    FOR ALL TO aiagent_runtime
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_runtime_generated_artifacts_scope ON agent.generated_artifacts
    FOR ALL TO aiagent_runtime
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_runtime_mmi_artifacts_scope ON agent.mmi_artifacts
    FOR ALL TO aiagent_runtime
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY privacy_runtime_memory_records_scope ON agent.memory_records
    FOR ALL TO aiagent_runtime
    USING (
        tenant_id::text = current_setting('aiagent.memory_tenant', true)
        AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
        AND task_id::text = current_setting('aiagent.memory_task', true)
    )
    WITH CHECK (
        tenant_id::text = current_setting('aiagent.memory_tenant', true)
        AND owner_user_id::text = current_setting('aiagent.memory_owner', true)
        AND task_id::text = current_setting('aiagent.memory_task', true)
    );

GRANT DELETE ON agent.ui_messages TO aiagent_runtime;
GRANT SELECT, DELETE ON agent.ui_notes TO aiagent_runtime;
GRANT SELECT, DELETE ON agent.web_extraction_artifacts TO aiagent_runtime;
GRANT SELECT, UPDATE ON agent.generated_artifacts TO aiagent_runtime;
GRANT SELECT, UPDATE ON agent.mmi_artifacts TO aiagent_runtime;
GRANT SELECT, UPDATE ON agent.memory_records TO aiagent_runtime;
GRANT SELECT, INSERT ON agent.audit_records TO aiagent_runtime;

-- Narrow SECURITY DEFINER work-discovery function for the runtime worker scheduler.
-- Returns only opaque IDs (work_kind, tenant_id, job_id, data_category) without exposing
-- any personal data, allowing the worker to open per-tenant RLS-isolated transactions.
CREATE OR REPLACE FUNCTION agent.privacy_list_pending_work(p_limit integer DEFAULT 50)
RETURNS TABLE (
    work_kind text,
    tenant_id uuid,
    job_id uuid,
    data_category text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = agent, pg_temp
AS $$
    (
        SELECT
            CASE
                WHEN j.kind = 'dsar_export' THEN 'dsar_export'
                WHEN j.kind = 'erasure' THEN 'erasure_resume'
                ELSE 'retention_gc'
            END AS work_kind,
            j.tenant_id,
            j.id AS job_id,
            NULL::text AS data_category
        FROM agent.privacy_jobs j
        WHERE (
            j.kind = 'dsar_export'
            AND (
                j.status = 'queued'
                OR (j.status = 'running' AND j.lease_expires_at IS NOT NULL AND j.lease_expires_at <= now())
            )
        )
        OR (
            j.kind = 'erasure'
            AND (
                j.status IN ('partial', 'retryable')
                OR (j.status = 'running' AND j.lease_expires_at IS NOT NULL AND j.lease_expires_at <= now())
            )
        )
        ORDER BY j.created_at ASC
        LIMIT GREATEST(1, LEAST(p_limit, 200))
    )
    UNION ALL
    (
        SELECT DISTINCT ON (p.tenant_id)
            'retention_gc'::text AS work_kind,
            p.tenant_id,
            NULL::uuid AS job_id,
            p.data_category
        FROM agent.privacy_retention_policies p
        LEFT JOIN agent.privacy_retention_cursors c
            ON c.tenant_id = p.tenant_id AND c.data_category = p.data_category
        WHERE p.enabled = true
          AND (
              c.id IS NULL
              OR (
                  c.status <> 'running'
                  AND (c.lease_expires_at IS NULL OR c.lease_expires_at <= now())
              )
              OR (c.status = 'running' AND c.lease_expires_at IS NOT NULL AND c.lease_expires_at <= now())
          )
        ORDER BY p.tenant_id, p.data_category ASC
        LIMIT GREATEST(1, LEAST(p_limit, 200))
    )
    LIMIT GREATEST(1, LEAST(p_limit, 200));
$$;

REVOKE ALL ON FUNCTION agent.privacy_list_pending_work(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.privacy_list_pending_work(integer) TO aiagent_runtime, aiagent_ops;

-- System-wide post-restore erasure tombstone reconciliation state (mirrors agent.memory_restore_state).
CREATE TABLE IF NOT EXISTS agent.privacy_restore_state (
    restore_incarnation bigint PRIMARY KEY CHECK (restore_incarnation >= 1),
    status text NOT NULL CHECK (status IN ('pending', 'reconciled', 'conflict_legal_hold', 'failed')),
    external_generation bigint NOT NULL DEFAULT 0 CHECK (external_generation >= 0),
    tombstone_chain_head char(64) NOT NULL CHECK (tombstone_chain_head ~ '^[0-9a-f]{64}$'),
    tombstones_processed integer NOT NULL DEFAULT 0 CHECK (tombstones_processed >= 0),
    conflict_count integer NOT NULL DEFAULT 0 CHECK (conflict_count >= 0),
    conflicts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    reconciled_at timestamptz,
    reconciled_by text NOT NULL DEFAULT 'ops-restore' CHECK (length(reconciled_by) BETWEEN 1 AND 200),
    updated_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON agent.privacy_restore_state FROM PUBLIC;
GRANT SELECT ON agent.privacy_restore_state TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT INSERT, UPDATE ON agent.privacy_restore_state TO aiagent_ops;


-- === 0072_camp_a_agent_runtime_closure.up.sql ===
-- 0072_camp_a_agent_runtime_closure: CAMP-A Agent Runtime Product Integration & Execution Loop Closure.
-- Adds tenant-isolated, FORCE-RLS-enforced tables for:
--   1. agent.task_goal_specs          (R1: append-only typed GoalSpec & Hard Constraint authority)
--   2. agent.run_execution_plans      (R2/R8: durable DAG execution plans, replanning & loop-guard state)
--   3. agent.run_verifications        (R3: append-only independent ResultVerifier ledger)
--   4. agent.subagent_delegations     (R5: parent/child Task+Run delegation & atomic budget reservation)
--   5. agent.sandbox_pipeline_runs    (R6: durable SandboxToolPipeline checkpoints & effect receipts)
--   6. agent.control_command_receipts (R9: Idempotency-Key + If-Match control receipts)

-- ------------------------------------------------------------------ 1. R1 Typed Goal & Hard Constraints
CREATE TABLE IF NOT EXISTS agent.task_goal_specs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    task_id uuid NOT NULL,
    goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
    owner_user_id uuid NOT NULL,
    goal_id text NOT NULL CHECK (length(goal_id) BETWEEN 1 AND 200),
    objective text NOT NULL CHECK (length(objective) BETWEEN 1 AND 20000),
    acceptance_criteria_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(acceptance_criteria_json) = 'array'),
    hard_constraints_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(hard_constraints_json) = 'array'),
    soft_preferences_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(soft_preferences_json) = 'array'),
    allowed_tools_json jsonb DEFAULT NULL CHECK (allowed_tools_json IS NULL OR jsonb_typeof(allowed_tools_json) = 'array'),
    forbidden_actions_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(forbidden_actions_json) = 'array'),
    budget_micro_usd bigint CHECK (budget_micro_usd IS NULL OR budget_micro_usd >= 0),
    deadline_at timestamptz,
    required_approvals_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(required_approvals_json) = 'array'),
    evidence_requirements_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_requirements_json) = 'array'),
    source text NOT NULL DEFAULT 'user' CHECK (source IN ('user', 'steer', 'delegation')),
    parent_authority_json jsonb CHECK (parent_authority_json IS NULL OR jsonb_typeof(parent_authority_json) = 'object'),
    immutable_sha256 char(64) NOT NULL CHECK (immutable_sha256 ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, task_id, goal_revision),
    FOREIGN KEY (tenant_id, task_id, goal_revision)
        REFERENCES agent.task_goal_revisions(tenant_id, task_id, revision) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_task_goal_specs_task_rev
    ON agent.task_goal_specs (tenant_id, task_id, goal_revision DESC);

CREATE OR REPLACE FUNCTION agent.forbid_mutation_unless_privacy_erasure()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('aiagent.privacy_erasure', true) = '1' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'append-only table % cannot be modified', TG_TABLE_NAME
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER task_goal_specs_append_only
    BEFORE UPDATE OR DELETE ON agent.task_goal_specs
    FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation_unless_privacy_erasure();

-- ------------------------------------------------------------------ 2. R2/R8 Execution Plans & Loop Guard
CREATE TABLE IF NOT EXISTS agent.run_execution_plans (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    task_id uuid NOT NULL,
    run_id uuid NOT NULL,
    goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
    plan_revision integer NOT NULL DEFAULT 1 CHECK (plan_revision >= 1),
    replan_count integer NOT NULL DEFAULT 0 CHECK (replan_count >= 0),
    replan_reason text NOT NULL DEFAULT 'initial',
    steps_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(steps_json) = 'array'),
    control_status text NOT NULL DEFAULT 'running'
        CHECK (control_status IN ('running', 'paused', 'cancelled', 'completed', 'partial', 'failed')),
    steer_notes_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(steer_notes_json) = 'array'),
    loop_guard_state_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(loop_guard_state_json) = 'object'),
    planner_llm_calls integer NOT NULL DEFAULT 0 CHECK (planner_llm_calls >= 0),
    planner_latency_ms integer NOT NULL DEFAULT 0 CHECK (planner_latency_ms >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, run_id, plan_revision),
    FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_run_execution_plans_run
    ON agent.run_execution_plans (tenant_id, run_id, plan_revision DESC);

-- ------------------------------------------------------------------ 3. R3 Independent Verification Ledger
CREATE TABLE IF NOT EXISTS agent.run_verifications (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    task_id uuid NOT NULL,
    run_id uuid NOT NULL,
    goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
    verification_seq integer NOT NULL CHECK (verification_seq >= 1),
    verdict text NOT NULL CHECK (verdict IN (
        'VERIFIED', 'PARTIALLY_VERIFIED', 'FAILED', 'INCONCLUSIVE',
        'USER_INPUT_REQUIRED', 'EXTERNAL_GATE_PENDING'
    )),
    verifier_kind text NOT NULL DEFAULT 'deterministic'
        CHECK (verifier_kind IN ('deterministic', 'evidence', 'independent', 'composite')),
    report_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(report_json) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, run_id, verification_seq),
    FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_run_verifications_run
    ON agent.run_verifications (tenant_id, run_id, verification_seq DESC);

CREATE TRIGGER run_verifications_append_only
    BEFORE UPDATE OR DELETE ON agent.run_verifications
    FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation_unless_privacy_erasure();

-- ------------------------------------------------------------------ 4. R5 Subagent Delegations
CREATE TABLE IF NOT EXISTS agent.subagent_delegations (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    parent_task_id uuid NOT NULL,
    parent_run_id uuid NOT NULL,
    child_task_id uuid,
    child_run_id uuid,
    subagent_id text NOT NULL CHECK (length(subagent_id) BETWEEN 1 AND 200),
    role text NOT NULL CHECK (length(role) BETWEEN 1 AND 128),
    execution_mode text NOT NULL DEFAULT 'child_run' CHECK (execution_mode IN ('in_process', 'child_run')),
    depth integer NOT NULL CHECK (depth >= 1 AND depth <= 8),
    allowed_tools_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(allowed_tools_json) = 'array'),
    reserved_micro_usd bigint NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
    spent_micro_usd bigint NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled', 'budget_exceeded')),
    verification_verdict text CHECK (verification_verdict IS NULL OR verification_verdict IN (
        'VERIFIED', 'PARTIALLY_VERIFIED', 'FAILED', 'INCONCLUSIVE',
        'USER_INPUT_REQUIRED', 'EXTERNAL_GATE_PENDING'
    )),
    result_summary text,
    evidence_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_ids_json) = 'array'),
    error_message text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    settled_at timestamptz,
    UNIQUE (tenant_id, parent_run_id, subagent_id),
    FOREIGN KEY (tenant_id, parent_task_id) REFERENCES agent.tasks(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, parent_run_id) REFERENCES agent.runs(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, child_task_id) REFERENCES agent.tasks(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, child_run_id) REFERENCES agent.runs(tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_subagent_delegations_parent
    ON agent.subagent_delegations (tenant_id, parent_run_id, status);

CREATE INDEX IF NOT EXISTS idx_subagent_delegations_child
    ON agent.subagent_delegations (tenant_id, child_task_id)
    WHERE child_task_id IS NOT NULL;

-- ------------------------------------------------------------------ 5. R6 Sandbox Tool Pipeline Runs
CREATE TABLE IF NOT EXISTS agent.sandbox_pipeline_runs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    task_id uuid NOT NULL,
    run_id uuid NOT NULL,
    pipeline_id text NOT NULL CHECK (length(pipeline_id) BETWEEN 1 AND 200),
    steps_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(steps_json) = 'array'),
    completed_outputs_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(completed_outputs_json) = 'object'),
    artifact_refs_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(artifact_refs_json) = 'object'),
    attempts_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attempts_json) = 'object'),
    effect_receipts_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(effect_receipts_json) = 'object'),
    status text NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'succeeded', 'failed', 'cancelled', 'awaiting_approval')),
    failed_step_id text,
    error_message text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, run_id, pipeline_id),
    FOREIGN KEY (tenant_id, task_id) REFERENCES agent.tasks(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sandbox_pipeline_runs_run
    ON agent.sandbox_pipeline_runs (tenant_id, run_id, updated_at DESC);

-- ------------------------------------------------------------------ 6. R9 Control Command Receipts
CREATE TABLE IF NOT EXISTS agent.control_command_receipts (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    actor_user_id uuid NOT NULL,
    command_kind text NOT NULL CHECK (command_kind IN ('steer', 'cancel', 'pause', 'resume', 'approve', 'reject')),
    target_id uuid NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    expected_revision bigint,
    resulting_revision bigint,
    http_status integer NOT NULL DEFAULT 200,
    response_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(response_json) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, actor_user_id, command_kind, target_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_control_command_receipts_target
    ON agent.control_command_receipts (tenant_id, target_id, created_at DESC);

-- ------------------------------------------------------------------ RLS & Least-Privilege Grants
ALTER TABLE agent.task_goal_specs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.task_goal_specs FORCE ROW LEVEL SECURITY;

ALTER TABLE agent.run_execution_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.run_execution_plans FORCE ROW LEVEL SECURITY;

ALTER TABLE agent.run_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.run_verifications FORCE ROW LEVEL SECURITY;

ALTER TABLE agent.subagent_delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.subagent_delegations FORCE ROW LEVEL SECURITY;

ALTER TABLE agent.sandbox_pipeline_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.sandbox_pipeline_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE agent.control_command_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.control_command_receipts FORCE ROW LEVEL SECURITY;

CREATE POLICY task_goal_specs_tenant_iso ON agent.task_goal_specs
    TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway, aiagent_relay, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY run_execution_plans_tenant_iso ON agent.run_execution_plans
    TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY run_verifications_tenant_iso ON agent.run_verifications
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY subagent_delegations_tenant_iso ON agent.subagent_delegations
    TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY sandbox_pipeline_runs_tenant_iso ON agent.sandbox_pipeline_runs
    TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY control_command_receipts_tenant_iso ON agent.control_command_receipts
    TO aiagent_api, aiagent_runtime, aiagent_ops
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT ON agent.task_goal_specs TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;
GRANT DELETE ON agent.task_goal_specs, agent.run_execution_plans, agent.run_verifications, agent.subagent_delegations, agent.sandbox_pipeline_runs, agent.control_command_receipts TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.task_goal_specs TO aiagent_model_gateway, aiagent_tool_gateway;

GRANT SELECT, INSERT, UPDATE ON agent.run_execution_plans TO aiagent_runtime, aiagent_ops;
GRANT SELECT ON agent.run_execution_plans TO aiagent_api, aiagent_model_gateway;

GRANT SELECT, INSERT ON agent.run_verifications TO aiagent_runtime, aiagent_ops;
GRANT SELECT ON agent.run_verifications TO aiagent_api;

GRANT SELECT, INSERT, UPDATE ON agent.subagent_delegations TO aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE ON agent.subagent_delegations TO aiagent_api;
GRANT SELECT ON agent.subagent_delegations TO aiagent_model_gateway, aiagent_tool_gateway;

GRANT SELECT, INSERT, UPDATE ON agent.sandbox_pipeline_runs TO aiagent_runtime, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.sandbox_pipeline_runs TO aiagent_api;

GRANT SELECT, INSERT ON agent.control_command_receipts TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.control_command_receipts TO aiagent_runtime;


CREATE TRIGGER control_command_receipts_append_only
    BEFORE UPDATE OR DELETE ON agent.control_command_receipts
    FOR EACH ROW EXECUTE FUNCTION agent.forbid_mutation_unless_privacy_erasure();

-- Narrow metadata-only read for ModelGateway structured compaction anchors (R7)
GRANT SELECT (id, tenant_id, run_id, tool_key, decision_code, requested_at)
    ON agent.approval_records TO aiagent_model_gateway;
GRANT EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) TO aiagent_api;

-- Narrow SECURITY DEFINER child-run creation helper so aiagent_runtime can spawn
-- durable delegated child runs without gaining direct INSERT on agent.run_checkpoints,
-- agent.runs, agent.tasks, or agent.task_goal_revisions (preserves least-privilege boundary).
CREATE OR REPLACE FUNCTION agent.create_delegated_child_run_records(
    p_tenant_id uuid,
    p_parent_task_id uuid,
    p_parent_run_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid,
    p_child_task_id uuid,
    p_child_run_id uuid,
    p_seed_cp_id uuid,
    p_profile_code text,
    p_objective text,
    p_goal_sha256 text,
    p_allowed_models text[],
    p_restore_incarnation bigint,
    p_budget_micro_usd bigint,
    p_seed_entry jsonb,
    p_snapshot_sha256 text,
    p_expected_lease_epoch bigint DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, agent
AS $$
DECLARE
    v_ctx_tenant uuid;
    v_parent_status text;
    v_parent_task uuid;
    v_parent_cap bigint;
    v_parent_owner uuid;
    v_parent_ws uuid;
    v_parent_profile text;
    v_parent_deadline timestamptz;
    v_parent_models text[];
    v_parent_incarnation bigint;
    v_parent_lease_epoch bigint;
    v_parent_lease_exp timestamptz;
    v_cancel_req boolean;
    v_pause_req boolean;
    v_live_incarnation bigint;
    v_parent_settle_status text;
    v_parent_own_spent bigint;
    v_children_committed bigint;
    v_committed bigint;
BEGIN
    v_ctx_tenant := nullif(current_setting('aiagent.tenant_id', true), '')::uuid;
    IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch for delegated child creation';
    END IF;

    SELECT restore_incarnation INTO v_live_incarnation FROM agent.schema_control LIMIT 1;

    SELECT r.task_id, r.status_code, r.max_cost_micro_usd, r.allowed_models,
           r.restore_incarnation, r.lease_epoch, r.lease_expires_at,
           r.cancel_requested, r.pause_requested,
           t.owner_user_id, t.workspace_id, t.profile_code, t.deadline_at
      INTO v_parent_task, v_parent_status, v_parent_cap, v_parent_models,
           v_parent_incarnation, v_parent_lease_epoch, v_parent_lease_exp,
           v_cancel_req, v_pause_req,
           v_parent_owner, v_parent_ws, v_parent_profile, v_parent_deadline
      FROM agent.runs r
      JOIN agent.tasks t ON t.tenant_id = r.tenant_id AND t.id = r.task_id
     WHERE r.tenant_id = p_tenant_id AND r.id = p_parent_run_id
       FOR UPDATE OF r;

    IF NOT FOUND OR v_parent_task <> p_parent_task_id THEN
        RAISE EXCEPTION 'parent run not found for parent task';
    END IF;
    IF v_parent_owner <> p_owner_user_id OR v_parent_ws <> p_workspace_id THEN
        RAISE EXCEPTION 'child owner/workspace must match parent task';
    END IF;
    IF v_parent_profile <> p_profile_code THEN
        RAISE EXCEPTION 'child profile_code must match parent task profile';
    END IF;
    IF v_parent_incarnation <> p_restore_incarnation OR (v_live_incarnation IS NOT NULL AND v_parent_incarnation <> v_live_incarnation) THEN
        RAISE EXCEPTION 'restore_incarnation mismatch for delegated child creation';
    END IF;
    IF p_allowed_models IS NULL OR cardinality(p_allowed_models) = 0 OR NOT (p_allowed_models <@ v_parent_models) THEN
        RAISE EXCEPTION 'child allowed_models must be a non-empty subset of parent allowed_models';
    END IF;
    IF v_parent_status IN ('SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'CANCELLING', 'EXPIRED', 'BUDGET_EXHAUSTED')
       OR v_cancel_req OR v_pause_req THEN
        RAISE EXCEPTION 'parent run status % (cancel=% pause=%) cannot spawn subagents', v_parent_status, v_cancel_req, v_pause_req;
    END IF;
    IF p_expected_lease_epoch IS NOT NULL THEN
        IF v_parent_lease_epoch <> p_expected_lease_epoch THEN
            RAISE EXCEPTION 'parent lease_epoch mismatch for delegated child creation';
        END IF;
        IF v_parent_lease_exp IS NOT NULL AND v_parent_lease_exp <= clock_timestamp() THEN
            RAISE EXCEPTION 'parent lease expired for delegated child creation';
        END IF;
    END IF;
    IF p_budget_micro_usd IS NULL OR p_budget_micro_usd < 0 THEN
        RAISE EXCEPTION 'child budget_micro_usd must be non-null and >= 0';
    END IF;
    IF v_parent_cap IS NOT NULL THEN
        SELECT settlement_status, COALESCE(spend_micro_usd, 0)::bigint
          INTO v_parent_settle_status, v_parent_own_spent
          FROM agent.run_cost_settlement_summary(p_tenant_id, p_parent_run_id);
        IF COALESCE(v_parent_settle_status, 'ZERO_COST') IN ('PENDING', 'UNKNOWN') THEN
            RAISE EXCEPTION 'parent cost settlement % blocks new child budget reservation', v_parent_settle_status;
        END IF;
        SELECT COALESCE(SUM(GREATEST(reserved_micro_usd, spent_micro_usd)), 0)::bigint
          INTO v_children_committed
          FROM agent.subagent_delegations
         WHERE tenant_id = p_tenant_id AND parent_run_id = p_parent_run_id;
        v_committed := COALESCE(v_parent_own_spent, 0) + COALESCE(v_children_committed, 0);
        IF v_committed + p_budget_micro_usd > v_parent_cap THEN
            RAISE EXCEPTION 'child budget exceeds parent remaining budget (committed=% requested=% cap=%)', v_committed, p_budget_micro_usd, v_parent_cap;
        END IF;
    END IF;

    INSERT INTO agent.tasks(tenant_id, id, owner_user_id, workspace_id, parent_task_id, profile_code, status_code, deadline_at)
    VALUES (p_tenant_id, p_child_task_id, v_parent_owner, v_parent_ws, p_parent_task_id, v_parent_profile, 'QUEUED', v_parent_deadline);

    INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)
    VALUES (p_tenant_id, p_child_task_id, 1, p_objective, p_goal_sha256, v_parent_owner);

    INSERT INTO agent.runs(
        tenant_id, id, task_id, attempt_no, input_goal_revision, status_code,
        allowed_models, restore_incarnation, head_revision, current_checkpoint_id, max_cost_micro_usd
    )
    VALUES (
        p_tenant_id, p_child_run_id, p_child_task_id, 1, 1, 'CREATED',
        p_allowed_models, v_parent_incarnation, 1, p_seed_cp_id, p_budget_micro_usd
    );

    INSERT INTO agent.run_checkpoints(
        tenant_id, id, task_id, run_id, checkpoint_revision, stream, entry_kind,
        request_key, writer_ref, writer_lease_epoch, applied_goal_revision, checkpoint_json, snapshot_sha256
    )
    VALUES (
        p_tenant_id, p_seed_cp_id, p_child_task_id, p_child_run_id, 1, 'main', 'user',
        'seed-1', 'subagent', 0, 1, p_seed_entry, p_snapshot_sha256
    );

    UPDATE agent.tasks
       SET active_run_id = p_child_run_id, updated_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_child_task_id;
END;
$$;

REVOKE ALL ON FUNCTION agent.create_delegated_child_run_records(uuid, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, text, text, text[], bigint, bigint, jsonb, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.create_delegated_child_run_records(uuid, uuid, uuid, uuid, uuid, uuid, uuid, uuid, text, text, text, text[], bigint, bigint, jsonb, text, bigint) TO aiagent_runtime, aiagent_api, aiagent_ops;

-- Read-only verified artifact admission for ResultVerifier PostgresEvidenceAdmissionPort (R17-04)
GRANT SELECT ON agent.generated_artifacts TO aiagent_runtime;
CREATE POLICY artgen_artifact_runtime_read ON agent.generated_artifacts FOR SELECT TO aiagent_runtime
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);


-- === 0073_camp_g_canonical_evidence.up.sql ===
-- 0073_camp_g_canonical_evidence: CAMP-G R7/R16 Canonical Artifact / Observation / Evidence (SPEC-GAP-0068, EVD-001..EVD-017).
-- Defines tenant-isolated, FORCE-RLS-enforced canonical tables for observations, evidence, claim relation edges,
-- and resumable evidence projection state without duplicating raw artifact bytes.

CREATE TABLE IF NOT EXISTS agent.canonical_observations (
    observation_id text NOT NULL CHECK (length(observation_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    source_artifact_id text NOT NULL CHECK (length(source_artifact_id) BETWEEN 1 AND 256),
    source_artifact_kind text NOT NULL CHECK (source_artifact_kind IN (
        'mmi_artifact', 'generated_artifact', 'web_extraction', 'audio_video',
        'external_source', 'tool_output', 'connector_item'
    )),
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    parser_version text NOT NULL CHECK (length(parser_version) BETWEEN 1 AND 128),
    observation_type text NOT NULL CHECK (observation_type IN (
        'text_span', 'table', 'ocr_region', 'audio_transcript',
        'video_keyframe', 'claim_candidate', 'structured_metric'
    )),
    payload_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    locator_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    confidence double precision NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    quality_flags_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    provenance_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT now(),
    fetched_at timestamptz,
    published_at timestamptz,
    valid_until timestamptz,
    revision_number integer NOT NULL DEFAULT 1 CHECK (revision_number >= 1),
    superseded_by_id text,
    revoked_at timestamptz,
    revocation_reason text,
    retention_until timestamptz,
    access_authority text NOT NULL DEFAULT 'owner_private' CHECK (length(access_authority) BETWEEN 1 AND 64),
    task_id text CHECK (task_id IS NULL OR length(task_id) BETWEEN 1 AND 128),
    run_id text CHECK (run_id IS NULL OR length(run_id) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, observation_id)
);

CREATE INDEX IF NOT EXISTS idx_canonical_observations_artifact
    ON agent.canonical_observations (tenant_id, source_artifact_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_observations_owner
    ON agent.canonical_observations (tenant_id, owner_id, workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_observations_type
    ON agent.canonical_observations (tenant_id, observation_type)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS agent.canonical_evidence (
    evidence_id text NOT NULL CHECK (length(evidence_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    observation_id text NOT NULL,
    source_artifact_id text NOT NULL CHECK (length(source_artifact_id) BETWEEN 1 AND 256),
    claim_key text NOT NULL CHECK (length(claim_key) BETWEEN 1 AND 256),
    claim_summary text NOT NULL DEFAULT '',
    normalized_value_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    verification_status text NOT NULL DEFAULT 'unverified' CHECK (verification_status IN (
        'verified', 'unverified', 'low_confidence', 'revoked', 'superseded'
    )),
    confidence double precision NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    provenance_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    revision_number integer NOT NULL DEFAULT 1 CHECK (revision_number >= 1),
    superseded_by_id text,
    revoked_at timestamptz,
    revocation_reason text,
    retention_until timestamptz,
    access_authority text NOT NULL DEFAULT 'owner_private' CHECK (length(access_authority) BETWEEN 1 AND 64),
    task_id text CHECK (task_id IS NULL OR length(task_id) BETWEEN 1 AND 128),
    run_id text CHECK (run_id IS NULL OR length(run_id) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, evidence_id),
    FOREIGN KEY (tenant_id, observation_id)
        REFERENCES agent.canonical_observations(tenant_id, observation_id) ON DELETE CASCADE,
    CHECK ((verification_status = 'revoked') = (revoked_at IS NOT NULL)),
    CHECK (verification_status <> 'superseded' OR superseded_by_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_artifact
    ON agent.canonical_evidence (tenant_id, source_artifact_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim
    ON agent.canonical_evidence (tenant_id, claim_key, verification_status);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_owner
    ON agent.canonical_evidence (tenant_id, owner_id, workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent.canonical_evidence_claim_edges (
    edge_id text NOT NULL CHECK (length(edge_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    claim_key text NOT NULL CHECK (length(claim_key) BETWEEN 1 AND 256),
    source_evidence_id text NOT NULL,
    target_evidence_id text NOT NULL,
    relation text NOT NULL CHECK (relation IN ('supports', 'refutes', 'supersedes', 'corroborates')),
    rationale text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, edge_id),
    FOREIGN KEY (tenant_id, source_evidence_id)
        REFERENCES agent.canonical_evidence(tenant_id, evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_evidence_id)
        REFERENCES agent.canonical_evidence(tenant_id, evidence_id) ON DELETE CASCADE,
    CHECK (source_evidence_id <> target_evidence_id)
);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim_edges_claim
    ON agent.canonical_evidence_claim_edges (tenant_id, claim_key, relation);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim_edges_source
    ON agent.canonical_evidence_claim_edges (tenant_id, source_evidence_id);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_claim_edges_target
    ON agent.canonical_evidence_claim_edges (tenant_id, target_evidence_id);

CREATE TABLE IF NOT EXISTS agent.canonical_evidence_projections (
    tenant_id uuid NOT NULL,
    job_id text NOT NULL CHECK (length(job_id) BETWEEN 1 AND 128),
    owner_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    source_artifact_id text NOT NULL CHECK (length(source_artifact_id) BETWEEN 1 AND 256),
    state text NOT NULL CHECK (state IN ('pending', 'projecting', 'partial', 'completed', 'failed', 'revoked')),
    lease_owner text,
    lease_epoch integer NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    expected_observation_count integer NOT NULL DEFAULT 0 CHECK (expected_observation_count >= 0),
    written_observation_count integer NOT NULL DEFAULT 0 CHECK (written_observation_count >= 0),
    expected_evidence_count integer NOT NULL DEFAULT 0 CHECK (expected_evidence_count >= 0),
    written_evidence_count integer NOT NULL DEFAULT 0 CHECK (written_evidence_count >= 0),
    last_error text,
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    started_at timestamptz,
    completed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_projections_state
    ON agent.canonical_evidence_projections (tenant_id, state, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_canonical_evidence_projections_artifact
    ON agent.canonical_evidence_projections (tenant_id, source_artifact_id);

-- Strict tenant isolation with FORCE ROW LEVEL SECURITY on all canonical evidence tables.
ALTER TABLE agent.canonical_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_claim_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_claim_edges FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_projections ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.canonical_evidence_projections FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.canonical_observations, agent.canonical_evidence, agent.canonical_evidence_claim_edges, agent.canonical_evidence_projections FROM PUBLIC;

DROP POLICY IF EXISTS canonical_observations_tenant_iso ON agent.canonical_observations;
CREATE POLICY canonical_observations_tenant_iso ON agent.canonical_observations
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS canonical_evidence_tenant_iso ON agent.canonical_evidence;
CREATE POLICY canonical_evidence_tenant_iso ON agent.canonical_evidence
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS canonical_evidence_claim_edges_tenant_iso ON agent.canonical_evidence_claim_edges;
CREATE POLICY canonical_evidence_claim_edges_tenant_iso ON agent.canonical_evidence_claim_edges
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS canonical_evidence_projections_tenant_iso ON agent.canonical_evidence_projections;
CREATE POLICY canonical_evidence_projections_tenant_iso ON agent.canonical_evidence_projections
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_observations TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_evidence TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_evidence_claim_edges TO aiagent_api, aiagent_runtime, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.canonical_evidence_projections TO aiagent_api, aiagent_runtime, aiagent_ops;

GRANT SELECT, INSERT, UPDATE ON agent.canonical_observations TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.canonical_evidence TO aiagent_tool_gateway;
GRANT SELECT, INSERT ON agent.canonical_evidence_claim_edges TO aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE ON agent.canonical_evidence_projections TO aiagent_tool_gateway;

GRANT SELECT ON agent.canonical_observations TO aiagent_model_gateway;
GRANT SELECT ON agent.canonical_evidence TO aiagent_model_gateway;
GRANT SELECT ON agent.canonical_evidence_claim_edges TO aiagent_model_gateway;
GRANT SELECT ON agent.canonical_evidence_projections TO aiagent_model_gateway;

-- ---------------------------------------------------------------------------
-- R17-02: Durable Vision Consent Authority & Job Vision Bindings (FORCE RLS)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.vision_consents (
    consent_id text NOT NULL CHECK (length(consent_id) BETWEEN 1 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    artifact_id text NOT NULL CHECK (length(artifact_id) BETWEEN 1 AND 256),
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    provider_id text NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 128),
    scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
    crop_scope_hash char(64) NOT NULL CHECK (crop_scope_hash ~ '^[0-9a-f]{64}$'),
    retention_policies_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    policy_revision text NOT NULL DEFAULT 'policy:default' CHECK (length(policy_revision) BETWEEN 1 AND 128),
    issuer_id text NOT NULL CHECK (length(issuer_id) BETWEEN 1 AND 128),
    approver_id text NOT NULL CHECK (length(approver_id) BETWEEN 1 AND 128),
    consent_revision integer NOT NULL DEFAULT 1 CHECK (consent_revision >= 1),
    token_sha256 char(64) NOT NULL CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revocation_reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, consent_id)
);

CREATE INDEX IF NOT EXISTS idx_vision_consents_scope
    ON agent.vision_consents (tenant_id, owner_user_id, workspace_id, artifact_id, provider_id);

CREATE INDEX IF NOT EXISTS idx_vision_consents_token_sha
    ON agent.vision_consents (tenant_id, token_sha256);

CREATE TABLE IF NOT EXISTS agent.mmi_job_vision_bindings (
    tenant_id uuid NOT NULL,
    job_id text NOT NULL CHECK (length(job_id) BETWEEN 1 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    artifact_id text NOT NULL CHECK (length(artifact_id) BETWEEN 1 AND 256),
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    consent_id text,
    provider_id text,
    crop_specs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    redaction_boxes_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    crop_scope_hash char(64) NOT NULL CHECK (crop_scope_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);

ALTER TABLE agent.vision_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.vision_consents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_job_vision_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.mmi_job_vision_bindings FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.vision_consents, agent.mmi_job_vision_bindings FROM PUBLIC;

DROP POLICY IF EXISTS vision_consents_tenant_iso ON agent.vision_consents;
CREATE POLICY vision_consents_tenant_iso ON agent.vision_consents
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS mmi_job_vision_bindings_tenant_iso ON agent.mmi_job_vision_bindings;
CREATE POLICY mmi_job_vision_bindings_tenant_iso ON agent.mmi_job_vision_bindings
    TO aiagent_api, aiagent_runtime, aiagent_ops, aiagent_tool_gateway, aiagent_model_gateway
    USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.vision_consents TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.vision_consents TO aiagent_model_gateway, aiagent_runtime, aiagent_tool_gateway;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.mmi_job_vision_bindings TO aiagent_api, aiagent_ops;
GRANT SELECT ON agent.mmi_job_vision_bindings TO aiagent_model_gateway, aiagent_runtime, aiagent_tool_gateway;

-- ---------------------------------------------------------------------------
-- R17-03: Extend existing CAMP-K background_cost_reservations for vision_fallback
-- (Reuses the canonical PG cost ledger; NO second billing ledger.)
-- ---------------------------------------------------------------------------
ALTER TABLE agent.background_cost_reservations
    DROP CONSTRAINT IF EXISTS background_cost_reservations_purpose_check;
ALTER TABLE agent.background_cost_reservations
    ADD CONSTRAINT background_cost_reservations_purpose_check
    CHECK (purpose IN ('memory_extract', 'memory_search', 'vision_fallback'));

ALTER TABLE agent.background_cost_reservations
    ADD COLUMN IF NOT EXISTS artifact_id text,
    ADD COLUMN IF NOT EXISTS job_id text,
    ADD COLUMN IF NOT EXISTS effect_id text,
    ADD COLUMN IF NOT EXISTS provider_id text,
    ADD COLUMN IF NOT EXISTS model_id text;

CREATE UNIQUE INDEX IF NOT EXISTS idx_background_cost_reservations_effect_id
    ON agent.background_cost_reservations (tenant_id, effect_id)
    WHERE effect_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_background_cost_reservations_vision_scope
    ON agent.background_cost_reservations (tenant_id, purpose, artifact_id, job_id)
    WHERE purpose = 'vision_fallback';


-- === 0074_camp_d_durable_takeover_authority.up.sql ===
-- 0074_camp_d_durable_takeover_authority: CAMP-D R17/R18 Durable Browser Takeover Authority (R17-01, R17-02, R18-01, R18-02, R18-06).
-- Establishes PostgreSQL as the sole authoritative store for takeover tickets, exclusive human control leases,
-- atomic gateway execution claims, and keyed-HMAC pre-side-effect input idempotency receipts (zero plaintext credentials stored).
-- Note for Wave 2 integration: renumber sequentially alongside PR #182 (CAMP-G) and PR #184 (CAMP-A).

CREATE TABLE IF NOT EXISTS agent.browser_takeover_tickets (
    tenant_id uuid NOT NULL,
    ticket_hash char(64) NOT NULL CHECK (ticket_hash ~ '^[0-9a-f]{64}$'),
    ticket_id text NOT NULL CHECK (length(ticket_id) BETWEEN 8 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    session_id uuid NOT NULL,
    reason text NOT NULL DEFAULT 'NEEDS_LOGIN' CHECK (length(reason) BETWEEN 1 AND 120),
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, ticket_hash),
    FOREIGN KEY (tenant_id, session_id) REFERENCES agent.browser_sessions(tenant_id, id) ON DELETE CASCADE,
    CHECK (expires_at > issued_at),
    CHECK (expires_at <= issued_at + interval '300 seconds')
);

CREATE INDEX IF NOT EXISTS idx_browser_takeover_tickets_session
    ON agent.browser_takeover_tickets (tenant_id, session_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS agent.browser_takeover_leases (
    tenant_id uuid NOT NULL,
    lease_id text NOT NULL CHECK (length(lease_id) BETWEEN 8 AND 128),
    session_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    ticket_hash char(64) NOT NULL CHECK (ticket_hash ~ '^[0-9a-f]{64}$'),
    generation integer NOT NULL CHECK (generation >= 1),
    control_state text NOT NULL CHECK (control_state IN ('HUMAN', 'PAUSED', 'HANDBACK_PENDING', 'AGENT', 'REVOKED', 'CLOSED')),
    digest_key_hex char(64) NOT NULL DEFAULT repeat('0', 64) CHECK (digest_key_hex ~ '^[0-9a-f]{64}$'),
    granted_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    last_sequence integer NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    input_count integer NOT NULL DEFAULT 0 CHECK (input_count >= 0),
    max_inputs integer NOT NULL DEFAULT 256 CHECK (max_inputs BETWEEN 1 AND 2048),
    PRIMARY KEY (tenant_id, lease_id),
    FOREIGN KEY (tenant_id, session_id) REFERENCES agent.browser_sessions(tenant_id, id) ON DELETE CASCADE,
    CHECK (expires_at > granted_at),
    CHECK (expires_at <= granted_at + interval '1800 seconds')
);

-- Strict database-level exclusivity: at most one active HUMAN/HANDBACK_PENDING lease per browser session across all API workers.
CREATE UNIQUE INDEX IF NOT EXISTS uq_browser_takeover_leases_active_human
    ON agent.browser_takeover_leases (tenant_id, session_id)
    WHERE revoked_at IS NULL AND control_state IN ('HUMAN', 'HANDBACK_PENDING');

CREATE INDEX IF NOT EXISTS idx_browser_takeover_leases_session_gen
    ON agent.browser_takeover_leases (tenant_id, session_id, generation DESC);

CREATE TABLE IF NOT EXISTS agent.browser_takeover_input_receipts (
    tenant_id uuid NOT NULL,
    lease_id text NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    session_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    generation integer NOT NULL DEFAULT 1 CHECK (generation >= 1),
    sequence_no integer NOT NULL CHECK (sequence_no >= 1),
    input_kind text NOT NULL CHECK (length(input_kind) BETWEEN 1 AND 32),
    request_digest char(64) NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('SENDING', 'EXECUTING', 'APPLIED', 'REJECTED', 'UNKNOWN')),
    execution_owner text CHECK (execution_owner IS NULL OR length(execution_owner) BETWEEN 1 AND 128),
    claimed_at timestamptz,
    result_summary_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, lease_id, idempotency_key),
    FOREIGN KEY (tenant_id, lease_id) REFERENCES agent.browser_takeover_leases(tenant_id, lease_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, session_id) REFERENCES agent.browser_sessions(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_browser_takeover_input_receipts_session
    ON agent.browser_takeover_input_receipts (tenant_id, session_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_browser_takeover_input_receipts_inflight
    ON agent.browser_takeover_input_receipts (tenant_id, lease_id)
    WHERE status IN ('SENDING', 'EXECUTING');

ALTER TABLE agent.browser_takeover_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_tickets FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_leases FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_input_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.browser_takeover_input_receipts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS browser_takeover_tickets_api_scope ON agent.browser_takeover_tickets;
CREATE POLICY browser_takeover_tickets_api_scope ON agent.browser_takeover_tickets
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS browser_takeover_tickets_service_all ON agent.browser_takeover_tickets;
CREATE POLICY browser_takeover_tickets_service_all ON agent.browser_takeover_tickets
    TO aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS browser_takeover_leases_api_scope ON agent.browser_takeover_leases;
CREATE POLICY browser_takeover_leases_api_scope ON agent.browser_takeover_leases
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS browser_takeover_leases_service_all ON agent.browser_takeover_leases;
CREATE POLICY browser_takeover_leases_service_all ON agent.browser_takeover_leases
    TO aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS browser_takeover_input_receipts_api_scope ON agent.browser_takeover_input_receipts;
CREATE POLICY browser_takeover_input_receipts_api_scope ON agent.browser_takeover_input_receipts
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS browser_takeover_input_receipts_service_all ON agent.browser_takeover_input_receipts;
CREATE POLICY browser_takeover_input_receipts_service_all ON agent.browser_takeover_input_receipts
    TO aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
    USING (true)
    WITH CHECK (true);

REVOKE ALL ON agent.browser_takeover_tickets, agent.browser_takeover_leases, agent.browser_takeover_input_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.browser_takeover_tickets TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.browser_takeover_leases TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.browser_takeover_input_receipts TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.browser_takeover_tickets, agent.browser_takeover_leases, agent.browser_takeover_input_receipts TO aiagent_sentinel;

-- R18-03: Enable production aiagent_tool_gateway role to enforce durable search quota & monetary budget.
GRANT SELECT, INSERT ON agent.cost_usage_records TO aiagent_tool_gateway;

-- R18-04: Enable production aiagent_api and aiagent_tool_gateway roles for durable takeover authority.
GRANT UPDATE ON agent.browser_sessions TO aiagent_api;
GRANT SELECT ON agent.browser_sessions TO aiagent_tool_gateway;
DROP POLICY IF EXISTS browser_session_tool_gateway_select ON agent.browser_sessions;
CREATE POLICY browser_session_tool_gateway_select ON agent.browser_sessions
    FOR SELECT TO aiagent_tool_gateway
    USING (true);
DROP POLICY IF EXISTS human_takeover_nonces_api_scope ON agent.human_takeover_nonces;
CREATE POLICY human_takeover_nonces_api_scope ON agent.human_takeover_nonces
    FOR ALL TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
GRANT SELECT, INSERT ON agent.human_takeover_nonces TO aiagent_api;


-- === 0075_camp_b_self_improvement_hooks_recipes_plugins.up.sql ===
-- 0075_camp_b_self_improvement_hooks_recipes_plugins:
-- CAMP-B Wave 3 durable PostgreSQL storage for:
--   R1: agent.learning_opt_in_policies, agent.task_experiences
--   R2-R5: agent.skill_candidates, agent.skill_candidate_evaluations
--   R6: agent.managed_memory_extract_approvals
--   R7: agent.feedback_application_receipts, agent.feedback_tombstones (+ expiry/priority/revoked_at on feedback_learning_entries)
--   R8: agent.runtime_hook_registrations, agent.runtime_hook_audit_receipts
--   R9: agent.agent_recipes, agent.agent_recipe_runs
--   R10: agent.plugin_packages
-- All tables enforce tenant/owner/workspace authority, ENABLE + FORCE ROW LEVEL SECURITY,
-- and least-privilege role GRANTs.

-- 1. Opt-in learning policies (default disabled; separates capture / generation / auto-reuse / managed-mem0)
CREATE TABLE IF NOT EXISTS agent.learning_opt_in_policies (
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    capture_enabled boolean NOT NULL DEFAULT false,
    candidate_generation_enabled boolean NOT NULL DEFAULT false,
    auto_reuse_enabled boolean NOT NULL DEFAULT false,
    managed_mem0_extraction_enabled boolean NOT NULL DEFAULT false,
    eval_budget_micro_usd bigint NOT NULL DEFAULT 500000 CHECK (eval_budget_micro_usd >= 0),
    max_candidates_per_day integer NOT NULL DEFAULT 5 CHECK (max_candidates_per_day BETWEEN 0 AND 100),
    retention_days integer NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 3650),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, owner_user_id, workspace_id)
);

-- 2. Verified Task Experiences (R1)
CREATE TABLE IF NOT EXISTS agent.task_experiences (
    tenant_id uuid NOT NULL,
    experience_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    task_id text NOT NULL CHECK (length(task_id) BETWEEN 1 AND 128),
    run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 128),
    goal_revision integer NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
    lease_epoch integer NOT NULL DEFAULT 1 CHECK (lease_epoch >= 1),
    profile_name text NOT NULL DEFAULT 'default' CHECK (length(profile_name) BETWEEN 1 AND 128),
    verifier_verdict text NOT NULL CHECK (verifier_verdict IN (
        'VERIFIED_SUCCESS', 'VERIFIED_PARTIAL', 'VERIFIED_FAILURE',
        'UNVERIFIED_INSUFFICIENT_EVIDENCE', 'REJECTED_POLICY', 'CANCELLED'
    )),
    verified_success boolean NOT NULL DEFAULT false,
    experience_kind text NOT NULL CHECK (experience_kind IN ('positive', 'negative', 'partial')),
    sanitized_summary text NOT NULL DEFAULT '',
    steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    tool_receipts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    failure_reason text,
    cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (cost_micro_usd >= 0),
    latency_ms integer NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    skill_name text,
    skill_version integer,
    user_feedback_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    consent_scope text NOT NULL DEFAULT 'workspace' CHECK (consent_scope IN ('task', 'workspace', 'user')),
    retention_expires_at timestamptz,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, experience_id),
    UNIQUE (tenant_id, idempotency_key),
    CHECK ((verified_success = false) OR (verifier_verdict = 'VERIFIED_SUCCESS' AND experience_kind = 'positive'))
);

CREATE INDEX IF NOT EXISTS idx_task_experiences_workspace_created
    ON agent.task_experiences (tenant_id, workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_task_experiences_task_run
    ON agent.task_experiences (tenant_id, task_id, run_id);

-- 3. Durable Skill Candidates (R2-R5)
CREATE TABLE IF NOT EXISTS agent.skill_candidates (
    tenant_id uuid NOT NULL,
    candidate_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    skill_name text NOT NULL CHECK (length(skill_name) BETWEEN 1 AND 128),
    canonical_key text NOT NULL CHECK (length(canonical_key) BETWEEN 1 AND 256),
    base_version integer NOT NULL DEFAULT 0 CHECK (base_version >= 0),
    candidate_version integer NOT NULL DEFAULT 1 CHECK (candidate_version >= 1),
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    status text NOT NULL CHECK (status IN (
        'candidate', 'evaluated', 'review_pending', 'approved', 'published',
        'enabled', 'rejected_poison', 'rejected_eval', 'rejected_human',
        'revoked', 'rolled_back'
    )),
    instructions text NOT NULL,
    structured_diff_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    recipe_steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    requested_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    baseline_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    target_profile text NOT NULL DEFAULT 'default',
    lineage_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    provenance_experience_ids_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    skill_release_id uuid,
    skill_installation_id uuid,
    eval_report_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    eval_code_digest char(64),
    eval_data_digest char(64),
    eval_passed boolean NOT NULL DEFAULT false,
    approved_by text,
    approval_digest char(64),
    approval_scope text,
    approval_expires_at timestamptz,
    revoked_at timestamptz,
    revoked_reason text,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, candidate_id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_candidates_active_canonical
    ON agent.skill_candidates (tenant_id, workspace_id, canonical_key)
    WHERE status IN ('candidate', 'evaluated', 'review_pending');

CREATE INDEX IF NOT EXISTS idx_skill_candidates_workspace_status
    ON agent.skill_candidates (tenant_id, workspace_id, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_skill_candidates_digest
    ON agent.skill_candidates (tenant_id, content_digest);

-- 4. Immutable Skill Candidate Evaluations (R3)
CREATE TABLE IF NOT EXISTS agent.skill_candidate_evaluations (
    tenant_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    candidate_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    candidate_digest char(64) NOT NULL CHECK (candidate_digest ~ '^[0-9a-f]{64}$'),
    baseline_skill_version integer NOT NULL DEFAULT 0 CHECK (baseline_skill_version >= 0),
    eval_code_digest char(64) NOT NULL CHECK (eval_code_digest ~ '^[0-9a-f]{64}$'),
    eval_data_digest char(64) NOT NULL CHECK (eval_data_digest ~ '^[0-9a-f]{64}$'),
    holdout_case_count integer NOT NULL CHECK (holdout_case_count >= 1),
    trials_per_case integer NOT NULL CHECK (trials_per_case >= 1),
    baseline_pass_rate double precision NOT NULL CHECK (baseline_pass_rate >= 0.0 AND baseline_pass_rate <= 1.0),
    candidate_pass_rate double precision NOT NULL CHECK (candidate_pass_rate >= 0.0 AND candidate_pass_rate <= 1.0),
    baseline_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (baseline_cost_micro_usd >= 0),
    candidate_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (candidate_cost_micro_usd >= 0),
    baseline_latency_ms integer NOT NULL DEFAULT 0 CHECK (baseline_latency_ms >= 0),
    candidate_latency_ms integer NOT NULL DEFAULT 0 CHECK (candidate_latency_ms >= 0),
    security_lint_passed boolean NOT NULL DEFAULT false,
    security_findings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    isolated_dry_run boolean NOT NULL DEFAULT true CHECK (isolated_dry_run = true),
    passed boolean NOT NULL DEFAULT false,
    reject_reason text,
    case_results_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, evaluation_id),
    FOREIGN KEY (tenant_id, candidate_id) REFERENCES agent.skill_candidates (tenant_id, candidate_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_skill_candidate_evals_candidate
    ON agent.skill_candidate_evaluations (tenant_id, candidate_id, created_at DESC);

-- 5. Managed Mem0 Extract Human Approvals (R6)
CREATE TABLE IF NOT EXISTS agent.managed_memory_extract_approvals (
    tenant_id uuid NOT NULL,
    approval_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    source_task_id text,
    proposed_entries_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    conflicts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    external_egress_consent boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    reviewed_by text,
    reviewed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, approval_id)
);

CREATE INDEX IF NOT EXISTS idx_managed_mem0_approvals_workspace
    ON agent.managed_memory_extract_approvals (tenant_id, workspace_id, status, created_at DESC);

-- 6. Feedback Learning Extensions: expiry, priority, revocation, application receipts, tombstones (R7)
ALTER TABLE agent.feedback_learning_entries
    ADD COLUMN IF NOT EXISTS expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 50,
    ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

CREATE TABLE IF NOT EXISTS agent.feedback_application_receipts (
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    entry_id uuid NOT NULL,
    entry_key text NOT NULL CHECK (length(entry_key) BETWEEN 1 AND 128),
    entry_version integer NOT NULL CHECK (entry_version >= 1),
    scope text NOT NULL CHECK (scope IN ('task', 'watch', 'project', 'workspace', 'user')),
    scope_id text NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 256),
    consumer_task_id text NOT NULL CHECK (length(consumer_task_id) BETWEEN 1 AND 128),
    consumer_kind text NOT NULL DEFAULT 'runtime' CHECK (consumer_kind IN ('runtime', 'camp_c_goal', 'skill_selector')),
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_feedback_app_receipts_consumer
    ON agent.feedback_application_receipts (tenant_id, consumer_task_id, applied_at DESC);

CREATE TABLE IF NOT EXISTS agent.feedback_tombstones (
    tenant_id uuid NOT NULL,
    scope text NOT NULL CHECK (scope IN ('task', 'watch', 'project', 'workspace', 'user')),
    scope_id text NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 256),
    entry_key text NOT NULL CHECK (length(entry_key) BETWEEN 1 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    erased_version integer NOT NULL CHECK (erased_version >= 1),
    tombstone_reason text NOT NULL DEFAULT 'user_erasure',
    erased_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, scope, scope_id, entry_key)
);

-- 7. Bounded Runtime Hook Registrations & Audit Receipts (R8)
CREATE TABLE IF NOT EXISTS agent.runtime_hook_registrations (
    tenant_id uuid NOT NULL,
    hook_id text NOT NULL CHECK (length(hook_id) BETWEEN 1 AND 128),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    authority_scope text NOT NULL DEFAULT 'workspace' CHECK (authority_scope IN ('workspace', 'tenant', 'operator')),
    source_kind text NOT NULL CHECK (source_kind IN ('skill', 'plugin', 'recipe', 'operator')),
    source_id text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 128),
    source_version text NOT NULL DEFAULT '1' CHECK (length(source_version) BETWEEN 1 AND 64),
    phases_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    priority integer NOT NULL DEFAULT 50 CHECK (priority >= 30 AND priority <= 1000),
    timeout_ms integer NOT NULL DEFAULT 2000 CHECK (timeout_ms BETWEEN 50 AND 5000),
    max_concurrency integer NOT NULL DEFAULT 2 CHECK (max_concurrency BETWEEN 1 AND 8),
    budget_micro_usd bigint NOT NULL DEFAULT 0 CHECK (budget_micro_usd >= 0),
    fail_closed boolean NOT NULL DEFAULT true,
    enabled boolean NOT NULL DEFAULT true,
    revoked boolean NOT NULL DEFAULT false,
    revoked_at timestamptz,
    circuit_breaker_failures integer NOT NULL DEFAULT 0 CHECK (circuit_breaker_failures >= 0),
    circuit_breaker_open_until timestamptz,
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    handler_spec_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, hook_id)
);

CREATE INDEX IF NOT EXISTS idx_runtime_hook_regs_active
    ON agent.runtime_hook_registrations (tenant_id, workspace_id, enabled, revoked, priority);

CREATE TABLE IF NOT EXISTS agent.runtime_hook_audit_receipts (
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    hook_id text NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    run_id text NOT NULL,
    phase text NOT NULL,
    decision_allow boolean NOT NULL,
    reason text NOT NULL DEFAULT '',
    latency_ms integer NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    redacted_context_digest char(64) NOT NULL CHECK (redacted_context_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_runtime_hook_audit_run
    ON agent.runtime_hook_audit_receipts (tenant_id, run_id, created_at DESC);

-- 8. Agent Recipes & Recipe Runs (R9)
CREATE TABLE IF NOT EXISTS agent.agent_recipes (
    tenant_id uuid NOT NULL,
    recipe_id text NOT NULL CHECK (length(recipe_id) BETWEEN 1 AND 128),
    version integer NOT NULL CHECK (version >= 1),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    digest char(64) NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    status text NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'approved', 'enabled', 'disabled', 'revoked')),
    input_schema_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    output_schema_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    dag_steps_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    required_tools_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    required_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    budget_micro_usd bigint NOT NULL DEFAULT 100000 CHECK (budget_micro_usd >= 0),
    max_steps integer NOT NULL DEFAULT 16 CHECK (max_steps BETWEEN 1 AND 64),
    timeout_s integer NOT NULL DEFAULT 120 CHECK (timeout_s BETWEEN 1 AND 3600),
    signature_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    approved_by text,
    approval_digest char(64),
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, recipe_id, version)
);

CREATE INDEX IF NOT EXISTS idx_agent_recipes_workspace_status
    ON agent.agent_recipes (tenant_id, workspace_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS agent.agent_recipe_runs (
    tenant_id uuid NOT NULL,
    recipe_run_id uuid NOT NULL,
    recipe_id text NOT NULL,
    recipe_version integer NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    task_id text NOT NULL,
    run_id text NOT NULL,
    goal_revision integer NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
    lease_epoch integer NOT NULL DEFAULT 1 CHECK (lease_epoch >= 1),
    status text NOT NULL CHECK (status IN (
        'running', 'awaiting_approval', 'paused', 'succeeded', 'failed', 'cancelled', 'unknown_effect'
    )),
    step_receipts_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    checkpoint_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    verifier_verdict text,
    evidence_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, recipe_run_id),
    FOREIGN KEY (tenant_id, recipe_id, recipe_version)
        REFERENCES agent.agent_recipes (tenant_id, recipe_id, version) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_agent_recipe_runs_task
    ON agent.agent_recipe_runs (tenant_id, task_id, run_id, updated_at DESC);

-- 9. Plugin Packages & Quarantine Lifecycle (R10)
CREATE TABLE IF NOT EXISTS agent.plugin_packages (
    tenant_id uuid NOT NULL,
    plugin_id text NOT NULL CHECK (length(plugin_id) BETWEEN 1 AND 128),
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    publisher text NOT NULL CHECK (length(publisher) BETWEEN 1 AND 128),
    license text NOT NULL DEFAULT 'UNKNOWN' CHECK (length(license) BETWEEN 1 AND 128),
    compat_min_schema integer NOT NULL DEFAULT 1 CHECK (compat_min_schema >= 1),
    compat_max_schema integer NOT NULL DEFAULT 999 CHECK (compat_max_schema >= compat_min_schema),
    manifest_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    content_digest char(64) NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    signature_alg text NOT NULL DEFAULT 'ed25519',
    signature_value text NOT NULL DEFAULT '',
    signature_verified boolean NOT NULL DEFAULT false,
    signing_key_id uuid,
    signing_digest char(64),
    trust_level text NOT NULL DEFAULT 'unverified' CHECK (trust_level IN ('trusted_publisher', 'self_signed', 'unverified')),
    declared_capabilities_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    dependencies_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    status text NOT NULL DEFAULT 'quarantined' CHECK (status IN (
        'discovered', 'quarantined', 'review_pending', 'approved',
        'installed_disabled', 'enabled', 'disabled', 'revoked', 'rolled_back'
    )),
    quarantine_findings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    approved_by text,
    approval_digest char(64),
    approval_expires_at timestamptz,
    previous_version text,
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    operator_owned boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, plugin_id, version)
);

CREATE INDEX IF NOT EXISTS idx_plugin_packages_workspace_status
    ON agent.plugin_packages (tenant_id, workspace_id, status, updated_at DESC);

-- Enable + Force RLS and least-privilege policies/grants across all 12 new tables
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'learning_opt_in_policies',
        'task_experiences',
        'skill_candidates',
        'skill_candidate_evaluations',
        'managed_memory_extract_approvals',
        'feedback_application_receipts',
        'feedback_tombstones',
        'runtime_hook_registrations',
        'runtime_hook_audit_receipts',
        'agent_recipes',
        'agent_recipe_runs',
        'plugin_packages'
    ]
    LOOP
        EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', tbl);

        EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_api_scope', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON agent.%I TO aiagent_api '
            'USING (tenant_id::text = current_setting(''aiagent.tenant_id'', true)) '
            'WITH CHECK (tenant_id::text = current_setting(''aiagent.tenant_id'', true))',
            tbl || '_api_scope', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', tbl || '_service_all', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON agent.%I TO aiagent_runtime, aiagent_tool_gateway, aiagent_ops, aiagent_sentinel '
            'USING (true) WITH CHECK (true)',
            tbl || '_service_all', tbl
        );

        EXECUTE format('REVOKE ALL ON agent.%I FROM PUBLIC', tbl);
        IF tbl IN ('skill_candidate_evaluations', 'feedback_application_receipts', 'runtime_hook_audit_receipts') THEN
            EXECUTE format(
                'GRANT SELECT, INSERT ON agent.%I TO aiagent_api, aiagent_runtime, aiagent_tool_gateway',
                tbl
            );
            EXECUTE format(
                'GRANT DELETE ON agent.%I TO aiagent_api',
                tbl
            );
            EXECUTE format(
                'DROP POLICY IF EXISTS %I ON agent.%I',
                tbl || '_api_privacy_erasure_only', tbl
            );
            EXECUTE format(
                'CREATE POLICY %I ON agent.%I AS RESTRICTIVE FOR DELETE TO aiagent_api '
                'USING (current_setting(''aiagent.privacy_erasure'', true) = ''1'')',
                tbl || '_api_privacy_erasure_only', tbl
            );
            EXECUTE format(
                'GRANT SELECT, INSERT, UPDATE, DELETE ON agent.%I TO aiagent_ops',
                tbl
            );
        ELSE
            EXECUTE format(
                'GRANT SELECT, INSERT, UPDATE, DELETE ON agent.%I TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops',
                tbl
            );
        END IF;
        EXECUTE format('GRANT SELECT ON agent.%I TO aiagent_sentinel', tbl);
    END LOOP;
END $$;

-- Allow aiagent_api/aiagent_runtime/aiagent_ops to update/delete feedback_learning_entries for expiry/revocation/erasure
GRANT UPDATE, DELETE ON agent.feedback_learning_entries TO aiagent_api, aiagent_runtime, aiagent_ops;

-- REV-C-03: Allow aiagent_model_gateway read-only access to active feedback entries & tombstones for Mem0 preference reconciliation
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
        GRANT SELECT ON agent.feedback_learning_entries TO aiagent_model_gateway;
        GRANT SELECT ON agent.feedback_tombstones TO aiagent_model_gateway;
        GRANT SELECT ON agent.learning_opt_in_policies TO aiagent_model_gateway;
        GRANT SELECT, INSERT ON agent.managed_memory_extract_approvals TO aiagent_model_gateway;
        DROP POLICY IF EXISTS feedback_tombstones_model_gateway_read ON agent.feedback_tombstones;
        CREATE POLICY feedback_tombstones_model_gateway_read ON agent.feedback_tombstones
            FOR SELECT TO aiagent_model_gateway USING (true);
        DROP POLICY IF EXISTS learning_opt_in_policies_model_gateway_read ON agent.learning_opt_in_policies;
        CREATE POLICY learning_opt_in_policies_model_gateway_read ON agent.learning_opt_in_policies
            FOR SELECT TO aiagent_model_gateway USING (true);
        DROP POLICY IF EXISTS managed_memory_extract_approvals_model_gateway_rw ON agent.managed_memory_extract_approvals;
        DROP POLICY IF EXISTS managed_memory_extract_approvals_model_gateway_read ON agent.managed_memory_extract_approvals;
        CREATE POLICY managed_memory_extract_approvals_model_gateway_read ON agent.managed_memory_extract_approvals
            FOR SELECT TO aiagent_model_gateway USING (true);
        DROP POLICY IF EXISTS managed_memory_extract_approvals_model_gateway_insert ON agent.managed_memory_extract_approvals;
        CREATE POLICY managed_memory_extract_approvals_model_gateway_insert ON agent.managed_memory_extract_approvals
            FOR INSERT TO aiagent_model_gateway WITH CHECK (true);
    END IF;
END $$;

-- 13. Owner/Operator-managed Publisher Trust Store (R16-06 / B-05)
CREATE TABLE IF NOT EXISTS agent.plugin_publisher_keys (
  tenant_id           UUID NOT NULL,
  key_id              UUID NOT NULL,
  owner_user_id       UUID NOT NULL,
  workspace_id        UUID NOT NULL,
  publisher           TEXT NOT NULL,
  key_alg             TEXT NOT NULL CHECK (key_alg IN ('ed25519', 'hmac-sha256')),
  key_format          TEXT NOT NULL CHECK (key_format IN ('raw_hex', 'pem', 'hmac_utf8')),
  public_key_material TEXT NOT NULL,
  trust_level         TEXT NOT NULL DEFAULT 'trusted_publisher' CHECK (trust_level IN ('trusted_publisher', 'self_signed')),
  status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
  registered_by       TEXT NOT NULL,
  revoked_by          TEXT,
  revoked_at          TIMESTAMPTZ,
  rotated_from_key_id UUID,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, key_id)
);
CREATE INDEX IF NOT EXISTS ix_plugin_publisher_keys_lookup
  ON agent.plugin_publisher_keys (tenant_id, publisher, status);
ALTER TABLE agent.plugin_publisher_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.plugin_publisher_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS plugin_publisher_keys_api_scope ON agent.plugin_publisher_keys;
CREATE POLICY plugin_publisher_keys_api_scope ON agent.plugin_publisher_keys TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
DROP POLICY IF EXISTS plugin_publisher_keys_service_all ON agent.plugin_publisher_keys;
CREATE POLICY plugin_publisher_keys_service_all ON agent.plugin_publisher_keys
  TO aiagent_runtime, aiagent_tool_gateway, aiagent_ops, aiagent_sentinel
  USING (true) WITH CHECK (true);
REVOKE ALL ON agent.plugin_publisher_keys FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.plugin_publisher_keys TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.plugin_publisher_keys TO aiagent_sentinel;

-- 14. Durable Run-Scoped Skill Learning Pins (R17-03 / B16-03)
CREATE TABLE IF NOT EXISTS agent.run_learning_pins (
  tenant_id             UUID NOT NULL,
  run_id                UUID NOT NULL,
  owner_user_id         UUID NOT NULL,
  workspace_id          UUID NOT NULL,
  candidate_id          UUID,
  skill_name            TEXT,
  skill_version         INTEGER,
  content_digest        CHAR(64),
  skill_release_id      UUID,
  skill_installation_id UUID,
  pin_json              JSONB NOT NULL DEFAULT '{}'::jsonb,
  revoked               BOOLEAN NOT NULL DEFAULT false,
  revocation_reason     TEXT,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, run_id)
);
CREATE INDEX IF NOT EXISTS ix_run_learning_pins_workspace
  ON agent.run_learning_pins (tenant_id, workspace_id, updated_at DESC);
ALTER TABLE agent.run_learning_pins ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.run_learning_pins FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS run_learning_pins_api_scope ON agent.run_learning_pins;
CREATE POLICY run_learning_pins_api_scope ON agent.run_learning_pins TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
DROP POLICY IF EXISTS run_learning_pins_service_all ON agent.run_learning_pins;
CREATE POLICY run_learning_pins_service_all ON agent.run_learning_pins
  TO aiagent_runtime, aiagent_ops, aiagent_sentinel
  USING (true) WITH CHECK (true);
REVOKE ALL ON agent.run_learning_pins FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.run_learning_pins TO aiagent_runtime, aiagent_ops;
GRANT SELECT ON agent.run_learning_pins TO aiagent_api, aiagent_sentinel;

-- 15. Procedural Memory Extraction Crash-Safe Execution State (R17-06 / C-P1-1 & C-P1-2)
-- Separate from semantic agent.memory_extraction_executions so semantic and procedural
-- extraction jobs for the same (tenant_id, task_id, run_id, source_revision) never collide.
CREATE TABLE IF NOT EXISTS agent.procedural_memory_extraction_executions (
  tenant_id           UUID NOT NULL,
  task_id             UUID NOT NULL,
  run_id              UUID NOT NULL,
  source_revision     BIGINT NOT NULL,
  owner_user_id       UUID NOT NULL,
  workspace_id        UUID NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('IN_FLIGHT', 'DISPATCHED', 'COMPLETED', 'UNKNOWN')),
  worker_id           TEXT,
  lease_until         TIMESTAMPTZ,
  attempt_id          UUID,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id, run_id, source_revision)
);
CREATE INDEX IF NOT EXISTS ix_proc_mem_extract_exec_owner
  ON agent.procedural_memory_extraction_executions (tenant_id, owner_user_id, updated_at DESC);
ALTER TABLE agent.procedural_memory_extraction_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.procedural_memory_extraction_executions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS proc_mem_extract_exec_api_scope ON agent.procedural_memory_extraction_executions;
CREATE POLICY proc_mem_extract_exec_api_scope ON agent.procedural_memory_extraction_executions TO aiagent_api
  USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));
DROP POLICY IF EXISTS proc_mem_extract_exec_service_all ON agent.procedural_memory_extraction_executions;
CREATE POLICY proc_mem_extract_exec_service_all ON agent.procedural_memory_extraction_executions
  TO aiagent_runtime, aiagent_ops, aiagent_sentinel
  USING (true) WITH CHECK (true);
REVOKE ALL ON agent.procedural_memory_extraction_executions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.procedural_memory_extraction_executions TO aiagent_ops;
GRANT SELECT ON agent.procedural_memory_extraction_executions TO aiagent_api, aiagent_sentinel;

CREATE OR REPLACE FUNCTION agent.procedural_memory_extract_acquire_execution(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_expected_incarnation bigint,
  p_worker_id text,
  p_lease_seconds integer DEFAULT 120
) RETURNS TABLE (
  decision text,
  restore_incarnation bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  cur_inc bigint;
  cur_goal_rev bigint;
  existing_rec agent.procedural_memory_extraction_executions%ROWTYPE;
  bounded_lease integer := greatest(10, least(coalesce(p_lease_seconds, 120), 600));
BEGIN
  SELECT s.restore_incarnation INTO cur_inc FROM agent.schema_control s WHERE s.singleton;

  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'proc_mem_extract_exec:' || p_tenant::text || ':' || p_task::text || ':' || p_run::text || ':' || p_source_revision::text,
      0
    )
  );

  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, cur_inc;
    RETURN;
  END IF;

  IF NOT agent.memory_consent_granted(p_tenant, p_owner, 'managed_mem0') THEN
    RETURN QUERY SELECT 'DENIED_CONSENT'::text, cur_inc;
    RETURN;
  END IF;

  SELECT t.goal_revision INTO cur_goal_rev
    FROM agent.tasks t
    JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.task_id = t.id AND r.id = p_run
   WHERE t.tenant_id = p_tenant
     AND t.id = p_task
     AND t.owner_user_id = p_owner
     AND t.workspace_id = p_workspace
     AND r.status_code = 'SUCCEEDED';

  IF cur_goal_rev IS NULL THEN
    RETURN QUERY SELECT 'DENIED_SCOPE'::text, cur_inc;
    RETURN;
  END IF;

  IF cur_goal_rev <> p_source_revision THEN
    RETURN QUERY SELECT 'STALE_REVISION'::text, cur_inc;
    RETURN;
  END IF;

  IF p_expected_incarnation > 0 AND cur_inc <> p_expected_incarnation THEN
    RETURN QUERY SELECT 'STALE_INCARNATION'::text, cur_inc;
    RETURN;
  END IF;

  SELECT * INTO existing_rec
    FROM agent.procedural_memory_extraction_executions e
   WHERE e.tenant_id = p_tenant
     AND e.task_id = p_task
     AND e.run_id = p_run
     AND e.source_revision = p_source_revision
     FOR UPDATE;

  IF FOUND THEN
    IF existing_rec.status = 'COMPLETED' THEN
      RETURN QUERY SELECT 'SKIP_COMPLETED'::text, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'UNKNOWN' THEN
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'DISPATCHED' THEN
      IF existing_rec.lease_until IS NOT NULL
         AND existing_rec.lease_until > now()
         AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
        RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, cur_inc;
        RETURN;
      END IF;
      UPDATE agent.procedural_memory_extraction_executions
         SET status = 'UNKNOWN',
             lease_until = NULL,
             updated_at = now()
       WHERE tenant_id = p_tenant
         AND task_id = p_task
         AND run_id = p_run
         AND source_revision = p_source_revision;
      RETURN QUERY SELECT 'PARK_UNKNOWN'::text, cur_inc;
      RETURN;
    END IF;
    IF existing_rec.status = 'IN_FLIGHT'
       AND existing_rec.lease_until IS NOT NULL
       AND existing_rec.lease_until > now()
       AND existing_rec.worker_id IS DISTINCT FROM p_worker_id THEN
      RETURN QUERY SELECT 'BUSY_IN_FLIGHT'::text, cur_inc;
      RETURN;
    END IF;
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'IN_FLIGHT',
           worker_id = p_worker_id,
           lease_until = now() + make_interval(secs => bounded_lease),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
    RETURN QUERY SELECT 'PROCEED'::text, cur_inc;
    RETURN;
  END IF;

  INSERT INTO agent.procedural_memory_extraction_executions (
    tenant_id, task_id, run_id, source_revision, owner_user_id, workspace_id,
    status, worker_id, lease_until
  ) VALUES (
    p_tenant, p_task, p_run, p_source_revision, p_owner, p_workspace,
    'IN_FLIGHT', p_worker_id, now() + make_interval(secs => bounded_lease)
  );
  RETURN QUERY SELECT 'PROCEED'::text, cur_inc;
END $$;

CREATE OR REPLACE FUNCTION agent.procedural_memory_extract_record_state(
  p_tenant uuid,
  p_task uuid,
  p_run uuid,
  p_source_revision bigint,
  p_action text,
  p_attempt_id uuid DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF p_action = 'RELEASE' THEN
    DELETE FROM agent.procedural_memory_extraction_executions
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND status = 'IN_FLIGHT';
  ELSIF p_action = 'DISPATCHED' THEN
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'DISPATCHED',
           attempt_id = COALESCE(p_attempt_id, attempt_id),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision
       AND status IN ('IN_FLIGHT', 'DISPATCHED');
  ELSIF p_action = 'COMPLETED' THEN
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'COMPLETED',
           lease_until = NULL,
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
  ELSIF p_action = 'UNKNOWN' THEN
    UPDATE agent.procedural_memory_extraction_executions
       SET status = 'UNKNOWN',
           lease_until = NULL,
           attempt_id = COALESCE(p_attempt_id, attempt_id),
           updated_at = now()
     WHERE tenant_id = p_tenant
       AND task_id = p_task
       AND run_id = p_run
       AND source_revision = p_source_revision;
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    REVOKE ALL ON FUNCTION agent.procedural_memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION agent.procedural_memory_extract_acquire_execution(uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, integer) TO aiagent_model_gateway, aiagent_ops;
    REVOKE ALL ON FUNCTION agent.procedural_memory_extract_record_state(uuid, uuid, uuid, bigint, text, uuid) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION agent.procedural_memory_extract_record_state(uuid, uuid, uuid, bigint, text, uuid) TO aiagent_model_gateway, aiagent_ops;
  END IF;
END $$;

-- Wave 3 privacy erasure parity: allow aiagent_api DELETE ONLY during active privacy_erasure
DO $$
DECLARE
    ep_tbl text;
BEGIN
    FOREACH ep_tbl IN ARRAY ARRAY['run_learning_pins', 'procedural_memory_extraction_executions']
    LOOP
        EXECUTE format('GRANT DELETE ON agent.%I TO aiagent_api', ep_tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I ON agent.%I', ep_tbl || '_api_privacy_erasure_only', ep_tbl);
        EXECUTE format(
            'CREATE POLICY %I ON agent.%I AS RESTRICTIVE FOR DELETE TO aiagent_api '
            'USING (current_setting(''aiagent.privacy_erasure'', true) = ''1'')',
            ep_tbl || '_api_privacy_erasure_only', ep_tbl
        );
    END LOOP;
END $$;


-- === 0076_camp_c_autonomy_closure.up.sql ===
-- 0075_camp_c_autonomy_closure (Wave 3 provisional 0075; final integration candidate 0076)
-- Adds durable schema support for CAMP-C:
--  1. Persistent Goal authority, TZ, tiered budgets, approval boundary, failure auto-pause, wake/outcome metadata (R1-R3)
--  2. Opportunity Radar durable discovery frontiers, coverage gaps, exclusions & iterative planning (R4-R6)
--  3. Endless Run durable campaign<->task bindings & production role grants for multi-cycle + QUOTA_WAIT (R7-R8)
--  4. Notification Intelligence IANA TZ quiet window & durable digest flush metadata (R10)
--  5. Recurring Schedule API least-privilege grants (R9)

-- 1. Persistent Goals extensions (R1, R2, R3)
ALTER TABLE agent.persistent_goals
  ADD COLUMN IF NOT EXISTS timezone_id text NOT NULL DEFAULT 'UTC' CHECK (length(timezone_id) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS daily_budget_micro_usd bigint CHECK (daily_budget_micro_usd IS NULL OR daily_budget_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS cycle_budget_micro_usd bigint CHECK (cycle_budget_micro_usd IS NULL OR cycle_budget_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS max_cycles integer CHECK (max_cycles IS NULL OR max_cycles >= 1),
  ADD COLUMN IF NOT EXISTS allowed_tools_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS allowed_providers_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS notification_policy_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS approval_boundary_json jsonb NOT NULL DEFAULT '{"readOnly": true, "requireApprovalFor": ["purchase", "external_send", "watch_mutation"]}'::jsonb,
  ADD COLUMN IF NOT EXISTS stop_conditions_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  ADD COLUMN IF NOT EXISTS max_consecutive_failures integer NOT NULL DEFAULT 3 CHECK (max_consecutive_failures >= 1),
  ADD COLUMN IF NOT EXISTS pause_reason text,
  ADD COLUMN IF NOT EXISTS last_wake_reason text,
  ADD COLUMN IF NOT EXISTS last_cycle_outcome_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS feedback_receipt_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS last_heartbeat_at timestamptz,
  ADD COLUMN IF NOT EXISTS idle_tick_count bigint NOT NULL DEFAULT 0 CHECK (idle_tick_count >= 0),
  ADD COLUMN IF NOT EXISTS backoff_until timestamptz,
  ADD COLUMN IF NOT EXISTS daily_spent_micro_usd bigint NOT NULL DEFAULT 0 CHECK (daily_spent_micro_usd >= 0),
  ADD COLUMN IF NOT EXISTS daily_spent_date date;

-- 2. Opportunity Radar durable discovery frontiers (R4, R5, R6)
CREATE TABLE agent.discovery_frontiers (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  goal_id uuid,
  goal_revision integer NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
  plan_id text NOT NULL CHECK (length(plan_id) BETWEEN 1 AND 128),
  cycle_number integer NOT NULL DEFAULT 1 CHECK (cycle_number >= 1),
  query_revision integer NOT NULL DEFAULT 1 CHECK (query_revision >= 1),
  strategy_version text NOT NULL DEFAULT 'radar.v2',
  status text NOT NULL CHECK (status IN ('QUEUED', 'PLANNED', 'RUNNING', 'VERIFYING', 'PARTIAL', 'COMPLETED', 'COMPLETED_EMPTY', 'EXHAUSTED', 'CANCELLED', 'FAILED')),
  slots_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  explored_slots_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  unexplored_slots_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  candidates_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  excluded_reasons_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  bias_warnings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  coverage_ratio double precision NOT NULL DEFAULT 0.0 CHECK (coverage_ratio >= 0.0 AND coverage_ratio <= 1.0),
  population_known boolean NOT NULL DEFAULT false,
  actual_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (actual_cost_micro_usd >= 0),
  feedback_version integer,
  next_plan_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, plan_id, cycle_number)
);

CREATE INDEX discovery_frontiers_goal_idx
  ON agent.discovery_frontiers (tenant_id, goal_id, cycle_number DESC);

-- 3. Endless Run durable campaign<->task bindings (R7, R8)
CREATE TABLE agent.campaign_task_bindings (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  campaign_id text NOT NULL,
  cycle_id text NOT NULL,
  logical_work_item_id text NOT NULL,
  control_version integer NOT NULL CHECK (control_version >= 1),
  goal_revision bigint NOT NULL CHECK (goal_revision >= 1),
  dispatched_at timestamptz NOT NULL DEFAULT now(),
  settled_at timestamptz,
  settlement_status text,
  verified_success boolean NOT NULL DEFAULT false,
  actual_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (actual_cost_micro_usd >= 0),
  effect_reconciled boolean NOT NULL DEFAULT false,
  quota_retry_after_utc timestamptz,
  PRIMARY KEY (tenant_id, task_id),
  UNIQUE (tenant_id, campaign_id, cycle_id),
  FOREIGN KEY (tenant_id, campaign_id) REFERENCES agent.automation_campaigns (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX campaign_task_bindings_pending_idx
  ON agent.campaign_task_bindings (tenant_id, campaign_id)
  WHERE settled_at IS NULL;

-- 4. Notification Intelligence durable IANA TZ & digest flush columns (R10)
ALTER TABLE agent.notification_digest_queue
  ADD COLUMN IF NOT EXISTS workspace_id uuid,
  ADD COLUMN IF NOT EXISTS binding_id uuid,
  ADD COLUMN IF NOT EXISTS timezone_id text NOT NULL DEFAULT 'UTC' CHECK (length(timezone_id) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS quiet_start_hour integer NOT NULL DEFAULT 23 CHECK (quiet_start_hour BETWEEN 0 AND 23),
  ADD COLUMN IF NOT EXISTS quiet_end_hour integer NOT NULL DEFAULT 7 CHECK (quiet_end_hour BETWEEN 0 AND 23),
  ADD COLUMN IF NOT EXISTS locale text NOT NULL DEFAULT 'en',
  ADD COLUMN IF NOT EXISTS trust_level text NOT NULL DEFAULT 'standard',
  ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT 'general',
  ADD COLUMN IF NOT EXISTS flush_after_at timestamptz,
  ADD COLUMN IF NOT EXISTS flushed_notification_id uuid,
  ADD COLUMN IF NOT EXISTS policy_version integer NOT NULL DEFAULT 1 CHECK (policy_version >= 1);

CREATE INDEX IF NOT EXISTS notification_digest_queue_due_idx
  ON agent.notification_digest_queue (flush_after_at)
  WHERE action = 'defer_digest' AND flushed_at IS NULL;

-- 5. RLS + least-privilege GRANTs for new tables & production service roles
REVOKE ALL ON agent.discovery_frontiers, agent.campaign_task_bindings FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON agent.discovery_frontiers TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_tool_gateway;
GRANT SELECT, DELETE ON agent.discovery_frontiers TO aiagent_ops;

GRANT SELECT, INSERT, UPDATE ON agent.campaign_task_bindings TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, DELETE ON agent.campaign_task_bindings TO aiagent_ops;

-- Allow runtime & relay service roles to settle Endless Run cycles, reconcile effect receipts & resume QUOTA_WAIT
GRANT SELECT, UPDATE ON agent.automation_campaigns TO aiagent_runtime, aiagent_relay;
GRANT SELECT ON agent.tool_intents, agent.side_effect_records TO aiagent_relay;
GRANT SELECT ON agent.side_effect_records TO aiagent_runtime;
GRANT DELETE ON agent.automation_campaigns TO aiagent_ops;
GRANT DELETE ON agent.persistent_goals, agent.persistent_goal_events, agent.notification_digest_queue TO aiagent_ops;

-- Allow API role to manage recurring schedules (R9)
GRANT SELECT, INSERT, UPDATE ON agent.schedules TO aiagent_api;
GRANT SELECT ON agent.schedule_occurrences TO aiagent_api;

-- Relay uses SECURITY DEFINER notification functions (BE-P1-3 isolation preserved).

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'discovery_frontiers',
    'campaign_task_bindings'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_runtime, aiagent_model_gateway,
      aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;

DROP POLICY IF EXISTS automation_campaigns_runtime_scope ON agent.automation_campaigns;
CREATE POLICY automation_campaigns_runtime_scope ON agent.automation_campaigns
  TO aiagent_runtime, aiagent_relay, aiagent_ops
  USING (true)
  WITH CHECK (true);

-- 6. SECURITY DEFINER consent check for relay/runtime (C-09 / BE-P1-3 least privilege)
CREATE OR REPLACE FUNCTION agent.check_memory_consent_active(
  p_tenant_id text,
  p_owner_user_id text,
  p_recipient text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, agent
AS $$
DECLARE
  v_revoked_at timestamptz;
  v_found boolean := false;
BEGIN
  SELECT revoked_at, true
    INTO v_revoked_at, v_found
  FROM agent.memory_consents
  WHERE tenant_id = p_tenant_id::uuid
    AND owner_user_id = p_owner_user_id::uuid
    AND recipient = p_recipient
  ORDER BY record_version DESC, granted_at DESC
  LIMIT 1;
  IF NOT v_found THEN
    RETURN NULL;
  END IF;
  RETURN v_revoked_at IS NULL;
END;
$$;

REVOKE ALL ON FUNCTION agent.check_memory_consent_active(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.check_memory_consent_active(text, text, text)
  TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

-- 7. Wave-3 B->C cross-campaign FeedbackPort grant: aiagent_relay access to agent.feedback_tombstones
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON agent.feedback_tombstones TO aiagent_relay;
    GRANT SELECT, INSERT ON agent.feedback_application_receipts TO aiagent_relay;
    DROP POLICY IF EXISTS feedback_application_receipts_relay_rw ON agent.feedback_application_receipts;
    CREATE POLICY feedback_application_receipts_relay_rw ON agent.feedback_application_receipts
      TO aiagent_relay
      USING (true)
      WITH CHECK (true);
    DROP POLICY IF EXISTS feedback_tombstones_relay_rw ON agent.feedback_tombstones;
    CREATE POLICY feedback_tombstones_relay_rw ON agent.feedback_tombstones
      TO aiagent_relay
      USING (true)
      WITH CHECK (true);
  END IF;
END $$;

-- 8. Wave-3 W3-C-02: Allow tool_gateway & model_gateway to read agent.persistent_goals for execution authority enforcement
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
    GRANT SELECT ON agent.persistent_goals TO aiagent_tool_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    GRANT SELECT ON agent.persistent_goals TO aiagent_model_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway')
     AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    DROP POLICY IF EXISTS persistent_goals_gateway_read ON agent.persistent_goals;
    CREATE POLICY persistent_goals_gateway_read ON agent.persistent_goals
      FOR SELECT TO aiagent_tool_gateway, aiagent_model_gateway
      USING (true);
  END IF;
END $$;


-- === 0077_camp_f_connector_quota_authority.up.sql ===
-- 0075_camp_f_connector_quota_authority (PROVISIONAL; candidate 0077 on final Wave 3 integration).
-- Durable PostgreSQL Connector Quota Reservation Ledger, 429 Retry-After Cooldowns,
-- and Erasure-Resistant Consumption Summaries (SPEC-GAP-0045 / SPEC-GAP-0047).
-- Enforces ENABLE + FORCE RLS, tenant/owner/workspace authority, minimal service-role GRANTs,
-- and shared API-key pool accounting across tenants via aiagent_tool_gateway / aiagent_ops.

CREATE TABLE IF NOT EXISTS agent.connector_quota_reservations (
    reservation_id text PRIMARY KEY CHECK (length(reservation_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
    operation_id text NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 80),
    credential_scope_key text NOT NULL CHECK (length(credential_scope_key) BETWEEN 1 AND 256),
    run_id uuid,
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
    reserved_calls integer NOT NULL DEFAULT 1 CHECK (reserved_calls >= 0),
    reserved_units integer NOT NULL DEFAULT 0 CHECK (reserved_units >= 0),
    reserved_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (reserved_cost_micro_usd >= 0),
    settled_calls integer CHECK (settled_calls IS NULL OR settled_calls >= 0),
    settled_units integer CHECK (settled_units IS NULL OR settled_units >= 0),
    settled_cost_micro_usd bigint CHECK (settled_cost_micro_usd IS NULL OR settled_cost_micro_usd >= 0),
    state text NOT NULL DEFAULT 'RESERVED' CHECK (
        state IN ('RESERVED', 'SETTLED', 'UNKNOWN_CONSUMED', 'RELEASED')
    ),
    reason_code text CHECK (reason_code IS NULL OR length(reason_code) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    settled_at timestamptz,
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_connector_quota_res_scope_window
    ON agent.connector_quota_reservations (tenant_id, provider_id, operation_id, window_start DESC)
    WHERE state <> 'RELEASED';

CREATE INDEX IF NOT EXISTS idx_connector_quota_res_cred_pool
    ON agent.connector_quota_reservations (credential_scope_key, provider_id, window_start DESC)
    WHERE state <> 'RELEASED';

CREATE TABLE IF NOT EXISTS agent.connector_quota_cooldowns (
    cooldown_key text PRIMARY KEY CHECK (length(cooldown_key) BETWEEN 1 AND 384),
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
    operation_id text NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 80),
    credential_scope_key text NOT NULL CHECK (length(credential_scope_key) BETWEEN 1 AND 256),
    retry_after_at timestamptz NOT NULL,
    reason_code text NOT NULL DEFAULT 'UPSTREAM_429' CHECK (length(reason_code) BETWEEN 1 AND 128),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_connector_quota_cooldowns_lookup
    ON agent.connector_quota_cooldowns (provider_id, operation_id, credential_scope_key, retry_after_at DESC);

-- Minimal non-PII consumption summary retained across DSAR/erasure to prevent quota-limit bypass.
CREATE TABLE IF NOT EXISTS agent.connector_quota_erasure_ledger (
    erasure_summary_id text PRIMARY KEY CHECK (length(erasure_summary_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL REFERENCES agent.tenants(id) ON DELETE CASCADE,
    provider_id text NOT NULL CHECK (provider_id ~ '^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$'),
    operation_id text NOT NULL DEFAULT '*' CHECK (length(operation_id) BETWEEN 1 AND 80),
    credential_scope_key text NOT NULL CHECK (length(credential_scope_key) BETWEEN 1 AND 256),
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
    consumed_calls integer NOT NULL DEFAULT 0 CHECK (consumed_calls >= 0),
    consumed_units integer NOT NULL DEFAULT 0 CHECK (consumed_units >= 0),
    consumed_cost_micro_usd bigint NOT NULL DEFAULT 0 CHECK (consumed_cost_micro_usd >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_connector_quota_erasure_pool
    ON agent.connector_quota_erasure_ledger (credential_scope_key, provider_id, operation_id, window_start DESC);

ALTER TABLE agent.connector_quota_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_cooldowns ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_cooldowns FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_erasure_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.connector_quota_erasure_ledger FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS connector_quota_reservations_api_scope ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_api_scope ON agent.connector_quota_reservations
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS connector_quota_reservations_service_all ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_service_all ON agent.connector_quota_reservations
    TO aiagent_tool_gateway, aiagent_ops
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS connector_quota_reservations_sentinel_read ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_sentinel_read ON agent.connector_quota_reservations
    FOR SELECT TO aiagent_sentinel
    USING (true);

DROP POLICY IF EXISTS connector_quota_cooldowns_api_scope ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_api_scope ON agent.connector_quota_cooldowns
    TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true))
    WITH CHECK (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS connector_quota_cooldowns_service_all ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_service_all ON agent.connector_quota_cooldowns
    TO aiagent_tool_gateway, aiagent_ops
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS connector_quota_cooldowns_sentinel_read ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_sentinel_read ON agent.connector_quota_cooldowns
    FOR SELECT TO aiagent_sentinel
    USING (true);

DROP POLICY IF EXISTS connector_quota_erasure_ledger_api_read ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_api_read ON agent.connector_quota_erasure_ledger
    FOR SELECT TO aiagent_api
    USING (tenant_id::text = current_setting('aiagent.tenant_id', true));

DROP POLICY IF EXISTS connector_quota_erasure_ledger_service_all ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_service_all ON agent.connector_quota_erasure_ledger
    TO aiagent_tool_gateway, aiagent_ops
    USING (true)
    WITH CHECK (true);

REVOKE ALL ON agent.connector_quota_reservations, agent.connector_quota_cooldowns, agent.connector_quota_erasure_ledger FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.connector_quota_reservations TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.connector_quota_cooldowns TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.connector_quota_erasure_ledger TO aiagent_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.connector_quota_erasure_ledger TO aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.connector_quota_reservations, agent.connector_quota_cooldowns TO aiagent_sentinel;

-- Wave-3 W3-F-01 / W3-B-01: Grant root-run spend summary execution to tool & model gateways
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
    GRANT EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) TO aiagent_tool_gateway;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_model_gateway') THEN
    GRANT EXECUTE ON FUNCTION agent.run_cost_settlement_summary(uuid, uuid) TO aiagent_model_gateway;
  END IF;
END $$;

-- Wave 3 privacy erasure parity: allow aiagent_api INSERT on erasure ledger ONLY during active privacy_erasure
GRANT INSERT ON agent.connector_quota_erasure_ledger TO aiagent_api;
DROP POLICY IF EXISTS connector_quota_erasure_ledger_api_erasure_insert_perm ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_api_erasure_insert_perm
    ON agent.connector_quota_erasure_ledger
    AS PERMISSIVE
    FOR INSERT
    TO aiagent_api
    WITH CHECK (
        tenant_id::text = current_setting('aiagent.tenant_id', true)
        AND current_setting('aiagent.privacy_erasure', true) = '1'
    );
DROP POLICY IF EXISTS connector_quota_erasure_ledger_api_erasure_insert ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_api_erasure_insert
    ON agent.connector_quota_erasure_ledger
    AS RESTRICTIVE
    FOR INSERT
    TO aiagent_api
    WITH CHECK (current_setting('aiagent.privacy_erasure', true) = '1');

-- R16-04: Grant SELECT + tenant-scoped RLS on privacy_jobs & privacy_erasure_tombstones to aiagent_tool_gateway and aiagent_relay
DO $$
BEGIN
  IF to_regclass('agent.privacy_jobs') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
      GRANT SELECT ON agent.privacy_jobs TO aiagent_tool_gateway;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
      GRANT SELECT ON agent.privacy_jobs TO aiagent_relay;
    END IF;
    DROP POLICY IF EXISTS privacy_jobs_gateway_relay_select ON agent.privacy_jobs;
    CREATE POLICY privacy_jobs_gateway_relay_select
        ON agent.privacy_jobs
        AS PERMISSIVE
        FOR SELECT
        TO aiagent_tool_gateway, aiagent_relay
        USING (tenant_id = NULLIF(current_setting('aiagent.tenant_id', true), '')::uuid);
  END IF;
  IF to_regclass('agent.privacy_erasure_tombstones') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_tool_gateway') THEN
      GRANT SELECT ON agent.privacy_erasure_tombstones TO aiagent_tool_gateway;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aiagent_relay') THEN
      GRANT SELECT ON agent.privacy_erasure_tombstones TO aiagent_relay;
    END IF;
    DROP POLICY IF EXISTS privacy_erasure_tombstones_gateway_relay_select ON agent.privacy_erasure_tombstones;
    CREATE POLICY privacy_erasure_tombstones_gateway_relay_select
        ON agent.privacy_erasure_tombstones
        AS PERMISSIVE
        FOR SELECT
        TO aiagent_tool_gateway, aiagent_relay
        USING (tenant_id = NULLIF(current_setting('aiagent.tenant_id', true), '')::uuid);
  END IF;
END $$;


-- === 0078_camp_e_software_factory_closure.up.sql ===
-- 0078_camp_e_software_factory_closure (PROVISIONAL; Wave 4 CAMP-E Software Factory Closure).
-- Durable PostgreSQL persistence for:
--   - DEV-19 Performance Regression Guard paired benchmark receipts (SPEC-GAP-0073)
--   - DEV-16 Cross-Repo DAG plans & per-repo delivery reconciliation (SPEC-GAP-0076)
--   - DEV-17 Repo-scoped Review Preference Learning with provenance/TTL (SPEC-GAP-0077)
--   - DEV-18 Tenant+Owner-scoped Cloud Environment Templates & GC (SPEC-GAP-0078)
--   - R11-02 Durable Unified Root Run Budget Reservations (E10-03)
--   - R11-04 Durable Feature Factory Pre-Execution Claims (E10-05)
-- Enforces ENABLE + FORCE ROW LEVEL SECURITY, tenant/owner/workspace authority,
-- minimal service-role GRANTs, and DSAR/erasure/restore compatibility.

-- 1. DEV-19 Performance Regression Guard paired benchmark receipts
CREATE TABLE IF NOT EXISTS agent.dev_perf_benchmarks (
    benchmark_id text PRIMARY KEY CHECK (length(benchmark_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    cycle_id text NOT NULL CHECK (length(cycle_id) BETWEEN 1 AND 128),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40,64}$'),
    candidate_sha text NOT NULL CHECK (candidate_sha ~ '^[a-f0-9]{40,64}$'),
    toolchain_digest text NOT NULL CHECK (toolchain_digest ~ '^[a-f0-9]{64}$'),
    profile_code text NOT NULL CHECK (length(profile_code) BETWEEN 1 AND 64),
    arch text NOT NULL CHECK (length(arch) BETWEEN 1 AND 64),
    warmup_runs integer NOT NULL DEFAULT 1 CHECK (warmup_runs >= 0 AND warmup_runs <= 50),
    repetitions integer NOT NULL CHECK (repetitions >= 2 AND repetitions <= 200),
    baseline_series_json jsonb NOT NULL,
    candidate_series_json jsonb NOT NULL,
    comparison_json jsonb NOT NULL,
    receipt_sha256 text NOT NULL CHECK (receipt_sha256 ~ '^[a-f0-9]{64}$'),
    passed boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_perf_benchmarks_cycle
    ON agent.dev_perf_benchmarks (tenant_id, cycle_id, created_at DESC);

-- 2. DEV-16 Cross-Repo DAG plans
CREATE TABLE IF NOT EXISTS agent.dev_cross_repo_plans (
    plan_id text PRIMARY KEY CHECK (length(plan_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[a-f0-9]{64}$'),
    ordered_repos_json jsonb NOT NULL,
    repo_set_json jsonb NOT NULL,
    status text NOT NULL DEFAULT 'PLANNED' CHECK (
        status IN (
            'PLANNED',
            'COMPATIBILITY_PASSED',
            'PARTIALLY_DELIVERED',
            'DELIVERED',
            'CANCELLED',
            'REVOKED',
            'UNKNOWN_EXTERNAL_EFFECT',
            'FAILED'
        )
    ),
    compatibility_receipt_sha256 text CHECK (
        compatibility_receipt_sha256 IS NULL OR compatibility_receipt_sha256 ~ '^[a-f0-9]{64}$'
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_cross_repo_plans_owner
    ON agent.dev_cross_repo_plans (tenant_id, owner_user_id, created_at DESC);

-- 3. DEV-16 Per-repo delivery state & PR ID reconciliation (prevents duplicate PRs & parallel approval reuse)
CREATE TABLE IF NOT EXISTS agent.dev_cross_repo_deliveries (
    delivery_id text PRIMARY KEY CHECK (length(delivery_id) BETWEEN 8 AND 128),
    plan_id text NOT NULL REFERENCES agent.dev_cross_repo_plans (plan_id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256),
    branch text NOT NULL DEFAULT 'feat/autonomous' CHECK (length(branch) BETWEEN 1 AND 256),
    dag_order integer NOT NULL CHECK (dag_order >= 0),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40,64}$'),
    target_sha text CHECK (target_sha IS NULL OR target_sha ~ '^[a-f0-9]{40,64}$'),
    binding_id text CHECK (binding_id IS NULL OR length(binding_id) BETWEEN 1 AND 128),
    binding_generation integer NOT NULL DEFAULT 0 CHECK (binding_generation >= 0),
    effect_key text CHECK (effect_key IS NULL OR length(effect_key) BETWEEN 8 AND 128),
    request_digest text CHECK (request_digest IS NULL OR request_digest ~ '^[a-f0-9]{64}$'),
    run_id uuid,
    goal_revision bigint CHECK (goal_revision IS NULL OR goal_revision >= 1),
    approval_record_id uuid,
    approval_ref text CHECK (approval_ref IS NULL OR length(approval_ref) BETWEEN 1 AND 128),
    approved boolean NOT NULL DEFAULT false,
    claim_worker_ref text CHECK (claim_worker_ref IS NULL OR length(claim_worker_ref) BETWEEN 1 AND 128),
    claim_acquired_at timestamptz,
    status text NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'APPROVED', 'DISPATCHING', 'DELIVERED', 'FAILED', 'CANCELLED', 'REVOKED', 'UNKNOWN')
    ),
    pr_id text CHECK (pr_id IS NULL OR length(pr_id) BETWEEN 1 AND 128),
    pr_url text CHECK (pr_url IS NULL OR length(pr_url) BETWEEN 1 AND 512),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
    error_code text CHECK (error_code IS NULL OR length(error_code) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, plan_id, repository),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_cross_repo_deliveries_plan
    ON agent.dev_cross_repo_deliveries (tenant_id, plan_id, dag_order);

-- R11-03: Prevent parallel or cross-delivery reuse of a single canonical approval_record_id at the DB layer
CREATE UNIQUE INDEX IF NOT EXISTS uq_dev_cross_repo_deliveries_approval
    ON agent.dev_cross_repo_deliveries (tenant_id, approval_record_id)
    WHERE approval_record_id IS NOT NULL;

-- 4. DEV-17 Repo-scoped Review Preferences with provenance, TTL, and human approval lifecycle
CREATE TABLE IF NOT EXISTS agent.dev_review_preferences (
    pref_id text PRIMARY KEY CHECK (length(pref_id) BETWEEN 4 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    repo_binding_id text NOT NULL CHECK (length(repo_binding_id) BETWEEN 1 AND 128),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256),
    rule_text text NOT NULL CHECK (length(rule_text) BETWEEN 1 AND 1024),
    provenance_pr text NOT NULL CHECK (length(provenance_pr) BETWEEN 1 AND 256),
    provenance_sha text CHECK (provenance_sha IS NULL OR provenance_sha ~ '^[a-f0-9]{40,64}$'),
    status text NOT NULL DEFAULT 'SUGGESTION_ONLY' CHECK (
        status IN ('SUGGESTION_ONLY', 'APPROVED', 'REVOKED', 'EXPIRED')
    ),
    approved_by text CHECK (approved_by IS NULL OR length(approved_by) BETWEEN 1 AND 128),
    approved_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_review_preferences_repo_active
    ON agent.dev_review_preferences (tenant_id, repo_binding_id, status)
    WHERE status = 'APPROVED';

-- 5. DEV-18 Tenant+Owner-scoped Cloud Environment Templates with full composite digest, Cell Receipt binding & GC
CREATE TABLE IF NOT EXISTS agent.dev_env_templates (
    template_id text PRIMARY KEY CHECK (length(template_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    composite_digest text NOT NULL CHECK (composite_digest ~ '^[a-f0-9]{64}$'),
    dependency_digest text NOT NULL CHECK (dependency_digest ~ '^[a-f0-9]{64}$'),
    runtime_version text NOT NULL CHECK (length(runtime_version) BETWEEN 1 AND 64),
    os_arch text NOT NULL CHECK (length(os_arch) BETWEEN 1 AND 64),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^[a-f0-9]{64}$'),
    toolchain_digest text NOT NULL DEFAULT repeat('0', 64) CHECK (toolchain_digest ~ '^[a-f0-9]{64}$'),
    snapshot_kind text NOT NULL DEFAULT 'MANIFEST_ARCHIVE' CHECK (
        snapshot_kind IN ('MANIFEST_ARCHIVE', 'BUILT_ENVIRONMENT')
    ),
    sharing_policy text NOT NULL DEFAULT 'OWNER_ONLY' CHECK (
        sharing_policy IN ('OWNER_ONLY', 'WORKSPACE_SHARED')
    ),
    artifact_id text CHECK (artifact_id IS NULL OR length(artifact_id) BETWEEN 1 AND 128),
    cell_execution_id uuid,
    cell_receipt_id uuid,
    cell_receipt_digest text CHECK (cell_receipt_digest IS NULL OR cell_receipt_digest ~ '^[a-f0-9]{64}$'),
    legal_hold boolean NOT NULL DEFAULT false,
    retention_expires_at timestamptz,
    build_recipe_json jsonb NOT NULL,
    snapshot_digest text NOT NULL CHECK (snapshot_digest ~ '^[a-f0-9]{64}$'),
    snapshot_path text NOT NULL CHECK (length(snapshot_path) BETWEEN 1 AND 512),
    snapshot_bytes bigint NOT NULL DEFAULT 0 CHECK (snapshot_bytes >= 0),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'GC_PENDING', 'GC_DELETED')),
    gc_attempts integer NOT NULL DEFAULT 0 CHECK (gc_attempts >= 0),
    gc_last_error text CHECK (gc_last_error IS NULL OR length(gc_last_error) <= 256),
    revoked_at timestamptz,
    gc_deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces (tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dev_env_templates_active_scope
    ON agent.dev_env_templates (tenant_id, owner_user_id, composite_digest)
    WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_dev_env_templates_owner
    ON agent.dev_env_templates (tenant_id, owner_user_id, status);

-- 6. R11-02: Durable Unified Root Run Budget Reservations (locked under canonical run_budget advisory lock)
CREATE TABLE IF NOT EXISTS agent.dev_budget_reservations (
    reservation_id text PRIMARY KEY CHECK (length(reservation_id) BETWEEN 8 AND 128),
    tenant_id uuid NOT NULL,
    root_run_id uuid NOT NULL,
    run_id uuid NOT NULL,
    stage text NOT NULL CHECK (length(stage) BETWEEN 1 AND 64),
    model text NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
    reserved_micro_usd bigint NOT NULL CHECK (reserved_micro_usd >= 0),
    settled_micro_usd bigint CHECK (settled_micro_usd IS NULL OR settled_micro_usd >= 0),
    status text NOT NULL DEFAULT 'RESERVED' CHECK (status IN ('RESERVED', 'SETTLED', 'RELEASED', 'UNKNOWN')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, run_id) REFERENCES agent.runs (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, root_run_id) REFERENCES agent.runs (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_budget_reservations_root
    ON agent.dev_budget_reservations (tenant_id, root_run_id, status);

-- 7. R11-04: Durable Feature Factory Pre-Execution Claims (prevents concurrent double execution across workers)
CREATE TABLE IF NOT EXISTS agent.dev_feature_factory_claims (
    tenant_id uuid NOT NULL,
    goal_id uuid NOT NULL,
    campaign_id text NOT NULL CHECK (length(campaign_id) BETWEEN 1 AND 128),
    logical_work_item_id text NOT NULL CHECK (length(logical_work_item_id) BETWEEN 1 AND 128),
    worker_ref text NOT NULL CHECK (length(worker_ref) BETWEEN 1 AND 128),
    task_id uuid,
    run_id uuid,
    cycle_id text CHECK (cycle_id IS NULL OR length(cycle_id) BETWEEN 1 AND 128),
    status text NOT NULL DEFAULT 'CLAIMED' CHECK (
        status IN ('CLAIMED', 'INTEGRATED', 'FAILED', 'UNKNOWN', 'STOPPED')
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, goal_id, logical_work_item_id),
    FOREIGN KEY (tenant_id, goal_id) REFERENCES agent.persistent_goals (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_feature_factory_claims_campaign
    ON agent.dev_feature_factory_claims (tenant_id, campaign_id, status);

-- Enable and Force Row-Level Security on all 7 CAMP-E tables
ALTER TABLE agent.dev_perf_benchmarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_perf_benchmarks FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_plans FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_cross_repo_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_review_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_review_preferences FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_env_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_env_templates FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_feature_factory_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.dev_feature_factory_claims FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'dev_perf_benchmarks',
        'dev_cross_repo_plans',
        'dev_cross_repo_deliveries',
        'dev_review_preferences',
        'dev_env_templates',
        'dev_budget_reservations',
        'dev_feature_factory_claims'
    ]
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I_tenant_scope ON agent.%I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY %I_tenant_scope ON agent.%I '
            'TO aiagent_api, aiagent_runtime, aiagent_tool_gateway '
            'USING (tenant_id::text = current_setting(''aiagent.tenant_id'', true)) '
            'WITH CHECK (tenant_id::text = current_setting(''aiagent.tenant_id'', true))',
            tbl, tbl
        );
        EXECUTE format('DROP POLICY IF EXISTS %I_ops_all ON agent.%I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY %I_ops_all ON agent.%I TO aiagent_ops USING (true) WITH CHECK (true)',
            tbl, tbl
        );
    END LOOP;
END $$;

REVOKE ALL ON
    agent.dev_perf_benchmarks,
    agent.dev_cross_repo_plans,
    agent.dev_cross_repo_deliveries,
    agent.dev_review_preferences,
    agent.dev_env_templates,
    agent.dev_budget_reservations,
    agent.dev_feature_factory_claims
FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    agent.dev_perf_benchmarks,
    agent.dev_cross_repo_plans,
    agent.dev_cross_repo_deliveries,
    agent.dev_review_preferences,
    agent.dev_env_templates,
    agent.dev_budget_reservations,
    agent.dev_feature_factory_claims
TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;

-- Narrow SECURITY DEFINER lookup for active operator-provisioned repository bindings
-- without granting raw SELECT on agent.repository_bindings to least-privilege API/runtime roles (R10-02/R10-03).
CREATE OR REPLACE FUNCTION agent.lookup_active_repo_binding(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_repository text,
  p_branch text DEFAULT NULL
) RETURNS TABLE(
  binding_id uuid,
  binding_generation bigint,
  approved_commit text,
  approved_branch text,
  repository_ref text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF current_user <> 'aiagent_ops' AND (
    nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant
  ) THEN
    RETURN;
  END IF;
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT b.id, b.generation, b.approved_commit, b.approved_branch, b.repository_ref
    FROM agent.repository_bindings b
   WHERE b.tenant_id = p_tenant
     AND b.owner_user_id = p_owner
     AND b.workspace_id = p_workspace
     AND b.repository_ref = p_repository
     AND b.active = true
     AND (p_branch IS NULL OR b.approved_branch IS NULL OR b.approved_branch = p_branch)
   ORDER BY b.generation DESC
   LIMIT 1;
END $$;
REVOKE ALL ON FUNCTION agent.lookup_active_repo_binding(uuid, uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.lookup_active_repo_binding(uuid, uuid, uuid, text, text)
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_sentinel, aiagent_ops;

-- Narrow SECURITY DEFINER verification for Attested Cell execution receipts without granting raw SELECT
-- on agent.execution_instances to least-privilege API/runtime roles (R11-05).
CREATE OR REPLACE FUNCTION agent.verify_cell_execution_instance(
  p_tenant uuid,
  p_owner uuid,
  p_workspace uuid,
  p_execution_id uuid,
  p_expected_digest text DEFAULT NULL
) RETURNS TABLE(
  execution_id uuid,
  state text,
  artifact_sha256 char(64),
  run_id uuid
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
  IF current_user <> 'aiagent_ops' AND (
    nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant
  ) THEN
    RETURN;
  END IF;
  IF NOT agent.scope_active(p_tenant, p_owner, p_workspace) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT e.id, e.state, e.artifact_sha256, e.run_id
    FROM agent.execution_instances e
   WHERE e.tenant_id = p_tenant
     AND e.id = p_execution_id
     AND e.owner_user_id = p_owner
     AND e.workspace_id = p_workspace
     AND e.state IN ('FINISHED', 'PUBLISHED')
     AND (
       p_expected_digest IS NULL
       OR (
         COALESCE(e.artifact_sha256, e.capture_sha256) IS NOT NULL
         AND trim(COALESCE(e.artifact_sha256, e.capture_sha256)) = p_expected_digest
       )
     )
   LIMIT 1;
END $$;
REVOKE ALL ON FUNCTION agent.verify_cell_execution_instance(uuid, uuid, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.verify_cell_execution_instance(uuid, uuid, uuid, uuid, text)
  TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_sentinel, aiagent_ops;
-- ---------------------------------------------------------------------------
-- W4-I02 / E-FINAL-01: Durable Development Git Patch & Proposal Authority
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.dev_git_patches (
    patch_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    run_id uuid NOT NULL,
    cycle_id text NOT NULL CHECK (length(cycle_id) BETWEEN 1 AND 200),
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 256),
    branch text NOT NULL CHECK (length(branch) BETWEEN 1 AND 200),
    base_sha text NOT NULL CHECK (base_sha ~ '^[a-f0-9]{40}$|^[a-f0-9]{64}$'),
    diff_sha256 char(64) NOT NULL CHECK (diff_sha256 ~ '^[a-f0-9]{64}$'),
    paths_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    files_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    diff_text text NOT NULL,
    commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^[a-f0-9]{40}$|^[a-f0-9]{64}$'),
    receipt_ref text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces(tenant_id, owner_user_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, run_id)
        REFERENCES agent.runs(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dev_git_patches_run
    ON agent.dev_git_patches (tenant_id, run_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dev_git_patches_commit
    ON agent.dev_git_patches (tenant_id, commit_sha) WHERE commit_sha IS NOT NULL;

ALTER TABLE agent.dev_git_patches ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.dev_git_patches FROM PUBLIC;
ALTER TABLE agent.dev_git_patches FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_dev_git_patches_tenant ON agent.dev_git_patches;
CREATE POLICY p_dev_git_patches_tenant ON agent.dev_git_patches
    FOR ALL
    TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops
    USING (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    )
    WITH CHECK (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.dev_git_patches
    TO aiagent_api, aiagent_runtime, aiagent_tool_gateway, aiagent_ops;

-- Narrow SECURITY DEFINER helper to record a canonical `git.commit` proposal in
-- `agent.run_checkpoints` with `writer_ref = 'development_git_adapter'` under full RunFence
-- and active repo-binding validation, without granting broad INSERT on `agent.run_checkpoints`
-- to `aiagent_runtime`.
CREATE OR REPLACE FUNCTION agent.record_development_git_proposal(
    p_tenant_id uuid,
    p_task_id uuid,
    p_run_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid,
    p_goal_revision bigint,
    p_lease_epoch bigint,
    p_restore_incarnation bigint,
    p_checkpoint_id uuid,
    p_tool_call_id text,
    p_request_key text,
    p_args_json jsonb,
    p_snapshot_sha256 char(64)
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
    v_run RECORD;
    v_existing_rev bigint;
    v_next_rev bigint;
    v_binding_id uuid;
    v_binding_gen integer;
    v_branch text;
    v_payload jsonb;
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH';
    END IF;
    IF NOT agent.scope_active(p_tenant_id, p_owner_user_id, p_workspace_id) THEN
        RAISE EXCEPTION 'SCOPE_INACTIVE';
    END IF;

    SELECT id, task_id, status_code, cancel_requested, pause_requested,
           input_goal_revision, lease_epoch, restore_incarnation
      INTO v_run
      FROM agent.runs
     WHERE tenant_id = p_tenant_id AND id = p_run_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'RUN_NOT_FOUND';
    END IF;
    IF v_run.task_id <> p_task_id
       OR v_run.status_code NOT IN ('CLAIMED', 'RUNNING')
       OR v_run.cancel_requested
       OR v_run.pause_requested
       OR v_run.input_goal_revision <> p_goal_revision
       OR v_run.lease_epoch <> p_lease_epoch
       OR v_run.restore_incarnation <> p_restore_incarnation THEN
        RAISE EXCEPTION 'RUN_FENCE_MISMATCH';
    END IF;

    -- Verify active repository binding matches bindingId + bindingGeneration
    v_binding_id := (p_args_json->>'bindingId')::uuid;
    v_binding_gen := (p_args_json->>'bindingGeneration')::integer;
    v_branch := coalesce(p_args_json->>'branch', '');
    IF NOT EXISTS (
        SELECT 1
          FROM agent.repository_bindings b
         WHERE b.tenant_id = p_tenant_id
           AND b.id = v_binding_id
           AND b.generation = v_binding_gen
           AND b.owner_user_id = p_owner_user_id
           AND b.workspace_id = p_workspace_id
           AND b.active = true
           AND (b.approved_branch IS NULL OR b.approved_branch = v_branch)
    ) THEN
        RAISE EXCEPTION 'REPO_BINDING_MISMATCH';
    END IF;

    -- Idempotent check: if proposal already exists for (run_id, stream='main', request_key)
    SELECT checkpoint_revision
      INTO v_existing_rev
      FROM agent.run_checkpoints
     WHERE tenant_id = p_tenant_id
       AND run_id = p_run_id
       AND stream = 'main'
       AND entry_kind = 'assistant'
       AND request_key = p_request_key;
    IF FOUND THEN
        RETURN v_existing_rev;
    END IF;

    SELECT coalesce(max(checkpoint_revision), 0) + 1
      INTO v_next_rev
      FROM agent.run_checkpoints
     WHERE tenant_id = p_tenant_id AND run_id = p_run_id;

    v_payload := jsonb_build_object(
        'kind', 'assistant',
        'content', '',
        'tool_calls', jsonb_build_array(
            jsonb_build_object(
                'id', p_tool_call_id,
                'name', 'git.commit',
                'args', p_args_json
            )
        )
    );

    INSERT INTO agent.run_checkpoints (
        tenant_id, id, task_id, run_id, checkpoint_revision, stream,
        entry_kind, request_key, writer_ref, writer_lease_epoch,
        applied_goal_revision, checkpoint_json, snapshot_sha256
    ) VALUES (
        p_tenant_id, p_checkpoint_id, p_task_id, p_run_id, v_next_rev, 'main',
        'assistant', p_request_key, 'development_git_adapter', p_lease_epoch,
        p_goal_revision, v_payload, p_snapshot_sha256
    );

    UPDATE agent.runs
       SET head_revision = v_next_rev,
           current_checkpoint_id = p_checkpoint_id,
           updated_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_run_id;

    RETURN v_next_rev;
END $$;
REVOKE ALL ON FUNCTION agent.record_development_git_proposal(
    uuid, uuid, uuid, uuid, uuid, bigint, bigint, bigint, uuid, text, text, jsonb, char
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.record_development_git_proposal(
    uuid, uuid, uuid, uuid, uuid, bigint, bigint, bigint, uuid, text, text, jsonb, char
) TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_ops;

-- ---------------------------------------------------------------------------
-- W4-I02 / E-FINAL-02: Unified Root Budget State Authority (Dev + Model + Connector)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent.unified_root_budget_state(
    p_tenant_id uuid,
    p_root_run_id uuid
) RETURNS TABLE(
    dev_reserved_micro_usd bigint,
    dev_settled_micro_usd bigint,
    dev_unknown_count bigint,
    connector_reserved_micro_usd bigint,
    connector_settled_micro_usd bigint,
    connector_unknown_count bigint,
    model_active_attempts bigint,
    model_unknown_count bigint,
    cost_usage_settled_micro_usd bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
    v_tree uuid[];
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RETURN;
    END IF;

    -- Collect root_run_id and all descendant child runs via parent_run_id and subagent_delegations
    WITH RECURSIVE tree(rid) AS (
        SELECT p_root_run_id
        UNION
        SELECT d.child_run_id
          FROM agent.subagent_delegations d
          JOIN tree t ON d.parent_run_id = t.rid
         WHERE d.tenant_id = p_tenant_id AND d.child_run_id IS NOT NULL
    )
    SELECT array_agg(DISTINCT rid) INTO v_tree FROM tree;

    IF v_tree IS NULL OR array_length(v_tree, 1) IS NULL THEN
        v_tree := ARRAY[p_root_run_id];
    END IF;

    RETURN QUERY
    SELECT
        coalesce((
            SELECT sum(CASE WHEN status = 'RESERVED' THEN reserved_micro_usd ELSE 0 END)::bigint
              FROM agent.dev_budget_reservations
             WHERE tenant_id = p_tenant_id AND (root_run_id = p_root_run_id OR run_id = ANY(v_tree))
        ), 0::bigint) AS dev_reserved_micro_usd,
        coalesce((
            SELECT sum(CASE WHEN status = 'SETTLED' THEN coalesce(settled_micro_usd, 0) ELSE 0 END)::bigint
              FROM agent.dev_budget_reservations
             WHERE tenant_id = p_tenant_id AND (root_run_id = p_root_run_id OR run_id = ANY(v_tree))
        ), 0::bigint) AS dev_settled_micro_usd,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.dev_budget_reservations
             WHERE tenant_id = p_tenant_id
               AND (root_run_id = p_root_run_id OR run_id = ANY(v_tree))
               AND status = 'UNKNOWN'
        ), 0::bigint) AS dev_unknown_count,
        coalesce((
            SELECT sum(CASE WHEN state = 'RESERVED' THEN reserved_cost_micro_usd ELSE 0 END)::bigint
              FROM agent.connector_quota_reservations
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree)
        ), 0::bigint) AS connector_reserved_micro_usd,
        coalesce((
            SELECT sum(CASE WHEN state = 'SETTLED' THEN coalesce(settled_cost_micro_usd, 0) ELSE 0 END)::bigint
              FROM agent.connector_quota_reservations
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree)
        ), 0::bigint) AS connector_settled_micro_usd,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.connector_quota_reservations
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree) AND state = 'UNKNOWN_CONSUMED'
        ), 0::bigint) AS connector_unknown_count,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.model_attempts
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree) AND status_code IN ('RESERVED', 'STREAMING')
        ), 0::bigint) AS model_active_attempts,
        coalesce((
            SELECT count(*)::bigint
              FROM agent.model_attempts
             WHERE tenant_id = p_tenant_id
               AND run_id = ANY(v_tree)
               AND status_code = 'FAILED'
               AND usage_quality = 'UNKNOWN'
        ), 0::bigint) AS model_unknown_count,
        coalesce((
            SELECT sum(coalesce(estimated_cost_micro_usd, 0))::bigint
              FROM agent.cost_usage_records
             WHERE tenant_id = p_tenant_id AND run_id = ANY(v_tree)
        ), 0::bigint) AS cost_usage_settled_micro_usd;
END $$;
REVOKE ALL ON FUNCTION agent.unified_root_budget_state(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.unified_root_budget_state(uuid, uuid)
    TO aiagent_api, aiagent_runtime, aiagent_model_gateway, aiagent_tool_gateway, aiagent_relay, aiagent_ops;


-- === 0079_camp_h_external_channels_closure.up.sql ===
-- 0079_camp_h_external_channels_closure (Wave 4 provisional 0078; final numbering assigned by integrator)
-- Adds durable schema support for CAMP-H / R8 + R9:
--  1. Event subscription notification binding + policy + durable poll lease/claim columns & relay grants (R1, R2, R5, R8-07, R9-02)
--  2. Event dispatch receipts terminal notification reconciliation columns & narrow grants (R5, R8-06, R9-02)
--  3. Runtime SECURITY DEFINER notification helper grants (BE-P1-3 preserved, R5, R8-06)
--  4. Telegram bidirectional bot configs (webhook/polling mutual exclusion, generation, backoff),
--     real Bot Update challenge verification, pairing identity/generation binding, durable update inbox
--     lifecycle (RECEIVED/CLAIMED/EXECUTED/REJECTED/RETRY/UNKNOWN) with claim_epoch, payload_digest,
--     (tenant_id, bot_ref, chat_id, update_id) PK, pending reply reconciliation, callback nonce/digest/generation
--     replay defense, and narrow SECURITY DEFINER webhook resolver (R3, R8-03, R8-04, R8-05, R9-01)
--  5. Durable event ordering watermarks & seen keys with claim_token/claim_epoch CAS, lifecycle states,
--     restore incarnation, bounded retention, and privacy erasure (R6, R8-08, R9-03)

-- 1. Event subscriptions: notification binding, policy, and durable poll lease columns
ALTER TABLE agent.event_subscriptions
  ADD COLUMN IF NOT EXISTS notification_binding_id uuid,
  ADD COLUMN IF NOT EXISTS notification_policy_json jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(notification_policy_json) = 'object'),
  ADD COLUMN IF NOT EXISTS poll_lease_owner text
    CHECK (poll_lease_owner IS NULL OR length(poll_lease_owner) BETWEEN 1 AND 128),
  ADD COLUMN IF NOT EXISTS poll_lease_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS poll_lease_epoch bigint NOT NULL DEFAULT 0 CHECK (poll_lease_epoch >= 0);

-- Preserve BE-P1-3: column-restricted grants only (never exposing webhook secret_* columns to aiagent_relay).
GRANT SELECT (
  notification_binding_id, notification_policy_json,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions TO aiagent_relay;
GRANT UPDATE (
  cursor_json, last_error_code, updated_at,
  poll_lease_owner, poll_lease_expires_at, poll_lease_epoch
) ON agent.event_subscriptions TO aiagent_relay;
GRANT INSERT ON agent.event_ingress_receipts TO aiagent_relay;

-- 2. Durable terminal notification reconciliation columns on event_dispatch_receipts (R8-06)
ALTER TABLE agent.event_dispatch_receipts
  ADD COLUMN IF NOT EXISTS terminal_notified_at timestamptz,
  ADD COLUMN IF NOT EXISTS terminal_status text
    CHECK (terminal_status IS NULL OR length(terminal_status) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS terminal_notification_intent_id uuid;

CREATE INDEX IF NOT EXISTS event_dispatch_receipts_unnotified_idx
  ON agent.event_dispatch_receipts (tenant_id, task_id)
  WHERE decision = 'dispatch' AND terminal_notified_at IS NULL;

GRANT SELECT, UPDATE (terminal_notified_at, terminal_status, terminal_notification_intent_id)
  ON agent.event_dispatch_receipts TO aiagent_runtime, aiagent_relay, aiagent_api;

-- 3. Allow aiagent_runtime to invoke narrow SECURITY DEFINER notification helpers (R5, BE-P1-3 preserved)
GRANT EXECUTE ON FUNCTION agent.list_consented_notification_binding_ids(uuid, uuid, uuid)
  TO aiagent_runtime;
GRANT EXECUTE ON FUNCTION agent.verify_notification_binding_for_enqueue(uuid, uuid, uuid, uuid)
  TO aiagent_runtime;
GRANT EXECUTE ON FUNCTION agent.insert_notification_intent_tx(
  uuid, uuid, uuid, uuid, uuid, bigint, bigint, text, text, text, text, jsonb,
  timestamptz, text, text, text, text, timestamptz, timestamptz, bigint
) TO aiagent_runtime;

-- 4. Telegram bidirectional channel durability (R3 / R8-03 / R8-04 / R8-05 / R9-01)
ALTER TABLE agent.telegram_pairing_challenges
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS verified_chat_id bigint,
  ADD COLUMN IF NOT EXISTS verified_telegram_user_id bigint,
  ADD COLUMN IF NOT EXISTS verified_chat_type text
    CHECK (verified_chat_type IS NULL OR verified_chat_type IN ('private', 'group', 'supergroup')),
  ADD COLUMN IF NOT EXISTS verified_update_id bigint,
  ADD COLUMN IF NOT EXISTS verified_at timestamptz;

ALTER TABLE agent.telegram_pairings
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS telegram_user_id bigint,
  ADD COLUMN IF NOT EXISTS chat_type text NOT NULL DEFAULT 'private'
    CHECK (chat_type IN ('private', 'group', 'supergroup')),
  ADD COLUMN IF NOT EXISTS last_command_at timestamptz,
  ADD COLUMN IF NOT EXISTS pairing_generation bigint NOT NULL DEFAULT 1 CHECK (pairing_generation >= 1),
  ADD COLUMN IF NOT EXISTS bot_config_generation bigint NOT NULL DEFAULT 1 CHECK (bot_config_generation >= 1),
  ADD COLUMN IF NOT EXISTS verified_via_bot_update boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS reauth_required boolean NOT NULL DEFAULT false;

ALTER TABLE agent.telegram_seen_updates
  ADD COLUMN IF NOT EXISTS bot_ref text NOT NULL DEFAULT 'default' CHECK (length(bot_ref) BETWEEN 1 AND 64),
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'RECEIVED'
    CHECK (status IN ('RECEIVED', 'CLAIMED', 'EXECUTED', 'REJECTED', 'RETRY', 'UNKNOWN')),
  ADD COLUMN IF NOT EXISTS claimed_by text CHECK (claimed_by IS NULL OR length(claimed_by) BETWEEN 1 AND 128),
  ADD COLUMN IF NOT EXISTS claimed_at timestamptz,
  ADD COLUMN IF NOT EXISTS claim_epoch bigint NOT NULL DEFAULT 0 CHECK (claim_epoch >= 0),
  ADD COLUMN IF NOT EXISTS payload_digest char(64)
    CHECK (payload_digest IS NULL OR payload_digest ~ '^[0-9a-f]{64}$'),
  ADD COLUMN IF NOT EXISTS attempt_count int NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  ADD COLUMN IF NOT EXISTS last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) <= 128),
  ADD COLUMN IF NOT EXISTS result_json jsonb,
  ADD COLUMN IF NOT EXISTS reply_status text NOT NULL DEFAULT 'PENDING'
    CHECK (reply_status IN ('PENDING', 'SENT', 'FAILED', 'UNKNOWN', 'SKIPPED')),
  ADD COLUMN IF NOT EXISTS pending_reply_text text
    CHECK (pending_reply_text IS NULL OR length(pending_reply_text) <= 4096),
  ADD COLUMN IF NOT EXISTS pairing_generation bigint,
  ADD COLUMN IF NOT EXISTS bot_config_generation bigint,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE agent.telegram_seen_updates
  DROP CONSTRAINT IF EXISTS telegram_seen_updates_pkey,
  ADD CONSTRAINT telegram_seen_updates_pkey PRIMARY KEY (tenant_id, bot_ref, chat_id, update_id);

CREATE INDEX IF NOT EXISTS telegram_seen_updates_pending_reply_idx
  ON agent.telegram_seen_updates (tenant_id, bot_ref, updated_at)
  WHERE status = 'EXECUTED' AND reply_status = 'PENDING';

CREATE TABLE agent.telegram_bot_configs (
  tenant_id uuid NOT NULL,
  bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 64 AND bot_ref ~ '^[a-zA-Z0-9._-]+$'),
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  mode text NOT NULL DEFAULT 'webhook' CHECK (mode IN ('webhook', 'polling')),
  active boolean NOT NULL DEFAULT true,
  config_generation bigint NOT NULL DEFAULT 1 CHECK (config_generation >= 1),
  bot_token_nonce bytea,
  bot_token_ciphertext bytea,
  bot_token_key_id text,
  webhook_secret_sha256 char(64) CHECK (webhook_secret_sha256 IS NULL OR webhook_secret_sha256 ~ '^[0-9a-f]{64}$'),
  webhook_url text CHECK (webhook_url IS NULL OR length(webhook_url) BETWEEN 8 AND 512),
  webhook_registered_at timestamptz,
  api_base_url text NOT NULL DEFAULT 'https://api.telegram.org' CHECK (length(api_base_url) BETWEEN 8 AND 512),
  last_update_id bigint NOT NULL DEFAULT 0 CHECK (last_update_id >= 0),
  poll_lease_owner text CHECK (poll_lease_owner IS NULL OR length(poll_lease_owner) BETWEEN 1 AND 128),
  poll_lease_expires_at timestamptz,
  poll_lease_epoch bigint NOT NULL DEFAULT 0 CHECK (poll_lease_epoch >= 0),
  consecutive_poll_failures int NOT NULL DEFAULT 0 CHECK (consecutive_poll_failures >= 0),
  poll_backoff_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, bot_ref),
  UNIQUE (bot_ref),
  FOREIGN KEY (tenant_id, workspace_id, owner_user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id),
  CHECK ((active = false AND revoked_at IS NOT NULL) OR (active = true AND revoked_at IS NULL) OR (active = false AND revoked_at IS NULL))
);

CREATE TABLE agent.telegram_approval_callbacks (
  tenant_id uuid NOT NULL,
  callback_token_sha256 char(64) NOT NULL CHECK (callback_token_sha256 ~ '^[0-9a-f]{64}$'),
  bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 64),
  chat_id bigint NOT NULL,
  telegram_user_id bigint,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  approval_id uuid NOT NULL,
  intent_digest text NOT NULL CHECK (length(intent_digest) BETWEEN 1 AND 128),
  goal_revision bigint NOT NULL DEFAULT 1 CHECK (goal_revision >= 1),
  pairing_generation bigint NOT NULL DEFAULT 1 CHECK (pairing_generation >= 1),
  bot_config_generation bigint NOT NULL DEFAULT 1 CHECK (bot_config_generation >= 1),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  decision_applied_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, callback_token_sha256)
);
CREATE INDEX telegram_approval_callbacks_exp_idx
  ON agent.telegram_approval_callbacks (tenant_id, expires_at)
  WHERE consumed_at IS NULL;

-- Narrow SECURITY DEFINER resolver for unauthenticated Telegram Bot API webhooks.
-- Never returns encrypted bot tokens; only returns verification metadata when scope is active.

-- Narrow SECURITY DEFINER helper for R8-06 terminal event-task notification reconciliation without exposing agent.tasks/runs SELECT to aiagent_relay (BE-P1-3).
CREATE FUNCTION agent.list_unnotified_terminal_event_tasks(p_limit integer DEFAULT 50)
RETURNS TABLE(
  tenant_id uuid,
  task_id uuid,
  run_id uuid,
  terminal_status text,
  result_summary text,
  error_code text
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = agent, pg_temp
AS $$
  SELECT d.tenant_id,
         d.task_id,
         COALESCE(r.id, t.active_run_id) AS run_id,
         t.status_code AS terminal_status,
         LEFT(COALESCE(r.result_text, ''), 400) AS result_summary,
         r.error_code
    FROM agent.event_dispatch_receipts d
    JOIN agent.tasks t
      ON t.tenant_id = d.tenant_id AND t.id = d.task_id
    LEFT JOIN LATERAL (
      SELECT r0.id, r0.result_text, r0.error_code
        FROM agent.runs r0
       WHERE r0.tenant_id = d.tenant_id AND r0.task_id = d.task_id
       ORDER BY r0.attempt_no DESC
       LIMIT 1
    ) r ON true
   WHERE d.decision = 'dispatch'
     AND d.task_id IS NOT NULL
     AND d.terminal_notified_at IS NULL
     AND t.status_code IN ('SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'EXPIRED', 'BUDGET_EXHAUSTED')
   ORDER BY t.updated_at ASC
   LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
$$;
REVOKE ALL ON FUNCTION agent.list_unnotified_terminal_event_tasks(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.list_unnotified_terminal_event_tasks(integer) TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

CREATE FUNCTION agent.resolve_telegram_bot_webhook(p_bot_ref text)
RETURNS TABLE(
  tenant_id uuid,
  bot_ref text,
  owner_user_id uuid,
  workspace_id uuid,
  mode text,
  active boolean,
  config_generation bigint,
  webhook_secret_sha256 char(64),
  api_base_url text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT b.tenant_id, b.bot_ref, b.owner_user_id, b.workspace_id,
         b.mode, b.active, b.config_generation, b.webhook_secret_sha256, b.api_base_url
    FROM agent.telegram_bot_configs b
    JOIN agent.tenants t ON t.id = b.tenant_id
    JOIN agent.tenant_memberships m ON m.tenant_id = b.tenant_id AND m.user_id = b.owner_user_id
    JOIN agent.users u ON u.id = b.owner_user_id
    JOIN agent.workspaces w ON w.tenant_id = b.tenant_id AND w.id = b.workspace_id AND w.owner_user_id = b.owner_user_id
   WHERE b.bot_ref = p_bot_ref
     AND t.disabled_at IS NULL
     AND m.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
   LIMIT 1
$$;
REVOKE ALL ON FUNCTION agent.resolve_telegram_bot_webhook(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_telegram_bot_webhook(text) TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

-- 5. Durable event ordering watermarks & seen keys (R6 / R8-08 / R9-03 / SPEC-GAP-0064)
CREATE TABLE agent.event_ordering_watermarks (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  stream_kind text NOT NULL CHECK (length(stream_kind) BETWEEN 1 AND 64),
  stream_key text NOT NULL CHECK (length(stream_key) BETWEEN 1 AND 256),
  last_revision bigint NOT NULL CHECK (last_revision >= 0),
  last_event_id text NOT NULL CHECK (length(last_event_id) BETWEEN 1 AND 256),
  goal_id uuid,
  goal_revision bigint CHECK (goal_revision IS NULL OR goal_revision >= 1),
  restore_incarnation bigint NOT NULL DEFAULT 0 CHECK (restore_incarnation >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '90 days'),
  PRIMARY KEY (tenant_id, stream_kind, stream_key)
);
CREATE INDEX event_ordering_watermarks_exp_idx
  ON agent.event_ordering_watermarks (expires_at);

CREATE TABLE agent.event_ordering_seen_keys (
  tenant_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  stream_kind text NOT NULL CHECK (length(stream_kind) BETWEEN 1 AND 64),
  stream_key text NOT NULL CHECK (length(stream_key) BETWEEN 1 AND 256),
  event_key text NOT NULL CHECK (length(event_key) BETWEEN 1 AND 256),
  revision bigint NOT NULL CHECK (revision >= 0),
  state text NOT NULL DEFAULT 'CLAIMED'
    CHECK (state IN ('CLAIMED', 'IN_FLIGHT', 'SUCCEEDED', 'RETRYABLE_FAILURE', 'UNKNOWN')),
  claim_token text CHECK (claim_token IS NULL OR length(claim_token) BETWEEN 1 AND 128),
  claim_epoch bigint NOT NULL DEFAULT 1 CHECK (claim_epoch >= 1),
  claimed_by text CHECK (claimed_by IS NULL OR length(claimed_by) BETWEEN 1 AND 128),
  plan_id text CHECK (plan_id IS NULL OR length(plan_id) BETWEEN 1 AND 256),
  goal_id uuid,
  goal_revision bigint CHECK (goal_revision IS NULL OR goal_revision >= 1),
  restore_incarnation bigint NOT NULL DEFAULT 0 CHECK (restore_incarnation >= 0),
  attempt_count int NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '90 days'),
  PRIMARY KEY (tenant_id, stream_kind, stream_key, event_key)
);
CREATE INDEX event_ordering_seen_keys_exp_idx
  ON agent.event_ordering_seen_keys (expires_at);

-- 6. RLS & least-privilege GRANTs for all new tables + privacy erasure DELETE grants for aiagent_ops
REVOKE ALL ON agent.telegram_bot_configs, agent.telegram_approval_callbacks,
  agent.event_ordering_watermarks, agent.event_ordering_seen_keys FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON agent.telegram_bot_configs, agent.telegram_approval_callbacks
  TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.telegram_seen_updates TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, INSERT, UPDATE ON agent.telegram_pairing_challenges, agent.telegram_pairings TO aiagent_relay;
GRANT SELECT, DELETE ON agent.telegram_bot_configs, agent.telegram_approval_callbacks TO aiagent_ops;
GRANT DELETE ON agent.telegram_pairing_challenges, agent.telegram_pairings, agent.telegram_seen_updates TO aiagent_ops;

GRANT SELECT, INSERT, UPDATE ON agent.event_ordering_watermarks, agent.event_ordering_seen_keys
  TO aiagent_api, aiagent_runtime, aiagent_relay;
GRANT SELECT, DELETE ON agent.event_ordering_watermarks, agent.event_ordering_seen_keys TO aiagent_ops;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'telegram_bot_configs',
    'telegram_approval_callbacks',
    'event_ordering_watermarks',
    'event_ordering_seen_keys'
  ] LOOP
    EXECUTE format('ALTER TABLE agent.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE agent.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY api_tenant ON agent.%I TO aiagent_api
      USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)$p$, t);
    EXECUTE format($p$CREATE POLICY service_all ON agent.%I TO aiagent_runtime, aiagent_model_gateway,
      aiagent_tool_gateway, aiagent_relay, aiagent_sentinel, aiagent_ops USING (true) WITH CHECK (true)$p$, t);
  END LOOP;
END $$;

-- 7. Narrow CAMP-F quota accounting grants for aiagent_relay (zero secrets; preserves BE-P1-3 isolation)
GRANT SELECT, INSERT, UPDATE ON agent.connector_quota_reservations, agent.connector_quota_cooldowns TO aiagent_relay;
DROP POLICY IF EXISTS connector_quota_reservations_relay_all ON agent.connector_quota_reservations;
CREATE POLICY connector_quota_reservations_relay_all ON agent.connector_quota_reservations
  TO aiagent_relay USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS connector_quota_cooldowns_relay_all ON agent.connector_quota_cooldowns;
CREATE POLICY connector_quota_cooldowns_relay_all ON agent.connector_quota_cooldowns
  TO aiagent_relay USING (true) WITH CHECK (true);
GRANT SELECT ON agent.connector_quota_erasure_ledger TO aiagent_relay;
DROP POLICY IF EXISTS connector_quota_erasure_ledger_relay_read ON agent.connector_quota_erasure_ledger;
CREATE POLICY connector_quota_erasure_ledger_relay_read ON agent.connector_quota_erasure_ledger
  FOR SELECT TO aiagent_relay USING (true);
-- ---------------------------------------------------------------------------
-- W4-I03 / H-FINAL-01: Durable Telegram Reply Outbox (PENDING -> SENDING -> SENT|FAILED|UNKNOWN)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.telegram_reply_outbox (
    reply_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    owner_user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    bot_ref text NOT NULL CHECK (length(bot_ref) BETWEEN 1 AND 128),
    chat_id bigint NOT NULL,
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    bot_generation bigint NOT NULL DEFAULT 1,
    pairing_generation bigint NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'SENDING', 'SENT', 'FAILED', 'UNKNOWN')
    ),
    claim_owner text,
    claim_epoch bigint NOT NULL DEFAULT 0,
    claimed_at timestamptz,
    http_status integer,
    error_code text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, bot_ref, idempotency_key),
    FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
        REFERENCES agent.workspaces(tenant_id, owner_user_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_telegram_reply_outbox_status
    ON agent.telegram_reply_outbox (tenant_id, bot_ref, status, created_at DESC);

ALTER TABLE agent.telegram_reply_outbox ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent.telegram_reply_outbox FROM PUBLIC;
ALTER TABLE agent.telegram_reply_outbox FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_telegram_reply_outbox_tenant ON agent.telegram_reply_outbox;
CREATE POLICY p_telegram_reply_outbox_tenant ON agent.telegram_reply_outbox
    FOR ALL
    TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops
    USING (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    )
    WITH CHECK (
        current_user = 'aiagent_ops'
        OR tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.telegram_reply_outbox
    TO aiagent_api, aiagent_runtime, aiagent_relay, aiagent_ops;

-- ---------------------------------------------------------------------------
-- W4-I03 / H-FINAL-02: Narrow SECURITY DEFINER Gmail Polling Credential Vault RPCs
-- Preserves BE-P1-3: aiagent_relay NEVER receives direct SELECT/UPDATE on
-- agent.connector_connections or agent.connector_credential_refs.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent.resolve_gmail_polling_credential(
    p_tenant_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid
) RETURNS TABLE(
    credential_ref text,
    provider_id text,
    credential_type text,
    bound_origin text,
    conn_granted_scopes text[],
    cred_granted_scopes text[],
    secret_version integer,
    key_version text,
    sealed_nonce bytea,
    sealed_ciphertext bytea,
    expires_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RETURN;
    END IF;
    IF NOT agent.scope_active(p_tenant_id, p_owner_user_id, p_workspace_id) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT
        r.credential_ref,
        r.provider_id,
        r.credential_type,
        r.bound_origin,
        c.granted_scopes AS conn_granted_scopes,
        r.granted_scopes AS cred_granted_scopes,
        r.secret_version,
        r.key_version,
        r.sealed_nonce,
        r.sealed_ciphertext,
        r.expires_at
      FROM agent.connector_connections c
      JOIN agent.connector_credential_refs r
        ON r.tenant_id = c.tenant_id
       AND r.credential_ref = c.credential_ref
       AND r.owner_user_id = c.owner_user_id
       AND r.workspace_id = c.workspace_id
     WHERE c.tenant_id = p_tenant_id
       AND c.owner_user_id = p_owner_user_id
       AND c.workspace_id = p_workspace_id
       AND c.provider_id = 'google_gmail'
       AND c.enabled = true
       AND c.status = 'active'
       AND c.revoked_at IS NULL
       AND r.provider_id = 'google_gmail'
       AND r.credential_type = 'oauth2'
       AND r.state = 'ACTIVE'
       AND r.revoked_at IS NULL
       AND r.sealed_nonce IS NOT NULL
       AND r.sealed_ciphertext IS NOT NULL
     LIMIT 1;
END $$;
REVOKE ALL ON FUNCTION agent.resolve_gmail_polling_credential(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_gmail_polling_credential(uuid, uuid, uuid)
    TO aiagent_relay, aiagent_api, aiagent_tool_gateway, aiagent_ops;

CREATE OR REPLACE FUNCTION agent.rotate_gmail_polling_credential(
    p_tenant_id uuid,
    p_owner_user_id uuid,
    p_workspace_id uuid,
    p_credential_ref text,
    p_expected_secret_version integer,
    p_new_nonce bytea,
    p_new_ciphertext bytea,
    p_new_key_version text,
    p_new_expires_at timestamptz
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
    v_new_version integer;
BEGIN
    IF current_user <> 'aiagent_ops' AND (
        nullif(current_setting('aiagent.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
    ) THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH';
    END IF;
    IF NOT agent.scope_active(p_tenant_id, p_owner_user_id, p_workspace_id) THEN
        RAISE EXCEPTION 'SCOPE_INACTIVE';
    END IF;

    UPDATE agent.connector_credential_refs
       SET secret_version = secret_version + 1,
           key_version = p_new_key_version,
           sealed_nonce = p_new_nonce,
           sealed_ciphertext = p_new_ciphertext,
           expires_at = p_new_expires_at,
           updated_at = now()
     WHERE tenant_id = p_tenant_id
       AND owner_user_id = p_owner_user_id
       AND workspace_id = p_workspace_id
       AND credential_ref = p_credential_ref
       AND provider_id = 'google_gmail'
       AND credential_type = 'oauth2'
       AND state = 'ACTIVE'
       AND revoked_at IS NULL
       AND secret_version = p_expected_secret_version
     RETURNING secret_version INTO v_new_version;

    RETURN coalesce(v_new_version, 0);
END $$;
REVOKE ALL ON FUNCTION agent.rotate_gmail_polling_credential(
    uuid, uuid, uuid, text, integer, bytea, bytea, text, timestamptz
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.rotate_gmail_polling_credential(
    uuid, uuid, uuid, text, integer, bytea, bytea, text, timestamptz
) TO aiagent_relay, aiagent_api, aiagent_tool_gateway, aiagent_ops;


-- === 0080_camp_j_device_routing_and_handoff.up.sql ===
-- 0080_camp_j_device_routing_and_handoff (PROVISIONAL CAMP-J migration):
-- Persists live device capability advertisements, capability digests, presence leases, and
-- resource constraints on agent.device_identities, binds handoff_revision on
-- agent.device_dispatches, and adds CAS-fenced cross-device task handoff state with durable
-- transfer lifecycle under canonical Task/Run/Effect/Device authority (SPEC-GAP-0095).

ALTER TABLE agent.device_identities
  ADD COLUMN advertised_capabilities text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN capability_revision bigint NOT NULL DEFAULT 0 CHECK (capability_revision >= 0),
  ADD COLUMN capability_digest char(64) CHECK (capability_digest IS NULL OR capability_digest ~ '^[0-9a-f]{64}$'),
  ADD COLUMN os_name text NOT NULL DEFAULT 'windows' CHECK (length(os_name) BETWEEN 1 AND 64),
  ADD COLUMN sdk_tags text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN has_gpu boolean NOT NULL DEFAULT false,
  ADD COLUMN usb_devices text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN free_ram_mb integer NOT NULL DEFAULT 2048 CHECK (free_ram_mb >= 0),
  ADD COLUMN healthy boolean NOT NULL DEFAULT true,
  ADD COLUMN presence_lease_expires_at timestamptz;

ALTER TABLE agent.device_dispatches
  ADD COLUMN handoff_revision bigint CHECK (handoff_revision IS NULL OR handoff_revision >= 1);

CREATE INDEX device_identities_routing_idx
  ON agent.device_identities (tenant_id, owner_user_id, workspace_id, online, healthy)
  WHERE NOT revoked AND NOT emergency_stopped AND NOT paused;

GRANT UPDATE (
  advertised_capabilities,
  capability_revision,
  capability_digest,
  os_name,
  sdk_tags,
  has_gpu,
  usb_devices,
  free_ram_mb,
  healthy,
  presence_lease_expires_at,
  online,
  last_seen_at,
  updated_at
) ON agent.device_identities TO aiagent_api, aiagent_tool_gateway, aiagent_relay;

CREATE TABLE IF NOT EXISTS agent.device_task_handoffs (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  run_id uuid,
  active_device_id uuid,
  pending_target_device_id uuid,
  pending_checkpoint_id text CHECK (pending_checkpoint_id IS NULL OR length(pending_checkpoint_id) BETWEEN 1 AND 128),
  pending_checkpoint_sha256 char(64) CHECK (pending_checkpoint_sha256 IS NULL OR pending_checkpoint_sha256 ~ '^[0-9a-f]{64}$'),
  routing_policy text NOT NULL DEFAULT 'local_only' CHECK (
    routing_policy IN ('local_only', 'prefer_local_ask_cloud', 'prefer_local_allow_cloud', 'cloud_only')
  ),
  workspace_revision text NOT NULL CHECK (length(workspace_revision) BETWEEN 1 AND 128),
  handoff_revision bigint NOT NULL DEFAULT 1 CHECK (handoff_revision >= 1),
  checkpoint_id text NOT NULL CHECK (length(checkpoint_id) BETWEEN 1 AND 128),
  checkpoint_sha256 char(64) NOT NULL CHECK (checkpoint_sha256 ~ '^[0-9a-f]{64}$'),
  artifact_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(artifact_refs_json) = 'array'),
  last_routing_decision_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(last_routing_decision_json) = 'object'),
  transfer_state text NOT NULL DEFAULT 'COMMITTED' CHECK (
    transfer_state IN ('PREPARING', 'TRANSFERRED', 'VERIFIED', 'COMMITTED', 'UNKNOWN')
  ),
  handoff_grant_digest char(64) CHECK (handoff_grant_digest IS NULL OR handoff_grant_digest ~ '^[0-9a-f]{64}$'),
  handoff_grant_expires_at timestamptz,
  restored_workspace_digest char(64) CHECK (restored_workspace_digest IS NULL OR restored_workspace_digest ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (
    status IN ('ACTIVE', 'PAUSED_NEEDS_USER', 'RECONCILIATION_REQUIRED', 'STOPPED')
  ),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id),
  FOREIGN KEY (tenant_id, task_id)
    REFERENCES agent.tasks(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, owner_user_id, workspace_id)
    REFERENCES agent.workspaces(tenant_id, owner_user_id, id)
);

CREATE INDEX IF NOT EXISTS device_task_handoffs_device_idx
  ON agent.device_task_handoffs (tenant_id, owner_user_id, active_device_id, updated_at DESC);

ALTER TABLE agent.device_task_handoffs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.device_task_handoffs FORCE ROW LEVEL SECURITY;

REVOKE ALL ON agent.device_task_handoffs FROM PUBLIC;

CREATE POLICY device_task_handoffs_tenant ON agent.device_task_handoffs
  TO aiagent_api, aiagent_tool_gateway, aiagent_relay, aiagent_sentinel
  USING (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('aiagent.tenant_id', true), '')::uuid);

CREATE POLICY device_task_handoffs_ops_all ON agent.device_task_handoffs
  TO aiagent_ops USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent.device_task_handoffs TO aiagent_api, aiagent_tool_gateway, aiagent_ops;
GRANT SELECT ON agent.device_task_handoffs TO aiagent_relay, aiagent_sentinel;
