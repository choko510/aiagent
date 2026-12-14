-- 0078_camp_j_device_routing_and_handoff (PROVISIONAL CAMP-J migration):
-- Persists live device capability advertisements, presence leases, and resource constraints
-- on agent.device_identities, and adds CAS-fenced cross-device task handoff state under
-- canonical Task/Run/Effect/Device authority (SPEC-GAP-0095).

ALTER TABLE agent.device_identities
  ADD COLUMN advertised_capabilities text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN capability_revision bigint NOT NULL DEFAULT 0 CHECK (capability_revision >= 0),
  ADD COLUMN os_name text NOT NULL DEFAULT 'windows' CHECK (length(os_name) BETWEEN 1 AND 64),
  ADD COLUMN sdk_tags text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN has_gpu boolean NOT NULL DEFAULT false,
  ADD COLUMN usb_devices text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN free_ram_mb integer NOT NULL DEFAULT 2048 CHECK (free_ram_mb >= 0),
  ADD COLUMN healthy boolean NOT NULL DEFAULT true,
  ADD COLUMN presence_lease_expires_at timestamptz;

CREATE INDEX device_identities_routing_idx
  ON agent.device_identities (tenant_id, owner_user_id, workspace_id, online, healthy)
  WHERE NOT revoked AND NOT emergency_stopped AND NOT paused;

GRANT UPDATE (
  advertised_capabilities,
  capability_revision,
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

CREATE TABLE agent.device_task_handoffs (
  tenant_id uuid NOT NULL,
  task_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  run_id uuid,
  active_device_id uuid,
  routing_policy text NOT NULL DEFAULT 'local_only' CHECK (
    routing_policy IN ('local_only', 'prefer_local_ask_cloud', 'prefer_local_allow_cloud', 'cloud_only')
  ),
  workspace_revision text NOT NULL CHECK (length(workspace_revision) BETWEEN 1 AND 128),
  handoff_revision bigint NOT NULL DEFAULT 1 CHECK (handoff_revision >= 1),
  checkpoint_id text NOT NULL CHECK (length(checkpoint_id) BETWEEN 1 AND 128),
  checkpoint_sha256 char(64) NOT NULL CHECK (checkpoint_sha256 ~ '^[0-9a-f]{64}$'),
  artifact_refs_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(artifact_refs_json) = 'array'),
  last_routing_decision_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(last_routing_decision_json) = 'object'),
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

CREATE INDEX device_task_handoffs_device_idx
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
