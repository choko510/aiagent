-- 0078_camp_j_device_routing_and_handoff.down.sql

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
