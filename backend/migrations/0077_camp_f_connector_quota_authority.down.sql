-- Down migration for 0075_camp_f_connector_quota_authority.
DROP TABLE IF EXISTS agent.connector_quota_erasure_ledger;
DROP TABLE IF EXISTS agent.connector_quota_cooldowns;
DROP TABLE IF EXISTS agent.connector_quota_reservations;
