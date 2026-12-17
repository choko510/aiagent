-- 0002_ai_connections.down.sql
-- Development/test rollback for 0002_ai_connections.up.sql

DROP TABLE IF EXISTS agent.ai_cli_import_tickets;
DROP TABLE IF EXISTS agent.ai_cli_connections;
DROP TABLE IF EXISTS agent.ai_local_host_allowlist;
DROP TABLE IF EXISTS agent.ai_catalog_sync_state;
DROP TABLE IF EXISTS agent.ai_connection_models;
DROP TABLE IF EXISTS agent.ai_connections;
