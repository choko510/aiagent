-- 0003_web_password_auth.down.sql
-- Development/test rollback for 0003_web_password_auth.up.sql

DROP FUNCTION IF EXISTS agent.create_web_session_for_password_user(uuid, uuid, uuid, uuid, text, text, integer);
DROP FUNCTION IF EXISTS agent.record_password_login_failure(uuid, uuid, integer, integer);
DROP FUNCTION IF EXISTS agent.lookup_password_credential(text);
DROP FUNCTION IF EXISTS agent.complete_initial_web_setup(uuid, uuid, uuid, text, text, uuid, text, text, integer);
DROP FUNCTION IF EXISTS agent.web_auth_setup_status();
DROP TABLE IF EXISTS agent.user_password_credentials;
