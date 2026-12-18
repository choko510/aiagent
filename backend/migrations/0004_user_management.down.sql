-- 0004_user_management.down.sql
-- Reverts 0004_user_management.up.sql for non-production schema rollback tests.

DROP FUNCTION IF EXISTS agent.ops_reset_user_password(uuid, uuid, text, boolean, boolean);
DROP FUNCTION IF EXISTS agent.admin_reset_user_password(uuid, uuid, uuid, text, boolean, boolean);
DROP FUNCTION IF EXISTS agent.admin_update_tenant_user(uuid, uuid, uuid, text, text, boolean, boolean);
DROP FUNCTION IF EXISTS agent.admin_create_tenant_user(uuid, uuid, uuid, uuid, text, text, text, text, boolean);
DROP FUNCTION IF EXISTS agent.admin_list_tenant_users(uuid, uuid, integer, integer);
DROP FUNCTION IF EXISTS agent.revoke_user_web_session_by_id(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS agent.list_user_web_sessions(uuid, uuid);
DROP FUNCTION IF EXISTS agent.change_user_password(uuid, uuid, text, uuid);
DROP FUNCTION IF EXISTS agent.get_own_password_hash(uuid, uuid);
DROP FUNCTION IF EXISTS agent.update_user_display_name(uuid, uuid, text);
DROP FUNCTION IF EXISTS agent.get_user_account_profile(uuid, uuid);
DROP FUNCTION IF EXISTS agent._assert_active_tenant_admin(uuid, uuid);

DROP FUNCTION IF EXISTS agent.lookup_password_credential(text);
CREATE FUNCTION agent.lookup_password_credential(p_username_norm text)
RETURNS TABLE(
  tenant_id uuid,
  user_id uuid,
  workspace_id uuid,
  username text,
  password_hash text,
  failed_attempts integer,
  locked_until timestamptz,
  is_locked boolean,
  retry_after_seconds integer
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT
    c.tenant_id,
    c.user_id,
    c.workspace_id,
    c.username,
    c.password_hash,
    c.failed_attempts,
    c.locked_until,
    (c.locked_until IS NOT NULL AND c.locked_until > clock_timestamp()) AS is_locked,
    CASE
      WHEN c.locked_until IS NOT NULL AND c.locked_until > clock_timestamp()
      THEN GREATEST(1, ceil(extract(epoch FROM (c.locked_until - clock_timestamp())))::integer)
      ELSE 0
    END AS retry_after_seconds
    FROM agent.user_password_credentials c
    JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
    JOIN agent.tenants t ON t.id = c.tenant_id
    JOIN agent.users u ON u.id = c.user_id
    JOIN agent.workspaces w ON w.tenant_id = c.tenant_id AND w.id = c.workspace_id AND w.owner_user_id = c.user_id
   WHERE c.username_norm = lower(trim(p_username_norm))
     AND c.revoked_at IS NULL
     AND m.disabled_at IS NULL
     AND t.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION agent.lookup_password_credential(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.lookup_password_credential(text) TO aiagent_api;

DROP FUNCTION IF EXISTS agent.resolve_web_session(text);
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
REVOKE ALL ON FUNCTION agent.resolve_web_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_web_session(text) TO aiagent_api;

DROP FUNCTION IF EXISTS agent.resolve_api_token(text);
CREATE FUNCTION agent.resolve_api_token(p_token_sha256 text)
RETURNS TABLE(tenant_id uuid, user_id uuid, workspace_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT c.tenant_id, c.user_id, c.workspace_id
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
$$;
REVOKE ALL ON FUNCTION agent.resolve_api_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_api_token(text) TO aiagent_api;

ALTER TABLE agent.user_password_credentials DROP COLUMN IF EXISTS must_change_password;
ALTER TABLE agent.users DROP COLUMN IF EXISTS display_name;
