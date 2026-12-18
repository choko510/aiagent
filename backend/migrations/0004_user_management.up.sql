-- 0004_user_management.up.sql
-- Multi-user management, role propagation (admin/member), self-service account profile/password/sessions,
-- and admin-scoped user lifecycle SECURITY DEFINER functions.

ALTER TABLE agent.users
  ADD COLUMN IF NOT EXISTS display_name text
  CHECK (display_name IS NULL OR (length(btrim(display_name)) BETWEEN 1 AND 80));

ALTER TABLE agent.user_password_credentials
  ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false;

-- Update resolve_api_token / resolve_web_session to return role_code for unified RBAC enforcement.
DROP FUNCTION agent.resolve_api_token(text);
CREATE FUNCTION agent.resolve_api_token(p_token_sha256 text)
RETURNS TABLE(tenant_id uuid, user_id uuid, workspace_id uuid, role_code text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT c.tenant_id, c.user_id, c.workspace_id, m.role_code
    FROM agent.api_credentials c
    JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
    JOIN agent.tenants t ON t.id = c.tenant_id
    JOIN agent.users u ON u.id = c.user_id
    JOIN agent.workspaces w ON w.tenant_id = c.tenant_id AND w.id = c.workspace_id
   WHERE c.token_sha256 = p_token_sha256
     AND c.revoked_at IS NULL
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND m.disabled_at IS NULL
     AND t.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
$$;
REVOKE ALL ON FUNCTION agent.resolve_api_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent.resolve_api_token(text) TO aiagent_api;

DROP FUNCTION agent.resolve_web_session(text);
CREATE FUNCTION agent.resolve_web_session(p_session_sha256 text)
RETURNS TABLE(
  session_id uuid,
  tenant_id uuid,
  user_id uuid,
  workspace_id uuid,
  csrf_token text,
  expires_at timestamptz,
  role_code text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT s.id, s.tenant_id, s.user_id, s.workspace_id, s.csrf_token, s.expires_at, m.role_code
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

-- Self-service: read own account profile (never returns password_hash).
CREATE FUNCTION agent.get_user_account_profile(p_tenant_id uuid, p_user_id uuid)
RETURNS TABLE(
  tenant_id uuid,
  user_id uuid,
  workspace_id uuid,
  role_code text,
  display_name text,
  username text,
  has_password boolean,
  must_change_password boolean,
  created_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT
    m.tenant_id,
    u.id,
    w.id,
    m.role_code,
    u.display_name,
    c.username,
    (c.password_hash IS NOT NULL) AS has_password,
    COALESCE(c.must_change_password, false) AS must_change_password,
    u.created_at
    FROM agent.tenant_memberships m
    JOIN agent.users u ON u.id = m.user_id
    LEFT JOIN LATERAL (
      SELECT w2.id
        FROM agent.workspaces w2
       WHERE w2.tenant_id = m.tenant_id AND w2.owner_user_id = m.user_id AND w2.disabled_at IS NULL
       ORDER BY w2.created_at ASC
       LIMIT 1
    ) w ON true
    LEFT JOIN agent.user_password_credentials c
      ON c.tenant_id = m.tenant_id AND c.user_id = m.user_id AND c.revoked_at IS NULL
   WHERE m.tenant_id = p_tenant_id
     AND m.user_id = p_user_id
     AND m.disabled_at IS NULL
     AND u.disabled_at IS NULL
   LIMIT 1;
$$;

-- Self-service: update own display name.
CREATE FUNCTION agent.update_user_display_name(
  p_tenant_id uuid,
  p_user_id uuid,
  p_display_name text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_clean text := NULLIF(btrim(COALESCE(p_display_name, '')), '');
  v_out text;
BEGIN
  IF v_clean IS NOT NULL AND length(v_clean) > 80 THEN
    RAISE EXCEPTION 'display_name too long' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  UPDATE agent.users u
     SET display_name = v_clean
    FROM agent.tenant_memberships m
   WHERE u.id = p_user_id
     AND m.tenant_id = p_tenant_id
     AND m.user_id = u.id
     AND m.disabled_at IS NULL
     AND u.disabled_at IS NULL
  RETURNING u.display_name INTO v_out;
  RETURN v_out;
END $$;

-- Self-service: fetch own password hash for current-password verification.
CREATE FUNCTION agent.get_own_password_hash(p_tenant_id uuid, p_user_id uuid)
RETURNS TABLE(password_hash text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT c.password_hash
    FROM agent.user_password_credentials c
    JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
    JOIN agent.users u ON u.id = c.user_id
   WHERE c.tenant_id = p_tenant_id
     AND c.user_id = p_user_id
     AND c.revoked_at IS NULL
     AND m.disabled_at IS NULL
     AND u.disabled_at IS NULL
   LIMIT 1;
$$;

-- Self-service: change password, clear lockout/must_change_password, revoke other sessions.
CREATE FUNCTION agent.change_user_password(
  p_tenant_id uuid,
  p_user_id uuid,
  p_new_password_hash text,
  p_keep_session_id uuid
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_updated integer;
  v_revoked integer;
BEGIN
  UPDATE agent.user_password_credentials c
     SET password_hash = p_new_password_hash,
         must_change_password = false,
         failed_attempts = 0,
         locked_until = NULL,
         updated_at = v_now
   WHERE c.tenant_id = p_tenant_id
     AND c.user_id = p_user_id
     AND c.revoked_at IS NULL;
  GET DIAGNOSTICS v_updated = ROW_COUNT;
  IF v_updated = 0 THEN
    RETURN -1;
  END IF;

  UPDATE agent.web_sessions s
     SET revoked_at = v_now
   WHERE s.tenant_id = p_tenant_id
     AND s.user_id = p_user_id
     AND s.revoked_at IS NULL
     AND (p_keep_session_id IS NULL OR s.id <> p_keep_session_id);
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  RETURN v_revoked;
END $$;

-- Self-service: list own active web sessions (never exposes session_sha256 or csrf_token).
CREATE FUNCTION agent.list_user_web_sessions(p_tenant_id uuid, p_user_id uuid)
RETURNS TABLE(session_id uuid, created_at timestamptz, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT s.id, s.created_at, s.expires_at
    FROM agent.web_sessions s
   WHERE s.tenant_id = p_tenant_id
     AND s.user_id = p_user_id
     AND s.revoked_at IS NULL
     AND s.expires_at > clock_timestamp()
   ORDER BY s.created_at DESC
   LIMIT 50;
$$;

-- Self-service: revoke a specific session owned by the caller.
CREATE FUNCTION agent.revoke_user_web_session_by_id(
  p_tenant_id uuid,
  p_user_id uuid,
  p_session_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_rows integer;
BEGIN
  UPDATE agent.web_sessions s
     SET revoked_at = clock_timestamp()
   WHERE s.id = p_session_id
     AND s.tenant_id = p_tenant_id
     AND s.user_id = p_user_id
     AND s.revoked_at IS NULL;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_rows > 0;
END $$;

-- Admin: list all users in the caller's tenant (never returns password hashes).
CREATE FUNCTION agent.admin_list_tenant_users(p_tenant_id uuid)
RETURNS TABLE(
  user_id uuid,
  workspace_id uuid,
  role_code text,
  username text,
  display_name text,
  has_password boolean,
  must_change_password boolean,
  disabled boolean,
  disabled_at timestamptz,
  locked_until timestamptz,
  created_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT
    u.id,
    w.id,
    m.role_code,
    c.username,
    u.display_name,
    (c.password_hash IS NOT NULL) AS has_password,
    COALESCE(c.must_change_password, false) AS must_change_password,
    (m.disabled_at IS NOT NULL OR u.disabled_at IS NOT NULL) AS disabled,
    COALESCE(m.disabled_at, u.disabled_at) AS disabled_at,
    CASE WHEN c.locked_until IS NOT NULL AND c.locked_until > clock_timestamp() THEN c.locked_until ELSE NULL END AS locked_until,
    u.created_at
    FROM agent.tenant_memberships m
    JOIN agent.users u ON u.id = m.user_id
    LEFT JOIN LATERAL (
      SELECT w2.id
        FROM agent.workspaces w2
       WHERE w2.tenant_id = m.tenant_id AND w2.owner_user_id = m.user_id
       ORDER BY w2.created_at ASC
       LIMIT 1
    ) w ON true
    LEFT JOIN agent.user_password_credentials c
      ON c.tenant_id = m.tenant_id AND c.user_id = m.user_id AND c.revoked_at IS NULL
   WHERE m.tenant_id = p_tenant_id
   ORDER BY u.created_at ASC;
$$;

-- Admin: atomically create a user, membership, personal workspace, and temporary password credential.
CREATE FUNCTION agent.admin_create_tenant_user(
  p_tenant_id uuid,
  p_user_id uuid,
  p_workspace_id uuid,
  p_username text,
  p_display_name text,
  p_role_code text,
  p_password_hash text,
  p_must_change_password boolean DEFAULT true
) RETURNS TABLE(
  user_id uuid,
  workspace_id uuid,
  role_code text,
  username text,
  display_name text,
  must_change_password boolean,
  created_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_clean_display text := NULLIF(btrim(COALESCE(p_display_name, '')), '');
  v_created timestamptz;
BEGIN
  IF p_role_code NOT IN ('member', 'admin') THEN
    RAISE EXCEPTION 'invalid role_code' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF v_clean_display IS NOT NULL AND length(v_clean_display) > 80 THEN
    RAISE EXCEPTION 'display_name too long' USING ERRCODE = 'invalid_parameter_value';
  END IF;

  INSERT INTO agent.users(id, display_name) VALUES (p_user_id, v_clean_display)
  RETURNING agent.users.created_at INTO v_created;
  INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code)
  VALUES (p_tenant_id, p_user_id, p_role_code);
  INSERT INTO agent.workspaces(tenant_id, id, owner_user_id)
  VALUES (p_tenant_id, p_workspace_id, p_user_id);
  INSERT INTO agent.user_password_credentials(
    tenant_id, user_id, workspace_id, username, username_norm, password_hash, must_change_password
  ) VALUES (
    p_tenant_id, p_user_id, p_workspace_id, p_username, lower(p_username), p_password_hash, p_must_change_password
  );

  RETURN QUERY SELECT p_user_id, p_workspace_id, p_role_code, p_username, v_clean_display, p_must_change_password, v_created;
END $$;

-- Admin: update user role/display_name/disabled state with last-active-admin protection.
CREATE FUNCTION agent.admin_update_tenant_user(
  p_tenant_id uuid,
  p_target_user_id uuid,
  p_role_code text DEFAULT NULL,
  p_display_name text DEFAULT NULL,
  p_set_display_name boolean DEFAULT false,
  p_disabled boolean DEFAULT NULL
) RETURNS TABLE(status text, role_code text, disabled boolean, display_name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_cur_role text;
  v_cur_disabled boolean;
  v_cur_display text;
  v_new_role text;
  v_new_disabled boolean;
  v_new_display text;
  v_other_active_admins integer;
BEGIN
  -- Serialize admin role/status changes per tenant to prevent last-admin race conditions.
  PERFORM pg_advisory_xact_lock(73164, hashtext(p_tenant_id::text));

  SELECT m.role_code, (m.disabled_at IS NOT NULL OR u.disabled_at IS NOT NULL), u.display_name
    INTO v_cur_role, v_cur_disabled, v_cur_display
    FROM agent.tenant_memberships m
    JOIN agent.users u ON u.id = m.user_id
   WHERE m.tenant_id = p_tenant_id
     AND m.user_id = p_target_user_id
   FOR UPDATE OF m, u;

  IF NOT FOUND THEN
    RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::text, NULL::boolean, NULL::text;
    RETURN;
  END IF;

  v_new_role := COALESCE(p_role_code, v_cur_role);
  IF v_new_role NOT IN ('member', 'admin') THEN
    RAISE EXCEPTION 'invalid role_code' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  v_new_disabled := COALESCE(p_disabled, v_cur_disabled);
  IF p_set_display_name THEN
    v_new_display := NULLIF(btrim(COALESCE(p_display_name, '')), '');
    IF v_new_display IS NOT NULL AND length(v_new_display) > 80 THEN
      RAISE EXCEPTION 'display_name too long' USING ERRCODE = 'invalid_parameter_value';
    END IF;
  ELSE
    v_new_display := v_cur_display;
  END IF;

  -- Last active admin protection.
  IF v_cur_role = 'admin' AND NOT v_cur_disabled AND (v_new_role <> 'admin' OR v_new_disabled) THEN
    SELECT count(*)::integer INTO v_other_active_admins
      FROM agent.tenant_memberships m
      JOIN agent.users u ON u.id = m.user_id
     WHERE m.tenant_id = p_tenant_id
       AND m.user_id <> p_target_user_id
       AND m.role_code = 'admin'
       AND m.disabled_at IS NULL
       AND u.disabled_at IS NULL;
    IF v_other_active_admins < 1 THEN
      RETURN QUERY SELECT 'LAST_ADMIN'::text, v_cur_role, v_cur_disabled, v_cur_display;
      RETURN;
    END IF;
  END IF;

  UPDATE agent.tenant_memberships
     SET role_code = v_new_role,
         disabled_at = CASE WHEN v_new_disabled THEN COALESCE(disabled_at, v_now) ELSE NULL END
   WHERE tenant_id = p_tenant_id
     AND user_id = p_target_user_id;

  UPDATE agent.users
     SET display_name = v_new_display,
         disabled_at = CASE WHEN v_new_disabled THEN COALESCE(disabled_at, v_now) ELSE NULL END
   WHERE id = p_target_user_id;

  IF v_new_disabled THEN
    UPDATE agent.web_sessions
       SET revoked_at = v_now
     WHERE tenant_id = p_tenant_id
       AND user_id = p_target_user_id
       AND revoked_at IS NULL;
    UPDATE agent.api_credentials
       SET revoked_at = v_now
     WHERE tenant_id = p_tenant_id
       AND user_id = p_target_user_id
       AND revoked_at IS NULL;
  END IF;

  RETURN QUERY SELECT 'OK'::text, v_new_role, v_new_disabled, v_new_display;
END $$;

-- Admin: reset a user's password to a temporary value, unlock, force change on next login, revoke sessions.
CREATE FUNCTION agent.admin_reset_user_password(
  p_tenant_id uuid,
  p_target_user_id uuid,
  p_new_password_hash text,
  p_must_change_password boolean DEFAULT true
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_updated integer;
BEGIN
  UPDATE agent.user_password_credentials c
     SET password_hash = p_new_password_hash,
         must_change_password = p_must_change_password,
         failed_attempts = 0,
         locked_until = NULL,
         updated_at = v_now
   WHERE c.tenant_id = p_tenant_id
     AND c.user_id = p_target_user_id
     AND c.revoked_at IS NULL;
  GET DIAGNOSTICS v_updated = ROW_COUNT;
  IF v_updated = 0 THEN
    RETURN false;
  END IF;

  UPDATE agent.web_sessions
     SET revoked_at = v_now
   WHERE tenant_id = p_tenant_id
     AND user_id = p_target_user_id
     AND revoked_at IS NULL;
  RETURN true;
END $$;

REVOKE ALL ON FUNCTION agent.get_user_account_profile(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.update_user_display_name(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.get_own_password_hash(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.change_user_password(uuid, uuid, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.list_user_web_sessions(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.revoke_user_web_session_by_id(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.admin_list_tenant_users(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.admin_create_tenant_user(uuid, uuid, uuid, text, text, text, text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.admin_update_tenant_user(uuid, uuid, text, text, boolean, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.admin_reset_user_password(uuid, uuid, text, boolean) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION agent.get_user_account_profile(uuid, uuid) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.update_user_display_name(uuid, uuid, text) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.get_own_password_hash(uuid, uuid) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.change_user_password(uuid, uuid, text, uuid) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.list_user_web_sessions(uuid, uuid) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.revoke_user_web_session_by_id(uuid, uuid, uuid) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.admin_list_tenant_users(uuid) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.admin_create_tenant_user(uuid, uuid, uuid, text, text, text, text, boolean) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.admin_update_tenant_user(uuid, uuid, text, text, boolean, boolean) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.admin_reset_user_password(uuid, uuid, text, boolean) TO aiagent_api;
