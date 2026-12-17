-- 0003_web_password_auth.up.sql
-- Web UI initial setup & username/password authentication backed by SECURITY DEFINER functions.

CREATE TABLE agent.user_password_credentials (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  username text NOT NULL CHECK (length(username) BETWEEN 2 AND 64 AND username ~ '^[A-Za-z0-9._-]+$'),
  username_norm text NOT NULL UNIQUE CHECK (username_norm = lower(username)),
  password_hash text NOT NULL CHECK (length(password_hash) BETWEEN 32 AND 512),
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  locked_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, workspace_id, user_id) REFERENCES agent.workspaces(tenant_id, id, owner_user_id)
);

CREATE INDEX user_password_credentials_username_norm_idx
  ON agent.user_password_credentials (username_norm)
  WHERE revoked_at IS NULL;

ALTER TABLE agent.user_password_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.user_password_credentials FORCE ROW LEVEL SECURITY;
REVOKE ALL ON agent.user_password_credentials FROM PUBLIC;

CREATE POLICY user_password_credentials_ops_all ON agent.user_password_credentials TO aiagent_ops
  USING (true) WITH CHECK (true);
GRANT SELECT ON agent.user_password_credentials TO aiagent_ops;

-- Check whether initial Web UI setup is needed (0 tenants) and whether any active password login exists.
CREATE FUNCTION agent.web_auth_setup_status()
RETURNS TABLE(needs_setup boolean, password_auth_enabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT
    NOT EXISTS (SELECT 1 FROM agent.tenants LIMIT 1) AS needs_setup,
    EXISTS (
      SELECT 1
        FROM agent.user_password_credentials c
        JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
        JOIN agent.tenants t ON t.id = c.tenant_id
        JOIN agent.users u ON u.id = c.user_id
        JOIN agent.workspaces w ON w.tenant_id = c.tenant_id AND w.id = c.workspace_id AND w.owner_user_id = c.user_id
       WHERE c.revoked_at IS NULL
         AND m.disabled_at IS NULL
         AND t.disabled_at IS NULL
         AND u.disabled_at IS NULL
         AND w.disabled_at IS NULL
       LIMIT 1
    ) AS password_auth_enabled;
$$;

-- Atomically provision the first admin tenant/user/workspace + password credential + initial Web session.
-- Returns empty if any tenant already exists (fail-closed single-use initial setup).
CREATE FUNCTION agent.complete_initial_web_setup(
  p_tenant_id uuid,
  p_user_id uuid,
  p_workspace_id uuid,
  p_username text,
  p_password_hash text,
  p_session_id uuid,
  p_session_sha256 text,
  p_csrf_token text,
  p_ttl_secs integer
) RETURNS TABLE(session_id uuid, tenant_id uuid, user_id uuid, workspace_id uuid, csrf_token text, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_expires timestamptz;
BEGIN
  IF p_ttl_secs IS NULL OR p_ttl_secs < 60 OR p_ttl_secs > 604800 THEN
    RAISE EXCEPTION 'invalid session ttl' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  -- Share the same advisory lock as admin.bootstrap_initial_tenant to prevent setup races.
  PERFORM pg_advisory_xact_lock(73163, 1);
  IF EXISTS (SELECT 1 FROM agent.tenants LIMIT 1) THEN
    RETURN;
  END IF;

  INSERT INTO agent.tenants(id) VALUES (p_tenant_id);
  INSERT INTO agent.users(id) VALUES (p_user_id);
  INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code)
  VALUES (p_tenant_id, p_user_id, 'admin');
  INSERT INTO agent.workspaces(tenant_id, id, owner_user_id)
  VALUES (p_tenant_id, p_workspace_id, p_user_id);
  INSERT INTO agent.user_password_credentials(
    tenant_id, user_id, workspace_id, username, username_norm, password_hash
  ) VALUES (
    p_tenant_id, p_user_id, p_workspace_id, p_username, lower(p_username), p_password_hash
  );

  v_expires := clock_timestamp() + make_interval(secs => p_ttl_secs);
  INSERT INTO agent.web_sessions(id, session_sha256, csrf_token, tenant_id, user_id, workspace_id, expires_at)
  VALUES (p_session_id, p_session_sha256, p_csrf_token, p_tenant_id, p_user_id, p_workspace_id, v_expires);

  RETURN QUERY SELECT p_session_id, p_tenant_id, p_user_id, p_workspace_id, p_csrf_token, v_expires;
END $$;

-- Look up an active password credential by normalized username.
CREATE FUNCTION agent.lookup_password_credential(p_username_norm text)
RETURNS TABLE(
  tenant_id uuid,
  user_id uuid,
  workspace_id uuid,
  username text,
  password_hash text,
  failed_attempts integer,
  locked_until timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
  SELECT c.tenant_id, c.user_id, c.workspace_id, c.username, c.password_hash, c.failed_attempts, c.locked_until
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

-- Record a failed password login attempt and apply temporary lockout after max attempts.
CREATE FUNCTION agent.record_password_login_failure(
  p_tenant_id uuid,
  p_user_id uuid,
  p_max_attempts integer,
  p_lock_secs integer
) RETURNS TABLE(failed_attempts integer, locked_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_attempts integer;
  v_locked timestamptz;
BEGIN
  UPDATE agent.user_password_credentials c
     SET failed_attempts = CASE
           WHEN c.locked_until IS NOT NULL AND c.locked_until <= clock_timestamp() THEN 1
           ELSE c.failed_attempts + 1
         END,
         locked_until = CASE
           WHEN (CASE
                   WHEN c.locked_until IS NOT NULL AND c.locked_until <= clock_timestamp() THEN 1
                   ELSE c.failed_attempts + 1
                 END) >= p_max_attempts
           THEN clock_timestamp() + make_interval(secs => p_lock_secs)
           ELSE NULL
         END,
         updated_at = clock_timestamp()
   WHERE c.tenant_id = p_tenant_id
     AND c.user_id = p_user_id
     AND c.revoked_at IS NULL
  RETURNING c.failed_attempts, c.locked_until INTO v_attempts, v_locked;

  IF v_attempts IS NOT NULL THEN
    RETURN QUERY SELECT v_attempts, v_locked;
  END IF;
END $$;

-- Reset failure counter and issue a Web session after password verification succeeds.
CREATE FUNCTION agent.create_web_session_for_password_user(
  p_tenant_id uuid,
  p_user_id uuid,
  p_workspace_id uuid,
  p_session_id uuid,
  p_session_sha256 text,
  p_csrf_token text,
  p_ttl_secs integer
) RETURNS TABLE(session_id uuid, tenant_id uuid, user_id uuid, workspace_id uuid, csrf_token text, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, agent AS $$
DECLARE
  v_ok boolean;
  v_expires timestamptz;
BEGIN
  IF p_ttl_secs IS NULL OR p_ttl_secs < 60 OR p_ttl_secs > 604800 THEN
    RAISE EXCEPTION 'invalid session ttl' USING ERRCODE = 'invalid_parameter_value';
  END IF;

  SELECT true INTO v_ok
    FROM agent.user_password_credentials c
    JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
    JOIN agent.tenants t ON t.id = c.tenant_id
    JOIN agent.users u ON u.id = c.user_id
    JOIN agent.workspaces w ON w.tenant_id = c.tenant_id AND w.id = c.workspace_id AND w.owner_user_id = c.user_id
   WHERE c.tenant_id = p_tenant_id
     AND c.user_id = p_user_id
     AND c.workspace_id = p_workspace_id
     AND c.revoked_at IS NULL
     AND m.disabled_at IS NULL
     AND t.disabled_at IS NULL
     AND u.disabled_at IS NULL
     AND w.disabled_at IS NULL
   LIMIT 1;
  IF NOT COALESCE(v_ok, false) THEN
    RETURN;
  END IF;

  UPDATE agent.user_password_credentials
     SET failed_attempts = 0,
         locked_until = NULL,
         updated_at = clock_timestamp()
   WHERE tenant_id = p_tenant_id
     AND user_id = p_user_id;

  v_expires := clock_timestamp() + make_interval(secs => p_ttl_secs);
  INSERT INTO agent.web_sessions(id, session_sha256, csrf_token, tenant_id, user_id, workspace_id, expires_at)
  VALUES (p_session_id, p_session_sha256, p_csrf_token, p_tenant_id, p_user_id, p_workspace_id, v_expires);

  RETURN QUERY SELECT p_session_id, p_tenant_id, p_user_id, p_workspace_id, p_csrf_token, v_expires;
END $$;

REVOKE ALL ON FUNCTION agent.web_auth_setup_status() FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.complete_initial_web_setup(uuid, uuid, uuid, text, text, uuid, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.lookup_password_credential(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.record_password_login_failure(uuid, uuid, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION agent.create_web_session_for_password_user(uuid, uuid, uuid, uuid, text, text, integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION agent.web_auth_setup_status() TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.complete_initial_web_setup(uuid, uuid, uuid, text, text, uuid, text, text, integer) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.lookup_password_credential(text) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.record_password_login_failure(uuid, uuid, integer, integer) TO aiagent_api;
GRANT EXECUTE ON FUNCTION agent.create_web_session_for_password_user(uuid, uuid, uuid, uuid, text, text, integer) TO aiagent_api;
